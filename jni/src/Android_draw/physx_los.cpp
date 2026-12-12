#include "physx_los.h"

#include <embree4/rtcore.h>

#if PHYSX_LOS_ENABLE_LOGGING
#include <android/log.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <sys/resource.h>
#include <thread>
#include <unordered_map>
#include <vector>

namespace PhysXLos {
namespace {

#if PHYSX_LOS_ENABLE_LOGGING
#define LOS_LOGI(...) __android_log_print(ANDROID_LOG_INFO, "NBG-PhysX", __VA_ARGS__)
#define LOS_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "NBG-PhysX", __VA_ARGS__)
#define LOS_STDERR(...) do { std::fprintf(stderr, "[NBG_PHYSX] " __VA_ARGS__); std::fprintf(stderr, "\n"); } while (0)
#else
#define LOS_LOGI(...) ((void)0)
#define LOS_LOGE(...) ((void)0)
#define LOS_STDERR(...) ((void)0)
#endif

// DFM libUE4.so / PhysX 3.4, IDA imagebase 0. These are module-relative offsets.
constexpr uintptr_t kNpPhysicsSingleton = 0x1F7B18B0;
constexpr uintptr_t kNpSceneVtable = 0x18AA2378;
constexpr uintptr_t kNpRigidDynamicVtable = 0x18AA0DD0;
constexpr uintptr_t kNpRigidStaticVtable = 0x18AA1B28;
constexpr uintptr_t kNpShapeVtable = 0x18AA2C78;
constexpr uintptr_t kNpSceneActorsArray = 0x25E8;
constexpr uintptr_t kNpSceneActorsCount = 0x25F0;
constexpr size_t kMaxRead = 512u * 1024u;
// ReadBytes used to retain every distinct 4 KiB page touched by a scene scan.
// A streamed map can spread actor/shape metadata over tens of thousands of
// pages, so the two thread-local caches alone could consume hundreds of MiB.
// Beyond this working set, fall back to an uncached direct read.
constexpr size_t kMaxPageCachePages = 2048;
constexpr uint32_t kMaxActors = 100000;
constexpr uint32_t kMaxShapesPerActor = 256;
constexpr uint32_t kMaxMeshVertices = 4000000;
constexpr uint32_t kMaxMeshTriangles = 8000000;
constexpr uint64_t kMaxSceneTriangles = 16000000;
// UE/PhysX world units are centimeters (the Unity source backend used meters).
constexpr float kRayNearDistance = 5.0f;
constexpr float kRayEndpointEpsilon = 3.0f;
constexpr float kTeleportDistance = 8000.0f;

struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

struct Quat {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float w = 1.0f;
};

struct Pose {
    Quat q{};
    Vec3 p{};
};

struct MeshScale {
    Vec3 scale{1.0f, 1.0f, 1.0f};
    Quat rotation{};
};

struct MeshData {
    std::vector<Vec3> vertices;
    std::vector<uint32_t> indices;
};

struct GeometryMeta {
    uint32_t vertexCount = 0;
    uint32_t triangleCount = 0;
    int32_t geometryType = -1;
};

struct BuildState {
    RTCScene scene = nullptr;
    RTCBuildQuality quality = RTC_BUILD_QUALITY_LOW;
    Stats stats{};
    std::vector<GeometryMeta> geometryMeta;
};

uintptr_t g_moduleBase = 0;
ReadMemFn g_readFn = nullptr;
void *g_readUser = nullptr;
RTCDevice g_device = nullptr;
RTCScene g_staticScene = nullptr;
RTCScene g_dynamicScene = nullptr;
uintptr_t g_staticSourceScene = 0;
uintptr_t g_dynamicSourceScene = 0;
std::vector<GeometryMeta> g_staticGeometryMeta;
std::vector<GeometryMeta> g_dynamicGeometryMeta;

std::thread g_staticWorker;
std::thread g_dynamicWorker;
std::mutex g_lifecycleMutex;
std::mutex g_wakeMutex;
std::condition_variable g_wake;
std::shared_mutex g_sceneMutex;
std::mutex g_statsMutex;
std::mutex g_observerMutex;

std::atomic<bool> g_started{false};
std::atomic<bool> g_enabled{false};
std::atomic<bool> g_ready{false};
std::atomic<bool> g_dynamicReady{false};
std::atomic<bool> g_stop{false};
std::atomic<bool> g_forceRefresh{false};
std::atomic<uint64_t> g_queryCount{0};
std::atomic<uint64_t> g_blockedCount{0};
std::atomic<uint32_t> g_buildStage{0};
std::atomic<uint32_t> g_processedActors{0};
Stats g_stats{};
thread_local std::unordered_map<uintptr_t, std::array<uint8_t, 4096>> g_pageCache;
Vec3 g_lastObserver{};
bool g_lastObserverValid = false;

static uint64_t NowMs() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

static bool IsPointer(uintptr_t value) {
    return value >= 0x1000000000ULL && value < 0x0001000000000000ULL;
}

static bool IsFinite(const Vec3 &v) {
    return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z) &&
           std::fabs(v.x) < 10000000.0f && std::fabs(v.y) < 10000000.0f &&
           std::fabs(v.z) < 10000000.0f;
}

static bool IsFinite(const Quat &q) {
    return std::isfinite(q.x) && std::isfinite(q.y) &&
           std::isfinite(q.z) && std::isfinite(q.w);
}

static bool NormalizeQuat(Quat &q) {
    if (!IsFinite(q)) return false;
    const float lengthSquared = q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w;
    if (!std::isfinite(lengthSquared) || lengthSquared < 0.5f || lengthSquared > 1.5f)
        return false;
    const float inverseLength = 1.0f / std::sqrt(lengthSquared);
    q.x *= inverseLength;
    q.y *= inverseLength;
    q.z *= inverseLength;
    q.w *= inverseLength;
    return true;
}

static bool ReadDirect(uintptr_t address, void *buffer, size_t size) {
    if (!g_readFn || !address || !buffer || size == 0) return false;
    auto *out = static_cast<uint8_t *>(buffer);
    size_t done = 0;
    while (done < size) {
        if (g_stop.load(std::memory_order_relaxed)) return false;
        const size_t part = std::min(kMaxRead, size - done);
        if (!g_readFn(address + done, out + done, part, g_readUser)) return false;
        done += part;
    }
    return true;
}

static bool ReadBytes(uintptr_t address, void *buffer, size_t size) {
    if (!g_readFn || !address || !buffer || size == 0) return false;
    constexpr uintptr_t kPageMask = 4095u;
    if (size <= 512u && (address & kPageMask) + size <= 4096u) {
        const uintptr_t page = address & ~kPageMask;
        auto it = g_pageCache.find(page);
        if (it == g_pageCache.end() &&
            g_pageCache.size() >= kMaxPageCachePages) {
            return ReadDirect(address, buffer, size);
        }
        bool inserted = false;
        if (it == g_pageCache.end()) {
            auto result = g_pageCache.try_emplace(page);
            it = result.first;
            inserted = result.second;
        }
        if (inserted && !ReadDirect(page, it->second.data(), it->second.size())) {
            g_pageCache.erase(it);
            return ReadDirect(address, buffer, size);
        }
        std::memcpy(buffer, it->second.data() + (address - page), size);
        return true;
    }
    return ReadDirect(address, buffer, size);
}

// PhysX actor slot arrays may span cold/non-resident pages. The driver's
// strict reader intentionally does not fault those pages in, so one cold page
// must be treated as empty slots instead of invalidating the whole scene.
static bool ReadSparsePages(uintptr_t address, void *buffer, size_t size) {
    if (!g_readFn || !address || !buffer || size == 0) return false;
    auto *out = static_cast<uint8_t *>(buffer);
    size_t done = 0;
    bool readAny = false;
    while (done < size) {
        if (g_stop.load(std::memory_order_relaxed)) return false;
        const uintptr_t current = address + done;
        const size_t pageRemain = 4096u - (current & 4095u);
        const size_t part = std::min(pageRemain, size - done);
        if (g_readFn(current, out + done, part, g_readUser)) {
            readAny = true;
        } else {
            std::memset(out + done, 0, part);
        }
        done += part;
    }
    return readAny;
}

template <typename T>
static bool ReadValue(uintptr_t address, T &value) {
    value = {};
    return ReadBytes(address, &value, sizeof(T));
}

template <typename T>
static T ReadOr(uintptr_t address, const T &fallback = T{}) {
    T value{};
    return ReadValue(address, value) ? value : fallback;
}

static Vec3 Add(const Vec3 &a, const Vec3 &b) {
    return {a.x + b.x, a.y + b.y, a.z + b.z};
}

static Vec3 Sub(const Vec3 &a, const Vec3 &b) {
    return {a.x - b.x, a.y - b.y, a.z - b.z};
}

static Vec3 Mul(const Vec3 &a, float s) {
    return {a.x * s, a.y * s, a.z * s};
}

static Vec3 Cross(const Vec3 &a, const Vec3 &b) {
    return {a.y * b.z - a.z * b.y,
            a.z * b.x - a.x * b.z,
            a.x * b.y - a.y * b.x};
}

static Vec3 Rotate(const Quat &q, const Vec3 &v) {
    const Vec3 qv{q.x, q.y, q.z};
    const Vec3 t = Mul(Cross(qv, v), 2.0f);
    return Add(v, Add(Mul(t, q.w), Cross(qv, t)));
}

static Vec3 RotateInv(const Quat &q, const Vec3 &v) {
    return Rotate({-q.x, -q.y, -q.z, q.w}, v);
}

static Quat Multiply(const Quat &a, const Quat &b) {
    return {
        a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
        a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
        a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w,
        a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z
    };
}

static Pose Combine(const Pose &parent, const Pose &local) {
    Pose result;
    result.q = Multiply(parent.q, local.q);
    result.p = Add(parent.p, Rotate(parent.q, local.p));
    return result;
}

static Vec3 Transform(const Pose &pose, const Vec3 &value) {
    return Add(Rotate(pose.q, value), pose.p);
}

static Vec3 TransformScale(const MeshScale &scale, const Vec3 &value) {
    const Vec3 rotated = Rotate(scale.rotation, value);
    const Vec3 scaled{rotated.x * scale.scale.x,
                      rotated.y * scale.scale.y,
                      rotated.z * scale.scale.z};
    return RotateInv(scale.rotation, scaled);
}

static bool ReadPose(uintptr_t address, Pose &pose) {
    return ReadValue(address, pose.q) && ReadValue(address + 0x10, pose.p) &&
           NormalizeQuat(pose.q) && IsFinite(pose.p);
}

static bool ReadActorPose(uintptr_t actor, Pose &pose) {
    uint32_t flags = 0;
    if (!ReadValue(actor + 0x68, flags)) return false;
    uintptr_t poseAddress = actor + 0x90;
    if ((flags & 0x40u) != 0) {
        const uintptr_t buffered = ReadOr<uintptr_t>(actor + 0x70);
        if (!IsPointer(buffered)) return false;
        poseAddress = buffered + 0xB0;
    }
    return ReadPose(poseAddress, pose);
}

static bool ReadShapePose(uintptr_t shape, uint32_t bufferFlags,
                          uintptr_t buffer, Pose &pose) {
    const uintptr_t poseAddress = (bufferFlags & 0x4u) != 0 ? buffer : shape + 0x70;
    return IsPointer(poseAddress) && ReadPose(poseAddress, pose);
}

static void HashBytes(uint64_t &hash, const void *data, size_t size) {
    const auto *bytes = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= 1099511628211ULL;
    }
}

template <typename T>
static void HashValue(uint64_t &hash, const T &value) {
    HashBytes(hash, &value, sizeof(value));
}

static void HashShapeState(uintptr_t shape, uint64_t &hash) {
    HashValue(hash, shape);
    if (!IsPointer(shape)) return;
    const uintptr_t vtable = ReadOr<uintptr_t>(shape);
    const uint16_t concreteType = ReadOr<uint16_t>(shape + 0x8, 0);
    HashValue(hash, vtable);
    HashValue(hash, concreteType);
    if (vtable != g_moduleBase + kNpShapeVtable || concreteType != 8) return;

    const uint32_t bufferFlags = ReadOr<uint32_t>(shape + 0x38, 0);
    const uintptr_t buffer = ReadOr<uintptr_t>(shape + 0x40);
    HashValue(hash, bufferFlags);
    HashValue(hash, buffer);
    const uintptr_t flagsAddress = (bufferFlags & 0x40u) != 0 && IsPointer(buffer)
        ? buffer + 0x34 : shape + 0x90;
    const uint8_t shapeFlags = ReadOr<uint8_t>(flagsAddress, 0);
    HashValue(hash, shapeFlags);
    std::array<uint32_t, 4> queryFilter{};
    if (ReadBytes(shape + 0x50, queryFilter.data(), sizeof(queryFilter)))
        HashBytes(hash, queryFilter.data(), sizeof(queryFilter));

    Pose localPose;
    if (ReadShapePose(shape, bufferFlags, buffer, localPose))
        HashBytes(hash, &localPose, sizeof(localPose));

    const uintptr_t geometry = (bufferFlags & 0x1u) != 0 && IsPointer(buffer)
        ? buffer + 0x38 : shape + 0x98;
    std::array<uint8_t, 0x30> descriptor{};
    if (!ReadBytes(geometry, descriptor.data(), descriptor.size())) return;
    HashBytes(hash, descriptor.data(), descriptor.size());

    int32_t geometryType = -1;
    std::memcpy(&geometryType, descriptor.data(), sizeof(geometryType));
}

static bool ValidateScene(uintptr_t scene, uint32_t *actorCountOut = nullptr) {
    if (!IsPointer(scene)) return false;
    // PhysX vtables may be relocated or changed between game builds.
    // Validate the scene through its actor storage instead of an exact vtable RVA.
    const uintptr_t actors = ReadOr<uintptr_t>(scene + kNpSceneActorsArray);
    const uint32_t count = ReadOr<uint32_t>(scene + kNpSceneActorsCount, UINT32_MAX);
    if (!IsPointer(actors) || count == UINT32_MAX || count > kMaxActors) return false;
    if (actorCountOut) *actorCountOut = count;
    return true;
}

static uintptr_t FindDefaultScene() {
    // DFM stores a direct NpPhysics* at this module-relative singleton slot.
    const uintptr_t physics = ReadOr<uintptr_t>(g_moduleBase + kNpPhysicsSingleton);
    if (!IsPointer(physics)) return 0;
    const uintptr_t scenes = ReadOr<uintptr_t>(physics + 0x8);
    const uint32_t count = ReadOr<uint32_t>(physics + 0x10, 0);
    if (!IsPointer(scenes) || count == 0 || count > 64) return 0;

    uintptr_t best = 0;
    uint32_t bestCount = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uintptr_t candidate = ReadOr<uintptr_t>(scenes + i * sizeof(uintptr_t));
        uint32_t actorCount = 0;
        if (ValidateScene(candidate, &actorCount) && (!best || actorCount > bestCount)) {
            best = candidate;
            bestCount = actorCount;
        }
    }
    return best;
}

enum class ActorKind { Static, Dynamic };

static bool ReadActors(uintptr_t scene, ActorKind kind,
                       std::vector<uintptr_t> &actors,
                       uint32_t &allActorCount, uint64_t &hash) {
    const uintptr_t actorArray = ReadOr<uintptr_t>(scene + kNpSceneActorsArray);
    allActorCount = ReadOr<uint32_t>(scene + kNpSceneActorsCount, UINT32_MAX);
    if (!IsPointer(actorArray) || allActorCount == UINT32_MAX ||
        allActorCount > kMaxActors) return false;

    std::vector<uintptr_t> all(allActorCount);
    if (allActorCount && !ReadSparsePages(actorArray, all.data(),
                                          all.size() * sizeof(uintptr_t))) return false;
    const uintptr_t expectedVtable = g_moduleBase +
        (kind == ActorKind::Static ? kNpRigidStaticVtable : kNpRigidDynamicVtable);
    const uint16_t expectedType = kind == ActorKind::Static ? 7 : 6;
    actors.clear();
    actors.reserve(allActorCount);
    hash = 1469598103934665603ULL;
    for (uintptr_t actor : all) {
        if (g_stop.load(std::memory_order_relaxed)) return false;
        if (!IsPointer(actor)) continue;
        // Do not require old-build PhysX vtable/type RVAs; the singleton and
        // scene layout are stable while vtables are not.
        const uint16_t actorType = ReadOr<uint16_t>(actor + 0x8, 0);
        if (actorType != expectedType && actorType != 6 && actorType != 7)
            continue;
        actors.push_back(actor);
        HashValue(hash, actor);
        const uintptr_t shapeStorage = ReadOr<uintptr_t>(actor + 0x28);
        const uint16_t shapeCount = ReadOr<uint16_t>(actor + 0x30, 0);
        const uint32_t actorFlags = ReadOr<uint32_t>(actor + 0x68, 0);
        HashValue(hash, shapeStorage);
        HashValue(hash, shapeCount);
        HashValue(hash, actorFlags);
        Pose pose;
        if (ReadActorPose(actor, pose)) HashBytes(hash, &pose, sizeof(pose));
        if (shapeCount == 1) {
            HashShapeState(shapeStorage, hash);
        } else if (shapeCount > 1 && shapeCount <= kMaxShapesPerActor &&
                   IsPointer(shapeStorage)) {
            std::vector<uintptr_t> shapePointers(shapeCount);
            if (ReadBytes(shapeStorage, shapePointers.data(),
                          shapePointers.size() * sizeof(uintptr_t))) {
                for (uintptr_t shape : shapePointers) HashShapeState(shape, hash);
            }
        }
    }
    return true;
}

static void EmbreeError(void *, RTCError code, const char *message) {
    LOS_LOGE("Embree error %d: %s", static_cast<int>(code), message ? message : "unknown");
}

static bool AttachMesh(BuildState &build, const MeshData &mesh, int32_t geometryType) {
    if (mesh.vertices.empty() || mesh.indices.size() < 3 ||
        mesh.indices.size() % 3 != 0) return false;
    const uint64_t triangles = mesh.indices.size() / 3;
    if (build.stats.triangleCount + triangles > kMaxSceneTriangles) return false;

    RTCGeometry geometry = rtcNewGeometry(g_device, RTC_GEOMETRY_TYPE_TRIANGLE);
    if (!geometry) return false;
    auto *vertices = static_cast<float *>(rtcSetNewGeometryBuffer(
        geometry, RTC_BUFFER_TYPE_VERTEX, 0, RTC_FORMAT_FLOAT3,
        sizeof(float) * 3, mesh.vertices.size()));
    auto *indices = static_cast<uint32_t *>(rtcSetNewGeometryBuffer(
        geometry, RTC_BUFFER_TYPE_INDEX, 0, RTC_FORMAT_UINT3,
        sizeof(uint32_t) * 3, triangles));
    if (!vertices || !indices) {
        rtcReleaseGeometry(geometry);
        return false;
    }
    for (size_t i = 0; i < mesh.vertices.size(); ++i) {
        vertices[i * 3] = mesh.vertices[i].x;
        vertices[i * 3 + 1] = mesh.vertices[i].y;
        vertices[i * 3 + 2] = mesh.vertices[i].z;
    }
    std::memcpy(indices, mesh.indices.data(), mesh.indices.size() * sizeof(uint32_t));
    rtcSetGeometryBuildQuality(geometry, build.quality);
    rtcCommitGeometry(geometry);
    const unsigned id = rtcAttachGeometry(build.scene, geometry);
    rtcReleaseGeometry(geometry);
    if (id == RTC_INVALID_GEOMETRY_ID) return false;
    if (build.geometryMeta.size() <= id) build.geometryMeta.resize(id + 1);
    build.geometryMeta[id] = {
        static_cast<uint32_t>(mesh.vertices.size()),
        static_cast<uint32_t>(triangles),
        geometryType
    };
    ++build.stats.geometryCount;
    build.stats.triangleCount += triangles;
    return true;
}

static bool ReadMeshScale(uintptr_t geometry, MeshScale &scale) {
    return ReadValue(geometry + 0x4, scale.scale) &&
           ReadValue(geometry + 0x10, scale.rotation) &&
           IsFinite(scale.scale) && NormalizeQuat(scale.rotation);
}

static bool BuildTriangleMesh(BuildState &build, uintptr_t geometry,
                              const Pose &pose) {
    MeshScale scale;
    if (!ReadMeshScale(geometry, scale)) return false;
    const uintptr_t source = ReadOr<uintptr_t>(geometry + 0x28);
    if (!IsPointer(source)) return false;
    const uint32_t vertexCount = ReadOr<uint32_t>(source + 0x1C, 0);
    const uint32_t triangleCount = ReadOr<uint32_t>(source + 0x20, 0);
    const uintptr_t verticesAddress = ReadOr<uintptr_t>(source + 0x28);
    const uintptr_t indicesAddress = ReadOr<uintptr_t>(source + 0x30);
    const uint8_t flags = ReadOr<uint8_t>(source + 0x5C, 0);
    if (!vertexCount || !triangleCount || vertexCount > kMaxMeshVertices ||
        triangleCount > kMaxMeshTriangles || !IsPointer(verticesAddress) ||
        !IsPointer(indicesAddress)) return false;

    MeshData mesh;
    mesh.vertices.resize(vertexCount);
    if (!ReadBytes(verticesAddress, mesh.vertices.data(),
                   mesh.vertices.size() * sizeof(Vec3))) return false;
    for (Vec3 &vertex : mesh.vertices) {
        vertex = Transform(pose, TransformScale(scale, vertex));
        if (!IsFinite(vertex)) return false;
    }

    const uint64_t indexCount64 = static_cast<uint64_t>(triangleCount) * 3u;
    if (indexCount64 > std::numeric_limits<size_t>::max()) return false;
    const size_t indexCount = static_cast<size_t>(indexCount64);
    mesh.indices.resize(indexCount);
    if ((flags & 0x2u) != 0) {
        std::vector<uint16_t> sourceIndices(indexCount);
        if (!ReadBytes(indicesAddress, sourceIndices.data(),
                       sourceIndices.size() * sizeof(uint16_t))) return false;
        for (size_t i = 0; i < indexCount; ++i) mesh.indices[i] = sourceIndices[i];
    } else if (!ReadBytes(indicesAddress, mesh.indices.data(),
                          mesh.indices.size() * sizeof(uint32_t))) {
        return false;
    }
    for (uint32_t index : mesh.indices) if (index >= vertexCount) return false;
    return AttachMesh(build, mesh, 5);
}

static bool BuildHeightField(BuildState &build, uintptr_t geometry,
                             const Pose &pose) {
    const uintptr_t field = ReadOr<uintptr_t>(geometry + 0x8);
    const float heightScale = ReadOr<float>(geometry + 0x10, 0.0f);
    const float rowScale = ReadOr<float>(geometry + 0x14, 0.0f);
    const float columnScale = ReadOr<float>(geometry + 0x18, 0.0f);
    if (!IsPointer(field) || !std::isfinite(heightScale) || !std::isfinite(rowScale) ||
        !std::isfinite(columnScale) || heightScale == 0.0f || rowScale == 0.0f ||
        columnScale == 0.0f) return false;
    const uint32_t rows = ReadOr<uint32_t>(field + 0x38, 0);
    const uint32_t columns = ReadOr<uint32_t>(field + 0x3C, 0);
    const uintptr_t samplesAddress = ReadOr<uintptr_t>(field + 0x50);
    const uint32_t stride = ReadOr<uint32_t>(field + 0x68, 0);
    const uint32_t storedSamples = ReadOr<uint32_t>(field + 0x6C, 0);
    const uint64_t sampleCount64 = static_cast<uint64_t>(rows) * columns;
    if (rows < 2 || columns < 2 || rows > 8192 || columns > 8192 ||
        sampleCount64 > kMaxMeshVertices || storedSamples < sampleCount64 ||
        stride < 4 || stride > 64 || !IsPointer(samplesAddress)) return false;
    const size_t sampleCount = static_cast<size_t>(sampleCount64);
    std::vector<uint8_t> samples(sampleCount * stride);
    if (!ReadBytes(samplesAddress, samples.data(), samples.size())) return false;

    MeshData mesh;
    mesh.vertices.resize(sampleCount);
    for (uint32_t row = 0; row < rows; ++row) {
        for (uint32_t column = 0; column < columns; ++column) {
            const size_t index = static_cast<size_t>(row) * columns + column;
            int16_t height = 0;
            std::memcpy(&height, samples.data() + index * stride, sizeof(height));
            mesh.vertices[index] = Transform(pose, {
                static_cast<float>(row) * rowScale,
                static_cast<float>(height) * heightScale,
                static_cast<float>(column) * columnScale
            });
            if (!IsFinite(mesh.vertices[index])) return false;
        }
    }
    const uint64_t cellCount = static_cast<uint64_t>(rows - 1) * (columns - 1);
    mesh.indices.reserve(static_cast<size_t>(std::min<uint64_t>(cellCount * 6u,
                                                                kMaxSceneTriangles * 3u)));
    for (uint32_t row = 0; row + 1 < rows; ++row) {
        if (g_stop.load(std::memory_order_relaxed)) return false;
        for (uint32_t column = 0; column + 1 < columns; ++column) {
            const uint32_t i00 = row * columns + column;
            const uint32_t i10 = i00 + columns;
            const uint32_t i01 = i00 + 1;
            const uint32_t i11 = i10 + 1;
            const uint8_t material0 = samples[static_cast<size_t>(i00) * stride + 2];
            const uint8_t material1 = samples[static_cast<size_t>(i00) * stride + 3];
            const bool tessellated = (material0 & 0x80u) != 0;
            if ((material0 & 0x7Fu) != 0x7Fu) {
                if (tessellated) mesh.indices.insert(mesh.indices.end(), {i10, i00, i11});
                else mesh.indices.insert(mesh.indices.end(), {i00, i01, i10});
            }
            if ((material1 & 0x7Fu) != 0x7Fu) {
                if (tessellated) mesh.indices.insert(mesh.indices.end(), {i01, i11, i00});
                else mesh.indices.insert(mesh.indices.end(), {i11, i10, i01});
            }
        }
    }
    return AttachMesh(build, mesh, 6);
}


static bool BuildShape(BuildState &build, uintptr_t shape, const Pose &actorPose) {
    if (!IsPointer(shape) || ReadOr<uintptr_t>(shape) != g_moduleBase + kNpShapeVtable ||
        ReadOr<uint16_t>(shape + 0x8, 0) != 8) return false;
    const uint32_t bufferFlags = ReadOr<uint32_t>(shape + 0x38, 0);
    const uintptr_t buffer = ReadOr<uintptr_t>(shape + 0x40);
    if ((bufferFlags & (0x1u | 0x4u | 0x40u)) != 0 && !IsPointer(buffer)) return false;
    const uintptr_t flagsAddress = (bufferFlags & 0x40u) != 0
        ? buffer + 0x34 : shape + 0x90;
    const uint8_t shapeFlags = ReadOr<uint8_t>(flagsAddress, 0);
    if ((shapeFlags & 0x2u) == 0 || (shapeFlags & 0x4u) != 0) return false;

    Pose localPose;
    if (!ReadShapePose(shape, bufferFlags, buffer, localPose)) return false;
    const Pose pose = Combine(actorPose, localPose);
    const uintptr_t geometry = (bufferFlags & 0x1u) != 0
        ? buffer + 0x38 : shape + 0x98;
    const int32_t type = ReadOr<int32_t>(geometry, -1);
    if (type != 5 && type != 6) return false; // TriangleMesh + HeightField only.
    ++build.stats.shapeCount;
    return type == 5 ? BuildTriangleMesh(build, geometry, pose)
                     : BuildHeightField(build, geometry, pose);
}

static bool BuildActor(BuildState &build, uintptr_t actor) {
    Pose actorPose;
    if (!ReadActorPose(actor, actorPose)) return false;
    const uint16_t shapeCount = ReadOr<uint16_t>(actor + 0x30, 0);
    if (!shapeCount || shapeCount > kMaxShapesPerActor) return false;
    std::vector<uintptr_t> shapes(shapeCount);
    if (shapeCount == 1) {
        shapes[0] = ReadOr<uintptr_t>(actor + 0x28);
    } else {
        const uintptr_t shapeArray = ReadOr<uintptr_t>(actor + 0x28);
        if (!IsPointer(shapeArray) ||
            !ReadBytes(shapeArray, shapes.data(), shapes.size() * sizeof(uintptr_t))) return false;
    }
    bool attached = false;
    for (uintptr_t shape : shapes) {
        if (g_stop.load(std::memory_order_relaxed)) return false;
        attached |= BuildShape(build, shape, actorPose);
    }
    return attached;
}

static RTCScene BuildScene(uintptr_t scene, ActorKind kind,
                           const std::vector<uintptr_t> &actors,
                           uint32_t allActorCount, Stats &statsOut,
                           std::vector<GeometryMeta> &geometryMetaOut) {
    BuildState build;
    build.scene = rtcNewScene(g_device);
    if (!build.scene) return nullptr;
    // 移动端覆盖层优先保证帧时间；静态/动态均使用 LOW，避免大地图
    // rtcCommitScene 在短时间内占满 CPU 和产生过高的临时内存峰值。
    build.quality = RTC_BUILD_QUALITY_LOW;
    rtcSetSceneBuildQuality(build.scene, build.quality);
    rtcSetSceneFlags(build.scene, RTC_SCENE_FLAG_ROBUST);
    build.stats.scene = scene;
    build.stats.actorCount = allActorCount;
    if (kind == ActorKind::Static) build.stats.staticActorCount = actors.size();
    else build.stats.dynamicActorCount = actors.size();
    const char *label = kind == ActorKind::Static ? "static" : "dynamic";
    const uint64_t begin = NowMs();
    uint32_t processed = 0;
    for (uintptr_t actor : actors) {
        if (g_stop.load(std::memory_order_relaxed)) {
            rtcReleaseScene(build.scene);
            return nullptr;
        }
        BuildActor(build, actor);
        processed++;
        if (kind == ActorKind::Static)
            g_processedActors.store(processed, std::memory_order_relaxed);
        if (kind == ActorKind::Static && (processed % 512u) == 0u) {
            LOS_STDERR("%s build progress=%u/%zu geometries=%u triangles=%llu",
                       label, processed, actors.size(), build.stats.geometryCount,
                       static_cast<unsigned long long>(build.stats.triangleCount));
        }
    }
    if (!build.stats.geometryCount || !build.stats.triangleCount) {
        // Lobby/loading snapshots can legitimately contain no TriangleMesh/
        // HeightField shapes after filtering. Publish an empty committed Scene;
        // only treat accepted shapes that all failed to build as an error.
        if (build.stats.shapeCount != 0) {
            rtcReleaseScene(build.scene);
            return nullptr;
        }
    }
    if (kind == ActorKind::Static) g_buildStage.store(4, std::memory_order_release);
    if (kind == ActorKind::Static) {
        LOS_STDERR("%s commit begin actors=%zu geometries=%u triangles=%llu",
                   label, actors.size(), build.stats.geometryCount,
                   static_cast<unsigned long long>(build.stats.triangleCount));
    }
    rtcCommitScene(build.scene);
    build.stats.lastBuildMs = NowMs() - begin;
    statsOut = build.stats;
    geometryMetaOut = std::move(build.geometryMeta);
    return build.scene;
}

static void PublishStaticScene(RTCScene scene, Stats builtStats,
                               std::vector<GeometryMeta> geometryMeta) {
    RTCScene oldScene = nullptr;
    {
        std::unique_lock<std::shared_mutex> lock(g_sceneMutex);
        oldScene = g_staticScene;
        g_staticScene = scene;
        g_staticSourceScene = builtStats.scene;
        g_staticGeometryMeta = std::move(geometryMeta);
        g_ready.store(true, std::memory_order_release);
    }
    if (oldScene) rtcReleaseScene(oldScene);
    {
        std::lock_guard<std::mutex> lock(g_statsMutex);
        builtStats.dynamicActorCount = g_stats.dynamicActorCount;
        builtStats.dynamicShapeCount = g_stats.dynamicShapeCount;
        builtStats.dynamicGeometryCount = g_stats.dynamicGeometryCount;
        builtStats.dynamicTriangleCount = g_stats.dynamicTriangleCount;
        builtStats.dynamicRebuildCount = g_stats.dynamicRebuildCount;
        builtStats.started = true;
        builtStats.enabled = g_enabled.load();
        builtStats.ready = true;
        builtStats.rebuildCount = g_stats.rebuildCount + 1;
        builtStats.failedBuildCount = g_stats.failedBuildCount;
        g_stats = builtStats;
    }
    LOS_LOGI("scene ready actors=%u static=%u shapes=%u geometries=%u triangles=%llu build=%llums",
             builtStats.actorCount, builtStats.staticActorCount, builtStats.shapeCount,
             builtStats.geometryCount,
             static_cast<unsigned long long>(builtStats.triangleCount),
             static_cast<unsigned long long>(builtStats.lastBuildMs));
    g_buildStage.store(5, std::memory_order_release);
    LOS_STDERR("scene ready actors=%u static=%u shapes=%u geometries=%u triangles=%llu build=%llums",
               builtStats.actorCount, builtStats.staticActorCount, builtStats.shapeCount,
               builtStats.geometryCount,
               static_cast<unsigned long long>(builtStats.triangleCount),
               static_cast<unsigned long long>(builtStats.lastBuildMs));
}

static void PublishDynamicScene(RTCScene scene, const Stats &builtStats,
                                std::vector<GeometryMeta> geometryMeta) {
    RTCScene oldScene = nullptr;
    {
        std::unique_lock<std::shared_mutex> lock(g_sceneMutex);
        oldScene = g_dynamicScene;
        g_dynamicScene = scene;
        g_dynamicSourceScene = builtStats.scene;
        g_dynamicGeometryMeta = std::move(geometryMeta);
        g_dynamicReady.store(true, std::memory_order_release);
    }
    if (oldScene) rtcReleaseScene(oldScene);
    uint32_t rebuildCount = 0;
    {
        std::lock_guard<std::mutex> lock(g_statsMutex);
        g_stats.dynamicActorCount = builtStats.dynamicActorCount;
        g_stats.dynamicShapeCount = builtStats.shapeCount;
        g_stats.dynamicGeometryCount = builtStats.geometryCount;
        g_stats.dynamicTriangleCount = builtStats.triangleCount;
        rebuildCount = ++g_stats.dynamicRebuildCount;
    }
    if (rebuildCount <= 3 || (rebuildCount % 20u) == 0u) {
        LOS_LOGI("dynamic scene ready rebuild=%u actors=%u shapes=%u geometries=%u triangles=%llu build=%llums",
                 rebuildCount, builtStats.dynamicActorCount, builtStats.shapeCount,
                 builtStats.geometryCount,
                 static_cast<unsigned long long>(builtStats.triangleCount),
                 static_cast<unsigned long long>(builtStats.lastBuildMs));
        LOS_STDERR("dynamic scene ready rebuild=%u actors=%u shapes=%u geometries=%u triangles=%llu build=%llums",
                   rebuildCount, builtStats.dynamicActorCount, builtStats.shapeCount,
                   builtStats.geometryCount,
                   static_cast<unsigned long long>(builtStats.triangleCount),
                   static_cast<unsigned long long>(builtStats.lastBuildMs));
    }
}

static void ClearDynamicScene() {
    RTCScene oldScene = nullptr;
    {
        std::unique_lock<std::shared_mutex> lock(g_sceneMutex);
        oldScene = g_dynamicScene;
        g_dynamicScene = nullptr;
        g_dynamicSourceScene = 0;
        g_dynamicGeometryMeta.clear();
        g_dynamicReady.store(false, std::memory_order_release);
    }
    if (oldScene) rtcReleaseScene(oldScene);
    std::lock_guard<std::mutex> lock(g_statsMutex);
    g_stats.dynamicActorCount = 0;
    g_stats.dynamicShapeCount = 0;
    g_stats.dynamicGeometryCount = 0;
    g_stats.dynamicTriangleCount = 0;
}

static void RecordBuildFailure(uintptr_t scene, uint32_t actors) {
    std::lock_guard<std::mutex> lock(g_statsMutex);
    ++g_stats.failedBuildCount;
    g_stats.scene = scene;
    g_stats.actorCount = actors;
}

static std::chrono::milliseconds CurrentRefreshInterval() {
    uint64_t triangles = 0;
    uint32_t geometries = 0;
    {
        std::lock_guard<std::mutex> lock(g_statsMutex);
        triangles = g_stats.triangleCount;
        geometries = g_stats.geometryCount;
    }
    if (!g_ready.load(std::memory_order_acquire))
        return std::chrono::milliseconds(500);
    if (geometries == 0)
        return std::chrono::milliseconds(500);
    if (triangles < 300000 && geometries < 2500)
        return std::chrono::milliseconds(2500);
    if (triangles < 1500000 && geometries < 6000)
        return std::chrono::milliseconds(5000);
    // Large streamed scenes can contain several million triangles. Polling and
    // rebuilding them every 2.5 seconds saturates memory bandwidth and makes
    // the game's own input/render thread visibly lag. Destruction still
    // refreshes automatically, with a bounded delay suitable for LOS data.
    return std::chrono::milliseconds(12000);
}

static void WaitForRefresh(std::chrono::milliseconds duration) {
    std::unique_lock<std::mutex> lock(g_wakeMutex);
    g_wake.wait_for(lock, duration, [] {
        return g_stop.load(std::memory_order_acquire) ||
               g_forceRefresh.load(std::memory_order_acquire) ||
               !g_enabled.load(std::memory_order_acquire);
    });
}

static void WorkerMain() {
    // Collision mirroring is background maintenance. Keep it below the game,
    // overlay renderer and touch listener in the scheduler.
    setpriority(PRIO_PROCESS, 0, 19);
    uintptr_t previousScene = 0;
    uint64_t previousHash = 0;
    uintptr_t pendingScene = 0;
    uint64_t pendingHash = 0;
    uint32_t pendingHashSamples = 0;
    while (!g_stop.load(std::memory_order_acquire)) {
        {
            std::unique_lock<std::mutex> lock(g_wakeMutex);
            g_wake.wait_for(lock, std::chrono::seconds(5), [] {
                return g_stop.load() || g_enabled.load();
            });
        }
        if (g_stop.load()) break;
        if (!g_enabled.load()) continue;
        const bool forceRefresh = g_forceRefresh.exchange(false, std::memory_order_acq_rel);

        g_pageCache.clear();
        g_buildStage.store(1, std::memory_order_release);
        g_processedActors.store(0, std::memory_order_relaxed);
        const uintptr_t scene = FindDefaultScene();
        std::vector<uintptr_t> staticActors;
        uint32_t allActorCount = 0;
        uint64_t staticHash = 0;
        if (!scene || !ReadActors(scene, ActorKind::Static, staticActors,
                                  allActorCount, staticHash)) {
            RecordBuildFailure(scene, allActorCount);
            LOS_STDERR("scene scan failed scene=%p actors=%u",
                       reinterpret_cast<void *>(scene), allActorCount);
            WaitForRefresh(std::chrono::milliseconds(500));
            continue;
        }
        g_buildStage.store(2, std::memory_order_release);
        if (!forceRefresh && g_ready.load() &&
            scene == previousScene && staticHash == previousHash) {
            pendingScene = 0;
            pendingHash = 0;
            pendingHashSamples = 0;
            WaitForRefresh(CurrentRefreshInterval());
            continue;
        }

        // UE4 level streaming can briefly mutate the PhysX actor array.
        // Require the same changed snapshot twice before rebuilding;
        // this avoids expensive rebuilds from one transient/incomplete frame.
        if (!forceRefresh && g_ready.load() && scene == previousScene) {
            if (pendingScene != scene || pendingHash != staticHash) {
                pendingScene = scene;
                pendingHash = staticHash;
                pendingHashSamples = 1;
                WaitForRefresh(std::chrono::milliseconds(1200));
                continue;
            }
            if (++pendingHashSamples < 2) {
                WaitForRefresh(std::chrono::milliseconds(1200));
                continue;
            }
        }
        pendingScene = 0;
        pendingHash = 0;
        pendingHashSamples = 0;

        g_buildStage.store(3, std::memory_order_release);
        LOS_STDERR("build begin scene=%p slots=%u static=%zu forced=%d",
                   reinterpret_cast<void *>(scene), allActorCount, staticActors.size(),
                   forceRefresh ? 1 : 0);
        Stats builtStats;
        std::vector<GeometryMeta> geometryMeta;
        RTCScene newScene = BuildScene(scene, ActorKind::Static, staticActors, allActorCount,
                                       builtStats, geometryMeta);
        if (newScene) {
            previousScene = scene;
            previousHash = staticHash;
            PublishStaticScene(newScene, builtStats, std::move(geometryMeta));
            WaitForRefresh(CurrentRefreshInterval());
        } else if (!g_stop.load()) {
            RecordBuildFailure(scene, allActorCount);
            LOS_LOGE("scene build failed scene=%p actors=%u static=%zu",
                     reinterpret_cast<void *>(scene), allActorCount, staticActors.size());
            LOS_STDERR("scene build failed scene=%p actors=%u static=%zu",
                       reinterpret_cast<void *>(scene), allActorCount, staticActors.size());
            WaitForRefresh(std::chrono::milliseconds(500));
        }
    }
}

static void DynamicWorkerMain() {
    // Dynamic meshes can change every frame (their pose is part of the hash).
    // Keep this maintenance thread at the lowest priority so a rebuild cannot
    // starve the overlay/game render thread.
    setpriority(PRIO_PROCESS, 0, 19);
    uintptr_t previousScene = 0;
    uint64_t previousHash = 0;
    auto lastBuild = std::chrono::steady_clock::time_point::min();
    constexpr auto kMinimumBuildInterval = std::chrono::milliseconds(3000);
    while (!g_stop.load(std::memory_order_acquire)) {
        if (!g_enabled.load(std::memory_order_acquire)) {
            std::unique_lock<std::mutex> lock(g_wakeMutex);
            g_wake.wait_for(lock, std::chrono::seconds(1), [] {
                return g_stop.load() || g_enabled.load();
            });
            continue;
        }

        g_pageCache.clear();
        const uintptr_t scene = FindDefaultScene();
        std::vector<uintptr_t> dynamicActors;
        uint32_t allActorCount = 0;
        uint64_t dynamicHash = 0;
        if (scene && ReadActors(scene, ActorKind::Dynamic, dynamicActors,
                                allActorCount, dynamicHash)) {
            if (dynamicActors.empty()) {
                if (g_dynamicReady.load(std::memory_order_acquire)) ClearDynamicScene();
                previousScene = scene;
                previousHash = dynamicHash;
            } else if (
                (scene != previousScene || dynamicHash != previousHash ||
                 !g_dynamicReady.load(std::memory_order_acquire))) {
                // Rebuilding a dynamic scene is expensive and actor poses can
                // change every poll.  Coalesce rapid changes instead of
                // starting another full Embree build every 300 ms.
                const auto now = std::chrono::steady_clock::now();
                if (lastBuild != std::chrono::steady_clock::time_point::min() &&
                    now - lastBuild < kMinimumBuildInterval) {
                    std::unique_lock<std::mutex> lock(g_wakeMutex);
                    g_wake.wait_for(lock, kMinimumBuildInterval - (now - lastBuild), [] {
                        return g_stop.load() || !g_enabled.load();
                    });
                    continue;
                }
                Stats builtStats;
                std::vector<GeometryMeta> geometryMeta;
                RTCScene newScene = BuildScene(scene, ActorKind::Dynamic,
                                               dynamicActors, allActorCount,
                                               builtStats, geometryMeta);
                if (newScene) {
                    lastBuild = std::chrono::steady_clock::now();
                    previousScene = scene;
                    previousHash = dynamicHash;
                    PublishDynamicScene(newScene, builtStats, std::move(geometryMeta));
                } else if (!g_stop.load()) {
                    LOS_LOGE("dynamic scene build failed scene=%p actors=%zu",
                             reinterpret_cast<void *>(scene), dynamicActors.size());
                }
            }
        }

        std::unique_lock<std::mutex> lock(g_wakeMutex);
        g_wake.wait_for(lock, std::chrono::milliseconds(750), [] {
            return g_stop.load() || !g_enabled.load();
        });
    }
}

static void StopUnlocked() {
    g_ready.store(false, std::memory_order_release);
    g_dynamicReady.store(false, std::memory_order_release);
    g_enabled.store(false, std::memory_order_release);
    g_stop.store(true, std::memory_order_release);
    g_forceRefresh.store(false, std::memory_order_release);
    g_wake.notify_all();
    if (g_staticWorker.joinable()) g_staticWorker.join();
    if (g_dynamicWorker.joinable()) g_dynamicWorker.join();
    {
        std::unique_lock<std::shared_mutex> lock(g_sceneMutex);
        if (g_staticScene) rtcReleaseScene(g_staticScene);
        if (g_dynamicScene) rtcReleaseScene(g_dynamicScene);
        g_staticScene = nullptr;
        g_dynamicScene = nullptr;
        g_staticSourceScene = 0;
        g_dynamicSourceScene = 0;
        g_staticGeometryMeta.clear();
        g_dynamicGeometryMeta.clear();
    }
    if (g_device) rtcReleaseDevice(g_device);
    g_device = nullptr;
    g_readFn = nullptr;
    g_readUser = nullptr;
    g_moduleBase = 0;
    g_started.store(false, std::memory_order_release);
    g_queryCount.store(0);
    g_blockedCount.store(0);
    g_buildStage.store(0);
    g_processedActors.store(0);
    g_pageCache.clear();
    {
        std::lock_guard<std::mutex> observerLock(g_observerMutex);
        g_lastObserver = {};
        g_lastObserverValid = false;
    }
    std::lock_guard<std::mutex> statsLock(g_statsMutex);
    g_stats = {};
}

} // namespace

bool Start(uintptr_t moduleBase, ReadMemFn readFn, void *user) {
    std::lock_guard<std::mutex> lock(g_lifecycleMutex);
    StopUnlocked();
    LOS_LOGI("backend Start request base=%p readFn=%p",
             reinterpret_cast<void *>(moduleBase), reinterpret_cast<void *>(readFn));
    if (!IsPointer(moduleBase) || !readFn) {
        LOS_LOGE("backend Start rejected: invalid base/read callback");
        return false;
    }
    g_moduleBase = moduleBase;
    g_readFn = readFn;
    g_readUser = user;
    // Keep a large-scene rebuild below the game's render and input workload.
    // Embree 内部仅使用一个线程；构建在已降低优先级的 PhysX worker
    // 上执行，避免 Embree task 线程抢占渲染线程数秒。
    g_device = rtcNewDevice("threads=1");
    if (!g_device) {
        LOS_LOGE("backend Start failed: rtcNewDevice returned null");
        g_readFn = nullptr;
        g_readUser = nullptr;
        g_moduleBase = 0;
        return false;
    }
    rtcSetDeviceErrorFunction(g_device, EmbreeError, nullptr);
    g_stop.store(false, std::memory_order_release);
    g_forceRefresh.store(true, std::memory_order_release);
    g_started.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> statsLock(g_statsMutex);
        g_stats.started = true;
    }
    try {
        g_staticWorker = std::thread(WorkerMain);
        g_dynamicWorker = std::thread(DynamicWorkerMain);
    } catch (...) {
        StopUnlocked();
        return false;
    }
    LOS_LOGI("memory LOS started base=%p", reinterpret_cast<void *>(moduleBase));
    LOS_STDERR("memory LOS started base=%p", reinterpret_cast<void *>(moduleBase));
    return true;
}

void Stop() {
    std::lock_guard<std::mutex> lock(g_lifecycleMutex);
    StopUnlocked();
}

void SetEnabled(bool enabled) {
    if (!g_started.load(std::memory_order_acquire)) enabled = false;
    const bool wasEnabled = g_enabled.exchange(enabled, std::memory_order_acq_rel);
    if (wasEnabled == enabled) return;
    // Pausing consumers keeps the immutable scene. Re-enabling can use it
    // immediately instead of rebuilding millions of triangles on every toggle.
    if (!wasEnabled && enabled && !g_ready.load(std::memory_order_acquire)) {
        g_forceRefresh.store(true, std::memory_order_release);
    }
    {
        std::lock_guard<std::mutex> lock(g_statsMutex);
        g_stats.enabled = enabled;
    }
    g_wake.notify_all();
}

void RequestRefresh() {
    if (!g_started.load(std::memory_order_acquire)) return;
    g_forceRefresh.store(true, std::memory_order_release);
    g_wake.notify_all();
}

void UpdateObserverPosition(float x, float y, float z) {
    const Vec3 current{x, y, z};
    if (!IsFinite(current)) return;
    bool teleported = false;
    {
        std::lock_guard<std::mutex> lock(g_observerMutex);
        if (g_lastObserverValid) {
            const Vec3 delta = Sub(current, g_lastObserver);
            const float distanceSquared = delta.x * delta.x + delta.y * delta.y + delta.z * delta.z;
            teleported = std::isfinite(distanceSquared) &&
                         distanceSquared > kTeleportDistance * kTeleportDistance;
        }
        g_lastObserver = current;
        g_lastObserverValid = true;
    }
    if (teleported) {
        LOS_STDERR("observer teleport -> force refresh pos=(%.1f,%.1f,%.1f)", x, y, z);
        RequestRefresh();
    }
}

bool IsReady() {
    return g_started.load(std::memory_order_acquire) &&
           g_enabled.load(std::memory_order_acquire) &&
           g_ready.load(std::memory_order_acquire);
}

bool IsVisible(float fromX, float fromY, float fromZ,
               float toX, float toY, float toZ) {
    if (!IsReady()) return true;
    const Vec3 origin{fromX, fromY, fromZ};
    const Vec3 delta{toX - fromX, toY - fromY, toZ - fromZ};
    if (!IsFinite(origin) || !IsFinite(delta)) return true;
    const float lengthSquared = delta.x * delta.x + delta.y * delta.y + delta.z * delta.z;
    if (!std::isfinite(lengthSquared) || lengthSquared <= 1.0f) return true;
    const float length = std::sqrt(lengthSquared);
    const float farDistance = length - kRayEndpointEpsilon;
    if (farDistance <= kRayNearDistance) return true;

    RTCRay ray{};
    ray.org_x = fromX;
    ray.org_y = fromY;
    ray.org_z = fromZ;
    ray.dir_x = delta.x / length;
    ray.dir_y = delta.y / length;
    ray.dir_z = delta.z / length;
    ray.tnear = kRayNearDistance;
    ray.tfar = farDistance;
    ray.mask = 0xFFFFFFFFu;
    ray.flags = 0;
    RTCRayQueryContext context;
    rtcInitRayQueryContext(&context);
    RTCOccludedArguments arguments;
    rtcInitOccludedArguments(&arguments);
    arguments.context = &context;
    {
        std::shared_lock<std::shared_mutex> lock(g_sceneMutex);
        if (!g_staticScene || !g_ready.load(std::memory_order_acquire)) return true;
        rtcOccluded1(g_staticScene, &ray, &arguments);
        if (ray.tfar >= 0.0f && g_dynamicScene &&
            g_dynamicSourceScene == g_staticSourceScene &&
            g_dynamicReady.load(std::memory_order_acquire)) {
            rtcInitRayQueryContext(&context);
            rtcInitOccludedArguments(&arguments);
            arguments.context = &context;
            rtcOccluded1(g_dynamicScene, &ray, &arguments);
        }
    }
    g_queryCount.fetch_add(1, std::memory_order_relaxed);
    const bool blocked = ray.tfar < 0.0f;
    if (blocked) g_blockedCount.fetch_add(1, std::memory_order_relaxed);
    return !blocked;
}

bool GetFirstRayHit(float originX, float originY, float originZ,
                    float directionX, float directionY, float directionZ,
                    float maxDistance, float &hitDistance,
                    float &hitX, float &hitY, float &hitZ) {
    hitDistance = 0.0f;
    hitX = hitY = hitZ = 0.0f;
    if (!IsReady() || !std::isfinite(maxDistance) || maxDistance <= kRayNearDistance)
        return false;

    const Vec3 origin{originX, originY, originZ};
    Vec3 direction{directionX, directionY, directionZ};
    if (!IsFinite(origin) || !IsFinite(direction)) return false;
    const float lengthSquared = direction.x * direction.x +
        direction.y * direction.y + direction.z * direction.z;
    if (!std::isfinite(lengthSquared) || lengthSquared <= 0.0001f) return false;
    const float inverseLength = 1.0f / std::sqrt(lengthSquared);
    direction = Mul(direction, inverseLength);

    RTCRayHit rayHit{};
    rayHit.ray.org_x = origin.x;
    rayHit.ray.org_y = origin.y;
    rayHit.ray.org_z = origin.z;
    rayHit.ray.dir_x = direction.x;
    rayHit.ray.dir_y = direction.y;
    rayHit.ray.dir_z = direction.z;
    rayHit.ray.tnear = kRayNearDistance;
    rayHit.ray.tfar = maxDistance;
    rayHit.ray.mask = 0xFFFFFFFFu;
    rayHit.ray.flags = 0;
    rayHit.hit.geomID = RTC_INVALID_GEOMETRY_ID;
    rayHit.hit.primID = RTC_INVALID_GEOMETRY_ID;
    for (unsigned i = 0; i < RTC_MAX_INSTANCE_LEVEL_COUNT; ++i)
        rayHit.hit.instID[i] = RTC_INVALID_GEOMETRY_ID;

    RTCRayQueryContext context;
    rtcInitRayQueryContext(&context);
    RTCIntersectArguments arguments;
    rtcInitIntersectArguments(&arguments);
    arguments.context = &context;
    {
        std::shared_lock<std::shared_mutex> lock(g_sceneMutex);
        if (!g_staticScene || !g_ready.load(std::memory_order_acquire)) return false;
        rtcIntersect1(g_staticScene, &rayHit, &arguments);
        if (g_dynamicScene && g_dynamicSourceScene == g_staticSourceScene &&
            g_dynamicReady.load(std::memory_order_acquire)) {
            RTCRayHit dynamicHit = rayHit;
            dynamicHit.ray.tfar = maxDistance;
            dynamicHit.hit.geomID = RTC_INVALID_GEOMETRY_ID;
            dynamicHit.hit.primID = RTC_INVALID_GEOMETRY_ID;
            for (unsigned i = 0; i < RTC_MAX_INSTANCE_LEVEL_COUNT; ++i)
                dynamicHit.hit.instID[i] = RTC_INVALID_GEOMETRY_ID;
            rtcInitRayQueryContext(&context);
            rtcInitIntersectArguments(&arguments);
            arguments.context = &context;
            rtcIntersect1(g_dynamicScene, &dynamicHit, &arguments);
            if (dynamicHit.hit.geomID != RTC_INVALID_GEOMETRY_ID &&
                (rayHit.hit.geomID == RTC_INVALID_GEOMETRY_ID ||
                 dynamicHit.ray.tfar < rayHit.ray.tfar)) {
                rayHit = dynamicHit;
            }
        }
    }
    g_queryCount.fetch_add(1, std::memory_order_relaxed);
    if (rayHit.hit.geomID == RTC_INVALID_GEOMETRY_ID ||
        !std::isfinite(rayHit.ray.tfar) || rayHit.ray.tfar < 0.0f ||
        rayHit.ray.tfar > maxDistance) {
        return false;
    }

    hitDistance = rayHit.ray.tfar;
    hitX = origin.x + direction.x * hitDistance;
    hitY = origin.y + direction.y * hitDistance;
    hitZ = origin.z + direction.z * hitDistance;
    return true;
}

bool GetCrosshairHit(float originX, float originY, float originZ,
                     float directionX, float directionY, float directionZ,
                     float maxDistance, DebugHit &out) {
    out.hit = false;
    out.distance = 0.0f;
    out.point[0] = out.point[1] = out.point[2] = 0.0f;
    out.geometryId = 0;
    out.primitiveId = 0;
    out.geometryType = -1;
    out.totalTriangles = 0;
    out.triangles.clear();
    if (!IsReady() || !std::isfinite(maxDistance) || maxDistance <= kRayNearDistance)
        return false;

    const Vec3 origin{originX, originY, originZ};
    Vec3 direction{directionX, directionY, directionZ};
    if (!IsFinite(origin) || !IsFinite(direction)) return false;
    const float lengthSquared = direction.x * direction.x +
        direction.y * direction.y + direction.z * direction.z;
    if (!std::isfinite(lengthSquared) || lengthSquared <= 0.0001f) return false;
    const float inverseLength = 1.0f / std::sqrt(lengthSquared);
    direction = Mul(direction, inverseLength);

    RTCRayHit rayHit{};
    rayHit.ray.org_x = origin.x;
    rayHit.ray.org_y = origin.y;
    rayHit.ray.org_z = origin.z;
    rayHit.ray.dir_x = direction.x;
    rayHit.ray.dir_y = direction.y;
    rayHit.ray.dir_z = direction.z;
    rayHit.ray.tnear = kRayNearDistance;
    rayHit.ray.tfar = maxDistance;
    rayHit.ray.mask = 0xFFFFFFFFu;
    rayHit.ray.flags = 0;
    rayHit.hit.geomID = RTC_INVALID_GEOMETRY_ID;
    rayHit.hit.primID = RTC_INVALID_GEOMETRY_ID;
    for (unsigned i = 0; i < RTC_MAX_INSTANCE_LEVEL_COUNT; ++i)
        rayHit.hit.instID[i] = RTC_INVALID_GEOMETRY_ID;

    RTCRayQueryContext context;
    rtcInitRayQueryContext(&context);
    RTCIntersectArguments arguments;
    rtcInitIntersectArguments(&arguments);
    arguments.context = &context;
    std::shared_lock<std::shared_mutex> lock(g_sceneMutex);
    if (!g_staticScene || !g_ready.load(std::memory_order_acquire)) return false;
    rtcIntersect1(g_staticScene, &rayHit, &arguments);
    RTCScene hitScene = g_staticScene;
    const std::vector<GeometryMeta> *hitMeta = &g_staticGeometryMeta;
    if (g_dynamicScene && g_dynamicSourceScene == g_staticSourceScene &&
        g_dynamicReady.load(std::memory_order_acquire)) {
        RTCRayHit dynamicHit = rayHit;
        dynamicHit.ray.tfar = maxDistance;
        dynamicHit.hit.geomID = RTC_INVALID_GEOMETRY_ID;
        dynamicHit.hit.primID = RTC_INVALID_GEOMETRY_ID;
        for (unsigned i = 0; i < RTC_MAX_INSTANCE_LEVEL_COUNT; ++i)
            dynamicHit.hit.instID[i] = RTC_INVALID_GEOMETRY_ID;
        rtcInitRayQueryContext(&context);
        rtcInitIntersectArguments(&arguments);
        arguments.context = &context;
        rtcIntersect1(g_dynamicScene, &dynamicHit, &arguments);
        if (dynamicHit.hit.geomID != RTC_INVALID_GEOMETRY_ID &&
            (rayHit.hit.geomID == RTC_INVALID_GEOMETRY_ID ||
             dynamicHit.ray.tfar < rayHit.ray.tfar)) {
            rayHit = dynamicHit;
            hitScene = g_dynamicScene;
            hitMeta = &g_dynamicGeometryMeta;
        }
    }
    if (rayHit.hit.geomID == RTC_INVALID_GEOMETRY_ID ||
        rayHit.hit.geomID >= hitMeta->size()) return false;

    const GeometryMeta meta = (*hitMeta)[rayHit.hit.geomID];
    if (!meta.vertexCount || !meta.triangleCount ||
        rayHit.hit.primID >= meta.triangleCount) return false;
    RTCGeometry geometry = rtcGetGeometry(hitScene, rayHit.hit.geomID);
    if (!geometry) return false;
    const auto *vertices = static_cast<const float *>(rtcGetGeometryBufferData(
        geometry, RTC_BUFFER_TYPE_VERTEX, 0));
    const auto *indices = static_cast<const uint32_t *>(rtcGetGeometryBufferData(
        geometry, RTC_BUFFER_TYPE_INDEX, 0));
    if (!vertices || !indices) return false;

    constexpr uint32_t kTriangleBudget = 96;
    const uint32_t copyCount = std::min(meta.triangleCount, kTriangleBudget);
    uint32_t firstPrimitive = 0;
    if (meta.triangleCount > copyCount) {
        const uint32_t half = copyCount / 2;
        firstPrimitive = rayHit.hit.primID > half ? rayHit.hit.primID - half : 0;
        if (firstPrimitive + copyCount > meta.triangleCount)
            firstPrimitive = meta.triangleCount - copyCount;
    }
    out.triangles.reserve(copyCount);
    for (uint32_t offset = 0; offset < copyCount; ++offset) {
        const uint32_t primitive = firstPrimitive + offset;
        const uint32_t i0 = indices[primitive * 3u];
        const uint32_t i1 = indices[primitive * 3u + 1u];
        const uint32_t i2 = indices[primitive * 3u + 2u];
        if (i0 >= meta.vertexCount || i1 >= meta.vertexCount || i2 >= meta.vertexCount)
            continue;
        DebugTriangle triangle{};
        const uint32_t source[3] = {i0, i1, i2};
        for (uint32_t vertex = 0; vertex < 3; ++vertex) {
            triangle.xyz[vertex * 3u] = vertices[source[vertex] * 3u];
            triangle.xyz[vertex * 3u + 1u] = vertices[source[vertex] * 3u + 1u];
            triangle.xyz[vertex * 3u + 2u] = vertices[source[vertex] * 3u + 2u];
        }
        out.triangles.push_back(triangle);
    }
    if (out.triangles.empty()) return false;

    out.hit = true;
    out.distance = rayHit.ray.tfar;
    out.point[0] = origin.x + direction.x * out.distance;
    out.point[1] = origin.y + direction.y * out.distance;
    out.point[2] = origin.z + direction.z * out.distance;
    out.geometryId = rayHit.hit.geomID;
    out.primitiveId = rayHit.hit.primID;
    out.geometryType = meta.geometryType;
    out.totalTriangles = meta.triangleCount;
    return true;
}

Stats GetStats() {
    std::lock_guard<std::mutex> lock(g_statsMutex);
    Stats result = g_stats;
    result.started = g_started.load(std::memory_order_acquire);
    result.enabled = g_enabled.load(std::memory_order_acquire);
    result.ready = g_ready.load(std::memory_order_acquire);
    result.queryCount = g_queryCount.load(std::memory_order_relaxed);
    result.blockedCount = g_blockedCount.load(std::memory_order_relaxed);
    result.buildStage = g_buildStage.load(std::memory_order_relaxed);
    result.processedActorCount = g_processedActors.load(std::memory_order_relaxed);
    return result;
}

} // namespace PhysXLos
