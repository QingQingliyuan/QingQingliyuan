#include "dfm_esp_runtime.h"

#include "Offsets.h"
#include "config.h"
#include "draw.h"
#include "emu/emu_log.h"
#include "world_locator.h"

#include <algorithm>
#include <atomic>
#include <cfloat>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <mutex>
#include <thread>

namespace DFMEspRuntime
{
    template <>
    void RequireActorRecordAbi<sizeof(ActorRecord)>()
    {
    }

    // v28: 后台快照线程用的带名称池/代数校验的名称解析入口。
    std::string NameByIndexForPool(uintptr_t namePool, int index, uint64_t actorGeneration);
}

namespace
{
    constexpr uintptr_t kMinPointer = 0x10000;
    constexpr uintptr_t kMaxPointer = 0x10000000000ULL;

    constexpr uintptr_t kEngineWorldOwner = 0x910;
    constexpr uintptr_t kWorldFromOwner = 0x70;
    constexpr uintptr_t kCameraPov = 0x37D0;
    constexpr int kHudControllerMapMaxCount = 5000;
    constexpr uintptr_t kMinHudController = 0x100000;
    constexpr const char *kMiniMapName = "WBP_MiniMap_Mobile_C";
    constexpr const char *kBigMapKeyword = "DFBigMap";

    // unpacked.so 0x5C8A68 表
    const char *const kMapViewNames[] = {
        "WBP_Map_Main",
        "BigMapHUDView",
        "DFBigMapHUDView",
        "SOLBigMapHUDView_Main",
        "RaidBigMapHUDView_Main",
        "BreakthroughBigMapHUDView",
        "SeamlessEntryBigMapHudView",
    };
    // unpacked.so 0x5C8A38 表
    const char *const kReflectionNames[] = {
        "Function",
        "Class",
        "Struct",
        "Enum",
        "Package",
        "Property",
    };
    const char *const kBigMapControllerNames[] = {
        "DFMapHUDController",
        "DFBigMap",
    };
    constexpr float kContainerCategory = 10.0f;
    constexpr float kComputerCategory = 30.0f;

    // v14：人物路径的默认类名过滤。日志里 1114 个类绝大多数是场景/系统
    // Actor（PlayerStart / DFMWorldSettings / LevelBounds / Volume /
    // AcousticPortal / POIResident / BigPhysicsProxy / BigMeshGroup /
    // Terrain / TeamStart / Collision / CutScene / WeaponModular ...）。
    // 这些不再进人物绘制；掉落物仍走独立的 loot 判定。
    constexpr const char *kNoiseClassKeywords[] = {
        "PlayerStart",
        "WorldSettings",
        "LevelBounds",
        "Volume",
        "AcousticPortal",
        "SpatialAudio",
        "OpenWorldBuiltActor",
        "POIResident",
        "BigPhysicsProxy",
        "BigMeshGroup",
        "Terrain",
        "TeamStart",
        "Collision",
        "CutScene",
        "WeaponModular",
        "PhysicsBullet",
        "IKEndEffector",
        "SplinePath",
        "HelicopterMovePath",
        "SOLTrain",
        "DefaultCards",
        "StaticMeshActor",
        "NavMesh",
        "Landscape",
        "Fog",
        "PostProcess",
        "Decal",
        "Sky",
        "Light",
        "Camera",
        "Trigger",
        "BlockingVolume",
        "ContainerVolume",
        "DesReplicationActor",
        "EmptyHand",
    };

    bool IsCharacterClassName(const std::string &name)
    {
        return name.find("Character") != std::string::npos ||
               name.find("Pawn") != std::string::npos ||
               name.find("PlayerController") != std::string::npos;
    }

    bool IsNoiseClassName(const std::string &name)
    {
        for (const char *keyword : kNoiseClassKeywords)
        {
            if (name.find(keyword) != std::string::npos)
                return true;
        }
        return false;
    }
    constexpr std::chrono::milliseconds kActorRefreshInterval(900);
    // worker 在途时继续显示上一版；超过这个上限不再暴露旧指针。
    constexpr std::chrono::milliseconds kActorSnapshotMaxAge(5000);
    constexpr std::size_t kMaxScannedActorPointers = 200000;
    constexpr std::size_t kMaxCachedActorRecords = 65536;

    struct ActorCache
    {
        uintptr_t world = 0;
        uintptr_t namePool = 0;
        pid_t pid = 0;
        std::chrono::steady_clock::time_point builtAt{};
        std::chrono::steady_clock::time_point nextRefresh{};
        std::vector<DFMEspRuntime::ActorRecord> actors;
    };

    struct ActorRefreshResult
    {
        bool ready = false;
        uint64_t generation = 0;
        uintptr_t world = 0;
        uintptr_t namePool = 0;
        pid_t pid = 0;
        std::chrono::steady_clock::time_point builtAt{};
        std::vector<DFMEspRuntime::ActorRecord> actors;
        std::string status;
    };

    // 锁只保护前台快照的换入/发布和代数；任何驱动读取都在锁外。前台
    // vector 只由渲染线程改写，后台 worker 只接触自己的局部快照。
    ActorCache g_actorCache;
    std::mutex g_actorSnapshotMutex;
    ActorRefreshResult g_pendingActorSnapshot;
    bool g_actorRefreshInFlight = false;
    uintptr_t g_inflightActorWorld = 0;
    uintptr_t g_inflightActorNamePool = 0;
    pid_t g_inflightActorPid = 0;
    uintptr_t g_desiredActorNamePool = 0;
    pid_t g_desiredActorPid = 0;
    std::atomic<uint64_t> g_actorGeneration{0};
    std::atomic<uint64_t> g_nameCacheGeneration{0};
    std::mutex g_nameCacheMutex;
    std::unordered_map<int, std::string> g_nameCache;
    int g_frameNumber = -1;
    bool g_frameValid = false;
    DFMEspRuntime::FrameContext g_frame;
    int g_bigMapFrameNumber = -1;
    bool g_bigMapValid = false;
    DFMEspRuntime::BigMapInfo g_bigMapInfo;
    char g_runtimeStatus[128] = "尚未建立Frame";
    float g_fov_scale = 1.0f;
    char g_projectionDiag[160] = "未构建投影";
    struct ProjectionDiagData
    {
        bool valid = false;
        bool dirty = false;
        float fov = 0.0f;
        float aspect = 0.0f;
        float tanX = 0.0f;
        float tanY = 0.0f;
        float focalX = 0.0f;
        float focalY = 0.0f;
        float scale = 1.0f;
    } g_projectionDiagData;
    std::mutex g_hudProbeMutex;
    DFMEspRuntime::HudButtonProbeStatus g_hudProbeStatus;
    int g_hudProbeLastFrame = -100;


    void SetRuntimeStatus(const char *status)
    {
        std::snprintf(
            g_runtimeStatus,
            sizeof(g_runtimeStatus),
            "%s",
            status ? status : "unknown");
    }

    void ClearNameCache()
    {
        g_nameCacheGeneration.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(g_nameCacheMutex);
        g_nameCache.clear();
    }

    static_assert(
        sizeof(DFMEspRuntime::BigMapInfo) == 24,
        "BigMapInfo must match unpacked.so");

    void AddSizedText(
        ImDrawList *draw,
        const ImVec2 &position,
        ImU32 color,
        const char *text,
        float fontSize)
    {
        if (fontSize > 0.0f)
        {
            draw->AddText(
                ImGui::GetFont(),
                fontSize,
                position,
                color,
                text);
            return;
        }
        draw->AddText(position, color, text);
    }

    ImVec2 MeasureText(
        const char *text,
        float fontSize)
    {
        if (fontSize > 0.0f)
        {
            return ImGui::GetFont()->CalcTextSizeA(
                fontSize,
                FLT_MAX,
                0.0f,
                text);
        }
        return ImGui::CalcTextSize(text);
    }

    bool IsObject(uintptr_t value)
    {
        return value > 0x10000000 &&
               value < kMaxPointer &&
               (value & 0x3) == 0;
    }

    bool IsValidView(const MinimalViewInfo &view)
    {
        return DFMEspRuntime::IsWorldVector(view.Location) &&
               std::isfinite(view.Rotation.Pitch) &&
               std::isfinite(view.Rotation.Yaw) &&
               std::isfinite(view.Rotation.Roll) &&
               std::isfinite(view.FOV) &&
               view.FOV > 1.0f &&
               view.FOV < 180.0f;
    }

    bool BuildProjection(
        const MinimalViewInfo &view,
        DFMEspRuntime::Projection &projection)
    {
        if (!IsValidView(view) || abs_ScreenX <= 0 || abs_ScreenY <= 0)
            return false;

        FMatrix matrix = RotatorToMatrix(view.Rotation);
        projection.camera = view.Location;
        projection.forward =
            Vector3(matrix.M[0][0], matrix.M[0][1], matrix.M[0][2]);
        projection.right =
            Vector3(matrix.M[1][0], matrix.M[1][1], matrix.M[1][2]);
        projection.up =
            Vector3(matrix.M[2][0], matrix.M[2][1], matrix.M[2][2]);
        projection.centerX = abs_ScreenX * 0.5f;
        projection.centerY = abs_ScreenY * 0.5f;

        // BlackSnow/LightSnow 的 RenderCameraReader 使用完整的
        // view-matrix + projection-matrix 链；这里保持同样的几何定义：
        //   FOV 是水平视场角，aspect = width / height，
        //   tanHalfX = tan(FOV/2)，tanHalfY = tanHalfX / aspect。
        // 旧实现把 16:9 当成硬参考做二次缩放，非 16:9 手机（20:9/21:9）
        // 会把 x/y 焦距同时拉偏，导致方框和骨骼整体偏移。
        const float aspect =
            static_cast<float>(abs_ScreenX) / static_cast<float>(abs_ScreenY);
        const float tanHalfX =
            std::tan(view.FOV * static_cast<float>(M_PI) / 360.0f);
        const float tanHalfXView = tanHalfX;
        const float tanHalfYView =
            aspect > 1e-6f ? tanHalfX / aspect : tanHalfX;
        if (!std::isfinite(aspect) ||
            !std::isfinite(tanHalfX) ||
            !std::isfinite(tanHalfXView) ||
            !std::isfinite(tanHalfYView) ||
            std::fabs(tanHalfX) <= 1e-6f ||
            std::fabs(tanHalfXView) <= 1e-6f ||
            std::fabs(tanHalfYView) <= 1e-6f)
        {
            return false;
        }

        const float scale = std::clamp(g_fov_scale, 0.50f, 2.00f);
        projection.focalX = (projection.centerX / tanHalfXView) * scale;
        projection.focalY = (projection.centerY / tanHalfYView) * scale;
        projection.focal = projection.focalX;
        if (!std::isfinite(projection.focalX) ||
            !std::isfinite(projection.focalY))
        {
            return false;
        }

        g_projectionDiagData.valid = true;
        g_projectionDiagData.dirty = true;
        g_projectionDiagData.fov = view.FOV;
        g_projectionDiagData.aspect = aspect;
        g_projectionDiagData.tanX = tanHalfXView;
        g_projectionDiagData.tanY = tanHalfYView;
        g_projectionDiagData.focalX = projection.focalX;
        g_projectionDiagData.focalY = projection.focalY;
        g_projectionDiagData.scale = scale;

        return true;
    }

    void ReportFrameFailure(const char *step, const char *detail)
    {
        char message[192]{};
        std::snprintf(message, sizeof(message), "Frame失败: %s%s%s",
                      step,
                      (detail != nullptr && *detail != '\0') ? " " : "",
                      (detail != nullptr) ? detail : "");
        SetRuntimeStatus(message);
        static long long lastSecond = -1;
        const long long now = static_cast<long long>(std::time(nullptr));
        if (now != lastSecond)
        {
            lastSecond = now;
            EMU_LOGW("%s", message);
        }
    }

    // ===== v9: 本赛季 Pawn / 相机偏移候选 =====
    // SDK_Classes.hpp 已确认 APlayerController::AcknowledgedPawn = 0x3F0；
    // AController::Pawn(0x3A0) 在历史赛季可用，保留为候选。
    constexpr uint32_t kPawnOffsets[] = {0x3F0, 0x3A0, 0x398, 0x3A8, 0x3B0};
    // SDK 确认 PlayerCameraManager = 0x408；0x400(MyHUD)/0x410/0x418 仅作兜底。
    constexpr uint32_t kCameraMgrOffsets[] = {0x408, 0x400, 0x410, 0x418};

    uintptr_t ReadPawnCandidate(uintptr_t controller, uint32_t *usedOffset)
    {
        if (!IsObject(controller))
            return 0;
        for (uint32_t offset : kPawnOffsets)
        {
            const uintptr_t pawn = driver->read<uintptr_t>(controller + offset);
            if (!IsObject(pawn))
                continue;
            // 排除落在 PlayerState / Component 上的伪指针：ClassPrivate 必须可读。
            const uintptr_t classPrivate =
                driver->read<uintptr_t>(pawn + Offset::UObject::ClassPrivate);
            if (!DFMEspRuntime::IsPointer(classPrivate))
                continue;
            if (usedOffset != nullptr)
                *usedOffset = offset;
            return pawn;
        }
        return 0;
    }

    uintptr_t ReadCameraCandidate(uintptr_t controller, uint32_t *usedOffset)
    {
        if (!IsObject(controller))
            return 0;
        for (uint32_t offset : kCameraMgrOffsets)
        {
            const uintptr_t camera = driver->read<uintptr_t>(controller + offset);
            if (!DFMEspRuntime::IsPointer(camera))
                continue;
            if (usedOffset != nullptr)
                *usedOffset = offset;
            return camera;
        }
        return 0;
    }

    // Actor 世界坐标：RootComponent(0x180) -> ComponentToWorld(0x210).Translation(0x10)，
    // 失败再退 CapsuleComponent(0x3E0) 与 Actor 自身（同一 FTransform 布局）。
    bool ReadActorLocation(uintptr_t actor, Vector3 &out)
    {
        const uintptr_t root =
            driver->read<uintptr_t>(actor + Offset::Actor::RootComponent);
        if (DFMEspRuntime::IsPointer(root))
        {
            Vector3 location{};
            if (driver->read(root + Offset::Component::Position2,
                             &location, sizeof(location)) &&
                DFMEspRuntime::IsWorldVector(location))
            {
                out = location;
                return true;
            }
        }
        const uintptr_t capsule =
            driver->read<uintptr_t>(actor + Offset::Character::CapsuleComponent);
        if (DFMEspRuntime::IsPointer(capsule))
        {
            Vector3 location{};
            if (driver->read(capsule + Offset::Component::Position2,
                             &location, sizeof(location)) &&
                DFMEspRuntime::IsWorldVector(location))
            {
                out = location;
                return true;
            }
        }
        return false;
    }

    float NormalizeAngle180(float angle)
    {
        if (!std::isfinite(angle))
            return angle;
        angle = std::fmod(angle, 360.0f);
        if (angle > 180.0f)
            angle -= 360.0f;
        else if (angle < -180.0f)
            angle += 360.0f;
        return angle;
    }

    float AngleDeltaDeg(float a, float b)
    {
        float delta = std::fabs(NormalizeAngle180(a) - NormalizeAngle180(b));
        if (delta > 180.0f)
            delta = 360.0f - delta;
        return delta;
    }

    bool TryReadControlRotation(uintptr_t controller, FRotator &out)
    {
        if (!DFMEspRuntime::IsPointer(controller))
            return false;
        static constexpr uint32_t kControlOffsets[] = {
            Offset::Controller::ControlRotation, 0x3E0, 0x3D0, 0x3E8};
        for (uint32_t offset : kControlOffsets)
        {
            FRotator probe{};
            if (!driver->read(controller + offset, &probe, sizeof(probe)))
                continue;
            if (!std::isfinite(probe.Pitch) ||
                !std::isfinite(probe.Yaw) ||
                !std::isfinite(probe.Roll))
                continue;
            if (std::fabs(probe.Pitch) > 720.0f ||
                std::fabs(probe.Yaw) > 720.0f ||
                std::fabs(probe.Roll) > 720.0f)
                continue;
            // UE ControlRotation 按 [0, 360) 存储：向下俯视时 Pitch 为 271°~359.9°。
            // 必须先归一化到 [-180, 180] 再做范围校验，避免 Pitch<0 时跳过 0x3D8。
            const float pitch = NormalizeAngle180(probe.Pitch);
            const float yaw = NormalizeAngle180(probe.Yaw);
            const float roll = NormalizeAngle180(probe.Roll);
            if (std::fabs(pitch) > 89.9f || std::fabs(roll) > 90.0f)
                continue;
            if (pitch == 0.0f && yaw == 0.0f)
                continue;
            // 0x3E0 位于 0x3D8(ControlRotation).Roll 上且后接 0；
            // 禁止非主偏移把残余 Roll 当成 (Pitch≈0, Yaw=0) 的有效瞄准角。
            if (offset != Offset::Controller::ControlRotation &&
                std::fabs(yaw) < 0.01f &&
                std::fabs(pitch) < 5.0f)
                continue;
            out.Pitch = pitch;
            out.Yaw = yaw;
            out.Roll = roll;
            return true;
        }
        return false;
    }

    // 相机 POV 全部失效时，用本地 Pawn 合成视角：
    //   位置 = Pawn 世界坐标 + 眼高
    //   旋转 = ControlRotation 候选 → Pawn ViewYaw/ViewPitch
    //   FOV  = 90
    bool BuildSyntheticView(uintptr_t pawn,
                            uintptr_t controller,
                            MinimalViewInfo &view,
                            const char **rotationSource)
    {
        Vector3 location{};
        if (!ReadActorLocation(pawn, location))
            return false;

        float eyeHeight = driver->read<float>(pawn + Offset::Pawn::BaseEyeHeight);
        if (!(eyeHeight > 1.0f && eyeHeight < 300.0f))
        {
            const uintptr_t capsule =
                driver->read<uintptr_t>(
                    pawn + Offset::Character::CapsuleComponent);
            eyeHeight = DFMEspRuntime::IsPointer(capsule)
                ? driver->read<float>(capsule + Offset::CapsuleComp::HalfHeight)
                : 0.0f;
            if (!(eyeHeight > 1.0f && eyeHeight < 300.0f))
                eyeHeight = 64.0f;
        }

        FRotator rotation{};
        const char *source = "none";
        bool haveRotation = false;
        // v23 P2: ControlRotation 帧间一致性。
        // 真机日志：0x3D8 会间歇性读到垃圾（yaw 在 214.8 / 98.2 / 0 之间乱跳），
        // yaw=0 的合成视角会把所有实体投到屏幕正前方 —— 这就是
        // 「方框全挤在中间 / 一个都画不出来」的直接原因。
        // 判据：单帧 yaw 跳 >60° 而 pitch 几乎没变 → 判垃圾，跳过该候选；
        //       连续两帧都是同一个新 yaw（真的甩视角）才接受。
        static FRotator s_lastCtrl{};
        static bool s_hasLastCtrl = false;
        static uintptr_t s_lastCtrlController = 0;
        static float s_pendingYaw = 0.0f;
        static int s_pendingCount = 0;
        if (s_lastCtrlController != controller)
        {
            s_hasLastCtrl = false;
            s_lastCtrlController = controller;
            s_pendingCount = 0;
        }
        FRotator probe{};
        if (TryReadControlRotation(controller, probe))
        {
            bool accepted = true;
            if (s_hasLastCtrl)
            {
                const float dYaw = AngleDeltaDeg(probe.Yaw, s_lastCtrl.Yaw);
                const float dPitch = AngleDeltaDeg(probe.Pitch, s_lastCtrl.Pitch);
                if (dYaw > 60.0f && dPitch < 30.0f)
                {
                    // 只跳 yaw 不跳 pitch：单帧垃圾，要求连续两帧同值。
                    if (s_pendingCount > 0 &&
                        AngleDeltaDeg(probe.Yaw, s_pendingYaw) < 10.0f)
                    {
                        ++s_pendingCount;
                    }
                    else
                    {
                        s_pendingYaw = probe.Yaw;
                        s_pendingCount = 1;
                    }
                    if (s_pendingCount < 2)
                        accepted = false;
                }
            }
            if (accepted)
            {
                s_pendingCount = 0;
                rotation = probe;
                source = "ctrl";
                haveRotation = true;
            }
        }
        if (haveRotation)
        {
            s_lastCtrl = rotation;
            s_hasLastCtrl = true;
        }
        if (!haveRotation)
        {
            const float rawYaw =
                driver->read<float>(pawn + Offset::Actor::ViewYaw);
            const float rawPitch =
                driver->read<float>(pawn + Offset::Actor::ViewPitch);
            if (std::isfinite(rawYaw) && std::isfinite(rawPitch) &&
                std::fabs(rawYaw) <= 720.0f && std::fabs(rawPitch) <= 720.0f)
            {
                const float yaw = NormalizeAngle180(rawYaw);
                const float pitch = NormalizeAngle180(rawPitch);
                if (std::fabs(pitch) <= 89.9f &&
                    !(yaw == 0.0f && pitch == 0.0f))
                {
                    rotation.Pitch = pitch;
                    rotation.Yaw = yaw;
                    rotation.Roll = 0.0f;
                    source = "view";
                    haveRotation = true;
                    s_lastCtrl = rotation;
                    s_hasLastCtrl = true;
                }
            }
        }
        // v23: 全部候选都失败时沿用上一帧的有效旋转，绝不拿 yaw=0 去投影。
        // yaw=0 表示朝 +X 轴，屏幕上所有实体都会塌到正前方。
        if (!haveRotation && s_hasLastCtrl)
        {
            rotation = s_lastCtrl;
            source = "hold";
            haveRotation = true;
        }

        view.Location = Vector3(location.x, location.y, location.z + eyeHeight);
        view.Rotation = rotation;
        view.FOV = 90.0f;
        if (rotationSource != nullptr)
            *rotationSource = source;
        return IsValidView(view);
    }

    // 相机 POV 两套候选：旧赛季直读 vs CameraCachePrivate(0x2D60)+POV(0x10)。
    // 本赛季 SDK 没有解出 CameraCache 偏移，哪套能读出合法视角就用哪套。
    struct CameraCandidate
    {
        uintptr_t location;
        uintptr_t rotation;
        uintptr_t fov;
        const char *name;
    };

    bool ReadCameraPov(uintptr_t cameraManager,
                       const Vector3 &anchor,
                       bool hasAnchor,
                       MinimalViewInfo &view,
                       const char **source)
    {
        static const CameraCandidate kCandidates[] = {
            {0x37C0, 0x37D0, 0x37DC, "direct(0x37C0)"},
            {0x2D70, 0x2D80, 0x2D8C, "cache(0x2D60)"},
        };
        for (const CameraCandidate &candidate : kCandidates)
        {
            MinimalViewInfo probe{};
            bool ok = driver->read(cameraManager + candidate.location,
                                   &probe.Location, sizeof(probe.Location));
            ok = ok && driver->read(cameraManager + candidate.rotation,
                                    &probe.Rotation, sizeof(probe.Rotation));
            ok = ok && driver->read(cameraManager + candidate.fov,
                                    &probe.FOV, sizeof(probe.FOV));
            if (!ok || !IsValidView(probe))
                continue;
            // v10：候选必须贴近本地 Pawn，否则就是命中了垃圾字段。
            if (hasAnchor)
            {
                const float dx = probe.Location.x - anchor.x;
                const float dy = probe.Location.y - anchor.y;
                const float dz = probe.Location.z - anchor.z;
                if (dx * dx + dy * dy + dz * dz > 4000.0f * 4000.0f)
                    continue;
            }
            view = probe;
            if (source != nullptr)
                *source = candidate.name;
            return true;
        }
        return false;
    }

    // ===== v10: PlayerCameraManager POV 扫描 =====
    // 本赛季 SDK 未解出 CameraCachePrivate。按「POV.Location 必须贴近本地 Pawn」
    // 的强约束在 0x370..0x4380 内分帧扫描，命中后缓存偏移。
    std::atomic<uint32_t> g_povScanCursor(0x370);
    std::atomic<uint32_t> g_povFoundOffset(0);
    std::atomic<uintptr_t> g_povFoundCamera(0);

    bool ParsePovFromBuffer(const uint8_t *raw, MinimalViewInfo &view)
    {
        Vector3 location{};
        FRotator rotation{};
        float fov = 0.0f;
        std::memcpy(&location, raw, sizeof(location));
        std::memcpy(&rotation, raw + 0x10, sizeof(rotation));
        std::memcpy(&fov, raw + 0x1C, sizeof(fov));
        if (!DFMEspRuntime::IsWorldVector(location))
            return false;
        if (!std::isfinite(rotation.Pitch) ||
            !std::isfinite(rotation.Yaw) ||
            !std::isfinite(rotation.Roll))
            return false;
        if (std::fabs(rotation.Pitch) > 720.0f ||
            std::fabs(rotation.Yaw) > 720.0f ||
            std::fabs(rotation.Roll) > 720.0f)
            return false;
        rotation.Pitch = NormalizeAngle180(rotation.Pitch);
        rotation.Yaw = NormalizeAngle180(rotation.Yaw);
        rotation.Roll = NormalizeAngle180(rotation.Roll);
        if (std::fabs(rotation.Pitch) > 89.9f ||
            std::fabs(rotation.Roll) > 90.0f)
            return false;
        if (!(fov > 20.0f && fov < 140.0f))
            return false;
        view.Location = location;
        view.Rotation = rotation;
        view.FOV = fov;
        return true;
    }

    bool ReadPovAt(uintptr_t cameraManager, uint32_t offset,
                   MinimalViewInfo &view)
    {
        uint8_t raw[0x20]{};
        if (!driver->read(cameraManager + offset, raw, sizeof(raw)))
            return false;
        return ParsePovFromBuffer(raw, view);
    }

    bool TryCachedCameraPov(uintptr_t cameraManager,
                            const Vector3 &anchor,
                            bool hasAnchor,
                            MinimalViewInfo &view)
    {
        const uint32_t cachedOffset = g_povFoundOffset.load();
        if (cachedOffset == 0 ||
            g_povFoundCamera.load() != cameraManager)
            return false;
        MinimalViewInfo probe{};
        if (!ReadPovAt(cameraManager, cachedOffset, probe))
            return false;
        if (hasAnchor)
        {
            const float dx = probe.Location.x - anchor.x;
            const float dy = probe.Location.y - anchor.y;
            const float dz = probe.Location.z - anchor.z;
            if (dx * dx + dy * dy + dz * dz > 4000.0f * 4000.0f)
            {
                g_povFoundOffset.store(0);
                g_povFoundCamera.store(0);
                return false;
            }
        }
        view = probe;
        return true;
    }

    bool ScanCameraPov(uintptr_t cameraManager,
                       const Vector3 &anchor,
                       MinimalViewInfo &view,
                       uint32_t &foundOffset)
    {
        uint32_t cursor = g_povScanCursor.load();
        if (cursor < 0x370 || cursor >= 0x4380)
            cursor = 0x370;
        constexpr uint32_t kStep = 8;
        constexpr uint32_t kBudget = 128; // 每帧最多 128 个候选
        constexpr uint32_t kEndLimit = 0x4380;
        const uint32_t remaining = (cursor + 0x20 <= kEndLimit)
                                       ? ((kEndLimit - 0x20 - cursor) / kStep + 1)
                                       : 0;
        const uint32_t count = (remaining < kBudget) ? remaining : kBudget;
        if (count == 0)
        {
            g_povScanCursor.store(0x370);
            return false;
        }
        // v29/v30: 一次批量读整个候选窗口（最多 1056 字节），将 384 次/帧驱动读降至 1 次/帧；
        // 若批量读因跨入未映射页尾失败，回退单点读避免整批 128 个偏移漏扫。
        uint8_t chunk[kBudget * kStep + 0x20]{};
        const uint32_t readBytes = (count - 1) * kStep + 0x20;
        const bool batchOk = driver->read(cameraManager + cursor, chunk, readBytes);
        for (uint32_t i = 0; i < count; ++i)
        {
            const uint32_t rel = i * kStep;
            MinimalViewInfo probe{};
            const bool parsed = batchOk
                                    ? ParsePovFromBuffer(chunk + rel, probe)
                                    : ReadPovAt(cameraManager, cursor + rel, probe);
            if (parsed)
            {
                const float dx = probe.Location.x - anchor.x;
                const float dy = probe.Location.y - anchor.y;
                const float dz = probe.Location.z - anchor.z;
                if (dx * dx + dy * dy + dz * dz <= 2500.0f * 2500.0f)
                {
                    view = probe;
                    foundOffset = cursor + rel;
                    g_povFoundOffset.store(foundOffset);
                    g_povFoundCamera.store(cameraManager);
                    g_povScanCursor.store(0x370);
                    return true;
                }
            }
        }
        cursor += count * kStep;
        // v30: 下次 cursor + 0x20 > kEndLimit 时立即回绕，避免多浪费一帧空转。
        g_povScanCursor.store(cursor + 0x20 > kEndLimit ? 0x370 : cursor);
        return false;
    }

    // 本赛季 UWorld::OwningGameInstance 的偏移在个别账号/构建上会漂移，
    // 0x190 读出来可能是 4 字节对齐的伪指针（例如 0x...DFC）。
    // 这里按候选偏移逐个验证到 LocalPlayer -> PlayerController -> Camera，
    // 只要有一条链能读出合法 POV 就采用。
    bool TryResolveGameInstance(uintptr_t world,
                                DFMEspRuntime::FrameContext &frame,
                                char *detail,
                                size_t detailSize)
    {
        static const uint32_t kGameInstanceOffsets[] = {
            0x190, 0x188, 0x198, 0x1A0, 0x1A8, 0x1B0,
            0x1B8, 0x1C0, 0x180, 0x178, 0x1D0, 0x1E0};
        static const uint32_t kLocalPlayerControllerOffsets[] = {
            0x30, 0x38, 0x28, 0x40};
        static const uint32_t kLocalPlayersOffsets[] = {
            0x38, 0x40, 0x30, 0x48, 0x50};

        int pointerCandidates = 0;
        for (uint32_t giOffset : kGameInstanceOffsets)
        {
            const uintptr_t gameInstance =
                driver->read<uintptr_t>(world + giOffset);
            if (!DFMEspRuntime::IsPointer(gameInstance))
                continue;
            ++pointerCandidates;

            for (uint32_t playersOffset : kLocalPlayersOffsets)
            {
                const uintptr_t localPlayers =
                    driver->read<uintptr_t>(gameInstance + playersOffset);
                if (!DFMEspRuntime::IsPointer(localPlayers))
                    continue;
                const uintptr_t localPlayer =
                    driver->read<uintptr_t>(localPlayers);
                if (!DFMEspRuntime::IsPointer(localPlayer))
                    continue;

                for (uint32_t pcOffset : kLocalPlayerControllerOffsets)
                {
                    const uintptr_t controller =
                        driver->read<uintptr_t>(localPlayer + pcOffset);
                    if (!IsObject(controller))
                        continue;
                    uint32_t pawnOffset = 0;
                    uint32_t cameraOffset = 0;
                    const uintptr_t pawn =
                        ReadPawnCandidate(controller, &pawnOffset);
                    const uintptr_t camera =
                        ReadCameraCandidate(controller, &cameraOffset);
                    if (!IsObject(pawn))
                        continue;

                    frame.controller = controller;
                    frame.pawn = pawn;
                    frame.cameraManager = camera;
                    std::snprintf(
                        detail, detailSize,
                        "giOff=0x%X gi=0x%llX playersOff=0x%X lpOff=0x%X "
                        "lp=0x%llX pc=0x%llX pawn=0x%llX pawnOff=0x%X "
                        "cam=0x%llX camOff=0x%X",
                        giOffset,
                        static_cast<unsigned long long>(gameInstance),
                        playersOffset,
                        pcOffset,
                        static_cast<unsigned long long>(localPlayer),
                        static_cast<unsigned long long>(controller),
                        static_cast<unsigned long long>(pawn),
                        pawnOffset,
                        static_cast<unsigned long long>(camera),
                        cameraOffset);
                    return true;
                }
            }
        }

        std::snprintf(
            detail, detailSize,
            "world=0x%llX giCandidates=%d | 190=0x%llX 198=0x%llX "
            "1A0=0x%llX 1A8=0x%llX 1B0=0x%llX",
            static_cast<unsigned long long>(world),
            pointerCandidates,
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x190)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x198)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x1A0)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x1A8)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x1B0)));
        return false;
    }

    // 兜底：PlayerController 本身也是 ULevel 里的 Actor。
    // 直接从已缓存的 Actor 列表里找 Controller，再验证 Pawn + Camera。
    bool TryResolveFromActors(uintptr_t world,
                              DFMEspRuntime::FrameContext &frame,
                              char *detail,
                              size_t detailSize)
    {
        const std::vector<DFMEspRuntime::ActorRecord> &actors =
            DFMEspRuntime::GetActors(world);
        int controllerCandidates = 0;
        std::string sample;
        for (int pass = 0; pass < 2; ++pass)
        {
            for (const DFMEspRuntime::ActorRecord &record : actors)
            {
                const bool preferred =
                    record.className.find("PlayerController") != std::string::npos;
                const bool anyController =
                    record.className.find("Controller") != std::string::npos;
                if (!anyController)
                    continue;
                if (pass == 0 && !preferred)
                    continue;
                if (pass == 1 && preferred)
                    continue;
                if (++controllerCandidates <= 4)
                {
                    if (!sample.empty())
                        sample += ",";
                    sample += record.className;
                }

                const uintptr_t controller = record.actor;
                uint32_t pawnOffset = 0;
                uint32_t cameraOffset = 0;
                const uintptr_t pawn =
                    ReadPawnCandidate(controller, &pawnOffset);
                const uintptr_t camera =
                    ReadCameraCandidate(controller, &cameraOffset);
                if (!IsObject(pawn))
                    continue;

                frame.controller = controller;
                frame.pawn = pawn;
                frame.cameraManager = camera;
                std::snprintf(
                    detail, detailSize,
                    "actors=%zu ctrl=%d pc=0x%llX pawn=0x%llX pawnOff=0x%X "
                    "cam=0x%llX camOff=0x%X",
                    actors.size(),
                    controllerCandidates,
                    static_cast<unsigned long long>(controller),
                    static_cast<unsigned long long>(pawn),
                    pawnOffset,
                    static_cast<unsigned long long>(camera),
                    cameraOffset);
                return true;
            }
        }

        std::snprintf(
            detail, detailSize,
            "actors=%zu controllers=%d sample=%s",
            actors.size(),
            controllerCandidates,
            sample.empty() ? "none" : sample.c_str());
        return false;
    }

    // v13：类名解析（定义在本文件后段），以及“无 World 兜底”的候选判定。
    std::string ObjectClassName(uintptr_t object);

    struct RecoverProbeContext
    {
        pid_t pid = 0;
        uintptr_t namePool = 0;
    };

    bool IsPlayerLikeObject(uintptr_t object, void *ctx)
    {
        static const char *const kHints[] = {"PlayerController", "Character_",
                                             "Pawn", "BP_Character"};
        std::string name;
        if (ctx != nullptr)
        {
            const auto *probe = static_cast<const RecoverProbeContext *>(ctx);
            uintptr_t classPrivate = 0;
            int nameIndex = -1;
            if (driver != nullptr && probe->pid > 0 && probe->namePool != 0 &&
                driver->read_process(probe->pid,
                                     object + Offset::UObject::ClassPrivate,
                                     &classPrivate, sizeof(classPrivate)) &&
                DFMEspRuntime::IsPointer(classPrivate) &&
                driver->read_process(probe->pid,
                                     classPrivate + Offset::UObject::NamePrivate,
                                     &nameIndex, sizeof(nameIndex)))
            {
                name = DFMEspRuntime::NameByIndexForPool(probe->namePool, nameIndex, 0);
            }
        }
        else
        {
            name = ObjectClassName(object);
        }
        if (name.empty())
            return false;
        for (const char *hint : kHints)
        {
            if (name.find(hint) != std::string::npos)
                return true;
        }
        return false;
    }

    bool BuildFrame(DFMEspRuntime::FrameContext &frame)
    {
        using DFMEspRuntime::IsPointer;

        if (!driver || !IsPointer(libUE4) || !IsPointer(GName))
        {
            ReportFrameFailure("driver/libUE4/GName", "");
            return false;
        }

        // 本赛季 GWorld 无静态偏移：优先用运行时 GObjects 枚举/槽扫描
        // 维护的 UWorld*，没有再退回全局槽（若配置了偏移）。
        frame.world = game_world();
        if (!IsPointer(frame.world) && Offset::Module::GWorld != 0)
            frame.world =
                driver->read<uintptr_t>(libUE4 + Offset::Module::GWorld);
        if (!IsPointer(frame.world))
        {
            char detail[96]{};
            std::snprintf(detail, sizeof(detail),
                          "slotOff=0x%llX direct=0x%llX",
                          static_cast<unsigned long long>(Offset::Module::GWorld),
                          static_cast<unsigned long long>(game_world()));
            ReportFrameFailure("GWorld 未定位", detail);
            return false;
        }


        // 先按多个 UWorld::OwningGameInstance 候选偏移解 LocalPlayer 链；
        // 全部失败时再从 ULevel Actor 列表里直接抓 PlayerController。
        char resolveDetail[224]{};
        bool resolved = TryResolveGameInstance(
            frame.world, frame, resolveDetail, sizeof(resolveDetail));
        if (!resolved)
        {
            static long long s_lastFallbackLog = -1;
            const long long fallbackNow =
                static_cast<long long>(std::time(nullptr));
            if (fallbackNow != s_lastFallbackLog)
            {
                s_lastFallbackLog = fallbackNow;
                EMU_LOGW("Frame回退: GameInstance/LocalPlayer 未命中（%s），"
                         "改从 Actor 列表找 PlayerController",
                         resolveDetail);
            }
            resolved = TryResolveFromActors(
                frame.world, frame, resolveDetail, sizeof(resolveDetail));
            if (!resolved)
            {
                // v28: FUObjectArray 枚举可能持续数百秒，绝不在渲染线程同步执行。
                // 只提交现有后台 GObjects 扫描；成功后它发布新的 g_worldDirect，
                // 下一帧按正常路径解析，不再在栈上保存可能过期的 alt world。
                static long long s_lastAltScanRequest = -100;
                const long long nowSec =
                    static_cast<long long>(std::time(nullptr));
                if (nowSec - s_lastAltScanRequest >= 10)
                {
                    s_lastAltScanRequest = nowSec;
                    if (request_objects_rescan())
                        EMU_LOGI("Frame回退: 已提交后台 GObjects 枚举，渲染线程继续运行");
                }
            }
            else
                EMU_LOGI("Frame回退成功: %s", resolveDetail);
            if (!resolved)
            {
                ReportFrameFailure("LocalPlayer/Actors", resolveDetail);
                return false;
            }
        }

        // v28: 两条解析函数都已读好 pawn/cameraManager；这里不再重复三次读取。
        if (!IsObject(frame.pawn))
        {
            char detail[128]{};
            std::snprintf(detail, sizeof(detail),
                          "pc=0x%llX pawn=0x%llX cam=0x%llX",
                          static_cast<unsigned long long>(frame.controller),
                          static_cast<unsigned long long>(frame.pawn),
                          static_cast<unsigned long long>(frame.cameraManager));
            ReportFrameFailure("Pawn/Camera", detail);
            return false;
        }

        // PlayerState 只用于队伍/阵营配色，读不到不再中断绘制。
        frame.playerState =
            driver->read<uintptr_t>(
                frame.pawn + Offset::Actor::PlayerState);
        frame.team = 0;
        frame.camp = 0;
        int psTeam = 0;
        int psCamp = 0;
        if (IsPointer(frame.playerState))
        {
            psTeam = driver->read<int>(
                frame.playerState + Offset::PlayerState::TeamID);
            psCamp = driver->read<int>(
                frame.playerState + Offset::PlayerState::Camp);
        }
        // v59: TeamMgr 指针存在但字段读到 0 时，旧代码不再回退 PlayerState，
        // 会让 frame.team=0，进而完全跳过队友过滤。两路都读并取有效的非零值。
        int tmTeam = 0;
        int tmCamp = 0;
        const uintptr_t teamComponent =
            driver->read<uintptr_t>(
                frame.pawn + Offset::Actor::TeamMgrComponent);
        if (IsPointer(teamComponent))
        {
            tmTeam = driver->read<int>(
                teamComponent + Offset::TeamComponent::TeamID);
            tmCamp = driver->read<int>(
                teamComponent + Offset::TeamComponent::FactionID);
        }
        frame.team = tmTeam != 0 ? tmTeam : psTeam;
        frame.camp = tmCamp != 0 ? tmCamp : psCamp;
        // v99: 队伍/阵营读取瞬时失败（pawn 刚切换、PlayerState 尚未复制）时 frame.team=0，
        // 队友过滤会整帧失效（真机日志出现 selfTeam=0 + psTeam=101 + hide=0）。
        // 同一个 World 内沿用上一次读到的非零队伍/阵营；World 变化时清空。
        {
            static uintptr_t s_teamWorld = 0;
            static int s_lastTeam = 0;
            static int s_lastCamp = 0;
            if (frame.world != s_teamWorld)
            {
                s_teamWorld = frame.world;
                s_lastTeam = 0;
                s_lastCamp = 0;
            }
            if (frame.team != 0)
                s_lastTeam = frame.team;
            else if (s_lastTeam != 0)
                frame.team = s_lastTeam;
            if (frame.camp != 0)
                s_lastCamp = frame.camp;
            else if (s_lastCamp != 0)
                frame.camp = s_lastCamp;
        }

        // v10：POV 解析顺序
        //   1) 扫描缓存偏移（贴近 Pawn 的 POV）
        //   2) 旧候选 0x37C0 / 0x2D70（带距离校验）
        //   3) 0x370..0x4380 分帧扫描
        //   4) Pawn 合成视角（旋转多候选）
        const char *cameraSource = nullptr;
        MinimalViewInfo view{};
        bool haveView = false;
        Vector3 pawnLocation{};
        const bool hasPawnLocation =
            ReadActorLocation(frame.pawn, pawnLocation);
        if (DFMEspRuntime::IsPointer(frame.cameraManager))
        {
            if (TryCachedCameraPov(frame.cameraManager, pawnLocation,
                                   hasPawnLocation, view))
            {
                cameraSource = "scan-cache";
                haveView = true;
            }
            else if (ReadCameraPov(frame.cameraManager, pawnLocation,
                                   hasPawnLocation, view, &cameraSource))
            {
                haveView = true;
            }
            else if (hasPawnLocation)
            {
                uint32_t foundOffset = 0;
                if (ScanCameraPov(frame.cameraManager, pawnLocation, view,
                                  foundOffset))
                {
                    static char s_scanSource[40];
                    std::snprintf(s_scanSource, sizeof(s_scanSource),
                                  "scan(0x%X)", foundOffset);
                    cameraSource = s_scanSource;
                    haveView = true;
                }
            }
        }
        const char *rotationSource = nullptr;
        // v22：POV 真伪硬门 —— 这是「所有方框挤在屏幕中间」的根因修复。
        //
        // 实测坐标：本地 Pawn Root=(-13575,-27321,537)，scan-cache POV
        // 位置=(-13431,-27409,536)，距离 1.7 m —— 位置是对的（第一人称）。
        // 但同一时刻 POV 的 yaw 在 -144.9 / -105.7 / -129.1 / -151.0 之间
        // 每秒跳 30~50°，而 ControlRotation(0x3D8) 是 183° 稳定。也就是说
        // 命中的偏移只对了一半：位置在 Pawn 身上，旋转是别的字段。
        //
        // 假旋转的后果：所有实体 dot(delta, forward) < 1，Project() 走
        // forward<1 分支 → screen = center + right，于是全部方框塌缩到屏幕
        // 中间，距离标签却仍然「看着正常」（因为距离只用位置算）。
        //
        // 判据：
        //   1) 距离 ≤ 300 cm → 第一人称，位置合格；
        //      300~1200 cm → 第三人称，还要求 Pawn 眼点投影落在屏幕中心；
        //      > 1200 cm → 直接判假。
        //   2) 能读到 ControlRotation 时，POV 的 yaw/pitch 必须与之一致
        //      （≤30°）。UE 的第一人称相机旋转就等于 ControlRotation，
        //      不一致说明读到的是别的对象/字段。
        // 不满足 → 丢弃该 POV、清掉缓存偏移，本帧回落到 Pawn 合成视角。
        if (haveView && hasPawnLocation)
        {
            const float dx = view.Location.x - pawnLocation.x;
            const float dy = view.Location.y - pawnLocation.y;
            const float dz = view.Location.z - pawnLocation.z;
            const float distance = std::sqrt(dx * dx + dy * dy + dz * dz);

            bool plausible = distance <= 300.0f;
            if (!plausible && distance <= 1200.0f)
            {
                DFMEspRuntime::Projection probeProjection{};
                if (BuildProjection(view, probeProjection))
                {
                    const Vector3 eye{
                        pawnLocation.x,
                        pawnLocation.y,
                        pawnLocation.z + 64.0f};
                    const DFMEspRuntime::ProjectedPoint point =
                        DFMEspRuntime::Project(eye, probeProjection);
                    plausible =
                        point.depth > 20.0f &&
                        std::fabs(point.screen.x - probeProjection.centerX) <=
                            probeProjection.centerX * 0.60f &&
                        std::fabs(point.screen.y - probeProjection.centerY) <=
                            probeProjection.centerY * 0.70f;
                }
            }

            // 旋转一致性：ControlRotation 是玩家的瞄准方向，相机必须跟着它。
            FRotator controlRot{};
            const bool haveControl =
                TryReadControlRotation(frame.controller, controlRot);
            const float controlYaw = haveControl ? controlRot.Yaw : 0.0f;
            const float controlPitch = haveControl ? controlRot.Pitch : 0.0f;
            if (plausible && haveControl)
            {
                const float dYaw = AngleDeltaDeg(view.Rotation.Yaw, controlYaw);
                const float dPitch =
                    AngleDeltaDeg(view.Rotation.Pitch, controlPitch);
                if (dYaw > 30.0f || dPitch > 30.0f)
                    plausible = false;
            }
            // 读不到 ControlRotation 时的兜底判据：
            // 允许快速甩枪（连续两帧落在同一新朝向即采信），只过滤单帧毛刺，
            // 避免剧烈转身后 s_lastPov 不更新而长期锁死在 synthetic(hold)。
            static MinimalViewInfo s_lastPov{};
            static bool s_hasLastPov = false;
            static MinimalViewInfo s_pendingPov{};
            static bool s_hasPendingPov = false;
            if (plausible && !haveControl)
            {
                if (s_hasLastPov)
                {
                    const float dLoc =
                        std::fabs(view.Location.x - s_lastPov.Location.x) +
                        std::fabs(view.Location.y - s_lastPov.Location.y) +
                        std::fabs(view.Location.z - s_lastPov.Location.z);
                    const float dYaw =
                        AngleDeltaDeg(view.Rotation.Yaw, s_lastPov.Rotation.Yaw);
                    const float dPitch = AngleDeltaDeg(
                        view.Rotation.Pitch, s_lastPov.Rotation.Pitch);
                    if (dLoc < 600.0f && (dYaw > 20.0f || dPitch > 20.0f))
                    {
                        bool pendingMatches = false;
                        if (s_hasPendingPov)
                        {
                            const float pYaw = AngleDeltaDeg(
                                view.Rotation.Yaw, s_pendingPov.Rotation.Yaw);
                            const float pPitch = AngleDeltaDeg(
                                view.Rotation.Pitch,
                                s_pendingPov.Rotation.Pitch);
                            pendingMatches = (pYaw < 25.0f && pPitch < 25.0f);
                        }
                        if (pendingMatches)
                        {
                            s_hasPendingPov = false;
                        }
                        else
                        {
                            s_pendingPov = view;
                            s_hasPendingPov = true;
                            plausible = false;
                        }
                    }
                    else
                    {
                        s_hasPendingPov = false;
                    }
                }
            }
            if (plausible)
            {
                s_lastPov = view;
                s_hasLastPov = true;
                if (haveControl)
                    s_hasPendingPov = false;
            }

            static long long lastCamLog = -1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (now != lastCamLog)
            {
                lastCamLog = now;
                EMU_LOGI("camera-check: src=%s pawn=(%.0f,%.0f,%.0f) "
                         "cam=(%.0f,%.0f,%.0f) dist=%.0f rot=(%.1f,%.1f,%.1f) "
                         "ctrl=(%.1f,%.1f) plausible=%d",
                         cameraSource ? cameraSource : "unknown",
                         pawnLocation.x, pawnLocation.y, pawnLocation.z,
                         view.Location.x, view.Location.y, view.Location.z,
                         distance,
                         view.Rotation.Pitch, view.Rotation.Yaw,
                         view.Rotation.Roll,
                         controlPitch, controlYaw,
                         plausible ? 1 : 0);
            }
            if (!plausible)
            {
                // 假 POV：清掉扫描缓存，下一帧从 0x370 重新扫；
                // 本帧直接落到 Pawn 合成视角（用 ControlRotation，稳定）。
                g_povFoundOffset.store(0);
                g_povFoundCamera.store(0);
                g_povScanCursor.store(0x370);
                haveView = false;
                cameraSource = nullptr;
                view = MinimalViewInfo{};
            }
        }
        bool usedSynthetic = false;
        if (!haveView &&
            BuildSyntheticView(frame.pawn, frame.controller, view,
                               &rotationSource))
        {
            static char s_syntheticSource[48];
            std::snprintf(s_syntheticSource, sizeof(s_syntheticSource),
                          "synthetic(pawn,%s)",
                          rotationSource != nullptr ? rotationSource : "none");
            cameraSource = s_syntheticSource;
            haveView = true;
            usedSynthetic = true;
        }
        if (!haveView || !BuildProjection(view, frame.projection))
        {
            char detail[160]{};
            std::snprintf(detail, sizeof(detail),
                          "cam=0x%llX pawn=0x%llX loc=(%.0f,%.0f,%.0f) "
                          "rot=(%.1f,%.1f,%.1f) fov=%.1f",
                          static_cast<unsigned long long>(frame.cameraManager),
                          static_cast<unsigned long long>(frame.pawn),
                          view.Location.x, view.Location.y,
                          view.Location.z,
                          view.Rotation.Pitch, view.Rotation.Yaw,
                          view.Rotation.Roll, view.FOV);
            ReportFrameFailure("CameraPOV/Projection", detail);
            return false;
        }
        frame.view = view;
        {
            static const char *lastSource = nullptr;
            static long long lastLog = -1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (lastSource != cameraSource || now != lastLog)
            {
                lastSource = cameraSource;
                lastLog = now;
                EMU_LOGI("camera source=%s loc=(%.0f,%.0f,%.0f) "
                         "rot=(%.1f,%.1f,%.1f) fov=%.1f",
                         cameraSource ? cameraSource : "unknown",
                         frame.view.Location.x, frame.view.Location.y,
                         frame.view.Location.z,
                         frame.view.Rotation.Pitch,
                         frame.view.Rotation.Yaw,
                         frame.view.Rotation.Roll,
                         frame.view.FOV);
            }
        }
        if (usedSynthetic)
        {
            char statusBuf[96]{};
            std::snprintf(statusBuf, sizeof(statusBuf),
                          "Frame已建立(合成视角/%s)",
                          rotationSource != nullptr ? rotationSource : "none");
            SetRuntimeStatus(statusBuf);
        }
        else
        {
            SetRuntimeStatus("Frame已建立");
        }
        {
            static long long lastOk = -1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (now != lastOk)
            {
                lastOk = now;
                EMU_LOGI("Frame OK: world=0x%llX pc=0x%llX pawn=0x%llX "
                         "cam=0x%llX fov=%.1f",
                         static_cast<unsigned long long>(frame.world),
                         static_cast<unsigned long long>(frame.controller),
                         static_cast<unsigned long long>(frame.pawn),
                         static_cast<unsigned long long>(frame.cameraManager),
                         frame.view.FOV);
            }
        }
        return true;
    }

    template <std::size_t N>
    bool ContainsAny(
        const std::string &text,
        const char *const (&list)[N])
    {
        for (const char *item : list)
        {
            if (text.find(item) != std::string::npos)
                return true;
        }
        return false;
    }

    std::string ObjectName(uintptr_t object)
    {
        return DFMEspRuntime::NameByIndex(
            driver->read<int>(
                object + Offset::UObject::NamePrivate));
    }

    std::string ObjectClassName(uintptr_t object)
    {
        uintptr_t classPrivate =
            driver->read<uintptr_t>(
                object + Offset::UObject::ClassPrivate);
        if (!DFMEspRuntime::IsPointer(classPrivate))
            return {};
        return ObjectName(classPrivate);
    }

    // unpacked.so sub_3CD19C:
    // APlayerController::MyHUD -> NewHudManager -> HudEntity -> HudControllerMap
    //   -> 每个 UHudController 依次取 {0x38, 0x88, 0x220, 0x238} 上的 HudView
    //   -> View / View->Class 的 FName 命中大地图名单即选中
    //   -> bigMapController 由 Controller / View 名字是否含
    //      "DFMapHUDController" / "DFBigMap" 决定 (影响视口读取偏移)
    uintptr_t FindBigMapView(
        uintptr_t playerController,
        bool &bigMapController)
    {
        using DFMEspRuntime::IsPointer;

        bigMapController = false;
        if (!playerController || !GName)
            return 0;

        uintptr_t myHUD =
            driver->read<uintptr_t>(
                playerController + Offset::PlayerController::MyHUD);
        uintptr_t hudManager =
            myHUD
                ? driver->read<uintptr_t>(
                      myHUD + Offset::HUD::NewHudManager)
                : 0;
        uintptr_t hudEntity =
            hudManager
                ? driver->read<uintptr_t>(
                      hudManager + Offset::HUD::HudEntity)
                : 0;
        if (!hudEntity)
            return 0;

        uintptr_t elements =
            driver->read<uintptr_t>(
                hudEntity + Offset::HUD::HudControllerMap);
        int count =
            driver->read<int>(
                hudEntity + Offset::HUD::HudControllerMap +
                sizeof(uintptr_t));
        if (!elements ||
            count <= 0 ||
            count > kHudControllerMapMaxCount)
        {
            return 0;
        }

        std::unordered_set<uintptr_t> seenControllers;
        std::unordered_set<uintptr_t> seenViews;
        for (int i = 0; i < count; ++i)
        {
            uintptr_t controller =
                driver->read<uintptr_t>(
                    elements +
                    Offset::HUD::HudControllerMapValue +
                    static_cast<uintptr_t>(i) *
                        Offset::HUD::HudControllerMapStride);
            if (controller < kMinHudController ||
                !IsPointer(controller) ||
                !seenControllers.emplace(controller).second)
            {
                continue;
            }

            for (uintptr_t off : Offset::HUD::HudControllerViewOffsets)
            {
                uintptr_t view =
                    driver->read<uintptr_t>(controller + off);
                if (!IsPointer(view) ||
                    !seenViews.emplace(view).second)
                {
                    continue;
                }

                std::string viewName = ObjectName(view);
                std::string viewClassName = ObjectClassName(view);
                if (viewName.empty() && viewClassName.empty())
                    continue;
                if (ContainsAny(viewClassName, kReflectionNames))
                    continue;
                if (viewName == kMiniMapName ||
                    viewClassName == kMiniMapName)
                {
                    continue;
                }
                if (!ContainsAny(viewName, kMapViewNames) &&
                    !ContainsAny(viewClassName, kMapViewNames))
                {
                    continue;
                }

                std::string controllerName = ObjectName(controller);
                std::string controllerClassName =
                    ObjectClassName(controller);
                bigMapController =
                    ContainsAny(
                        controllerName,
                        kBigMapControllerNames) ||
                    ContainsAny(
                        controllerClassName,
                        kBigMapControllerNames) ||
                    viewName.find(kBigMapKeyword) !=
                        std::string::npos ||
                    viewClassName.find(kBigMapKeyword) !=
                        std::string::npos;
                return view;
            }
        }
        return 0;
    }

    void AddLevel(std::vector<uintptr_t> &levels, uintptr_t level)
    {
        if (!DFMEspRuntime::IsPointer(level))
            return;
        if (std::find(levels.begin(), levels.end(), level) == levels.end())
            levels.push_back(level);
    }

    // 本赛季 ULevel 已把 Actors 搬进 ULevelActorContainer（ActorCluster）：
    //   ULevel::ActorCluster(0xC8) -> ULevelActorContainer::Actors(0x28 Data / 0x30 Num)
    // 同时保留旧赛季两条链作为兜底，命中的模式缓存下来。
    // v28: 扫描 worker 使用局部统计，不再写全局 map；诊断只保留类名/次数。
    struct ClassStats
    {
        int count = 0;
    };

    // v11：把 Actor 类名清单输出到日志，用户据此挑可用类名。
    // v14：30 秒一次、只列前 20，避免每轮刷新都刷 1000+ 行。
    // v28：从后台 worker 调用；CAS 保证并发新旧 worker 也只输出一份。
    void DumpActorClasses(
        const std::unordered_map<std::string, ClassStats> &stats,
        bool enabled)
    {
        static std::atomic<long long> lastDump{-100};
        const long long now = static_cast<long long>(std::time(nullptr));
        long long previous = lastDump.load(std::memory_order_relaxed);
        if (now - previous < 30)
            return;
        if (!lastDump.compare_exchange_strong(previous, now))
            return;
        if (!enabled || stats.empty())
            return;
        std::vector<std::pair<std::string, ClassStats>> sorted(
            stats.begin(), stats.end());
        std::sort(sorted.begin(), sorted.end(),
                  [](const std::pair<std::string, ClassStats> &a,
                     const std::pair<std::string, ClassStats> &b) {
                      return a.second.count > b.second.count;
                  });
        EMU_LOGI("ActorClassDump: classes=%zu", sorted.size());
        std::size_t shown = 0;
        for (const auto &entry : sorted)
        {
            if (shown >= 20)
                break;
            EMU_LOGI("  class=%s count=%d",
                     entry.first.empty() ? "(none)" : entry.first.c_str(),
                     entry.second.count);
            ++shown;
        }
    }

    // v18: 原来只有一个全局模式缓存，6 个 level 的链各不相同，每 0.9 秒
    // 互相顶掉 -> 每轮刷 6 行日志 + 6 次三选一探测。改成按 level 缓存。
    std::atomic<int> g_levelActorMode{-1};
    std::unordered_map<uintptr_t, int> g_levelActorModeByLevel;
    std::mutex g_levelActorModeMutex;
    // 每个 level 只打印一次命中日志，避免刷屏。
    std::unordered_set<uintptr_t> g_levelActorLogged;
    const char *const kLevelActorModeNames[3] = {
        "ActorCluster(0xC8)+0x28", "Legacy(0x98)", "Internal(0x1F0)"};

    bool ReadLevelActors(uintptr_t level, int mode,
                         uintptr_t &address, int32_t &count)
    {
        address = 0;
        count = 0;
        if (mode == 0)
        {
            const uintptr_t cluster =
                driver->read<uintptr_t>(level + Offset::Level::ActorCluster);
            if (!DFMEspRuntime::IsPointer(cluster))
                return false;
            address = driver->read<uintptr_t>(
                cluster + Offset::Level::ActorClusterActors);
            count = driver->read<int32_t>(
                cluster + Offset::Level::ActorClusterActorsCount);
        }
        else if (mode == 1)
        {
            address = driver->read<uintptr_t>(
                level + Offset::Level::ActorArray);
            count = driver->read<int32_t>(
                level + Offset::Level::ActorCount);
        }
        else
        {
            address = driver->read<uintptr_t>(
                level + Offset::Level::ActorArrayFallback);
            count = driver->read<int32_t>(
                level + Offset::Level::ActorCountFallback);
        }
        if (!DFMEspRuntime::IsPointer(address) || count <= 0 || count > 10000)
            return false;
        return IsObject(driver->read<uintptr_t>(address));
    }

    bool ResolveLevelActors(uintptr_t level, uintptr_t &address,
                            int32_t &count, int &mode)
    {
        // 先查这个 level 自己上次命中的模式（O(1)，不打日志）。
        int cached = -1;
        {
            std::lock_guard<std::mutex> lock(g_levelActorModeMutex);
            const auto it = g_levelActorModeByLevel.find(level);
            if (it != g_levelActorModeByLevel.end())
                cached = it->second;
        }
        if (cached >= 0 && ReadLevelActors(level, cached, address, count))
        {
            mode = cached;
            return true;
        }
        for (int candidate = 0; candidate < 3; ++candidate)
        {
            if (ReadLevelActors(level, candidate, address, count))
            {
                mode = candidate;
                bool logIt = false;
                {
                    std::lock_guard<std::mutex> lock(g_levelActorModeMutex);
                    g_levelActorModeByLevel[level] = candidate;
                    if (g_levelActorLogged.size() < 256)
                        logIt = g_levelActorLogged.insert(level).second;
                }
                g_levelActorMode.store(candidate);
                if (logIt)
                {
                    EMU_LOGI("ULevel 数组链命中: %s level=0x%llX addr=0x%llX "
                             "count=%d",
                             kLevelActorModeNames[candidate],
                             static_cast<unsigned long long>(level),
                             static_cast<unsigned long long>(address),
                             count);
                }
                return true;
            }
        }
        return false;
    }

    // v28: 后台 worker 的纯局部构建函数。只有 out 属于本 worker；提交时由
    // GetActors 在锁内校验 generation/world/namePool/pid 后换入前台快照。
    bool BuildActorSnapshot(uintptr_t world,
                            uintptr_t namePool,
                            pid_t pid,
                            bool filterUnknown,
                            bool classLogDump,
                            uint64_t generation,
                            ActorRefreshResult &out)
    {
        const auto refreshStarted = std::chrono::steady_clock::now();
        out = ActorRefreshResult{};
        out.generation = generation;
        out.world = world;
        out.namePool = namePool;
        out.pid = pid;
        const auto cancelled = [generation]() {
            return g_actorGeneration.load(std::memory_order_acquire) != generation;
        };
        if (cancelled())
            return false;
        std::vector<DFMEspRuntime::ActorRecord> &actors = out.actors;
        std::unordered_map<std::string, ClassStats> classStats;

        std::vector<uintptr_t> levels;
        levels.reserve(32);
        AddLevel(
            levels,
            driver->read<uintptr_t>(
                world + Offset::World::ULevel));

        MyTArray worldLevels =
            driver->read<MyTArray>(
                world + Offset::World::Levels);
        if (DFMEspRuntime::IsPointer(worldLevels.address) &&
            worldLevels.count > 0 &&
            worldLevels.count <= 512 &&
            worldLevels.max >= worldLevels.count)
        {
            uintptr_t levelPtrs[512]{};
            if (driver->read(
                    worldLevels.address,
                    levelPtrs,
                    static_cast<size_t>(worldLevels.count) * sizeof(uintptr_t)))
            {
                for (int i = 0; i < worldLevels.count; ++i)
                    AddLevel(levels, levelPtrs[i]);
            }
            else
            {
                for (int i = 0; i < worldLevels.count; ++i)
                    AddLevel(
                        levels,
                        driver->read<uintptr_t>(
                            worldLevels.address +
                            static_cast<uintptr_t>(i) * sizeof(uintptr_t)));
            }
        }

        std::unordered_set<uintptr_t> seen;
        seen.reserve(4096);
        actors.reserve(1024);
        std::size_t scannedActorPointers = 0;

        auto appendActor = [&](uintptr_t actor, uint32_t slot) {
            (void)slot;
            if (cancelled() || !IsObject(actor) || !seen.emplace(actor).second)
                return;
            const int nameIndex = driver->read<int>(
                actor + Offset::Actor::ActorID);
            std::string className = DFMEspRuntime::NameByIndexForPool(
                namePool, nameIndex, generation);
            // v14：人物只认 Character / Pawn / PlayerController，
            // 并排除同名的场景类；不再「未知类名一律当玩家」。
            bool player = IsCharacterClassName(className) &&
                !IsNoiseClassName(className);
            bool loot =
                className.find("InventoryPickup") != std::string::npos ||
                className.find("BP_Interactor_CodedLock") != std::string::npos ||
                className.find("BP_DeathBoxScav2") != std::string::npos ||
                className.find("BP_RewardBox") != std::string::npos ||
                className.find("NC_BP_Inventory_DeadBody_C") != std::string::npos;
            if (cancelled())
                return;
            if (!player && !loot) {
                const float category = driver->read<float>(
                    actor + Offset::InteractorBase::Category);
                loot = category == kContainerCategory ||
                       category == kComputerCategory;
            }
            if (cancelled())
                return;
            // v28: mesh/state/health 诊断需要每个 actor 额外三次驱动读取且
            // 生产路径从不消费，只保留便宜且有用的类名计数。
            if (classLogDump)
                ++classStats[className].count;
            // 场景/系统类直接丢弃；未知类名默认也丢，想全画可在「过滤」页
            // 打开「未知类名也画」。
            // v30: 修复 v14 起勾选「未知类名也画」(filterUnknown=true) 但未将未知非噪声类
            // 标记为 player 导致紧接着的 if (player || loot) 仍全部丢弃的 bug。
            if (!player && !loot)
            {
                if (!filterUnknown || IsNoiseClassName(className))
                    return;
                player = true;
            }
            if (player || loot) {
                DFMEspRuntime::ActorRecord record{};
                record.actor = actor;
                record.className = std::move(className);
                record.player = player;
                record.loot = loot;
                actors.push_back(std::move(record));
            }
        };

        // v28: GameState/PureActorArray/PureActorCount 从未被消费，移除每轮
        // 三次固定驱动读取；人物绘制仍只使用已验证的 ULevel Actors 链。

        // 当前版本人物绘制主链：PersistentLevel -> ActorCluster -> Actors TArray
        // （旧链 0x98 / 0x1F0 自动兜底）。
        int activeActorMode = -1;
        int32_t activeActorCount = 0;
        int levelIndex = 0;
        // v13: 每个 level 一行日志；v14 改为 30 秒一次，避免刷屏。
        // 可能有旧/新两个 worker 短暂并存，节流时间戳用原子 CAS，避免数据竞争。
        static std::atomic<long long> s_lastLevelLogSec{-100};
        const long long levelLogNow = static_cast<long long>(std::time(nullptr));
        long long previousLevelLogSec = s_lastLevelLogSec.load(std::memory_order_relaxed);
        const bool verboseLevelLog = levelLogNow - previousLevelLogSec >= 30 &&
            s_lastLevelLogSec.compare_exchange_strong(previousLevelLogSec, levelLogNow);
        // v19: 以前这里对 265 个 level 每个都打一行 EMU_LOGI，30 秒一次
        // 刷出 265 行（实测 03:35:27 那一秒 550 行），写盘 + 格式化直接
        // 把渲染线程拖到 9 FPS。现在只详细打前 8 个命中/前 4 个未命中，
        // 其余聚合成一行汇总。
        constexpr int kLevelLogHitCap = 8;
        constexpr int kLevelLogMissCap = 4;
        int levelLogHits = 0;
        int levelLogMisses = 0;
        int levelLogOkTotal = 0;
        int levelLogMissTotal = 0;
        int levelLogActorsTotal = 0;
        for (uintptr_t level : levels) {
                if (cancelled())
                    return false;
                const int thisLevel = levelIndex++;
                if (scannedActorPointers >= kMaxScannedActorPointers ||
                    actors.size() >= kMaxCachedActorRecords)
                    break;
                uintptr_t actorAddress = 0;
                int32_t actorCount = 0;
                int actorMode = -1;
                if (!ResolveLevelActors(level, actorAddress, actorCount,
                                        actorMode))
                {
                    ++levelLogMissTotal;
                    if (verboseLevelLog && levelLogMisses < kLevelLogMissCap)
                    {
                        ++levelLogMisses;
                        EMU_LOGW("ULevel 数组链未命中 level[%d]=0x%llX cluster=0x%llX "
                                 "a98=0x%llX/%d a1f0=0x%llX/%d",
                                 thisLevel,
                                 static_cast<unsigned long long>(level),
                                 static_cast<unsigned long long>(driver->read<uintptr_t>(
                                     level + Offset::Level::ActorCluster)),
                                 static_cast<unsigned long long>(driver->read<uintptr_t>(
                                     level + Offset::Level::ActorArray)),
                                 driver->read<int32_t>(level + Offset::Level::ActorCount),
                                 static_cast<unsigned long long>(driver->read<uintptr_t>(
                                     level + Offset::Level::ActorArrayFallback)),
                                 driver->read<int32_t>(level + Offset::Level::ActorCountFallback));
                    }
                    continue;
                }
                if (cancelled())
                    return false;
                activeActorMode = actorMode;
                ++levelLogOkTotal;
                levelLogActorsTotal += actorCount;
                if (verboseLevelLog && levelLogHits < kLevelLogHitCap)
                {
                    ++levelLogHits;
                    EMU_LOGI("level[%d]=0x%llX chain=%s n=%d", thisLevel,
                             static_cast<unsigned long long>(level),
                             kLevelActorModeNames[actorMode], actorCount);
                }
                activeActorCount += actorCount;
                constexpr int kActorChunk = 256;
                uintptr_t actorPtrChunk[kActorChunk]{};
                for (int base = 0;
                     base < actorCount &&
                     scannedActorPointers < kMaxScannedActorPointers &&
                     actors.size() < kMaxCachedActorRecords;
                     base += kActorChunk) {
                    if (cancelled())
                        return false;
                    const int batchCount = std::min(actorCount - base, kActorChunk);
                    const bool bulkOk = driver->read(
                        actorAddress + static_cast<uintptr_t>(base) * sizeof(uintptr_t),
                        actorPtrChunk,
                        static_cast<size_t>(batchCount) * sizeof(uintptr_t));
                    for (int j = 0;
                         j < batchCount &&
                         scannedActorPointers < kMaxScannedActorPointers &&
                         actors.size() < kMaxCachedActorRecords;
                         ++j, ++scannedActorPointers) {
                        if (cancelled())
                            return false;
                        const int idx = base + j;
                        const uintptr_t actorPtr = bulkOk
                            ? actorPtrChunk[j]
                            : driver->read<uintptr_t>(
                                  actorAddress + static_cast<uintptr_t>(idx) * sizeof(uintptr_t));
                        appendActor(actorPtr, static_cast<uint32_t>(idx));
                    }
                }
            }
        if (cancelled())
            return false;
        char status[128]{};
        std::snprintf(
            status,
            sizeof(status),
            "Actors=%zu scan=%zu chain=%s n=%d",
            actors.size(), scannedActorPointers,
            activeActorMode >= 0 ? kLevelActorModeNames[activeActorMode] : "none",
            activeActorCount);
        out.status = status;
        DumpActorClasses(classStats, classLogDump);
        const long long elapsedMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - refreshStarted)
                .count();
        if (verboseLevelLog)
            EMU_LOGI("RefreshActors(后台): world=0x%llX levels=%zu actors=%zu chain=%s "
                     "n=%d ms=%lld",
                     static_cast<unsigned long long>(world), levels.size(),
                     actors.size(),
                     activeActorMode >= 0 ? kLevelActorModeNames[activeActorMode] : "none",
                     activeActorCount, elapsedMs);
        if (verboseLevelLog && (levelLogOkTotal > kLevelLogHitCap ||
                                levelLogMissTotal > kLevelLogMissCap))
        {
            EMU_LOGI("levels 汇总: ok=%d miss=%d actors=%d (逐条仅打印前 %d/%d)",
                     levelLogOkTotal, levelLogMissTotal, levelLogActorsTotal,
                     kLevelLogHitCap, kLevelLogMissCap);
        }
        if (elapsedMs > 200)
        {
            EMU_LOGW("RefreshActors 后台耗时: %lld ms actors=%zu chain=%s n=%d",
                     elapsedMs,
                     actors.size(),
                     activeActorMode >= 0 ? kLevelActorModeNames[activeActorMode] : "none",
                     activeActorCount);
        }
        return !cancelled();
    }
}

namespace DFMEspRuntime
{
    bool IsPointer(uintptr_t value)
    {
        return value >= kMinPointer && value < kMaxPointer;
    }

    bool IsFiniteVector(const Vector3 &value)
    {
        return std::isfinite(value.x) &&
               std::isfinite(value.y) &&
               std::isfinite(value.z) &&
               std::fabs(value.x) <= 1000000.0f &&
               std::fabs(value.y) <= 1000000.0f &&
               std::fabs(value.z) <= 1000000.0f;
    }

    bool IsWorldVector(const Vector3 &value)
    {
        return IsFiniteVector(value) &&
               !(value.x == 0.0f && value.y == 0.0f && value.z == 0.0f);
    }

    static bool LooksPrintableName(const std::string &name)
    {
        if (name.empty() || name.size() > 96)
            return false;
        for (unsigned char ch : name)
        {
            if (ch < 0x20 || ch > 0x7E)
                return false;
        }
        return true;
    }

    // v28: 渲染线程与后台快照可能并发调用；驱动读取绝不在名称缓存锁内。
    // actorGeneration==0 是普通读取；后台 worker 带构建代数，取消/Reset 后
    // 不再回填旧名称。每次修改名称表都递增 nameCacheGeneration 防陈旧插入。
    std::string NameByIndexForPool(uintptr_t namePool, int index, uint64_t actorGeneration)
    {
        if (index < 0)
            return {};
        const auto stillCurrent = [actorGeneration]() {
            return actorGeneration == 0 ||
                g_actorGeneration.load(std::memory_order_acquire) == actorGeneration;
        };
        if (!stillCurrent())
            return {};
        const uint64_t nameGeneration =
            g_nameCacheGeneration.load(std::memory_order_acquire);
        {
            std::lock_guard<std::mutex> lock(g_nameCacheMutex);
            auto found = g_nameCache.find(index);
            if (found != g_nameCache.end())
                return found->second;
        }

        // 本赛季 SDK: BlocksBit=18；旧赛季: 15。用可打印性自动定档并缓存。
        static std::atomic<int> g_nameBlockBits{-1};
        int bits = g_nameBlockBits.load();
        if (bits < 0)
            bits = 18;

        std::string name = GetName(namePool, static_cast<uint32_t>(index), bits);
        if (!LooksPrintableName(name))
        {
            const int other = (bits == 18) ? 15 : 18;
            std::string alternate =
                GetName(namePool, static_cast<uint32_t>(index), other);
            if (LooksPrintableName(alternate))
            {
                if (g_nameBlockBits.exchange(other) != other)
                {
                    EMU_LOGI("FNameBlocksBit 自动定档: %d (index=%d name=\"%s\")",
                             other, index, alternate.c_str());
                }
                name = std::move(alternate);
            }
            else if (!LooksPrintableName(name))
            {
                g_nameBlockBits.store(bits);
                name.clear();
            }
        }
        else if (g_nameBlockBits.load() < 0)
        {
            g_nameBlockBits.store(bits);
        }

        if (!stillCurrent() ||
            nameGeneration != g_nameCacheGeneration.load(std::memory_order_acquire))
            return name;
        {
            std::lock_guard<std::mutex> lock(g_nameCacheMutex);
            if (!stillCurrent() ||
                nameGeneration != g_nameCacheGeneration.load(std::memory_order_acquire))
                return name;
            if (g_nameCache.size() >= 8192)
                g_nameCache.clear();
            auto inserted = g_nameCache.emplace(index, name);
            if (!inserted.second)
                return inserted.first->second;
        }
        return name;
    }

    std::string NameByIndex(int index)
    {
        return NameByIndexForPool(GName, index, 0);
    }

    void AppendUtf8(std::string &text, uint32_t codePoint)
    {
        if (codePoint <= 0x7F)
        {
            text.push_back(static_cast<char>(codePoint));
        }
        else if (codePoint <= 0x7FF)
        {
            text.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
            text.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
        else if (codePoint <= 0xFFFF)
        {
            text.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
            text.push_back(
                static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
        else
        {
            text.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
            text.push_back(
                static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
            text.push_back(
                static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
    }

    std::string ReadUtf16(uintptr_t address, int count)
    {
        if (!IsPointer(address) || count <= 0 || count > 64)
            return {};

        uint16_t utf16[64]{};
        if (!driver->read(
                address,
                utf16,
                static_cast<size_t>(count) * sizeof(uint16_t)))
        {
            return {};
        }

        std::string result;
        result.reserve(static_cast<size_t>(count) * 3);
        for (int i = 0;
             i < count && utf16[static_cast<size_t>(i)] != 0;
             ++i)
        {
            uint32_t codePoint = utf16[static_cast<size_t>(i)];
            if (codePoint >= 0xD800 &&
                codePoint <= 0xDBFF &&
                i + 1 < count)
            {
                uint32_t low = utf16[static_cast<size_t>(i + 1)];
                if (low >= 0xDC00 && low <= 0xDFFF)
                {
                    codePoint =
                        0x10000 +
                        ((codePoint - 0xD800) << 10) +
                        (low - 0xDC00);
                    ++i;
                }
            }
            AppendUtf8(result, codePoint);
        }
        return result;
    }

    std::string ReadFString(uintptr_t address)
    {
        struct RawFStringHeader
        {
            uintptr_t data;
            int count;
        } header{};
        if (!driver->read(address, &header, sizeof(header)))
            return {};
        return ReadUtf16(header.data, header.count);
    }

    bool GetFrame(FrameContext &frame)
    {
        int frameNumber = ImGui::GetFrameCount();
        if (frameNumber != g_frameNumber)
        {
            g_frameNumber = frameNumber;
            g_frame = FrameContext{};
            g_frameValid = BuildFrame(g_frame);
        }

        if (g_frameValid)
            frame = g_frame;
        return g_frameValid;
    }

    const char *Status()
    {
        return g_runtimeStatus;
    }

    ProjectedPoint Project(
        const Vector3 &world,
        const Projection &projection)
    {
        Vector3 delta(
            world.x - projection.camera.x,
            world.y - projection.camera.y,
            world.z - projection.camera.z);

        float forward =
            delta.x * projection.forward.x +
            delta.y * projection.forward.y +
            delta.z * projection.forward.z;
        float right =
            delta.x * projection.right.x +
            delta.y * projection.right.y +
            delta.z * projection.right.z;
        float up =
            delta.x * projection.up.x +
            delta.y * projection.up.y +
            delta.z * projection.up.z;

        ProjectedPoint result;
        result.depth = forward;
        // 与投影矩阵的 clip.w 判定一致：只有相机前方的点才投影；
        // 贴脸/后方统一返回屏幕外哨兵，避免堆在屏幕中心。
        if (forward > 0.01f)
        {
            float scaleX = projection.focalX / forward;
            float scaleY = projection.focalY / forward;
            result.screen.x = projection.centerX + right * scaleX;
            result.screen.y = projection.centerY - up * scaleY;
        }
        else
        {
            // v22：点在相机后方/贴脸时，绝不能把屏幕坐标落回屏幕中心 ——
            // 老实现返回 center+right，right 量级只有几百，于是所有背对
            // 实体都被堆在屏幕正中，看起来就是「方框全挤在地图中间」。
            // 这里推到屏幕外很远，depth 保持负值，调用方按 depth<1 丢弃。
            result.screen.x = -100000.0f - std::fabs(right);
            result.screen.y = -100000.0f - std::fabs(up);
        }
        return result;
    }

    bool InsideScreen(const ImVec2 &point)
    {
        return point.x >= 0.0f &&
               point.x <= static_cast<float>(abs_ScreenX) &&
               point.y >= 0.0f &&
               point.y <= static_cast<float>(abs_ScreenY);
    }

    bool GetBigMapInfo(
        const FrameContext &frame,
        BigMapInfo &info)
    {
        int frameNumber = ImGui::GetFrameCount();
        if (frameNumber != g_bigMapFrameNumber)
        {
            g_bigMapFrameNumber = frameNumber;
            g_bigMapValid = false;
            g_bigMapInfo = BigMapInfo{};

            bool bigMapController = false;
            uintptr_t view =
                FindBigMapView(frame.controller, bigMapController);
            uintptr_t opened =
                bigMapController
                    ? Offset::DFMapBaseHUDView::BigMapOpenDF
                    : Offset::DFMapBaseHUDView::BigMapOpen;
            uintptr_t viewport =
                bigMapController
                    ? Offset::DFMapBaseHUDView::BigMapViewportDF
                    : Offset::DFMapBaseHUDView::BigMapViewport;
            if (view &&
                (driver->read<uint8_t>(view + opened) & 1) != 0 &&
                driver->read(
                    view + viewport,
                    &g_bigMapInfo,
                    sizeof(g_bigMapInfo)) &&
                !(g_bigMapInfo.width <= 0.0f) &&
                !(g_bigMapInfo.height <= 0.0f))
            {
                g_bigMapValid = true;
            }
        }

        if (g_bigMapValid)
            info = g_bigMapInfo;
        return g_bigMapValid;
    }

    ImVec2 ProjectBigMap(
        const Vector3 &world,
        const BigMapInfo &info)
    {
        float mapX = 0.0f;
        float mapY = 0.0f;
        if (info.worldOffsetX == 400062)
        {
            float transformedX =
                332280.53125f - info.originX;
            float transformedY =
                static_cast<float>(info.worldOffsetY) *
                    0.8889654278755188f -
                info.originY;
            mapX = transformedX - world.y;
            mapY = world.x + transformedY;
        }
        else if (info.worldOffsetX == 330062)
        {
            mapX =
                332289.90625f -
                world.y -
                info.originX;
            mapY =
                world.x +
                static_cast<float>(info.worldOffsetY) *
                    0.9980499744415283f -
                info.originY;
        }
        else
        {
            mapX =
                world.x +
                static_cast<float>(info.worldOffsetX) -
                info.originX;
            mapY =
                world.y +
                static_cast<float>(info.worldOffsetY) -
                info.originY;
        }

        const float baseX = mapX / info.width * static_cast<float>(abs_ScreenX);
        const float baseY = mapY / info.height * static_cast<float>(abs_ScreenY);
        if (config.map_zoom == 100)
            return ImVec2(baseX, baseY);

        const float zoom = std::clamp(static_cast<float>(config.map_zoom) / 100.0f, 0.25f, 4.0f);
        const float cx = static_cast<float>(abs_ScreenX) * 0.5f;
        const float cy = static_cast<float>(abs_ScreenY) * 0.5f;
        return ImVec2(cx + (baseX - cx) * zoom, cy + (baseY - cy) * zoom);
    }

    bool InsideBigMap(const ImVec2 &point)
    {
        return !(point.x < 0.0f ||
                 point.x > static_cast<float>(abs_ScreenX) ||
                 point.y < 0.0f ||
                 point.y > static_cast<float>(abs_ScreenY));
    }

    void DrawOutlinedText(
        ImDrawList *draw,
        const ImVec2 &position,
        const std::string &text,
        ImU32 color,
        float fontSize)
    {
        if (!draw || text.empty())
            return;

        const char *cstr = text.c_str();
        ImU32 outline = color & 0xFF000000u;
        ImFont *font = fontSize > 0.0f ? ImGui::GetFont() : nullptr;
        for (int y = -1; y <= 1; ++y)
        {
            for (int x = -1; x <= 1; ++x)
            {
                if (x == 0 && y == 0)
                    continue;
                const ImVec2 offsetPos(
                    position.x + static_cast<float>(x),
                    position.y + static_cast<float>(y));
                if (font)
                    draw->AddText(font, fontSize, offsetPos, outline, cstr);
                else
                    draw->AddText(offsetPos, outline, cstr);
            }
        }
        if (font)
            draw->AddText(font, fontSize, position, color, cstr);
        else
            draw->AddText(position, color, cstr);
    }

    void DrawCenteredText(
        ImDrawList *draw,
        const ImVec2 &anchor,
        const std::string &text,
        ImU32 color,
        float fontSize)
    {
        if (text.empty())
            return;

        ImVec2 size =
            MeasureText(text.c_str(), fontSize);
        ImVec2 position;
        if (fontSize > 0.0f)
        {
            int width =
                static_cast<int>(std::ceil(size.x));
            position = ImVec2(
                static_cast<float>(
                    static_cast<int>(anchor.x) -
                    width / 2),
                static_cast<float>(
                    static_cast<int>(anchor.y)));
        }
        else
        {
            position = ImVec2(
                anchor.x - size.x * 0.5f,
                anchor.y);
        }
        DrawOutlinedText(
            draw,
            position,
            text,
            color,
            fontSize);
    }

    // v28: 渲染线程只负责换入已完成的快照、保留上一版和按需启动 worker。
    // 任何一次调用都不再执行角色枚举或 GObjects 枚举的同步驱动扫描。
    const std::vector<ActorRecord> &GetActors(uintptr_t world)
    {
        const auto now = std::chrono::steady_clock::now();
        bool adopted = false;
        std::string adoptedStatus;
        bool startWorker = false;
        uint64_t startGeneration = 0;
        uintptr_t startWorld = 0;
        uintptr_t startNamePool = 0;
        pid_t startPid = 0;
        bool startFilterUnknown = false;
        bool startClassLogDump = false;
        {
            std::lock_guard<std::mutex> lock(g_actorSnapshotMutex);
            const uint64_t generation =
                g_actorGeneration.load(std::memory_order_acquire);
            const uintptr_t currentNamePool = GName;
            const pid_t currentPid = game_pid;
            if (g_desiredActorNamePool != currentNamePool ||
                g_desiredActorPid != currentPid)
            {
                g_desiredActorNamePool = currentNamePool;
                g_desiredActorPid = currentPid;
                ClearNameCache();
            }
            if (g_pendingActorSnapshot.ready)
            {
                ActorRefreshResult &pending = g_pendingActorSnapshot;
                if (pending.generation == generation &&
                    pending.world == world &&
                    pending.namePool == currentNamePool &&
                    pending.pid == currentPid)
                {
                    g_actorCache.world = pending.world;
                    g_actorCache.namePool = pending.namePool;
                    g_actorCache.pid = pending.pid;
                    g_actorCache.builtAt = pending.builtAt;
                    g_actorCache.nextRefresh = pending.builtAt + kActorRefreshInterval;
                    g_actorCache.actors = std::move(pending.actors);
                    adoptedStatus = std::move(pending.status);
                    adopted = true;
                }
                pending = ActorRefreshResult{};
            }
            const bool frontMatches = g_actorCache.world == world &&
                g_actorCache.namePool == currentNamePool &&
                g_actorCache.pid == currentPid;
            if (!frontMatches)
            {
                g_actorCache = ActorCache{};
            }
            else if (now - g_actorCache.builtAt > kActorSnapshotMaxAge)
            {
                // worker 卡住或驱动读超时：保留 key 和 inFlight，停止暴露旧指针。
                g_actorCache.actors.clear();
            }
            const bool due = !frontMatches || now >= g_actorCache.nextRefresh;
            const bool canScan = IsPointer(world) && currentPid > 0 &&
                currentNamePool != 0 && driver != nullptr;
            if (due && canScan)
            {
                const bool sameInflight = g_actorRefreshInFlight &&
                    g_inflightActorWorld == world &&
                    g_inflightActorNamePool == currentNamePool &&
                    g_inflightActorPid == currentPid;
                if (g_actorRefreshInFlight && !sameInflight)
                {
                    // 世界/进程/名称池已切换：作废旧 worker 的提交资格。
                    g_actorGeneration.fetch_add(1, std::memory_order_acq_rel);
                    g_actorRefreshInFlight = false;
                }
                if (!g_actorRefreshInFlight)
                {
                    startGeneration =
                        g_actorGeneration.load(std::memory_order_acquire);
                    g_actorRefreshInFlight = true;
                    g_inflightActorWorld = world;
                    g_inflightActorNamePool = currentNamePool;
                    g_inflightActorPid = currentPid;
                    startWorld = world;
                    startNamePool = currentNamePool;
                    startPid = currentPid;
                    startFilterUnknown = config.class_filter_unknown;
                    startClassLogDump = config.class_log_dump;
                    startWorker = true;
                }
            }
        }
        if (adopted)
            SetRuntimeStatus(adoptedStatus.c_str());
        if (startWorker)
        {
            std::thread worker([startWorld, startNamePool, startPid,
                                startFilterUnknown, startClassLogDump,
                                startGeneration]() {
                ActorRefreshResult result;
                if (!BuildActorSnapshot(startWorld, startNamePool, startPid,
                                        startFilterUnknown, startClassLogDump,
                                        startGeneration, result))
                    return;
                result.builtAt = std::chrono::steady_clock::now();
                std::lock_guard<std::mutex> lock(g_actorSnapshotMutex);
                if (result.generation !=
                    g_actorGeneration.load(std::memory_order_acquire))
                    return;
                result.ready = true;
                g_pendingActorSnapshot = std::move(result);
                g_actorRefreshInFlight = false;
            });
            worker.detach();
        }
        return g_actorCache.actors;
    }

    uintptr_t RecoverWorldViaObjects(pid_t pid,
                                     uintptr_t ue4,
                                     uintptr_t namePool,
                                     char *detail,
                                     size_t detailSize)
    {
        if (pid <= 0 || ue4 == 0 || Offset::Module::GUObject == 0)
        {
            if (detail != nullptr && detailSize > 0)
                std::snprintf(detail, detailSize, "world-recover 未就绪");
            return 0;
        }
        const uintptr_t resolvedNamePool =
            namePool != 0 ? namePool : (ue4 + Offset::Module::GName);
        RecoverProbeContext probeCtx{pid, resolvedNamePool};
        return qingqingliyuan::FindWorldViaActorOuter(
            pid, ue4, ue4 + 0x40000000ULL, Offset::Module::GUObject,
            IsPlayerLikeObject, &probeCtx, detail, detailSize);
    }

    uintptr_t RecoverWorldViaObjects(char *detail, size_t detailSize)
    {
        return RecoverWorldViaObjects(game_pid, libUE4, GName, detail, detailSize);
    }

    void Reset()
    {
        g_frameNumber = -1;
        g_frameValid = false;
        g_frame = FrameContext{};
        g_bigMapFrameNumber = -1;
        g_bigMapValid = false;
        g_bigMapInfo = BigMapInfo{};
        // v28: 作废在途 worker 及其未发布结果；不 join，Reset 不等待驱动读。
        {
            std::lock_guard<std::mutex> lock(g_actorSnapshotMutex);
            g_actorGeneration.fetch_add(1, std::memory_order_acq_rel);
            g_actorRefreshInFlight = false;
            g_inflightActorWorld = 0;
            g_inflightActorNamePool = 0;
            g_inflightActorPid = 0;
            g_desiredActorNamePool = 0;
            g_desiredActorPid = 0;
            g_pendingActorSnapshot = ActorRefreshResult{};
            g_actorCache = ActorCache{};
            ClearNameCache();
        }
        SetRuntimeStatus("已重置");
    }

    void SetFovScale(float scale)
    {
        if (!std::isfinite(scale))
            return;
        g_fov_scale = std::clamp(scale, 0.50f, 2.00f);
    }

    float GetFovScale()
    {
        return g_fov_scale;
    }

    const char *ProjectionDiag()
    {
        if (g_projectionDiagData.valid && g_projectionDiagData.dirty)
        {
            g_projectionDiagData.dirty = false;
            std::snprintf(
                g_projectionDiag,
                sizeof(g_projectionDiag),
                "fov=%.1f aspect=%.2f tanX=%.3f tanY=%.3f focalX=%.1f focalY=%.1f scale=%.2f",
                g_projectionDiagData.fov,
                g_projectionDiagData.aspect,
                g_projectionDiagData.tanX,
                g_projectionDiagData.tanY,
                g_projectionDiagData.focalX,
                g_projectionDiagData.focalY,
                g_projectionDiagData.scale);
        }
        return g_projectionDiag;
    }

    void ProbeHudButtonViews(const FrameContext &frame, bool enabled)
    {
        if (!enabled)
        {
            std::lock_guard<std::mutex> lock(g_hudProbeMutex);
            if (g_hudProbeStatus.enabled)
            {
                g_hudProbeStatus = HudButtonProbeStatus{};
                std::snprintf(g_hudProbeStatus.summary,
                              sizeof(g_hudProbeStatus.summary),
                              "未开启");
            }
            return;
        }

        const int curFrame = ImGui::GetFrameCount();
        if (curFrame - g_hudProbeLastFrame < 30 && curFrame >= g_hudProbeLastFrame)
            return;
        g_hudProbeLastFrame = curFrame;

        HudButtonProbeStatus next{};
        next.enabled = true;
        if (!driver || !IsPointer(frame.controller) || !GName)
        {
            std::snprintf(next.summary, sizeof(next.summary), "控制器/GName 未就绪");
            std::lock_guard<std::mutex> lock(g_hudProbeMutex);
            g_hudProbeStatus = next;
            return;
        }

        const uintptr_t myHUD =
            driver->read<uintptr_t>(frame.controller + Offset::PlayerController::MyHUD);
        const uintptr_t hudManager =
            IsPointer(myHUD) ? driver->read<uintptr_t>(myHUD + Offset::HUD::NewHudManager) : 0;
        const uintptr_t hudEntity =
            IsPointer(hudManager) ? driver->read<uintptr_t>(hudManager + Offset::HUD::HudEntity) : 0;
        if (!IsPointer(hudEntity))
        {
            std::snprintf(next.summary, sizeof(next.summary), "HudEntity 未就绪");
            std::lock_guard<std::mutex> lock(g_hudProbeMutex);
            g_hudProbeStatus = next;
            return;
        }

        next.hudReady = true;
        const uintptr_t elements =
            driver->read<uintptr_t>(hudEntity + Offset::HUD::HudControllerMap);
        const int count =
            driver->read<int>(hudEntity + Offset::HUD::HudControllerMap + sizeof(uintptr_t));
        if (IsPointer(elements) && count > 0 && count <= kHudControllerMapMaxCount)
        {
            std::unordered_set<uintptr_t> seenCtrl;
            std::unordered_set<uintptr_t> seenView;
            for (int i = 0; i < count; ++i)
            {
                const uintptr_t controller = driver->read<uintptr_t>(
                    elements +
                    Offset::HUD::HudControllerMapValue +
                    static_cast<uintptr_t>(i) * Offset::HUD::HudControllerMapStride);
                if (controller < kMinHudController ||
                    !IsPointer(controller) ||
                    !seenCtrl.emplace(controller).second)
                {
                    continue;
                }
                for (uintptr_t off : Offset::HUD::HudControllerViewOffsets)
                {
                    const uintptr_t view = driver->read<uintptr_t>(controller + off);
                    if (!IsPointer(view) || !seenView.emplace(view).second)
                        continue;
                    const std::string vn = ObjectName(view);
                    const std::string cn = ObjectClassName(view);
                    const auto contains = [&](const char *kw) {
                        return vn.find(kw) != std::string::npos ||
                               cn.find(kw) != std::string::npos;
                    };
                    if (!next.jumpButtonFound &&
                        (contains("DFMMobileJumpButtonHudView") || contains("JumpButton")))
                    {
                        next.jumpButtonFound = true;
                        next.jumpView = view;
                        next.jumpVisibility = driver->read<uint8_t>(view + Offset::Widget::Visibility);
                    }
                    if (!next.fireButtonFound &&
                        (contains("DFMLeftFireButtonNew") || contains("FireButton")))
                    {
                        next.fireButtonFound = true;
                        next.fireView = view;
                        next.fireVisibility = driver->read<uint8_t>(view + Offset::Widget::Visibility);
                    }
                    if (next.jumpButtonFound && next.fireButtonFound)
                        break;
                }
                if (next.jumpButtonFound && next.fireButtonFound)
                    break;
            }
        }

        std::snprintf(
            next.summary,
            sizeof(next.summary),
            "Jump=%s(vis=%u) Fire=%s(vis=%u)",
            next.jumpButtonFound ? "命中" : "未见",
            static_cast<unsigned int>(next.jumpVisibility),
            next.fireButtonFound ? "命中" : "未见",
            static_cast<unsigned int>(next.fireVisibility));

        std::lock_guard<std::mutex> lock(g_hudProbeMutex);
        g_hudProbeStatus = next;
    }

    HudButtonProbeStatus GetHudButtonProbeStatus()
    {
        std::lock_guard<std::mutex> lock(g_hudProbeMutex);
        return g_hudProbeStatus;
    }

    std::string GetActorClassName(uintptr_t actor)
    {
        if (!IsPointer(actor))
            return {};
        return ObjectClassName(actor);
    }
}
