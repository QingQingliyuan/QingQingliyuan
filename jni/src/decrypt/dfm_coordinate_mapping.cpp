#include "decrypt/dfm_coordinate_mapping.h"

#ifdef __ANDROID__
#include "emu/emu_log.h"
#include <dlfcn.h>
#include <sys/system_properties.h>
#endif

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>

#ifndef __ANDROID__
#ifndef EMU_LOGI
#define EMU_LOGI(...) ((void)0)
#endif
#endif

namespace dfm::coord
{
namespace
{

constexpr float kMaxWorldCoordCm = 100000.0f;

// 参考工作模块与算法标签（纯本地诊断标识，不引入第三方二进制）
constexpr const char *kWorkerLibraryName = "libWorkerCoordinates.so";

bool IsFiniteVec(const Vec3 &v) noexcept
{
    return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z);
}

bool IsZeroOrOriginSentinel(const Vec3 &v) noexcept
{
    if (std::fabs(v.x) <= 1.0f &&
        std::fabs(v.y) <= 1.0f &&
        std::fabs(v.z) <= 1.0f)
    {
        return true;
    }
    if (std::fabs(v.x - 100.0f) < 2.0f &&
        std::fabs(v.y - 100.0f) < 2.0f)
    {
        return true;
    }
    return false;
}

float DistanceSqCm(const Vec3 &a, const Vec3 &b) noexcept
{
    const float dx = a.x - b.x;
    const float dy = a.y - b.y;
    const float dz = a.z - b.z;
    return dx * dx + dy * dy + dz * dz;
}

float DistanceCm(const Vec3 &a, const Vec3 &b) noexcept
{
    const float dx = a.x - b.x;
    const float dy = a.y - b.y;
    const float dz = a.z - b.z;
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

int QueryAndroidApiLevel() noexcept
{
#ifdef __ANDROID__
    static int cached = -1;
    if (cached >= 0)
        return cached;
    char buf[PROP_VALUE_MAX]{};
    if (__system_property_get("ro.build.version.sdk", buf) > 0)
    {
        const int parsed = std::atoi(buf);
        if (parsed > 0)
        {
            cached = parsed;
            return cached;
        }
    }
    cached = 0;
    return cached;
#else
    return 0;
#endif
}

bool ProbeWorkerCoordinatesLoaded() noexcept
{
#ifdef __ANDROID__
    static int cached = -1;
    if (cached >= 0)
        return cached != 0;
    void *handle = ::dlopen(kWorkerLibraryName, RTLD_LAZY | RTLD_NOLOAD);
    if (handle != nullptr)
    {
        ::dlclose(handle);
        cached = 1;
        return true;
    }
    cached = 0;
    return false;
#else
    (void)kWorkerLibraryName;
    return false;
#endif
}

const char *RegionSlug(int regionCode) noexcept
{
    switch (regionCode)
    {
    case 1: return "dfm-cn";
    case 2: return "dfm-global";
    case 3: return "dfm-tw";
    case 4: return "dfm-vn";
    default: return "dfm-auto";
    }
}

const char *DecisionName(const MappingResult &res) noexcept
{
    if (res.valid)
    {
        if (res.heldLastGood)
            return "hold_last_good";
        return "accept";
    }
    return "reject";
}

struct ActorHistory
{
    bool hasLastGood = false;
    Vec3 lastGoodPos{};
    std::uint64_t lastGoodFrame = 0;
    CoordinateSource lastSource = CoordinateSource::None;
    std::uint32_t suppressedStreak = 0;
    std::uint64_t lastSeenFrame = 0;
    bool hasLogged = false;
    CoordinateSource lastLoggedSource = CoordinateSource::None;
    CoordinateStatus lastLoggedStatus = CoordinateStatus::Ok;
    RejectReason lastLoggedReject = RejectReason::None;
    std::uint64_t lastLogFrame = 0;
    // v53 速度门禁：疑似跳变候选的连续自洽计数
    std::uint32_t pendingJumpCount = 0;
    Vec3 pendingJumpPos{};
    std::uint64_t pendingJumpFrame = 0;
    std::uint64_t pendingJumpStartFrame = 0;
    // v54: 记录“上一次真正变化的原始采样”。重复读到的同一坐标不是新位移，
    // 不能按 1 帧去算速度，否则低速平滑移动也会被误判为跳变。
    bool hasLastRawSample = false;
    Vec3 lastRawSamplePos{};
    std::uint64_t lastRawSampleFrame = 0;
    CoordinateSource lastRawSampleSource = CoordinateSource::None;
};

struct LastDiagMeta
{
    bool hasRecord = false;
    bool dirty = false;
    std::uintptr_t actor = 0;
    std::uintptr_t root = 0;
    std::uintptr_t mesh = 0;
    int regionCode = 0;
    MappingResult result{};
    bool hasBeginFrameDefault = false;
    int beginFrameRegionCode = 0;
};

struct EngineStorage
{
    mutable std::mutex mutex;
    std::unordered_map<std::uintptr_t, ActorHistory> history;
    MappingDiagnostics diag{};
    LastDiagMeta diagMeta{};
    CoordinateSource lastLoggedSource = CoordinateSource::None;
    CoordinateStatus lastLoggedStatus = CoordinateStatus::Ok;
    RejectReason lastLoggedReject = RejectReason::None;
    std::uint64_t lastLogFrame = 0;
};

enum class GateVerdict
{
    Accept,
    Hold,
};

// v54 速度门禁核心：按“原始采样变化”的实际帧间隔计算速度。
// 重复读到的同一坐标只视为持续观测，不计为新位移；只有位移速度超过上限才进入疑似态。
// 疑似态下必须连续自洽并保持 reanchorFrames 帧才重新锚定；期间若候选回到 lastGood 立即解除。
GateVerdict EvaluateVelocityGate(ActorHistory &hist,
                                 CoordinateSource source,
                                 const Vec3 &position,
                                 std::uint64_t frameIndex,
                                 float maxSpeedCmPerSec,
                                 std::uint32_t reanchorFrames,
                                 float &outRefErr) noexcept
{
    outRefErr = hist.hasLastGood ? DistanceCm(position, hist.lastGoodPos) : 0.0f;
    if (hist.hasLastRawSample && hist.lastRawSampleSource != source)
    {
        hist.hasLastRawSample = false;
        hist.pendingJumpCount = 0;
        hist.pendingJumpStartFrame = 0;
    }

    const bool hadRaw = hist.hasLastRawSample;
    const bool newSample =
        !hadRaw || DistanceSqCm(position, hist.lastRawSamplePos) > (0.05f * 0.05f);
    std::uint64_t sampleDtFrames = 1;
    if (newSample)
    {
        if (hadRaw && frameIndex > hist.lastRawSampleFrame)
            sampleDtFrames = frameIndex - hist.lastRawSampleFrame;
        hist.lastRawSamplePos = position;
        hist.lastRawSampleFrame = frameIndex;
        hist.hasLastRawSample = true;
        hist.lastRawSampleSource = source;
    }

    const std::uint32_t need = reanchorFrames > 0 ? reanchorFrames : 24;
    const double maxSpeed = static_cast<double>(maxSpeedCmPerSec);

    if (hist.pendingJumpCount > 0)
    {
        if (!newSample)
        {
            // 同一疑似坐标持续出现：按保持时间决定是否认可为真实重定位。
            if (frameIndex > hist.pendingJumpStartFrame &&
                frameIndex - hist.pendingJumpStartFrame >= need)
            {
                hist.pendingJumpCount = 0;
                return GateVerdict::Accept;
            }
            return GateVerdict::Hold;
        }

        // 回到上一有效坐标：立即解除疑似态。
        if (hist.hasLastGood && outRefErr <= 0.05f)
        {
            hist.pendingJumpCount = 0;
            outRefErr = 0.0f;
            return GateVerdict::Accept;
        }

        const std::uint64_t pdtFrames =
            frameIndex > hist.pendingJumpFrame ? frameIndex - hist.pendingJumpFrame : 1;
        const double pspeed =
            static_cast<double>(DistanceCm(position, hist.pendingJumpPos)) /
            (static_cast<double>(pdtFrames) / 120.0);
        if (pspeed <= maxSpeed * 1.5)
        {
            ++hist.pendingJumpCount;
            // 连续自洽的新采样：保持原始起始帧，累计保持时间
        }
        else
        {
            // 在多个远距离假值之间来回跳：重新开始计时
            hist.pendingJumpCount = 1;
            hist.pendingJumpStartFrame = frameIndex;
        }
        hist.pendingJumpPos = position;
        hist.pendingJumpFrame = frameIndex;
        if (frameIndex > hist.pendingJumpStartFrame &&
            frameIndex - hist.pendingJumpStartFrame >= need)
        {
            hist.pendingJumpCount = 0;
            return GateVerdict::Accept;
        }
        return GateVerdict::Hold;
    }

    if (!newSample || !hist.hasLastGood)
        return GateVerdict::Accept;

    const double speedCmPerSec =
        static_cast<double>(outRefErr) /
        (static_cast<double>(sampleDtFrames) / 120.0);
    if (speedCmPerSec <= maxSpeed)
        return GateVerdict::Accept;

    hist.pendingJumpCount = 1;
    hist.pendingJumpPos = position;
    hist.pendingJumpStartFrame = frameIndex;
    hist.pendingJumpFrame = frameIndex;
    return GateVerdict::Hold;
}

void PopulateDiagStringsLocked(const EngineStorage &st, MappingDiagnostics &out)
{
    if (st.diagMeta.hasRecord)
    {
        const MappingResult &res = st.diagMeta.result;
        const char *srcSlug = SourceSlug(res.source);
        const char *decision = DecisionName(res);
        const char *rejectSlug = RejectReasonName(res.rejectReason);

        std::snprintf(
            out.sessionField,
            sizeof(out.sessionField),
            "session=%llu frame=%llu api=%d",
            static_cast<unsigned long long>(out.sessionId),
            static_cast<unsigned long long>(out.frameIndex),
            out.androidApiLevel);
        std::snprintf(
            out.entryField,
            sizeof(out.entryField),
            "actor=0x%llX source=%s decision=%s",
            static_cast<unsigned long long>(st.diagMeta.actor),
            srcSlug,
            decision);
        std::snprintf(
            out.executionField,
            sizeof(out.executionField),
            "execution=%s reject=%s jump_sup=%d hold=%d",
            StatusName(res.status),
            rejectSlug,
            res.jumpSuppressed ? 1 : 0,
            res.heldLastGood ? 1 : 0);
        std::snprintf(
            out.outputField,
            sizeof(out.outputField),
            "candidate_xyz=(%.1f,%.1f,%.1f) final_xyz=(%.1f,%.1f,%.1f) ref_err=%.1fcm ref_age=%u",
            res.candidatePosition.x,
            res.candidatePosition.y,
            res.candidatePosition.z,
            res.position.x,
            res.position.y,
            res.position.z,
            res.reference_error,
            static_cast<unsigned int>(res.reference_age));
        std::snprintf(
            out.contextField,
            sizeof(out.contextField),
            "context=root:0x%llX,mesh:0x%llX,region:%s,udp:%s,coord:%s",
            static_cast<unsigned long long>(st.diagMeta.root),
            static_cast<unsigned long long>(st.diagMeta.mesh),
            RegionSlug(st.diagMeta.regionCode),
            InterpreterStateName(out.udpInterpreterState),
            InterpreterStateName(out.coordInterpreterState));
    }
    else if (st.diagMeta.hasBeginFrameDefault)
    {
        std::snprintf(
            out.sessionField,
            sizeof(out.sessionField),
            "session=%llu frame=%llu api=%d",
            static_cast<unsigned long long>(out.sessionId),
            static_cast<unsigned long long>(out.frameIndex),
            out.androidApiLevel);
        std::snprintf(
            out.contextField,
            sizeof(out.contextField),
            "context=region:%s,udp:%s,coord:%s",
            RegionSlug(st.diagMeta.beginFrameRegionCode),
            InterpreterStateName(out.udpInterpreterState),
            InterpreterStateName(out.coordInterpreterState));
    }
}

void FormatAndMaybeLog(EngineStorage &st,
                       std::uintptr_t actor,
                       std::uintptr_t root,
                       std::uintptr_t mesh,
                       const MappingResult &res,
                       int regionCode,
                       bool enableCoordLog,
                       ActorHistory *knownHist = nullptr)
{
    st.diagMeta.hasRecord = true;
    st.diagMeta.dirty = true;
    st.diagMeta.actor = actor;
    st.diagMeta.root = root;
    st.diagMeta.mesh = mesh;
    st.diagMeta.regionCode = regionCode;
    st.diagMeta.result = res;

    if (!enableCoordLog)
        return;

    bool changed = false;
    bool periodic = false;
    if (actor != 0)
    {
        ActorHistory *logHistPtr = knownHist;
        if (logHistPtr != nullptr)
        {
            logHistPtr->lastSeenFrame = st.diag.frameIndex;
            changed = !logHistPtr->hasLogged ||
                      res.source != logHistPtr->lastLoggedSource ||
                      res.status != logHistPtr->lastLoggedStatus ||
                      res.rejectReason != logHistPtr->lastLoggedReject;
            const std::uint64_t periodicInterval = res.valid ? 120ULL : 600ULL;
            periodic = logHistPtr->lastLogFrame == 0 ||
                       (st.diag.frameIndex > logHistPtr->lastLogFrame &&
                        st.diag.frameIndex - logHistPtr->lastLogFrame >= periodicInterval);
            if (!changed && !periodic)
                return;
            logHistPtr->hasLogged = true;
            logHistPtr->lastLoggedSource = res.source;
            logHistPtr->lastLoggedStatus = res.status;
            logHistPtr->lastLoggedReject = res.rejectReason;
            logHistPtr->lastLogFrame = st.diag.frameIndex;
        }
        else if (st.history.size() > 512 && st.history.find(actor) == st.history.end())
        {
            for (auto it = st.history.begin(); it != st.history.end();)
            {
                if (st.diag.frameIndex > it->second.lastSeenFrame &&
                    st.diag.frameIndex - it->second.lastSeenFrame > 120)
                {
                    it = st.history.erase(it);
                }
                else
                {
                    ++it;
                }
            }
        }
        if (logHistPtr == nullptr && (st.history.size() < 1024 || st.history.find(actor) != st.history.end()))
        {
            ActorHistory &logHist = st.history[actor];
            logHist.lastSeenFrame = st.diag.frameIndex;
            changed = !logHist.hasLogged ||
                      res.source != logHist.lastLoggedSource ||
                      res.status != logHist.lastLoggedStatus ||
                      res.rejectReason != logHist.lastLoggedReject;
            const std::uint64_t periodicInterval = res.valid ? 120ULL : 600ULL;
            periodic = logHist.lastLogFrame == 0 ||
                       (st.diag.frameIndex > logHist.lastLogFrame &&
                        st.diag.frameIndex - logHist.lastLogFrame >= periodicInterval);
            if (!changed && !periodic)
                return;
            logHist.hasLogged = true;
            logHist.lastLoggedSource = res.source;
            logHist.lastLoggedStatus = res.status;
            logHist.lastLoggedReject = res.rejectReason;
            logHist.lastLogFrame = st.diag.frameIndex;
        }
        else if (logHistPtr == nullptr)
        {
            changed =
                res.source != st.lastLoggedSource ||
                res.status != st.lastLoggedStatus ||
                res.rejectReason != st.lastLoggedReject;
            periodic =
                st.lastLogFrame == 0 ||
                (st.diag.frameIndex > st.lastLogFrame &&
                 st.diag.frameIndex - st.lastLogFrame >= 120);
            if (!changed && !periodic)
                return;
        }
    }
    else
    {
        changed =
            res.source != st.lastLoggedSource ||
            res.status != st.lastLoggedStatus ||
            res.rejectReason != st.lastLoggedReject;
        periodic =
            st.lastLogFrame == 0 ||
            (st.diag.frameIndex > st.lastLogFrame &&
             st.diag.frameIndex - st.lastLogFrame >= 120);
        if (!changed && !periodic)
            return;
    }

    st.lastLoggedSource = res.source;
    st.lastLoggedStatus = res.status;
    st.lastLoggedReject = res.rejectReason;
    st.lastLogFrame = st.diag.frameIndex;

    PopulateDiagStringsLocked(st, st.diag);
    st.diagMeta.dirty = false;
    const char *srcSlug = SourceSlug(res.source);
    const char *decision = DecisionName(res);
    const char *rejectSlug = RejectReasonName(res.rejectReason);

    EMU_LOGI("dfm-coordinate source=%s decision=%s candidate_xyz=(%.1f,%.1f,%.1f) "
             "final_xyz=(%.1f,%.1f,%.1f) reject=%s | %s | actor=0x%llX | "
             "execution=%s ref_err=%.1fcm ref_age=%u jump_sup=%d hold=%d | %s",
             srcSlug,
             decision,
             res.candidatePosition.x,
             res.candidatePosition.y,
             res.candidatePosition.z,
             res.position.x,
             res.position.y,
             res.position.z,
             rejectSlug,
             st.diag.sessionField,
             static_cast<unsigned long long>(actor),
             StatusName(res.status),
             res.reference_error,
             static_cast<unsigned int>(res.reference_age),
             res.jumpSuppressed ? 1 : 0,
             res.heldLastGood ? 1 : 0,
             st.diag.contextField);
}

void RecordRejectCounter(EngineStorage &st, RejectReason reason) noexcept
{
    if (reason == RejectReason::Range)
    {
        ++st.diag.rangeRejectedCount;
        ++st.diag.invalidRejectedCount;
        ++st.diag.totalInvalidRejectedCount;
    }
    else if (reason == RejectReason::Nan)
    {
        ++st.diag.nanRejectedCount;
        ++st.diag.invalidRejectedCount;
        ++st.diag.totalInvalidRejectedCount;
    }
    else if (reason == RejectReason::Jump)
    {
        ++st.diag.countJumpSuppressed;
        ++st.diag.totalJumpSuppressed;
    }
}

void BeginFrameImpl(EngineStorage &st,
                    std::uint64_t frameIndex,
                    std::uint64_t sessionId,
                    int regionCode,
                    InterpreterState udpState,
                    InterpreterState coordState,
                    int apiLevel)
{
    std::lock_guard<std::mutex> lock(st.mutex);

    if (st.diag.sessionId != 0 && st.diag.sessionId != sessionId)
    {
        st.diag.lastStatus = CoordinateStatus::SessionReplaced;
        st.history.clear();
        EMU_LOGI("dfm-coordinate session=%llu -> %llu (%s)",
                 static_cast<unsigned long long>(st.diag.sessionId),
                 static_cast<unsigned long long>(sessionId),
                 StatusName(CoordinateStatus::SessionReplaced));
    }

    st.diag.sessionId = sessionId;
    st.diag.frameIndex = frameIndex;
    st.diag.androidApiLevel = apiLevel;
    st.diag.udpInterpreterState = udpState;
    st.diag.coordInterpreterState = coordState;

    st.diag.resolvedCount = 0;
    st.diag.failedCount = 0;
    st.diag.invalidRejectedCount = 0;
    st.diag.rangeRejectedCount = 0;
    st.diag.nanRejectedCount = 0;
    st.diag.countUdp = 0;
    st.diag.countCoordInterp = 0;
    st.diag.countRepMovement = 0;
    st.diag.countRoot = 0;
    st.diag.countMesh = 0;
    st.diag.countLastGoodHold = 0;
    st.diag.countBreakpoint = 0;
    st.diag.countEmu = 0;
    st.diag.countJumpSuppressed = 0;

    if (st.history.size() > 512)
    {
        for (auto it = st.history.begin(); it != st.history.end();)
        {
            if (frameIndex > it->second.lastSeenFrame &&
                frameIndex - it->second.lastSeenFrame > 120)
            {
                it = st.history.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    if (!st.diagMeta.hasRecord && !st.diagMeta.hasBeginFrameDefault)
    {
        st.diagMeta.hasBeginFrameDefault = true;
        st.diagMeta.beginFrameRegionCode = regionCode;
        st.diagMeta.dirty = true;
    }
}

} // namespace

struct MappingEngine::Impl
{
    EngineStorage storage;
};

MappingEngine::MappingEngine() : impl_(std::make_unique<Impl>()) {}
MappingEngine::~MappingEngine() = default;

bool IsReasonableCoordinate(const Vec3 &v, RejectReason *outReason) noexcept
{
    if (!IsFiniteVec(v))
    {
        if (outReason)
            *outReason = RejectReason::Nan;
        return false;
    }
    if (IsZeroOrOriginSentinel(v))
    {
        if (outReason)
            *outReason = RejectReason::Range;
        return false;
    }
    if (std::fabs(v.x) > kMaxWorldCoordCm ||
        std::fabs(v.y) > kMaxWorldCoordCm ||
        std::fabs(v.z) > kMaxWorldCoordCm)
    {
        if (outReason)
            *outReason = RejectReason::Range;
        return false;
    }
    if (outReason)
        *outReason = RejectReason::None;
    return true;
}

void MappingEngine::BeginFrame(std::uint64_t frameIndex,
                               std::uint64_t sessionId,
                               int regionCode,
                               bool udpEnabled,
                               bool udpDecoding,
                               bool coordInterpEnabled)
{
    const int apiLevel = QueryAndroidApiLevel();
    InterpreterState udpState = InterpreterState::Unavailable;
    if (udpEnabled)
        udpState = udpDecoding ? InterpreterState::Ready : InterpreterState::UdpUnavailable;

    InterpreterState coordState = InterpreterState::Unavailable;
    if (coordInterpEnabled)
    {
        if (apiLevel > 0 && apiLevel < 30)
            coordState = InterpreterState::Api30Required;
        else if (ProbeWorkerCoordinatesLoaded())
            coordState = InterpreterState::Ready;
    }
    BeginFrameImpl(impl_->storage, frameIndex, sessionId, regionCode, udpState, coordState, apiLevel);
}

void MappingEngine::BeginSimulatedFrame(std::uint64_t frameIndex,
                                        std::uint64_t sessionId,
                                        int regionCode,
                                        InterpreterState udpState,
                                        InterpreterState coordState,
                                        int simulatedApiLevel)
{
    BeginFrameImpl(impl_->storage, frameIndex, sessionId, regionCode, udpState, coordState, simulatedApiLevel);
}

MappingResult MappingEngine::Resolve(const MappingInput &input)
{
    EngineStorage &st = impl_->storage;
    std::lock_guard<std::mutex> lock(st.mutex);

    MappingResult result{};
    if (input.actor == 0 || !IsFiniteVec(input.observer))
    {
        result.status = CoordinateStatus::ContextMismatch;
        result.rejectReason = !IsFiniteVec(input.observer)
            ? RejectReason::Nan
            : RejectReason::Unavailable;
        RecordRejectCounter(st, result.rejectReason);
        ++st.diag.failedCount;
        st.diag.lastStatus = result.status;
        st.diag.lastRejectReason = result.rejectReason;
        FormatAndMaybeLog(st, input.actor, input.root, input.mesh, result,
                          input.regionCode, input.enableCoordLog);
        return result;
    }

    if (st.diag.sessionId != 0 && input.sessionId != 0 &&
        st.diag.sessionId != input.sessionId)
    {
        result.status = CoordinateStatus::SessionReplaced;
        st.diag.lastStatus = result.status;
    }

    struct Slot
    {
        CoordinateSource source;
        const CandidatePoint *cand;
    };

    Slot order[5]{};
    int orderCount = 0;

    const auto pushSlot = [&](CoordinateSource s, const CandidatePoint &c) {
        if (orderCount < 5)
            order[orderCount++] = {s, &c};
    };

    switch (input.sourcePriorityMode)
    {
    case 1: // 引擎世界优先（Mesh / Root -> ReplicatedMovement -> 解释器）
        pushSlot(CoordinateSource::MeshComponentToWorld, input.meshComponent);
        pushSlot(CoordinateSource::RootComponent, input.rootComponent);
        pushSlot(CoordinateSource::ReplicatedMovement, input.replicatedMovement);
        pushSlot(CoordinateSource::CoordinateDfmInterpreter, input.coordInterpreter);
        pushSlot(CoordinateSource::DfmUdpInterpreter, input.udpInterpreter);
        break;
    case 2: // 仅 ReplicatedMovement + LastGoodHold
        pushSlot(CoordinateSource::ReplicatedMovement, input.replicatedMovement);
        break;
    case 3: // 仅解释器（UDP -> Coordinate）
        pushSlot(CoordinateSource::DfmUdpInterpreter, input.udpInterpreter);
        pushSlot(CoordinateSource::CoordinateDfmInterpreter, input.coordInterpreter);
        break;
    case 0: // QingQingliyuan DFM 默认优先级：DFM 解释器 / UDP -> ReplicatedMovement -> RootComponent -> Mesh
    default:
        pushSlot(CoordinateSource::DfmUdpInterpreter, input.udpInterpreter);
        pushSlot(CoordinateSource::CoordinateDfmInterpreter, input.coordInterpreter);
        pushSlot(CoordinateSource::ReplicatedMovement, input.replicatedMovement);
        pushSlot(CoordinateSource::RootComponent, input.rootComponent);
        pushSlot(CoordinateSource::MeshComponentToWorld, input.meshComponent);
        break;
    }

    ActorHistory &hist = st.history[input.actor];
    hist.lastSeenFrame = input.frameIndex;

    const float thresholdCm = std::max(10.0f, input.jumpThresholdCm);
    std::uint32_t maxHold = std::max<std::uint32_t>(1, input.holdMaxFrames);
    if (input.allowJumpSuppression && input.maxSpeedCmPerSec > 0.0f)
    {
        // 速度门禁的疑似态至少要覆盖 reanchor 窗口，否则 hold 先过期会把
        // “保持上一有效坐标”变成短暂有效后直接丢目标。
        const std::uint32_t reanchorNeed =
            input.reanchorFrames > 0 ? input.reanchorFrames : 24;
        maxHold = std::max(maxHold, reanchorNeed + 2);
    }
    const bool holdWindowOk =
        hist.hasLastGood &&
        input.frameIndex >= hist.lastGoodFrame &&
        (input.frameIndex - hist.lastGoodFrame) <= maxHold;

    // 参考坐标：只采信有效、有限、合理范围内的候选或 lastGood（绝不用非法中间值当参考）
    bool hasReference = false;
    Vec3 referencePos{};
    const auto acceptReference = [&](const CandidatePoint &c) -> bool {
        if (!c.available)
            return false;
        Vec3 v = c.position;
        if (!IsReasonableCoordinate(v))
            return false;
        v.z += input.coordinateCompensation;
        if (!IsReasonableCoordinate(v))
            return false;
        referencePos = v;
        return true;
    };
    if (acceptReference(input.rootComponent) ||
        acceptReference(input.meshComponent) ||
        acceptReference(input.replicatedMovement))
    {
        hasReference = true;
    }
    else if (hist.hasLastGood && IsReasonableCoordinate(hist.lastGoodPos))
    {
        referencePos = hist.lastGoodPos;
        hasReference = true;
    }

    CoordinateSource pickedSource = CoordinateSource::None;
    Vec3 pickedPos{};
    Vec3 pickedRawPos{};
    bool foundFresh = false;
    float pickedJumpCm = 0.0f;

    RejectReason firstRejectReason = RejectReason::None;
    Vec3 firstRejectedCandidate{};
    float firstRejectedJumpCm = 0.0f;
    bool hadJumpRejection = false;

    const bool udpInterpreterAvailable =
        input.udpEnabled && input.udpRunningOk;
    const bool coordInterpreterAvailable =
        input.coordInterpEnabled &&
        st.diag.coordInterpreterState == InterpreterState::Ready;

    for (int i = 0; i < orderCount; ++i)
    {
        const CoordinateSource slotSource = order[i].source;
        const CandidatePoint *cand = order[i].cand;
        if (cand == nullptr || !cand->available)
            continue;

        // 解释器未就绪时必须标记不可用，不得把中间值当解释器坐标
        if (slotSource == CoordinateSource::DfmUdpInterpreter &&
            !udpInterpreterAvailable)
        {
            continue;
        }
        if (slotSource == CoordinateSource::CoordinateDfmInterpreter &&
            !coordInterpreterAvailable)
        {
            continue;
        }

        const Vec3 rawPos = cand->position;
        RejectReason slotReject = RejectReason::None;
        if (!IsReasonableCoordinate(rawPos, &slotReject))
        {
            RecordRejectCounter(st, slotReject);
            if (firstRejectReason == RejectReason::None)
            {
                firstRejectReason = slotReject;
                firstRejectedCandidate = rawPos;
            }
            continue;
        }

        Vec3 adjustedPos = rawPos;
        adjustedPos.z += input.coordinateCompensation;
        if (!IsReasonableCoordinate(adjustedPos, &slotReject))
        {
            RecordRejectCounter(st, slotReject);
            if (firstRejectReason == RejectReason::None)
            {
                firstRejectReason = slotReject;
                firstRejectedCandidate = rawPos;
            }
            continue;
        }

        // v54 速度门禁：按原始采样变化的实际帧间隔换算 cm/s。重复读到的同一坐标
        // 不计为新位移；超过上限才进入疑似态，回退 LastGoodHold，保持 reanchorFrames
        // 帧且轨迹自洽才重新锚定。
        if (input.allowJumpSuppression && input.maxSpeedCmPerSec > 0.0f &&
            hist.hasLastGood && IsReasonableCoordinate(hist.lastGoodPos))
        {
            float gateErr = 0.0f;
            const GateVerdict verdict = EvaluateVelocityGate(
                hist, slotSource, adjustedPos, input.frameIndex,
                input.maxSpeedCmPerSec, input.reanchorFrames, gateErr);
            if (verdict == GateVerdict::Hold)
            {
                RecordRejectCounter(st, RejectReason::Jump);
                hadJumpRejection = true;
                if (firstRejectReason == RejectReason::None ||
                    firstRejectReason != RejectReason::Jump)
                {
                    firstRejectReason = RejectReason::Jump;
                    firstRejectedCandidate = rawPos;
                    firstRejectedJumpCm = gateErr;
                }
                continue;
            }
            pickedJumpCm = gateErr;
        }
        // 旧版逐帧 cm 门限：未启用速度门禁时保持原行为
        else if (input.allowJumpSuppression && holdWindowOk)
        {
            const float jumpCm = DistanceCm(adjustedPos, hist.lastGoodPos);
            if (jumpCm > thresholdCm)
            {
                RecordRejectCounter(st, RejectReason::Jump);
                hadJumpRejection = true;
                if (firstRejectReason == RejectReason::None ||
                    firstRejectReason != RejectReason::Jump)
                {
                    firstRejectReason = RejectReason::Jump;
                    firstRejectedCandidate = rawPos;
                    firstRejectedJumpCm = jumpCm;
                }
                continue;
            }
            pickedJumpCm = jumpCm;
        }

        pickedSource = slotSource;
        pickedPos = adjustedPos;
        pickedRawPos = rawPos;
        foundFresh = true;
        break;
    }

    if (foundFresh)
    {
        const float refErr = hasReference
            ? DistanceCm(pickedPos, referencePos)
            : pickedJumpCm;

        hist.hasLastGood = true;
        hist.lastGoodPos = pickedPos;
        hist.lastGoodFrame = input.frameIndex;
        hist.lastSource = pickedSource;
        hist.suppressedStreak = 0;
        hist.pendingJumpCount = 0;

        result.valid = true;
        result.position = pickedPos;
        result.candidatePosition = pickedRawPos;
        result.source = pickedSource;
        result.status = CoordinateStatus::Ok;
        result.rejectReason = RejectReason::None;
        result.jumpSuppressed = false;
        result.heldLastGood = false;
        result.reference_error = refErr;
        result.reference_age = 0;
    }
    else if (input.allowLastGoodHold &&
             holdWindowOk &&
             IsReasonableCoordinate(hist.lastGoodPos))
    {
        ++hist.suppressedStreak;
        result.valid = true;
        result.position = hist.lastGoodPos;
        result.candidatePosition = firstRejectedCandidate;
        result.source = CoordinateSource::LastGoodHold;
        result.status = hadJumpRejection
            ? CoordinateStatus::WindowUnchanged
            : CoordinateStatus::EntryReturnedUnavailable;
        result.rejectReason = (firstRejectReason != RejectReason::None)
            ? firstRejectReason
            : RejectReason::Unavailable;
        result.jumpSuppressed = hadJumpRejection;
        result.heldLastGood = true;
        result.reference_error = hadJumpRejection
            ? firstRejectedJumpCm
            : (hasReference ? DistanceCm(hist.lastGoodPos, referencePos) : 0.0f);
        result.reference_age = static_cast<std::uint32_t>(
            input.frameIndex - hist.lastGoodFrame);
        ++st.diag.countLastGoodHold;
        ++st.diag.totalLastGoodHold;
    }
    else
    {
        // 若 hold 窗口已过期，清除旧锚点，防止后续新位置被陈旧锚点永久卡死
        if (hist.hasLastGood && input.frameIndex >= hist.lastGoodFrame &&
            (input.frameIndex - hist.lastGoodFrame) > maxHold)
        {
            hist.hasLastGood = false;
        }
        result.valid = false;
        result.position = Vec3{0.0f, 0.0f, 0.0f};
        result.candidatePosition = firstRejectedCandidate;
        result.source = CoordinateSource::None;
        result.rejectReason = (firstRejectReason != RejectReason::None)
            ? firstRejectReason
            : RejectReason::Unavailable;
        if (input.coordInterpEnabled &&
            st.diag.coordInterpreterState != InterpreterState::Ready &&
            firstRejectReason == RejectReason::None)
        {
            result.status = CoordinateStatus::OutputReadFailed;
        }
        else
        {
            result.status = CoordinateStatus::EntryReturnedUnavailable;
        }
        result.jumpSuppressed = hadJumpRejection;
        result.heldLastGood = false;
        result.reference_error = hadJumpRejection ? firstRejectedJumpCm : 0.0f;
        result.reference_age = (hist.hasLastGood && input.frameIndex >= hist.lastGoodFrame)
            ? static_cast<std::uint32_t>(input.frameIndex - hist.lastGoodFrame)
            : 0;
    }

    st.diag.lastCandidate = result.candidatePosition;
    st.diag.lastRejectReason = result.rejectReason;

    if (result.valid)
    {
        ++st.diag.resolvedCount;
        ++st.diag.totalValidCount;
        st.diag.currentSource = result.source;
        st.diag.lastStatus = result.status;
        st.diag.lastReferenceError = result.reference_error;
        st.diag.lastReferenceAge = result.reference_age;
        st.diag.lastOutput = result.position;

        switch (result.source)
        {
        case CoordinateSource::DfmUdpInterpreter: ++st.diag.countUdp; break;
        case CoordinateSource::CoordinateDfmInterpreter: ++st.diag.countCoordInterp; break;
        case CoordinateSource::ReplicatedMovement: ++st.diag.countRepMovement; break;
        case CoordinateSource::RootComponent: ++st.diag.countRoot; break;
        case CoordinateSource::MeshComponentToWorld: ++st.diag.countMesh; break;
        default: break;
        }
    }
    else
    {
        ++st.diag.failedCount;
        st.diag.currentSource = CoordinateSource::None;
        st.diag.lastStatus = result.status;
        st.diag.lastReferenceError = result.reference_error;
        st.diag.lastReferenceAge = result.reference_age;
        st.diag.lastOutput = Vec3{0.0f, 0.0f, 0.0f};
    }

    FormatAndMaybeLog(st, input.actor, input.root, input.mesh, result,
                      input.regionCode, input.enableCoordLog, &hist);
    return result;
}

MappingResult MappingEngine::RecordExternalResult(std::uintptr_t actor,
                                                   std::uintptr_t root,
                                                   std::uintptr_t mesh,
                                                   CoordinateSource source,
                                                   const Vec3 &position,
                                                   std::uint64_t frameIndex,
                                                   std::uint64_t sessionId,
                                                   int regionCode,
                                                   bool enableCoordLog,
                                                   const ExternalGatePolicy &gate)
{
    EngineStorage &st = impl_->storage;
    std::lock_guard<std::mutex> lock(st.mutex);

    st.diag.sessionId = sessionId;
    st.diag.frameIndex = frameIndex;

    RejectReason rej = RejectReason::None;
    if (actor == 0 || !IsReasonableCoordinate(position, &rej))
    {
        if (actor == 0 && rej == RejectReason::None)
            rej = RejectReason::Unavailable;
        RecordRejectCounter(st, rej);
        ++st.diag.failedCount;
        st.diag.lastStatus = CoordinateStatus::EntryReturnedUnavailable;
        st.diag.lastRejectReason = rej;
        st.diag.lastCandidate = position;
        st.diag.lastOutput = Vec3{0.0f, 0.0f, 0.0f};

        MappingResult badRes{};
        badRes.valid = false;
        badRes.candidatePosition = position;
        badRes.source = CoordinateSource::None;
        badRes.status = CoordinateStatus::EntryReturnedUnavailable;
        badRes.rejectReason = rej;
        FormatAndMaybeLog(st, actor, root, mesh, badRes, regionCode, enableCoordLog);
        return badRes;
    }

    ActorHistory &hist = st.history[actor];
    hist.lastSeenFrame = frameIndex;

    // v54 速度门禁（外部直通路径）：断点解密结果此前绕过 MappingEngine::Resolve，
    // 导致 v53 的门禁只作用于 Mesh/Root 候选，Breakpoint 大跳变仍以 reject=none 放行。
    // 这里复用同一采样感知门禁：重复帧不算新位移，疑似跳变先回退上一有效坐标，
    // 只有连续保持 reanchorFrames 帧且轨迹自洽才重新锚定。
    const bool gateActive =
        gate.allowJumpSuppression &&
        gate.maxSpeedCmPerSec > 0.0f &&
        hist.hasLastGood &&
        IsReasonableCoordinate(hist.lastGoodPos);
    float refErr = 0.0f;
    bool jumpRejected = false;
    if (gateActive)
    {
        const GateVerdict verdict = EvaluateVelocityGate(
            hist, source, position, frameIndex,
            gate.maxSpeedCmPerSec, gate.reanchorFrames, refErr);
        jumpRejected = verdict == GateVerdict::Hold;
    }
    else if (hist.hasLastGood)
    {
        refErr = DistanceCm(position, hist.lastGoodPos);
    }

    if (jumpRejected)
    {
        std::uint32_t maxHold = std::max<std::uint32_t>(1, gate.holdMaxFrames);
        if (gate.reanchorFrames > 0)
            maxHold = std::max(maxHold, gate.reanchorFrames + 2);
        const bool holdOk = gate.allowLastGoodHold &&
                            frameIndex >= hist.lastGoodFrame &&
                            (frameIndex - hist.lastGoodFrame) <= maxHold;
        RecordRejectCounter(st, RejectReason::Jump);
        if (holdOk && IsReasonableCoordinate(hist.lastGoodPos))
        {
            ++hist.suppressedStreak;
            MappingResult held{};
            held.valid = true;
            held.position = hist.lastGoodPos;
            held.candidatePosition = position;
            held.source = CoordinateSource::LastGoodHold;
            held.status = CoordinateStatus::WindowUnchanged;
            held.rejectReason = RejectReason::Jump;
            held.jumpSuppressed = true;
            held.heldLastGood = true;
            held.reference_error = refErr;
            held.reference_age = static_cast<std::uint32_t>(
                frameIndex >= hist.lastGoodFrame ? frameIndex - hist.lastGoodFrame : 0);

            ++st.diag.resolvedCount;
            ++st.diag.totalValidCount;
            ++st.diag.countLastGoodHold;
            ++st.diag.totalLastGoodHold;
            st.diag.currentSource = CoordinateSource::LastGoodHold;
            st.diag.lastStatus = held.status;
            st.diag.lastRejectReason = RejectReason::Jump;
            st.diag.lastReferenceError = refErr;
            st.diag.lastReferenceAge = held.reference_age;
            st.diag.lastCandidate = position;
            st.diag.lastOutput = held.position;
            FormatAndMaybeLog(st, actor, root, mesh, held, regionCode, enableCoordLog, &hist);
            return held;
        }

        ++st.diag.failedCount;
        st.diag.lastStatus = CoordinateStatus::EntryReturnedUnavailable;
        st.diag.lastRejectReason = RejectReason::Jump;
        st.diag.lastCandidate = position;
        st.diag.lastOutput = Vec3{0.0f, 0.0f, 0.0f};
        st.diag.lastReferenceError = refErr;
        st.diag.lastReferenceAge = 0;
        MappingResult dropped{};
        dropped.valid = false;
        dropped.candidatePosition = position;
        dropped.source = CoordinateSource::None;
        dropped.status = CoordinateStatus::EntryReturnedUnavailable;
        dropped.rejectReason = RejectReason::Jump;
        dropped.jumpSuppressed = true;
        dropped.reference_error = refErr;
        FormatAndMaybeLog(st, actor, root, mesh, dropped, regionCode, enableCoordLog, &hist);
        return dropped;
    }

    hist.hasLastGood = true;
    hist.lastGoodPos = position;
    hist.lastGoodFrame = frameIndex;
    hist.lastSource = source;
    hist.suppressedStreak = 0;
    hist.pendingJumpCount = 0;

    MappingResult res{};
    res.valid = true;
    res.position = position;
    res.candidatePosition = position;
    res.source = source;
    res.status = CoordinateStatus::Ok;
    res.rejectReason = RejectReason::None;
    res.reference_error = refErr;
    res.reference_age = 0;

    ++st.diag.resolvedCount;
    ++st.diag.totalValidCount;
    st.diag.currentSource = source;
    st.diag.lastStatus = CoordinateStatus::Ok;
    st.diag.lastRejectReason = RejectReason::None;
    st.diag.lastReferenceError = refErr;
    st.diag.lastReferenceAge = 0;
    st.diag.lastCandidate = position;
    st.diag.lastOutput = position;
    if (source == CoordinateSource::BreakpointDecrypt)
        ++st.diag.countBreakpoint;
    else if (source == CoordinateSource::EmuDecrypt)
        ++st.diag.countEmu;

    FormatAndMaybeLog(st, actor, root, mesh, res, regionCode, enableCoordLog, &hist);
    return res;
}

void MappingEngine::Reset()
{
    EngineStorage &st = impl_->storage;
    std::lock_guard<std::mutex> lock(st.mutex);
    st.history.clear();
    st.diag = {};
    st.diagMeta = {};
    st.diag.androidApiLevel = QueryAndroidApiLevel();
    st.lastLoggedSource = CoordinateSource::None;
    st.lastLoggedStatus = CoordinateStatus::Ok;
    st.lastLoggedReject = RejectReason::None;
    st.lastLogFrame = 0;
}

MappingDiagnostics MappingEngine::GetDiagnostics() const
{
    EngineStorage &st = impl_->storage;
    std::lock_guard<std::mutex> lock(st.mutex);
    MappingDiagnostics out = st.diag;
    if (st.diagMeta.dirty)
        PopulateDiagStringsLocked(st, out);
    return out;
}

void SimulationCoordinateRuntime::Configure(const SimulationConfig &cfg) noexcept
{
    cfg_ = cfg;
}

void SimulationCoordinateRuntime::Reset() noexcept
{
    coordState_ = InterpreterState::Unavailable;
    udpState_ = InterpreterState::Unavailable;
    consecutiveFailures_ = 0;
}

void SimulationCoordinateRuntime::ClearQuarantine() noexcept
{
    consecutiveFailures_ = 0;
    if (coordState_ == InterpreterState::Quarantined)
        coordState_ = InterpreterState::Ready;
}

MappingResult SimulationCoordinateRuntime::Evaluate(MappingEngine &engine,
                                                    const MappingInput &baseInput,
                                                    const SimulationSnapshot &snap)
{
    // 1. 计算 UDP 解释器状态
    if (!baseInput.udpEnabled)
        udpState_ = InterpreterState::Unavailable;
    else if (!cfg_.simulateUdpAvailable)
        udpState_ = InterpreterState::UdpUnavailable;
    else if (snap.faultStatus == CoordinateStatus::ExecutionFailed && !snap.udpPacketFresh)
        udpState_ = InterpreterState::UdpInstructionFailed;
    else
        udpState_ = InterpreterState::Ready;

    // 2. 计算坐标解释器状态（含 API30 门禁、Alloc/Init/Busy、连续故障隔离）
    const bool alreadyQuarantined = (coordState_ == InterpreterState::Quarantined);
    if (!baseInput.coordInterpEnabled || !cfg_.interpreterLoaded)
    {
        coordState_ = InterpreterState::Unavailable;
    }
    else if (cfg_.simulatedApiLevel > 0 && cfg_.simulatedApiLevel < 30)
    {
        coordState_ = InterpreterState::Api30Required;
    }
    else if (cfg_.simulateAllocFailure || snap.faultStatus == CoordinateStatus::AllocationFailed)
    {
        coordState_ = InterpreterState::AllocFailed;
    }
    else if (cfg_.simulateInitFailure)
    {
        coordState_ = InterpreterState::InitFailed;
    }
    else if (alreadyQuarantined)
    {
        coordState_ = InterpreterState::Quarantined;
    }
    else if (cfg_.simulateBusy)
    {
        coordState_ = InterpreterState::Busy;
    }
    else if (snap.faultStatus == CoordinateStatus::ExecutionFailed ||
             snap.faultStatus == CoordinateStatus::OutputReadFailed ||
             snap.faultStatus == CoordinateStatus::Cancelled)
    {
        ++consecutiveFailures_;
        if (cfg_.quarantineThreshold > 0 &&
            consecutiveFailures_ >= cfg_.quarantineThreshold)
        {
            coordState_ = InterpreterState::Quarantined;
        }
        else
        {
            coordState_ = InterpreterState::InstructionFailed;
        }
    }
    else
    {
        consecutiveFailures_ = 0;
        coordState_ = InterpreterState::Ready;
    }

    const std::uint64_t sessionId =
        snap.sessionId != 0 ? snap.sessionId : baseInput.sessionId;
    engine.BeginSimulatedFrame(baseInput.frameIndex,
                               sessionId,
                               baseInput.regionCode,
                               udpState_,
                               coordState_,
                               cfg_.simulatedApiLevel);

    MappingInput input = baseInput;
    input.sessionId = sessionId;
    if (snap.actor != 0)
        input.actor = snap.actor;
    input.udpRunningOk = (udpState_ == InterpreterState::Ready);

    if (input.udpRunningOk && snap.udpPacketFresh)
    {
        input.udpInterpreter = {true, snap.udpPosition, false};
    }

    const bool canEmitCoordInterp =
        (coordState_ == InterpreterState::Ready) &&
        snap.active &&
        snap.faultStatus == CoordinateStatus::Ok;
    if (canEmitCoordInterp)
    {
        input.coordInterpreter = {true, snap.position, snap.basisValid};
    }

    MappingResult res = engine.Resolve(input);

    // 若解释器处于明确故障状态且未产生回退/Hold结果，保留解释器层故障状态语义
    if (!res.valid && snap.faultStatus != CoordinateStatus::Ok)
    {
        res.status = snap.faultStatus;
    }
    else if (!res.valid && coordState_ == InterpreterState::AllocFailed)
    {
        res.status = CoordinateStatus::AllocationFailed;
    }
    else if (!res.valid && coordState_ == InterpreterState::Busy)
    {
        res.status = CoordinateStatus::ContextMismatch;
    }
    return res;
}

MappingEngine &SharedMapping()
{
    static MappingEngine instance;
    return instance;
}

const char *SourceSlug(CoordinateSource source) noexcept
{
    switch (source)
    {
    case CoordinateSource::None: return "none";
    case CoordinateSource::DfmUdpInterpreter: return "UDP";
    case CoordinateSource::CoordinateDfmInterpreter: return "CoordInterp";
    case CoordinateSource::ReplicatedMovement: return "RepMovement";
    case CoordinateSource::RootComponent: return "Root";
    case CoordinateSource::MeshComponentToWorld: return "Mesh";
    case CoordinateSource::LastGoodHold: return "LastGoodHold";
    case CoordinateSource::BreakpointDecrypt: return "Breakpoint";
    case CoordinateSource::EmuDecrypt: return "Emu";
    }
    return "none";
}

const char *SourceName(CoordinateSource source) noexcept
{
    switch (source)
    {
    case CoordinateSource::None: return "none";
    case CoordinateSource::DfmUdpInterpreter: return "UDP (DFM UDP interpreter)";
    case CoordinateSource::CoordinateDfmInterpreter: return "CoordInterp (coordinate DFM interpreter)";
    case CoordinateSource::ReplicatedMovement: return "RepMovement (ReplicatedMovement.Location)";
    case CoordinateSource::RootComponent: return "Root (RootComponent)";
    case CoordinateSource::MeshComponentToWorld: return "Mesh (Mesh ComponentToWorld)";
    case CoordinateSource::LastGoodHold: return "LastGoodHold (断帧保持)";
    case CoordinateSource::BreakpointDecrypt: return "Breakpoint (断点解密 TwT)";
    case CoordinateSource::EmuDecrypt: return "Emu (外部模拟 Unicorn)";
    }
    return "none";
}

const char *StatusName(CoordinateStatus status) noexcept
{
    switch (status)
    {
    case CoordinateStatus::Ok: return "ok";
    case CoordinateStatus::ContextMismatch: return "dfm-coordinate-context-mismatch";
    case CoordinateStatus::SessionReplaced: return "dfm-coordinate-session-replaced";
    case CoordinateStatus::ExecutionFailed: return "dfm-coordinate-execution-failed";
    case CoordinateStatus::EntryReturnedUnavailable: return "dfm-coordinate-entry-returned-unavailable";
    case CoordinateStatus::WindowUnchanged: return "dfm-coordinate-window-unchanged";
    case CoordinateStatus::OutputReadFailed: return "dfm-coordinate-output-read-failed";
    case CoordinateStatus::Cancelled: return "dfm-coordinate-cancelled";
    case CoordinateStatus::AllocationFailed: return "dfm-coordinate-allocation-failed";
    }
    return "dfm-coordinate-unknown";
}

const char *RejectReasonName(RejectReason reason) noexcept
{
    switch (reason)
    {
    case RejectReason::None: return "none";
    case RejectReason::Range: return "range";
    case RejectReason::Jump: return "jump";
    case RejectReason::Nan: return "nan";
    case RejectReason::Unavailable: return "unavailable";
    }
    return "none";
}

const char *InterpreterStateName(InterpreterState state) noexcept
{
    switch (state)
    {
    case InterpreterState::Ready: return "available";
    case InterpreterState::Unavailable: return "DFM 解释器暂不可用";
    case InterpreterState::UdpUnavailable: return "DFM UDP interpreter unavailable";
    case InterpreterState::UdpInstructionFailed: return "DFM UDP interpreter instruction failed";
    case InterpreterState::AllocFailed: return "dfm-interpreter-allocation-failed";
    case InterpreterState::InitFailed: return "dfm-interpreter-initialization-failed";
    case InterpreterState::Busy: return "coordinate DFM interpreter is busy";
    case InterpreterState::Api30Required: return "coordinate DFM interpreter requires Android ARM64 API 30";
    case InterpreterState::InstructionFailed: return "coordinate DFM interpreter instruction failed";
    case InterpreterState::Quarantined: return "coordinate DFM interpreter is quarantined";
    }
    return "unknown";
}

const char *InterpreterCategoryName(InterpreterState state) noexcept
{
    switch (state)
    {
    case InterpreterState::Ready:
        return "available";
    case InterpreterState::Unavailable:
    case InterpreterState::UdpUnavailable:
    case InterpreterState::Busy:
        return "unavailable";
    case InterpreterState::UdpInstructionFailed:
    case InterpreterState::AllocFailed:
    case InterpreterState::InitFailed:
    case InterpreterState::Api30Required:
    case InterpreterState::InstructionFailed:
    case InterpreterState::Quarantined:
    default:
        return "error";
    }
}

} // namespace dfm::coord
