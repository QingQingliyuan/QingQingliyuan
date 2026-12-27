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
};

struct EngineStorage
{
    mutable std::mutex mutex;
    std::unordered_map<std::uintptr_t, ActorHistory> history;
    MappingDiagnostics diag{};
    CoordinateSource lastLoggedSource = CoordinateSource::None;
    CoordinateStatus lastLoggedStatus = CoordinateStatus::Ok;
    RejectReason lastLoggedReject = RejectReason::None;
    std::uint64_t lastLogFrame = 0;
};

void FormatAndMaybeLog(EngineStorage &st,
                       std::uintptr_t actor,
                       std::uintptr_t root,
                       std::uintptr_t mesh,
                       const MappingResult &res,
                       int regionCode,
                       bool enableCoordLog)
{
    const char *srcSlug = SourceSlug(res.source);
    const char *decision = DecisionName(res);
    const char *rejectSlug = RejectReasonName(res.rejectReason);

    std::snprintf(
        st.diag.sessionField,
        sizeof(st.diag.sessionField),
        "session=%llu frame=%llu api=%d",
        static_cast<unsigned long long>(st.diag.sessionId),
        static_cast<unsigned long long>(st.diag.frameIndex),
        st.diag.androidApiLevel);
    std::snprintf(
        st.diag.entryField,
        sizeof(st.diag.entryField),
        "actor=0x%llX source=%s decision=%s",
        static_cast<unsigned long long>(actor),
        srcSlug,
        decision);
    std::snprintf(
        st.diag.executionField,
        sizeof(st.diag.executionField),
        "execution=%s reject=%s jump_sup=%d hold=%d",
        StatusName(res.status),
        rejectSlug,
        res.jumpSuppressed ? 1 : 0,
        res.heldLastGood ? 1 : 0);
    std::snprintf(
        st.diag.outputField,
        sizeof(st.diag.outputField),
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
        st.diag.contextField,
        sizeof(st.diag.contextField),
        "context=root:0x%llX,mesh:0x%llX,region:%s,udp:%s,coord:%s",
        static_cast<unsigned long long>(root),
        static_cast<unsigned long long>(mesh),
        RegionSlug(regionCode),
        InterpreterStateName(st.diag.udpInterpreterState),
        InterpreterStateName(st.diag.coordInterpreterState));

    if (!enableCoordLog)
        return;

    const bool changed =
        res.source != st.lastLoggedSource ||
        res.status != st.lastLoggedStatus ||
        res.rejectReason != st.lastLoggedReject;
    const bool periodic =
        st.lastLogFrame == 0 ||
        (st.diag.frameIndex > st.lastLogFrame &&
         st.diag.frameIndex - st.lastLogFrame >= 120);
    if (!changed && !periodic)
        return;

    st.lastLoggedSource = res.source;
    st.lastLoggedStatus = res.status;
    st.lastLoggedReject = res.rejectReason;
    st.lastLogFrame = st.diag.frameIndex;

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

    if (st.diag.sessionField[0] == '\0')
    {
        std::snprintf(
            st.diag.sessionField,
            sizeof(st.diag.sessionField),
            "session=%llu frame=%llu api=%d",
            static_cast<unsigned long long>(sessionId),
            static_cast<unsigned long long>(frameIndex),
            apiLevel);
        std::snprintf(
            st.diag.contextField,
            sizeof(st.diag.contextField),
            "context=region:%s,udp:%s,coord:%s",
            RegionSlug(regionCode),
            InterpreterStateName(st.diag.udpInterpreterState),
            InterpreterStateName(st.diag.coordInterpreterState));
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
    const std::uint32_t maxHold = std::max<std::uint32_t>(1, input.holdMaxFrames);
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

        // 100cm 跳变抑制：在 hold 窗口内，跳变超限的候选必须被拒绝，不得输出该候选
        if (input.allowJumpSuppression && holdWindowOk)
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
                      input.regionCode, input.enableCoordLog);
    return result;
}

bool MappingEngine::RecordExternalResult(std::uintptr_t actor,
                                         std::uintptr_t root,
                                         std::uintptr_t mesh,
                                         CoordinateSource source,
                                         const Vec3 &position,
                                         std::uint64_t frameIndex,
                                         std::uint64_t sessionId,
                                         int regionCode,
                                         bool enableCoordLog)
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

        MappingResult badRes{};
        badRes.valid = false;
        badRes.candidatePosition = position;
        badRes.source = CoordinateSource::None;
        badRes.status = CoordinateStatus::EntryReturnedUnavailable;
        badRes.rejectReason = rej;
        FormatAndMaybeLog(st, actor, root, mesh, badRes, regionCode, enableCoordLog);
        return false;
    }

    ActorHistory &hist = st.history[actor];
    const float refErr = hist.hasLastGood ? DistanceCm(position, hist.lastGoodPos) : 0.0f;
    hist.hasLastGood = true;
    hist.lastGoodPos = position;
    hist.lastGoodFrame = frameIndex;
    hist.lastSeenFrame = frameIndex;
    hist.lastSource = source;
    hist.suppressedStreak = 0;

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

    FormatAndMaybeLog(st, actor, root, mesh, res, regionCode, enableCoordLog);
    return true;
}

void MappingEngine::Reset()
{
    EngineStorage &st = impl_->storage;
    std::lock_guard<std::mutex> lock(st.mutex);
    st.history.clear();
    st.diag = {};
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
    return st.diag;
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
