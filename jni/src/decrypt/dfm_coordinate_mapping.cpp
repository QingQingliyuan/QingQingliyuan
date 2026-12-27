#include "decrypt/dfm_coordinate_mapping.h"

#include "emu/emu_log.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sys/system_properties.h>
#include <unordered_map>

namespace dfm::coord
{
namespace
{

constexpr float kMaxWorldCoordCm = 5000000.0f;

bool IsFiniteVec(const Vec3 &v) noexcept
{
    return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z);
}

bool IsPlausibleWorldPos(const Vec3 &v) noexcept
{
    if (!IsFiniteVec(v))
        return false;
    if (std::fabs(v.x) <= 1.0f && std::fabs(v.y) <= 1.0f && std::fabs(v.z) <= 1.0f)
        return false;
    if (std::fabs(v.x) > kMaxWorldCoordCm ||
        std::fabs(v.y) > kMaxWorldCoordCm ||
        std::fabs(v.z) > kMaxWorldCoordCm)
    {
        return false;
    }
    return true;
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
    std::uint64_t lastLogFrame = 0;
};

EngineStorage &Storage()
{
    static EngineStorage instance;
    return instance;
}

void FormatAndMaybeLog(EngineStorage &st,
                       std::uintptr_t actor,
                       std::uintptr_t root,
                       std::uintptr_t mesh,
                       const MappingResult &res,
                       int regionCode,
                       bool enableCoordLog)
{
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
        "entry=%s actor=0x%llX",
        SourceName(res.source),
        static_cast<unsigned long long>(actor));
    std::snprintf(
        st.diag.executionField,
        sizeof(st.diag.executionField),
        "execution=%s jump_sup=%d hold=%d",
        StatusName(res.status),
        res.jumpSuppressed ? 1 : 0,
        res.heldLastGood ? 1 : 0);
    std::snprintf(
        st.diag.outputField,
        sizeof(st.diag.outputField),
        "output=(%.1f,%.1f,%.1f) ref_err=%.1fcm ref_age=%u",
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
        res.status != st.lastLoggedStatus;
    const bool periodic =
        st.lastLogFrame == 0 ||
        (st.diag.frameIndex > st.lastLogFrame &&
         st.diag.frameIndex - st.lastLogFrame >= 120);
    if (!changed && !periodic)
        return;

    st.lastLoggedSource = res.source;
    st.lastLoggedStatus = res.status;
    st.lastLogFrame = st.diag.frameIndex;

    EMU_LOGI("dfm-coordinate %s | %s | %s | %s | %s",
             st.diag.sessionField,
             st.diag.entryField,
             st.diag.executionField,
             st.diag.outputField,
             st.diag.contextField);
}

} // namespace

void MappingEngine::BeginFrame(std::uint64_t frameIndex,
                               std::uint64_t sessionId,
                               int regionCode,
                               bool udpEnabled,
                               bool udpDecoding,
                               bool coordInterpEnabled)
{
    EngineStorage &st = Storage();
    std::lock_guard<std::mutex> lock(st.mutex);

    const int apiLevel = QueryAndroidApiLevel();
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

    if (!udpEnabled)
        st.diag.udpInterpreterState = InterpreterState::Unavailable;
    else if (!udpDecoding)
        st.diag.udpInterpreterState = InterpreterState::UdpUnavailable;
    else
        st.diag.udpInterpreterState = InterpreterState::Ready;

    if (!coordInterpEnabled)
        st.diag.coordInterpreterState = InterpreterState::Unavailable;
    else if (apiLevel > 0 && apiLevel < 30)
        st.diag.coordInterpreterState = InterpreterState::Api30Required;
    else
        st.diag.coordInterpreterState = InterpreterState::Ready;

    st.diag.resolvedCount = 0;
    st.diag.failedCount = 0;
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

MappingResult MappingEngine::Resolve(const MappingInput &input)
{
    EngineStorage &st = Storage();
    std::lock_guard<std::mutex> lock(st.mutex);

    MappingResult result{};
    if (input.actor == 0 || !IsFiniteVec(input.observer))
    {
        result.status = CoordinateStatus::ContextMismatch;
        ++st.diag.failedCount;
        st.diag.lastStatus = result.status;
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
    case 1: // 引擎世界坐标优先（Mesh / Root -> ReplicatedMovement -> 解释器）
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
    case 0: // QingQingliyuan DFM 默认优先级：UDP interpreter -> coordinate interpreter -> ReplicatedMovement -> RootComponent -> Mesh ComponentToWorld
    default:
        pushSlot(CoordinateSource::DfmUdpInterpreter, input.udpInterpreter);
        pushSlot(CoordinateSource::CoordinateDfmInterpreter, input.coordInterpreter);
        pushSlot(CoordinateSource::ReplicatedMovement, input.replicatedMovement);
        pushSlot(CoordinateSource::RootComponent, input.rootComponent);
        pushSlot(CoordinateSource::MeshComponentToWorld, input.meshComponent);
        break;
    }

    CoordinateSource pickedSource = CoordinateSource::None;
    Vec3 pickedPos{};
    bool foundFresh = false;
    for (int i = 0; i < orderCount; ++i)
    {
        if (order[i].cand != nullptr &&
            order[i].cand->available &&
            IsPlausibleWorldPos(order[i].cand->position))
        {
            pickedSource = order[i].source;
            pickedPos = order[i].cand->position;
            pickedPos.z += input.coordinateCompensation;
            foundFresh = true;
            break;
        }
    }

    ActorHistory &hist = st.history[input.actor];
    hist.lastSeenFrame = input.frameIndex;

    // 参考坐标：优先 Root / Mesh 世界坐标，其次上一次有效坐标
    bool hasReference = false;
    Vec3 referencePos{};
    if (input.rootComponent.available && IsPlausibleWorldPos(input.rootComponent.position))
    {
        referencePos = input.rootComponent.position;
        referencePos.z += input.coordinateCompensation;
        hasReference = true;
    }
    else if (input.meshComponent.available && IsPlausibleWorldPos(input.meshComponent.position))
    {
        referencePos = input.meshComponent.position;
        referencePos.z += input.coordinateCompensation;
        hasReference = true;
    }
    else if (hist.hasLastGood)
    {
        referencePos = hist.lastGoodPos;
        hasReference = true;
    }

    const float thresholdCm = std::max(10.0f, input.jumpThresholdCm);
    const std::uint32_t maxHold = std::max<std::uint32_t>(1, input.holdMaxFrames);
    const bool holdWindowOk =
        hist.hasLastGood &&
        input.frameIndex >= hist.lastGoodFrame &&
        (input.frameIndex - hist.lastGoodFrame) <= maxHold;

    if (foundFresh)
    {
        const float lastJump = hist.hasLastGood ? DistanceCm(pickedPos, hist.lastGoodPos) : 0.0f;
        const float refErr = hasReference ? DistanceCm(pickedPos, referencePos) : 0.0f;

        if (input.allowJumpSuppression &&
            holdWindowOk &&
            lastJump > thresholdCm &&
            hist.suppressedStreak < 3)
        {
            ++hist.suppressedStreak;
            result.valid = true;
            result.position = hist.lastGoodPos;
            result.source = CoordinateSource::LastGoodHold;
            result.status = CoordinateStatus::WindowUnchanged;
            result.jumpSuppressed = true;
            result.heldLastGood = true;
            result.reference_error = lastJump;
            result.reference_age = static_cast<std::uint32_t>(input.frameIndex - hist.lastGoodFrame);
            ++st.diag.countJumpSuppressed;
            ++st.diag.countLastGoodHold;
        }
        else
        {
            hist.hasLastGood = true;
            hist.lastGoodPos = pickedPos;
            hist.lastGoodFrame = input.frameIndex;
            hist.lastSource = pickedSource;
            hist.suppressedStreak = 0;

            result.valid = true;
            result.position = pickedPos;
            result.source = pickedSource;
            result.status = CoordinateStatus::Ok;
            result.jumpSuppressed = false;
            result.heldLastGood = false;
            result.reference_error = refErr;
            result.reference_age = 0;
        }
    }
    else if (input.allowLastGoodHold && holdWindowOk)
    {
        result.valid = true;
        result.position = hist.lastGoodPos;
        result.source = CoordinateSource::LastGoodHold;
        result.status = CoordinateStatus::EntryReturnedUnavailable;
        result.jumpSuppressed = false;
        result.heldLastGood = true;
        result.reference_error = hasReference ? DistanceCm(hist.lastGoodPos, referencePos) : 0.0f;
        result.reference_age = static_cast<std::uint32_t>(input.frameIndex - hist.lastGoodFrame);
        ++st.diag.countLastGoodHold;
    }
    else
    {
        result.valid = false;
        result.source = CoordinateSource::None;
        if (input.coordInterpEnabled && !input.coordInterpreter.available)
            result.status = CoordinateStatus::OutputReadFailed;
        else if (input.udpEnabled && !input.udpRunningOk)
            result.status = CoordinateStatus::EntryReturnedUnavailable;
        else
            result.status = CoordinateStatus::ExecutionFailed;
        result.reference_age = hist.hasLastGood && input.frameIndex >= hist.lastGoodFrame
            ? static_cast<std::uint32_t>(input.frameIndex - hist.lastGoodFrame)
            : 0;
    }

    if (result.valid)
    {
        ++st.diag.resolvedCount;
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
        st.diag.lastStatus = result.status;
    }

    FormatAndMaybeLog(st, input.actor, input.root, input.mesh, result,
                      input.regionCode, input.enableCoordLog);
    return result;
}

void MappingEngine::RecordExternalResult(std::uintptr_t actor,
                                         std::uintptr_t root,
                                         std::uintptr_t mesh,
                                         CoordinateSource source,
                                         const Vec3 &position,
                                         std::uint64_t frameIndex,
                                         std::uint64_t sessionId,
                                         int regionCode,
                                         bool enableCoordLog)
{
    EngineStorage &st = Storage();
    std::lock_guard<std::mutex> lock(st.mutex);

    st.diag.sessionId = sessionId;
    st.diag.frameIndex = frameIndex;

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
    res.source = source;
    res.status = CoordinateStatus::Ok;
    res.reference_error = refErr;
    res.reference_age = 0;

    ++st.diag.resolvedCount;
    st.diag.currentSource = source;
    st.diag.lastStatus = CoordinateStatus::Ok;
    st.diag.lastReferenceError = refErr;
    st.diag.lastReferenceAge = 0;
    st.diag.lastOutput = position;
    if (source == CoordinateSource::BreakpointDecrypt)
        ++st.diag.countBreakpoint;
    else if (source == CoordinateSource::EmuDecrypt)
        ++st.diag.countEmu;

    FormatAndMaybeLog(st, actor, root, mesh, res, regionCode, enableCoordLog);
}

void MappingEngine::Reset()
{
    EngineStorage &st = Storage();
    std::lock_guard<std::mutex> lock(st.mutex);
    st.history.clear();
    st.diag = {};
    st.diag.androidApiLevel = QueryAndroidApiLevel();
    st.lastLoggedSource = CoordinateSource::None;
    st.lastLoggedStatus = CoordinateStatus::Ok;
    st.lastLogFrame = 0;
}

MappingDiagnostics MappingEngine::GetDiagnostics() const
{
    EngineStorage &st = Storage();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.diag;
}

MappingEngine &SharedMapping()
{
    static MappingEngine instance;
    return instance;
}

const char *SourceName(CoordinateSource source) noexcept
{
    switch (source)
    {
    case CoordinateSource::None: return "无";
    case CoordinateSource::DfmUdpInterpreter: return "DFM UDP interpreter";
    case CoordinateSource::CoordinateDfmInterpreter: return "coordinate DFM interpreter";
    case CoordinateSource::ReplicatedMovement: return "ReplicatedMovement.Location";
    case CoordinateSource::RootComponent: return "RootComponent";
    case CoordinateSource::MeshComponentToWorld: return "Mesh ComponentToWorld";
    case CoordinateSource::LastGoodHold: return "last-good hold";
    case CoordinateSource::BreakpointDecrypt: return "断点解密 (TwT)";
    case CoordinateSource::EmuDecrypt: return "外部模拟 (Unicorn)";
    }
    return "未知";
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

const char *InterpreterStateName(InterpreterState state) noexcept
{
    switch (state)
    {
    case InterpreterState::Ready: return "ready";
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

} // namespace dfm::coord
