#pragma once

#include <cstdint>

namespace dfm::coord
{

struct Vec3
{
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

enum class InterpreterState : int
{
    Ready = 0,
    Unavailable,
    UdpUnavailable,
    UdpInstructionFailed,
    AllocFailed,
    InitFailed,
    Busy,
    Api30Required,
    InstructionFailed,
    Quarantined,
};

enum class CoordinateStatus : int
{
    Ok = 0,
    ContextMismatch,
    SessionReplaced,
    ExecutionFailed,
    EntryReturnedUnavailable,
    WindowUnchanged,
    OutputReadFailed,
    Cancelled,
    AllocationFailed,
};

enum class CoordinateSource : int
{
    None = 0,
    DfmUdpInterpreter,
    CoordinateDfmInterpreter,
    ReplicatedMovement,
    RootComponent,
    MeshComponentToWorld,
    LastGoodHold,
    BreakpointDecrypt,
    EmuDecrypt,
};

enum class RejectReason : int
{
    None = 0,
    Range,
    Jump,
    Nan,
    Unavailable,
};

struct CandidatePoint
{
    bool available = false;
    Vec3 position{};
    bool basisValid = false;
};

struct MappingInput
{
    std::uintptr_t actor = 0;
    std::uintptr_t root = 0;
    std::uintptr_t mesh = 0;
    Vec3 observer{};
    std::uint64_t frameIndex = 0;
    std::uint64_t sessionId = 0;
    int regionCode = 0;

    CandidatePoint udpInterpreter{};
    CandidatePoint coordInterpreter{};
    CandidatePoint replicatedMovement{};
    CandidatePoint rootComponent{};
    CandidatePoint meshComponent{};

    float coordinateCompensation = 0.0f;
    bool allowJumpSuppression = true;
    bool allowLastGoodHold = true;
    float jumpThresholdCm = 100.0f;
    std::uint32_t holdMaxFrames = 12;
    int sourcePriorityMode = 0; // 0=QingQingliyuan默认, 1=Mesh/Root优先, 2=仅RepMovement, 3=仅解释器
    bool enableCoordLog = true;
    bool udpEnabled = false;
    bool udpRunningOk = false;
    bool coordInterpEnabled = false;
};

struct MappingResult
{
    bool valid = false;
    Vec3 position{};
    Vec3 candidatePosition{};
    CoordinateSource source = CoordinateSource::None;
    CoordinateStatus status = CoordinateStatus::EntryReturnedUnavailable;
    RejectReason rejectReason = RejectReason::None;
    bool jumpSuppressed = false;
    bool heldLastGood = false;
    float reference_error = 0.0f;
    std::uint32_t reference_age = 0;
};

struct MappingDiagnostics
{
    std::uint64_t sessionId = 0;
    std::uint64_t frameIndex = 0;
    int androidApiLevel = 0;

    CoordinateSource currentSource = CoordinateSource::None;
    CoordinateStatus lastStatus = CoordinateStatus::Ok;
    RejectReason lastRejectReason = RejectReason::None;
    InterpreterState udpInterpreterState = InterpreterState::Unavailable;
    InterpreterState coordInterpreterState = InterpreterState::Unavailable;

    // 本帧统计
    std::uint32_t resolvedCount = 0;
    std::uint32_t failedCount = 0;
    std::uint32_t invalidRejectedCount = 0;
    std::uint32_t rangeRejectedCount = 0;
    std::uint32_t nanRejectedCount = 0;
    std::uint32_t countUdp = 0;
    std::uint32_t countCoordInterp = 0;
    std::uint32_t countRepMovement = 0;
    std::uint32_t countRoot = 0;
    std::uint32_t countMesh = 0;
    std::uint32_t countLastGoodHold = 0;
    std::uint32_t countBreakpoint = 0;
    std::uint32_t countEmu = 0;
    std::uint32_t countJumpSuppressed = 0;

    // 累计统计（会话内持续累计，便于真机/UI观察）
    std::uint64_t totalValidCount = 0;
    std::uint64_t totalInvalidRejectedCount = 0;
    std::uint64_t totalJumpSuppressed = 0;
    std::uint64_t totalLastGoodHold = 0;

    float lastReferenceError = 0.0f;
    std::uint32_t lastReferenceAge = 0;
    Vec3 lastCandidate{};
    Vec3 lastOutput{};

    char sessionField[96] = {};
    char entryField[96] = {};
    char executionField[128] = {};
    char outputField[128] = {};
    char contextField[160] = {};
};

class MappingEngine
{
public:
    void BeginFrame(std::uint64_t frameIndex,
                    std::uint64_t sessionId,
                    int regionCode,
                    bool udpEnabled,
                    bool udpDecoding,
                    bool coordInterpEnabled);

    MappingResult Resolve(const MappingInput &input);

    // 断点解密 / 外部模拟解密直通结果：校验范围有效后记录来源与统计。
    bool RecordExternalResult(std::uintptr_t actor,
                              std::uintptr_t root,
                              std::uintptr_t mesh,
                              CoordinateSource source,
                              const Vec3 &position,
                              std::uint64_t frameIndex,
                              std::uint64_t sessionId,
                              int regionCode,
                              bool enableCoordLog);

    void Reset();
    MappingDiagnostics GetDiagnostics() const;
};

MappingEngine &SharedMapping();

bool IsReasonableCoordinate(const Vec3 &v, RejectReason *outReason = nullptr) noexcept;
const char *SourceName(CoordinateSource source) noexcept;
const char *SourceSlug(CoordinateSource source) noexcept;
const char *StatusName(CoordinateStatus status) noexcept;
const char *RejectReasonName(RejectReason reason) noexcept;
const char *InterpreterStateName(InterpreterState state) noexcept;
const char *InterpreterCategoryName(InterpreterState state) noexcept;

} // namespace dfm::coord
