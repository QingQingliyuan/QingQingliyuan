#pragma once

#include <cstdint>
#include <memory>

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
    // v53: 速度门禁（0=关闭，旧行为不变）。按 120fps 把帧差换算成 cm/s。
    // 单次位移超过 maxSpeedCmPerSec 判为疑似跳变；连续 reanchorFrames 帧彼此自洽才认可为重定位。
    float maxSpeedCmPerSec = 0.0f;
    std::uint32_t reanchorFrames = 0;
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

// v54: 外部解密直通结果（断点解密 / 外部模拟）的速度门禁策略。
// RecordExternalResult 返回 MappingResult，疑似跳变时 valid=true / heldLastGood=true，
// 调用方必须使用 mapped.position，而不是原始候选值。
struct ExternalGatePolicy
{
    bool allowJumpSuppression = false;
    bool allowLastGoodHold = true;
    float maxSpeedCmPerSec = 0.0f;
    std::uint32_t reanchorFrames = 0;
    std::uint32_t holdMaxFrames = 12;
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
    MappingEngine();
    ~MappingEngine();
    MappingEngine(const MappingEngine &) = delete;
    MappingEngine &operator=(const MappingEngine &) = delete;

    void BeginFrame(std::uint64_t frameIndex,
                    std::uint64_t sessionId,
                    int regionCode,
                    bool udpEnabled,
                    bool udpDecoding,
                    bool coordInterpEnabled);

    // 离线模拟/单元测试入口：显式注入解释器状态与模拟 API 等级，不探测宿主 dlopen。
    void BeginSimulatedFrame(std::uint64_t frameIndex,
                             std::uint64_t sessionId,
                             int regionCode,
                             InterpreterState udpState,
                             InterpreterState coordState,
                             int simulatedApiLevel);

    MappingResult Resolve(const MappingInput &input);

    // 断点解密 / 外部模拟解密直通结果：范围校验 + v54 速度门禁后记录来源与统计。
    // 返回的 MappingResult.position 才是最终绘制坐标（疑似跳变时为上一有效坐标）。
    MappingResult RecordExternalResult(std::uintptr_t actor,
                                       std::uintptr_t root,
                                       std::uintptr_t mesh,
                                       CoordinateSource source,
                                       const Vec3 &position,
                                       std::uint64_t frameIndex,
                                       std::uint64_t sessionId,
                                       int regionCode,
                                       bool enableCoordLog,
                                       const ExternalGatePolicy &gate = {});

    void Reset();
    MappingDiagnostics GetDiagnostics() const;

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

// 外部模拟解释器离线运行时（对齐 12_dfm_hok.md 中的 SimulationCoordinateRuntime）。
// 仅用于合成向量与离线状态机测试，不伪装 libWorkerCoordinates.so 已加载。
struct SimulationConfig
{
    int simulatedApiLevel = 33;
    bool interpreterLoaded = true;
    bool simulateAllocFailure = false;
    bool simulateInitFailure = false;
    bool simulateBusy = false;
    bool simulateUdpAvailable = true;
    std::uint32_t quarantineThreshold = 3;
};

struct SimulationSnapshot
{
    bool active = false;
    std::uint64_t sessionId = 0;
    std::uintptr_t actor = 0;
    Vec3 position{};
    bool basisValid = false;
    bool udpPacketFresh = false;
    Vec3 udpPosition{};
    CoordinateStatus faultStatus = CoordinateStatus::Ok;
};

class SimulationCoordinateRuntime
{
public:
    void Configure(const SimulationConfig &cfg) noexcept;
    void Reset() noexcept;
    void ClearQuarantine() noexcept;

    InterpreterState GetCoordInterpreterState() const noexcept { return coordState_; }
    InterpreterState GetUdpInterpreterState() const noexcept { return udpState_; }
    std::uint32_t ConsecutiveFailures() const noexcept { return consecutiveFailures_; }
    bool IsQuarantined() const noexcept { return coordState_ == InterpreterState::Quarantined; }

    // 推进一步外部模拟状态机并通过 MappingEngine::Resolve 完成多路仲裁/防跳变/Hold。
    MappingResult Evaluate(MappingEngine &engine,
                           const MappingInput &baseInput,
                           const SimulationSnapshot &snap);

private:
    SimulationConfig cfg_{};
    InterpreterState coordState_ = InterpreterState::Unavailable;
    InterpreterState udpState_ = InterpreterState::Unavailable;
    std::uint32_t consecutiveFailures_ = 0;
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
