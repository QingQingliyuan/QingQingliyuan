#pragma once

// ============================================================================
//  pure_coordinate_decoder.h —— 无驱动 / 无 UDP 的纯算法坐标解码器
//
//  从本仓结构分析资料（08_coordinate_algorithm_model.md / 12_dfm_hok.md）
//  与现有实现（dfm_coordinate_mapping / breakpoint_decrypt / Expr.h）中提炼：
//    1. 世界坐标合法性 & 反密文广播门禁（ValidateWorldCoordinate）
//    2. FEncHandler / FEncVector / FEncTransform 纯字节切片解码（DecodeComponentBuffer）
//    3. Ring-Pool 槽位表达式求值 & 48B 环形池稳定双读解码（EvaluateRingExpr / DecodeRingPoolBuffer）
//    4. 纯函数多源仲裁 + 100cm 抗跳变 + Last-Good Hold 状态机（StepAlgorithm2）
//    5. 与真实游戏加密算法的吻合边界声明（GetAlgorithmBoundaryInfo）
//
//  注意：本模块绝不调用驱动 ioctl、绝不打开 socket、绝不启动 Unicorn 模拟；
//  遇到 FEncHandler 标记为密文（Index != 0xFFFF 或 bEncrypted != 0）的槽位时
//  显式门禁拦截（EncryptedGated），绝不编造或猜解动态解密密钥。
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <vector>

namespace dfm::coord::pure
{

enum class PureRejectReason : std::uint8_t
{
    None = 0,
    NullOrShortBuffer,
    NonFinite,
    OriginSentinel,
    Sentinel100,
    CollinearBroadcastCipher, // |x| > 10 && |x + y| < 0.05 (NOTES_v24)
    OutOfWorldBounds,         // |coord| > 100000 cm
    EncryptedGated,           // FEncHandler 标记密文，纯算法层门禁拒绝
    InvalidTransformBasis,    // 四元数/缩放基非法
    IndexUnstable,            // RingPool 双读 index != index_after
    SlotOutOfBounds,          // RingPool 槽位越界
    JumpSuppressed,           // >= 100cm 跳变被抑制
    NoValidCandidate,
};

enum class PureSite : std::uint8_t
{
    None = 0,
    RepMovement = 1,   // +0xB4 (FEncVector, handler @ +0xC0)
    RootTransform = 2, // +0x210 (FEncTransform, handler @ +0x238)
    RootEncVector = 3, // +0x148 (FEncVector, handler @ +0x154)
    RootCopy = 4,      // +0x160 (FEncVector, handler @ +0x16C)
    MeshTransform = 5, // +0x210 (FEncTransform, handler @ +0x238)
    RingPool = 6,
    LastGoodHold = 7,
};

struct PureHandler
{
    bool valid = false;
    std::uint16_t index = 0xFFFFu;
    std::int8_t b_encrypted = 0;
    std::uint8_t flags = 0;
    std::uint32_t raw_u32 = 0;

    bool IsPlain() const noexcept
    {
        return valid && ((index == 0xFFFFu && b_encrypted == 0) || raw_u32 == 0u);
    }

    bool IsEncrypted() const noexcept
    {
        return valid &&
               (b_encrypted != 0 ||
                (index != 0xFFFFu && (index != 0u || flags != 0u)));
    }
};

struct PureComponentDecodeResult
{
    bool ok = false;
    PureSite site = PureSite::None;
    PureRejectReason reject_reason = PureRejectReason::None;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    bool basis_ok = false;
    bool encrypted_gated = false;
    std::uint32_t gated_site_mask = 0; // bitmask of PureSite values gated due to encryption
    PureHandler handler{};
};

// 对应 Assistinclude/Dec/Expr.h 的纯函数逆波兰表达式节点（无 Capstone/Unicorn 依赖）
enum class RingOp : std::uint8_t
{
    Const = 0,
    VarIndex, // 运行时 ring index
    VarMask,  // 辅助参数（如 ctx/salt 常量或掩码）
    Add,
    Sub,
    Mul,
    Umulh,
    Xor,
    And,
    Or,
    Lsl,
    Lsr,
    Neg,
    BitNot,
};

struct RingExprNode
{
    RingOp op = RingOp::Const;
    std::uint64_t imm = 0;
};

struct PureRingDecodeResult
{
    bool ok = false;
    PureRejectReason reject_reason = PureRejectReason::None;
    std::uint64_t slot = 0;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

struct PureCandidate
{
    bool available = false;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    bool basis_ok = false;
};

struct PureAlgorithmInput
{
    std::uint64_t frame_index = 0;
    int priority_mode = 0; // 0=默认(UDP->Coord->Rep->Root->Mesh), 1=Mesh/Root优先, 2=仅Rep, 3=仅解释器
    float compensation_z = 0.0f;
    float jump_threshold_cm = 100.0f;
    std::uint32_t hold_max_frames = 12;
    bool allow_jump_suppression = true;
    bool allow_last_good_hold = true;

    PureCandidate udp{};
    PureCandidate coord_interp{};
    PureCandidate rep_movement{};
    PureCandidate root_component{};
    PureCandidate mesh_component{};
};

struct PureAlgorithmState
{
    bool has_last_good = false;
    float last_x = 0.0f;
    float last_y = 0.0f;
    float last_z = 0.0f;
    std::uint64_t last_good_frame = 0;
};

struct PureAlgorithmOutput
{
    bool valid = false;
    PureSite source = PureSite::None;
    PureRejectReason reject_reason = PureRejectReason::None;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float raw_jump_cm = 0.0f;
    bool jump_suppressed = false;
    bool held_last_good = false;
    std::uint32_t hold_frames_used = 0;
};

struct AlgorithmBoundaryInfo
{
    const char *matched_components[5]{};
    const char *unrecoverable_live_only[4]{};
};

PureHandler DecodeHandlerU32(std::uint32_t raw) noexcept;

bool ValidateWorldCoordinate(const float xyz[3],
                             PureRejectReason *out_reason = nullptr) noexcept;

// 从纯字节缓冲区按 Actor/Component 内存布局解码坐标：
//   is_actor=true : 检查 Actor+0xB4 FEncVector (ReplicatedMovement.Location, handler@+0xC0)
//   is_actor=false: 检查 Component+0x210 FEncTransform (handler@+0x238)
//                   -> +0x148 FEncVector (handler@+0x154)
//                   -> +0x160 FEncVector (handler@+0x16C)
bool DecodeComponentBuffer(const std::uint8_t *buf,
                           std::size_t len,
                           bool is_actor,
                           bool is_mesh,
                           PureComponentDecodeResult &out) noexcept;

// 纯函数 RPN 表达式求值（镜像 Expr.h 语义）
bool EvaluateRingExpr(const std::vector<RingExprNode> &rpn,
                      std::uint64_t index,
                      std::uint64_t mask_arg,
                      std::uint64_t &out_slot) noexcept;

// 从环形池字节缓冲区解码坐标（48B 步长、+16 池头跳过、index == index_after 稳定双读）
bool DecodeRingPoolBuffer(const std::uint8_t *ring_buf,
                          std::size_t ring_len,
                          std::uint32_t ring_offset,
                          std::uint64_t index,
                          std::uint64_t index_after,
                          const std::vector<RingExprNode> &expr_rpn,
                          std::uint64_t mask_arg,
                          PureRingDecodeResult &out) noexcept;

// 纯函数多源仲裁 + 100cm 抗跳变 + Last-Good Hold 状态步进
PureAlgorithmOutput StepAlgorithm2(const PureAlgorithmInput &in,
                                   PureAlgorithmState &state) noexcept;

const AlgorithmBoundaryInfo &GetAlgorithmBoundaryInfo() noexcept;
const char *PureRejectReasonName(PureRejectReason r) noexcept;
const char *PureSiteName(PureSite s) noexcept;

} // namespace dfm::coord::pure
