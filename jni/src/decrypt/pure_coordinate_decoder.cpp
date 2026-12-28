#include "decrypt/pure_coordinate_decoder.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace dfm::coord::pure
{
namespace
{

constexpr float kMaxWorldCoordCm = 100000.0f;
constexpr std::size_t kPoolHeadSkip = 16U;
constexpr std::size_t kPoolEntryStride = 48U;

constexpr std::size_t kRepLocationOff = 0xB4U;
constexpr std::size_t kCompEncVecOff = 0x148U;
constexpr std::size_t kCompCopyOff = 0x160U;
constexpr std::size_t kCompTransformOff = 0x210U;

float DistanceCm(float ax, float ay, float az, float bx, float by, float bz) noexcept
{
    const float dx = ax - bx;
    const float dy = ay - by;
    const float dz = az - bz;
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

bool DecodeEncVectorSlice(const std::uint8_t *buf,
                          std::size_t len,
                          std::size_t off,
                          float xyz[3],
                          PureHandler &handler) noexcept
{
    if (!buf || off + 16U > len)
        return false;
    std::memcpy(xyz, buf + off, 12U);
    std::uint32_t raw = 0;
    std::memcpy(&raw, buf + off + 12U, sizeof(raw));
    handler = DecodeHandlerU32(raw);
    return true;
}

bool DecodeEncTransformSlice(const std::uint8_t *buf,
                             std::size_t len,
                             std::size_t off,
                             float xyz[3],
                             bool &basis_ok,
                             PureHandler &handler) noexcept
{
    if (!buf || off + 48U > len)
        return false;
    float rot[4]{};
    float scale[3]{};
    std::memcpy(rot, buf + off + 0x00U, sizeof(rot));
    std::memcpy(xyz, buf + off + 0x10U, 12U);
    std::memcpy(scale, buf + off + 0x1CU, sizeof(scale));
    std::uint32_t raw = 0;
    std::memcpy(&raw, buf + off + 0x28U, sizeof(raw));
    handler = DecodeHandlerU32(raw);

    const float qLen2 = rot[0] * rot[0] + rot[1] * rot[1] +
                        rot[2] * rot[2] + rot[3] * rot[3];
    const bool rotOk =
        std::isfinite(rot[0]) && std::isfinite(rot[1]) &&
        std::isfinite(rot[2]) && std::isfinite(rot[3]) &&
        std::isfinite(qLen2) && qLen2 >= 0.25f && qLen2 <= 4.0f;
    const bool scaleOk =
        std::isfinite(scale[0]) && std::isfinite(scale[1]) && std::isfinite(scale[2]) &&
        std::fabs(scale[0]) >= 0.01f && std::fabs(scale[0]) <= 10.0f &&
        std::fabs(scale[1]) >= 0.01f && std::fabs(scale[1]) <= 10.0f &&
        std::fabs(scale[2]) >= 0.01f && std::fabs(scale[2]) <= 10.0f;
    basis_ok = rotOk && scaleOk;
    return true;
}

} // namespace

PureHandler DecodeHandlerU32(std::uint32_t raw) noexcept
{
    PureHandler h{};
    h.valid = true;
    h.raw_u32 = raw;
    h.index = static_cast<std::uint16_t>(raw & 0xFFFFU);
    h.b_encrypted = static_cast<std::int8_t>((raw >> 16) & 0xFFU);
    h.flags = static_cast<std::uint8_t>((raw >> 24) & 0xFFU);
    return h;
}

bool ValidateWorldCoordinate(const float xyz[3],
                             PureRejectReason *out_reason) noexcept
{
    const auto reject = [&](PureRejectReason r) {
        if (out_reason)
            *out_reason = r;
        return false;
    };
    if (!xyz)
        return reject(PureRejectReason::NullOrShortBuffer);
    if (!std::isfinite(xyz[0]) || !std::isfinite(xyz[1]) || !std::isfinite(xyz[2]))
        return reject(PureRejectReason::NonFinite);
    if (std::fabs(xyz[0]) <= 1.0f &&
        std::fabs(xyz[1]) <= 1.0f &&
        std::fabs(xyz[2]) <= 1.0f)
    {
        return reject(PureRejectReason::OriginSentinel);
    }
    if (std::fabs(xyz[0] - 100.0f) < 2.0f &&
        std::fabs(xyz[1] - 100.0f) < 2.0f)
    {
        return reject(PureRejectReason::Sentinel100);
    }
    if (std::fabs(xyz[0]) > 10.0f &&
        std::fabs(xyz[0] + xyz[1]) < 0.05f)
    {
        return reject(PureRejectReason::CollinearBroadcastCipher);
    }
    if (std::fabs(xyz[0]) > kMaxWorldCoordCm ||
        std::fabs(xyz[1]) > kMaxWorldCoordCm ||
        std::fabs(xyz[2]) > kMaxWorldCoordCm)
    {
        return reject(PureRejectReason::OutOfWorldBounds);
    }
    if (out_reason)
        *out_reason = PureRejectReason::None;
    return true;
}

bool DecodeComponentBuffer(const std::uint8_t *buf,
                           std::size_t len,
                           bool is_actor,
                           bool is_mesh,
                           PureComponentDecodeResult &out) noexcept
{
    out = {};
    if (!buf || len == 0)
    {
        out.reject_reason = PureRejectReason::NullOrShortBuffer;
        return false;
    }

    PureRejectReason lastReject = PureRejectReason::NullOrShortBuffer;

    const auto tryEncVec = [&](std::size_t off, PureSite site) -> bool {
        float xyz[3]{};
        PureHandler h{};
        if (!DecodeEncVectorSlice(buf, len, off, xyz, h))
            return false;
        if (h.IsEncrypted())
        {
            out.encrypted_gated = true;
            out.gated_site_mask |= (1u << static_cast<unsigned>(site));
            out.handler = h;
            lastReject = PureRejectReason::EncryptedGated;
            return false;
        }
        PureRejectReason r = PureRejectReason::None;
        if (!ValidateWorldCoordinate(xyz, &r))
        {
            lastReject = r;
            return false;
        }
        out.ok = true;
        out.site = site;
        out.reject_reason = PureRejectReason::None;
        out.x = xyz[0];
        out.y = xyz[1];
        out.z = xyz[2];
        out.basis_ok = false;
        out.handler = h;
        return true;
    };

    const auto tryEncTf = [&](std::size_t off, PureSite site) -> bool {
        float xyz[3]{};
        bool basisOk = false;
        PureHandler h{};
        if (!DecodeEncTransformSlice(buf, len, off, xyz, basisOk, h))
            return false;
        if (h.IsEncrypted())
        {
            out.encrypted_gated = true;
            out.gated_site_mask |= (1u << static_cast<unsigned>(site));
            out.handler = h;
            lastReject = PureRejectReason::EncryptedGated;
            return false;
        }
        PureRejectReason r = PureRejectReason::None;
        if (!ValidateWorldCoordinate(xyz, &r))
        {
            lastReject = r;
            return false;
        }
        out.ok = true;
        out.site = site;
        out.reject_reason = PureRejectReason::None;
        out.x = xyz[0];
        out.y = xyz[1];
        out.z = xyz[2];
        out.basis_ok = basisOk;
        out.handler = h;
        return true;
    };

    if (is_actor)
    {
        if (tryEncVec(kRepLocationOff, PureSite::RepMovement))
            return true;
        out.reject_reason = lastReject;
        return false;
    }

    if (tryEncTf(kCompTransformOff,
                 is_mesh ? PureSite::MeshTransform : PureSite::RootTransform))
    {
        return true;
    }
    if (!is_mesh)
    {
        if (tryEncVec(kCompEncVecOff, PureSite::RootEncVector))
            return true;
        if (tryEncVec(kCompCopyOff, PureSite::RootCopy))
            return true;
    }

    out.reject_reason = lastReject;
    return false;
}

bool EvaluateRingExpr(const std::vector<RingExprNode> &rpn,
                      std::uint64_t index,
                      std::uint64_t mask_arg,
                      std::uint64_t &out_slot) noexcept
{
    out_slot = 0;
    if (rpn.empty())
        return false;
    std::uint64_t stack[64]{};
    std::size_t sp = 0;

    for (const RingExprNode &node : rpn)
    {
        switch (node.op)
        {
        case RingOp::Const:
            if (sp >= 64) return false;
            stack[sp++] = node.imm;
            break;
        case RingOp::VarIndex:
            if (sp >= 64) return false;
            stack[sp++] = index;
            break;
        case RingOp::VarMask:
            if (sp >= 64) return false;
            stack[sp++] = mask_arg;
            break;
        case RingOp::Neg:
            if (sp < 1) return false;
            stack[sp - 1] = static_cast<std::uint64_t>(-static_cast<std::int64_t>(stack[sp - 1]));
            break;
        case RingOp::BitNot:
            if (sp < 1) return false;
            stack[sp - 1] = ~stack[sp - 1];
            break;
        default:
        {
            if (sp < 2)
                return false;
            const std::uint64_t b = stack[--sp];
            const std::uint64_t a = stack[--sp];
            std::uint64_t res = 0;
            switch (node.op)
            {
            case RingOp::Add: res = a + b; break;
            case RingOp::Sub: res = a - b; break;
            case RingOp::Mul: res = a * b; break;
            case RingOp::Umulh:
            {
#if defined(__SIZEOF_INT128__)
                res = static_cast<std::uint64_t>(
                    (static_cast<unsigned __int128>(a) *
                     static_cast<unsigned __int128>(b)) >> 64);
#else
                const std::uint64_t a_lo = a & 0xFFFFFFFFULL;
                const std::uint64_t a_hi = a >> 32;
                const std::uint64_t b_lo = b & 0xFFFFFFFFULL;
                const std::uint64_t b_hi = b >> 32;
                const std::uint64_t p0 = a_lo * b_lo;
                const std::uint64_t p1 = a_lo * b_hi;
                const std::uint64_t p2 = a_hi * b_lo;
                const std::uint64_t p3 = a_hi * b_hi;
                const std::uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
                res = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
#endif
                break;
            }
            case RingOp::Xor: res = a ^ b; break;
            case RingOp::And: res = a & b; break;
            case RingOp::Or:  res = a | b; break;
            case RingOp::Lsl: res = (b < 64) ? (a << b) : 0ULL; break;
            case RingOp::Lsr: res = (b < 64) ? (a >> b) : 0ULL; break;
            default: return false;
            }
            stack[sp++] = res;
            break;
        }
        }
    }
    if (sp != 1)
        return false;
    out_slot = stack[0];
    return true;
}

bool DecodeRingPoolBuffer(const std::uint8_t *ring_buf,
                          std::size_t ring_len,
                          std::uint32_t ring_offset,
                          std::uint64_t index,
                          std::uint64_t index_after,
                          const std::vector<RingExprNode> &expr_rpn,
                          std::uint64_t mask_arg,
                          PureRingDecodeResult &out) noexcept
{
    out = {};
    if (!ring_buf || ring_len == 0)
    {
        out.reject_reason = PureRejectReason::NullOrShortBuffer;
        return false;
    }
    if (index != index_after)
    {
        out.reject_reason = PureRejectReason::IndexUnstable;
        return false;
    }

    std::uint64_t slot = 0;
    if (!EvaluateRingExpr(expr_rpn, index, mask_arg, slot))
    {
        out.reject_reason = PureRejectReason::SlotOutOfBounds;
        return false;
    }
    out.slot = slot;

    const std::size_t baseOff = static_cast<std::size_t>(ring_offset) + kPoolHeadSkip;
    if (slot > (ring_len / kPoolEntryStride) + 1)
    {
        out.reject_reason = PureRejectReason::SlotOutOfBounds;
        return false;
    }
    const std::size_t coordOff = baseOff + static_cast<std::size_t>(slot) * kPoolEntryStride;
    if (coordOff < baseOff || coordOff + 12U > ring_len)
    {
        out.reject_reason = PureRejectReason::SlotOutOfBounds;
        return false;
    }

    float xyz[3]{};
    std::memcpy(xyz, ring_buf + coordOff, 12U);
    PureRejectReason r = PureRejectReason::None;
    if (!ValidateWorldCoordinate(xyz, &r))
    {
        out.reject_reason = r;
        return false;
    }

    out.ok = true;
    out.reject_reason = PureRejectReason::None;
    out.x = xyz[0];
    out.y = xyz[1];
    out.z = xyz[2];
    return true;
}

PureAlgorithmOutput StepAlgorithm2(const PureAlgorithmInput &in,
                                   PureAlgorithmState &state) noexcept
{
    PureAlgorithmOutput out{};

    struct SlotEntry
    {
        PureSite site;
        const PureCandidate *cand;
    };
    SlotEntry order[5]{};
    int orderCount = 0;
    const auto push = [&](PureSite site, const PureCandidate &c) {
        if (orderCount < 5)
            order[orderCount++] = {site, &c};
    };

    switch (in.priority_mode)
    {
    case 1:
        push(PureSite::MeshTransform, in.mesh_component);
        push(PureSite::RootTransform, in.root_component);
        push(PureSite::RepMovement, in.rep_movement);
        push(PureSite::RingPool, in.coord_interp);
        push(PureSite::RingPool, in.udp);
        break;
    case 2:
        push(PureSite::RepMovement, in.rep_movement);
        break;
    case 3:
        push(PureSite::RingPool, in.udp);
        push(PureSite::RingPool, in.coord_interp);
        break;
    case 0:
    default:
        push(PureSite::RingPool, in.udp);
        push(PureSite::RingPool, in.coord_interp);
        push(PureSite::RepMovement, in.rep_movement);
        push(PureSite::RootTransform, in.root_component);
        push(PureSite::MeshTransform, in.mesh_component);
        break;
    }

    const float thresholdCm = std::max(10.0f, in.jump_threshold_cm);
    const std::uint32_t maxHold = std::max<std::uint32_t>(1U, in.hold_max_frames);
    const bool holdWindowOk =
        state.has_last_good &&
        in.frame_index >= state.last_good_frame &&
        (in.frame_index - state.last_good_frame) <= maxHold;

    PureRejectReason firstReject = PureRejectReason::NoValidCandidate;
    bool jumpTriggered = false;
    float rejectedJumpCm = 0.0f;

    for (int i = 0; i < orderCount; ++i)
    {
        const PureCandidate *cand = order[i].cand;
        if (!cand || !cand->available)
            continue;

        const float adjusted[3] = {
            cand->x, cand->y, cand->z + in.compensation_z};
        PureRejectReason rej = PureRejectReason::None;
        if (!ValidateWorldCoordinate(adjusted, &rej))
        {
            if (firstReject == PureRejectReason::NoValidCandidate)
                firstReject = rej;
            continue;
        }

        float jumpCm = 0.0f;
        if (in.allow_jump_suppression && holdWindowOk)
        {
            jumpCm = DistanceCm(adjusted[0], adjusted[1], adjusted[2],
                                state.last_x, state.last_y, state.last_z);
            if (jumpCm >= thresholdCm)
            {
                jumpTriggered = true;
                rejectedJumpCm = jumpCm;
                firstReject = PureRejectReason::JumpSuppressed;
                continue;
            }
        }

        state.has_last_good = true;
        state.last_x = adjusted[0];
        state.last_y = adjusted[1];
        state.last_z = adjusted[2];
        state.last_good_frame = in.frame_index;

        out.valid = true;
        out.source = order[i].site;
        out.reject_reason = PureRejectReason::None;
        out.x = adjusted[0];
        out.y = adjusted[1];
        out.z = adjusted[2];
        out.raw_jump_cm = jumpCm;
        return out;
    }

    if (in.allow_last_good_hold && holdWindowOk)
    {
        const float held[3] = {state.last_x, state.last_y, state.last_z};
        if (ValidateWorldCoordinate(held))
        {
            out.valid = true;
            out.source = PureSite::LastGoodHold;
            out.reject_reason = firstReject;
            out.x = state.last_x;
            out.y = state.last_y;
            out.z = state.last_z;
            out.raw_jump_cm = jumpTriggered ? rejectedJumpCm : 0.0f;
            out.jump_suppressed = jumpTriggered;
            out.held_last_good = true;
            out.hold_frames_used = static_cast<std::uint32_t>(
                in.frame_index - state.last_good_frame);
            return out;
        }
    }

    if (state.has_last_good && in.frame_index >= state.last_good_frame &&
        (in.frame_index - state.last_good_frame) > maxHold)
    {
        state.has_last_good = false;
    }

    out.valid = false;
    out.source = PureSite::None;
    out.reject_reason = firstReject;
    out.raw_jump_cm = jumpTriggered ? rejectedJumpCm : 0.0f;
    out.jump_suppressed = jumpTriggered;
    return out;
}

const AlgorithmBoundaryInfo &GetAlgorithmBoundaryInfo() noexcept
{
    static const AlgorithmBoundaryInfo info{
        {
            "FEncHandler/FEncVector/FEncTransform 布局与明密文门禁 (+0xB4/+0x148/+0x160/+0x210)",
            "反原点/反(100,100)哨兵/反y==-x共线广播密文门禁 (<=100000cm)",
            "RingPool 48B 步长与 index==index_after 稳定双读 + Expr RPN 槽位求值",
            "CoordinateAlgorithm2 四档优先级仲裁 + 100cm 抗跳变 + Last-Good Hold 窗口",
            "UDP RC4 + 33^3(35937) 滚动校验 + RawDeflate + 0x40A/0x40B/0x43F 子记录解包",
        },
        {
            "libUE4+0x200beb60/libtersafe 动态解密指令流（随版本/会话变化，静态不可还原固定闭式）",
            "ARM64 PACGA 硬件密钥运算（需目标进程内核态 APGAKey / ioctl 0xC020440C oracle）",
            "libapollo.so 运行时 4 跳动态会话密钥（需实时读取目标进程内存对象链）",
            "libWorkerCoordinates.so 闭源专有坐标解释器（未随仓分发，仅保留接口与离线仿真状态机）",
        }};
    return info;
}

const char *PureRejectReasonName(PureRejectReason r) noexcept
{
    switch (r)
    {
    case PureRejectReason::None: return "none";
    case PureRejectReason::NullOrShortBuffer: return "short_buffer";
    case PureRejectReason::NonFinite: return "non_finite";
    case PureRejectReason::OriginSentinel: return "origin_sentinel";
    case PureRejectReason::Sentinel100: return "sentinel_100";
    case PureRejectReason::CollinearBroadcastCipher: return "collinear_cipher";
    case PureRejectReason::OutOfWorldBounds: return "out_of_bounds";
    case PureRejectReason::EncryptedGated: return "encrypted_gated";
    case PureRejectReason::InvalidTransformBasis: return "invalid_basis";
    case PureRejectReason::IndexUnstable: return "index_unstable";
    case PureRejectReason::SlotOutOfBounds: return "slot_oob";
    case PureRejectReason::JumpSuppressed: return "jump_suppressed";
    case PureRejectReason::NoValidCandidate: return "no_valid_candidate";
    }
    return "unknown";
}

const char *PureSiteName(PureSite s) noexcept
{
    switch (s)
    {
    case PureSite::None: return "none";
    case PureSite::RepMovement: return "RepMovement(+0xB4)";
    case PureSite::RootTransform: return "RootTransform(+0x210)";
    case PureSite::RootEncVector: return "RootEncVector(+0x148)";
    case PureSite::RootCopy: return "RootCopy(+0x160)";
    case PureSite::MeshTransform: return "MeshTransform(+0x210)";
    case PureSite::RingPool: return "RingPool";
    case PureSite::LastGoodHold: return "LastGoodHold";
    }
    return "unknown";
}

} // namespace dfm::coord::pure
