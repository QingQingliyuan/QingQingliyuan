// v40 research stub — 0xc220f8 breakpoint-decrypt stack-slice parsing helpers.
// 纯数据函数；未接线到 decrypt_method，未在真机验证。依据 NOTES_v40_breakpoint_decrypt.md。

#include "decrypt/breakpoint_decrypt.h"

#include <algorithm>
#include <cstring>

namespace QingQingliyuanBreakpointDecrypt
{
bool DecodeStackHit(const uint8_t *stack_buf, size_t stack_len,
                    const uint8_t *q0_16, HitDecoded *out) noexcept
{
    if (stack_buf == nullptr || q0_16 == nullptr || out == nullptr)
        return false;

    const size_t need = std::max<size_t>(
        static_cast<size_t>(kOffA) + 8, static_cast<size_t>(kOffB) + 12);
    if (need > kMaxStackRead || stack_len < need)
        return false;

    uint64_t raw = 0;
    std::memcpy(&raw, stack_buf + kOffA, sizeof(raw));
    const uint64_t ptr = raw & kPtrMask;
    if (ptr < 0x10000ULL || ptr >= 0x0001000000000000ULL)
        return false;

    out->ptr = ptr;
    std::memcpy(out->vec3_a, stack_buf + kOffB, 12);
    std::memcpy(out->vec3_b, q0_16, 12);
    out->valid = true;
    return true;
}

} // namespace QingQingliyuanBreakpointDecrypt
