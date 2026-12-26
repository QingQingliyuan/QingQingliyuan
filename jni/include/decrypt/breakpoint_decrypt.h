#pragma once

// v40 research stub — 0xc220f8 SIGTRAP breakpoint-decrypt layout constants.
// 依据 NOTES_v40_breakpoint_decrypt.md（该文档为静态研究笔记，本文件不是已接线的功能）。
// 所有地址/偏移均以 libJiaoYe.so（SHA-256 944074a4…72ef22）的链接偏移为准。

#include <cstddef>
#include <cstdint>

namespace QingQingliyuanBreakpointDecrypt
{
// STATE = 0x13969d8（.data，0x80158 B）
inline constexpr uint64_t kStateBase = 0x13969d8ULL;
inline constexpr uint64_t kStateTargetPc = 0x28;      // 0x1396a00
inline constexpr uint64_t kStateEnabled = 0x32;
inline constexpr uint64_t kStateInflight = 0x34;
inline constexpr uint64_t kStateDropped = 0x38;
inline constexpr uint64_t kStateHitCount = 0xb8;
inline constexpr uint64_t kStateStored = 0xc0;
inline constexpr uint64_t kStateTableBase = 0xc8;     // 8192 * 0x40
inline constexpr uint64_t kStateOffA = 0x800e4;      // uint16_t, init 0x28
inline constexpr uint64_t kStateOffB = 0x800e6;      // uint16_t, init 0x30
inline constexpr uint64_t kStatePid = 0x80110;       // int32_t
inline constexpr uint64_t kStateReq = 0x80128;
inline constexpr uint64_t kStateHit = 0x80130;

inline constexpr uint32_t kOffA = 0x28;
inline constexpr uint32_t kOffB = 0x30;
inline constexpr uint32_t kMaxStackRead = 0x40;
inline constexpr uint32_t kStackBack = 0x500;
inline constexpr uint64_t kPtrMask = 0x00ffffffffffffffULL;

struct HitDecoded
{
    bool valid = false;
    uint64_t ptr = 0;
    uint32_t tag = 0;
    float vec3_a[3] = {0.0f, 0.0f, 0.0f};
    float vec3_b[3] = {0.0f, 0.0f, 0.0f};
};

// 0xc2c1d4 的哈希槽公式
inline uint32_t HashSlot(uint64_t k) noexcept
{
    const uint64_t h = (k ^ (k >> 17)) * 0x9e3779b97f4a7c15ULL;
    return static_cast<uint32_t>((h ^ (h >> 32)) & 0x1fffULL);
}

// 0xc220f8 在 stack_src=(sp-0x500)&~0x3f 处的 0x40B 栈切片解析。
// 需要调用方另行用 READ_MEM 读 ptr 的前 4 字节得到 u32_tag。
bool DecodeStackHit(const uint8_t *stack_buf, size_t stack_len,
                    const uint8_t *q0_16, HitDecoded *out) noexcept;

} // namespace QingQingliyuanBreakpointDecrypt
