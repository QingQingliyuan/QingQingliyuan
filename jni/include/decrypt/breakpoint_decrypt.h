#pragma once

// v40: 断点解密（decrypt_method=4）—— TwT 硬件执行断点 + 0xc220f8 数据流。
// 依据 NOTES_v40_breakpoint_decrypt.md / antigravity_report4.md / antigravity_report5.md。
// 本模块提供：
//   1) 布局常量与 DecodeStackHit()（来自 0xc220f8 的 stack-slice 解析）
//   2) Tick()/GetStatus()/TryReadCoordinate() 运行时（decrypt_method==4 时由 main 调 Tick）
//   3) 与 TwT BP_* ABI 的对接（driver->twt_bp_*）

#include <cstddef>
#include <cstdint>

namespace QingQingliyuanBreakpointDecrypt
{
// STATE = 0x13969d8（.data，0x80158 B）—— 原 0xc220f8 状态体的静态布局常量。
// 说明：这些是原样本 so 的偏移，仅用于文档/对照；本仓库的运行时状态在下方 Status。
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
inline constexpr uint32_t kHashSlots = 8192;

// 0xc220f8 的栈切片解析结果（vec3_a = 栈 +0x30，vec3_b = Q0 低 12B）。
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
// q0_16 是命中现场 vregs[0]（Q0）的 16 字节小端内容；需要调用方另行读 ptr 的前 4 字节到 tag。
bool DecodeStackHit(const uint8_t *stack_buf, size_t stack_len,
                    const uint8_t *q0_16, HitDecoded *out) noexcept;

// 解密页状态快照（UI 卡用）
struct Status
{
    bool wanted = false;       // config.breakpoint_decrypt（解密方式=断点解密）
    bool inited = false;       // twt_bp_init() 成功
    bool installed = false;    // 硬件断点已安装
    bool scanned = false;      // 已完成 libUE4 签名扫描
    uint64_t handle = 0;
    uint64_t target_pc = 0;
    uint64_t probe_pc = 0;
    int32_t bp_tid = 0;
    int num_brps = -1;
    uint64_t total_hits = 0;   // 驱动总命中次数
    uint64_t entry_hits = 0;
      uint64_t ret_hits = 0;
      uint64_t probe_hits = 0;
      uint64_t probe_ret_hits = 0;
      uint64_t pending = 0;      // 上次查询时 ring buffer 可读条数
      uint64_t stored = 0;       // 成功入库的记录数
      uint64_t dropped = 0;      // 校验失败丢弃数
      uint64_t queued = 0;       // 等待配对的入口记录数
      uint64_t elapsed_ms = 0;   // 本轮启动至今毫秒数
      int thread_idx = 0;        // 当前线程轮换序号
      int thread_count = 0;      // 候选线程总数
      char phase[48] = {};       // 实时阶段
      char bp_tid_name[32] = {};
      char last_error[160] = {};
};

// 由 main loop 每帧调用（内部限速）；只有 config.breakpoint_decrypt 为真时才工作。
void Tick(int32_t pid, uint64_t libUE4);
void Reset();
Status GetStatus();

// 玩家坐标查询：key 是 0xc220f8 表键（原模块的 ptr；先试 RootComponent，再试 actor/mesh）。
// 返回 vec3_b（Q0 返回值）；如果 vec3_b 非法则退回 vec3_a。未命中返回 false。
bool TryReadCoordinate(uint64_t key, float &x, float &y, float &z);

} // namespace QingQingliyuanBreakpointDecrypt
