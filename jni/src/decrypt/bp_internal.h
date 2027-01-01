#pragma once

// v104: 断点解密3 内部共享层（仅 jni/src/decrypt/bp_*.cpp 与 breakpoint_decrypt.cpp 包含）。
// 公共 API 仍在 decrypt/breakpoint_decrypt.h；这里放三个编译单元共用的实现细节：
//   坐标表槽结构 / SampleContext::Impl / 时间与向量小工具 / 采集停摆判定 / 槽写入接口。
// 本头文件不依赖 Android 驱动层，host 自测（tests/bp_prefer_plain_test.cpp）可直接编译。

#include "decrypt/breakpoint_decrypt.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>

namespace QingQingliyuanBreakpointDecrypt
{
namespace bp_detail
{

struct Slot
{
    bool used = false;
    uint64_t key = 0;
    uint32_t tag = 0;
    float a[3] = {0.0f, 0.0f, 0.0f};
    float b[3] = {0.0f, 0.0f, 0.0f};
    uint64_t seq = 0;
    uint64_t ts_ms = 0;
    uint64_t src_base = 0;   // v49 诊断：产生该槽的命中 x0
    uint32_t store_off = 0;  // v49 诊断：写入该槽时用的偏移（key = src_base + store_off）
};

struct EntitySampleHistory
{
    bool has_last_good = false;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    uint64_t last_good_frame = 0;
    uint64_t last_good_ms = 0;
    uint64_t last_seen_frame = 0;
    SampleSource last_source = SampleSource::None;
};

} // namespace bp_detail
using bp_detail::EntitySampleHistory;
using bp_detail::Slot;

struct SampleContext::Impl
{
    std::mutex table_mu;
    Slot slots[kHashSlots]{};
    uint64_t seq = 0;

    std::mutex sample_mu;
    std::unordered_map<uint64_t, EntitySampleHistory> sample_history;
    uint64_t sample_session_id = 0;

    std::atomic<uint64_t> stored{0};
    std::atomic<uint64_t> dropped{0};
    std::atomic<uint64_t> table_hits{0};
    std::atomic<uint64_t> table_misses{0};
    std::atomic<uint64_t> fallback_hits{0};
    std::atomic<uint64_t> hold_hits{0};
    std::atomic<uint64_t> encrypted_skips{0};
    std::atomic<uint64_t> jump_rejects{0};
    // v104: 采集停摆时的 Hold 命中数 / 明文源自相矛盾次数（诊断）。
    std::atomic<uint64_t> idle_hold_hits{0};
    std::atomic<uint64_t> plain_mismatch{0};
    // v104: 最近一次坐标表写入时间（单调毫秒）；用于判断采集是否整体停摆。
    std::atomic<uint64_t> last_store_ms{0};

    void Reset()
    {
        {
            std::lock_guard<std::mutex> lock(table_mu);
            for (Slot &s : slots)
                s = Slot{};
            seq = 0;
        }
        {
            std::lock_guard<std::mutex> lock(sample_mu);
            sample_history.clear();
            sample_session_id = 0;
        }
        stored.store(0, std::memory_order_relaxed);
        dropped.store(0, std::memory_order_relaxed);
        table_hits.store(0, std::memory_order_relaxed);
        table_misses.store(0, std::memory_order_relaxed);
        fallback_hits.store(0, std::memory_order_relaxed);
        hold_hits.store(0, std::memory_order_relaxed);
        encrypted_skips.store(0, std::memory_order_relaxed);
        jump_rejects.store(0, std::memory_order_relaxed);
        idle_hold_hits.store(0, std::memory_order_relaxed);
        plain_mismatch.store(0, std::memory_order_relaxed);
        last_store_ms.store(0, std::memory_order_relaxed);
    }
};

namespace bp_detail
{

inline SampleContext &GlobalSampleContext()
{
    static SampleContext instance;
    return instance;
}

// v104: 无 read_fn 时的内存读取回退（Android 采集运行时在静态初始化时注入驱动读取；host 下为空）。
inline ReadMemFn g_fallback_read_fn = nullptr;

inline uint64_t NowMs() noexcept
{
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

inline bool IsValidUserPtr(uint64_t addr) noexcept
{
    return addr >= 0x10000ULL && addr < 0x0001000000000000ULL;
}

inline bool ReadWithFn(uint64_t addr, void *buf, size_t len, ReadMemFn read_fn, void *read_ctx) noexcept
{
    const uint64_t clean = ClearPointerTag(addr);
    if (!IsValidUserPtr(clean) || buf == nullptr || len == 0)
        return false;
    if (read_fn != nullptr)
        return read_fn(clean, buf, len, read_ctx);
    return g_fallback_read_fn != nullptr && g_fallback_read_fn(clean, buf, len, nullptr);
}

inline bool AllFiniteNonZero(const float v[3]) noexcept
{
    if (!std::isfinite(v[0]) || !std::isfinite(v[1]) || !std::isfinite(v[2]))
        return false;
    return v[0] != 0.0f || v[1] != 0.0f || v[2] != 0.0f;
}

inline float DistanceCm(const float a[3], const float b[3]) noexcept
{
    const float dx = a[0] - b[0];
    const float dy = a[1] - b[1];
    const float dz = a[2] - b[2];
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

// v104 采样参数（断点解密3 覆盖不全修复）：
//   kCaptureIdleMs      坐标表超过此时长没有新写入 => 视为采集整体停摆
//   kIdleHoldMs         停摆期间 Last-Good Hold 的最长维持时间（时间窗口，替代帧数窗口）
//   kPlainCrossCheckCm  Mesh/Root 明文平移的 30m 交叉校验阈值
inline constexpr uint64_t kCaptureIdleMs = 500;
inline constexpr uint64_t kIdleHoldMs = 1500;
inline constexpr float kPlainCrossCheckCm = 3000.0f;

inline bool IsCaptureIdle(const SampleContext::Impl &impl, uint64_t nowMs) noexcept
{
    const uint64_t last = impl.last_store_ms.load(std::memory_order_relaxed);
    return last == 0 || nowMs < last || (nowMs - last) > kCaptureIdleMs;
}

// 坐标表槽写入（调用方必须已持有 impl.table_mu）；定义在 bp_coord_table.cpp。
bool StoreSlotLocked(SampleContext::Impl &impl, uint64_t normKey, uint32_t tag, const float vec[3],
                     uint64_t ts, uint64_t srcBase, uint32_t storeOff) noexcept;

} // namespace bp_detail
} // namespace QingQingliyuanBreakpointDecrypt
