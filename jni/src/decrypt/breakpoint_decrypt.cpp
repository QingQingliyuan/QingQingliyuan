// v40+: 断点解密（decrypt_method=4）运行时。
// 驱动层（保留原 TwT BP_* ABI）：解析 libUE4 +0x200beb60 运行时解密函数 + 热函数探针 ->
//   TwT 硬件执行断点(BP_INST, RECORD) + 线程自适应 -> entry x0(FEncHandler*) & RET Q0 采样。
// 非驱动层（复刻扩展）：FEncHandler/FEncVector/FEncTransform 解析、多键优先级生成、
//   坐标哈希表写入/年龄校验查询、明密文门禁回退、100cm 跳变抑制与 Last-Good Hold。

#include "decrypt/breakpoint_decrypt.h"

#ifdef __ANDROID__
#include "config.h"
#include "driver/driver.h"
#include "emu/emu_log.h"
#include <dirent.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <errno.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace QingQingliyuanBreakpointDecrypt
{
namespace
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
} // namespace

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

SampleContext::SampleContext() : impl_(std::make_unique<Impl>()) {}
SampleContext::~SampleContext() = default;

void SampleContext::Reset()
{
    if (impl_)
        impl_->Reset();
}

SampleStats SampleContext::GetStats() const
{
    SampleStats s{};
    if (!impl_)
        return s;
    s.stored = impl_->stored.load(std::memory_order_relaxed);
    s.dropped = impl_->dropped.load(std::memory_order_relaxed);
    s.table_hits = impl_->table_hits.load(std::memory_order_relaxed);
    s.table_misses = impl_->table_misses.load(std::memory_order_relaxed);
    s.fallback_hits = impl_->fallback_hits.load(std::memory_order_relaxed);
    s.hold_hits = impl_->hold_hits.load(std::memory_order_relaxed);
    s.encrypted_skips = impl_->encrypted_skips.load(std::memory_order_relaxed);
    s.jump_rejects = impl_->jump_rejects.load(std::memory_order_relaxed);
    s.idle_hold_hits = impl_->idle_hold_hits.load(std::memory_order_relaxed);
    s.plain_mismatch = impl_->plain_mismatch.load(std::memory_order_relaxed);
    return s;
}

namespace
{
SampleContext &GlobalSampleContext()
{
    static SampleContext instance;
    return instance;
}

int32_t g_pid = 0;
uint64_t g_base = 0;
int g_active_mode = 0; // 0=关闭, 3=断点解密3（TwT 硬件断点 · 明文向量）
bool g_was_wanted = false;
bool g_inited = false;
bool g_installed = false;
bool g_scanned = false;
int g_num_brps = -1;
int g_num_wrps = -1;

uint64_t g_handle = 0;

struct ThreadCandidate
{
    int32_t tid = 0;
    std::string name;
    int priority = 100;
    uint64_t cpu_ticks = 0;
};

int32_t g_bp_tid = 0;
char g_bp_tid_name[32] = "-";
std::vector<ThreadCandidate> g_thread_candidates;
std::unordered_map<int32_t, uint64_t> g_enospc_tids;
size_t g_thread_idx = 0;
uint64_t g_install_ms = 0;
uint64_t g_start_ms = 0;
uint64_t g_install_fail_ms = 0;
uint64_t g_install_cooldown_ms = 0;
char g_phase[48] = "待机";
int g_last_install_errno = 0;

uint64_t g_total_hits = 0;
uint64_t g_entry_hits = 0;
uint64_t g_pending = 0;

uint64_t g_last_init_try_ms = 0;
uint64_t g_last_error_log_ms = 0;
uint64_t g_last_stats_log_ms = 0;
int g_logged_lookup_hits = 0;
char g_last_error[160] = "-";

// ---- v48 / A 方案：断点解密3（明文向量） ----
// libUE4+0x10451B58 是函数入口第一条指令 `ldr q0, [x1]`（前置 8 个 nop 对齐）：
//   x0 = 目标组件（本函数随后按 libUE4+0x200beb68 的 mode 与 [x0+0x174] handler 决定明文直写/解密分支；
//        明文路径为 str d0,[x0,#0x168] / add x8,x0,#0x170 / st1 {v0.s}[2],[x8]），
//   x1 = 源 FVector 指针（入口瞬间已是明文，读 [x1] 三个 float 即可）。
// 指令字静态已核：3dc00020(ldr q0,[x1]) b007e368 4e1c1fe0 396da108 7100091f 36000282。
// v99: 采集点回到 libUE4+0x10451E40（B decryptFn 返回后，x20=目标组件、Q0=解密结果）。
// v96–v98 曾改用函数入口 0x10451B58（ldr q0,[x1]）并按 x0/x1 取值：该入口对所有组件的
// FEncVector(+0x160) 拷贝都会触发，其中明文组件（handler=0xFFFF）拷进来的往往不是变换平移
// （真机日志出现 (0,0,21034.3)、(-9827,0,0) 等同值落到多个 actor 的 root 键上），
// 写进坐标表后把人机原本每帧新鲜的 Mesh 坐标覆盖成 85~130 米外的定值——即“框不跟人”。
// 解密分支（B 点）只对加密组件触发，Q0 才是真正的明文变换，故恢复为唯一采集点。
constexpr uint64_t kVecBpEntryOff = 0x10451E40ULL;
constexpr uint32_t kVecBpEntryInsn = 0x17FFFFB8U; // b decryptFn
uint64_t g_vec_handle = 0;
uint64_t g_vec_pc = 0;
uint64_t g_vec_hits = 0;
uint64_t g_vec_from_x1 = 0;
uint64_t g_vec_dropped = 0;
// v104: 自安装以来已处理的命中条数 / 驱动累计命中数减去已处理数（环形缓冲溢出丢失）。
uint64_t g_vec_processed = 0;
uint64_t g_vec_lost = 0;
// v104: 采集停摆告警限速（每 5s 比较一次 stored 计数）。
uint64_t g_last_idle_stored = 0;
uint64_t g_last_idle_log_ms = 0;
int g_logged_vec_hits = 0;

// v61: 明文向量采集的多线程扩展句柄。
// 原实现只把执行断点挂在单个 GameThread 上；真机实测该线程对真人角色的 getter 命中
// 会成段停顿（entry 计数 20s+ 不增长），期间断点表只剩旧值 -> 保证/过期 -> 真人框
// 不跟人甚至不绘制。这里把空闲的硬件断点同时挂到最可能读取组件变换的线程上，
// 所有句柄在 Tick 里统一轮询，命中统一走 ProcessVecHit 入同一张表。
struct VecExtraHandle
{
    uint64_t handle = 0;
    int32_t tid = 0;
    char name[32] = "-";
};
std::vector<VecExtraHandle> g_vec_extras;
// v65: mode3 主断点固定到 GameThread（真机唯一有 TF 命中的线程是 tid=16952）。
// 旧逻辑 8s 零命中就按候选表轮换：开局/加载期 getter 不执行便被轮换走，要 32×8s 才转回
// GameThread，期间 entry=0、B=0，真人框拿不到断点锚点。
int32_t g_vec_pin_tid = 0;
int g_vec_pin_fails = 0;

uint64_t NowMs() noexcept
{
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

const char *LogTag() noexcept
{
    return "vecbp";
}

void SetError(const char *msg)
{
    std::snprintf(g_last_error, sizeof(g_last_error), "%s", msg ? msg : "-");
}

bool IsValidUserPtr(uint64_t addr) noexcept
{
    return addr >= 0x10000ULL && addr < 0x0001000000000000ULL;
}

bool ReadTarget(uint64_t addr, void *buf, size_t len) noexcept
{
#ifdef __ANDROID__
    if (!driver || g_pid <= 0 || addr == 0 || buf == nullptr || len == 0)
        return false;
    return driver->read_process(static_cast<pid_t>(g_pid), static_cast<uintptr_t>(addr), buf, len);
#else
    (void)addr;
    (void)buf;
    (void)len;
    return false;
#endif
}

bool ReadWithFn(uint64_t addr, void *buf, size_t len, ReadMemFn read_fn, void *read_ctx) noexcept
{
    const uint64_t clean = ClearPointerTag(addr);
    if (!IsValidUserPtr(clean) || buf == nullptr || len == 0)
        return false;
    if (read_fn != nullptr)
        return read_fn(clean, buf, len, read_ctx);
    return ReadTarget(clean, buf, len);
}

bool AllFiniteNonZero(const float v[3]) noexcept
{
    if (!std::isfinite(v[0]) || !std::isfinite(v[1]) || !std::isfinite(v[2]))
        return false;
    return v[0] != 0.0f || v[1] != 0.0f || v[2] != 0.0f;
}

float DistanceCm(const float a[3], const float b[3]) noexcept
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
constexpr uint64_t kCaptureIdleMs = 500;
constexpr uint64_t kIdleHoldMs = 1500;
constexpr float kPlainCrossCheckCm = 3000.0f;

bool IsCaptureIdle(const SampleContext::Impl &impl, uint64_t nowMs) noexcept
{
    const uint64_t last = impl.last_store_ms.load(std::memory_order_relaxed);
    return last == 0 || nowMs < last || (nowMs - last) > kCaptureIdleMs;
}

#ifdef __ANDROID__
uint64_t ReadThreadCpuTicks(int32_t pid, int32_t tid)
{
    char path[96]{};
    std::snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", pid, tid);
    FILE *f = std::fopen(path, "r");
    if (!f)
        return 0;
    char buf[512]{};
    const size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    buf[n] = '\0';
    const char *rparen = std::strrchr(buf, ')');
    if (!rparen)
        return 0;
    unsigned long long utime = 0, stime = 0;
    char state = 0;
    long dummy = 0;
    unsigned long udummy = 0;
    if (std::sscanf(rparen + 1,
                    " %c %ld %ld %ld %ld %ld %lu %lu %lu %lu %lu %llu %llu",
                    &state, &dummy, &dummy, &dummy, &dummy, &dummy,
                    &udummy, &udummy, &udummy, &udummy, &udummy,
                    &utime, &stime) >= 13)
    {
        return static_cast<uint64_t>(utime + stime);
    }
    return 0;
}

void BuildThreadCandidates(int32_t pid)
{
    g_thread_candidates.clear();
    g_thread_idx = 0;

    ThreadCandidate leader{};
    leader.tid = pid;
    leader.name = "tgid";
    // 优先挂 GameThread/RenderThread/TaskGraph 等工作线程，tgid 作为兜底放在其后，
    // 避免启动即在 tgid 占满槽位 8s 后轮换引发 ENOSPC 跳过真正 GameThread。
    leader.priority = 10;
    leader.cpu_ticks = ReadThreadCpuTicks(pid, pid);

    const uint64_t now = NowMs();
    for (auto it = g_enospc_tids.begin(); it != g_enospc_tids.end();)
    {
        if (now < it->second || (now - it->second) >= 120000ULL)
            it = g_enospc_tids.erase(it);
        else
            ++it;
    }

    auto collectAll = [&](bool skipEnospc) {
        std::vector<ThreadCandidate> extras;
        if (!skipEnospc || g_enospc_tids.find(pid) == g_enospc_tids.end())
            extras.push_back(leader);

        char taskDir[64]{};
        std::snprintf(taskDir, sizeof(taskDir), "/proc/%d/task", pid);
        DIR *dir = ::opendir(taskDir);
        if (!dir)
            return extras;

        while (dirent *entry = ::readdir(dir))
        {
            if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
                continue;
            const int32_t tid = static_cast<int32_t>(std::strtol(entry->d_name, nullptr, 10));
            if (tid <= 0 || tid == pid)
                continue;
            if (skipEnospc && g_enospc_tids.find(tid) != g_enospc_tids.end())
                continue;
            char commPath[96]{};
            std::snprintf(commPath, sizeof(commPath), "/proc/%d/task/%d/comm", pid, tid);
            std::string comm = "tid";
            if (FILE *f = std::fopen(commPath, "r"))
            {
                char name[64]{};
                const size_t n = std::fread(name, 1, sizeof(name) - 1, f);
                std::fclose(f);
                name[n] = '\0';
                while (std::strlen(name) > 0 &&
                       (name[std::strlen(name) - 1] == '\n' ||
                        name[std::strlen(name) - 1] == '\r'))
                {
                    name[std::strlen(name) - 1] = '\0';
                }
                if (name[0] != '\0')
                    comm = name;
            }
            int prio = 50;
            if (comm.find("GameThread") != std::string::npos)
                prio = 1;
            else if (comm.find("RenderThread") != std::string::npos)
                prio = 2;
            else if (comm.find("RHIThread") != std::string::npos)
                prio = 3;
            else if (comm.find("TaskGraph") != std::string::npos)
                prio = 4;
            else if (comm.find("UE4") != std::string::npos || comm.find("Async") != std::string::npos)
                prio = 5;

            ThreadCandidate cand{};
            cand.tid = tid;
            cand.name = comm;
            cand.priority = prio;
            cand.cpu_ticks = ReadThreadCpuTicks(pid, tid);
            extras.push_back(std::move(cand));
        }
        ::closedir(dir);
        return extras;
    };

    std::vector<ThreadCandidate> extras = collectAll(true);
    if (extras.empty())
    {
        g_enospc_tids.clear();
        extras = collectAll(false);
    }

    std::sort(extras.begin(), extras.end(), [](const ThreadCandidate &a, const ThreadCandidate &b) {
        if (a.priority != b.priority)
            return a.priority < b.priority;
        return a.cpu_ticks > b.cpu_ticks;
    });

    // v42（2026-12-31 真机实测）：旧逻辑按 priority 排序后直接截断 11 个候选。真机进程内
    // 有 15 个名为 GameThread 的线程，priority=1 的它们把 11 个槽位全部占满，RenderThread /
    // TaskGraph / MainThread-UE4(tgid) 永远进不了候选集；3 个硬件断点（decryptFn entry、
    // ret 与 GetComponentTransform 热探针）在全部 GameThread 上轮换后仍是 entry=0/ret=0/
    // probe=0，dmesg 的 bp_get_hit_count 也返回 hit_total_count:0。
    // 改为按线程名分组轮取：第一轮每个名字（TaskGraphNP 0/1… 归并为同一前缀组）只取 CPU
    // 最高的一个，第二轮扩展核心组（GameThread/TaskGraphNP 等，确保 TaskGraphNP 2..5 入选），
    // 最后补位；同时跳过已知 ENOSPC 的线程。
    auto groupKey = [](const std::string &comm) -> std::string {
        const size_t sp = comm.find(' ');
        return sp == std::string::npos ? comm : comm.substr(0, sp);
    };
    std::unordered_map<std::string, int> groupCount;
    std::vector<ThreadCandidate> ordered;
    std::vector<char> picked(extras.size(), 0);
    auto tryTake = [&](size_t idx, int maxPerGroup) -> bool {
        if (picked[idx])
            return false;
        const std::string key = groupKey(extras[idx].name);
        int &count = groupCount[key];
        if (count >= maxPerGroup)
            return false;
        ++count;
        picked[idx] = 1;
        ordered.push_back(extras[idx]);
        return true;
    };
    constexpr size_t kMaxCandidates = 32;
    for (int pass = 0; pass < 4 && ordered.size() < kMaxCandidates; ++pass)
    {
        const int limit = pass == 0 ? 1 : (pass == 1 ? 8 : (pass == 2 ? 12 : 1000));
        for (size_t i = 0; i < extras.size(); ++i)
        {
            if (ordered.size() >= kMaxCandidates)
                break;
            // 低优先级（名字无匹配的杂线程）只在补位阶段才纳入，避免挤掉热线程。
            if (pass < 3 && extras[i].priority >= 50)
                continue;
            if (pass == 1 && extras[i].priority > 4)
                continue;
            tryTake(i, limit);
        }
    }
    for (ThreadCandidate &c : ordered)
        g_thread_candidates.push_back(std::move(c));

    std::string summary;
    for (size_t i = 0; i < g_thread_candidates.size(); ++i)
    {
        char item[64]{};
        std::snprintf(item, sizeof(item), "%s%d(%s,p%d)",
                      i == 0 ? "" : " ",
                      g_thread_candidates[i].tid,
                      g_thread_candidates[i].name.c_str(),
                      g_thread_candidates[i].priority);
        summary += item;
    }
    EMU_LOGI("%s: thread candidates (%zu): %s",
             LogTag(), g_thread_candidates.size(), summary.c_str());
}

// v65: mode3 主断点线程选择——固定为候选表中 CPU 占用最高的 GameThread。
bool PickVecPinnedCandidate(ThreadCandidate &out)
{
    if (g_thread_candidates.empty())
        return false;
    for (const ThreadCandidate &c : g_thread_candidates)
    {
        if (c.tid == g_vec_pin_tid && c.name.find("GameThread") != std::string::npos)
        {
            out = c;
            return true;
        }
    }
    for (const ThreadCandidate &c : g_thread_candidates)
    {
        if (c.name.find("GameThread") != std::string::npos)
        {
            g_vec_pin_tid = c.tid;
            out = c;
            return true;
        }
    }
    g_vec_pin_tid = 0;
    return false;
}

void UninstallBreakpoints()
{
    if (driver)
    {
        if (g_vec_handle != 0)
        {
            errno = 0;
            if (!driver->twt_bp_uninst(g_vec_handle))
            {
                const int err = errno;
                EMU_LOGW("%s: twt_bp_uninst(0x%llX) failed tid=%d(%s) errno=%d(%s)",
                         LogTag(),
                         static_cast<unsigned long long>(g_vec_handle),
                         g_bp_tid, g_bp_tid_name, err, std::strerror(err));
            }
        }
        for (const VecExtraHandle &e : g_vec_extras)
        {
            if (e.handle == 0)
                continue;
            errno = 0;
            if (!driver->twt_bp_uninst(e.handle))
            {
                const int err = errno;
                EMU_LOGW("%s: vecbp: extra twt_bp_uninst(0x%llX) tid=%d(%s) failed errno=%d(%s)",
                         LogTag(),
                         static_cast<unsigned long long>(e.handle),
                         e.tid, e.name, err, std::strerror(err));
            }
        }
    }
    g_vec_extras.clear();
    g_vec_handle = 0;
    g_handle = 0;
    g_installed = false;
    g_entry_hits = 0;
    g_total_hits = 0;
    g_pending = 0;
}

// ---- v48 / A 方案：断点解密3（明文向量）运行时 ----
// 只占一个 BRP 槽：挂 libUE4+0x10451B58，命中时入口寄存器 x0/x1/sp 即现场（无需配对 RET/Q0）。
// v61: 在已安装的主句柄之外，再把同一个只读执行断点挂到 RenderThread（1 个）与
// TaskGraphNP 工作线程（至多 3 个）。每个线程只用 1 个 brp；失败（如 ENOSPC）只记录并跳过，
// 不影响主句柄。可用 brps=6，主 1 + 额外 4 = 5 个。
void InstallVecExtraBreakpoints(int32_t primaryTid, uint64_t pc)
{
    g_vec_extras.clear();
    if (driver == nullptr || g_thread_candidates.empty())
        return;
    int npCount = 0;
    bool renderPicked = false;
    constexpr size_t kMaxExtra = 4;
    for (const ThreadCandidate &tc : g_thread_candidates)
    {
        if (g_vec_extras.size() >= kMaxExtra)
            break;
        if (tc.tid == primaryTid)
            continue;
        const bool isRender = tc.name.rfind("RenderThread", 0) == 0;
        const bool isNP = tc.name.rfind("TaskGraphNP", 0) == 0;
        if (!isRender && !isNP)
            continue;
        if ((isRender && renderPicked) || (isNP && npCount >= 3))
            continue;
        bool already = false;
        for (const VecExtraHandle &e : g_vec_extras)
        {
            if (e.tid == tc.tid)
                already = true;
        }
        if (already)
            continue;
        errno = 0;
        const uint64_t eh = driver->twt_bp_inst(
            tc.tid, pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X, TWT_BP_FLAG_RECORD);
        if (eh == 0)
        {
            EMU_LOGW("%s: vecbp: extra install tid=%d(%s) failed errno=%d(%s), skipped",
                     LogTag(), tc.tid, tc.name.c_str(), errno, std::strerror(errno));
            continue;
        }
        VecExtraHandle e{};
        e.handle = eh;
        e.tid = tc.tid;
        std::snprintf(e.name, sizeof(e.name), "%s", tc.name.c_str());
        g_vec_extras.push_back(e);
        if (isRender)
            renderPicked = true;
        else
            ++npCount;
        EMU_LOGI("%s: vecbp: extra vector breakpoint tid=%d(%s) pc=0x%llX h=0x%llX",
                 LogTag(), tc.tid, tc.name.c_str(),
                 static_cast<unsigned long long>(pc),
                 static_cast<unsigned long long>(eh));
    }
    std::string picked;
    for (const VecExtraHandle &e : g_vec_extras)
    {
        char b[56]{};
        std::snprintf(b, sizeof(b), "%s%d(%s)", picked.empty() ? "" : " ", e.tid, e.name);
        picked += b;
    }
    EMU_LOGI("%s: vecbp: multi-thread capture armed primary=%d(%s) extras=%zu [%s]",
             LogTag(), primaryTid, g_bp_tid_name, g_vec_extras.size(), picked.c_str());
}

bool InstallVecBreakpointForTid(int32_t targetTid, const char *tidName)
{
    UninstallBreakpoints();
    g_bp_tid = targetTid;
    g_last_install_errno = 0;
    std::snprintf(g_bp_tid_name, sizeof(g_bp_tid_name), "%s", tidName ? tidName : "-");
    if (g_base == 0 || driver == nullptr)
    {
        SetError("vecbp: libUE4 base 未知");
        return false;
    }
    const uint64_t pc = g_base + kVecBpEntryOff;
    uint32_t insn = 0;
    if (!ReadTarget(pc, &insn, sizeof(insn)) || insn != kVecBpEntryInsn)
    {
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "vecbp: 入口指令校验失败 @0x%llX insn=0x%08X 期望=0x%08X（libUE4 版本/偏移不符）",
                      static_cast<unsigned long long>(pc), insn, kVecBpEntryInsn);
        SetError(msg);
        std::snprintf(g_phase, sizeof(g_phase), "入口指令不符");
        EMU_LOGW("%s: %s tid=%d(%s)", LogTag(), msg, targetTid, g_bp_tid_name);
        return false;
    }
    errno = 0;
    const uint64_t h = driver->twt_bp_inst(
        targetTid, pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
        TWT_BP_FLAG_RECORD);
    const int herr = errno;
    if (h == 0)
    {
        g_last_install_errno = herr;
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "vecbp: twt_bp_inst(0x%llX) 失败 tid=%d(%s) errno=%d(%s)",
                      static_cast<unsigned long long>(pc), targetTid, g_bp_tid_name,
                      herr, std::strerror(herr));
        SetError(msg);
        std::snprintf(g_phase, sizeof(g_phase), "安装失败(vec)");
        EMU_LOGW("%s: %s", LogTag(), msg);
        return false;
    }
    g_vec_handle = h;
    g_vec_pc = pc;
    g_vec_hits = 0;
    g_vec_from_x1 = 0;
    g_vec_dropped = 0;
    g_logged_vec_hits = 0;
    g_vec_processed = 0;
    g_vec_lost = 0;
    g_last_idle_stored = 0;
    g_handle = h;
    g_installed = true;
    g_install_ms = NowMs();
    g_install_fail_ms = 0;
    g_install_cooldown_ms = 0;
    g_last_install_errno = 0;
    std::snprintf(g_phase, sizeof(g_phase), "轮询明文向量");
    SetError("-");
    EMU_LOGI("%s: vec breakpoint installed tid=%d(%s) pc=0x%llX(libUE4+0x%llX) insn=0x%08X h=0x%llX brps=%d slots=1",
             LogTag(), g_bp_tid, g_bp_tid_name,
             static_cast<unsigned long long>(pc),
             static_cast<unsigned long long>(kVecBpEntryOff),
             insn,
             static_cast<unsigned long long>(h), g_num_brps);
    InstallVecExtraBreakpoints(targetTid, pc);
    return true;
}

// v52/v99: FEncTransform 明文向量采集点。
// libUE4+0x10451E40 是 `b decryptFn`（组件变换解密函数的尾调用）：此刻 x20 = 目标组件，
// Q0 = 解密后的明文 FVector（12 字节）。只对加密组件触发，因此 Q0 就是真正的明文变换平移。
// v96–v98 曾改用函数入口 0x10451B58（ldr q0,[x1]），该入口对明文组件的 FEncVector 拷贝
// 也会触发并写入非平移值，导致“框不跟人”；v99 起恢复为唯一采集点。
void ProcessVecHit(const twt_bp_hit_item &it, uint64_t expected_pc)
{
    (void)expected_pc;
    const twt_bp_user_pt_regs &r = it.regs_info;
    // B 点：x20=目标组件，Q0=解密后的明文向量（12 字节）。
    const uint64_t comp = r.regs[20] & kPtrMask;
    const uint64_t pc = r.pc & kPtrMask;
    ++g_vec_hits;

    float q0v[3] = {0.0f, 0.0f, 0.0f};
    std::memcpy(q0v, &r.vregs[0], sizeof(q0v));
    const bool q0Ok = IsValidWorldCoord(q0v);
    const bool compOk = IsValidUserPtr(comp);
    uint16_t handlerIdx = 0;
    const bool idxReadable = compOk && ReadTarget(comp + kCompTransformHandlerOff, &handlerIdx, sizeof(handlerIdx));

    if (g_logged_vec_hits < 16)
    {
        ++g_logged_vec_hits;
        EMU_LOGI("%s: TF hit#%llu tid=%llu pc=0x%llX comp=0x%llX idx=%s0x%04X Q0=(%.2f,%.2f,%.2f)[ok=%d]",
                 LogTag(),
                 static_cast<unsigned long long>(g_vec_hits),
                 static_cast<unsigned long long>(it.task_id),
                 static_cast<unsigned long long>(pc),
                 static_cast<unsigned long long>(comp),
                 idxReadable ? "" : "?", static_cast<unsigned>(handlerIdx),
                 q0v[0], q0v[1], q0v[2], q0Ok ? 1 : 0);
    }

    if (!q0Ok || !compOk)
    {
        ++g_vec_dropped;
        return;
    }
    ++g_vec_from_x1;

    HitDecoded d{};
    d.valid = true;
    d.tag = idxReadable ? static_cast<uint32_t>(handlerIdx) : 0U;
    std::memcpy(d.vec3_b, q0v, sizeof(q0v));
    std::memcpy(d.vec3_a, q0v, sizeof(q0v));

    // 写入 BuildCoordinateKeys 实际查询的四份键：+0x238 handler（root_tf_handler /
    // mesh_tf_handler）、+0x220 translation、+0x210 transform base、组件基址。
    const uint64_t storeOffsets[] = {
        kCompTransformHandlerOff, // 0x238 handler
        kCompTranslationOff,      // 0x220 translation
        kCompTransformOff,        // 0x210 transform base
        0ULL,                     // component base
    };
    const uint64_t ts = NowMs();
    bool storedAny = false;
    if (SampleContext::Impl *impl = GlobalSampleContext().RawImpl())
    {
        std::lock_guard<std::mutex> lock(impl->table_mu);
        for (size_t i = 0; i < sizeof(storeOffsets) / sizeof(storeOffsets[0]); ++i)
        {
            const uint64_t normKey = ClearPointerTag(comp + storeOffsets[i]);
            if (!IsValidUserPtr(normKey))
            {
                impl->dropped.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            const uint32_t idx = HashSlot(normKey);
            uint32_t chosen = 0;
            bool found = false;
            uint32_t victimSlot = 0;
            uint64_t victimSeq = UINT64_MAX;
            for (uint32_t probe = 0; probe < 64; ++probe)
            {
                const uint32_t slotIndex = (idx + probe) & (kHashSlots - 1);
                const Slot &candidate = impl->slots[slotIndex];
                if (!candidate.used || candidate.key == normKey)
                {
                    chosen = slotIndex;
                    found = true;
                    break;
                }
                if (candidate.seq < victimSeq)
                {
                    victimSeq = candidate.seq;
                    victimSlot = slotIndex;
                }
            }
            if (!found)
                chosen = victimSlot;
            Slot &s = impl->slots[chosen];
            s.used = true;
            s.key = normKey;
            s.tag = d.tag;
            std::memcpy(s.a, d.vec3_a, sizeof(s.a));
            std::memcpy(s.b, d.vec3_b, sizeof(s.b));
            s.seq = ++impl->seq;
            s.ts_ms = ts;
            s.src_base = comp;
            s.store_off = static_cast<uint32_t>(storeOffsets[i]);
            impl->stored.fetch_add(1, std::memory_order_relaxed);
            impl->last_store_ms.store(ts, std::memory_order_relaxed);
            storedAny = true;
        }
    }
    if (!storedAny)
        ++g_vec_dropped;
}

#else
void UninstallBreakpoints() {}
#endif

bool LookupSlotLocked(const SampleContext::Impl &ctx, uint64_t key, uint64_t nowMs, uint64_t maxAgeMs,
                      KeyKind kind, CoordTableMatch &out) noexcept
{
    const uint64_t normKey = ClearPointerTag(key);
    if (!IsValidUserPtr(normKey))
        return false;

    const uint32_t idx = HashSlot(normKey);
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        const Slot &s = ctx.slots[(idx + probe) & (kHashSlots - 1)];
        if (!s.used)
            break;
        if (s.key != normKey)
            continue;

        const bool q0Ok = IsValidWorldCoord(s.b);
        const bool stackOk = !q0Ok && IsValidWorldCoord(s.a);
        if (!q0Ok && !stackOk)
            continue;

        const float *v = q0Ok ? s.b : s.a;
        const uint64_t age = (s.ts_ms > 0 && nowMs >= s.ts_ms) ? (nowMs - s.ts_ms) : 0;
        out.hit = true;
        out.matched_key = normKey;
        out.key_kind = kind;
        out.tag = s.tag;
        out.x = v[0];
        out.y = v[1];
        out.z = v[2];
        out.from_stack_fallback = stackOk;
        out.stale = (maxAgeMs > 0 && s.ts_ms > 0 && age > maxAgeMs);
        out.seq = s.seq;
        out.age_ms = age;
        out.src_base = s.src_base;
        out.store_off = s.store_off;
        return true;
    }
    return false;
}

bool CandidateAcceptedByHandler(const FEncHandler &h) noexcept
{
    if (!h.read_ok)
        return true; // 无法读取 handler 时交给坐标范围/跳变门禁判定
    if (h.IsEncrypted())
        return false;
    return h.IsPlain() || h.IsUnmarkedZero();
}

} // namespace

bool IsValidWorldCoord(const float v[3]) noexcept
{
    if (v == nullptr || !AllFiniteNonZero(v))
        return false;
    if (std::fabs(v[0]) <= 1.0f &&
        std::fabs(v[1]) <= 1.0f &&
        std::fabs(v[2]) <= 1.0f)
    {
        return false;
    }
    if (std::fabs(v[0] - 100.0f) < 2.0f &&
        std::fabs(v[1] - 100.0f) < 2.0f)
    {
        return false;
    }
    // NOTES_v24 §4：被标量密文广播的假坐标特征 y == -x
    if (std::fabs(v[0]) > 10.0f &&
        std::fabs(v[0] + v[1]) < 0.05f)
    {
        return false;
    }
    return std::fabs(v[0]) <= kMaxWorldCoordCm &&
           std::fabs(v[1]) <= kMaxWorldCoordCm &&
           std::fabs(v[2]) <= kMaxWorldCoordCm;
}

FEncHandler DecodeFEncHandler(uint32_t raw) noexcept
{
    FEncHandler h{};
    h.read_ok = true;
    h.raw_u32 = raw;
    h.index = static_cast<uint16_t>(raw & 0xFFFFU);
    h.b_encrypted = static_cast<int8_t>((raw >> 16) & 0xFFU);
    h.flags = static_cast<uint8_t>((raw >> 24) & 0xFFU);
    return h;
}

bool DecodeFEncVector(const uint8_t buf[16], FEncVectorData &out) noexcept
{
    out = {};
    if (buf == nullptr)
        return false;
    std::memcpy(out.xyz, buf, sizeof(out.xyz));
    uint32_t rawHandler = 0;
    std::memcpy(&rawHandler, buf + 0x0C, sizeof(rawHandler));
    out.handler = DecodeFEncHandler(rawHandler);
    out.read_ok = true;
    return true;
}

bool DecodeFEncTransform(const uint8_t buf[48], FEncTransformData &out) noexcept
{
    out = {};
    if (buf == nullptr)
        return false;
    std::memcpy(out.rotation, buf + 0x00, sizeof(out.rotation));
    std::memcpy(out.translation, buf + 0x10, sizeof(out.translation));
    std::memcpy(out.scale, buf + 0x1C, sizeof(out.scale));
    uint32_t rawHandler = 0;
    std::memcpy(&rawHandler, buf + 0x28, sizeof(rawHandler));
    out.handler = DecodeFEncHandler(rawHandler);
    out.read_ok = true;

    const float qLen2 =
        out.rotation[0] * out.rotation[0] +
        out.rotation[1] * out.rotation[1] +
        out.rotation[2] * out.rotation[2] +
        out.rotation[3] * out.rotation[3];
    const bool rotFinite =
        std::isfinite(out.rotation[0]) && std::isfinite(out.rotation[1]) &&
        std::isfinite(out.rotation[2]) && std::isfinite(out.rotation[3]) &&
        std::isfinite(qLen2) && qLen2 >= 0.25f && qLen2 <= 4.0f;
    const bool scaleFinite =
        std::isfinite(out.scale[0]) && std::isfinite(out.scale[1]) &&
        std::isfinite(out.scale[2]) &&
        std::fabs(out.scale[0]) >= 0.01f && std::fabs(out.scale[0]) <= 10.0f &&
        std::fabs(out.scale[1]) >= 0.01f && std::fabs(out.scale[1]) <= 10.0f &&
        std::fabs(out.scale[2]) >= 0.01f && std::fabs(out.scale[2]) <= 10.0f;
    out.basis_ok = rotFinite && scaleFinite;
    return true;
}

bool ReadFEncHandler(uint64_t handler_addr,
                     FEncHandler &out,
                     ReadMemFn read_fn,
                     void *read_ctx) noexcept
{
    out = {};
    uint32_t raw = 0;
    if (!ReadWithFn(handler_addr, &raw, sizeof(raw), read_fn, read_ctx))
        return false;
    out = DecodeFEncHandler(raw);
    return true;
}

bool ReadFEncVector(uint64_t vec_addr,
                    FEncVectorData &out,
                    ReadMemFn read_fn,
                    void *read_ctx) noexcept
{
    out = {};
    uint8_t buf[16]{};
    if (!ReadWithFn(vec_addr, buf, sizeof(buf), read_fn, read_ctx))
        return false;
    return DecodeFEncVector(buf, out);
}

bool ReadFEncTransform(uint64_t tf_addr,
                       FEncTransformData &out,
                       ReadMemFn read_fn,
                       void *read_ctx) noexcept
{
    out = {};
    uint8_t buf[48]{};
    if (!ReadWithFn(tf_addr, buf, sizeof(buf), read_fn, read_ctx))
        return false;
    return DecodeFEncTransform(buf, out);
}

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
    if (!IsValidUserPtr(ptr))
        return false;

    out->ptr = ptr;
    std::memcpy(out->vec3_a, stack_buf + kOffB, 12);
    std::memcpy(out->vec3_b, q0_16, 12);
    out->valid = true;
    return true;
}

size_t BuildCoordinateKeys(uint64_t actor,
                           uint64_t root,
                           uint64_t mesh,
                           KeyCandidate *out_keys,
                           size_t max_keys) noexcept
{
    if (out_keys == nullptr || max_keys == 0)
        return 0;

    size_t count = 0;
    const auto pushKey = [&](uint64_t key, KeyKind kind) {
        const uint64_t clean = ClearPointerTag(key);
        if (!IsValidUserPtr(clean) || count >= max_keys)
            return;
        for (size_t i = 0; i < count; ++i)
        {
            if (out_keys[i].key == clean)
                return;
        }
        out_keys[count++] = KeyCandidate{clean, kind};
    };

    const uint64_t cleanRoot = ClearPointerTag(root);
    const uint64_t cleanActor = ClearPointerTag(actor);
    const uint64_t cleanMesh = ClearPointerTag(mesh);

    // 1. RootComponent FEncHandler* 键（blr x8 调用点 x0=handler）
    if (IsValidUserPtr(cleanRoot))
    {
        pushKey(cleanRoot + kCompTransformHandlerOff, KeyKind::RootTransformHandler);
        pushKey(cleanRoot + kCompEncVectorHandlerOff, KeyKind::RootEncVectorHandler);
        pushKey(cleanRoot + kCompCopyHandlerOff, KeyKind::RootCopyHandler);
        pushKey(cleanRoot + kCompCopyAltHandlerOff, KeyKind::RootCopyHandler);
    }

    // 2. Actor ReplicatedMovement 键
    if (IsValidUserPtr(cleanActor))
    {
        pushKey(cleanActor + kRepHandlerAbs, KeyKind::RepMovementHandler);
        pushKey(cleanActor + kRepLocationAbs, KeyKind::RepMovementLocation);
        pushKey(cleanActor, KeyKind::ActorDirect);
    }

    // 3. MeshComponent FEncHandler* 键
    if (IsValidUserPtr(cleanMesh))
    {
        pushKey(cleanMesh + kCompTransformHandlerOff, KeyKind::MeshTransformHandler);
        pushKey(cleanMesh + kCompEncVectorHandlerOff, KeyKind::MeshEncVectorHandler);
        pushKey(cleanMesh + kCompCopyHandlerOff, KeyKind::MeshCopyHandler);
        pushKey(cleanMesh + kCompCopyAltHandlerOff, KeyKind::MeshCopyHandler);
    }

    // 4. 组件结构基址及相邻兜底偏移
    if (IsValidUserPtr(cleanRoot))
    {
        pushKey(cleanRoot, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompTransformOff, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompTranslationOff, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompEncVectorOff, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompCopyOff, KeyKind::RootDirect);
        pushKey(cleanRoot + 0x140ULL, KeyKind::RootDirect);
        pushKey(cleanRoot + 0x150ULL, KeyKind::RootDirect);
        pushKey(cleanRoot + 0x158ULL, KeyKind::RootDirect);
    }
    if (IsValidUserPtr(cleanMesh))
    {
        pushKey(cleanMesh, KeyKind::MeshDirect);
        pushKey(cleanMesh + kCompTransformOff, KeyKind::MeshDirect);
        pushKey(cleanMesh + kCompTranslationOff, KeyKind::MeshDirect);
        pushKey(cleanMesh + kCompEncVectorOff, KeyKind::MeshDirect);
    }
    return count;
}

bool StoreHitRecordIn(SampleContext &ctx, const HitDecoded &decoded, uint64_t timestamp_ms)
{
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    const uint64_t normKey = ClearPointerTag(decoded.ptr);
    if (!decoded.valid || !IsValidUserPtr(normKey))
    {
        impl->dropped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    const bool bOk = IsValidWorldCoord(decoded.vec3_b);
    const bool aOk = IsValidWorldCoord(decoded.vec3_a);
    if (!bOk && !aOk)
    {
        impl->dropped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    const uint64_t ts = timestamp_ms != 0 ? timestamp_ms : NowMs();
    std::lock_guard<std::mutex> lock(impl->table_mu);
    const uint32_t idx = HashSlot(normKey);
    uint32_t chosen = 0;
    bool found = false;
    uint32_t victimSlot = 0;
    uint64_t victimSeq = UINT64_MAX;
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        const uint32_t slotIndex = (idx + probe) & (kHashSlots - 1);
        const Slot &candidate = impl->slots[slotIndex];
        if (!candidate.used || candidate.key == normKey)
        {
            chosen = slotIndex;
            found = true;
            break;
        }
        // v91: 表满时淘汰局部探测窗口里最久未更新的槽，不再静默丢弃新玩家。
        if (candidate.seq < victimSeq)
        {
            victimSeq = candidate.seq;
            victimSlot = slotIndex;
        }
    }
    if (!found)
        chosen = victimSlot;

    Slot &s = impl->slots[chosen];
    s.used = true;
    s.key = normKey;
    s.tag = decoded.tag;
    std::memcpy(s.a, decoded.vec3_a, sizeof(s.a));
    std::memcpy(s.b, decoded.vec3_b, sizeof(s.b));
    s.seq = ++impl->seq;
    s.ts_ms = ts;
    s.src_base = decoded.src_base;
    s.store_off = decoded.src_store_off;
    impl->stored.fetch_add(1, std::memory_order_relaxed);
    impl->last_store_ms.store(ts, std::memory_order_relaxed);
    return true;
}

bool StoreHitRecord(const HitDecoded &decoded, uint64_t timestamp_ms)
{
    return StoreHitRecordIn(GlobalSampleContext(), decoded, timestamp_ms);
}

bool QueryCoordinateKeyIn(SampleContext &ctx, uint64_t key, uint64_t max_age_ms,
                          CoordTableMatch &out, uint64_t now_ms)
{
    out = {};
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    const uint64_t clean = ClearPointerTag(key);
    if (!IsValidUserPtr(clean))
        return false;

    const uint64_t nowMs = now_ms != 0 ? now_ms : NowMs();
    std::lock_guard<std::mutex> lock(impl->table_mu);

    // 既支持直接传入 handler/table 键，也兼容直接传入 actor/component 指针
    const KeyCandidate candidates[] = {
        {clean, KeyKind::Unknown},
        {clean + kCompTransformHandlerOff, KeyKind::RootTransformHandler},
        {clean + kCompEncVectorHandlerOff, KeyKind::RootEncVectorHandler},
        {clean + kCompCopyAltHandlerOff, KeyKind::RootCopyHandler},
        {clean + kCompCopyHandlerOff, KeyKind::RootCopyHandler},
        {clean + kRepHandlerAbs, KeyKind::RepMovementHandler},
        {clean + 0x140ULL, KeyKind::RootDirect},
        {clean + kCompEncVectorOff, KeyKind::RootDirect},
        {clean + 0x150ULL, KeyKind::RootDirect},
        {clean + 0x158ULL, KeyKind::RootDirect},
        {clean + kCompCopyOff, KeyKind::RootDirect},
        {clean + 0x168ULL, KeyKind::RootDirect},
        {clean + kCompTransformOff, KeyKind::RootDirect},
        {clean + kCompTranslationOff, KeyKind::RootDirect},
        {clean + kRepLocationAbs, KeyKind::RepMovementLocation},
    };

    CoordTableMatch bestStale{};
    for (const KeyCandidate &cand : candidates)
    {
        CoordTableMatch m{};
        if (!LookupSlotLocked(*impl, cand.key, nowMs, max_age_ms, cand.kind, m))
            continue;
        if (!m.stale)
        {
            out = m;
            impl->table_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (!bestStale.hit || m.age_ms < bestStale.age_ms)
            bestStale = m;
    }

    if (bestStale.hit)
    {
        out = bestStale;
        impl->table_hits.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    impl->table_misses.fetch_add(1, std::memory_order_relaxed);
    return false;
}

bool QueryCoordinateKey(uint64_t key, uint64_t max_age_ms, CoordTableMatch &out)
{
    return QueryCoordinateKeyIn(GlobalSampleContext(), key, max_age_ms, out, 0);
}

bool QueryCoordinateTableIn(SampleContext &ctx,
                            uint64_t actor,
                            uint64_t root,
                            uint64_t mesh,
                            uint64_t max_age_ms,
                            CoordTableMatch &out,
                            uint64_t now_ms)
{
    out = {};
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    KeyCandidate keys[kMaxCoordinateKeys]{};
    const size_t n = BuildCoordinateKeys(actor, root, mesh, keys, kMaxCoordinateKeys);
    if (n == 0)
        return false;

    const uint64_t nowMs = now_ms != 0 ? now_ms : NowMs();
    std::lock_guard<std::mutex> lock(impl->table_mu);
    CoordTableMatch bestStale{};
    for (size_t i = 0; i < n; ++i)
    {
        CoordTableMatch m{};
        if (!LookupSlotLocked(*impl, keys[i].key, nowMs, max_age_ms, keys[i].kind, m))
            continue;
        if (!m.stale)
        {
            out = m;
            impl->table_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (!bestStale.hit || m.age_ms < bestStale.age_ms)
            bestStale = m;
    }

    if (bestStale.hit)
    {
        out = bestStale;
        impl->table_hits.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    impl->table_misses.fetch_add(1, std::memory_order_relaxed);
    return false;
}

bool QueryCoordinateTable(uint64_t actor,
                          uint64_t root,
                          uint64_t mesh,
                          uint64_t max_age_ms,
                          CoordTableMatch &out)
{
    return QueryCoordinateTableIn(GlobalSampleContext(), actor, root, mesh, max_age_ms, out, 0);
}

bool SampleCoordinateIn(SampleContext &ctx, const SampleRequest &req, SampleResult &out)
{
    out = {};
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    const uint64_t cleanActor = ClearPointerTag(req.actor);
    const uint64_t cleanRoot = ClearPointerTag(req.root);
    const uint64_t cleanMesh = ClearPointerTag(req.mesh);
    const uint64_t entityKey = IsValidUserPtr(cleanActor)
        ? cleanActor
        : (IsValidUserPtr(cleanRoot) ? cleanRoot : cleanMesh);
    if (!IsValidUserPtr(entityKey))
        return false;

    const uint64_t nowMs = req.now_ms != 0 ? req.now_ms : NowMs();

    // 1. 优先查询断点解密坐标表
    CoordTableMatch bpMatch{};
    const bool bpAny = QueryCoordinateTableIn(
        ctx, cleanActor, cleanRoot, cleanMesh, req.max_bp_age_ms, bpMatch, nowMs);

    // v99: 内存里已是明文的实体（人机 / 未加密目标）每帧都能读到新鲜的 Mesh/Root 平移，
    // 不能再被断点表记录覆盖。真机日志证明表记录存在键错配：多个 actor 的 root 键上出现
    // 同一个定值（如 (0,0,21034.3)），覆盖后人机框被钉在 85~130 米外，即“框不跟人”。
    // 只有 Root/Mesh 变换加密或不可读时才允许使用表值。
    // v104: 30m 交叉校验——Mesh 与 Root 的明文平移都可用时二者只应相差胶囊体到网格原点
    // 的高度差（米级以内）；相差超过 kPlainCrossCheckCm 说明其中一份不是世界平移。此时若
    // 存在新鲜表记录，取与表值更接近的那一份作为可信明文，另一份按“不可用”处理并计数
    // plain_mismatch；没有表记录则维持 Mesh 优先。明文与表值不一致本身不改判（v99 结论：
    // 表记录存在键错配，明文才是每帧新鲜的那一份）。
    bool cachedMeshTfRead = false;
    bool cachedMeshTfOk = false;
    FEncTransformData cachedMeshTf{};
    bool cachedRootTfRead = false;
    bool cachedRootTfOk = false;
    FEncTransformData cachedRootTf{};
    if (bpAny && req.prefer_plain_source)
    {
        bool meshPlain = false;
        if (IsValidUserPtr(cleanMesh))
        {
            cachedMeshTfRead = true;
            cachedMeshTfOk = ReadFEncTransform(
                cleanMesh + kCompTransformOff, cachedMeshTf, req.read_mem, req.read_ctx);
            meshPlain = cachedMeshTfOk && !cachedMeshTf.handler.IsEncrypted() &&
                        IsValidWorldCoord(cachedMeshTf.translation);
        }
        bool rootPlain = false;
        if (IsValidUserPtr(cleanRoot))
        {
            cachedRootTfRead = true;
            cachedRootTfOk = ReadFEncTransform(
                cleanRoot + kCompTransformOff, cachedRootTf, req.read_mem, req.read_ctx);
            rootPlain = cachedRootTfOk && !cachedRootTf.handler.IsEncrypted() &&
                        IsValidWorldCoord(cachedRootTf.translation);
        }
        if (meshPlain && rootPlain &&
            DistanceCm(cachedMeshTf.translation, cachedRootTf.translation) > kPlainCrossCheckCm)
        {
            impl->plain_mismatch.fetch_add(1, std::memory_order_relaxed);
            if (!bpMatch.stale)
            {
                // 有新鲜表记录：保留与表值更接近的一份，另一份视为非世界平移。
                const float tablePos[3] = {bpMatch.x, bpMatch.y, bpMatch.z};
                const float meshDist = DistanceCm(cachedMeshTf.translation, tablePos);
                const float rootDist = DistanceCm(cachedRootTf.translation, tablePos);
                if (rootDist < meshDist)
                    meshPlain = false;
                else
                    rootPlain = false;
            }
        }
        if (meshPlain || rootPlain)
        {
            out.table_skipped_plain = true;
            // 直接返回“无外部采样”：既不取表值，也不进入 Last-Good Hold，
            // 否则上一帧的表值会以 hold 形式继续覆盖调用方读到的每帧新鲜 Mesh 坐标。
            return false;
        }
    }

    bool haveCandidate = false;
    SampleSource candSource = SampleSource::None;
    KeyKind candKeyKind = KeyKind::Unknown;
    uint64_t candKey = 0;
    float candPos[3] = {0.0f, 0.0f, 0.0f};
    bool fromBpTable = false;
    bool fallbackUsed = false;

    if (bpAny && !bpMatch.stale)
    {
        haveCandidate = true;
        candSource = bpMatch.from_stack_fallback
            ? SampleSource::BreakpointStack
            : SampleSource::BreakpointQ0;
        candKeyKind = bpMatch.key_kind;
        candKey = bpMatch.matched_key;
        candPos[0] = bpMatch.x;
        candPos[1] = bpMatch.y;
        candPos[2] = bpMatch.z;
        fromBpTable = true;
    }

    // 2. 非驱动明密文探测与结构化回退（RepMovement -> Root -> Mesh）
    bool anyEncrypted = false;
    if (!haveCandidate && req.allow_plain_fallback)
    {
        // 2a. AActor::ReplicatedMovement.Location (FEncVector @ actor + 0xB4)
        if (IsValidUserPtr(cleanActor))
        {
            FEncVectorData repVec{};
            if (ReadFEncVector(cleanActor + kRepLocationAbs, repVec, req.read_mem, req.read_ctx))
            {
                out.rep_handler = repVec.handler;
                if (repVec.handler.IsEncrypted())
                {
                    anyEncrypted = true;
                    impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                }
                else if (CandidateAcceptedByHandler(repVec.handler) &&
                         IsValidWorldCoord(repVec.xyz))
                {
                    haveCandidate = true;
                    candSource = SampleSource::PlainRepMovement;
                    candKeyKind = KeyKind::RepMovementHandler;
                    candKey = cleanActor + kRepHandlerAbs;
                    std::memcpy(candPos, repVec.xyz, sizeof(candPos));
                    fallbackUsed = true;
                }
            }
        }

        // 2b. RootComponent (FEncTransform @ +0x210, FEncVector @ +0x148, Copy @ +0x160)
        if (!haveCandidate && IsValidUserPtr(cleanRoot))
        {
            FEncTransformData rootTf = cachedRootTf;
            const bool rootTfOk = cachedRootTfRead
                ? cachedRootTfOk
                : ReadFEncTransform(
                      cleanRoot + kCompTransformOff, rootTf, req.read_mem, req.read_ctx);
            if (rootTfOk)
            {
                out.root_handler = rootTf.handler;
                if (rootTf.handler.IsEncrypted())
                {
                    anyEncrypted = true;
                    impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                }
                else if (CandidateAcceptedByHandler(rootTf.handler) &&
                         IsValidWorldCoord(rootTf.translation))
                {
                    haveCandidate = true;
                    candSource = SampleSource::PlainRootTransform;
                    candKeyKind = KeyKind::RootTransformHandler;
                    candKey = cleanRoot + kCompTransformHandlerOff;
                    std::memcpy(candPos, rootTf.translation, sizeof(candPos));
                    fallbackUsed = true;
                }
            }

            if (!haveCandidate)
            {
                FEncVectorData rootVec{};
                if (ReadFEncVector(cleanRoot + kCompEncVectorOff, rootVec, req.read_mem, req.read_ctx))
                {
                    out.root_vec_handler = rootVec.handler;
                    if (rootVec.handler.IsEncrypted())
                    {
                        anyEncrypted = true;
                        impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                    }
                    else if (CandidateAcceptedByHandler(rootVec.handler) &&
                             IsValidWorldCoord(rootVec.xyz))
                    {
                        haveCandidate = true;
                        candSource = SampleSource::PlainRootEncVector;
                        candKeyKind = KeyKind::RootEncVectorHandler;
                        candKey = cleanRoot + kCompEncVectorHandlerOff;
                        std::memcpy(candPos, rootVec.xyz, sizeof(candPos));
                        fallbackUsed = true;
                    }
                }
            }

            if (!haveCandidate)
            {
                FEncVectorData copyVec{};
                if (ReadFEncVector(cleanRoot + kCompCopyOff, copyVec, req.read_mem, req.read_ctx))
                {
                    if (copyVec.handler.IsEncrypted())
                    {
                        anyEncrypted = true;
                        impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                    }
                    else if (CandidateAcceptedByHandler(copyVec.handler) &&
                             IsValidWorldCoord(copyVec.xyz))
                    {
                        haveCandidate = true;
                        candSource = SampleSource::PlainRootCopy;
                        candKeyKind = KeyKind::RootCopyHandler;
                        candKey = cleanRoot + kCompCopyHandlerOff;
                        std::memcpy(candPos, copyVec.xyz, sizeof(candPos));
                        fallbackUsed = true;
                    }
                }
            }
        }

        // 2c. MeshComponent (FEncTransform @ +0x210)
        if (!haveCandidate && IsValidUserPtr(cleanMesh))
        {
            FEncTransformData meshTf = cachedMeshTf;
            const bool meshTfOk = cachedMeshTfRead
                ? cachedMeshTfOk
                : ReadFEncTransform(
                      cleanMesh + kCompTransformOff, meshTf, req.read_mem, req.read_ctx);
            if (meshTfOk)
            {
                out.mesh_handler = meshTf.handler;
                if (meshTf.handler.IsEncrypted())
                {
                    anyEncrypted = true;
                    impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                }
                else if (CandidateAcceptedByHandler(meshTf.handler) &&
                         IsValidWorldCoord(meshTf.translation))
                {
                    haveCandidate = true;
                    candSource = SampleSource::PlainMeshTransform;
                    candKeyKind = KeyKind::MeshTransformHandler;
                    candKey = cleanMesh + kCompTransformHandlerOff;
                    std::memcpy(candPos, meshTf.translation, sizeof(candPos));
                    fallbackUsed = true;
                }
            }
        }
    }

    // 2d. 若内存源全部加密或不可用，且存在不太陈旧的断点表记录，降级复用之
    if (!haveCandidate && bpAny && bpMatch.stale &&
        bpMatch.age_ms <= req.max_bp_age_ms * 4ULL)
    {
        haveCandidate = true;
        candSource = bpMatch.from_stack_fallback
            ? SampleSource::BreakpointStack
            : SampleSource::BreakpointQ0;
        candKeyKind = bpMatch.key_kind;
        candKey = bpMatch.matched_key;
        candPos[0] = bpMatch.x;
        candPos[1] = bpMatch.y;
        candPos[2] = bpMatch.z;
        fromBpTable = true;
        fallbackUsed = true;
    }

    out.encrypted_detected = anyEncrypted;

    // 3. 100cm 跳变抑制 + Last-Good Hold
    std::lock_guard<std::mutex> hlock(impl->sample_mu);
    if (req.session_id != 0 && impl->sample_session_id != req.session_id)
    {
        impl->sample_session_id = req.session_id;
        impl->sample_history.clear();
    }
    if (impl->sample_history.size() > 512)
    {
        for (auto it = impl->sample_history.begin(); it != impl->sample_history.end();)
        {
            if (req.frame_index > it->second.last_seen_frame &&
                req.frame_index - it->second.last_seen_frame > 120)
                it = impl->sample_history.erase(it);
            else
                ++it;
        }
    }

    EntitySampleHistory &hist = impl->sample_history[entityKey];
    hist.last_seen_frame = req.frame_index;

    // v90: 人物快照约 900ms 才准备一次（120fps 下 frame_index 间隔约 108）。
    // 跳变阈值按帧数线性放宽：正常奔跑 900ms 位移约 450~600cm，旧逻辑仍按
    // 单帧 100cm 比较，会把正在跑动的角色误判为瞬移并在快照刷新时整段漏掉。
    // 采样间隔越大允许位移越大；逐帧采样时仍保持原阈值。
    const uint32_t sampleFrameGap =
        (hist.has_last_good && req.frame_index >= hist.last_good_frame)
            ? (req.frame_index - hist.last_good_frame)
            : 0;
    const float jumpFrameScale =
        static_cast<float>(std::max<uint32_t>(1, sampleFrameGap));
    const float thresholdCm =
        std::max(10.0f, req.jump_threshold_cm * std::min(8.0f, jumpFrameScale * 0.25f));
    const uint32_t maxHold = std::max<uint32_t>(1, req.hold_max_frames);
    // v104: 采集整体停摆（坐标表 kCaptureIdleMs 内没有任何新写入：槽位不足、线程停顿、
    // 安装冷却）时，帧数窗口不再作为过期依据，改用时间窗口 kIdleHoldMs 维持 Last-Good，
    // 避免加密实体在断点短暂停摆期间 12 帧后整段消失（“解密不完全”）。采集一恢复
    // （表有新写入）就自动回到帧数窗口，不会把过期位置长期钉在屏幕上。
    const bool captureIdle = IsCaptureIdle(*impl, nowMs);
    const bool frameWindowOk =
        hist.has_last_good &&
        req.frame_index >= hist.last_good_frame &&
        (req.frame_index - hist.last_good_frame) <= maxHold;
    const bool idleWindowOk =
        captureIdle && hist.has_last_good && hist.last_good_ms != 0 &&
        nowMs >= hist.last_good_ms && (nowMs - hist.last_good_ms) <= kIdleHoldMs;
    const bool holdWindowOk = frameWindowOk || idleWindowOk;

    if (haveCandidate)
    {
        out.raw_x = candPos[0];
        out.raw_y = candPos[1];
        out.raw_z = candPos[2];
        const float adj[3] = {candPos[0], candPos[1], candPos[2] + req.compensation_z};

        if (IsValidWorldCoord(adj))
        {
            const float prevPos[3] = {hist.x, hist.y, hist.z};
            const float jumpCm = hist.has_last_good ? DistanceCm(adj, prevPos) : 0.0f;
            out.raw_jump_cm = jumpCm;

            if (req.allow_jump_suppression && holdWindowOk && jumpCm >= thresholdCm)
            {
                out.jump_suppressed = true;
                impl->jump_rejects.fetch_add(1, std::memory_order_relaxed);
                haveCandidate = false;
            }
            else
            {
                hist.has_last_good = true;
                hist.x = adj[0];
                hist.y = adj[1];
                hist.z = adj[2];
                hist.last_good_frame = req.frame_index;
                hist.last_good_ms = nowMs;
                hist.last_source = candSource;

                out.valid = true;
                out.source = candSource;
                out.matched_key_kind = candKeyKind;
                out.matched_key = candKey;
                out.matched_base = bpMatch.src_base;
                out.matched_store_off = bpMatch.store_off;
                out.matched_tag = bpMatch.tag;
                out.matched_age_ms = bpMatch.age_ms;
                out.x = adj[0];
                out.y = adj[1];
                out.z = adj[2];
                out.from_breakpoint_table = fromBpTable;
                out.fallback_used = fallbackUsed;
                out.output_jump_cm = jumpCm;
                out.reference_error_cm = jumpCm;
                out.reference_age_ms = fromBpTable ? bpMatch.age_ms : 0;
                if (fallbackUsed)
                    std::memcpy(out.decision, "fallback", 9);
                else
                    std::memcpy(out.decision, "accept", 7);
                if (fallbackUsed)
                    impl->fallback_hits.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
    }

    if (req.allow_last_good_hold && holdWindowOk)
    {
        const float lastPos[3] = {hist.x, hist.y, hist.z};
        if (IsValidWorldCoord(lastPos))
        {
            out.valid = true;
            out.source = SampleSource::LastGoodHold;
            out.x = hist.x;
            out.y = hist.y;
            out.z = hist.z;
            out.held_last_good = true;
            out.hold_frames_used = static_cast<uint32_t>(req.frame_index - hist.last_good_frame);
            out.reference_age_ms = (hist.last_good_ms > 0 && nowMs >= hist.last_good_ms)
                ? (nowMs - hist.last_good_ms)
                : 0;
            out.reference_error_cm = out.jump_suppressed ? out.raw_jump_cm : 0.0f;
            std::memcpy(out.decision, "hold_last_good", 15);
            impl->hold_hits.fetch_add(1, std::memory_order_relaxed);
            if (!frameWindowOk)
                impl->idle_hold_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }

    // hold 窗口过期时清理旧锚点，防止实体在新位置被永久卡死
    if (hist.has_last_good && !idleWindowOk && req.frame_index >= hist.last_good_frame &&
        (req.frame_index - hist.last_good_frame) > maxHold)
    {
        hist.has_last_good = false;
    }

    std::memcpy(out.decision, "reject", 7);
    return false;
}

bool SampleCoordinate(const SampleRequest &req, SampleResult &out)
{
    return SampleCoordinateIn(GlobalSampleContext(), req, out);
}

const char *SampleSourceName(SampleSource src) noexcept
{
    switch (src)
    {
    case SampleSource::None: return "none";
    case SampleSource::BreakpointQ0: return "bp_q0";
    case SampleSource::BreakpointStack: return "bp_stack";
    case SampleSource::PlainRepMovement: return "plain_rep";
    case SampleSource::PlainRootTransform: return "plain_root_tf";
    case SampleSource::PlainRootEncVector: return "plain_root_vec";
    case SampleSource::PlainRootCopy: return "plain_root_copy";
    case SampleSource::PlainMeshTransform: return "plain_mesh_tf";
    case SampleSource::LastGoodHold: return "last_good_hold";
    }
    return "unknown";
}

const char *KeyKindName(KeyKind kind) noexcept
{
    switch (kind)
    {
    case KeyKind::Unknown: return "unknown";
    case KeyKind::RepMovementHandler: return "rep_handler";
    case KeyKind::RepMovementLocation: return "rep_loc";
    case KeyKind::RootTransformHandler: return "root_tf_handler";
    case KeyKind::RootEncVectorHandler: return "root_vec_handler";
    case KeyKind::RootCopyHandler: return "root_copy_handler";
    case KeyKind::RootDirect: return "root_direct";
    case KeyKind::MeshTransformHandler: return "mesh_tf_handler";
    case KeyKind::MeshEncVectorHandler: return "mesh_vec_handler";
    case KeyKind::MeshCopyHandler: return "mesh_copy_handler";
    case KeyKind::MeshDirect: return "mesh_direct";
    case KeyKind::ActorDirect: return "actor_direct";
    }
    return "unknown";
}

Status GetStatus()
{
    Status s{};
#ifdef __ANDROID__
    s.wanted = config.breakpoint_vec;
#else
    s.wanted = false;
#endif
    const SampleStats gs = GlobalSampleContext().GetStats();
    s.mode = g_active_mode;
    s.inited = g_inited;
    s.installed = g_installed;
    s.scanned = g_scanned;
    s.handle = g_handle;
    s.entry_pc = g_vec_pc;
    // target_pc / probe_pc / ret_hits / probe_hits / probe_ret_hits / queued 只被旧版
    // 断点解密1/2 使用，现在恒为 0（字段保留以维持 Status 布局）。
    s.bp_tid = g_bp_tid;
    s.num_brps = g_num_brps;
    s.total_hits = g_total_hits;
    s.entry_hits = g_entry_hits;
    s.pending = g_pending;
    s.stored = gs.stored;
    s.dropped = gs.dropped;
    s.table_hits = gs.table_hits;
    s.table_misses = gs.table_misses;
    s.fallback_hits = gs.fallback_hits;
    s.hold_hits = gs.hold_hits;
    s.encrypted_skips = gs.encrypted_skips;
    s.jump_rejects = gs.jump_rejects;
    s.elapsed_ms = g_start_ms ? (NowMs() - g_start_ms) : 0;
    s.thread_idx = g_thread_candidates.empty() ? 0 : static_cast<int>(g_thread_idx + 1);
    s.thread_count = static_cast<int>(g_thread_candidates.size());
    std::snprintf(s.phase, sizeof(s.phase), "%s", g_phase);
    std::snprintf(s.bp_tid_name, sizeof(s.bp_tid_name), "%s", g_bp_tid_name);
    std::snprintf(s.last_error, sizeof(s.last_error), "%s", g_last_error);
    return s;
}

void Reset()
{
    UninstallBreakpoints();
    GlobalSampleContext().Reset();
    g_pid = 0;
    g_base = 0;
    g_active_mode = 0;
    g_inited = false;
    g_scanned = false;
    g_num_brps = -1;
    g_num_wrps = -1;
    g_bp_tid = 0;
    std::snprintf(g_bp_tid_name, sizeof(g_bp_tid_name), "-");
    g_thread_candidates.clear();
    g_enospc_tids.clear();
    g_thread_idx = 0;
    g_install_ms = 0;
    g_start_ms = 0;
    g_install_fail_ms = 0;
    g_install_cooldown_ms = 0;
    std::snprintf(g_phase, sizeof(g_phase), "待机");
    g_last_install_errno = 0;
    g_last_init_try_ms = 0;
    g_last_error_log_ms = 0;
    g_last_stats_log_ms = 0;
    g_logged_lookup_hits = 0;
    g_vec_pc = 0;
    g_vec_hits = 0;
    g_vec_from_x1 = 0;
    g_vec_dropped = 0;
    g_logged_vec_hits = 0;
    g_vec_processed = 0;
    g_vec_lost = 0;
    g_last_idle_stored = 0;
    g_last_idle_log_ms = 0;
    g_vec_pin_tid = 0;
    g_vec_pin_fails = 0;
    SetError("-");
}

void Tick(int32_t pid, uint64_t libUE4)
{
#ifndef __ANDROID__
    (void)pid;
    (void)libUE4;
    return;
#else
    // v104: 只保留 vecbp（断点解密3 = decrypt_method 6）；旧版断点解密1/2 的代码已移除。
    const int wantMode = config.breakpoint_vec ? 3 : 0;
    if (wantMode == 0)
    {
        if (g_was_wanted)
        {
            Reset();
            g_was_wanted = false;
        }
        return;
    }
    if (g_active_mode != 0 && g_active_mode != wantMode)
        Reset();
    g_active_mode = wantMode;
    g_was_wanted = true;
    if (pid <= 0 || libUE4 == 0 || driver == nullptr)
        return;

    if (g_pid != pid || g_base != libUE4)
    {
        Reset();
        g_active_mode = wantMode;
        g_pid = pid;
        g_base = libUE4;
    }
    const uint64_t now = NowMs();
    if (g_start_ms == 0)
        g_start_ms = now;

    if (now - g_last_stats_log_ms >= 1000)
    {
        g_last_stats_log_ms = now;
        const size_t queued = 0;
        const SampleStats gs = GlobalSampleContext().GetStats();
        EMU_LOGI("%s: progress phase=%s tid=%d(%s) rot=%zu/%zu elapsed=%llums "
                 "entry=%llu ret=%llu probe=%llu probe_ret=%llu stored=%llu dropped=%llu "
                 "hits=%llu miss=%llu fb=%llu hold=%llu enc_skip=%llu queued=%zu "
                 "idle_hold=%llu mismatch=%llu lost=%llu err=%s",
                 LogTag(), g_phase, g_bp_tid, g_bp_tid_name,
                 g_thread_candidates.empty() ? 0 : g_thread_idx + 1,
                 g_thread_candidates.size(),
                 static_cast<unsigned long long>(now - g_start_ms),
                 static_cast<unsigned long long>(g_entry_hits),
                 0ULL, 0ULL, 0ULL, // ret / probe / probe_ret：仅旧版断点解密1/2 使用，恒为 0
                 static_cast<unsigned long long>(gs.stored),
                 static_cast<unsigned long long>(gs.dropped),
                 static_cast<unsigned long long>(gs.table_hits),
                 static_cast<unsigned long long>(gs.table_misses),
                 static_cast<unsigned long long>(gs.fallback_hits),
                 static_cast<unsigned long long>(gs.hold_hits),
                 static_cast<unsigned long long>(gs.encrypted_skips),
                 queued, static_cast<unsigned long long>(gs.idle_hold_hits),
                 static_cast<unsigned long long>(gs.plain_mismatch),
                 static_cast<unsigned long long>(g_vec_lost),
                 g_last_error);
    }

    if (!g_inited)
    {
        if (now - g_last_init_try_ms < 3000)
            return;
        g_last_init_try_ms = now;
        if (!driver->twt_bp_init())
        {
            std::snprintf(g_phase, sizeof(g_phase), "BP初始化失败");
            char err[160]{};
            std::snprintf(err, sizeof(err),
                          "twt_bp_init 失败：未检测到可用的 TwT 驱动（当前后端 %s，需要 TwT fd + kernel.h BP_* ABI）",
                          driver ? driver->backend_name() : "null");
            SetError(err);
            if (now - g_last_error_log_ms >= 5000)
            {
                g_last_error_log_ms = now;
                EMU_LOGW("%s: twt_bp_init failed, backend=%s, twt=%s（先加载 TwT 驱动 .ko）",
                         LogTag(),
                         driver ? driver->backend_name() : "null",
                         (driver && driver->is_twt_connected()) ? "connected" : "not-connected");
            }
            return;
        }
        g_inited = true;
        std::snprintf(g_phase, sizeof(g_phase), "解析入口");
        const bool chk = driver->twt_bp_check_inited();
        g_num_brps = driver->twt_bp_get_num_brps();
        g_num_wrps = driver->twt_bp_get_num_wrps();
        EMU_LOGI("%s: TwT BP subsystem initialized (check=%d brps=%d wrps=%d)",
                 LogTag(), chk ? 1 : 0, g_num_brps, g_num_wrps);
    }

    if (!g_installed && wantMode == 3)
    {
        // v48 / A 方案：单槽执行断点挂 libUE4+0x10451B58，不解析 decryptFn、不等 RET 配对。
        if (g_install_fail_ms != 0 && now >= g_install_fail_ms &&
            (now - g_install_fail_ms) < g_install_cooldown_ms)
            return;
        if (g_thread_candidates.empty())
            BuildThreadCandidates(pid);
        if (g_thread_candidates.empty())
        {
            std::snprintf(g_phase, sizeof(g_phase), "无候选线程");
            return;
        }
        std::snprintf(g_phase, sizeof(g_phase), "安装明文断点");
        const size_t curIdx = g_thread_idx % g_thread_candidates.size();
        ThreadCandidate tc{};
        const bool pinned = PickVecPinnedCandidate(tc);
        if (!pinned)
            tc = g_thread_candidates[curIdx];
        if (!InstallVecBreakpointForTid(tc.tid, tc.name.c_str()))
        {
            const int verr = g_last_install_errno;
            g_install_fail_ms = NowMs();
            if (pinned)
            {
                // v65: 固定线程安装失败只做原地冷却重试，不把主断点轮换到无名工作线程。
                ++g_vec_pin_fails;
                if (verr == ENOSPC)
                    g_enospc_tids[tc.tid] = g_install_fail_ms;
                g_install_cooldown_ms = (verr == ENOSPC) ? 400 : 250;
                if (g_vec_pin_fails >= 8)
                {
                    EMU_LOGW("%s: vecbp: pinned GameThread tid=%d(%s) install failed %d times errno=%d(%s), falling back to rotation",
                             LogTag(), tc.tid, tc.name.c_str(), g_vec_pin_fails, verr, std::strerror(verr));
                    g_vec_pin_tid = 0;
                    g_vec_pin_fails = 0;
                    g_thread_idx = (curIdx + 1) % g_thread_candidates.size();
                }
                return;
            }
            if (verr == ENOSPC)
            {
                g_enospc_tids[tc.tid] = g_install_fail_ms;
                g_install_cooldown_ms = 50;
                const size_t nextIdx = curIdx + 1;
                if (nextIdx % g_thread_candidates.size() == 0)
                    BuildThreadCandidates(pid);
                g_thread_idx = nextIdx % (g_thread_candidates.empty() ? 1 : g_thread_candidates.size());
            }
            else if (g_thread_candidates.size() > 1)
            {
                g_thread_idx = (curIdx + 1) % g_thread_candidates.size();
                g_install_cooldown_ms = 250;
            }
            else
            {
                g_install_cooldown_ms = 2000;
            }
            return;
        }
        if (pinned)
        {
            g_vec_pin_fails = 0;
            EMU_LOGI("%s: vecbp: primary pinned to tid=%d(%s) (no 0-hit rotation in mode3)",
                     LogTag(), tc.tid, tc.name.c_str());
        }
    }

    if (g_vec_handle != 0 && driver != nullptr)
    {
        // v48：明文向量断点的命中队列单独轮询，复用 entry/total 统计位供界面与心跳显示。
        // v61：主句柄（GameThread）+ 额外线程句柄（RenderThread / TaskGraphNP）统一汇总。
        // v104：每个句柄的累计命中数只累加一次（旧实现每轮都加，pending>16 时 entry 虚高），
        //       并统计已处理条数；累计数减去已处理数即驱动环形缓冲溢出丢失的命中数。
        uint64_t total_vec = 0, pending_vec = 0;
        auto pollVecHandle = [&](uint64_t handle) {
            uint64_t total = 0, pending = 0;
            for (int round = 0; round < 64; ++round)
            {
                if (!driver->twt_bp_get_hit_count(handle, &total, &pending))
                {
                    char msg[160]{};
                    std::snprintf(msg, sizeof(msg), "vecbp: twt_bp_get_hit_count 失败 errno=%d", errno);
                    SetError(msg);
                    break;
                }
                if (pending == 0)
                    break;
                twt_bp_hit_item items[16]{};
                const size_t want = static_cast<size_t>(std::min<uint64_t>(pending, 16));
                const size_t n = driver->twt_bp_get_hit_items(handle, items, want);
                if (n == 0)
                    break;
                for (size_t i = 0; i < n; ++i)
                    ProcessVecHit(items[i], g_vec_pc);
                g_vec_processed += n;
                if (n < 16)
                    break;
            }
            total_vec += total;
            pending_vec += pending;
        };
        pollVecHandle(g_vec_handle);
        for (const VecExtraHandle &e : g_vec_extras)
        {
            if (e.handle != 0)
                pollVecHandle(e.handle);
        }
        g_vec_lost = total_vec > g_vec_processed ? total_vec - g_vec_processed : 0;
        g_entry_hits = total_vec;
        g_total_hits = total_vec;
        g_pending = pending_vec;

        // v104: 采集停摆告警（5s 限速）。断点已安装但坐标表 5s 内没有任何新写入时，加密实体
        // 只能靠 Last-Good Hold 维持 kIdleHoldMs，之后消失——这正是“解密不完全”的直接表现。
        const uint64_t idleNow = NowMs();
        if (idleNow >= g_last_idle_log_ms && idleNow - g_last_idle_log_ms >= 5000)
        {
            const uint64_t storedNow = GlobalSampleContext().GetStats().stored;
            if (g_last_idle_stored != 0 && storedNow == g_last_idle_stored)
            {
                EMU_LOGW("%s: capture idle: no table writes for 5s (installed tid=%d(%s) extras=%zu "
                         "entry=%llu processed=%llu lost=%llu pending=%llu stored=%llu); "
                         "encrypted actors are held by last-good for <=%ums, then dropped",
                         LogTag(), g_bp_tid, g_bp_tid_name, g_vec_extras.size(),
                         static_cast<unsigned long long>(total_vec),
                         static_cast<unsigned long long>(g_vec_processed),
                         static_cast<unsigned long long>(g_vec_lost),
                         static_cast<unsigned long long>(pending_vec),
                         static_cast<unsigned long long>(storedNow),
                         static_cast<unsigned>(kIdleHoldMs));
            }
            g_last_idle_stored = storedNow;
            g_last_idle_log_ms = idleNow;
        }
        return;
    }
#endif
}

bool TryReadCoordinate(uint64_t key, float &x, float &y, float &z)
{
#ifndef __ANDROID__
    (void)key;
    (void)x;
    (void)y;
    (void)z;
    return false;
#else
    if (!config.breakpoint_vec || key == 0)
        return false;
    CoordTableMatch match{};
    if (!QueryCoordinateKey(key, 2500ULL, match))
        return false;
    x = match.x;
    y = match.y;
    z = match.z;
    if (g_logged_lookup_hits < 5)
    {
        ++g_logged_lookup_hits;
        EMU_LOGI("%s: lookup hit key=0x%llX cand=0x%llX(%s) age=%llums -> (%.2f,%.2f,%.2f)",
                 LogTag(),
                 static_cast<unsigned long long>(key),
                 static_cast<unsigned long long>(match.matched_key),
                 KeyKindName(match.key_kind),
                 static_cast<unsigned long long>(match.age_ms),
                 x, y, z);
    }
    return true;
#endif
}

} // namespace QingQingliyuanBreakpointDecrypt
