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
#include <linux/elf.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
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
    return s;
}

namespace
{
SampleContext &GlobalSampleContext()
{
    static SampleContext instance;
    return instance;
}

constexpr uint64_t kDecryptFnSlot = 0x200beb60ULL;
constexpr uint64_t kDecryptModeByte = 0x200beb68ULL;
constexpr uint64_t kHotGetComponentTransform = 0x102D20ACULL; // 11,939 BL callers
constexpr uint64_t kDecVectorExecThunk = 0x11CECB20ULL;
constexpr uint32_t kAddX0Imm210Insn = 0x91084000U; // add x0, x0, #0x210
// libUE4+0x90F3410: blr x8 (decryptFn 调用点)，x0=component+0x154(FEncHandler*)；
// +0x90F3414 是返回地址，Q0=解密结果。直接在这对地址采样式命中，避免 decryptFn 地址不可挂断点。
constexpr uint64_t kCallSiteBlr = 0x90F3410ULL;
constexpr uint32_t kBlrX8Insn = 0xD63F0100U;

struct ThreadCandidate
{
    int32_t tid = 0;
    std::string name;
    int priority = 100;
    uint64_t cpu_ticks = 0;
};

int32_t g_pid = 0;
uint64_t g_base = 0;
int g_active_mode = 0; // 0=关闭, 1=断点解密(call-site), 2=断点解密2(decryptFn+RET+探针)
[[maybe_unused]] bool g_was_wanted = false;
bool g_inited = false;
bool g_installed = false;
bool g_scanned = false;
int g_num_brps = -1;
[[maybe_unused]] int g_num_wrps = -1;

uint64_t g_handle = 0;
[[maybe_unused]] uint64_t g_handle_entry = 0;
[[maybe_unused]] uint64_t g_handle_ret = 0;
[[maybe_unused]] uint64_t g_handle_probe = 0;
[[maybe_unused]] uint64_t g_handle_probe_ret = 0;

uint64_t g_entry_pc = 0;
uint64_t g_target_pc = 0;
uint64_t g_probe_pc = 0;
uint64_t g_probe_ret_pc = 0;
std::vector<uint64_t> g_ret_candidates;
size_t g_ret_candidate_idx = 0;

int32_t g_bp_tid = 0;
char g_bp_tid_name[32] = "-";
std::vector<ThreadCandidate> g_thread_candidates;
std::unordered_map<int32_t, uint64_t> g_enospc_tids;
size_t g_thread_idx = 0;
uint64_t g_install_ms = 0;
uint64_t g_start_ms = 0;
uint64_t g_install_fail_ms = 0;
uint64_t g_install_cooldown_ms = 0;
uint64_t g_probe_ret_hits = 0;
char g_phase[48] = "待机";
bool g_probe_retired = false;
bool g_recheck_fn_done = false;
bool g_using_call_site = false;
bool g_single_slot = false;
int g_last_install_errno = 0;
int g_enospc_retry_count = 0;
int g_logged_single_slot_hits = 0;
[[maybe_unused]] int g_logged_ret_dropped = 0;

uint64_t g_total_hits = 0;
uint64_t g_entry_hits = 0;
uint64_t g_ret_hits = 0;
uint64_t g_probe_hits = 0;
uint64_t g_pending = 0;

uint64_t g_last_init_try_ms = 0;
uint64_t g_last_scan_try_ms = 0;
[[maybe_unused]] uint64_t g_last_error_log_ms = 0;
uint64_t g_last_stats_log_ms = 0;
[[maybe_unused]] uint64_t g_ret_switch_ms = 0;
[[maybe_unused]] uint64_t g_probe_ret_install_ms = 0;
[[maybe_unused]] uint64_t g_last_entry_hit_ms = 0;
[[maybe_unused]] uint64_t g_prev_total_entry = 0;
[[maybe_unused]] uint64_t g_dyn_lr_pc = 0;
[[maybe_unused]] std::vector<uint64_t> g_dyn_lr_candidates;
[[maybe_unused]] size_t g_dyn_lr_idx = 0;
int g_logged_entry_hits = 0;
int g_logged_ret_hits = 0;
int g_logged_probe_hits = 0;
int g_logged_lookup_hits = 0;
int g_logged_raw_hits = 0;
char g_last_error[160] = "-";

// ---- v48 / A 方案：断点解密3（明文向量） ----
// libUE4+0x10451B58 是函数入口第一条指令 `ldr q0, [x1]`（前置 8 个 nop 对齐）：
//   x0 = 目标组件（本函数随后按 libUE4+0x200beb68 的 mode 与 [x0+0x174] handler 决定明文直写/解密分支；
//        明文路径为 str d0,[x0,#0x168] / add x8,x0,#0x170 / st1 {v0.s}[2],[x8]），
//   x1 = 源 FVector 指针（入口瞬间已是明文，读 [x1] 三个 float 即可）。
// 指令字静态已核：3dc00020(ldr q0,[x1]) b007e368 4e1c1fe0 396da108 7100091f 36000282。
constexpr uint64_t kVecBpEntryOff = 0x10451E40ULL;
constexpr uint32_t kVecBpEntryInsn = 0x17FFFFB8U; // v52: b 0x10451d20?decryptFn ???????Q0=??????
constexpr uint64_t kVecBpStackOff = 0xE0ULL;       // 命中瞬间栈上明文 FVector 交叉校验点
constexpr uint64_t kVecBpVecOff = 0x168ULL;        // 目标组件明文向量落点
constexpr uint64_t kVecBpHandlerOff = 0x174ULL;    // 目标组件 handler Index
uint64_t g_vec_handle = 0;
uint64_t g_vec_pc = 0;
uint64_t g_vec_hits = 0;
uint64_t g_vec_from_x1 = 0;
uint64_t g_vec_from_sp = 0;
uint64_t g_vec_dropped = 0;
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

struct PendingEntry
{
    uint64_t handler = 0;
    uint64_t lr = 0;
    uint64_t sp = 0; // v51: 入口时的 SP，用于 RET 命中时精确配对（替代 FIFO 误配）
};

uint64_t g_ret_sp_matched = 0;
uint64_t g_ret_sp_missed = 0;

std::mutex g_pending_mu;
std::unordered_map<uint64_t, std::deque<PendingEntry>> g_pending_by_tid;

uint64_t NowMs() noexcept
{
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

bool IsMode2() noexcept
{
#ifdef __ANDROID__
    if (g_active_mode == 2)
        return true;
    if (g_active_mode == 1)
        return false;
    return config.breakpoint_decrypt_v2;
#else
    return false;
#endif
}

[[maybe_unused]] const char *LogTag() noexcept
{
    return IsMode2() ? "bp2" : (g_active_mode == 3 ? "vecbp" : "bpdecrypt");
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

uint64_t ResolveHotProbeAddress()
{
    g_probe_ret_pc = 0;
    uint32_t insns[4]{};
    const bool mode2 = IsMode2();
    // 模式 1（call-site）首选直接调用 decryptFn 的调用点（blr x8 + 返回地址），可同时取 x0 与 Q0。
    // 模式 2（bp2 全量复刻）不走 call-site，保留 GetComponentTransform 热探针做断点连通性自检。
    if (!mode2)
    {
        const uint64_t callAddr = (g_base + kCallSiteBlr) & kPtrMask;
        if (ReadTarget(callAddr, insns, sizeof(insns)) && insns[0] == kBlrX8Insn)
        {
            g_probe_ret_pc = callAddr + 4;
            EMU_LOGI("%s: call-site probe verified blr=0x%llX ret=0x%llX (libUE4+0x%llX)",
                     LogTag(),
                     static_cast<unsigned long long>(callAddr),
                     static_cast<unsigned long long>(g_probe_ret_pc),
                     static_cast<unsigned long long>(kCallSiteBlr));
            return callAddr;
        }
    }
    const uint64_t hotAddr = (g_base + kHotGetComponentTransform) & kPtrMask;
    if (ReadTarget(hotAddr, insns, sizeof(insns)) && insns[0] == kAddX0Imm210Insn)
    {
        EMU_LOGI("%s: hot probe verified GetComponentTransform=0x%llX (libUE4+0x%llX)",
                 LogTag(),
                 static_cast<unsigned long long>(hotAddr),
                 static_cast<unsigned long long>(kHotGetComponentTransform));
        return hotAddr;
    }
    const uint64_t thunkAddr = (g_base + kDecVectorExecThunk) & kPtrMask;
    EMU_LOGI("%s: hot probe fallback DecVector=0x%llX (libUE4+0x%llX)",
             LogTag(),
             static_cast<unsigned long long>(thunkAddr),
             static_cast<unsigned long long>(kDecVectorExecThunk));
    return thunkAddr;
}

bool ResolveCurrentDecryptFunction(uint64_t &entry, std::vector<uint64_t> &rets)
{
    entry = 0;
    rets.clear();

    uint64_t fn = 0;
    if (!ReadTarget(g_base + kDecryptFnSlot, &fn, sizeof(fn)) || fn == 0)
    {
        SetError("libUE4 +0x200beb60 解密函数槽尚未初始化/不可读（等游戏解密管线就绪）");
        return false;
    }
    fn &= kPtrMask;
    if (!IsValidUserPtr(fn))
    {
        SetError("libUE4 +0x200beb60 解密函数指针非法");
        return false;
    }

    uint8_t mode = 0;
    const bool modeOk = ReadTarget(g_base + kDecryptModeByte, &mode, sizeof(mode));
    EMU_LOGI("%s: pipeline mode=0x%02X (%s) decryptFn=0x%llX (offset=0x%llX)",
             LogTag(),
             static_cast<unsigned>(mode), modeOk ? "readable" : "unreadable",
             static_cast<unsigned long long>(fn),
             static_cast<unsigned long long>(fn - g_base));

    constexpr size_t kMaxCode = 0x1000;
    std::vector<uint8_t> code(kMaxCode);
    size_t got = 0;
    if (ReadTarget(fn, code.data(), kMaxCode))
    {
        got = kMaxCode;
    }
    else
    {
        constexpr size_t kChunk = 0x100;
        for (size_t off = 0; off < kMaxCode; off += kChunk)
        {
            if (!ReadTarget(fn + off, code.data() + off, kChunk))
                break;
            got = off + kChunk;
        }
        if (got == 0)
        {
            SetError("读取 decryptFn 代码失败（函数地址不可读）");
            return false;
        }
    }

    if (got >= 32)
    {
        uint32_t w[8]{};
        std::memcpy(w, code.data(), sizeof(w));
        EMU_LOGI("%s: decryptFn head=[%08X %08X %08X %08X %08X %08X %08X %08X] bytes=0x%zX",
                 LogTag(), w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], got);
    }

    constexpr size_t kMaxScannedRets = 12;
    for (size_t i = 4; i + 4 <= got; i += 4)
    {
        uint32_t insn = 0;
        std::memcpy(&insn, code.data() + i, sizeof(insn));
        if (insn == 0xD65F03C0U || insn == 0xD65F0BFFU || insn == 0xD65F0FFFU)
        {
            rets.push_back(fn + i);
            if (rets.size() >= kMaxScannedRets)
                break;
        }
    }

    if (rets.empty() && IsMode2())
    {
        static constexpr uint64_t kBp2RefRetOffsets[] = {
            0x78ULL, 0x2E0ULL, 0x324ULL, 0x358ULL, 0x368ULL, 0x494ULL};
        for (uint64_t off : kBp2RefRetOffsets)
            rets.push_back(fn + off);
        EMU_LOGW("%s: no RET opcode scanned in 0x%zX bytes; fallback to reference ret_offsets",
                 LogTag(), got);
    }

    if (rets.empty())
    {
        char msg[160]{};
        std::snprintf(msg, sizeof(msg), "decryptFn 代码内未找到 RET（扫描 0x%zX 字节）", got);
        SetError(msg);
        return false;
    }

    if (IsMode2() && g_base != 0)
    {
        constexpr uint64_t kKnownCallerRetOff = 0x1066B1B8ULL;
        const uint64_t callerRet = (g_base + kKnownCallerRetOff) & kPtrMask;
        uint32_t callInsn = 0;
        if (callerRet > 4 && ReadTarget(callerRet - 4, &callInsn, sizeof(callInsn)))
        {
            const bool isBl = (callInsn & 0xFC000000U) == 0x94000000U;
            const bool isBlr = (callInsn & 0xFFFFFC1FU) == 0xD63F0000U;
            if ((isBl || isBlr) &&
                std::find(rets.begin(), rets.end(), callerRet) == rets.end())
            {
                rets.push_back(callerRet);
            }
        }
    }

    entry = fn;
    std::string retList;
    for (size_t i = 0; i < rets.size(); ++i)
    {
        char tmp[32]{};
        std::snprintf(tmp, sizeof(tmp), "%s0x%zX",
                      i == 0 ? "" : ",",
                      static_cast<size_t>(rets[i] - fn));
        retList += tmp;
    }
    EMU_LOGI("%s: decryptFn=0x%llX ret=0x%llX (ret_offsets=[%s])",
             LogTag(),
             static_cast<unsigned long long>(entry),
             static_cast<unsigned long long>(rets[0]),
             retList.c_str());
    return true;
}

void UninstallBreakpoints()
{
    if (driver)
    {
        const uint64_t handles[] = {
            g_handle_entry,
            g_handle_ret,
            g_handle_probe,
            g_handle_probe_ret,
            g_vec_handle,
        };
        for (size_t i = 0; i < sizeof(handles) / sizeof(handles[0]); ++i)
        {
            const uint64_t h = handles[i];
            if (h == 0)
                continue;
            bool dup = false;
            for (size_t j = 0; j < i; ++j)
            {
                if (handles[j] == h)
                {
                    dup = true;
                    break;
                }
            }
            if (dup)
                continue;
            errno = 0;
            if (!driver->twt_bp_uninst(h))
            {
                const int err = errno;
                EMU_LOGW("%s: twt_bp_uninst(0x%llX) failed tid=%d(%s) errno=%d(%s)",
                         LogTag(),
                         static_cast<unsigned long long>(h),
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
    g_handle_entry = 0;
    g_handle_ret = 0;
    g_handle_probe = 0;
    g_handle_probe_ret = 0;
    g_vec_handle = 0;
    g_handle = 0;
    g_installed = false;
    g_single_slot = false;
    g_entry_hits = 0;
    g_ret_hits = 0;
    g_probe_hits = 0;
    g_probe_ret_hits = 0;
    g_total_hits = 0;
    g_pending = 0;
    g_logged_single_slot_hits = 0;
    g_logged_ret_dropped = 0;
    g_ret_switch_ms = 0;
    g_probe_ret_install_ms = 0;
    g_last_entry_hit_ms = 0;
    g_prev_total_entry = 0;
    g_dyn_lr_pc = 0;
    g_dyn_lr_candidates.clear();
    g_dyn_lr_idx = 0;
    if (IsMode2())
    {
        g_probe_ret_pc = 0;
        g_ret_candidate_idx = 0;
        if (!g_ret_candidates.empty())
            g_target_pc = g_ret_candidates[0];
    }
    {
        std::lock_guard<std::mutex> lock(g_pending_mu);
        g_pending_by_tid.clear();
    }
}

bool InstallBreakpointsForTid(int32_t targetTid, const char *tidName)
{
    UninstallBreakpoints();
    g_bp_tid = targetTid;
    g_last_install_errno = 0;
    std::snprintf(g_bp_tid_name, sizeof(g_bp_tid_name), "%s", tidName ? tidName : "-");

    const bool mode2 = IsMode2();
    // 模式 1 优先用调用点对（blr -> 返回地址）；模式 2 严格使用 decryptFn 入口 + RET 候选 + GetComponentTransform 热探针。
    const bool useCallSiteNow = !mode2 && (g_probe_pc != 0 && g_probe_ret_pc != 0);
    if (useCallSiteNow)
    {
        g_entry_pc = g_probe_pc;
        g_target_pc = g_probe_ret_pc;
        g_probe_pc = 0;
        g_probe_ret_pc = 0;
        g_using_call_site = true;
    }
    if (mode2)
        g_using_call_site = false;

    const uint64_t entryAddr = g_entry_pc;
    const uint64_t retAddr = g_target_pc;
    const char *sourceTag = g_using_call_site ? "call-site" : "decryptFn";

    errno = 0;
    const uint64_t he = driver->twt_bp_inst(
        targetTid, entryAddr, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
        TWT_BP_FLAG_RECORD);
    const int heErr = errno;
    if (he == 0)
    {
        g_last_install_errno = heErr;
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "twt_bp_inst(entry=0x%llX) 失败 tid=%d(%s) errno=%d(%s)",
                      static_cast<unsigned long long>(entryAddr),
                      targetTid, g_bp_tid_name, heErr, std::strerror(heErr));
        SetError(msg);
        std::snprintf(g_phase, sizeof(g_phase), "安装失败(entry)");
        EMU_LOGW("%s: install failed (entry) tid=%d(%s) source=%s addr=0x%llX errno=%d(%s)",
                 LogTag(), targetTid, g_bp_tid_name, sourceTag,
                 static_cast<unsigned long long>(entryAddr),
                 heErr, std::strerror(heErr));
        return false;
    }

    errno = 0;
    const uint64_t hr = driver->twt_bp_inst(
        targetTid, retAddr, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
        TWT_BP_FLAG_RECORD);
    const int hrErr = errno;
    if (hr == 0)
    {
        if (hrErr == ENOSPC)
        {
            g_handle_entry = he;
            g_handle_ret = 0;
            g_handle_probe = 0;
            g_handle_probe_ret = 0;
            g_handle = he;
            g_installed = true;
            g_single_slot = true;
            g_install_ms = NowMs();
            g_ret_switch_ms = g_install_ms;
            g_last_entry_hit_ms = g_install_ms;
            g_install_fail_ms = 0;
            g_install_cooldown_ms = 0;
            g_last_install_errno = 0;
            g_enospc_retry_count = 0;
            std::snprintf(g_phase, sizeof(g_phase), "单槽轮询");
            char msg[160]{};
            std::snprintf(msg, sizeof(msg),
                          "ret ENOSPC(errno=%d) tid=%d(%s), degraded to single-slot entry",
                          hrErr, targetTid, g_bp_tid_name);
            SetError(msg);
            EMU_LOGW("%s: install failed (ret) tid=%d(%s) addr=0x%llX errno=%d(%s); "
                     "degraded to slots=1 source=%s entry=0x%llX(h=0x%llX)",
                     LogTag(), targetTid, g_bp_tid_name,
                     static_cast<unsigned long long>(retAddr),
                     hrErr, std::strerror(hrErr),
                     sourceTag,
                     static_cast<unsigned long long>(g_entry_pc),
                     static_cast<unsigned long long>(g_handle_entry));
            return true;
        }

        g_last_install_errno = hrErr;
        errno = 0;
        if (!driver->twt_bp_uninst(he))
        {
            const int uerr = errno;
            EMU_LOGW("%s: rollback twt_bp_uninst(he=0x%llX) failed tid=%d(%s) errno=%d(%s)",
                     LogTag(),
                     static_cast<unsigned long long>(he),
                     targetTid, g_bp_tid_name, uerr, std::strerror(uerr));
        }
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "twt_bp_inst(ret=0x%llX) 失败 tid=%d(%s) errno=%d(%s)",
                      static_cast<unsigned long long>(retAddr),
                      targetTid, g_bp_tid_name, hrErr, std::strerror(hrErr));
        SetError(msg);
        std::snprintf(g_phase, sizeof(g_phase), "安装失败(ret)");
        EMU_LOGW("%s: install failed (ret) tid=%d(%s) source=%s addr=0x%llX errno=%d(%s)",
                 LogTag(), targetTid, g_bp_tid_name, sourceTag,
                 static_cast<unsigned long long>(retAddr),
                 hrErr, std::strerror(hrErr));
        return false;
    }

    uint64_t hp = 0;
    if (mode2 && !g_probe_retired && g_probe_pc != 0 && (g_num_brps < 0 || g_num_brps >= 3))
    {
        errno = 0;
        hp = driver->twt_bp_inst(
            targetTid, g_probe_pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
            TWT_BP_FLAG_RECORD);
        const int hpErr = errno;
        if (hp == 0)
        {
            EMU_LOGW("%s: hot probe install skipped/failed tid=%d(%s) addr=0x%llX errno=%d(%s)",
                     LogTag(), targetTid, g_bp_tid_name,
                     static_cast<unsigned long long>(g_probe_pc),
                     hpErr, std::strerror(hpErr));
        }
    }

    g_handle_entry = he;
    g_handle_ret = hr;
    g_handle_probe = hp;
    g_handle_probe_ret = 0;
    g_handle = hr;
    g_installed = true;
    g_single_slot = false;
    g_install_ms = NowMs();
    g_ret_switch_ms = g_install_ms;
    g_last_entry_hit_ms = g_install_ms;
    g_install_fail_ms = 0;
    g_install_cooldown_ms = 0;
    g_enospc_retry_count = 0;
    std::snprintf(g_phase, sizeof(g_phase), "轮询命中");
    SetError("-");
    EMU_LOGI("%s: breakpoints installed tid=%d(%s) brps=%d slots=%d source=%s entry=0x%llX(h=0x%llX) ret=0x%llX(h=0x%llX) probe=0x%llX(h=0x%llX)",
             LogTag(), g_bp_tid, g_bp_tid_name, g_num_brps,
             hp != 0 ? 3 : 2,
             sourceTag,
             static_cast<unsigned long long>(g_entry_pc),
             static_cast<unsigned long long>(g_handle_entry),
             static_cast<unsigned long long>(g_target_pc),
             static_cast<unsigned long long>(g_handle_ret),
             static_cast<unsigned long long>(g_probe_pc),
             static_cast<unsigned long long>(g_handle_probe));
    return true;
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
    g_vec_from_sp = 0;
    g_vec_dropped = 0;
    g_logged_vec_hits = 0;
    g_handle = h;
    g_entry_pc = pc;
    g_target_pc = 0;
    g_installed = true;
    g_single_slot = true;
    g_install_ms = NowMs();
    g_install_fail_ms = 0;
    g_install_cooldown_ms = 0;
    g_last_install_errno = 0;
    g_enospc_retry_count = 0;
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

// v52: FEncTransform ????????????
// libUE4+0x10451C24 ? getter ?? [component+0x220] ? 16B ??? Q0??? x0=component+0x238
// ?? decryptFn(handler, Q0)?Q0 ????/??????????????? libUE4+0x10451E40?
// ???? 0x10451E40??? x20=component?root/mesh ??????Q0=???????????
// ??? decryptFn ??/RET ???????component??????
void ProcessVecHit(const twt_bp_hit_item &it, uint64_t expected_pc)
{
    (void)expected_pc;
    const twt_bp_user_pt_regs &r = it.regs_info;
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

    // ?? component+0x238?root_tf_handler / mesh_tf_handler?? BuildCoordinateKeys ????
    // ?? component+0x220 / +0x210 / component ???root_direct / mesh_direct??
    const uint64_t storeOffsets[] = {
        kCompTransformHandlerOff, // 0x238 handler
        kCompTranslationOff,      // 0x220 translation
        kCompTransformOff,        // 0x210 transform base
        0ULL,                     // component ??
    };
    bool storedAny = false;
    for (size_t i = 0; i < sizeof(storeOffsets) / sizeof(storeOffsets[0]); ++i)
    {
        HitDecoded one = d;
        one.ptr = comp + storeOffsets[i];
        one.src_base = comp;
        one.src_store_off = static_cast<uint32_t>(storeOffsets[i]);
        if (StoreHitRecordIn(GlobalSampleContext(), one, 0))
            storedAny = true;
    }
    if (!storedAny)
        ++g_vec_dropped;
}

#ifdef __ANDROID__
// ===== experiment: external PTRACE software (in-memory BRK) breakpoint =====
// Based on origin/feat/breakpoint-decrypt notes: replace the target instruction with
// BRK #0, receive the thread's SIGTRAP in our own tracer thread, sample Q0/x20, then
// emulate the original unconditional branch by setting PC. The kernel text is never
// patched; only this process' private executable page is changed through PTRACE_POKEDATA.
struct SigTrapGpr
{
    uint64_t regs[31]{};
    uint64_t sp = 0;
    uint64_t pc = 0;
    uint64_t pstate = 0;
};
struct alignas(16) SigTrapFpsimd
{
    unsigned __int128 vregs[32]{};
    uint32_t fpsr = 0;
    uint32_t fpcr = 0;
    uint32_t reserved = 0;
} __attribute__((aligned(16)));
struct SigTrapRuntime
{
    std::thread worker;
    std::atomic<bool> stop{false};
    std::atomic<bool> running{false};
    std::atomic<bool> attached{false};
    std::atomic<bool> gotHit{false};
    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> dropped{0};
    std::atomic<int> lastErrno{0};
    std::atomic<int32_t> tid{0};
    uint64_t pid = 0;
    uint64_t bpPc = 0;
    uint64_t origWord = 0;
    uint64_t startMs = 0;
    std::mutex hitMu;
    std::vector<twt_bp_hit_item> pending;
};
SigTrapRuntime g_sigtrap;
uint64_t g_sigtrap_lastTryMs = 0;

int32_t FindGameThreadTid(int32_t pid)
{
    char dir[80]{};
    std::snprintf(dir, sizeof(dir), "/proc/%d/task", pid);
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    int32_t fallback = 0;
    int32_t best = 0;
    dirent *e = nullptr;
    while ((e = readdir(d)) != nullptr)
    {
        if (e->d_name[0] < '0' || e->d_name[0] > '9')
            continue;
        const int32_t tid = std::atoi(e->d_name);
        if (tid <= 0)
            continue;
        if (fallback == 0)
            fallback = tid;
        char cp[112]{};
        std::snprintf(cp, sizeof(cp), "/proc/%d/task/%d/comm", pid, tid);
        FILE *f = std::fopen(cp, "r");
        if (!f)
            continue;
        char name[64]{};
        if (std::fgets(name, sizeof(name), f))
        {
            std::string s(name);
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r'))
                s.pop_back();
            if (s == "GameThread")
                best = tid;
        }
        std::fclose(f);
        if (best != 0)
            break;
    }
    closedir(d);
    return best != 0 ? best : fallback;
}

bool SigTrapGetRegs(int32_t tid, SigTrapGpr &gpr, SigTrapFpsimd &fp)
{
    iovec iov{&gpr, sizeof(gpr)};
    if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void *>(NT_PRSTATUS), &iov) != 0)
        return false;
    iovec fiov{&fp, sizeof(fp)};
    if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void *>(NT_PRFPREG), &fiov) != 0)
        return false;
    return true;
}

void SigTrapWorker(int32_t pid, int32_t tid, uint64_t bpPc, uint32_t originalInsn)
{
    auto fail = [&](const char *stage) {
        const int e = errno;
        g_sigtrap.lastErrno.store(e);
        EMU_LOGW("sigtrap: %s failed tid=%d pid=%d errno=%d(%s)", stage, tid, pid, e, std::strerror(e));
        g_sigtrap.running.store(false);
    };
    errno = 0;
    if (ptrace(PTRACE_ATTACH, tid, nullptr, nullptr) != 0)
    {
        fail("PTRACE_ATTACH");
        return;
    }
    int status = 0;
    if (waitpid(tid, &status, __WALL) != tid || !WIFSTOPPED(status))
    {
        fail("waitpid attach");
        ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        g_sigtrap.running.store(false);
        return;
    }
    errno = 0;
    const long word = ptrace(PTRACE_PEEKDATA, tid, reinterpret_cast<void *>(bpPc), nullptr);
    if (errno != 0)
    {
        fail("PTRACE_PEEKDATA");
        ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        g_sigtrap.running.store(false);
        return;
    }
    const uint32_t insn = static_cast<uint32_t>(static_cast<uint64_t>(word) & 0xffffffffULL);
    if (insn != originalInsn)
    {
        errno = EINVAL;
        EMU_LOGW("sigtrap: unexpected insn at 0x%llX got=0x%08X want=0x%08X",
                 static_cast<unsigned long long>(bpPc), insn, originalInsn);
        fail("instruction check");
        ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        g_sigtrap.running.store(false);
        return;
    }
    g_sigtrap.pid = static_cast<uint64_t>(pid);
    g_sigtrap.bpPc = bpPc;
    g_sigtrap.origWord = static_cast<uint64_t>(word);
    const uint64_t patched = (static_cast<uint64_t>(word) & 0xffffffff00000000ULL) | 0xD4200000ULL; // BRK #0
    if (ptrace(PTRACE_POKEDATA, tid, reinterpret_cast<void *>(bpPc), reinterpret_cast<void *>(patched)) != 0)
    {
        fail("PTRACE_POKEDATA insert BRK");
        ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        g_sigtrap.running.store(false);
        return;
    }
    g_sigtrap.attached.store(true);
    g_sigtrap.lastErrno.store(0);
    EMU_LOGI("sigtrap: armed tid=%d pid=%d pc=0x%llX orig=0x%08X -> BRK#0 (software memory breakpoint, no TwT slot)",
             tid, pid, static_cast<unsigned long long>(bpPc), originalInsn);
    if (ptrace(PTRACE_CONT, tid, nullptr, nullptr) != 0)
    {
        fail("PTRACE_CONT initial");
        goto cleanup;
    }
    for (;;)
    {
        if (g_sigtrap.stop.load())
            break;
        const pid_t w = waitpid(tid, &status, __WALL);
        if (w != tid)
        {
            if (w < 0 && errno == EINTR)
                continue;
            if (!g_sigtrap.stop.load())
                fail("waitpid trap");
            break;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status))
        {
            EMU_LOGW("sigtrap: target thread %d ended", tid);
            break;
        }
        if (!WIFSTOPPED(status))
            continue;
        const int sig = WSTOPSIG(status);
        if (sig == SIGTRAP)
        {
            SigTrapGpr gpr{};
            SigTrapFpsimd fp{};
            if (SigTrapGetRegs(tid, gpr, fp))
            {
                twt_bp_hit_item item{};
                item.task_id = static_cast<uint64_t>(tid);
                item.hit_addr = bpPc;
                item.hit_time = NowMs();
                for (int i = 0; i < 31; ++i)
                    item.regs_info.regs[i] = gpr.regs[i];
                item.regs_info.sp = gpr.sp;
                item.regs_info.pc = gpr.pc;
                item.regs_info.pstate = gpr.pstate;
                std::memcpy(item.regs_info.vregs, fp.vregs, sizeof(fp.vregs));
                {
                    std::lock_guard<std::mutex> lock(g_sigtrap.hitMu);
                    if (g_sigtrap.pending.size() < 512)
                        g_sigtrap.pending.push_back(item);
                    else
                        g_sigtrap.dropped.fetch_add(1);
                }
                g_sigtrap.hits.fetch_add(1);
                // 0x17FFFFB8 = b #-0x120. BRK consumed the PC; redirect to the original branch target.
                int32_t imm26 = static_cast<int32_t>(originalInsn & 0x03ffffffU);
                if (imm26 & 0x02000000)
                    imm26 |= static_cast<int32_t>(0xFC000000U); // sign-extend imm26
                const int64_t disp = static_cast<int64_t>(imm26) * 4LL;
                gpr.pc = bpPc + static_cast<uint64_t>(disp);
                iovec oiov{&gpr, sizeof(gpr)};
                if (ptrace(PTRACE_SETREGSET, tid, reinterpret_cast<void *>(NT_PRSTATUS), &oiov) != 0)
                    fail("PTRACE_SETREGSET pc redirect");
            }
            else
            {
                fail("PTRACE_GETREGSET");
            }
            if (ptrace(PTRACE_CONT, tid, nullptr, nullptr) != 0)
            {
                fail("PTRACE_CONT after trap");
                break;
            }
            continue;
        }
        if (sig == SIGSTOP && g_sigtrap.stop.load())
            break;
        // SIGSTOP from an external source: resume it; other signals are forwarded to the tracee.
        if (ptrace(PTRACE_CONT, tid, nullptr, reinterpret_cast<void *>(static_cast<intptr_t>(sig == SIGSTOP ? 0 : sig))) != 0)
        {
            fail("PTRACE_CONT signal");
            break;
        }
    }
cleanup:
    if (g_sigtrap.attached.exchange(false))
    {
        const uint64_t restore = g_sigtrap.origWord;
        if (restore != 0)
            ptrace(PTRACE_POKEDATA, tid, reinterpret_cast<void *>(bpPc), reinterpret_cast<void *>(restore));
        ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        syscall(SYS_tgkill, pid, tid, SIGCONT);
        EMU_LOGI("sigtrap: detach tid=%d restored orig instruction", tid);
    }
    g_sigtrap.running.store(false);
}

void StopSigTrap()
{
    if (!g_sigtrap.worker.joinable())
        return;
    g_sigtrap.stop.store(true);
    if (g_sigtrap.attached.load())
    {
        const int32_t tid = g_sigtrap.tid.load();
        if (tid > 0)
            syscall(SYS_tgkill, static_cast<int32_t>(g_sigtrap.pid), tid, SIGSTOP);
    }
    g_sigtrap.worker.join();
    g_sigtrap.running.store(false);
    g_sigtrap.attached.store(false);
    g_sigtrap.stop.store(false);
    std::lock_guard<std::mutex> lock(g_sigtrap.hitMu);
    g_sigtrap.pending.clear();
}

void TickSigTrap(int32_t pid, uint64_t libUE4)
{
    const uint64_t now = NowMs();
    const uint64_t pc = libUE4 + kVecBpEntryOff;
    const bool targetChanged = g_sigtrap.pid != 0 &&
        (g_sigtrap.pid != static_cast<uint64_t>(pid) || g_sigtrap.bpPc != pc);
    if (targetChanged || !g_sigtrap.running.load())
    {
        if (g_sigtrap.worker.joinable())
            StopSigTrap();
        if (now - g_sigtrap_lastTryMs < 2500 && !targetChanged)
        {
            std::snprintf(g_phase, sizeof(g_phase), "SIGTRAP attach失败");
            return;
        }
        g_sigtrap_lastTryMs = now;
        const int32_t tid = FindGameThreadTid(pid);
        if (tid <= 0)
        {
            std::snprintf(g_phase, sizeof(g_phase), "找不到GameThread");
            return;
        }
        g_sigtrap.stop.store(false);
        g_sigtrap.pid = static_cast<uint64_t>(pid);
        g_sigtrap.bpPc = pc;
        g_sigtrap.tid.store(tid);
        g_sigtrap.lastErrno.store(0);
        g_sigtrap.startMs = now;
        g_bp_tid = tid;
        std::snprintf(g_bp_tid_name, sizeof(g_bp_tid_name), "GameThread/SIGTRAP");
        g_vec_pc = pc;
        g_vec_handle = 0;
        g_vec_hits = 0;
        g_vec_dropped = 0;
        g_logged_vec_hits = 0;
        std::snprintf(g_phase, sizeof(g_phase), "SIGTRAP armed");
        g_sigtrap.running.store(true);
        g_sigtrap.worker = std::thread([pid, tid, pc]() { SigTrapWorker(pid, tid, pc, kVecBpEntryInsn); });
        EMU_LOGI("sigtrap: start pid=%d tid=%d pc=0x%llX", pid, tid, static_cast<unsigned long long>(pc));
    }
    std::vector<twt_bp_hit_item> batch;
    {
        std::lock_guard<std::mutex> lock(g_sigtrap.hitMu);
        batch.swap(g_sigtrap.pending);
    }
    for (const twt_bp_hit_item &it : batch)
        ProcessVecHit(it, pc);
    g_entry_hits = g_vec_hits;
    g_ret_hits = 0;
    g_probe_hits = 0;
    g_probe_ret_hits = 0;
    g_total_hits = g_vec_hits;
    g_pending = 0;
    g_installed = g_sigtrap.attached.load();
    const uint64_t elapsed = now >= g_sigtrap.startMs ? now - g_sigtrap.startMs : 0;
    if (now - g_last_stats_log_ms >= 1000)
    {
        g_last_stats_log_ms = now;
        const SampleStats gs = GlobalSampleContext().GetStats();
        EMU_LOGI("sigtrap: progress phase=%s tid=%d pc=0x%llX elapsed=%llums traps=%llu entry=%llu stored=%llu hits=%llu miss=%llu fb=%llu hold=%llu errno=%d",
                 g_phase, g_bp_tid, static_cast<unsigned long long>(pc),
                 static_cast<unsigned long long>(elapsed),
                 static_cast<unsigned long long>(g_sigtrap.hits.load()),
                 static_cast<unsigned long long>(g_vec_hits),
                 static_cast<unsigned long long>(gs.stored),
                 static_cast<unsigned long long>(gs.table_hits),
                 static_cast<unsigned long long>(gs.table_misses),
                 static_cast<unsigned long long>(gs.fallback_hits),
                 static_cast<unsigned long long>(gs.hold_hits),
                 g_sigtrap.lastErrno.load());
    }
}
#endif // __ANDROID__

void ProcessHit(const twt_bp_hit_item &it, uint64_t expected_pc)
{
    const twt_bp_user_pt_regs &r = it.regs_info;
    const uint64_t addr = it.hit_addr & kPtrMask;
    const uint64_t pc = r.pc & kPtrMask;

    if (g_probe_pc != 0 && (expected_pc == g_probe_pc || addr == g_probe_pc || pc == g_probe_pc))
    {
        if (g_logged_probe_hits < 4)
        {
            ++g_logged_probe_hits;
            EMU_LOGI("%s: hot probe hit tid=%llu addr=0x%llX pc=0x%llX x0=0x%llX lr=0x%llX",
                     LogTag(),
                     static_cast<unsigned long long>(it.task_id),
                     static_cast<unsigned long long>(addr),
                     static_cast<unsigned long long>(pc),
                     static_cast<unsigned long long>(r.regs[0]),
                     static_cast<unsigned long long>(r.regs[30]));
        }
        if (!IsMode2() && g_probe_ret_pc != 0)
        {
            const uint64_t handler = r.regs[0] & kPtrMask;
            if (IsValidUserPtr(handler))
            {
                std::lock_guard<std::mutex> lock(g_pending_mu);
                auto &q = g_pending_by_tid[it.task_id];
                q.push_back(PendingEntry{handler, r.regs[30] & kPtrMask, r.sp});
                if (q.size() > 4096)
                    q.pop_front();
            }
        }
        return;
    }

    if (g_logged_raw_hits < 6)
    {
        ++g_logged_raw_hits;
        EMU_LOGI("%s: raw hit tid=%llu hit_addr=0x%llX pc=0x%llX entry=0x%llX ret=0x%llX x0=0x%llX",
                 LogTag(),
                 static_cast<unsigned long long>(it.task_id),
                 static_cast<unsigned long long>(addr),
                 static_cast<unsigned long long>(pc),
                 static_cast<unsigned long long>(g_entry_pc),
                 static_cast<unsigned long long>(g_target_pc),
                 static_cast<unsigned long long>(r.regs[0]));
    }

    if (g_entry_pc != 0 && (expected_pc == g_entry_pc || addr == g_entry_pc || pc == g_entry_pc))
    {
        const uint64_t handler = r.regs[0] & kPtrMask; // x0 = FEncHandler*
        const uint64_t lr = r.regs[30] & kPtrMask;
        if (g_single_slot || g_handle_ret == 0)
        {
            if (g_logged_single_slot_hits < 5)
            {
                ++g_logged_single_slot_hits;
                EMU_LOGI("%s: single-slot entry hit tid=%llu addr=0x%llX x0=0x%llX lr=0x%llX (Q0 capture requires slots=2)",
                         LogTag(),
                         static_cast<unsigned long long>(it.task_id),
                         static_cast<unsigned long long>(addr),
                         static_cast<unsigned long long>(handler),
                         static_cast<unsigned long long>(lr));
            }
            return;
        }
        if (!IsValidUserPtr(handler))
            return;
        if (!g_using_call_site && IsMode2() && IsValidUserPtr(lr) && (lr & 3ULL) == 0ULL)
        {
            g_dyn_lr_pc = lr;
            if (g_dyn_lr_candidates.size() < 8 &&
                std::find(g_dyn_lr_candidates.begin(), g_dyn_lr_candidates.end(), lr) == g_dyn_lr_candidates.end())
            {
                g_dyn_lr_candidates.push_back(lr);
                EMU_LOGI("%s: recorded dynamic LR candidate #%zu addr=0x%llX (libUE4+0x%llX)",
                         LogTag(),
                         g_dyn_lr_candidates.size(),
                         static_cast<unsigned long long>(lr),
                         static_cast<unsigned long long>(g_base != 0 && lr >= g_base ? (lr - g_base) : 0));
            }
            if (g_ret_candidates.size() < 16 &&
                std::find(g_ret_candidates.begin(), g_ret_candidates.end(), lr) == g_ret_candidates.end())
            {
                g_ret_candidates.push_back(lr);
            }
        }
        if (g_logged_entry_hits < 5)
        {
            ++g_logged_entry_hits;
            EMU_LOGI("%s: entry hit tid=%llu x0=0x%llX lr=0x%llX",
                     LogTag(),
                     static_cast<unsigned long long>(it.task_id),
                     static_cast<unsigned long long>(handler),
                     static_cast<unsigned long long>(lr));
        }
        std::lock_guard<std::mutex> lock(g_pending_mu);
        auto &q = g_pending_by_tid[it.task_id];
        q.push_back(PendingEntry{handler, lr, r.sp});
        if (q.size() > 4096)
            q.pop_front();
        return;
    }

    const bool isProbeRet = (g_probe_ret_pc != 0 &&
                             (expected_pc == g_probe_ret_pc ||
                              addr == g_probe_ret_pc ||
                              pc == g_probe_ret_pc));
    const bool isStaticRet = (g_target_pc != 0 &&
                              (expected_pc == g_target_pc ||
                               addr == g_target_pc ||
                               pc == g_target_pc));
    const bool isRet = isProbeRet || isStaticRet;
    if (g_target_pc == 0 && g_probe_ret_pc == 0)
        return;
    if (!isRet)
        return;

    uint64_t handler = 0;
    {
        std::lock_guard<std::mutex> lock(g_pending_mu);
        auto itq = g_pending_by_tid.find(it.task_id);
        if (itq == g_pending_by_tid.end() || itq->second.empty())
        {
            if (auto *impl = GlobalSampleContext().RawImpl())
                impl->dropped.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        auto &q = itq->second;
        if (IsMode2())
        {
            // v51: 用 SP 精确配对入口/返回（同一线程内，函数返回时 SP 应恢复到入口值）。
            // 旧实现按 FIFO/首个 lr 取队首，而 decryptFn 的绝大多数调用并不经过被探测的
            // RET 地址，队列里堆积的旧 entry 会导致 Q0 与 handler 张冠李戴（坐标乱跳）。
            const uint64_t retSp = r.sp;
            size_t matchIdx = q.size();
            if (retSp != 0)
            {
                for (size_t i = q.size(); i-- > 0;)
                {
                    if (q[i].sp == retSp)
                    {
                        matchIdx = i;
                        break;
                    }
                }
            }
            if (matchIdx < q.size())
            {
                handler = q[matchIdx].handler;
                q.erase(q.begin() + static_cast<std::ptrdiff_t>(matchIdx));
                ++g_ret_sp_matched;
                if (g_ret_sp_matched == 1 || g_ret_sp_matched == 10 || g_ret_sp_matched == 100 || g_ret_sp_matched == 1000)
                {
                    EMU_LOGI("%s: sp-matched entry/ret #%llu tid=%llu handler=0x%llX sp=0x%llX pending_left=%zu",
                             LogTag(),
                             static_cast<unsigned long long>(g_ret_sp_matched),
                             static_cast<unsigned long long>(it.task_id),
                             static_cast<unsigned long long>(handler),
                             static_cast<unsigned long long>(retSp),
                             q.size());
                }
            }
            else
            {
                ++g_ret_sp_missed;
                if (g_ret_sp_missed <= 5)
                    EMU_LOGI("%s: sp-match miss tid=%llu retSp=0x%llX pending=%zu src=%s (drop, no FIFO guess)",
                             LogTag(),
                             static_cast<unsigned long long>(it.task_id),
                             static_cast<unsigned long long>(retSp),
                             q.size(),
                             isProbeRet ? "dynamic-lr" : "static-ret");
                if (g_ret_sp_missed % 64 == 1)
                    q.clear();
                if (auto *impl = GlobalSampleContext().RawImpl())
                    impl->dropped.fetch_add(1, std::memory_order_relaxed);
                if (q.empty())
                    g_pending_by_tid.erase(itq);
                return;
            }
        }
        else
        {
            handler = q.front().handler;
            q.pop_front();
        }
        if (q.empty())
            g_pending_by_tid.erase(itq);
    }

    HitDecoded d{};
    d.ptr = handler;
    uint32_t handlerTag = 0;
    if (ReadTarget(handler, &handlerTag, sizeof(handlerTag)))
        d.tag = handlerTag;
    std::memcpy(d.vec3_b, &r.vregs[0], 12);
    std::memcpy(d.vec3_a, d.vec3_b, sizeof(d.vec3_a));
    if (!IsValidWorldCoord(d.vec3_b))
    {
        if (g_logged_ret_dropped < 5)
        {
            ++g_logged_ret_dropped;
            EMU_LOGI("%s: ret hit dropped(non-world-coord) tid=%llu src=%s handler=0x%llX tag=0x%08X Q0=(%.3f,%.3f,%.3f)",
                     LogTag(),
                     static_cast<unsigned long long>(it.task_id),
                     isProbeRet ? (IsMode2() ? "dynamic-lr" : "call-site") : "static-ret",
                     static_cast<unsigned long long>(handler),
                     d.tag,
                     d.vec3_b[0], d.vec3_b[1], d.vec3_b[2]);
        }
        if (auto *impl = GlobalSampleContext().RawImpl())
            impl->dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    d.valid = true;
    if (g_logged_ret_hits < 5)
    {
        ++g_logged_ret_hits;
        EMU_LOGI("%s: %s hit tid=%llu handler=0x%llX tag=0x%08X Q0=(%.3f,%.3f,%.3f)",
                 LogTag(),
                 isProbeRet ? (IsMode2() ? "dynamic-lr ret" : "call-site ret") : "decryptFn ret",
                 static_cast<unsigned long long>(it.task_id),
                 static_cast<unsigned long long>(handler),
                 d.tag,
                 d.vec3_b[0], d.vec3_b[1], d.vec3_b[2]);
    }
    StoreHitRecord(d, NowMs());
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
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        Slot &s = impl->slots[(idx + probe) & (kHashSlots - 1)];
        if (!s.used || s.key == normKey)
        {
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
            return true;
        }
    }
    impl->dropped.fetch_add(1, std::memory_order_relaxed);
    return false;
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
            FEncTransformData rootTf{};
            if (ReadFEncTransform(cleanRoot + kCompTransformOff, rootTf, req.read_mem, req.read_ctx))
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
            FEncTransformData meshTf{};
            if (ReadFEncTransform(cleanMesh + kCompTransformOff, meshTf, req.read_mem, req.read_ctx))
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

    const float thresholdCm = std::max(10.0f, req.jump_threshold_cm);
    const uint32_t maxHold = std::max<uint32_t>(1, req.hold_max_frames);
    const bool holdWindowOk =
        hist.has_last_good &&
        req.frame_index >= hist.last_good_frame &&
        (req.frame_index - hist.last_good_frame) <= maxHold;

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
                std::snprintf(out.decision, sizeof(out.decision), "%s",
                              fallbackUsed ? "fallback" : "accept");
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
            std::snprintf(out.decision, sizeof(out.decision), "hold_last_good");
            impl->hold_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }

    // hold 窗口过期时清理旧锚点，防止实体在新位置被永久卡死
    if (hist.has_last_good && req.frame_index >= hist.last_good_frame &&
        (req.frame_index - hist.last_good_frame) > maxHold)
    {
        hist.has_last_good = false;
    }

    std::snprintf(out.decision, sizeof(out.decision), "reject");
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
    s.wanted = config.breakpoint_decrypt || config.breakpoint_decrypt_v2 || config.breakpoint_vec;
#else
    s.wanted = false;
#endif
    const SampleStats gs = GlobalSampleContext().GetStats();
    s.mode = g_active_mode;
    s.inited = g_inited;
    s.installed = g_installed;
    s.scanned = g_scanned;
    s.handle = g_handle;
    s.entry_pc = g_entry_pc;
    s.target_pc = g_target_pc;
    s.probe_pc = g_probe_pc;
    s.bp_tid = g_bp_tid;
    s.num_brps = g_num_brps;
    s.total_hits = g_total_hits;
    s.entry_hits = g_entry_hits;
    s.ret_hits = g_ret_hits;
    s.probe_hits = g_probe_hits;
    s.probe_ret_hits = g_probe_ret_hits;
    s.pending = g_pending;
    s.stored = gs.stored;
    s.dropped = gs.dropped;
    s.table_hits = gs.table_hits;
    s.table_misses = gs.table_misses;
    s.fallback_hits = gs.fallback_hits;
    s.hold_hits = gs.hold_hits;
    s.encrypted_skips = gs.encrypted_skips;
    s.jump_rejects = gs.jump_rejects;
    {
        std::lock_guard<std::mutex> lock(g_pending_mu);
        for (const auto &kv : g_pending_by_tid)
            s.queued += kv.second.size();
    }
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
    g_entry_pc = 0;
    g_target_pc = 0;
    g_probe_pc = 0;
    g_probe_ret_pc = 0;
    g_ret_candidates.clear();
    g_ret_candidate_idx = 0;
    g_bp_tid = 0;
    std::snprintf(g_bp_tid_name, sizeof(g_bp_tid_name), "-");
    g_thread_candidates.clear();
    g_enospc_tids.clear();
    g_thread_idx = 0;
    g_install_ms = 0;
    g_start_ms = 0;
    g_install_fail_ms = 0;
    g_install_cooldown_ms = 0;
    g_probe_ret_hits = 0;
    std::snprintf(g_phase, sizeof(g_phase), "待机");
    g_probe_retired = false;
    g_recheck_fn_done = false;
    g_using_call_site = false;
    g_single_slot = false;
    g_last_install_errno = 0;
    g_enospc_retry_count = 0;
    g_logged_single_slot_hits = 0;
    g_last_init_try_ms = 0;
    g_last_scan_try_ms = 0;
    g_last_stats_log_ms = 0;
    g_logged_entry_hits = 0;
    g_logged_ret_hits = 0;
    g_logged_probe_hits = 0;
    g_logged_lookup_hits = 0;
    g_logged_raw_hits = 0;
    g_logged_ret_dropped = 0;
    g_ret_switch_ms = 0;
    g_probe_ret_install_ms = 0;
    g_last_entry_hit_ms = 0;
    g_prev_total_entry = 0;
    g_dyn_lr_pc = 0;
    g_dyn_lr_candidates.clear();
    g_dyn_lr_idx = 0;
    g_vec_pc = 0;
    g_vec_hits = 0;
    g_vec_from_x1 = 0;
    g_vec_from_sp = 0;
    g_vec_dropped = 0;
    g_logged_vec_hits = 0;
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
    if (config.breakpoint_sigtrap)
    {
        if (pid <= 0 || libUE4 == 0)
            return;
        if (g_active_mode != 0 && g_active_mode != 4)
            Reset();
        g_active_mode = 4;
        g_was_wanted = true;
        g_pid = pid;
        g_base = libUE4;
        if (g_start_ms == 0)
            g_start_ms = NowMs();
        TickSigTrap(pid, libUE4);
        return;
    }
    if (g_sigtrap.worker.joinable())
        StopSigTrap();
    const int wantMode =
        config.breakpoint_vec ? 3
                              : (config.breakpoint_decrypt_v2 ? 2
                                                              : (config.breakpoint_decrypt ? 1 : 0));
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
        size_t queued = 0;
        {
            std::lock_guard<std::mutex> lock(g_pending_mu);
            for (const auto &kv : g_pending_by_tid)
                queued += kv.second.size();
        }
        const SampleStats gs = GlobalSampleContext().GetStats();
        EMU_LOGI("%s: progress phase=%s tid=%d(%s) rot=%zu/%zu elapsed=%llums "
                 "entry=%llu ret=%llu probe=%llu probe_ret=%llu stored=%llu dropped=%llu "
                 "hits=%llu miss=%llu fb=%llu hold=%llu enc_skip=%llu queued=%zu err=%s",
                 LogTag(), g_phase, g_bp_tid, g_bp_tid_name,
                 g_thread_candidates.empty() ? 0 : g_thread_idx + 1,
                 g_thread_candidates.size(),
                 static_cast<unsigned long long>(now - g_start_ms),
                 static_cast<unsigned long long>(g_entry_hits),
                 static_cast<unsigned long long>(g_ret_hits),
                 static_cast<unsigned long long>(g_probe_hits),
                 static_cast<unsigned long long>(g_probe_ret_hits),
                 static_cast<unsigned long long>(gs.stored),
                 static_cast<unsigned long long>(gs.dropped),
                 static_cast<unsigned long long>(gs.table_hits),
                 static_cast<unsigned long long>(gs.table_misses),
                 static_cast<unsigned long long>(gs.fallback_hits),
                 static_cast<unsigned long long>(gs.hold_hits),
                 static_cast<unsigned long long>(gs.encrypted_skips),
                 queued,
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
    else if (!g_installed)
    {
        if (g_target_pc == 0)
        {
            if (now - g_last_scan_try_ms < 5000)
                return;
            g_last_scan_try_ms = now;
            uint64_t entry = 0;
            std::vector<uint64_t> rets;
            if (!ResolveCurrentDecryptFunction(entry, rets))
                return;
            g_entry_pc = entry;
            g_ret_candidates = std::move(rets);
            g_ret_candidate_idx = 0;
            g_target_pc = g_ret_candidates[0];
            g_probe_pc = ResolveHotProbeAddress();
            g_scanned = true;
            BuildThreadCandidates(pid);
            EMU_LOGI("%s: current libUE4 decryptFn resolved, entry=0x%llX ret=0x%llX probe=0x%llX threads=%zu",
                     LogTag(),
                     static_cast<unsigned long long>(g_entry_pc),
                     static_cast<unsigned long long>(g_target_pc),
                     static_cast<unsigned long long>(g_probe_pc),
                     g_thread_candidates.size());
        }
        if (g_thread_candidates.empty())
            BuildThreadCandidates(pid);
        if (g_install_fail_ms != 0 && now >= g_install_fail_ms &&
            (now - g_install_fail_ms) < g_install_cooldown_ms)
        {
            return;
        }
        std::snprintf(g_phase, sizeof(g_phase), "安装断点");
        const size_t curIdx = g_thread_idx % g_thread_candidates.size();
        const ThreadCandidate tc = g_thread_candidates[curIdx];
        if (!InstallBreakpointsForTid(tc.tid, tc.name.c_str()))
        {
            const uint64_t failNow = NowMs();
            g_install_fail_ms = failNow;
            if (g_last_install_errno == ENOSPC)
            {
                g_enospc_tids[tc.tid] = failNow;
                g_enospc_retry_count = 0;
                BuildThreadCandidates(pid);
                if (!g_thread_candidates.empty())
                {
                    g_thread_idx %= g_thread_candidates.size();
                    g_install_cooldown_ms = 50;
                    const ThreadCandidate &nx = g_thread_candidates[g_thread_idx];
                    EMU_LOGW("%s: entry ENOSPC on tid=%d(%s), skipping for 120s and rotating to tid=%d(%s)",
                             LogTag(), tc.tid, tc.name.c_str(), nx.tid, nx.name.c_str());
                }
                else
                {
                    g_install_cooldown_ms = 2000;
                }
            }
            else if (g_thread_candidates.size() > 1)
            {
                g_enospc_retry_count = 0;
                const size_t nextIdx = (curIdx + 1) % g_thread_candidates.size();
                if (nextIdx == 0)
                {
                    BuildThreadCandidates(pid);
                    g_thread_idx = 0;
                    g_install_cooldown_ms = 3000;
                }
                else
                {
                    g_thread_idx = nextIdx;
                    g_install_cooldown_ms = 250;
                }
                const ThreadCandidate &nx =
                    g_thread_candidates[g_thread_idx % g_thread_candidates.size()];
                EMU_LOGW("%s: install failed on tid=%d(%s) errno=%d(%s), rotating to tid=%d(%s)",
                         LogTag(), tc.tid, tc.name.c_str(),
                         g_last_install_errno, std::strerror(g_last_install_errno),
                         nx.tid, nx.name.c_str());
            }
            else
            {
                g_enospc_retry_count = 0;
                g_install_cooldown_ms = 2000;
            }
            return;
        }
    }

    uint64_t total_entry = 0, pending_entry = 0;
    uint64_t total_ret = 0, pending_ret = 0;
    uint64_t total_probe = 0, pending_probe = 0;
    uint64_t total_probe_ret = 0, pending_probe_ret = 0;
    auto poll = [&](uint64_t handle, uint64_t expected_pc,
                    uint64_t &total_out, uint64_t &pending_out)
    {
        if (handle == 0)
            return;
        for (int round = 0; round < 64; ++round)
        {
            uint64_t total = 0, pending = 0;
            if (!driver->twt_bp_get_hit_count(handle, &total, &pending))
            {
                char msg[160]{};
                std::snprintf(msg, sizeof(msg), "twt_bp_get_hit_count 失败 errno=%d", errno);
                SetError(msg);
                return;
            }
            total_out = total;
            pending_out = pending;
            if (pending == 0)
                return;
            twt_bp_hit_item items[16]{};
            const size_t want = static_cast<size_t>(std::min<uint64_t>(pending, 16));
            const size_t n = driver->twt_bp_get_hit_items(handle, items, want);
            if (n == 0)
                return;
            for (size_t i = 0; i < n; ++i)
                ProcessHit(items[i], expected_pc);
            if (n < 16)
                return;
        }
    };

    poll(g_handle_entry, g_entry_pc, total_entry, pending_entry);
    poll(g_handle_ret, g_target_pc, total_ret, pending_ret);
    poll(g_handle_probe, g_probe_pc, total_probe, pending_probe);
    poll(g_handle_probe_ret, g_probe_ret_pc, total_probe_ret, pending_probe_ret);

    g_entry_hits = total_entry;
    g_probe_ret_hits = total_probe_ret;
    g_ret_hits = IsMode2() ? (total_ret + total_probe_ret) : total_ret;
    g_probe_hits = total_probe;
    g_total_hits = total_entry + g_ret_hits;
    g_pending = pending_entry + pending_ret + pending_probe_ret;

    if (wantMode == 3 && g_vec_handle != 0 && driver != nullptr)
    {
        // v48：明文向量断点的命中队列单独轮询，复用 entry/total 统计位供界面与心跳显示。
        // v61：主句柄（GameThread）+ 额外线程句柄（RenderThread / TaskGraphNP）统一汇总。
        uint64_t total_vec = 0, pending_vec = 0;
        auto pollVecHandle = [&](uint64_t handle) {
            for (int round = 0; round < 64; ++round)
            {
                uint64_t total = 0, pending = 0;
                if (!driver->twt_bp_get_hit_count(handle, &total, &pending))
                {
                    char msg[160]{};
                    std::snprintf(msg, sizeof(msg), "vecbp: twt_bp_get_hit_count 失败 errno=%d", errno);
                    SetError(msg);
                    break;
                }
                total_vec += total;
                pending_vec += pending;
                if (pending == 0)
                    break;
                twt_bp_hit_item items[16]{};
                const size_t want = static_cast<size_t>(std::min<uint64_t>(pending, 16));
                const size_t n = driver->twt_bp_get_hit_items(handle, items, want);
                if (n == 0)
                    break;
                for (size_t i = 0; i < n; ++i)
                    ProcessVecHit(items[i], g_vec_pc);
                if (n < 16)
                    break;
            }
        };
        pollVecHandle(g_vec_handle);
        for (const VecExtraHandle &e : g_vec_extras)
            pollVecHandle(e.handle);
        total_entry = total_vec;
        pending_entry = pending_vec;
        g_entry_hits = total_vec;
        g_ret_hits = 0;
        g_probe_hits = 0;
        g_probe_ret_hits = 0;
        g_total_hits = total_vec;
        g_pending = pending_vec;
    }

    const uint64_t curNow = NowMs();
    if (total_entry > g_prev_total_entry)
    {
        g_prev_total_entry = total_entry;
        g_last_entry_hit_ms = curNow;
    }

    // Mode 2 动态 LR 返回点：收到任意 entry 命中后，用 regs[30] 装入第 3 槽（退役 probe 释放或空闲槽）。
    if (g_installed && !g_using_call_site && IsMode2() &&
        total_entry > 0 && !g_dyn_lr_candidates.empty())
    {
        if (g_handle_probe_ret == 0 && total_ret == 0)
        {
            if (g_handle_probe != 0)
            {
                driver->twt_bp_uninst(g_handle_probe);
                g_handle_probe = 0;
                g_probe_pc = 0;
                g_probe_retired = true;
                EMU_LOGI("%s: retired hot probe on tid=%d(%s) to free slot for dynamic LR",
                         LogTag(), g_bp_tid, g_bp_tid_name);
            }
            const uint64_t lrAddr = g_dyn_lr_candidates[g_dyn_lr_idx % g_dyn_lr_candidates.size()];
            errno = 0;
            const uint64_t hpr = driver->twt_bp_inst(
                g_bp_tid, lrAddr, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
                TWT_BP_FLAG_RECORD);
            const int lrErr = errno;
            if (hpr != 0)
            {
                g_handle_probe_ret = hpr;
                g_probe_ret_pc = lrAddr;
                g_probe_ret_install_ms = curNow;
                {
                    std::lock_guard<std::mutex> lock(g_pending_mu);
                    for (auto itm = g_pending_by_tid.begin(); itm != g_pending_by_tid.end();)
                    {
                        auto &q = itm->second;
                        q.erase(std::remove_if(q.begin(), q.end(), [&](const PendingEntry &e) {
                            return e.lr != lrAddr;
                        }), q.end());
                        if (q.empty())
                            itm = g_pending_by_tid.erase(itm);
                        else
                            ++itm;
                    }
                }
                EMU_LOGW("%s: entry=%llu -> installed dynamic LR ret=0x%llX (off=0x%llX, h=0x%llX)",
                         LogTag(),
                         static_cast<unsigned long long>(total_entry),
                         static_cast<unsigned long long>(lrAddr),
                         static_cast<unsigned long long>(g_base != 0 && lrAddr >= g_base ? (lrAddr - g_base) : 0),
                         static_cast<unsigned long long>(g_handle_probe_ret));
            }
            else
            {
                g_probe_ret_pc = 0;
                EMU_LOGW("%s: dynamic LR install failed addr=0x%llX errno=%d(%s); fallback to RET candidate slot",
                         LogTag(),
                         static_cast<unsigned long long>(lrAddr),
                         lrErr, std::strerror(lrErr));
            }
        }
        else if (g_handle_probe_ret != 0 && total_probe_ret == 0 && total_ret == 0 &&
                 g_dyn_lr_candidates.size() > 1 &&
                 curNow > g_probe_ret_install_ms && curNow - g_probe_ret_install_ms >= 2000)
        {
            const uint64_t oldLr = g_probe_ret_pc;
            g_dyn_lr_idx = (g_dyn_lr_idx + 1) % g_dyn_lr_candidates.size();
            const uint64_t nextLr = g_dyn_lr_candidates[g_dyn_lr_idx];
            if (nextLr != oldLr)
            {
                driver->twt_bp_uninst(g_handle_probe_ret);
                g_handle_probe_ret = 0;
                g_probe_ret_pc = 0;
                errno = 0;
                const uint64_t hpr = driver->twt_bp_inst(
                    g_bp_tid, nextLr, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
                    TWT_BP_FLAG_RECORD);
                const int lrErr = errno;
                if (hpr != 0)
                {
                    g_handle_probe_ret = hpr;
                    g_probe_ret_pc = nextLr;
                    g_probe_ret_install_ms = curNow;
                    EMU_LOGW("%s: dynamic LR 0x%llX ret=0 after 2000ms -> switched to LR #%zu 0x%llX(h=0x%llX)",
                             LogTag(),
                             static_cast<unsigned long long>(oldLr),
                             g_dyn_lr_idx + 1,
                             static_cast<unsigned long long>(nextLr),
                             static_cast<unsigned long long>(hpr));
                }
                else
                {
                    EMU_LOGW("%s: dynamic LR switch to 0x%llX failed errno=%d(%s)",
                             LogTag(),
                             static_cast<unsigned long long>(nextLr),
                             lrErr, std::strerror(lrErr));
                }
            }
        }
    }

    const bool rotateNoHits = IsMode2()
        ? (total_entry == 0 && total_ret == 0 && total_probe_ret == 0 && (total_probe == 0 || g_recheck_fn_done))
        : (wantMode == 3
               ? (g_vec_hits == 0 && total_entry == 0 && total_ret == 0 && total_probe == 0)
               : (total_entry == 0 && total_ret == 0 && total_probe == 0));
    const bool rotateIdleExhausted = IsMode2() && !g_using_call_site &&
        total_entry > 0 && total_ret == 0 && total_probe_ret == 0 &&
        g_ret_candidate_idx + 1 >= g_ret_candidates.size() &&
        g_last_entry_hit_ms != 0 && curNow > g_last_entry_hit_ms &&
        curNow - g_last_entry_hit_ms >= 15000;

    if (g_handle_probe != 0 && ((total_entry > 0 && (total_ret > 0 || total_probe_ret > 0)) ||
                                (g_probe_ret_pc != 0 && total_probe > 0 && total_probe_ret > 0)))
    {
        driver->twt_bp_uninst(g_handle_probe);
        g_handle_probe = 0;
        g_probe_pc = 0;
        if (!IsMode2() && g_handle_probe_ret != 0)
        {
            driver->twt_bp_uninst(g_handle_probe_ret);
            g_handle_probe_ret = 0;
        }
        g_probe_retired = true;
        EMU_LOGI("%s: entry/ret hits confirmed (%llu/%llu), call-site (%llu/%llu); retired hot probe",
                 LogTag(),
                 static_cast<unsigned long long>(total_entry),
                 static_cast<unsigned long long>(g_ret_hits),
                 static_cast<unsigned long long>(total_probe),
                 static_cast<unsigned long long>(total_probe_ret));
    }
    else if (g_installed && wantMode != 3 && ((rotateNoHits &&
             g_install_ms != 0 && curNow > g_install_ms &&
             curNow - g_install_ms >= (IsMode2() ? 4000 : 8000)) || rotateIdleExhausted))
    {
        if (g_thread_candidates.size() <= 1)
            BuildThreadCandidates(pid);

        if (g_thread_candidates.size() > 1)
        {
            const int32_t oldTid = g_bp_tid;
            const std::string oldName = g_bp_tid_name;
            const uint64_t waitMs = rotateIdleExhausted
                ? (curNow - g_last_entry_hit_ms)
                : (curNow - g_install_ms);
            const size_t nextIdx = (g_thread_idx + 1) % g_thread_candidates.size();
            if (nextIdx == 0)
                BuildThreadCandidates(pid);
            g_thread_idx = nextIdx % g_thread_candidates.size();
            const ThreadCandidate nextTc = g_thread_candidates[g_thread_idx];

            EMU_LOGW("%s: %s on tid=%d(%s) after %llums (entry=%llu ret=%llu probe_ret=%llu probe=%llu), rotating to tid=%d(%s)",
                     LogTag(),
                     rotateIdleExhausted ? "RET exhausted & idle" : "0 entry/ret hits",
                     oldTid, oldName.c_str(),
                     static_cast<unsigned long long>(waitMs),
                     static_cast<unsigned long long>(total_entry),
                     static_cast<unsigned long long>(total_ret),
                     static_cast<unsigned long long>(total_probe_ret),
                     static_cast<unsigned long long>(total_probe),
                     nextTc.tid, nextTc.name.c_str());
            std::snprintf(g_phase, sizeof(g_phase), "轮换释放");
            UninstallBreakpoints();
            g_recheck_fn_done = false;
            g_enospc_retry_count = 0;
            // 非阻塞释放窗口：先卸载旧槽并返回，50ms 后在下一轮 Tick 安装新线程，
            // 避免同毫秒紧接 twt_bp_inst 触发内核 ENOSPC 跳过核心线程。
            g_install_fail_ms = curNow;
            g_install_cooldown_ms = (nextIdx == 0) ? 500 : 50;
            return;
        }

        static uint64_t lastWarnMs = 0;
        if (curNow - lastWarnMs >= 8000)
        {
            lastWarnMs = curNow;
            EMU_LOGW("%s: 0 hits on tid=%d(%s) after %llums, no extra thread candidates",
                     LogTag(), g_bp_tid, g_bp_tid_name,
                     static_cast<unsigned long long>(curNow - g_install_ms));
        }
        std::snprintf(g_phase, sizeof(g_phase), "等待命中");
    }
    else if (g_installed && total_probe > 0 && total_entry == 0 &&
             !g_recheck_fn_done && curNow > g_install_ms && curNow - g_install_ms >= 2500)
    {
        g_recheck_fn_done = true;
        uint64_t entry = 0;
        std::vector<uint64_t> rets;
        if (ResolveCurrentDecryptFunction(entry, rets) && entry != g_entry_pc)
        {
            EMU_LOGW("%s: hot probe hit=%llu while decryptFn slot updated 0x%llX -> 0x%llX; reinstalling",
                     LogTag(),
                     static_cast<unsigned long long>(total_probe),
                     static_cast<unsigned long long>(g_entry_pc),
                     static_cast<unsigned long long>(entry));
            g_entry_pc = entry;
            g_ret_candidates = std::move(rets);
            g_ret_candidate_idx = 0;
            g_target_pc = g_ret_candidates[0];
            if (!InstallBreakpointsForTid(g_bp_tid, g_bp_tid_name))
            {
                g_install_fail_ms = NowMs();
                g_install_cooldown_ms = 100;
            }
            return;
        }
        EMU_LOGW("%s: hot probe hit=%llu on 0x%llX while entry_hits=0 on decryptFn=0x%llX",
                 LogTag(),
                 static_cast<unsigned long long>(total_probe),
                 static_cast<unsigned long long>(g_probe_pc),
                 static_cast<unsigned long long>(g_entry_pc));
    }
    else if (g_installed && !g_using_call_site && g_handle_ret != 0 &&
             total_entry > 0 && total_ret == 0 &&
             curNow > g_ret_switch_ms && curNow - g_ret_switch_ms >= 1500 &&
             g_ret_candidate_idx + 1 < g_ret_candidates.size())
    {
        const size_t prevIdx = g_ret_candidate_idx;
        const uint64_t prevTarget = g_target_pc;
        ++g_ret_candidate_idx;
        // 若动态 LR 槽已占用某个地址，静态槽尽量跳过相同地址
        while (g_probe_ret_pc != 0 &&
               g_ret_candidates[g_ret_candidate_idx] == g_probe_ret_pc &&
               g_ret_candidate_idx + 1 < g_ret_candidates.size())
        {
            ++g_ret_candidate_idx;
        }
        g_target_pc = g_ret_candidates[g_ret_candidate_idx];
        errno = 0;
        if (!driver->twt_bp_uninst(g_handle_ret))
        {
            const int uerr = errno;
            EMU_LOGW("%s: twt_bp_uninst(ret=0x%llX) failed errno=%d(%s)",
                     LogTag(),
                     static_cast<unsigned long long>(g_handle_ret),
                     uerr, std::strerror(uerr));
        }
        {
            std::lock_guard<std::mutex> lock(g_pending_mu);
            for (auto itm = g_pending_by_tid.begin(); itm != g_pending_by_tid.end();)
            {
                auto &q = itm->second;
                if (g_probe_ret_pc == 0)
                {
                    itm = g_pending_by_tid.erase(itm);
                }
                else
                {
                    q.erase(std::remove_if(q.begin(), q.end(), [&](const PendingEntry &e) {
                        return e.lr != g_probe_ret_pc;
                    }), q.end());
                    if (q.empty())
                        itm = g_pending_by_tid.erase(itm);
                    else
                        ++itm;
                }
            }
        }
        errno = 0;
        g_handle_ret = driver->twt_bp_inst(
            g_bp_tid, g_target_pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
            TWT_BP_FLAG_RECORD);
        const int rerr = errno;
        g_ret_switch_ms = curNow;
        if (g_handle_ret == 0)
        {
            g_single_slot = true;
            g_handle = g_handle_entry;
            EMU_LOGW("%s: RET try #%zu (0x%llX) total=%llu entry=%llu ret=%llu probe_ret=%llu; switching #%zu -> 0x%llX failed errno=%d(%s), keeping single-slot entry",
                     LogTag(),
                     prevIdx,
                     static_cast<unsigned long long>(prevTarget),
                     static_cast<unsigned long long>(total_entry + total_ret),
                     static_cast<unsigned long long>(total_entry),
                     static_cast<unsigned long long>(total_ret),
                     static_cast<unsigned long long>(total_probe_ret),
                     g_ret_candidate_idx,
                     static_cast<unsigned long long>(g_target_pc),
                     rerr, std::strerror(rerr));
        }
        else
        {
            g_handle = g_handle_ret;
            EMU_LOGW("%s: RET try #%zu (0x%llX) total=%llu entry=%llu ret=%llu probe_ret=%llu -> switching #%zu -> 0x%llX(h=0x%llX)",
                     LogTag(),
                     prevIdx,
                     static_cast<unsigned long long>(prevTarget),
                     static_cast<unsigned long long>(total_entry + total_ret),
                     static_cast<unsigned long long>(total_entry),
                     static_cast<unsigned long long>(total_ret),
                     static_cast<unsigned long long>(total_probe_ret),
                     g_ret_candidate_idx,
                     static_cast<unsigned long long>(g_target_pc),
                     static_cast<unsigned long long>(g_handle_ret));
        }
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
    if ((!config.breakpoint_decrypt && !config.breakpoint_decrypt_v2 && !config.breakpoint_vec) || key == 0)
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
