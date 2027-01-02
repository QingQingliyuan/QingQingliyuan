// v104: 断点解密3（decrypt_method=6，TwT 硬件断点 · 明文向量）采集运行时。
//
// 分层：
//   bp_coord_table.cpp  坐标表（槽写入 / 多键查询）
//   bp_sample.cpp       采样（解码、明文回退、跳变抑制、Last-Good Hold）
//   breakpoint_decrypt.cpp（本文件）TwT 硬件断点的安装/卸载、线程选择与轮换、命中采集、
//                       每帧 Tick、状态快照。驱动层保留原 TwT BP_* ABI：
//   libUE4+0x10451E40（b decryptFn，x20=组件，Q0=明文向量）+ TwT 硬件执行断点
//   (BP_INST, RECORD) -> 命中即采 x20/Q0 -> 写坐标表 4 份键 -> 采样层查询。
//
// 历史：v40 断点解密1（call-site）、v41 断点解密2（decryptFn 入口/RET/热探针）、v48/v61/v65/v99
// 断点解密3；v104 删除 1/2 的不可达代码并拆分单元（旧 ini 的 decrypt_method=4/5 在加载时迁到 6）。

#include "decrypt/breakpoint_decrypt.h"
#include "decrypt/bp_internal.h"

#ifdef __ANDROID__
#include "config.h"
#include "driver/driver.h"
#include "emu/emu_log.h"
#include <dirent.h>
#endif

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace QingQingliyuanBreakpointDecrypt
{
using namespace bp_detail;

namespace
{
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

// 自适应额外断点参数：主断点固定在 GameThread，仅在主线程连续 N 秒零命中时才安装额外线程，
// 安装后连续 M 秒零命中或主线程恢复命中即卸载，避免对局内长期占用多个 BRP 槽位。
// 主线程零命中多久才挂额外线程：要略大于采样层的停摆 Hold 窗口（1.5s），否则每次主线程
// 短暂停摆都会先丢 1 段覆盖再补挂；2s 让覆盖缺口不超过 0.5s。
constexpr uint64_t kExtraArmIdleMs = 2000ULL;
constexpr uint64_t kExtraDisarmIdleMs = 5000ULL;
constexpr uint64_t kExtraRearmCooldownMs = 15000ULL;
constexpr uint64_t kAdaptiveLogIntervalMs = 5000ULL;

uint64_t g_primary_last_total = 0;
uint64_t g_primary_last_hit_ms = 0;
uint64_t g_extras_last_total = 0;
uint64_t g_extras_last_hit_ms = 0;
uint64_t g_extras_cooldown_until_ms = 0;
uint64_t g_last_adaptive_log_ms = 0;

size_t MaxHitsPerHandlePerFrame() noexcept
{
#ifdef __ANDROID__
    static const size_t kLimit = []() -> size_t {
        constexpr size_t kDefault = 1024; // 沿用现状：64 轮 * 16 条
        const char *env = std::getenv("QQLY_BP_MAX_HITS_PER_FRAME");
        if (env == nullptr || env[0] == '\0')
            return kDefault;
        char *end = nullptr;
        const unsigned long val = std::strtoul(env, &end, 10);
        if (end == env || val == 0)
            return kDefault;
        return std::clamp<size_t>(static_cast<size_t>(val), 16, 4096);
    }();
    return kLimit;
#else
    return 1024;
#endif
}

const char *LogTag() noexcept
{
    return "vecbp";
}

void SetError(const char *msg)
{
    std::snprintf(g_last_error, sizeof(g_last_error), "%s", msg ? msg : "-");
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

// v104: 把驱动读取注入采样层的回退钩子（静态初始化，先于 main）。
bool ReadTargetShim(uint64_t addr, void *buf, size_t len, void *) noexcept
{
    return ReadTarget(addr, buf, len);
}
struct FallbackReaderInit
{
    FallbackReaderInit() { g_fallback_read_fn = &ReadTargetShim; }
} g_fallback_reader_init;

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

void UninstallExtraBreakpoints(const char *reason = nullptr, uint64_t nowMs = 0)
{
    const size_t count = g_vec_extras.size();
    if (driver != nullptr)
    {
        for (const VecExtraHandle &e : g_vec_extras)
        {
            if (e.handle == 0)
                continue;
            errno = 0;
            if (!driver->twt_bp_uninst(e.handle))
            {
                const int err = errno;
                EMU_LOGW("%s: extra twt_bp_uninst(0x%llX) tid=%d(%s) failed errno=%d(%s)",
                         LogTag(),
                         static_cast<unsigned long long>(e.handle),
                         e.tid, e.name, err, std::strerror(err));
            }
        }
    }
    g_vec_extras.clear();
    g_extras_last_total = 0;
    g_extras_last_hit_ms = 0;
    if (reason != nullptr && count > 0 &&
        (nowMs == 0 || g_last_adaptive_log_ms == 0 ||
         (nowMs >= g_last_adaptive_log_ms && nowMs - g_last_adaptive_log_ms >= kAdaptiveLogIntervalMs)))
    {
        if (nowMs != 0)
            g_last_adaptive_log_ms = nowMs;
        EMU_LOGI("%s: adaptive extra breakpoints disarmed (%zu -> 0, reason=%s)",
                 LogTag(), count, reason);
    }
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
    }
    UninstallExtraBreakpoints();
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
    g_primary_last_total = 0;
    g_primary_last_hit_ms = g_install_ms;
    g_extras_last_total = 0;
    g_extras_last_hit_ms = 0;
    g_extras_cooldown_until_ms = 0;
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

    const uint32_t tag = idxReadable ? static_cast<uint32_t>(handlerIdx) : 0U;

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
            // v104: 统一走坐标表单元的 StoreSlotLocked（调用方已持有 table_mu）。
            if (StoreSlotLocked(*impl, normKey, tag, q0v, ts, comp,
                                  static_cast<uint32_t>(storeOffsets[i])))
            {
                storedAny = true;
            }
        }
    }
    if (!storedAny)
        ++g_vec_dropped;
}

#else
void UninstallBreakpoints() {}
#endif

} // namespace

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
    ClearEncryptedComponents();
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
    g_primary_last_total = 0;
    g_primary_last_hit_ms = 0;
    g_extras_last_total = 0;
    g_extras_last_hit_ms = 0;
    g_extras_cooldown_until_ms = 0;
    g_last_adaptive_log_ms = 0;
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
        const size_t maxPerFrame = MaxHitsPerHandlePerFrame();
        auto pollVecHandle = [&](uint64_t handle) -> uint64_t {
            uint64_t total = 0, pending = 0;
            size_t processedThisHandle = 0;
            twt_bp_hit_item items[16];
            while (processedThisHandle < maxPerFrame)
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
                const size_t remaining = maxPerFrame - processedThisHandle;
                const size_t want = static_cast<size_t>(
                    std::min<uint64_t>(pending, std::min<uint64_t>(16ULL, static_cast<uint64_t>(remaining))));
                const size_t n = driver->twt_bp_get_hit_items(handle, items, want);
                if (n == 0)
                    break;
                for (size_t i = 0; i < n; ++i)
                    ProcessVecHit(items[i], g_vec_pc);
                g_vec_processed += n;
                processedThisHandle += n;
                if (n < want)
                    break;
            }
            total_vec += total;
            pending_vec += pending;
            return total;
        };
        const uint64_t primaryTotal = pollVecHandle(g_vec_handle);
        uint64_t extrasTotal = 0;
        for (const VecExtraHandle &e : g_vec_extras)
        {
            if (e.handle != 0)
                extrasTotal += pollVecHandle(e.handle);
        }
        g_vec_lost = total_vec > g_vec_processed ? total_vec - g_vec_processed : 0;
        g_entry_hits = total_vec;
        g_total_hits = total_vec;
        g_pending = pending_vec;

        // 自适应额外断点调度：主线程有命中时只保留 1 个断点；主线程连续 N 秒零命中才安装额外线程，
        // 额外线程连续 M 秒零命中即卸载并进入冷却。
        const uint64_t pollNow = NowMs();
        const bool primaryGotHits = (primaryTotal > g_primary_last_total);
        if (primaryGotHits)
        {
            g_primary_last_total = primaryTotal;
            g_primary_last_hit_ms = pollNow;
        }
        if (!g_vec_extras.empty())
        {
            if (extrasTotal > g_extras_last_total)
            {
                g_extras_last_total = extrasTotal;
                g_extras_last_hit_ms = pollNow;
            }
            if (primaryGotHits)
            {
                UninstallExtraBreakpoints("primary-active", pollNow);
            }
            else if (g_extras_last_hit_ms != 0 &&
                     pollNow >= g_extras_last_hit_ms &&
                     (pollNow - g_extras_last_hit_ms) >= kExtraDisarmIdleMs)
            {
                g_extras_cooldown_until_ms = pollNow + kExtraRearmCooldownMs;
                UninstallExtraBreakpoints("extra-idle-timeout", pollNow);
            }
        }
        else if (g_primary_last_hit_ms != 0 &&
                 pollNow >= g_primary_last_hit_ms &&
                 (pollNow - g_primary_last_hit_ms) >= kExtraArmIdleMs &&
                 pollNow >= g_extras_cooldown_until_ms)
        {
            InstallVecExtraBreakpoints(g_bp_tid, g_vec_pc);
            g_extras_last_total = 0;
            g_extras_last_hit_ms = pollNow;
            if (g_last_adaptive_log_ms == 0 ||
                (pollNow >= g_last_adaptive_log_ms &&
                 (pollNow - g_last_adaptive_log_ms) >= kAdaptiveLogIntervalMs))
            {
                g_last_adaptive_log_ms = pollNow;
                EMU_LOGI("%s: adaptive extra breakpoints armed (primary_idle=%llums extras=%zu)",
                         LogTag(),
                         static_cast<unsigned long long>(pollNow - g_primary_last_hit_ms),
                         g_vec_extras.size());
            }
            if (g_vec_extras.empty())
                g_extras_cooldown_until_ms = pollNow + kExtraRearmCooldownMs;
        }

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
