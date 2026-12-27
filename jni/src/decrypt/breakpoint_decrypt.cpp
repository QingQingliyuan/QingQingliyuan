// v40: 断点解密（decrypt_method=4）运行时。
// 流程：解析 libUE4 +0x200beb60 运行时解密函数 + 热函数自检探针(+0x102D20AC) ->
//       TwT 硬件执行断点(BP_INST, RECORD) + 线程自适应(tgid -> GameThread/RenderThread) ->
//       entry x0(FEncHandler*) & RET Q0 采样 -> 坐标哈希表。

#include "decrypt/breakpoint_decrypt.h"

#include "config.h"
#include "driver/driver.h"
#include "emu/emu_log.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <errno.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace QingQingliyuanBreakpointDecrypt
{
namespace
{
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

struct Slot
{
    bool used = false;
    uint64_t key = 0;
    uint32_t tag = 0;
    float a[3] = {0.0f, 0.0f, 0.0f};
    float b[3] = {0.0f, 0.0f, 0.0f};
    uint64_t seq = 0;
};

std::mutex g_table_mu;
Slot g_slots[kHashSlots];
uint64_t g_seq = 0;

int32_t g_pid = 0;
uint64_t g_base = 0;
bool g_was_wanted = false;
bool g_inited = false;
bool g_installed = false;
bool g_scanned = false;
int g_num_brps = -1;
int g_num_wrps = -1;

uint64_t g_handle = 0;
uint64_t g_handle_entry = 0;
uint64_t g_handle_ret = 0;
uint64_t g_handle_probe = 0;
uint64_t g_handle_probe_ret = 0;

uint64_t g_entry_pc = 0;
uint64_t g_target_pc = 0;
uint64_t g_probe_pc = 0;
uint64_t g_probe_ret_pc = 0;
std::vector<uint64_t> g_ret_candidates;
size_t g_ret_candidate_idx = 0;

int32_t g_bp_tid = 0;
char g_bp_tid_name[32] = "-";
std::vector<ThreadCandidate> g_thread_candidates;
size_t g_thread_idx = 0;
uint64_t g_install_ms = 0;
uint64_t g_start_ms = 0;
uint64_t g_install_fail_ms = 0;
uint64_t g_probe_ret_hits = 0;
char g_phase[48] = "待机";
bool g_probe_retired = false;
bool g_recheck_fn_done = false;

uint64_t g_total_hits = 0;
uint64_t g_entry_hits = 0;
uint64_t g_ret_hits = 0;
uint64_t g_probe_hits = 0;
uint64_t g_pending = 0;
uint64_t g_stored = 0;
uint64_t g_dropped = 0;
uint64_t g_last_init_try_ms = 0;
uint64_t g_last_scan_try_ms = 0;
uint64_t g_last_error_log_ms = 0;
uint64_t g_last_stats_log_ms = 0;
int g_logged_entry_hits = 0;
int g_logged_ret_hits = 0;
int g_logged_probe_hits = 0;
int g_logged_lookup_hits = 0;
int g_logged_raw_hits = 0;
int g_logged_probe_ret_hits = 0;
char g_last_error[160] = "-";

std::mutex g_pending_mu;
std::unordered_map<uint64_t, std::deque<uint64_t>> g_pending_by_tid;

uint64_t NowMs()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

void SetError(const char *msg)
{
    std::snprintf(g_last_error, sizeof(g_last_error), "%s", msg ? msg : "-");
}

bool ReadTarget(uint64_t addr, void *buf, size_t len)
{
    if (!driver || g_pid <= 0 || addr == 0 || buf == nullptr || len == 0)
        return false;
    return driver->read_process(static_cast<pid_t>(g_pid), static_cast<uintptr_t>(addr), buf, len);
}

bool AllFiniteNonZero(const float v[3])
{
    if (!std::isfinite(v[0]) || !std::isfinite(v[1]) || !std::isfinite(v[2]))
        return false;
    return v[0] != 0.0f || v[1] != 0.0f || v[2] != 0.0f;
}

bool IsValidWorldCoord(const float v[3])
{
    if (!AllFiniteNonZero(v))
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
    constexpr float kMaxWorldCoordCm = 100000.0f;
    return std::fabs(v[0]) <= kMaxWorldCoordCm &&
           std::fabs(v[1]) <= kMaxWorldCoordCm &&
           std::fabs(v[2]) <= kMaxWorldCoordCm;
}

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
    // After ')': state(3) ppid(4) pgrp(5) session(6) tty(7) tpgid(8) flags(9)
    // minflt(10) cminflt(11) majflt(12) cmajflt(13) utime(14) stime(15)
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
    leader.priority = 0;
    leader.cpu_ticks = ReadThreadCpuTicks(pid, pid);
    g_thread_candidates.push_back(leader);

    char taskDir[64]{};
    std::snprintf(taskDir, sizeof(taskDir), "/proc/%d/task", pid);
    DIR *dir = ::opendir(taskDir);
    if (!dir)
        return;

    std::vector<ThreadCandidate> extras;
    while (dirent *entry = ::readdir(dir))
    {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        const int32_t tid = static_cast<int32_t>(std::strtol(entry->d_name, nullptr, 10));
        if (tid <= 0 || tid == pid)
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
            while (n > 0 && (name[std::strlen(name) - 1] == '\n' ||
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

    std::sort(extras.begin(), extras.end(), [](const ThreadCandidate &a, const ThreadCandidate &b) {
        if (a.priority != b.priority)
            return a.priority < b.priority;
        return a.cpu_ticks > b.cpu_ticks;
    });

    // 保留高优 UE4 线程 + 最活跃线程，避免无谓轮询休眠线程
    constexpr size_t kMaxExtra = 6;
    for (size_t i = 0; i < extras.size() && i < kMaxExtra; ++i)
        g_thread_candidates.push_back(std::move(extras[i]));
}

uint64_t ResolveHotProbeAddress()
{
    g_probe_ret_pc = 0;
    uint32_t insns[4]{};
    // 首选直接调用 decryptFn 的调用点（blr x8 + 返回地址），可同时取 x0 与 Q0。
    const uint64_t callAddr = (g_base + kCallSiteBlr) & kPtrMask;
    if (ReadTarget(callAddr, insns, sizeof(insns)) && insns[0] == kBlrX8Insn)
    {
        g_probe_ret_pc = callAddr + 4;
        EMU_LOGI("bpdecrypt: call-site probe verified blr=0x%llX ret=0x%llX (libUE4+0x%llX)",
                 static_cast<unsigned long long>(callAddr),
                 static_cast<unsigned long long>(g_probe_ret_pc),
                 static_cast<unsigned long long>(kCallSiteBlr));
        return callAddr;
    }
    const uint64_t hotAddr = (g_base + kHotGetComponentTransform) & kPtrMask;
    if (ReadTarget(hotAddr, insns, sizeof(insns)) && insns[0] == kAddX0Imm210Insn)
    {
        EMU_LOGI("bpdecrypt: hot probe verified GetComponentTransform=0x%llX (libUE4+0x%llX)",
                 static_cast<unsigned long long>(hotAddr),
                 static_cast<unsigned long long>(kHotGetComponentTransform));
        return hotAddr;
    }
    const uint64_t thunkAddr = (g_base + kDecVectorExecThunk) & kPtrMask;
    EMU_LOGI("bpdecrypt: hot probe fallback DecVector=0x%llX (libUE4+0x%llX)",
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
    if (fn < 0x10000ULL || fn >= 0x0001000000000000ULL)
    {
        SetError("libUE4 +0x200beb60 解密函数指针非法");
        return false;
    }

    uint8_t mode = 0;
    const bool modeOk = ReadTarget(g_base + kDecryptModeByte, &mode, sizeof(mode));
    EMU_LOGI("bpdecrypt: pipeline mode=0x%02X (%s) decryptFn=0x%llX (offset=0x%llX)",
             static_cast<unsigned>(mode), modeOk ? "readable" : "unreadable",
             static_cast<unsigned long long>(fn),
             static_cast<unsigned long long>(fn - g_base));

    constexpr size_t kMaxCode = 0x1000;
    std::vector<uint8_t> code(kMaxCode);
    size_t got = kMaxCode;
    if (!ReadTarget(fn, code.data(), got))
    {
        got = 0x200;
        if (!ReadTarget(fn, code.data(), got))
        {
            SetError("读取 decryptFn 代码失败（函数地址不可读）");
            return false;
        }
    }

    if (got >= 32)
    {
        uint32_t w[8]{};
        std::memcpy(w, code.data(), sizeof(w));
        EMU_LOGI("bpdecrypt: decryptFn head=[%08X %08X %08X %08X %08X %08X %08X %08X]",
                 w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
    }

    for (size_t i = 4; i + 4 <= got; i += 4)
    {
        if (code[i] == 0xc0 && code[i + 1] == 0x03 &&
            code[i + 2] == 0x5f && code[i + 3] == 0xd6)
        {
            rets.push_back(fn + i);
            if (rets.size() >= 6)
                break;
        }
    }

    if (rets.empty())
    {
        char msg[160]{};
        std::snprintf(msg, sizeof(msg), "decryptFn 代码内未找到 RET（扫描 0x%zX 字节）", got);
        SetError(msg);
        return false;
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
    EMU_LOGI("bpdecrypt: decryptFn=0x%llX ret=0x%llX (ret_offsets=[%s])",
             static_cast<unsigned long long>(entry),
             static_cast<unsigned long long>(rets[0]),
             retList.c_str());
    return true;
}

void UninstallBreakpoints()
{
    if (driver)
    {
        if (g_handle_entry != 0)
            driver->twt_bp_uninst(g_handle_entry);
        if (g_handle_ret != 0)
            driver->twt_bp_uninst(g_handle_ret);
        if (g_handle_probe != 0)
            driver->twt_bp_uninst(g_handle_probe);
        if (g_handle_probe_ret != 0)
            driver->twt_bp_uninst(g_handle_probe_ret);
    }
    g_handle_entry = 0;
    g_handle_ret = 0;
    g_handle_probe = 0;
    g_handle_probe_ret = 0;
    g_handle = 0;
    g_installed = false;
    g_entry_hits = 0;
    g_ret_hits = 0;
    g_probe_hits = 0;
    g_probe_ret_hits = 0;
    g_total_hits = 0;
    g_pending = 0;
    {
        std::lock_guard<std::mutex> lock(g_pending_mu);
        g_pending_by_tid.clear();
    }
}

bool InstallBreakpointsForTid(int32_t targetTid, const char *tidName)
{
    UninstallBreakpoints();
    g_bp_tid = targetTid;
    std::snprintf(g_bp_tid_name, sizeof(g_bp_tid_name), "%s", tidName ? tidName : "-");

    // 只装 2 个硬件槽：优先用调用点对（blr -> 返回地址），可直接拿到 x0=FEncHandler* 与 Q0=FVector。
    // 旧版每线程装 4 个（decryptFn entry/ret + probe + probe_ret），GameThread 上被占满导致 BP_INST 返回 ENOSPC(28)。
    const bool useCallSite = (g_probe_pc != 0 && g_probe_ret_pc != 0);
    const uint64_t entryAddr = useCallSite ? g_probe_pc : g_entry_pc;
    const uint64_t retAddr = useCallSite ? g_probe_ret_pc : g_target_pc;

    const uint64_t he = driver->twt_bp_inst(
        targetTid, entryAddr, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
        TWT_BP_FLAG_RECORD);
    if (he == 0)
    {
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "twt_bp_inst(entry=0x%llX) 失败 tid=%d(%s) errno=%d",
                      static_cast<unsigned long long>(entryAddr),
                      targetTid, g_bp_tid_name, errno);
        SetError(msg);
        std::snprintf(g_phase, sizeof(g_phase), "安装失败(entry)");
        EMU_LOGW("bpdecrypt: %s", msg);
        return false;
    }

    const uint64_t hr = driver->twt_bp_inst(
        targetTid, retAddr, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
        TWT_BP_FLAG_RECORD);
    if (hr == 0)
    {
        driver->twt_bp_uninst(he);
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "twt_bp_inst(ret=0x%llX) 失败 tid=%d(%s) errno=%d",
                      static_cast<unsigned long long>(retAddr),
                      targetTid, g_bp_tid_name, errno);
        SetError(msg);
        std::snprintf(g_phase, sizeof(g_phase), "安装失败(ret)");
        EMU_LOGW("bpdecrypt: %s", msg);
        return false;
    }

    if (useCallSite)
    {
        g_entry_pc = entryAddr;
        g_target_pc = retAddr;
        g_probe_pc = 0;
        g_probe_ret_pc = 0;
    }

    g_handle_entry = he;
    g_handle_ret = hr;
    g_handle_probe = 0;
    g_handle_probe_ret = 0;
    g_handle = hr;
    g_installed = true;
    g_install_ms = NowMs();
    g_install_fail_ms = 0;
    std::snprintf(g_phase, sizeof(g_phase), "轮询命中");
    SetError("-");
    EMU_LOGI("bpdecrypt: breakpoints installed tid=%d(%s) brps=%d slots=2 source=%s entry=0x%llX(h=0x%llX) ret=0x%llX(h=0x%llX)",
             g_bp_tid, g_bp_tid_name, g_num_brps,
             useCallSite ? "call-site" : "decryptFn",
             static_cast<unsigned long long>(g_entry_pc),
             static_cast<unsigned long long>(g_handle_entry),
             static_cast<unsigned long long>(g_target_pc),
             static_cast<unsigned long long>(g_handle_ret));
    return true;
}

void StoreRecord(const HitDecoded &d)
{
    std::lock_guard<std::mutex> lock(g_table_mu);
    uint32_t idx = HashSlot(d.ptr);
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        Slot &s = g_slots[(idx + probe) & (kHashSlots - 1)];
        if (!s.used || s.key == d.ptr)
        {
            s.used = true;
            s.key = d.ptr;
            s.tag = d.tag;
            std::memcpy(s.a, d.vec3_a, sizeof(s.a));
            std::memcpy(s.b, d.vec3_b, sizeof(s.b));
            s.seq = ++g_seq;
            ++g_stored;
            return;
        }
    }
    ++g_dropped;
}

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
            EMU_LOGI("bpdecrypt: hot probe hit tid=%llu addr=0x%llX pc=0x%llX x0=0x%llX lr=0x%llX",
                     static_cast<unsigned long long>(it.task_id),
                     static_cast<unsigned long long>(addr),
                     static_cast<unsigned long long>(pc),
                     static_cast<unsigned long long>(r.regs[0]),
                     static_cast<unsigned long long>(r.regs[30]));
        }
        // 调用点探针（blr x8）：x0 = FEncHandler*，入队等待返回地址的 Q0。
        if (g_probe_ret_pc != 0)
        {
            const uint64_t handler = r.regs[0] & kPtrMask;
            if (handler >= 0x10000ULL && handler < 0x0001000000000000ULL)
            {
                std::lock_guard<std::mutex> lock(g_pending_mu);
                auto &q = g_pending_by_tid[it.task_id];
                q.push_back(handler);
                if (q.size() > 4096)
                    q.pop_front();
            }
        }
        return;
    }

    if (g_logged_raw_hits < 6)
    {
        ++g_logged_raw_hits;
        EMU_LOGI("bpdecrypt: raw hit tid=%llu hit_addr=0x%llX pc=0x%llX entry=0x%llX ret=0x%llX x0=0x%llX",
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
        if (handler < 0x10000ULL || handler >= 0x0001000000000000ULL)
            return;
        if (g_logged_entry_hits < 5)
        {
            ++g_logged_entry_hits;
            EMU_LOGI("bpdecrypt: entry hit tid=%llu x0=0x%llX lr=0x%llX",
                     static_cast<unsigned long long>(it.task_id),
                     static_cast<unsigned long long>(handler),
                     static_cast<unsigned long long>(r.regs[30]));
        }
        std::lock_guard<std::mutex> lock(g_pending_mu);
        auto &q = g_pending_by_tid[it.task_id];
        q.push_back(handler);
        if (q.size() > 4096)
            q.pop_front();
        return;
    }

    const bool isRet = (expected_pc == g_target_pc || expected_pc == g_probe_ret_pc ||
                        addr == g_target_pc || addr == g_probe_ret_pc ||
                        pc == g_target_pc || pc == g_probe_ret_pc);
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
            ++g_dropped;
            return;
        }
        handler = itq->second.front();
        itq->second.pop_front();
        if (itq->second.empty())
            g_pending_by_tid.erase(itq);
    }

    HitDecoded d{};
    d.ptr = handler;
    d.tag = 0;
    std::memcpy(d.vec3_b, &r.vregs[0], 12);
    std::memcpy(d.vec3_a, d.vec3_b, sizeof(d.vec3_a));
    if (!IsValidWorldCoord(d.vec3_b))
    {
        ++g_dropped;
        return;
    }
    d.valid = true;
    if (g_logged_ret_hits < 5)
    {
        ++g_logged_ret_hits;
        EMU_LOGI("bpdecrypt: %s hit tid=%llu handler=0x%llX Q0=(%.3f,%.3f,%.3f)",
                 expected_pc == g_probe_ret_pc ? "call-site ret" : "decryptFn ret",
                 static_cast<unsigned long long>(it.task_id),
                 static_cast<unsigned long long>(handler),
                 d.vec3_b[0], d.vec3_b[1], d.vec3_b[2]);
    }
    StoreRecord(d);
}

} // namespace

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

Status GetStatus()
{
    Status s{};
    s.wanted = config.breakpoint_decrypt;
    s.inited = g_inited;
    s.installed = g_installed;
    s.scanned = g_scanned;
    s.handle = g_handle;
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
    s.stored = g_stored;
    s.dropped = g_dropped;
    {
        std::lock_guard<std::mutex> lock(g_pending_mu);
        for (const auto &kv : g_pending_by_tid)
            s.queued += kv.second.size();
    }
    s.elapsed_ms = g_start_ms ? (NowMs() - g_start_ms) : 0;
    s.thread_idx = static_cast<int>(g_thread_idx);
    s.thread_count = static_cast<int>(g_thread_candidates.size());
    std::snprintf(s.phase, sizeof(s.phase), "%s", g_phase);
    std::snprintf(s.bp_tid_name, sizeof(s.bp_tid_name), "%s", g_bp_tid_name);
    std::snprintf(s.last_error, sizeof(s.last_error), "%s", g_last_error);
    return s;
}

void Reset()
{
    UninstallBreakpoints();
    {
        std::lock_guard<std::mutex> lock(g_table_mu);
        std::memset(g_slots, 0, sizeof(g_slots));
        g_seq = 0;
    }
    g_pid = 0;
    g_base = 0;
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
    g_thread_idx = 0;
    g_install_ms = 0;
    g_start_ms = 0;
    g_install_fail_ms = 0;
    g_probe_ret_hits = 0;
    std::snprintf(g_phase, sizeof(g_phase), "待机");
    g_probe_retired = false;
    g_recheck_fn_done = false;
    g_stored = 0;
    g_dropped = 0;
    g_last_init_try_ms = 0;
    g_last_scan_try_ms = 0;
    g_last_stats_log_ms = 0;
    g_logged_entry_hits = 0;
    g_logged_ret_hits = 0;
    g_logged_probe_hits = 0;
    g_logged_lookup_hits = 0;
    g_logged_raw_hits = 0;
    g_logged_probe_ret_hits = 0;
    SetError("-");
}

void Tick(int32_t pid, uint64_t libUE4)
{
    if (!config.breakpoint_decrypt)
    {
        if (g_was_wanted)
        {
            Reset();
            g_was_wanted = false;
        }
        return;
    }
    g_was_wanted = true;
    if (pid <= 0 || libUE4 == 0 || driver == nullptr)
        return;

    if (g_pid != pid || g_base != libUE4)
    {
        Reset();
        g_pid = pid;
        g_base = libUE4;
    }
    const uint64_t now = NowMs();
    if (g_start_ms == 0)
        g_start_ms = now;

    // 每 1 秒输出一次实时进度，任何分支 return 前都已打印，用户随时能看到进度到哪。
    if (now - g_last_stats_log_ms >= 1000)
    {
        g_last_stats_log_ms = now;
        size_t queued = 0;
        {
            std::lock_guard<std::mutex> lock(g_pending_mu);
            for (const auto &kv : g_pending_by_tid)
                queued += kv.second.size();
        }
        EMU_LOGI("bpdecrypt: progress phase=%s tid=%d(%s) rot=%zu/%zu elapsed=%llums "
                 "entry=%llu ret=%llu probe=%llu probe_ret=%llu stored=%llu dropped=%llu queued=%zu err=%s",
                 g_phase, g_bp_tid, g_bp_tid_name,
                 g_thread_candidates.empty() ? 0 : g_thread_idx + 1,
                 g_thread_candidates.size(),
                 static_cast<unsigned long long>(now - g_start_ms),
                 static_cast<unsigned long long>(g_entry_hits),
                 static_cast<unsigned long long>(g_ret_hits),
                 static_cast<unsigned long long>(g_probe_hits),
                 static_cast<unsigned long long>(g_probe_ret_hits),
                 static_cast<unsigned long long>(g_stored),
                 static_cast<unsigned long long>(g_dropped), queued,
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
                EMU_LOGW("bpdecrypt: twt_bp_init failed, backend=%s, twt=%s（先加载 TwT 驱动 .ko）",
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
        EMU_LOGI("bpdecrypt: TwT BP subsystem initialized (check=%d brps=%d wrps=%d)",
                 chk ? 1 : 0, g_num_brps, g_num_wrps);
    }

    if (!g_installed)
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
            EMU_LOGI("bpdecrypt: current libUE4 decryptFn resolved, entry=0x%llX ret=0x%llX probe=0x%llX threads=%zu",
                     static_cast<unsigned long long>(g_entry_pc),
                     static_cast<unsigned long long>(g_target_pc),
                     static_cast<unsigned long long>(g_probe_pc),
                     g_thread_candidates.size());
        }
        if (g_thread_candidates.empty())
            BuildThreadCandidates(pid);
        std::snprintf(g_phase, sizeof(g_phase), "安装断点");
        const ThreadCandidate &tc = g_thread_candidates[g_thread_idx % g_thread_candidates.size()];
        if (!InstallBreakpointsForTid(tc.tid, tc.name.c_str()))
        {
            if (g_install_fail_ms == 0)
                g_install_fail_ms = now;
            if (now - g_install_fail_ms >= 1000 && g_thread_candidates.size() > 1)
            {
                g_thread_idx = (g_thread_idx + 1) % g_thread_candidates.size();
                g_install_fail_ms = now;
                const ThreadCandidate &nx = g_thread_candidates[g_thread_idx];
                EMU_LOGW("bpdecrypt: install failed on tid=%d, advancing rotation to tid=%d(%s) errno=%d",
                         tc.tid, nx.tid, nx.name.c_str(), errno);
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
    g_ret_hits = total_ret;
    g_probe_ret_hits = total_probe_ret;
    g_probe_hits = total_probe;
    g_total_hits = total_entry + total_ret;
    g_pending = pending_entry + pending_ret;

    // 自检探针与线程/RET 自适应
    if (g_handle_probe != 0 && ((total_entry > 0 && total_ret > 0) ||
                                (g_probe_ret_pc != 0 && total_probe > 0 && total_probe_ret > 0)))
    {
        driver->twt_bp_uninst(g_handle_probe);
        g_handle_probe = 0;
        if (g_handle_probe_ret != 0)
        {
            driver->twt_bp_uninst(g_handle_probe_ret);
            g_handle_probe_ret = 0;
        }
        g_probe_retired = true;
        EMU_LOGI("bpdecrypt: entry/ret hits confirmed (%llu/%llu), call-site (%llu/%llu); retired hot probe",
                 static_cast<unsigned long long>(total_entry),
                 static_cast<unsigned long long>(total_ret),
                 static_cast<unsigned long long>(total_probe),
                 static_cast<unsigned long long>(total_probe_ret));
    }
    else if (g_installed && total_entry == 0 && total_probe == 0 &&
             g_install_ms != 0 && NowMs() > g_install_ms &&
             NowMs() - g_install_ms >= 8000)
    {
        // 不再自动轮换：卸载 tgid 断点后，GameThread 常因调试寄存器被反作弊占满返回
        // ENOSPC(28)，结果两边都没有断点。保持当前已装好的 tgid 断点持续等待命中。
        static uint64_t lastWarnMs = 0;
        if (NowMs() - lastWarnMs >= 8000)
        {
            lastWarnMs = NowMs();
            EMU_LOGW("bpdecrypt: 0 hits on tid=%d(%s) after %llums, keeping this tid (rotation disabled to avoid ENOSPC)",
                     g_bp_tid, g_bp_tid_name,
                     static_cast<unsigned long long>(NowMs() - g_install_ms));
        }
        std::snprintf(g_phase, sizeof(g_phase), "等待命中");
    }
    else if (g_installed && total_probe > 0 && total_entry == 0 &&
             !g_recheck_fn_done && now - g_install_ms >= 2500)
    {
        g_recheck_fn_done = true;
        uint64_t entry = 0;
        std::vector<uint64_t> rets;
        if (ResolveCurrentDecryptFunction(entry, rets) && entry != g_entry_pc)
        {
            EMU_LOGW("bpdecrypt: hot probe hit=%llu while decryptFn slot updated 0x%llX -> 0x%llX; reinstalling",
                     static_cast<unsigned long long>(total_probe),
                     static_cast<unsigned long long>(g_entry_pc),
                     static_cast<unsigned long long>(entry));
            g_entry_pc = entry;
            g_ret_candidates = std::move(rets);
            g_ret_candidate_idx = 0;
            g_target_pc = g_ret_candidates[0];
            InstallBreakpointsForTid(g_bp_tid, g_bp_tid_name);
            return;
        }
        EMU_LOGW("bpdecrypt: hot probe hit=%llu on 0x%llX while entry_hits=0 on decryptFn=0x%llX",
                 static_cast<unsigned long long>(total_probe),
                 static_cast<unsigned long long>(g_probe_pc),
                 static_cast<unsigned long long>(g_entry_pc));
    }
    else if (g_installed && total_entry >= 5 && total_ret == 0 &&
             now - g_install_ms >= 1500 &&
             g_ret_candidate_idx + 1 < g_ret_candidates.size())
    {
        ++g_ret_candidate_idx;
        g_target_pc = g_ret_candidates[g_ret_candidate_idx];
        driver->twt_bp_uninst(g_handle_ret);
        g_handle_ret = driver->twt_bp_inst(
            g_bp_tid, g_target_pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
            TWT_BP_FLAG_RECORD);
        g_handle = g_handle_ret;
        g_install_ms = now;
        EMU_LOGW("bpdecrypt: entry_hits=%llu ret_hits=0; switching RET candidate #%zu -> 0x%llX(h=0x%llX)",
                 static_cast<unsigned long long>(total_entry),
                 g_ret_candidate_idx,
                 static_cast<unsigned long long>(g_target_pc),
                 static_cast<unsigned long long>(g_handle_ret));
    }

}

bool TryReadCoordinate(uint64_t key, float &x, float &y, float &z)
{
    if (!config.breakpoint_decrypt || key == 0)
        return false;
    std::lock_guard<std::mutex> lock(g_table_mu);
    // 入口断点记录的是 x0 = FEncHandler*：
    //   ComponentToWorld(+0x210): handler +0x238
    //   FEncVector(+0x148):       handler +0x154
    //   副本(+0x168):             handler +0x174 / +0x16C
    //   RepMovement(+0x9C+0x18):  handler +0xC0 (Location +0xB4)
    //   组件探查(+0x140/+0x150/+0x160 等候选偏移，仅在范围有效时采信)
    const uint64_t candidates[] = {
        key,
        key + 0x238ULL,
        key + 0x154ULL,
        key + 0x174ULL,
        key + 0x16CULL,
        key + 0xC0ULL,
        key + 0x140ULL,
        key + 0x148ULL,
        key + 0x150ULL,
        key + 0x158ULL,
        key + 0x160ULL,
        key + 0x168ULL,
        key + 0x210ULL,
        key + 0x220ULL,
        key + 0xB4ULL};
    for (uint64_t cand : candidates)
    {
        const uint32_t idx = HashSlot(cand);
        for (uint32_t probe = 0; probe < 64; ++probe)
        {
            const Slot &s = g_slots[(idx + probe) & (kHashSlots - 1)];
            if (!s.used)
                break;
            if (s.key != cand)
                continue;
            const float *v = IsValidWorldCoord(s.b)
                ? s.b
                : (IsValidWorldCoord(s.a) ? s.a : nullptr);
            if (v == nullptr)
                continue;
            x = v[0];
            y = v[1];
            z = v[2];
            if (g_logged_lookup_hits < 5)
            {
                ++g_logged_lookup_hits;
                EMU_LOGI("bpdecrypt: lookup hit key=0x%llX cand=0x%llX -> (%.2f,%.2f,%.2f)",
                         static_cast<unsigned long long>(key),
                         static_cast<unsigned long long>(cand), x, y, z);
            }
            return true;
        }
    }
    return false;
}

} // namespace QingQingliyuanBreakpointDecrypt
