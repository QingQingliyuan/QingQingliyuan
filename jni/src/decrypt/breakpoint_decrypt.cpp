// v40: 断点解密（decrypt_method=4）运行时。
// 流程：libUE4 特征扫描 -> TwT 硬件执行断点(BP_INST, RECORD) -> 命中记录 -> 栈切片解析 -> 坐标表。
// 静态依据：NOTES_v40_breakpoint_decrypt.md / antigravity_report4.md / antigravity_report5.md。
// 未在真机验证；驱动/内核版本必须提供 kernel.h v1.60 的 BP_* ioctl。

#include "decrypt/breakpoint_decrypt.h"

#include "config.h"
#include "driver/driver.h"
#include "emu/emu_log.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace QingQingliyuanBreakpointDecrypt
{
namespace
{
// libJiaoYe.so .rodata 里放的是两段独立的 AArch64 特征（中间还有 2B 对齐填充），
// 不是一段连续代码。旧实现把 0x490f1a..0x490f50 拼成 54B 连续字节去 libUE4 里搜，
// 必然永远 0 命中。这里按原模块 0xc1f670 的语义拆开：
//   序言 0x490f1a（0x490f50 是同一序言带更多 stp 的扩展，前 16B 相同）
//   尾声 0x490f2c，ret 在尾声起点 +0x20（= 原 0x490f1a + 0x32 = 0x490f4c）。
constexpr size_t kPrologueLen = 16;
constexpr size_t kEpilogueLen = 36;
constexpr size_t kEpilogueRetOffset = 0x20;
constexpr uint64_t kMaxFunctionSpan = 0x20000; // 序言 -> 尾声最大搜索跨度
const uint8_t kPrologue[kPrologueLen] = {
    0xfd, 0x7b, 0xba, 0xa9, 0xe9, 0x83, 0x12, 0xd1, 0xfc, 0x6f, 0x01, 0xa9,
    0xfd, 0x03, 0x00, 0x91};
const uint8_t kEpilogue[kEpilogueLen] = {
    0xe0, 0x37, 0xc0, 0x3d, 0xbf, 0x03, 0x00, 0x91, 0xf4, 0x4f, 0x45, 0xa9,
    0xf6, 0x57, 0x44, 0xa9, 0xf8, 0x5f, 0x43, 0xa9, 0xfa, 0x67, 0x42, 0xa9,
    0xfc, 0x6f, 0x41, 0xa9, 0xfd, 0x7b, 0xc6, 0xa8, 0xc0, 0x03, 0x5f, 0xd6};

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
uint64_t g_handle = 0;
uint64_t g_handle_entry = 0;
uint64_t g_handle_ret = 0;
uint64_t g_entry_pc = 0;
uint64_t g_target_pc = 0;
uint64_t g_total_hits = 0;
uint64_t g_pending = 0;
uint64_t g_stored = 0;
uint64_t g_dropped = 0;
uint64_t g_last_init_try_ms = 0;
uint64_t g_last_scan_try_ms = 0;
uint64_t g_last_error_log_ms = 0;
uint64_t g_last_stats_log_ms = 0;
int g_logged_entry_hits = 0;
int g_logged_ret_hits = 0;
int g_logged_lookup_hits = 0;
int g_logged_raw_hits = 0;
char g_last_error[160] = "-";

// 当前 libUE4 的 KismetMathLibrary::DecVector 原生实现由全局槽 +0x200beb60 注册，
// 它返回 FVector 在 Q0、入参 x0 = FEncHandler*（SDK dump: EncVector.EncHandler）。
// 入口命中记下 x0（按 tid FIFO），RET 命中取 Q0 低 12B，按 FEncHandler* 入库。
constexpr uint64_t kDecryptFnSlot = 0x200beb60;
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

bool FindEpilogueAfter(uint64_t func_addr, uint64_t &ret_addr)
{
    std::vector<uint8_t> fbuf(static_cast<size_t>(kMaxFunctionSpan));
    size_t got = fbuf.size();
    if (!ReadTarget(func_addr, fbuf.data(), got))
    {
        got = 0x10000;
        if (!ReadTarget(func_addr, fbuf.data(), got))
            return false;
    }
    for (size_t j = 0; j + kEpilogueLen <= got; ++j)
    {
        if (std::memcmp(fbuf.data() + j, kEpilogue, kEpilogueLen) == 0)
        {
            ret_addr = func_addr + j + kEpilogueRetOffset;
            return true;
        }
    }
    return false;
}

// 在 libUE4 的 PF_X PT_LOAD 里先找序言特征，再在同一函数跨度内找尾声特征。
bool ScanTargetPc(uint64_t &out)
{
    out = 0;
    uint8_t eh[64]{};
    if (!ReadTarget(g_base, eh, sizeof(eh)))
    {
        SetError("读取 libUE4 ELF 头失败");
        return false;
    }
    if (std::memcmp(eh, "\x7f" "ELF", 4) != 0)
    {
        SetError("libUE4 不是 ELF");
        return false;
    }
    uint64_t phoff = 0;
    uint16_t phentsize = 0, phnum = 0;
    std::memcpy(&phoff, eh + 0x20, 8);
    std::memcpy(&phentsize, eh + 0x36, 2);
    std::memcpy(&phnum, eh + 0x38, 2);
    if (phentsize < 0x38 || phnum == 0 || phnum > 64)
    {
        SetError("libUE4 program header 非法");
        return false;
    }

    constexpr uint64_t kChunk = 0x10000;
    std::vector<uint8_t> buf(static_cast<size_t>(kChunk + kPrologueLen));
    std::vector<uint64_t> prologueHits;
    size_t readableSegments = 0;
    for (uint16_t i = 0; i < phnum; ++i)
    {
        uint8_t ph[0x40]{};
        const size_t ph_read = std::min<size_t>(phentsize, sizeof(ph));
        if (!ReadTarget(g_base + phoff + static_cast<uint64_t>(i) * phentsize, ph, ph_read))
            continue;
        uint32_t p_type = 0, p_flags = 0;
        uint64_t p_vaddr = 0, p_filesz = 0;
        std::memcpy(&p_type, ph + 0x00, 4);
        std::memcpy(&p_flags, ph + 0x04, 4);
        std::memcpy(&p_vaddr, ph + 0x10, 8);
        std::memcpy(&p_filesz, ph + 0x20, 8);
        if (p_type != 1 /* PT_LOAD */ || (p_flags & 1 /* PF_X */) == 0 ||
            p_filesz < kPrologueLen)
            continue;
        ++readableSegments;

        for (uint64_t off = 0; off + kPrologueLen <= p_filesz; off += kChunk)
        {
            const uint64_t left = p_filesz - off;
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk + kPrologueLen - 1, left));
            if (!ReadTarget(g_base + p_vaddr + off, buf.data(), n))
                break; // 不可读页：跳过该段剩余
            for (size_t j = 0; j + kPrologueLen <= n; ++j)
            {
                if (std::memcmp(buf.data() + j, kPrologue, kPrologueLen) == 0)
                    prologueHits.push_back(g_base + p_vaddr + off + j);
            }
            if (n < kChunk + kPrologueLen - 1)
                break;
        }
    }
    if (prologueHits.empty())
    {
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "libUE4 未匹配旧版序言特征(0x490f1a/0x490f50)：版本已更新，需重算签名（扫描 %zu 个可执行段）",
                      readableSegments);
        SetError(msg);
        EMU_LOGW("bpdecrypt: prologue not found (old 0x490f1a/0x490f50 signature); libUE4 text changed");
        return false;
    }
    for (uint64_t p : prologueHits)
    {
        uint64_t ret = 0;
        if (FindEpilogueAfter(p, ret))
        {
            out = ret;
            EMU_LOGI("bpdecrypt: prologue+epilogue matched, prologue=0x%llX ret=0x%llX (candidates=%zu)",
                     static_cast<unsigned long long>(p),
                     static_cast<unsigned long long>(ret),
                     prologueHits.size());
            return true;
        }
    }
    SetError("libUE4 命中旧版序言但未匹配尾声特征(0x490f2c)：版本已更新，需重算签名");
    EMU_LOGW("bpdecrypt: prologue candidates=%zu but no epilogue (old 0x490f2c signature)",
             prologueHits.size());
    return false;
}

// 当前 libUE4（SDK dump Offsets.hpp: GNames=0x200f7d00 / UObjectArray=0x2011eb58）：
// DecVector 的 exec thunk 在 0x11cecb20，真正的向量解密原语由 libUE4+0x200beb60 的
// 函数指针给出（返回 FVector 在 Q0，x0=FEncHandler*）。运行时直接读该槽，不依赖旧版特征。
bool ResolveCurrentDecryptFunction(uint64_t &entry, uint64_t &ret)
{
    entry = 0;
    ret = 0;
    uint64_t fn = 0;
    if (!ReadTarget(g_base + kDecryptFnSlot, &fn, sizeof(fn)) || fn == 0)
    {
        SetError("libUE4 +0x200beb60 解密函数槽尚未初始化/不可读（等游戏解密管线就绪）");
        return false;
    }
    if (fn < 0x10000ULL || fn >= 0x0001000000000000ULL)
    {
        SetError("libUE4 +0x200beb60 解密函数指针非法");
        return false;
    }
    uint8_t mode = 0;
    const bool modeOk = ReadTarget(g_base + 0x200beb68, &mode, sizeof(mode));
    EMU_LOGI("bpdecrypt: pipeline mode=0x%02X (%s) decryptFn=0x%llX (offset=0x%llX)",
             static_cast<unsigned>(mode), modeOk ? "readable" : "unreadable",
             static_cast<unsigned long long>(fn),
             static_cast<unsigned long long>(fn - g_base));
    constexpr size_t kMaxCode = 0x4000;
    std::vector<uint8_t> code(kMaxCode);
    size_t got = kMaxCode;
    if (!ReadTarget(fn, code.data(), got))
    {
        got = 0x1000;
        if (!ReadTarget(fn, code.data(), got))
        {
            SetError("读取 decryptFn 代码失败（函数地址不可读）");
            return false;
        }
    }
    for (size_t i = 0; i + 4 <= got; i += 4)
    {
        if (code[i] == 0xc0 && code[i + 1] == 0x03 &&
            code[i + 2] == 0x5f && code[i + 3] == 0xd6)
        {
            entry = fn;
            ret = fn + i;
            EMU_LOGI("bpdecrypt: decryptFn=0x%llX ret=0x%llX (ret_offset=0x%zX)",
                     static_cast<unsigned long long>(entry),
                     static_cast<unsigned long long>(ret), i);
            return true;
        }
    }
    {
        char msg[160]{};
        std::snprintf(msg, sizeof(msg), "decryptFn 代码内未找到 RET（扫描 0x%zX 字节）", got);
        SetError(msg);
    }
    return false;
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
    ++g_dropped; // 表满（极少见）
}

void ProcessHit(const twt_bp_hit_item &it)
{
    const twt_bp_user_pt_regs &r = it.regs_info;
    if (g_logged_raw_hits < 6)
    {
        ++g_logged_raw_hits;
        EMU_LOGI("bpdecrypt: raw hit tid=%llu hit_addr=0x%llX pc=0x%llX entry=0x%llX ret=0x%llX x0=0x%llX",
                 static_cast<unsigned long long>(it.task_id),
                 static_cast<unsigned long long>(it.hit_addr),
                 static_cast<unsigned long long>(r.pc),
                 static_cast<unsigned long long>(g_entry_pc),
                 static_cast<unsigned long long>(g_target_pc),
                 static_cast<unsigned long long>(r.regs[0]));
    }
    const uint64_t addr = it.hit_addr;
    if (g_entry_pc != 0 && (addr == g_entry_pc || r.pc == g_entry_pc))
    {
        const uint64_t handler = r.regs[0]; // x0 = FEncHandler*
        if (handler < 0x10000ULL || handler >= 0x0001000000000000ULL)
            return;
        if (g_logged_entry_hits < 5)
        {
            ++g_logged_entry_hits;
            EMU_LOGI("bpdecrypt: entry hit tid=%llu x0=0x%llX",
                     static_cast<unsigned long long>(it.task_id),
                     static_cast<unsigned long long>(handler));
        }
        std::lock_guard<std::mutex> lock(g_pending_mu);
        auto &q = g_pending_by_tid[it.task_id];
        q.push_back(handler);
        if (q.size() > 4096)
            q.pop_front();
        return;
    }
    if (g_target_pc == 0 || (addr != g_target_pc && r.pc != g_target_pc))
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
    // 当前 libUE4 的 decryptFn 返回 FVector 在 Q0（低 12B = X,Y,Z）。
    std::memcpy(d.vec3_b, &r.vregs[0], 12);
    std::memcpy(d.vec3_a, d.vec3_b, sizeof(d.vec3_a));
    d.valid = true;
    if (g_logged_ret_hits < 5)
    {
        ++g_logged_ret_hits;
        EMU_LOGI("bpdecrypt: ret hit tid=%llu handler=0x%llX Q0=(%.3f,%.3f,%.3f)",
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
    s.total_hits = g_total_hits;
    s.pending = g_pending;
    s.stored = g_stored;
    s.dropped = g_dropped;
    std::snprintf(s.last_error, sizeof(s.last_error), "%s", g_last_error);
    return s;
}

void Reset()
{
    if (driver)
    {
        if (g_handle_entry != 0)
            driver->twt_bp_uninst(g_handle_entry);
        if (g_handle_ret != 0)
            driver->twt_bp_uninst(g_handle_ret);
    }
    {
        std::lock_guard<std::mutex> lock(g_table_mu);
        std::memset(g_slots, 0, sizeof(g_slots));
        g_seq = 0;
    }
    {
        std::lock_guard<std::mutex> lock(g_pending_mu);
        g_pending_by_tid.clear();
    }
    g_pid = 0;
    g_base = 0;
    g_inited = false;
    g_installed = false;
    g_scanned = false;
    g_handle = 0;
    g_handle_entry = 0;
    g_handle_ret = 0;
    g_entry_pc = 0;
    g_target_pc = 0;
    g_total_hits = 0;
    g_pending = 0;
    g_stored = 0;
    g_dropped = 0;
    g_last_init_try_ms = 0;
    g_last_scan_try_ms = 0;
    g_last_stats_log_ms = 0;
    g_logged_entry_hits = 0;
    g_logged_ret_hits = 0;
    g_logged_lookup_hits = 0;
    g_logged_raw_hits = 0;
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

    if (!g_inited)
    {
        if (now - g_last_init_try_ms < 3000)
            return;
        g_last_init_try_ms = now;
        if (!driver->twt_bp_init())
        {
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
        EMU_LOGI("bpdecrypt: TwT BP subsystem initialized");
    }

    if (!g_installed)
    {
        if (g_target_pc == 0)
        {
            if (now - g_last_scan_try_ms < 5000)
                return;
            g_last_scan_try_ms = now;
            uint64_t entry = 0, ret = 0;
            if (!ResolveCurrentDecryptFunction(entry, ret))
                return;
            g_entry_pc = entry;
            g_target_pc = ret;
            g_scanned = true;
            EMU_LOGI("bpdecrypt: current libUE4 decryptFn resolved, entry=0x%llX ret=0x%llX",
                     static_cast<unsigned long long>(g_entry_pc),
                     static_cast<unsigned long long>(g_target_pc));
        }
        const uint64_t he = driver->twt_bp_inst(
            pid, g_entry_pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
            TWT_BP_FLAG_RECORD);
        if (he == 0)
        {
            SetError("twt_bp_inst(entry) 失败（BRP 槽位不足/地址不可执行/无权限）");
            return;
        }
        const uint64_t hr = driver->twt_bp_inst(
            pid, g_target_pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
            TWT_BP_FLAG_RECORD);
        if (hr == 0)
        {
            driver->twt_bp_uninst(he);
            SetError("twt_bp_inst(ret) 失败（BRP 槽位不足/地址不可执行/无权限）");
            return;
        }
        g_handle_entry = he;
        g_handle_ret = hr;
        g_handle = hr;
        g_installed = true;
        SetError("-");
        EMU_LOGI("bpdecrypt: breakpoints installed entry=0x%llX(h=0x%llX) ret=0x%llX(h=0x%llX)",
                 static_cast<unsigned long long>(g_entry_pc),
                 static_cast<unsigned long long>(g_handle_entry),
                 static_cast<unsigned long long>(g_target_pc),
                 static_cast<unsigned long long>(g_handle_ret));
    }

    uint64_t total_entry = 0, pending_entry = 0, total_ret = 0, pending_ret = 0;
    auto poll = [&](uint64_t handle, uint64_t &total_out, uint64_t &pending_out)
    {
        if (handle == 0)
            return;
        for (int round = 0; round < 64; ++round)
        {
            uint64_t total = 0, pending = 0;
            if (!driver->twt_bp_get_hit_count(handle, &total, &pending))
            {
                SetError("twt_bp_get_hit_count 失败");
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
                ProcessHit(items[i]);
            if (n < 16)
                return;
        }
    };
    // 先消费入口命中（记 x0=FEncHandler*），再消费 RET 命中（取 Q0）；同 tid FIFO 配对。
    poll(g_handle_entry, total_entry, pending_entry);
    poll(g_handle_ret, total_ret, pending_ret);
    g_total_hits = total_entry + total_ret;
    g_pending = pending_entry + pending_ret;
    if (now - g_last_stats_log_ms >= 5000)
    {
        g_last_stats_log_ms = now;
        size_t queued = 0;
        {
            std::lock_guard<std::mutex> lock(g_pending_mu);
            for (const auto &kv : g_pending_by_tid)
                queued += kv.second.size();
        }
        EMU_LOGI("bpdecrypt: stats entry_hits=%llu entry_pending=%llu ret_hits=%llu ret_pending=%llu stored=%llu dropped=%llu queued=%zu",
                 static_cast<unsigned long long>(total_entry),
                 static_cast<unsigned long long>(pending_entry),
                 static_cast<unsigned long long>(total_ret),
                 static_cast<unsigned long long>(pending_ret),
                 static_cast<unsigned long long>(g_stored),
                 static_cast<unsigned long long>(g_dropped), queued);
    }
}

bool TryReadCoordinate(uint64_t key, float &x, float &y, float &z)
{
    if (!config.breakpoint_decrypt || key == 0)
        return false;
    std::lock_guard<std::mutex> lock(g_table_mu);
    // 入口断点记录的是 x0 = FEncHandler*（组件内偏移：FEncVector +0x154 / FEncTransform +0x238
    // / 第三份 +0x16C）。ESP 传进来的是 root/actor/mesh 基址，这里把常见字段偏移都试一遍；
    // 同时保留原样 key，兼容旧表直接以 FEncVector*/handler* 为键的情况。
    const uint64_t candidates[] = {
        key, key + 0x154ULL, key + 0x238ULL, key + 0x16CULL,
        key + 0x148ULL, key + 0x210ULL, key + 0x220ULL};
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
            const float *v = AllFiniteNonZero(s.b) ? s.b : s.a;
            if (!AllFiniteNonZero(v))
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
