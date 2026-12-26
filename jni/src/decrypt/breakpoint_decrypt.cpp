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
#include <mutex>
#include <vector>

namespace QingQingliyuanBreakpointDecrypt
{
namespace
{
constexpr size_t kPatternLen = 0x36;
// libJiaoYe.so .rodata 0x490f1a 起的目标函数字节（0x490f1a..0x490f50）。
// 末尾 0x490f2c..0x490f50 是尾声：... ldp x29,x30,[sp],#0x60; ret (0xc0035fd6)。
// target_pc = 匹配地址 + 0x32（即 ret 指令）。
const uint8_t kTargetFunction[kPatternLen] = {
    0xfd, 0x7b, 0xba, 0xa9, 0xe9, 0x83, 0x12, 0xd1, 0xfc, 0x6f, 0x01, 0xa9,
    0xfd, 0x03, 0x00, 0x91, 0x00, 0x00, 0xe0, 0x37, 0xc0, 0x3d, 0xbf, 0x03,
    0x00, 0x91, 0xf4, 0x4f, 0x45, 0xa9, 0xf6, 0x57, 0x44, 0xa9, 0xf8, 0x5f,
    0x43, 0xa9, 0xfa, 0x67, 0x42, 0xa9, 0xfc, 0x6f, 0x41, 0xa9, 0xfd, 0x7b,
    0xc6, 0xa8, 0xc0, 0x03, 0x5f, 0xd6};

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
uint64_t g_target_pc = 0;
uint64_t g_total_hits = 0;
uint64_t g_pending = 0;
uint64_t g_stored = 0;
uint64_t g_dropped = 0;
uint64_t g_last_init_try_ms = 0;
uint64_t g_last_scan_try_ms = 0;
uint64_t g_last_error_log_ms = 0;
char g_last_error[160] = "-";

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

// 在 libUE4 的 PF_X PT_LOAD 里找 kTargetFunction；找到返回 ret 地址。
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
    std::vector<uint8_t> buf(static_cast<size_t>(kChunk + kPatternLen));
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
            p_filesz < kPatternLen)
            continue;

        for (uint64_t off = 0; off + kPatternLen <= p_filesz; off += kChunk)
        {
            const uint64_t left = p_filesz - off;
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk + kPatternLen - 1, left));
            if (!ReadTarget(g_base + p_vaddr + off, buf.data(), n))
                break; // 不可读页：跳过该段剩余
            for (size_t j = 0; j + kPatternLen <= n; ++j)
            {
                if (std::memcmp(buf.data() + j, kTargetFunction, kPatternLen) == 0)
                {
                    out = g_base + p_vaddr + off + j + 0x32;
                    return true;
                }
            }
            if (n < kChunk + kPatternLen - 1)
                break;
        }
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
    const uint64_t sp = r.sp;
    if (sp < kStackBack + 0x40)
    {
        ++g_dropped;
        return;
    }
    const uint64_t stack_src = (sp - kStackBack) & ~static_cast<uint64_t>(0x3f);
    uint8_t sbuf[kMaxStackRead]{};
    if (!ReadTarget(stack_src, sbuf, sizeof(sbuf)))
    {
        ++g_dropped;
        return;
    }
    uint8_t q0[16]{};
    std::memcpy(q0, &r.vregs[0], sizeof(q0));
    HitDecoded d{};
    if (!DecodeStackHit(sbuf, sizeof(sbuf), q0, &d))
    {
        ++g_dropped;
        return;
    }
    uint32_t tag = 0;
    if (!ReadTarget(d.ptr, &tag, sizeof(tag)))
    {
        ++g_dropped;
        return;
    }
    d.tag = tag;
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
    if (g_installed && g_handle != 0 && driver)
        driver->twt_bp_uninst(g_handle);
    {
        std::lock_guard<std::mutex> lock(g_table_mu);
        std::memset(g_slots, 0, sizeof(g_slots));
        g_seq = 0;
    }
    g_pid = 0;
    g_base = 0;
    g_inited = false;
    g_installed = false;
    g_scanned = false;
    g_handle = 0;
    g_target_pc = 0;
    g_total_hits = 0;
    g_pending = 0;
    g_stored = 0;
    g_dropped = 0;
    g_last_init_try_ms = 0;
    g_last_scan_try_ms = 0;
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
            uint64_t target = 0;
            if (!ScanTargetPc(target))
            {
                if (g_last_error[0] == '-')
                    SetError("libUE4 未匹配到目标函数特征（版本不匹配？）");
                return;
            }
            g_target_pc = target;
            g_scanned = true;
            EMU_LOGI("bpdecrypt: libUE4 target function found, ret_pc=0x%llX",
                     static_cast<unsigned long long>(g_target_pc));
        }
        const uint64_t h = driver->twt_bp_inst(
            pid, g_target_pc, TWT_HW_BREAKPOINT_LEN_4, TWT_HW_BREAKPOINT_X,
            TWT_BP_FLAG_RECORD);
        if (h == 0)
        {
            SetError("twt_bp_inst 失败（BRP 槽位不足/地址不可执行/无权限）");
            return;
        }
        g_handle = h;
        g_installed = true;
        SetError("-");
        EMU_LOGI("bpdecrypt: hardware exec breakpoint installed at 0x%llX (handle=0x%llX)",
                 static_cast<unsigned long long>(g_target_pc),
                 static_cast<unsigned long long>(g_handle));
    }

    for (int round = 0; round < 4; ++round)
    {
        uint64_t total = 0, pending = 0;
        if (!driver->twt_bp_get_hit_count(g_handle, &total, &pending))
        {
            SetError("twt_bp_get_hit_count 失败");
            break;
        }
        g_total_hits = total;
        g_pending = pending;
        if (pending == 0)
            break;
        twt_bp_hit_item items[16]{};
        const size_t want = static_cast<size_t>(std::min<uint64_t>(pending, 16));
        const size_t n = driver->twt_bp_get_hit_items(g_handle, items, want);
        if (n == 0)
            break;
        for (size_t i = 0; i < n; ++i)
            ProcessHit(items[i]);
        if (n < 16)
            break;
    }
}

bool TryReadCoordinate(uint64_t key, float &x, float &y, float &z)
{
    if (!config.breakpoint_decrypt || key == 0)
        return false;
    std::lock_guard<std::mutex> lock(g_table_mu);
    const uint32_t idx = HashSlot(key);
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        const Slot &s = g_slots[(idx + probe) & (kHashSlots - 1)];
        if (!s.used)
            break;
        if (s.key != key)
            continue;
        const float *v = AllFiniteNonZero(s.b) ? s.b : s.a;
        if (!AllFiniteNonZero(v))
            return false;
        x = v[0];
        y = v[1];
        z = v[2];
        return true;
    }
    return false;
}

} // namespace QingQingliyuanBreakpointDecrypt
