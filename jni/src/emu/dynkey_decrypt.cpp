// v106: 外部模拟解密·动态取钥（decrypt_method=8，无断点）。接口说明见 dynkey_decrypt.h。
//
// 运行模型：
//   渲染线程  Tick()        只改共享的 pid/libUE4/gen 与开关，按需起停工作线程；
//   ESP 循环  EnqueueComponent() 把需要解密的组件指针塞进本方式自己的固定槽队列，Lookup() 查结果表；
//   工作线程  WorkerLoop()  每 40ms 取一批组件 -> 读 handler/密文 -> Unicorn 跑 decryptFn -> 写结果表。
// Unicorn 引擎、懒映射页表与结果缓存全部只在工作线程访问；登记队列与结果表用互斥锁保护；统计量为原子量。
//
// Unicorn 侧沿用本仓库 method=3 已验证过的原语：
//   - 懒映射：目标页按需经驱动读入（数据页每轮失效、代码页保留）；
//   - MRS 钩子：CTR_EL0 / CNTFRQ_EL0 / CNTVCT_EL0 用宿主真实值；
//   - PACGA：代码页映射时扫描 0x9AC03000 形态指令并逐地址挂钩，走 TwT EXEC_PACGA 预言机，
//     拿不到再用本机 pauth_computepac（v30 修正掩码 & 0xFFFFFFFF00000000）；
//   - TPIDR_EL0 直接写 GameThread 的 TLS；SVC 只模拟 getpid/gettid，其余系统调用一律回 0。

#include "dynkey_decrypt.h"

#include "config.h"
#include "coord_driver_bridge.h"
#include "decrypt/fenc_fields.h"
#include "emu_log.h"
#include "emu_runtime.h"
#include "pauth_helper.h"
#include "unicorn/unicorn.h"

#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace emu
{
namespace dynkey
{
namespace
{

// libUE4 内的 ACE 解密管线结构（v52 静态分析 + 真机日志核实）。
constexpr uint64_t kPipelineFnSlot = 0x200beb60ULL;   // void* decryptFn（每进程动态）
constexpr uint64_t kPipelineModeSlot = 0x200beb68ULL; // uint8 mode，只有 ==2 才解密
constexpr uint8_t kPipelineModeDecrypt = 2;
// 调用点自检（仅诊断）：0x10451E3C = blr x8；0x10451E40 = b 0x10451d20（断点解密3 的采集点）。
constexpr uint64_t kCallSiteBlrOff = 0x10451E3CULL;
constexpr uint64_t kCallSiteBOff = 0x10451E40ULL;
constexpr uint32_t kCallSiteBlrInsn = 0xD63F0100U;
constexpr uint32_t kCallSiteBInsn = 0x17FFFFB8U;

constexpr uint64_t kStackBase = 0x7FE00000ULL;
constexpr uint64_t kStackSize = 0x120000ULL; // 栈两侧都留：被模拟函数有正 SP 偏移的局部变量
constexpr uint64_t kStackSp = 0x7FF00000ULL;
constexpr uint64_t kTrampoline = 0x7FFE0000ULL;
constexpr uint64_t kEmuTimeoutUs = 20000;   // 单次模拟上限 20ms（工作线程，不影响渲染）
constexpr uint64_t kMaxInsns = 4000000;
constexpr uint64_t kWorkerPeriodMs = 40;
constexpr uint64_t kCacheReuseMs = 400;     // 密文未变时复用上次结果的最长时间
constexpr uint32_t kMaxPerCycle = 64;
constexpr uint32_t kFailBackoff = 3;        // 连续失败次数达到后进入退避
constexpr uint64_t kBackoffMs = 2000;
constexpr uint32_t kPageCode = 1u;          // 页标记：曾作为代码取指（跨轮保留）

struct Shared
{
    std::mutex mu;
    pid_t pid = 0;
    uint64_t libUE4 = 0;
    uint32_t gen = 0;
    bool wanted = false;
    char lastError[160] = {};
};

struct Counters
{
    std::atomic<uint64_t> runs{0}, ok{0}, cacheHits{0}, fail{0}, failTimeout{0}, failUnmapped{0},
        failInvalid{0}, failOther{0}, plainSkips{0}, stored{0}, codePages{0}, pacgaCount{0},
        svcCount{0}, emuTotalUs{0}, lookups{0}, lookupHits{0};
    std::atomic<uint32_t> queued{0}, backoff{0};
};

Shared g_shared;
Counters g_c;
std::atomic<bool> g_exit{false};
std::atomic<bool> g_started{false};
std::atomic<bool> g_attached{false};
std::atomic<bool> g_engineReady{false};
std::atomic<bool> g_pipelineOk{false};
std::atomic<uint8_t> g_pipelineMode{0};
std::atomic<uint64_t> g_decryptFn{0};
std::atomic<uint64_t> g_tls{0};
std::atomic<uint64_t> g_gameThreadTid{0};
std::thread g_worker;

uint64_t NowMs() noexcept
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

// ---------------------------------------------------------------- 工作线程私有状态
struct WorkerState
{
    uc_engine *uc = nullptr;
    std::vector<uc_hook> hooks;
    std::unordered_map<uint64_t, uint32_t> pages; // 懒映射页 -> 标记
    uint64_t decryptFn = 0;
    uint64_t tls = 0;
    uint64_t pacgaLo = 0;
    uint64_t pacgaHi = 0;
    pid_t gameThreadTid = 0;
    bool bridgeConfigured = false;
    bool callSiteLogged = false;
    uint32_t gen = 0;
    pid_t pid = 0;
    uint64_t libUE4 = 0;

    struct Cache
    {
        bool valid = false;
        uint8_t cipher[16]{};
        float plain[3] = {0.0f, 0.0f, 0.0f};
        uint64_t ts = 0;
        uint32_t fails = 0;
        uint64_t backoffUntil = 0;
    };
    std::unordered_map<uint64_t, Cache> cache;
};
WorkerState g_w;           // 仅工作线程访问
bool g_returned = false;   // 仅工作线程（hook）访问

// ---------------------------------------------------------------- 登记队列 + 结果表（本方式自有，不借用任何其它解密方式）
constexpr size_t kQueueSlots = 256;
constexpr size_t kResultSlots = 256;
std::mutex g_ioMu;
uint64_t g_queue[kQueueSlots] = {};

struct ResultSlot
{
    uint64_t comp = 0;
    float xyz[3] = {0.0f, 0.0f, 0.0f};
    uint64_t ts = 0;
    uint16_t index = 0;
};
ResultSlot g_results[kResultSlots];

inline uint32_t SlotHash(uint64_t key) noexcept
{
    key ^= key >> 29;
    key *= 0xBF58476D1CE4E5B9ULL;
    key ^= key >> 32;
    return static_cast<uint32_t>(key) & static_cast<uint32_t>(kResultSlots - 1);
}

void StoreResult(uint64_t comp, uint16_t index, const float xyz[3], uint64_t ts)
{
    std::lock_guard<std::mutex> lock(g_ioMu);
    g_results[SlotHash(comp)] = ResultSlot{comp, {xyz[0], xyz[1], xyz[2]}, ts, index};
}

enum Reason : int
{
    DK_OK = 0,
    DK_TIMEOUT,
    DK_UNMAPPED,
    DK_INVALID,
    DK_OTHER,
};

// ---------------------------------------------------------------- Unicorn 钩子
bool ReadGp(uc_engine *uc, uint32_t idx, bool spOn31, uint64_t &out)
{
    out = 0;
    if (idx <= 28)
        return uc_reg_read(uc, UC_ARM64_REG_X0 + idx, &out) == UC_ERR_OK;
    if (idx == 29)
        return uc_reg_read(uc, UC_ARM64_REG_X29, &out) == UC_ERR_OK;
    if (idx == 30)
        return uc_reg_read(uc, UC_ARM64_REG_X30, &out) == UC_ERR_OK;
    if (idx == 31)
    {
        if (!spOn31)
        {
            out = 0; // XZR
            return true;
        }
        return uc_reg_read(uc, UC_ARM64_REG_SP, &out) == UC_ERR_OK;
    }
    return false;
}

bool WriteGp(uc_engine *uc, uint32_t idx, uint64_t value)
{
    if (idx <= 28)
        return uc_reg_write(uc, UC_ARM64_REG_X0 + idx, &value) == UC_ERR_OK;
    if (idx == 29)
        return uc_reg_write(uc, UC_ARM64_REG_X29, &value) == UC_ERR_OK;
    if (idx == 30)
        return uc_reg_write(uc, UC_ARM64_REG_X30, &value) == UC_ERR_OK;
    if (idx == 31)
        return true; // 写 XZR 丢弃
    return false;
}

void HookPacga(uc_engine *uc, uint64_t address, uint32_t size, void *user)
{
    (void)size;
    (void)user;
    uint32_t insn = 0;
    if (uc_mem_read(uc, address, &insn, sizeof(insn)) != UC_ERR_OK)
        return;
    const uint32_t rd = insn & 0x1FU;
    const uint32_t rn = (insn >> 5) & 0x1FU;
    const uint32_t rm = (insn >> 16) & 0x1FU;
    uint64_t vn = 0, vm = 0, vd = 0;
    ReadGp(uc, rn, false, vn);
    ReadGp(uc, rm, true, vm);
    // 优先让目标进程替我们算 PACGA（TwT EXEC_PACGA），拿不到预言机再本机算（v30 掩码修正）。
    if (!CoordDriverBridge::ComputePacga(vn, vm, vd))
        vd = pauth_computepac(vn, vm, {g_w.pacgaLo, g_w.pacgaHi}) & 0xFFFFFFFF00000000ULL;
    WriteGp(uc, rd, vd);
    g_c.pacgaCount.fetch_add(1, std::memory_order_relaxed);
    const uint64_t next = address + 4;
    uc_reg_write(uc, UC_ARM64_REG_PC, &next);
}

// 代码页映射后扫描 PACGA（insn & 0xFFE0FC00 == 0x9AC03000），逐地址挂精确钩子，避免全指令钩子。
void ScanPacga(uint64_t page)
{
    uint32_t insns[1024];
    if (uc_mem_read(g_w.uc, page, insns, sizeof(insns)) != UC_ERR_OK)
        return;
    constexpr uint32_t kPacgaMask = 0xFFE0FC00U;
    constexpr uint32_t kPacgaOp = 0x9AC03000U;
    for (size_t i = 0; i < 1024; ++i)
    {
        if ((insns[i] & kPacgaMask) != kPacgaOp)
            continue;
        const uint64_t at = page + i * 4;
        uc_hook h{};
        if (uc_hook_add(g_w.uc, &h, UC_HOOK_CODE, reinterpret_cast<void *>(&HookPacga), nullptr, at, at) == UC_ERR_OK)
            g_w.hooks.push_back(h);
    }
}

bool HookMemInvalid(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value, void *user)
{
    (void)size;
    (void)value;
    (void)user;
    if (type != UC_MEM_READ_UNMAPPED && type != UC_MEM_WRITE_UNMAPPED && type != UC_MEM_FETCH_UNMAPPED)
        return false;
    const uint64_t page = address & ~0xFFFULL;
    uint8_t buf[0x1000];
    std::memset(buf, 0, sizeof(buf));
    if (!CoordDriverBridge::Read(page, buf, sizeof(buf)))
    {
        g_c.failUnmapped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    if (uc_mem_map(uc, page, 0x1000, UC_PROT_ALL) != UC_ERR_OK)
        return false;
    if (uc_mem_write(uc, page, buf, sizeof(buf)) != UC_ERR_OK)
    {
        uc_mem_unmap(uc, page, 0x1000);
        return false;
    }
    const bool code = (type == UC_MEM_FETCH_UNMAPPED);
    g_w.pages[page] |= code ? kPageCode : 0u;
    if (code)
    {
        g_c.codePages.fetch_add(1, std::memory_order_relaxed);
        ScanPacga(page);
    }
    return true;
}

void HookTrampoline(uc_engine *uc, uint64_t address, uint32_t size, void *user)
{
    (void)address;
    (void)size;
    (void)user;
    g_returned = true;
    uc_emu_stop(uc);
}

inline uint64_t ReadCtrEl0()
{
    uint64_t v = 0;
    asm volatile("mrs %0, ctr_el0" : "=r"(v));
    return v;
}
inline uint64_t ReadCntfrqEl0()
{
    uint64_t v = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}
inline uint64_t ReadCntvct()
{
    uint64_t v = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

// EL0 可读的计数器/缓存寄存器用宿主真实值；其它（含 TPIDR_EL0）放行给 Unicorn 原生执行。
uint32_t HookMrs(uc_engine *uc, uc_arm64_reg reg, const uc_arm64_cp_reg *cpReg, void *user)
{
    (void)user;
    if (cpReg == nullptr || cpReg->op0 != 3 || cpReg->op1 != 3)
        return 0;
    uint64_t v = 0;
    if (cpReg->crn == 0 && cpReg->crm == 0 && cpReg->op2 == 1)
        v = ReadCtrEl0();
    else if (cpReg->crn == 14 && cpReg->crm == 0 && cpReg->op2 == 0)
        v = ReadCntfrqEl0();
    else if (cpReg->crn == 14 && cpReg->crm == 0 && (cpReg->op2 == 2 || cpReg->op2 == 6))
        v = ReadCntvct();
    else
        return 0;
    uc_reg_write(uc, reg, &v);
    return 1;
}

// SVC：只模拟 getpid/gettid（gettid 必须等于 GameThread，开源合约），其余系统调用一律回 0。
void HookIntr(uc_engine *uc, uint32_t intno, void *user)
{
    (void)user;
    if (intno != 2) // AArch64 EXCP_SWI == 2
    {
        uc_emu_stop(uc);
        return;
    }
    uint64_t nr = 0;
    uc_reg_read(uc, UC_ARM64_REG_X8, &nr);
    uint64_t ret = 0;
    if (nr == 172) // getpid
        ret = static_cast<uint64_t>(static_cast<int64_t>(g_w.pid));
    else if (nr == 178) // gettid
        ret = static_cast<uint64_t>(static_cast<int64_t>(
            g_w.gameThreadTid > 0 ? g_w.gameThreadTid : g_w.pid));
    else
        g_c.svcCount.fetch_add(1, std::memory_order_relaxed);
    uc_reg_write(uc, UC_ARM64_REG_X0, &ret);
    uint64_t pc = 0;
    uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
    uint32_t insn = 0;
    if (uc_mem_read(uc, pc, &insn, sizeof(insn)) == UC_ERR_OK && (insn & 0xFFE0001FU) == 0xD4000001U)
    {
        pc += 4;
        uc_reg_write(uc, UC_ARM64_REG_PC, &pc);
    }
}

// ---------------------------------------------------------------- 引擎与附着
void SetError(const char *format, ...)
{
    std::lock_guard<std::mutex> lock(g_shared.mu);
    va_list ap;
    va_start(ap, format);
    std::vsnprintf(g_shared.lastError, sizeof(g_shared.lastError), format, ap);
    va_end(ap);
}

void CloseEngine()
{
    if (g_w.uc != nullptr)
    {
        uc_close(g_w.uc);
        g_w.uc = nullptr;
    }
    g_w.hooks.clear();
    g_w.pages.clear();
    g_engineReady.store(false, std::memory_order_relaxed);
}

bool EnsureEngine()
{
    if (g_w.uc != nullptr)
        return true;
    uc_engine *uc = nullptr;
    uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc);
    if (err != UC_ERR_OK)
    {
        SetError("uc_open FAIL: %s", uc_strerror(err));
        return false;
    }
    uc_ctl_set_cpu_model(uc, UC_CPU_ARM64_MAX);

    err = uc_mem_map(uc, kStackBase, kStackSize, UC_PROT_READ | UC_PROT_WRITE);
    if (err != UC_ERR_OK)
    {
        SetError("stack map FAIL: %s", uc_strerror(err));
        uc_close(uc);
        return false;
    }
    err = uc_mem_map(uc, kTrampoline, 0x1000, UC_PROT_ALL);
    if (err != UC_ERR_OK)
    {
        SetError("trampoline map FAIL: %s", uc_strerror(err));
        uc_close(uc);
        return false;
    }
    const uint32_t nop = 0xD503201FU;
    uc_mem_write(uc, kTrampoline, &nop, sizeof(nop));

    uc_hook h{};
    err = uc_hook_add(uc, &h, UC_HOOK_CODE, reinterpret_cast<void *>(&HookTrampoline), nullptr, kTrampoline, kTrampoline);
    if (err != UC_ERR_OK)
    {
        SetError("trampoline hook FAIL: %s", uc_strerror(err));
        uc_close(uc);
        return false;
    }
    g_w.hooks.push_back(h);

    err = uc_hook_add(uc, &h,
                      UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                      reinterpret_cast<void *>(&HookMemInvalid), nullptr, 1, 0);
    if (err != UC_ERR_OK)
    {
        SetError("mem hook FAIL: %s", uc_strerror(err));
        uc_close(uc);
        return false;
    }
    g_w.hooks.push_back(h);

    err = uc_hook_add(uc, &h, UC_HOOK_INSN, reinterpret_cast<void *>(&HookMrs), nullptr, 1, 0, UC_ARM64_INS_MRS);
    if (err != UC_ERR_OK)
    {
        SetError("mrs hook FAIL: %s", uc_strerror(err));
        uc_close(uc);
        return false;
    }
    g_w.hooks.push_back(h);

    err = uc_hook_add(uc, &h, UC_HOOK_INTR, reinterpret_cast<void *>(&HookIntr), nullptr, 1, 0);
    if (err != UC_ERR_OK)
    {
        SetError("intr hook FAIL: %s", uc_strerror(err));
        uc_close(uc);
        return false;
    }
    g_w.hooks.push_back(h);

    g_w.uc = uc;
    g_engineReady.store(true, std::memory_order_relaxed);
    EMU_LOGI("dynkey: unicorn engine ready (cpu=max, stack=0x%llX+0x%llX, trampoline=0x%llX)",
             static_cast<unsigned long long>(kStackBase),
             static_cast<unsigned long long>(kStackSize),
             static_cast<unsigned long long>(kTrampoline));
    return true;
}

void WorkerAttach(uint32_t gen)
{
    CloseEngine();
    g_w.cache.clear();
    {
        std::lock_guard<std::mutex> lock(g_shared.mu);
        g_w.gen = gen;
        g_w.pid = g_shared.pid;
        g_w.libUE4 = g_shared.libUE4;
    }
    g_w.bridgeConfigured = false;
    g_w.callSiteLogged = false;
    g_w.decryptFn = 0;
    g_w.tls = 0;
    g_w.pacgaLo = 0;
    g_w.pacgaHi = 0;
    g_w.gameThreadTid = 0;
    g_decryptFn.store(0, std::memory_order_relaxed);
    g_tls.store(0, std::memory_order_relaxed);
    g_gameThreadTid.store(0, std::memory_order_relaxed);
    g_pipelineOk.store(false, std::memory_order_relaxed);
    g_attached.store(true, std::memory_order_relaxed);
    EMU_LOGI("dynkey: attach pid=%d libUE4=0x%llX（无断点：只读内存 + Unicorn 离线解密）",
             static_cast<int>(g_w.pid),
             static_cast<unsigned long long>(g_w.libUE4));
}

// 解析管线：decryptFn / mode / GameThread 环境。返回 false 表示暂不可解密（大厅、版本不符等）。
bool ResolvePipeline()
{
    if (!g_w.bridgeConfigured)
    {
        if (!emu::ConfigureDriverBridge(g_w.pid))
        {
            SetError("driver bridge configure FAIL");
            g_pipelineOk.store(false, std::memory_order_relaxed);
            return false;
        }
        g_w.bridgeConfigured = true;
    }

    CoordDriverBridge::Environment env{};
    if (CoordDriverBridge::GetGameThreadEnvironment(env))
    {
        g_w.tls = env.tls;
        g_w.pacgaLo = env.pacgaLo;
        g_w.pacgaHi = env.pacgaHi;
    }
    g_w.gameThreadTid = emu::FindGameThreadTid(g_w.pid);
    g_tls.store(g_w.tls, std::memory_order_relaxed);
    g_gameThreadTid.store(static_cast<uint64_t>(static_cast<int64_t>(g_w.gameThreadTid)), std::memory_order_relaxed);

    uint64_t fn = 0;
    uint8_t mode = 0;
    if (!CoordDriverBridge::Read(g_w.libUE4 + kPipelineFnSlot, &fn, sizeof(fn)) ||
        !CoordDriverBridge::Read(g_w.libUE4 + kPipelineModeSlot, &mode, sizeof(mode)))
    {
        SetError("pipeline read FAIL (libUE4+0x200beb60/68)");
        g_pipelineOk.store(false, std::memory_order_relaxed);
        return false;
    }
    const bool ok = mode == kPipelineModeDecrypt && fn >= 0x10000ULL && fn < 0x0001000000000000ULL;
    if (ok && fn != g_w.decryptFn)
    {
        CloseEngine(); // 入口地址变化（新进程 / 重映射）：丢弃旧页缓存，按新入口重建
        EMU_LOGI("dynkey: pipeline OK decryptFn=0x%llX mode=%u gameThread=%d tls=0x%llX pacgaKey=%s",
                 static_cast<unsigned long long>(fn),
                 static_cast<unsigned>(mode),
                 static_cast<int>(g_w.gameThreadTid),
                 static_cast<unsigned long long>(g_w.tls),
                 (g_w.pacgaLo != 0 || g_w.pacgaHi != 0) ? "yes" : "no(oracle)");
    }
    if (!ok && (mode != g_pipelineMode.load(std::memory_order_relaxed) || fn != g_decryptFn.load(std::memory_order_relaxed)))
    {
        EMU_LOGW("dynkey: pipeline not ready: mode=%u (expect %u) decryptFn=0x%llX —— 解密分支未启用，等待进局",
                 static_cast<unsigned>(mode),
                 static_cast<unsigned>(kPipelineModeDecrypt),
                 static_cast<unsigned long long>(fn));
    }
    g_w.decryptFn = ok ? fn : 0;
    g_decryptFn.store(fn, std::memory_order_relaxed);
    g_pipelineMode.store(mode, std::memory_order_relaxed);
    g_pipelineOk.store(ok, std::memory_order_relaxed);

    if (!g_w.callSiteLogged)
    {
        g_w.callSiteLogged = true;
        uint32_t blr = 0, b = 0;
        const bool r1 = CoordDriverBridge::Read(g_w.libUE4 + kCallSiteBlrOff, &blr, sizeof(blr));
        const bool r2 = CoordDriverBridge::Read(g_w.libUE4 + kCallSiteBOff, &b, sizeof(b));
        EMU_LOGI("dynkey: call-site libUE4+0x10451E3C=%s0x%08X (expect blr x8 0xD63F0100) "
                 "+0x10451E40=%s0x%08X (expect b 0x17FFFFB8)",
                 r1 ? "" : "?", blr, r2 ? "" : "?", b);
        if ((r1 && blr != kCallSiteBlrInsn) || (r2 && b != kCallSiteBInsn))
            EMU_LOGW("dynkey: 调用点指令字与本版不一致（游戏更新？），decryptFn 槽与调用约定需重验");
    }
    return ok;
}

// ---------------------------------------------------------------- 解密
Reason RunDecrypt(uint64_t comp, const uint8_t cipher[16], float out[3])
{
    if (!EnsureEngine())
        return DK_OTHER;
    uc_engine *uc = g_w.uc;

    // 清掉上一轮的数据页（保留代码页），让懒映射重新从目标进程读取最新内存。
    for (auto it = g_w.pages.begin(); it != g_w.pages.end();)
    {
        if ((it->second & kPageCode) != 0)
        {
            ++it;
            continue;
        }
        uc_mem_unmap(uc, it->first, 0x1000);
        it = g_w.pages.erase(it);
    }

    const uint64_t zero = 0;
    for (uint64_t i = 1; i <= 28; ++i)
        uc_reg_write(uc, UC_ARM64_REG_X0 + static_cast<int>(i), &zero);
    uint64_t x0 = comp + QingQingliyuanFEnc::kCompTransformHandlerOff; // &handler（Index/bEnc/flags）
    uint64_t lr = kTrampoline;
    uint64_t sp = kStackSp;
    uint64_t tls = g_w.tls;
    uc_reg_write(uc, UC_ARM64_REG_X0, &x0);
    uc_reg_write(uc, UC_ARM64_REG_LR, &lr);
    uc_reg_write(uc, UC_ARM64_REG_SP, &sp);
    uc_reg_write(uc, UC_ARM64_REG_TPIDR_EL0, &tls);
    uc_reg_write(uc, UC_ARM64_REG_Q0, cipher); // Q0 = 密文 16B（与 0x10451CFC 的 ldur q0,[x0,#-0x18] 一致）

    g_returned = false;
    const uint64_t unmappedBefore = g_c.failUnmapped.load(std::memory_order_relaxed);
    const uc_err err = uc_emu_start(uc, g_w.decryptFn, 0, kEmuTimeoutUs, kMaxInsns);
    if (!g_returned)
    {
        size_t timedOut = 0;
        // Unicorn 2：超时不是 uc_err（uc_emu_start 仍可能回 OK），要用 UC_QUERY_TIMEOUT 查询。
        uc_query(uc, UC_QUERY_TIMEOUT, &timedOut);
        if (timedOut != 0)
            return DK_TIMEOUT;
        if (g_c.failUnmapped.load(std::memory_order_relaxed) != unmappedBefore)
            return DK_UNMAPPED;
        SetError("uc_emu_start FAIL: %s (pc 未回到 trampoline)", uc_strerror(err));
        return DK_OTHER;
    }
    uint8_t q0[16];
    uc_reg_read(uc, UC_ARM64_REG_Q0, q0);
    std::memcpy(out, q0, 12);
    if (!QingQingliyuanFEnc::IsValidWorldCoord(out))
        return DK_INVALID;
    return DK_OK;
}

bool ProcessComponent(uint64_t comp)
{
    const uint64_t now = NowMs();
    WorkerState::Cache &c = g_w.cache[comp];
    if (c.backoffUntil > now)
        return false;

    uint32_t rawHandler = 0;
    uint8_t cipher[16];
    if (!CoordDriverBridge::Read(comp + QingQingliyuanFEnc::kCompTransformHandlerOff, &rawHandler, sizeof(rawHandler)) ||
        !CoordDriverBridge::Read(comp + QingQingliyuanFEnc::kCompTranslationOff, cipher, sizeof(cipher)))
    {
        g_c.failOther.fetch_add(1, std::memory_order_relaxed);
        g_c.fail.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    const QingQingliyuanFEnc::FEncHandler h =
        QingQingliyuanFEnc::DecodeFEncHandler(rawHandler);
    if (!h.IsEncrypted())
    {
        g_c.plainSkips.fetch_add(1, std::memory_order_relaxed);
        c.valid = false;
        return false;
    }

    float plain[3] = {0.0f, 0.0f, 0.0f};
    bool fresh = false;
    if (c.valid && std::memcmp(c.cipher, cipher, sizeof(cipher)) == 0 && now - c.ts < kCacheReuseMs)
    {
        std::memcpy(plain, c.plain, sizeof(plain));
        g_c.cacheHits.fetch_add(1, std::memory_order_relaxed);
    }
    else
    {
        g_c.runs.fetch_add(1, std::memory_order_relaxed);
        const auto t0 = std::chrono::steady_clock::now();
        const Reason r = RunDecrypt(comp, cipher, plain);
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
        g_c.emuTotalUs.fetch_add(static_cast<uint64_t>(us), std::memory_order_relaxed);
        if (r != DK_OK)
        {
            g_c.fail.fetch_add(1, std::memory_order_relaxed);
            switch (r)
            {
            case DK_TIMEOUT: g_c.failTimeout.fetch_add(1, std::memory_order_relaxed); break;
            case DK_UNMAPPED: g_c.failUnmapped.fetch_add(1, std::memory_order_relaxed); break;
            case DK_INVALID: g_c.failInvalid.fetch_add(1, std::memory_order_relaxed); break;
            default: g_c.failOther.fetch_add(1, std::memory_order_relaxed); break;
            }
            const uint64_t fails = g_c.fail.load(std::memory_order_relaxed);
            if (fails <= 8 || (fails & 0x3F) == 0)
            {
                const float *cf = reinterpret_cast<const float *>(cipher);
                EMU_LOGW("dynkey: FAIL#%llu comp=0x%llX idx=0x%04X cipher=(%.2f,%.2f,%.2f) reason=%s %lldus pages=%zu",
                         static_cast<unsigned long long>(fails),
                         static_cast<unsigned long long>(comp),
                         static_cast<unsigned>(h.index),
                         cf[0], cf[1], cf[2],
                         r == DK_TIMEOUT ? "timeout" : r == DK_UNMAPPED ? "unmapped-read"
                                       : r == DK_INVALID ? "invalid-coord" : "other",
                         static_cast<long long>(us),
                         g_w.pages.size());
            }
            ++c.fails;
            if (c.fails >= kFailBackoff)
            {
                c.fails = 0;
                c.backoffUntil = now + kBackoffMs;
            }
            return false;
        }
        c.valid = true;
        std::memcpy(c.cipher, cipher, sizeof(c.cipher));
        std::memcpy(c.plain, plain, sizeof(c.plain));
        c.ts = now;
        c.fails = 0;
        fresh = true;
        g_c.ok.fetch_add(1, std::memory_order_relaxed);
    }

    StoreResult(comp, h.index, plain, now);
    {
        g_c.stored.fetch_add(1, std::memory_order_relaxed);
    }
    if (fresh)
    {
        const uint64_t ok = g_c.ok.load(std::memory_order_relaxed);
        if (ok <= 8 || (ok & 0xFF) == 0)
        {
            const float *cf = reinterpret_cast<const float *>(cipher);
            EMU_LOGI("dynkey: OK#%llu comp=0x%llX idx=0x%04X cipher=(%.2f,%.2f,%.2f) -> plain=(%.1f,%.1f,%.1f)",
                     static_cast<unsigned long long>(ok),
                     static_cast<unsigned long long>(comp),
                     static_cast<unsigned>(h.index),
                     cf[0], cf[1], cf[2],
                     plain[0], plain[1], plain[2]);
        }
    }
    return true;
}

void WorkerLoop()
{
    while (!g_exit.load(std::memory_order_relaxed))
    {
        const uint64_t t0 = NowMs();
        uint32_t gen = 0;
        {
            std::lock_guard<std::mutex> lock(g_shared.mu);
            gen = g_shared.gen;
        }
        if (gen != g_w.gen)
            WorkerAttach(gen);
        if (ResolvePipeline())
        {
            uint64_t comps[kMaxPerCycle];
            size_t n = 0;
            {
                std::lock_guard<std::mutex> lock(g_ioMu);
                for (size_t i = 0; i < kQueueSlots && n < kMaxPerCycle; ++i)
                {
                    if (g_queue[i] != 0)
                    {
                        comps[n++] = g_queue[i];
                        g_queue[i] = 0;
                    }
                }
            }
            g_c.queued.store(static_cast<uint32_t>(n), std::memory_order_relaxed);
            uint32_t backoff = 0;
            for (size_t i = 0; i < n; ++i)
            {
                if (g_exit.load(std::memory_order_relaxed))
                    break;
                if (!ProcessComponent(comps[i]))
                {
                    auto it = g_w.cache.find(comps[i]);
                    if (it != g_w.cache.end() && it->second.backoffUntil > NowMs())
                        ++backoff;
                }
            }
            g_c.backoff.store(backoff, std::memory_order_relaxed);
            if (g_w.cache.size() > 1024)
            {
                const uint64_t now = NowMs();
                for (auto it = g_w.cache.begin(); it != g_w.cache.end();)
                {
                    if (now - it->second.ts > 10000ULL)
                        it = g_w.cache.erase(it);
                    else
                        ++it;
                }
            }
        }
        const uint64_t dt = NowMs() - t0;
        if (dt < kWorkerPeriodMs)
            std::this_thread::sleep_for(std::chrono::milliseconds(kWorkerPeriodMs - dt));
    }
}

void StartWorker()
{
    if (g_started.load(std::memory_order_relaxed))
        return;
    g_exit.store(false, std::memory_order_relaxed);
    if (g_worker.joinable())
        g_worker.join();
    g_worker = std::thread(WorkerLoop);
    g_started.store(true, std::memory_order_relaxed);
}

void StopWorker()
{
    if (!g_started.load(std::memory_order_relaxed))
        return;
    g_exit.store(true, std::memory_order_relaxed);
    if (g_worker.joinable())
        g_worker.join();
    g_started.store(false, std::memory_order_relaxed);
    CloseEngine(); // 工作线程已退出，引擎可在此释放
    g_w.cache.clear();
    g_w.gen = 0;
    {
        std::lock_guard<std::mutex> lock(g_ioMu);
        for (size_t i = 0; i < kQueueSlots; ++i)
            g_queue[i] = 0;
        for (size_t i = 0; i < kResultSlots; ++i)
            g_results[i] = ResultSlot{};
    }
    g_attached.store(false, std::memory_order_relaxed);
    g_pipelineOk.store(false, std::memory_order_relaxed);
}

} // namespace

void EnqueueComponent(uint64_t component) noexcept
{
    constexpr uint64_t kPtrMask = 0x00FFFFFFFFFFFFFFULL;
    const uint64_t clean = component & kPtrMask;
    if (clean < 0x10000001ULL || clean > 0xFFFFFFFFFFULL || (clean & 7ULL) != 0ULL)
        return;
    // 固定槽：同一组件反复登记只占一槽；哈希冲突时后到者覆盖，前者下一帧会被再次登记。
    const uint32_t idx = SlotHash(clean) & static_cast<uint32_t>(kQueueSlots - 1);
    std::lock_guard<std::mutex> lock(g_ioMu);
    g_queue[idx] = clean;
}

bool Lookup(uint64_t component, float out[3], uint64_t maxAgeMs, uint64_t *ageMs) noexcept
{
    constexpr uint64_t kPtrMask = 0x00FFFFFFFFFFFFFFULL;
    const uint64_t clean = component & kPtrMask;
    if (out == nullptr || clean == 0)
        return false;
    const uint64_t now = NowMs();
    ResultSlot slot{};
    {
        std::lock_guard<std::mutex> lock(g_ioMu);
        slot = g_results[SlotHash(clean)];
    }
    g_c.lookups.fetch_add(1, std::memory_order_relaxed);
    if (slot.comp != clean || slot.ts == 0 || now < slot.ts || now - slot.ts > maxAgeMs)
        return false;
    out[0] = slot.xyz[0];
    out[1] = slot.xyz[1];
    out[2] = slot.xyz[2];
    if (ageMs != nullptr)
        *ageMs = now - slot.ts;
    g_c.lookupHits.fetch_add(1, std::memory_order_relaxed);
    return true;
}

void Tick(bool enabled, pid_t pid, uint64_t libUE4)
{
    if (!enabled || pid <= 0 || libUE4 == 0)
    {
        if (g_started.load(std::memory_order_relaxed))
        {
            StopWorker();
            EMU_LOGI("dynkey: OFF（method=%d），停止模拟线程", config.decrypt_method);
        }
        std::lock_guard<std::mutex> lock(g_shared.mu);
        g_shared.wanted = false;
        return;
    }

    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(g_shared.mu);
        g_shared.wanted = true;
        if (pid != g_shared.pid || libUE4 != g_shared.libUE4)
        {
            g_shared.pid = pid;
            g_shared.libUE4 = libUE4;
            ++g_shared.gen;
            changed = true;
        }
    }
    if (changed)
    {
        std::lock_guard<std::mutex> lock(g_shared.mu);
        g_shared.lastError[0] = '\0';
    }
    StartWorker();
}

void Reset()
{
    StopWorker();
    std::lock_guard<std::mutex> lock(g_shared.mu);
    g_shared.pid = 0;
    g_shared.libUE4 = 0;
    ++g_shared.gen;
    g_shared.wanted = false;
    g_shared.lastError[0] = '\0';
}

Status GetStatus()
{
    Status s{};
    {
        std::lock_guard<std::mutex> lock(g_shared.mu);
        s.wanted = g_shared.wanted;
        std::snprintf(s.lastError, sizeof(s.lastError), "%s", g_shared.lastError);
    }
    s.attached = g_attached.load(std::memory_order_relaxed);
    s.engineReady = g_engineReady.load(std::memory_order_relaxed);
    s.pipelineOk = g_pipelineOk.load(std::memory_order_relaxed);
    s.pipelineMode = g_pipelineMode.load(std::memory_order_relaxed);
    s.decryptFn = g_decryptFn.load(std::memory_order_relaxed);
    s.gameThreadTid = g_gameThreadTid.load(std::memory_order_relaxed);
    s.tls = g_tls.load(std::memory_order_relaxed);
    s.runs = g_c.runs.load(std::memory_order_relaxed);
    s.ok = g_c.ok.load(std::memory_order_relaxed);
    s.cacheHits = g_c.cacheHits.load(std::memory_order_relaxed);
    s.fail = g_c.fail.load(std::memory_order_relaxed);
    s.failTimeout = g_c.failTimeout.load(std::memory_order_relaxed);
    s.failUnmapped = g_c.failUnmapped.load(std::memory_order_relaxed);
    s.failInvalid = g_c.failInvalid.load(std::memory_order_relaxed);
    s.failOther = g_c.failOther.load(std::memory_order_relaxed);
    s.plainSkips = g_c.plainSkips.load(std::memory_order_relaxed);
    s.stored = g_c.stored.load(std::memory_order_relaxed);
    s.codePages = g_c.codePages.load(std::memory_order_relaxed);
    s.pacgaCount = g_c.pacgaCount.load(std::memory_order_relaxed);
    s.svcCount = g_c.svcCount.load(std::memory_order_relaxed);
    s.queued = g_c.queued.load(std::memory_order_relaxed);
    s.backoff = g_c.backoff.load(std::memory_order_relaxed);
    s.lookups = g_c.lookups.load(std::memory_order_relaxed);
    s.lookupHits = g_c.lookupHits.load(std::memory_order_relaxed);
    s.avgEmuUs = s.runs != 0 ? g_c.emuTotalUs.load(std::memory_order_relaxed) / s.runs : 0;
    return s;
}

void SetLastError(const char *format, ...)
{
    std::lock_guard<std::mutex> lock(g_shared.mu);
    va_list ap;
    va_start(ap, format);
    std::vsnprintf(g_shared.lastError, sizeof(g_shared.lastError), format, ap);
    va_end(ap);
}

} // namespace dynkey
} // namespace emu
