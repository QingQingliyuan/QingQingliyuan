#pragma once

// v106/v107: 外部模拟解密·动态取钥（decrypt_method=3，无断点）。
//
// 独立性：本方式与其它解密方式之间没有数据依赖——
//   - 不安装任何硬件断点（全程不调用 twt_bp_*），不借用断点解密3 的采样器或坐标表；
//   - 组件指针由 ESP 的 Actor 循环直接登记（EnqueueComponent），结果由 ESP 直接查询（Lookup）；
//   - 只与其它方式共用 fenc_fields.h 里的纯格式定义（字段偏移 / FEncHandler / 坐标合法性）。
// 只读：只做驱动读内存与 Unicorn 内部内存，不写目标进程一个字节。
//
// 流程：
//   1) 读 libUE4+0x200beb60 取 decryptFn（每进程动态，ACE 匿名 RWX 区）、+0x200beb68 读 mode（==2 才解密）；
//   2) 工作线程对登记的组件读 component+0x220 的 16B 密文与 +0x238 的 handler（非密文态跳过）；
//   3) Unicorn 按真实调用约定运行 decryptFn：X0 = component+0x238、Q0 = 密文 → 返回后 Q0 低 12B = 明文平移；
//   4) 经 IsValidWorldCoord 校验后写入本方式自己的结果表，ESP 用 Lookup 取用并交给统一的坐标门禁
//      （跳变抑制 / Last-Good Hold / 明文交叉校验）——那是坐标层面的校验，不是数据来源。

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace emu
{
namespace dynkey
{

struct Status
{
    bool wanted = false;         // 解密页选了本方式
    bool attached = false;       // pid + libUE4 已就绪，工作线程已接管
    bool engineReady = false;    // Unicorn 引擎已建好
    bool pipelineOk = false;     // mode==2 且 decryptFn 非空
    uint8_t pipelineMode = 0;
    uint64_t decryptFn = 0;
    uint64_t gameThreadTid = 0;
    uint64_t tls = 0;
    uint64_t runs = 0;           // Unicorn 实际执行次数
    uint64_t ok = 0;             // 解出并通过 IsValidWorldCoord
    uint64_t cacheHits = 0;      // 密文未变，复用上次结果
    uint64_t fail = 0;           // 失败合计
    uint64_t failTimeout = 0;
    uint64_t failUnmapped = 0;   // 懒映射读目标页失败
    uint64_t failInvalid = 0;    // 结果未过 IsValidWorldCoord
    uint64_t failOther = 0;
    uint64_t plainSkips = 0;     // 登记时 handler 已是明文
    uint64_t stored = 0;         // 写入结果表次数
    uint64_t lookups = 0;        // ESP 查询次数
    uint64_t lookupHits = 0;
    uint64_t codePages = 0;
    uint64_t pacgaCount = 0;
    uint64_t svcCount = 0;
    uint64_t avgEmuUs = 0;       // 单次模拟平均耗时（微秒）
    uint32_t queued = 0;         // 本轮取到的待处理组件数
    uint32_t backoff = 0;        // 处于失败退避的组件数
    char lastError[160] = {};
};

// ESP 每帧对需要解密的 Root/Mesh 组件登记（固定槽去重，可反复调用）。
void EnqueueComponent(uint64_t component) noexcept;
// 查询某组件最近解出的明文平移；返回 false 表示没有（或已过期 maxAgeMs）。
bool Lookup(uint64_t component, float out[3], uint64_t maxAgeMs = 1500, uint64_t *ageMs = nullptr) noexcept;

// 每帧由 main() 调用；内部按需启动/停止工作线程（40ms 节拍），渲染线程从不执行 Unicorn。
void Tick(bool enabled, pid_t pid, uint64_t libUE4);
void Reset();
Status GetStatus();
void SetLastError(const char *format, ...);

} // namespace dynkey
} // namespace emu
