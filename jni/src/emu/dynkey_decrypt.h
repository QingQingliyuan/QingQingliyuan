#pragma once

// v106: 外部模拟解密·动态取钥（decrypt_method=8，无断点）。
//
// 不安装任何硬件断点（全程不调用 twt_bp_*），只做三件事：
//   1) 读 libUE4+0x200beb60 取 decryptFn 指针（每进程动态，位于 ACE 匿名 RWX 区
//      [anon:objects_external_alloc]）、+0x200beb68 读 mode（只有 ==2 才走解密分支）；
//   2) 采样层（bp_sample.cpp）把「坐标表无记录或记录已老」的 Root/Mesh 组件登记到队列；
//   3) 工作线程读 component+0x220 的 16B 密文与 +0x238 的 handler，用 Unicorn 按真实调用
//      约定运行 decryptFn：X0 = component+0x238、Q0 = 密文 → 返回后 Q0 低 12B = 明文平移。
//      结果经 IsValidWorldCoord 校验后写入与断点解密3 相同的坐标表（同四份键），
//      下游（跳变抑制 / Last-Good Hold / 30m 明文交叉校验 / 队伍粘滞 / 绘制）完全复用。
//
// 本会话已验证的事实（emu_m3_live_2228 / new_match_2325_cipher / ag_out_2328 report_v52）：
//   - 密文组件 handler：Index=0x0003..0x006E、bEnc=1；密文 translation 恒为 (-a, +a, -(a+816))；
//   - 0x10451E3C 处 blr x8 调用 decryptFn 后 Q0 即明文（断点解密3 真机验证）；
//   - 旧 method=3 的「可写槽 + MADD」打分定位在本版失效，入口必须从 +0x200beb60 槽读取。

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace emu
{
namespace dynkey
{

struct Status
{
    bool wanted = false;         // config.decrypt_method == 8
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
    uint64_t failInvalid = 0;    // 结果未过 IsValidWorldCoord（仍是密文形态/非世界坐标）
    uint64_t failOther = 0;
    uint64_t plainSkips = 0;     // 登记时 handler 已是明文
    uint64_t stored = 0;         // 写入坐标表次数
    uint64_t codePages = 0;
    uint64_t pacgaCount = 0;
    uint64_t svcCount = 0;
    uint64_t avgEmuUs = 0;       // 近期单次模拟平均耗时（微秒）
    uint32_t queued = 0;         // 本轮取到的待处理组件数
    uint32_t backoff = 0;        // 处于失败退避的组件数
    char lastError[160] = {};
};

// 每帧由 main() 调用；内部按需启动/停止工作线程（40ms 节拍），渲染线程从不执行 Unicorn。
void Tick(bool enabled, pid_t pid, uint64_t libUE4);
void Reset();
Status GetStatus();
void SetLastError(const char *format, ...);

} // namespace dynkey
} // namespace emu
