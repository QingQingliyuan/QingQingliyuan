#pragma once

#include <cstdint>
#include <sys/types.h>

namespace emu
{
// Snapshot for the 解密 page: everything the tester needs to see whether the
// external-emulation pipeline is alive, without pulling the log file.
struct Status
{
	bool wanted = false;        // config: 解密方式=外部模拟 且 已开启
	bool attached = false;      // 拿到 pid + libUE4
	bool bridgeReady = false;   // CoordDriverBridge 已注册
	int candidates = 0;         // BridgeLocator 候选数
	bool probeOk = false;       // FindDec + Unicorn 参数准备成功
	bool unicornReady = false;
	bool paramsReady = false;
	// v20: 0=未就绪 / 1=明文直读 / 2=桥仿真
	int mode = 0;
	uint64_t keyOffset = 0;
	int64_t indexOffset = 0;
	uint32_t poolOffset = 0;
	uint32_t ringOffset = 0;
	uint64_t coordOk = 0;
	uint64_t coordFail = 0;
	uint64_t pacgaOk = 0;
	uint64_t pacgaFail = 0;
	uint64_t componentHint = 0;   // 用于初始化的 scene component（自动抓取或文件提示）
	bool autoHint = false;        // true = 由玩家 Actor 自动抓取
	int probeAttempts = 0;        // 已经跑过几次桥扫描/Probe
	char lastError[160] = {};
};

// Called every frame from main(); throttles internally.
void Tick(pid_t pid, uintptr_t libUE4);
void Reset();
// 手动重试：清掉扫描退避与缓存，下一次 Tick 立即重新 BridgeLocator + Probe。
void RetryNow();
// v106 动态取钥（无断点外部模拟）复用：把驱动读取 / GameThread TLS / PACGA 回调注册到
// CoordDriverBridge；以及查 GameThread 的 tid。不安装任何断点。
bool ConfigureDriverBridge(pid_t pid);
pid_t FindGameThreadTid(pid_t pid);
Status GetStatus();
void SetLastError(const char *format, ...);
// 玩家 Actor 的 RootComponent：第一次拿到有效指针时自动作为解密入口，
// 并写入 /sdcard/emu_component.txt，下次启动直接复用。
void SetComponentHint(uint64_t component);
// 外部模拟解密：只在 Probe 成功（paramsReady）后才真正读坐标。
bool TryReadCoordinate(uint64_t component, float &x, float &y, float &z);
// 该 component 在最近一次 Emu 探测中因世界坐标越界/哨兵值被拒（用于跳过重复无意义回退）。
bool IsComponentOutOfRange(uint64_t component);
}
