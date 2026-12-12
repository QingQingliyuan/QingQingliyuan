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
	uint64_t keyOffset = 0;
	int64_t indexOffset = 0;
	uint32_t poolOffset = 0;
	uint32_t ringOffset = 0;
	uint64_t coordOk = 0;
	uint64_t coordFail = 0;
	uint64_t pacgaOk = 0;
	uint64_t pacgaFail = 0;
	char lastError[160] = {};
};

// Called every frame from main(); throttles internally.
void Tick(pid_t pid, uintptr_t libUE4);
void Reset();
Status GetStatus();
void SetLastError(const char *format, ...);
}
