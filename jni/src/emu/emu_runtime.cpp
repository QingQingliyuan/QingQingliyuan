#include "emu_runtime.h"

#include "coord_decrypt.h"
#include "coord_driver_bridge.h"
#include "emu_log.h"
#include "Assistinclude/Dec/BridgeLocator.h"

#include "config.h"
#include "driver/driver.h"

#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <atomic>
#include <chrono>
#include <dirent.h>
#include <mutex>
#include <thread>
#include <unistd.h>
#include <unordered_set>

namespace
{
pid_t g_pid = 0;
uint64_t g_base = 0;
bool g_configured = false;
bool g_attachedLogged = false;
bool g_enabledLogged = false;
bool g_waitingLogged = false;
uint64_t g_component = 0;
bool g_componentAuto = false;
int g_probeAttempts = 0;
uint64_t g_lastDiscoveryMs = 0;
uint64_t g_lastCoordMs = 0;
uint64_t g_lastWarnMs = 0;
uint64_t g_lastScanLogMs = 0;
// v24: 密文状态与 enc 日志节流。
bool g_componentEncrypted = false;
uint64_t g_lastEncLogMs = 0;
uint64_t g_lastWaitLogMs = 0;

int g_candidates = 0;
bool g_probeOk = false;
// v20: 解密模式（1=明文直读 / 2=桥仿真），面板直接用，不再每帧取锁。
int g_mode = 0;
bool g_plainLogged = false;
// v23: 明文直读一旦成立就锁死。以前 component 明文偶尔读失败一次，
// 下一轮 RunDiscovery 就掉进 96MB 桥扫描（日志里 136 次 init FAIL），
// 每轮 0.5~1 秒，直接把 fps 从 65 拉到 0.8。现在只有 component 指针
// 变化（重生/换人）才允许重新探测。
bool g_plainLocked = false;
uint64_t g_plainLockedComponent = 0;
int g_plainSwapStreak = 0;
uint64_t g_lastPlainOkMs = 0;
std::unordered_set<uint64_t> g_rejectedHints;
std::mutex g_hintMutex;

void AddRejectedHint(uint64_t component)
{
	std::lock_guard<std::mutex> lock(g_hintMutex);
	if (g_rejectedHints.size() >= 64)
		g_rejectedHints.clear();
	g_rejectedHints.insert(component);
}

bool IsRejectedHint(uint64_t component)
{
	std::lock_guard<std::mutex> lock(g_hintMutex);
	return g_rejectedHints.find(component) != g_rejectedHints.end();
}

void ClearRejectedHints()
{
	std::lock_guard<std::mutex> lock(g_hintMutex);
	g_rejectedHints.clear();
}
// v18: 桥扫描连续失败计数。兜底扫描很贵（要读几十 MB 代码段），
// 连续失败到阈值就停手，不再定时重扫，只在用户点「重新探测」时重来。
int g_scanFailStreak = 0;
bool g_scanGivenUp = false;
// v18: 只有用户点「重新探测」才置位，用来允许跑一次昂贵的代码段兜底。
bool g_manualProbe = false;
bool g_unicornReady = false;
bool g_paramsReady = false;
uint64_t g_keyOffset = 0;
int64_t g_indexOffset = 0;
uint32_t g_poolOffset = 0;
uint32_t g_ringOffset = 0;
bool g_v87Supported = false;

uint64_t g_coordOk = 0;
uint64_t g_coordFail = 0;
uint64_t g_pacgaOk = 0;
uint64_t g_pacgaFail = 0;
uint64_t g_readFail = 0;
uint64_t g_regionsFail = 0;

char g_lastError[160] = "-";

// v16: 扫描/反汇编/Unicorn 全部挪到后台线程。之前 RunDiscovery 直接在
// 渲染线程里跑（扫 100MB + 反汇编 + 12 个候选），实测掉到 1.6 FPS。
std::thread g_worker;
std::atomic<bool> g_workerStarted{false};
std::atomic<bool> g_workerExit{false};
std::atomic<bool> g_probeRequest{false};
std::atomic<bool> g_probeBusy{false};
// v19: 「重新探测」以前在 UI 线程里 StopWorker() -> g_worker.join()，
// 后台正在跑 Probe（持 g_mutex、反汇编几十万条）时按钮一按就卡到
// fps=9.3（实测 03:36:33.671 -> 03:36:33.867）。现在只置标志，
// 由后台线程在下一个循环自己重置，渲染线程永不 join。
std::atomic<bool> g_restartRequest{false};

uint64_t NowMs()
{
	struct timespec ts{};
	::clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
		   static_cast<uint64_t>(ts.tv_nsec / 1000000);
}

pid_t UserPid(void *user)
{
	return static_cast<pid_t>(reinterpret_cast<intptr_t>(user));
}

bool ReadPidMem(void *user, uint64_t address, void *buffer, size_t size)
{
	const pid_t pid = UserPid(user);
	if (!driver || pid <= 0 || buffer == nullptr || size == 0)
		return false;
	if (driver->read_process(pid, static_cast<uintptr_t>(address), buffer, size))
		return true;
	if (g_readFail < 8)
	{
		EMU_LOGE("mem read FAIL pid=%d addr=0x%llX size=%zu backend=%s",
				 static_cast<int>(pid),
				 static_cast<unsigned long long>(address),
				 size,
				 driver->backend_name());
	}
	++g_readFail;
	return false;
}

size_t Regions(void *user, CoordDriverBridge::MemoryRegion *out, size_t capacity)
{
	const pid_t pid = UserPid(user);
	char path[64]{};
	std::snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	FILE *file = std::fopen(path, "r");
	if (!file)
	{
		if (g_regionsFail < 4)
		{
			EMU_LOGE("open %s FAIL errno=%d（驱动/权限问题，扫描无法开始）",
					 path,
					 errno);
		}
		++g_regionsFail;
		return 0;
	}

	size_t count = 0;
	char line[512]{};
	while (std::fgets(line, sizeof(line), file))
	{
		unsigned long long begin = 0;
		unsigned long long end = 0;
		char perms[8]{};
		if (std::sscanf(line, "%llx-%llx %7s", &begin, &end, perms) != 3)
			continue;
		if (perms[2] != 'x')
			continue;
		if (out != nullptr && count < capacity)
		{
			out[count].begin = begin;
			out[count].end = end;
		}
		++count;
	}
	std::fclose(file);
	return count;
}

pid_t FindMainThread(pid_t pid)
{
	char path[64]{};
	std::snprintf(path, sizeof(path), "/proc/%d/task", pid);
	DIR *dir = ::opendir(path);
	if (!dir)
		return pid;

	pid_t fallback = pid;
	pid_t chosen = 0;
	while (dirent *entry = ::readdir(dir))
	{
		if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
			continue;
		const pid_t tid = static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
		if (tid <= 0)
			continue;
		char commPath[96]{};
		std::snprintf(commPath, sizeof(commPath), "/proc/%d/task/%d/comm", pid, tid);
		FILE *comm = std::fopen(commPath, "r");
		if (!comm)
			continue;
		char name[64]{};
		const size_t n = std::fread(name, 1, sizeof(name) - 1, comm);
		std::fclose(comm);
		name[n] = '\0';
		if (tid == pid)
			fallback = tid;
		if (std::strstr(name, "GameThread"))
		{
			chosen = tid;
			break;
		}
		if (chosen == 0 &&
			(std::strstr(name, "UE4") || std::strstr(name, "tmgp") ||
			 std::strstr(name, "com.tencent")))
		{
			chosen = tid;
		}
	}
	::closedir(dir);
	return chosen != 0 ? chosen : fallback;
}

bool Environment(void *user, CoordDriverBridge::Environment *out)
{
	const pid_t pid = UserPid(user);
	if (out == nullptr)
		return false;
	out->tls = 0;
	out->pacgaLo = 0;
	out->pacgaHi = 0;
	if (!driver || pid <= 0)
	{
		EMU_LOGE("environment FAIL: driver=%d pid=%d",
				 driver ? 1 : 0, static_cast<int>(pid));
		return false;
	}

	const pid_t tid = FindMainThread(pid);
	if (tid > 0)
	{
		out->tls = driver->get_thread_tpidr_el0(tid);
		uint64_t lo = 0;
		uint64_t hi = 0;
		if (driver->get_thread_pacga_key(tid, &lo, &hi))
		{
			out->pacgaLo = lo;
			out->pacgaHi = hi;
		}
	}
	EMU_LOGI("environment %s: tid=%d tls=0x%llX pacgaKey=%s backend=%s",
			 out->tls != 0 ? "OK" : "PARTIAL",
			 static_cast<int>(tid),
			 static_cast<unsigned long long>(out->tls),
			 (out->pacgaLo != 0 || out->pacgaHi != 0) ? "yes" : "no(oracle)",
			 driver->backend_name());
	if (out->tls == 0)
		EMU_LOGW("tls=0：内核驱动(TwT/DFM)主 fd 没装好或目标线程取不到 TPIDR_EL0，参数准备会失败");
	return true;
}

bool PacgaOracle(void *user, uint64_t value, uint64_t modifier, uint64_t &result)
{
	const pid_t pid = UserPid(user);
	if (!driver || pid <= 0)
		return false;

	uint64_t out = 0;
	uint32_t status = 0;
	if (!driver->execute_pacga(pid, value, modifier, &out, &status))
	{
		++g_pacgaFail;
		if (g_pacgaFail <= 4 || (g_pacgaFail % 64) == 0)
		{
			EMU_LOGE("pacga oracle FAIL pid=%d 0x%llX/0x%llX status=%u (totalFail=%llu)",
					 static_cast<int>(pid),
					 static_cast<unsigned long long>(value),
					 static_cast<unsigned long long>(modifier),
					 status,
					 static_cast<unsigned long long>(g_pacgaFail));
		}
		return false;
	}

	++g_pacgaOk;
	if (g_pacgaOk <= 6 || (g_pacgaOk % 64) == 0)
	{
		EMU_LOGI("pacga oracle OK 0x%llX/0x%llX -> 0x%llX (totalOk=%llu)",
				 static_cast<unsigned long long>(value),
				 static_cast<unsigned long long>(modifier),
				 static_cast<unsigned long long>(out),
				 static_cast<unsigned long long>(g_pacgaOk));
	}
	result = out;
	return true;
}

void Configure(pid_t pid)
{
	CoordDriverBridge::Callbacks callbacks{};
	callbacks.userData = reinterpret_cast<void *>(static_cast<intptr_t>(pid));
	callbacks.read = &ReadPidMem;
	callbacks.regions = &Regions;
	callbacks.environment = &Environment;
	callbacks.pacga = &PacgaOracle;
	if (!CoordDriverBridge::Configure(callbacks))
	{
		emu::SetLastError("bridge configure FAILED");
		EMU_LOGE("bridge configure FAILED pid=%d", static_cast<int>(pid));
	}
	else
	{
		EMU_LOGI("bridge configured OK: pid=%d backend=%s dfm=%s",
				 static_cast<int>(pid),
				 driver ? driver->backend_name() : "null",
				 (driver && driver->is_kernel_driver_connected()) ? "connected" : "not-connected");
	}
}

uint64_t LoadComponentHint()
{
	static const char *kPaths[] = {
		"/data/adb/AXIOM/config/emu_component.txt",
	};
	for (const char *path : kPaths)
	{
		FILE *file = std::fopen(path, "r");
		if (!file)
			continue;
		char text[128]{};
		const size_t n = std::fread(text, 1, sizeof(text) - 1, file);
		std::fclose(file);
		text[n] = '\0';

		char *start = text;
		while (*start != '\0' && std::isspace(static_cast<unsigned char>(*start)))
			++start;
		size_t len = std::strlen(start);
		while (len > 0 && std::isspace(static_cast<unsigned char>(start[len - 1])))
			start[--len] = '\0';

		if (len == 0)
		{
			EMU_LOGW("component hint file %s 为空，跳过", path);
			continue;
		}

		const char *hexStart = start;
		if (hexStart[0] == '0' && (hexStart[1] == 'x' || hexStart[1] == 'X'))
			hexStart += 2;
		if (*hexStart == '\0')
		{
			EMU_LOGW("component hint file %s 存在但解析失败: \"%s\"", path, start);
			continue;
		}

		errno = 0;
		char *end = nullptr;
		const unsigned long long value = std::strtoull(hexStart, &end, 16);
		if (errno != 0 || end == hexStart || *end != '\0')
		{
			EMU_LOGW("component hint file %s 存在但解析失败: \"%s\"", path, start);
			continue;
		}
		if (value < 0x10000000ULL || value > 0x0000FFFFFFFFFFFFULL || (value & 0x7ULL) != 0ULL)
		{
			EMU_LOGW("component hint file %s 值越界或未 8 字节对齐: 0x%llX", path, value);
			continue;
		}
		CoordDecrypt::EncInfo enc{};
		if (!CoordDecrypt::ReadEncInfo(static_cast<uint64_t>(value), enc))
		{
			EMU_LOGW("component hint %s = 0x%llX 在当前进程不可读（旧会话残留），跳过",
					 path, value);
			continue;
		}

		EMU_LOGI("component hint from %s = 0x%llX", path, value);
		FILE *ev = std::fopen("/data/local/tmp/dfm_dec.txt", "a");
		if (ev)
		{
			std::fprintf(ev, "[hint] path=%s value=0x%llX\n", path, value);
			std::fclose(ev);
		}
		return static_cast<uint64_t>(value);
	}
	return 0;
}

void SaveComponentHint(uint64_t component)
{
	const char *path = "/data/adb/AXIOM/config/emu_component.txt";
	FILE *file = std::fopen(path, "w");
	if (!file)
	{
		EMU_LOGW("component hint 写入 %s 失败（下次启动需重新抓取）", path);
		return;
	}
	std::fprintf(file, "0x%llX\n", static_cast<unsigned long long>(component));
	std::fclose(file);
	EMU_LOGI("component hint 已保存: %s = 0x%llX",
			 path, static_cast<unsigned long long>(component));
}

void RunDiscovery()
{
	if (g_component == 0)
		g_component = LoadComponentHint();
	if (g_component == 0)
	{
		const uint64_t waitNow = NowMs();
		if (waitNow - g_lastScanLogMs >= 8000)
		{
			g_lastScanLogMs = waitNow;
			EMU_LOGW("component hint: none（等玩家 Actor 的 RootComponent 自动抓取，不做无头扫描）");
		}
		emu::SetLastError("等待玩家组件指针（需先识别到 Actor）");
		return;
	}
	++g_probeAttempts;

	// v24: 先把“这份 component 到底是密文还是明文”弄清楚。
	// 旧代码直接读 +0x220 当世界坐标，从来不看 FEncHandler.Index；
	// 真人那份 Index != 0xFFFF 时，读到的就是密文，投影出来全挤在地图中间。
	bool encReadOk = false;
	{
		CoordDecrypt::EncInfo enc{};
		const bool encOk = CoordDecrypt::ReadEncInfo(g_component, enc);
		encReadOk = encOk;
		CoordDecrypt::PipelineInfo pipe{};
		const bool pipeOk = CoordDecrypt::ReadPipelineInfo(g_base, pipe);
		const uint64_t nowMs = NowMs();
		if (nowMs - g_lastEncLogMs >= 10000)
		{
			g_lastEncLogMs = nowMs;
			if (encOk)
			{
				EMU_LOGI("[enc] component=0x%llX site=+0x%llX Index=0x%04X bEnc=%d flags=0x%02X %s"
						 " | pipeline mode=%u decryptFn=0x%llX auxFn=0x%llX%s",
						 static_cast<unsigned long long>(g_component),
						 static_cast<unsigned long long>(enc.sourceOffset),
						 static_cast<unsigned>(enc.index),
						 static_cast<int>(enc.bEncrypted),
						 static_cast<unsigned>(enc.flags),
						 (enc.index == 0xFFFF && enc.bEncrypted == 0) ? "明文" : "密文",
						 static_cast<unsigned>(pipe.mode),
						 static_cast<unsigned long long>(pipe.decryptFn),
						 static_cast<unsigned long long>(pipe.auxFn),
						 pipeOk ? "" : " (管线槽不可读)");
			}
			else
			{
				EMU_LOGW("[enc] component=0x%llX 读不到 FEncHandler（组件已失效，清零等待重捕）",
						 static_cast<unsigned long long>(g_component));
			}
		}
		// 密文就不能走明文直读，必须进解密链路。
		g_componentEncrypted = encOk && (enc.index != 0xFFFF || enc.bEncrypted != 0);
	}
	if (!encReadOk)
	{
		AddRejectedHint(g_component);
		g_component = 0;
		g_plainLocked = false;
		g_plainLockedComponent = 0;
		g_plainSwapStreak = 0;
		g_scanFailStreak = 0;
		g_scanGivenUp = false;
		emu::SetLastError("组件已失效，等待活跃 Actor 重新捕获");
		return;
	}

	// v23 P0: 明文模式已锁死且 component 没变 —— 直接返回，不读内存、
	// 不扫段、不反汇编。这是把外部模拟解密从 0.8 FPS 拉回 60+ 的关键。
	if (g_plainLocked && g_plainLockedComponent == g_component &&
		!g_componentEncrypted)
	{
		g_probeOk = true;
		g_mode = 1;
		g_unicornReady = false;
		g_paramsReady = true;
		g_candidates = 0;
		emu::SetLastError("-");
		return;
	}

	// v20: 明文直读优先。component 的 +0x220/+0x148 就是世界坐标，能读就算
	// 成功，直接跳过桥扫描 —— 100MB 扫段 + 反汇编正是 v19 每隔 10 s 卡一下、
	// 候选 0 命中的来源。
	{
		CoordDecrypt::DebugInfo plainInfo{};
		if (CoordDecrypt::Probe(g_base, g_component) &&
			CoordDecrypt::GetDebugInfo(plainInfo) && plainInfo.mode == 1)
		{
			g_probeOk = true;
			g_mode = 1;
			g_candidates = 0;
			g_unicornReady = false;
			g_paramsReady = true;
			g_keyOffset = 0;
			g_ringOffset = 0;
			g_indexOffset = 0;
			g_poolOffset = 0;
			g_v87Supported = false;
			g_scanFailStreak = 0;
			g_scanGivenUp = false;
			// v23: 锁死明文模式。
			// v24: 只有 FEncHandler.Index==0xFFFF 的 component 才允许锁明文直读。
			g_plainLocked = !g_componentEncrypted;
			g_plainLockedComponent = g_component;
			emu::SetLastError("-");
			const uint64_t plainNow = NowMs();
			if (!g_plainLogged || plainNow - g_lastScanLogMs >= 30000)
			{
				g_lastScanLogMs = plainNow;
				g_plainLogged = true;
				EMU_LOGI("emu mode=plain: component=0x%llX 直读 ComponentToWorld.Translation，跳过桥扫描",
						 static_cast<unsigned long long>(g_component));
			}
			return;
		}
		if (!g_componentEncrypted)
		{
			// 明文标签的组件但坐标越界/无效（例如 800k 级背景实体）：不拿它跑 96MB 桥扫描，
			// 清掉当前 hint 让下一帧活跃玩家重新接管。
			EMU_LOGW("emu hint 0x%llX 为明文越界/无效组件，跳过桥扫描并等待有效玩家组件",
					 static_cast<unsigned long long>(g_component));
			AddRejectedHint(g_component);
			g_component = 0;
			g_plainLocked = false;
			g_plainLockedComponent = 0;
			g_plainSwapStreak = 0;
			return;
		}
	}

	// v18: 已经放弃就只做一次轻量确认，不再跑完整扫描。
	if (g_scanGivenUp)
	{
		emu::SetLastError("桥扫描已停手（连续 %d 次无候选），点「重新探测」重试", g_scanFailStreak);
		return;
	}
	coord_dec::BridgeScanResult scan = coord_dec::Scan(g_base, 12);
	const uint64_t now = NowMs();
	const bool changed = (now - g_lastScanLogMs) >= 5000;
	g_lastScanLogMs = now;

	if (changed)
	{
		// v17 P0: 把拒绝原因分布打出来，一眼能看出是 self/align/read/exec/no-madd
		// 哪一类把候选筛掉了。
		EMU_LOGI("[scan] %s | segments=%llu bytes=%llu slots=%llu ptrLike=%llu candidates=%zu "
				 "reject=%llu[self=%llu align=%llu read=%llu exec=%llu madd=%llu shape=%llu]",
				 scan.message,
				 static_cast<unsigned long long>(scan.segments),
				 static_cast<unsigned long long>(scan.bytesScanned),
				 static_cast<unsigned long long>(scan.slotsTested),
				 static_cast<unsigned long long>(scan.pointerLike),
				 scan.candidates.size(),
				 static_cast<unsigned long long>(scan.rejected),
				 static_cast<unsigned long long>(scan.rejectSelf),
				 static_cast<unsigned long long>(scan.rejectAlign),
				 static_cast<unsigned long long>(scan.rejectRead),
				 static_cast<unsigned long long>(scan.rejectExec),
				 static_cast<unsigned long long>(scan.rejectNoMadd),
				 static_cast<unsigned long long>(scan.rejectShape));
	}

	if (scan.candidates.empty())
	{
		// v18: 兜底扫描要读几十 MB 代码段，实测一轮烧 4.6s、fps 掉到 12。
		// 自动轮次一律不跑它，只在用户点「重新探测」(g_manualProbe) 时跑一次。
		if (g_manualProbe)
		{
			g_manualProbe = false;
			const auto fallback = coord_dec::ScanCodeFallback(g_base, 8);
			EMU_LOGW("manual fallback: %s heads=%llu cand=%zu",
					 fallback.message,
					 static_cast<unsigned long long>(fallback.fallbackHeads),
					 fallback.candidates.size());
			if (!fallback.candidates.empty())
			{
				scan = fallback;
				g_scanFailStreak = 0;
				g_candidates = static_cast<int>(scan.candidates.size());
				// 落到下面的候选循环
			}
			else
			{
				g_candidates = 0;
				++g_scanFailStreak;
				emu::SetLastError("外部模拟：手动兜底未扫到桥候选 (%s)", scan.message);
				return;
			}
		}
		else
		{
			g_candidates = 0;
			++g_scanFailStreak;
			// 连续 3 次（≈30s）无候选就停手，别让后台线程一直空转。
			if (g_scanFailStreak >= 3)
			{
				g_scanGivenUp = true;
				EMU_LOGW("scan given up after %d empty rounds; 点「重新探测」可重试",
						 g_scanFailStreak);
			}
			emu::SetLastError("外部模拟：未扫到桥候选 (%s)", scan.message);
			return;
		}
		if (!g_componentEncrypted)
		{
			// 明文标签的组件但坐标越界/无效（例如 800k 级背景实体）：不拿它跑 96MB 桥扫描，
			// 清掉当前 hint 让下一帧活跃玩家重新接管。
			EMU_LOGW("emu hint 0x%llX 为明文越界/无效组件，跳过桥扫描并等待有效玩家组件",
					 static_cast<unsigned long long>(g_component));
			AddRejectedHint(g_component);
			g_component = 0;
			g_plainLocked = false;
			g_plainLockedComponent = 0;
			g_plainSwapStreak = 0;
			return;
		}
	}

	g_scanFailStreak = 0;
	g_candidates = static_cast<int>(scan.candidates.size());

	size_t index = 0;
	for (const auto &candidate : scan.candidates)
	{
		EMU_LOGI("cand[%zu] slot=0x%llX object=0x%llX ctx=0x%llX entry=0x%llX score=%d",
				 index++,
				 static_cast<unsigned long long>(candidate.slot),
				 static_cast<unsigned long long>(candidate.object),
				 static_cast<unsigned long long>(candidate.ctx),
				 static_cast<unsigned long long>(candidate.entry),
				 candidate.score);
	}

	EMU_LOGI("component hint active: 0x%llX source=%s",
			 static_cast<unsigned long long>(g_component),
			 g_componentAuto ? "auto" : "file");

	EMU_LOGI("probe start: base=0x%llX component=0x%llX",
			 static_cast<unsigned long long>(g_base),
			 static_cast<unsigned long long>(g_component));
	emu::SetLastError("-");
	const bool ok = CoordDecrypt::Probe(g_base, g_component);
	g_probeOk = ok;

	CoordDecrypt::DebugInfo info{};
	CoordDecrypt::GetDebugInfo(info);
	g_unicornReady = info.unicornReady;
	g_paramsReady = info.paramsReady;
	g_mode = info.mode;
	g_v87Supported = info.v87Supported;
	g_keyOffset = info.keyOffset;
	g_ringOffset = info.ringOffset;
	g_indexOffset = info.indexOffset;
	g_poolOffset = info.poolPtrOffset;

	EMU_LOGI("probe %s unicorn=%s params=%s v87=%s keyOff=0x%llX ringOff=0x%llX indexOff=%lld poolOff=0x%X",
			 ok ? "OK" : "FAIL",
			 info.unicornReady ? "OK" : "FAIL",
			 info.paramsReady ? "OK" : "FAIL",
			 info.v87Supported ? "yes" : "no",
			 static_cast<unsigned long long>(info.keyOffset),
			 static_cast<unsigned long long>(info.ringOffset),
			 static_cast<long long>(info.indexOffset),
			 info.poolPtrOffset);

	if (!ok)
	{
		if (std::strcmp(g_lastError, "-") == 0 || g_lastError[0] == '\0')
		{
			emu::SetLastError("外部模拟：Probe 失败 unicorn=%d params=%d",
							  info.unicornReady ? 1 : 0,
							  info.paramsReady ? 1 : 0);
		}
		EMU_LOGW("probe FAIL: 先看上面的 [bridge] 行，定位 FindDec/参数/Unicorn 哪一段断的");
		return;
	}

	emu::SetLastError("-");
	if (config.emu_dump_shellcode)
	{
		const auto dump = CoordDecrypt::DumpShellcode(g_base);
		EMU_LOGI("dump %s: %s", dump.saved ? "OK" : "FAIL", dump.message.c_str());
		if (!dump.saved)
			EMU_LOGW("dump FAIL: %s", dump.message.c_str());
	}
}

bool EmuWanted()
{
	return config.emu_decrypt && config.decrypt_method == 3;
}

void WorkerLoop()
{
	while (!g_workerExit.load())
	{
		// v19: 「重新探测」的重置在后台线程做，UI 线程不再 join。
		if (g_restartRequest.exchange(false))
		{
			CoordDecrypt::Reset();
			g_probeOk = false;
			g_mode = 0;
			g_unicornReady = false;
			g_paramsReady = false;
			g_keyOffset = 0;
			g_indexOffset = 0;
			g_poolOffset = 0;
			g_ringOffset = 0;
			g_v87Supported = false;
			g_probeRequest.store(true);
		}
		if (g_probeRequest.exchange(false))
		{
			g_probeBusy.store(true);
			RunDiscovery();
			g_probeBusy.store(false);
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(80));
	}
}

void EnsureWorker()
{
	if (g_workerStarted.load())
		return;
	g_workerExit.store(false);
	if (g_worker.joinable())
		g_worker.join();
	g_worker = std::thread(WorkerLoop);
	g_workerStarted.store(true);
}

void StopWorker()
{
	g_workerExit.store(true);
	if (g_worker.joinable())
		g_worker.join();
	g_workerStarted.store(false);
	g_probeRequest.store(false);
	g_probeBusy.store(false);
}
}

namespace emu
{
void SetLastError(const char *format, ...)
{
	va_list args;
	va_start(args, format);
	std::vsnprintf(g_lastError, sizeof(g_lastError), format, args);
	va_end(args);
	// v36: 错误同时落主日志（同一句话 30 s 内只记一次）。
	// 旧实现只改面板状态行，日志里查不到「外部模拟为什么失败」，
	// 只能去 /data/local/tmp/dfm_dec.txt 的 [stage] 行逐条倒推。
	static uint64_t lastLogMs = 0;
	static char lastLogged[160] = {};
	const uint64_t now = NowMs();
	if (std::strcmp(lastLogged, g_lastError) != 0 || now - lastLogMs >= 30000)
	{
		lastLogMs = now;
		std::snprintf(lastLogged, sizeof(lastLogged), "%s", g_lastError);
		EMU_LOGW("emu error: %s", g_lastError);
	}
}

bool ConfigureDriverBridge(pid_t pid)
{
	if (pid <= 0 || driver == nullptr)
		return false;
	Configure(pid);
	return CoordDriverBridge::IsConfigured();
}

pid_t FindGameThreadTid(pid_t pid)
{
	return FindMainThread(pid);
}

void Tick(pid_t pid, uintptr_t libUE4)
{
	if (!EmuWanted())
	{
		if (g_configured)
		{
			EMU_LOGI("emu decrypt OFF (method=%d)，停止仿真", config.decrypt_method);
			Reset();
		}
		g_enabledLogged = false;
		g_waitingLogged = false;
		return;
	}

	if (!g_enabledLogged)
	{
		EMU_LOGI("emu decrypt ON: method=3 pid=%d libUE4=0x%llX backend=%s",
				 static_cast<int>(pid),
				 static_cast<unsigned long long>(libUE4),
				 driver ? driver->backend_name() : "null");
		g_enabledLogged = true;
	}

	if (pid <= 0 || libUE4 == 0)
	{
		const uint64_t now = NowMs();
		if (!g_waitingLogged || now - g_lastWaitLogMs >= 5000)
		{
			g_lastWaitLogMs = now;
			g_waitingLogged = true;
			EMU_LOGW("等游戏：pid=%d libUE4=0x%llX（GWorld/模块没就绪时不会开始）",
					 static_cast<int>(pid),
					 static_cast<unsigned long long>(libUE4));
		}
		return;
	}

	const uint64_t base = static_cast<uint64_t>(libUE4);
	if (g_pid != pid || g_base != base)
	{
		CoordDecrypt::Reset();
		g_pid = pid;
		g_base = base;
		g_configured = false;
		g_attachedLogged = false;
		g_component = 0;
		g_componentAuto = false;
		g_probeAttempts = 0;
		g_plainLocked = false;
		g_plainLockedComponent = 0;
		g_plainSwapStreak = 0;
		g_coordOk = 0;
		g_coordFail = 0;
		g_pacgaOk = 0;
		g_pacgaFail = 0;
		g_readFail = 0;
		EMU_LOGI("attach OK: pid=%d libUE4=0x%llX backend=%s dfm=%s log=%s",
				 static_cast<int>(pid),
				 static_cast<unsigned long long>(base),
				 driver ? driver->backend_name() : "null",
				 (driver && driver->is_kernel_driver_connected()) ? "connected" : "not-connected",
				 LogPath());
		g_attachedLogged = true;
	}
	if (!g_configured)
	{
		Configure(pid);
		g_configured = true;
	}

	if (g_component == 0)
	{
		const uint64_t hint = LoadComponentHint();
		if (hint != 0)
		{
			g_component = hint;
			g_componentAuto = false;
			EMU_LOGI("component hint loaded: 0x%llX", static_cast<unsigned long long>(hint));
		}
		else
		{
			const uint64_t waitNow = NowMs();
			if (!g_waitingLogged || waitNow - g_lastWaitLogMs >= 8000)
			{
				g_lastWaitLogMs = waitNow;
				g_waitingLogged = true;
				EMU_LOGW("等玩家组件：外部模拟需要 Actor->RootComponent，识别到第一个玩家后自动开始");
			}
			return;
		}
		if (!g_componentEncrypted)
		{
			// 明文标签的组件但坐标越界/无效（例如 800k 级背景实体）：不拿它跑 96MB 桥扫描，
			// 清掉当前 hint 让下一帧活跃玩家重新接管。
			EMU_LOGW("emu hint 0x%llX 为明文越界/无效组件，跳过桥扫描并等待有效玩家组件",
					 static_cast<unsigned long long>(g_component));
			AddRejectedHint(g_component);
			g_component = 0;
			g_plainLocked = false;
			g_plainLockedComponent = 0;
			g_plainSwapStreak = 0;
			return;
		}
	}

	const uint64_t now = NowMs();
	// v23 P0: 明文模式（g_mode==1）不需要任何周期重扫。component 指针变化
	// 由 TryRead 失败后自然触发一次 Probe，不靠定时器。
	if (g_plainLocked && g_plainLockedComponent == g_component &&
		!g_componentEncrypted)
		return;
	// 桥扫描要读几十 MB + 逐个跑 Unicorn，失败重试拉长到 10 s，避免卡渲染线程。
	// v14：连续失败 3 次后拉长到 30 s；用户可在解密页点「重新探测」立即重试。
	const uint64_t interval = g_probeOk
								  ? 8000
								  : (g_probeAttempts >= 3 ? 30000 : 10000);
	if (now - g_lastDiscoveryMs >= interval && !g_probeBusy.load())
	{
		g_lastDiscoveryMs = now;
		// 把扫描/反汇编/Unicorn 交给后台线程，渲染线程只置一个请求位。
		EnsureWorker();
		g_probeRequest.store(true);
	}
}

void Reset()
{
	StopWorker();
	CoordDecrypt::Reset();
	g_configured = false;
	g_attachedLogged = false;
	g_component = 0;
	g_componentAuto = false;
	g_probeAttempts = 0;
	g_pid = 0;
	g_base = 0;
	g_candidates = 0;
	g_scanFailStreak = 0;
	g_scanGivenUp = false;
	g_manualProbe = false;
	g_probeOk = false;
	g_mode = 0;
	g_plainLogged = false;
	g_plainLocked = false;
	g_plainLockedComponent = 0;
	g_plainSwapStreak = 0;
	g_lastPlainOkMs = 0;
	ClearRejectedHints();
	g_rejectedHints.clear();
	g_unicornReady = false;
	g_paramsReady = false;
	g_coordOk = 0;
	g_coordFail = 0;
	g_pacgaOk = 0;
	g_pacgaFail = 0;
	std::snprintf(g_lastError, sizeof(g_lastError), "%s", "-");
}

void RetryNow()
{
	// v19: 不在渲染线程里 StopWorker()+join()，也不在这里拿 g_mutex。
	// 后台线程可能在 Probe 里持有 g_mutex 几十秒，join 会把 UI 冻住
	// （实测 fps 9.3）。这里只置标志，重置与重扫都由后台线程完成。
	unsigned long long manualComponent = 0;
	if (std::sscanf(g_lastError, "应用组件: 0x%llx", &manualComponent) == 1 &&
		manualComponent >= 0x10000000ULL &&
		manualComponent <= 0x0000FFFFFFFFFFFFULL &&
		(manualComponent & 0x7ULL) == 0ULL)
	{
		g_component = static_cast<uint64_t>(manualComponent);
		g_componentAuto = false;
		g_plainLocked = false;
		g_plainLockedComponent = 0;
		g_plainSwapStreak = 0;
		SaveComponentHint(g_component);
		FILE *ev = std::fopen("/data/local/tmp/dfm_dec.txt", "a");
		if (ev)
		{
			std::fprintf(ev, "[hint] path=ui_input value=0x%llX\n",
						 static_cast<unsigned long long>(g_component));
			std::fclose(ev);
		}
		EMU_LOGI("component manual override: 0x%llX",
				 static_cast<unsigned long long>(g_component));
	}
	g_lastDiscoveryMs = 0;
	g_lastScanLogMs = 0;
	g_lastWaitLogMs = 0;
	g_scanFailStreak = 0;
	g_scanGivenUp = false;
	g_manualProbe = true; // RetryNow 是手动动作
	g_candidates = 0;
	EnsureWorker();
	g_restartRequest.store(true);
	SetLastError("手动重试：重新扫描桥对象");
	EMU_LOGI("emu manual retry requested");
}

Status GetStatus()
{
	Status status{};
	status.wanted = EmuWanted();
	status.attached = g_pid > 0 && g_base != 0;
	status.bridgeReady = g_configured && CoordDriverBridge::IsConfigured();
	status.candidates = g_candidates;
	status.probeOk = g_probeOk;
	status.unicornReady = g_unicornReady;
	status.paramsReady = g_paramsReady;
	status.mode = g_mode;
	status.keyOffset = g_keyOffset;
	status.indexOffset = g_indexOffset;
	status.poolOffset = g_poolOffset;
	status.ringOffset = g_ringOffset;
	status.coordOk = g_coordOk;
	status.coordFail = g_coordFail;
	status.pacgaOk = g_pacgaOk;
	status.pacgaFail = g_pacgaFail;
	status.componentHint = g_component;
	status.autoHint = g_componentAuto;
	status.probeAttempts = g_probeAttempts;
	std::snprintf(status.lastError, sizeof(status.lastError), "%s", g_lastError);
	return status;
}

void SetComponentHint(uint64_t component)
{
	if (!EmuWanted())
		return;
	if (component < 0x10000 || (component & 0x7) != 0)
		return;
	if (g_component != 0)
		return;
	if (IsRejectedHint(component))
		return;
	g_component = component;
	g_componentAuto = true;
	EMU_LOGI("component auto-hint: 0x%llX（来自玩家 RootComponent）",
			 static_cast<unsigned long long>(component));
	SaveComponentHint(component);
}

bool TryReadCoordinate(uint64_t component, float &x, float &y, float &z)
{
	if (!EmuWanted() || !g_configured)
		return false;
	// 后台正在扫描/反汇编时直接跳过：TryRead 会等 CoordDecrypt 的锁，
	// 等下去就是每帧卡住（之前 1.6 FPS 的来源之一）。
	if (g_probeBusy.load())
		return false;
	if (component < 0x10000 || (component & 0x7) != 0)
		return false;

	CoordDecrypt::Coordinate coordinate{};
	if (!CoordDecrypt::TryRead(component, coordinate))
	{
		// 仅当锁定的主组件自身失效（连续失败>=3次或超过3秒没有任何成功读取）时才解开明文锁；
		// 其它无关/越界 actor 的组件失败不得覆盖 g_component，避免误触发 96MB 桥扫描。
		if (g_plainLocked)
		{
			const uint64_t nowMs = NowMs();
			if (component == g_plainLockedComponent)
				++g_plainSwapStreak;
			const bool timedOut =
				g_lastPlainOkMs != 0 && (nowMs - g_lastPlainOkMs) >= 3000ULL;
			if (g_plainSwapStreak >= 3 || timedOut)
			{
				g_plainSwapStreak = 0;
				g_plainLocked = false;
				g_plainLockedComponent = 0;
				g_component = 0;
				g_lastDiscoveryMs = 0;
				EMU_LOGW("emu plain component 失效重置: old=0x%llX（等待下一个有效组件重探）",
						 static_cast<unsigned long long>(component));
			}
		}
		++g_coordFail;
		return false;
	}
	if (!std::isfinite(coordinate.x) || !std::isfinite(coordinate.y) ||
		!std::isfinite(coordinate.z) ||
		std::fabs(coordinate.x) > 100000.0f ||
		std::fabs(coordinate.y) > 100000.0f ||
		std::fabs(coordinate.z) > 100000.0f)
	{
		++g_coordFail;
		return false;
	}
	g_plainSwapStreak = 0;
	g_lastPlainOkMs = NowMs();
	++g_coordOk;
	x = coordinate.x;
	y = coordinate.y;
	z = coordinate.z;
	if (g_coordOk <= 5 || (g_coordOk % 64) == 0)
	{
		EMU_LOGI("emu coord OK #%llu: %.2f %.2f %.2f (component=0x%llX)",
				 static_cast<unsigned long long>(g_coordOk),
				 x, y, z,
				 static_cast<unsigned long long>(component));
	}
	return true;
}

bool IsComponentOutOfRange(uint64_t component)
{
	if (!EmuWanted() || !g_configured || g_probeBusy.load())
		return false;
	if (component < 0x10000 || (component & 0x7) != 0)
		return false;
	return CoordDecrypt::IsComponentOutOfRange(component);
}
}
