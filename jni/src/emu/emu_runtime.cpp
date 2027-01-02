// v107: 驱动桥（原 emu_runtime.cpp 的 1100 行 BridgeLocator/FindDec/Probe 逻辑已删除，只保留这些）。
// 回调注册到 CoordDriverBridge：驱动读内存 / 可执行区列表 / GameThread TLS+PACGA 密钥 / PACGA 预言机。
#include "emu_runtime.h"

#include "coord_driver_bridge.h"
#include "emu_log.h"

#include "driver/driver.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>

namespace
{
uint64_t g_readFail = 0;
uint64_t g_regionsFail = 0;
uint64_t g_pacgaOk = 0;
uint64_t g_pacgaFail = 0;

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
			EMU_LOGE("open %s FAIL errno=%d", path, errno);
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
		EMU_LOGE("environment FAIL: driver=%d pid=%d", driver ? 1 : 0, static_cast<int>(pid));
		return false;
	}
	const pid_t tid = emu::FindGameThreadTid(pid);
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
		EMU_LOGW("tls=0：内核驱动(TwT) 主 fd 没装好或取不到 GameThread 的 TPIDR_EL0，解密结果可能无效");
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
			EMU_LOGE("pacga oracle FAIL pid=%d status=%u (totalFail=%llu)",
					 static_cast<int>(pid), status,
					 static_cast<unsigned long long>(g_pacgaFail));
		return false;
	}
	++g_pacgaOk;
	result = out;
	return true;
}
} // namespace

namespace emu
{
bool ConfigureDriverBridge(pid_t pid)
{
	if (pid <= 0 || driver == nullptr)
		return false;
	CoordDriverBridge::Callbacks callbacks{};
	callbacks.userData = reinterpret_cast<void *>(static_cast<intptr_t>(pid));
	callbacks.read = &ReadPidMem;
	callbacks.regions = &Regions;
	callbacks.environment = &Environment;
	callbacks.pacga = &PacgaOracle;
	if (!CoordDriverBridge::Configure(callbacks))
	{
		EMU_LOGE("bridge configure FAILED pid=%d", static_cast<int>(pid));
		return false;
	}
	EMU_LOGI("bridge configured OK: pid=%d backend=%s", static_cast<int>(pid), driver->backend_name());
	return true;
}

pid_t FindGameThreadTid(pid_t pid)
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
} // namespace emu
