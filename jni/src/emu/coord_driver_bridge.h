#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace CoordDriverBridge
{
struct MemoryRegion
{
	uint64_t begin = 0;
	uint64_t end = 0;
};

struct Environment
{
	uint64_t tls = 0;
	uint64_t pacgaLo = 0;
	uint64_t pacgaHi = 0;
};

using ReadCallback = bool (*)(void *userData, uint64_t address, void *buffer, size_t size);
using RegionsCallback = size_t (*)(void *userData, MemoryRegion *regions, size_t capacity);
using EnvironmentCallback = bool (*)(void *userData, Environment *environment);
// Executes PACGA on the target process (DFM 0xC020440C). Returns false when the
// backend cannot provide the oracle; callers then fall back to local key math.
using PacgaCallback = bool (*)(void *userData, uint64_t value, uint64_t modifier,
                               uint64_t &result);

struct Callbacks
{
	void *userData = nullptr;
	ReadCallback read = nullptr;
	RegionsCallback regions = nullptr;
	EnvironmentCallback environment = nullptr;
	PacgaCallback pacga = nullptr;
};

// The callback owner must keep userData alive until Clear() returns.
bool Configure(const Callbacks &callbacks);
void Clear();
bool IsConfigured();

bool Read(uint64_t address, void *buffer, size_t size);
std::vector<std::pair<uintptr_t, uintptr_t>> GetScanRegions();
bool GetGameThreadEnvironment(Environment &environment);
bool ComputePacga(uint64_t value, uint64_t modifier, uint64_t &result);
}
