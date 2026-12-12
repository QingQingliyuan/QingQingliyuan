#include "coord_driver_bridge.h"

#include <algorithm>
#include <limits>
#include <mutex>

namespace
{
constexpr size_t kMaxRegions = 4096;

std::mutex g_callbackMutex;
CoordDriverBridge::Callbacks g_callbacks;

CoordDriverBridge::Callbacks Snapshot()
{
	std::lock_guard<std::mutex> lock(g_callbackMutex);
	return g_callbacks;
}
}

namespace CoordDriverBridge
{
bool Configure(const Callbacks &callbacks)
{
	if (callbacks.read == nullptr || callbacks.regions == nullptr || callbacks.environment == nullptr)
		return false;

	std::lock_guard<std::mutex> lock(g_callbackMutex);
	g_callbacks = callbacks;
	return true;
}

void Clear()
{
	std::lock_guard<std::mutex> lock(g_callbackMutex);
	g_callbacks = {};
}

bool IsConfigured()
{
	const Callbacks callbacks = Snapshot();
	return callbacks.read != nullptr && callbacks.regions != nullptr && callbacks.environment != nullptr;
}

bool Read(uint64_t address, void *buffer, size_t size)
{
	if (address == 0 || buffer == nullptr || size == 0)
		return false;

	const Callbacks callbacks = Snapshot();
	return callbacks.read != nullptr && callbacks.read(callbacks.userData, address, buffer, size);
}

std::vector<std::pair<uintptr_t, uintptr_t>> GetScanRegions()
{
	const Callbacks callbacks = Snapshot();
	if (callbacks.regions == nullptr)
		return {};

	const size_t requested = callbacks.regions(callbacks.userData, nullptr, 0);
	if (requested == 0 || requested > kMaxRegions)
		return {};

	std::vector<MemoryRegion> raw(requested);
	const size_t written = std::min(requested, callbacks.regions(callbacks.userData, raw.data(), raw.size()));
	std::vector<std::pair<uintptr_t, uintptr_t>> result;
	result.reserve(written);
	for (size_t index = 0; index < written; ++index)
	{
		const MemoryRegion &region = raw[index];
		if (region.begin == 0 || region.end <= region.begin ||
			region.begin > std::numeric_limits<uintptr_t>::max() ||
			region.end > std::numeric_limits<uintptr_t>::max())
			continue;
		result.emplace_back(static_cast<uintptr_t>(region.begin), static_cast<uintptr_t>(region.end));
	}
	std::sort(result.begin(), result.end());
	return result;
}

bool GetGameThreadEnvironment(Environment &environment)
{
	environment = {};
	const Callbacks callbacks = Snapshot();
	return callbacks.environment != nullptr && callbacks.environment(callbacks.userData, &environment);
}

bool ComputePacga(uint64_t value, uint64_t modifier, uint64_t &result)
{
	const Callbacks callbacks = Snapshot();
	if (callbacks.pacga == nullptr)
		return false;
	return callbacks.pacga(callbacks.userData, value, modifier, result);
}
}
