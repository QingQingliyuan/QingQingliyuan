#include "world_locator.h"

#include "driver/driver.h"
#include "emu/emu_log.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <thread>
#include <vector>

namespace
{
constexpr uintptr_t kHeapLow = 0x1000000000ULL;
constexpr uintptr_t kHeapHigh = 0x8000000000ULL;
// v13: 对象指针用运行时 IsObject 同口径（>0x10000000, <0x10000000000, 4 字节对齐），
// 堆结构指针（ULevel / ULevelActorContainer / TArray Data）继续用上面的 64GB..512GB。
constexpr uintptr_t kObjectLow = 0x10000000ULL;
constexpr uintptr_t kObjectHigh = 0x10000000000ULL;
constexpr size_t kPageSize = 0x1000;
constexpr size_t kObjectWindow = 0x200;

struct Region
{
	uintptr_t begin = 0;
	uintptr_t end = 0;
	char perms[8]{};
	std::string path;
};

bool ReadMem(pid_t pid, uintptr_t address, void *buffer, size_t size)
{
	return driver != nullptr &&
		   driver->read_process(pid, address, buffer, size);
}

bool ReadU64(pid_t pid, uintptr_t address, uint64_t &value)
{
	return ReadMem(pid, address, &value, sizeof(value));
}

bool ParseMaps(pid_t pid, std::vector<Region> &regions)
{
	char path[64]{};
	std::snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	FILE *file = std::fopen(path, "r");
	if (!file)
		return false;

	char line[512]{};
	while (std::fgets(line, sizeof(line), file))
	{
		unsigned long long begin = 0;
		unsigned long long end = 0;
		char perms[8]{};
		char mapped[256]{};
		const int fields = std::sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]",
									   &begin, &end, perms, mapped);
		if (fields < 3 || end <= begin)
			continue;
		Region region{};
		region.begin = static_cast<uintptr_t>(begin);
		region.end = static_cast<uintptr_t>(end);
		std::memcpy(region.perms, perms, sizeof(region.perms) - 1);
		if (fields >= 4)
		{
			const char *start = mapped;
			while (*start == ' ')
				++start;
			region.path = start;
		}
		regions.push_back(std::move(region));
	}
	std::fclose(file);
	std::sort(regions.begin(), regions.end(),
			  [](const Region &a, const Region &b) { return a.begin < b.begin; });
	return true;
}

const Region *FindRegion(const std::vector<Region> &regions, uintptr_t address)
{
	size_t low = 0;
	size_t high = regions.size();
	while (low < high)
	{
		const size_t mid = (low + high) / 2;
		if (regions[mid].begin <= address)
			low = mid + 1;
		else
			high = mid;
	}
	if (low == 0)
		return nullptr;
	const Region &candidate = regions[low - 1];
	if (address < candidate.end)
		return &candidate;
	return nullptr;
}

bool Readable(const std::vector<Region> &regions, uintptr_t address)
{
	const Region *region = FindRegion(regions, address);
	return region != nullptr && region->perms[0] == 'r';
}

bool Writable(const std::vector<Region> &regions, uintptr_t address)
{
	const Region *region = FindRegion(regions, address);
	return region != nullptr && region->perms[0] == 'r' && region->perms[1] == 'w';
}

bool LooksHeapPointer(const std::vector<Region> &regions, uint64_t value)
{
	if (value < kHeapLow || value >= kHeapHigh)
		return false;
	if ((value & 7) != 0)
		return false;
	return Readable(regions, static_cast<uintptr_t>(value));
}

constexpr int32_t kMaxLevelActors = 10000;

bool LooksObjectPointerValue(uint64_t value, uintptr_t libUE4, uintptr_t moduleEnd)
{
	if (value < kObjectLow || value >= kObjectHigh || (value & 3) != 0)
		return false;
	if (libUE4 != 0 && moduleEnd > libUE4 &&
		value >= libUE4 && value < moduleEnd)
		return false;
	return true;
}

struct LevelActorProbe
{
	int mode = -1; // 0=ActorCluster 1=Legacy 2=Internal
	int32_t count = 0;
	uintptr_t array = 0;
};

const char *LevelActorModeName(int mode)
{
	switch (mode)
	{
	case 0:
		return "ActorCluster(0xC8)";
	case 1:
		return "Legacy(0x98)";
	case 2:
		return "Internal(0x1F0)";
	default:
		return "none";
	}
}

// A ULevel is only "live" when at least one of its actor arrays has a sane
// count and a first element that looks like a real UObject. This is what
// rejects the fake/empty UWorld that broke the v11 build (actors=0).
bool ProbeLevelActors(pid_t pid,
					  uintptr_t level,
					  uintptr_t libUE4,
					  uintptr_t moduleEnd,
					  LevelActorProbe &probe)
{
	probe = LevelActorProbe{};
	if (level < kHeapLow || level >= kHeapHigh || (level & 7) != 0)
		return false;

	for (int mode = 0; mode < 3; ++mode)
	{
		uint64_t data = 0;
		uint32_t rawCount = 0;
		if (mode == 0)
		{
			uint64_t cluster = 0;
			if (!ReadU64(pid, level + 0xC8, cluster))
				continue;
			if (cluster < kHeapLow || cluster >= kHeapHigh ||
				(cluster & 7) != 0 || cluster == level)
				continue;
			if (!ReadU64(pid, static_cast<uintptr_t>(cluster) + 0x28, data) ||
				!ReadMem(pid, static_cast<uintptr_t>(cluster) + 0x30,
						 &rawCount, sizeof(rawCount)))
				continue;
		}
		else if (mode == 1)
		{
			if (!ReadU64(pid, level + 0x98, data) ||
				!ReadMem(pid, level + 0xA0, &rawCount, sizeof(rawCount)))
				continue;
		}
		else
		{
			if (!ReadU64(pid, level + 0x1F0, data) ||
				!ReadMem(pid, level + 0x1F8, &rawCount, sizeof(rawCount)))
				continue;
		}

		const int32_t count = static_cast<int32_t>(rawCount);
		if (count <= 0 || count > kMaxLevelActors)
			continue;
		if (data < kHeapLow || data >= kHeapHigh || (data & 7) != 0)
			continue;
		uint64_t first = 0;
		if (!ReadU64(pid, static_cast<uintptr_t>(data), first))
			continue;
		if (!LooksObjectPointerValue(first, libUE4, moduleEnd))
			continue;

		probe.mode = mode;
		probe.count = count;
		probe.array = static_cast<uintptr_t>(data);
		return true;
	}
	return false;
}

struct Candidate
{
	uintptr_t slot = 0;
	uintptr_t world = 0;
	uintptr_t level = 0;
	uint32_t levelOffset = 0;
	uint32_t ownerOffset = 0;
	int score = 0;
};

const uint32_t kLevelOffsets[] = {
	0xF8, 0x108, 0x158, 0x178, 0x1B0, 0x1C8, 0x1A0, 0x1A8, 0x1D0, 0x1D8,
	0x1E0, 0x1E8, 0x1F0, 0x1F8, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58,
	0x60, 0x68, 0x70, 0x80, 0x88, 0x90, 0xA0, 0xA8,
};
}

namespace qingqingliyuan
{
int FindGWorldSlots(pid_t pid,
					uintptr_t libUE4,
					WorldSlot *hits,
					int maxHits,
					uintptr_t *moduleEnd,
					char *detail,
					size_t detailSize,
					const std::atomic<uintptr_t> *abortWhenNonZero)
{
	if (hits == nullptr || maxHits <= 0)
		return 0;
	if (driver == nullptr || pid <= 0 || libUE4 == 0)
	{
		std::snprintf(detail, detailSize, "invalid args");
		return 0;
	}

	std::vector<Region> regions;
	if (!ParseMaps(pid, regions) || regions.empty())
	{
		std::snprintf(detail, detailSize, "read /proc/%d/maps failed", pid);
		return 0;
	}

	// bss 尾页常是匿名映射（maps 里没有 libUE4.so 路径），所以按模块
	// 连续地址范围取段：从 libUE4 起，相邻映射一路并进来，上限 1GB。
	uintptr_t moduleLimit = libUE4;
	bool grown = true;
	while (grown)
	{
		grown = false;
		for (const Region &region : regions)
		{
			if (region.begin >= libUE4 && region.begin <= moduleLimit &&
				region.end > moduleLimit && region.begin < libUE4 + 0x40000000ULL)
			{
				moduleLimit = region.end;
				grown = true;
			}
		}
	}
	std::vector<const Region *> scan;
	for (const Region &region : regions)
	{
		if (region.begin < libUE4 || region.begin >= moduleLimit)
			continue;
		if (region.perms[0] == 'r' && region.perms[1] == 'w')
			scan.push_back(&region);
	}
	if (moduleEnd != nullptr)
		*moduleEnd = moduleLimit;
	if (scan.empty())
	{
		std::snprintf(detail, detailSize, "no rw libUE4 mappings");
		return 0;
	}

	// v29: 64 KB 连续块批量读（16 页/次 ioctl）+ 失败回退单页读 + 节流让出 CPU + 命中提前退出
	constexpr size_t kChunkPages = 16;
	std::vector<uint8_t> chunkBuf(kChunkPages * kPageSize);
	std::vector<uint8_t> page(kPageSize);
	std::vector<Candidate> found;
	uint64_t pagesScanned = 0;
	uint64_t pagesFailed = 0;
	uint64_t candidates = 0;
	uint64_t vtableHits = 0;
	const time_t started = ::time(nullptr);

	std::vector<uintptr_t> pageList;
	for (const Region *region : scan)
	{
		uintptr_t cursor = region->begin & ~(kPageSize - 1);
		while (cursor < region->end)
		{
			pageList.push_back(cursor);
			cursor += kPageSize;
		}
	}
	std::sort(pageList.begin(), pageList.end());
	pageList.erase(std::unique(pageList.begin(), pageList.end()), pageList.end());

	size_t idx = 0;
	while (idx < pageList.size())
	{
		if (abortWhenNonZero != nullptr && abortWhenNonZero->load() != 0)
		{
			EMU_LOGI("world-scan: 外部已定位 World，提前终止（已扫 %llu/%zu 页）",
					 static_cast<unsigned long long>(pagesScanned), pageList.size());
			break;
		}
		if (::time(nullptr) - started > 180)
		{
			EMU_LOGW("world-scan: 180s 超时，已扫 %llu/%zu 页", pagesScanned, pageList.size());
			break;
		}

		// 计算从 idx 开始连续的页数（最多 kChunkPages 页）
		size_t runLen = 1;
		while (runLen < kChunkPages && idx + runLen < pageList.size() &&
			   pageList[idx + runLen] == pageList[idx + runLen - 1] + kPageSize)
		{
			++runLen;
		}

		const bool chunkOk = (runLen > 1) &&
							 ReadMem(pid, pageList[idx], chunkBuf.data(), runLen * kPageSize);

		for (size_t sub = 0; sub < runLen; ++sub)
		{
			if (abortWhenNonZero != nullptr && abortWhenNonZero->load() != 0)
				break;
			if (!chunkOk && ::time(nullptr) - started > 180)
				break;
			const uintptr_t pageAddress = pageList[idx + sub];
			const uint8_t *pagePtr = nullptr;
			if (chunkOk)
			{
				pagePtr = chunkBuf.data() + sub * kPageSize;
			}
			else
			{
				if (!ReadMem(pid, pageAddress, page.data(), page.size()))
				{
					++pagesFailed;
					continue;
				}
				pagePtr = page.data();
			}
			++pagesScanned;

			if ((pagesScanned % 64) == 0)
				std::this_thread::sleep_for(std::chrono::milliseconds(1));

			if ((pagesScanned % 4096) == 0)
			{
				EMU_LOGI("world-scan: pages=%llu/%zu failed=%llu cand=%llu vt=%llu hits=%zu",
						 static_cast<unsigned long long>(pagesScanned),
						 pageList.size(),
						 static_cast<unsigned long long>(pagesFailed),
						 static_cast<unsigned long long>(candidates),
						 static_cast<unsigned long long>(vtableHits),
						 found.size());
			}

			bool anyNonZero = false;
			for (size_t i = 0; i < kPageSize; i += 8)
			{
				uint64_t probe = 0;
				std::memcpy(&probe, pagePtr + i, sizeof(probe));
				if (probe != 0)
				{
					anyNonZero = true;
					break;
				}
			}
			if (!anyNonZero)
				continue;

			for (size_t offset = 0; offset + 8 <= kPageSize; offset += 8)
			{
				uint64_t value = 0;
				std::memcpy(&value, pagePtr + offset, sizeof(value));
			if (value < kHeapLow || value >= kHeapHigh || (value & 7) != 0)
				continue;
			const uintptr_t world = static_cast<uintptr_t>(value);
			if (!Readable(regions, world))
				continue;
			++candidates;
			if (!Writable(regions, world))
				continue;

			uint64_t window[kObjectWindow / 8]{};
			if (!ReadMem(pid, world, window, sizeof(window)))
				continue;
			const uint64_t vtable = window[0];
			if (vtable < libUE4 || vtable >= moduleLimit || (vtable & 3) != 0)
				continue;
			++vtableHits;

			int score = 2;
			int dense = 0;
			for (size_t i = 1; i < sizeof(window) / sizeof(window[0]) && dense < 6; ++i)
			{
				if (LooksHeapPointer(regions, window[i]))
					++dense;
			}
			score += dense;

			uintptr_t level = 0;
			uint32_t levelOffset = 0;
			uint32_t ownerOffset = 0;
			for (uint32_t plOffset : kLevelOffsets)
			{
				const size_t index = plOffset / 8;
				if (index >= sizeof(window) / sizeof(window[0]))
					continue;
				const uint64_t rawLevel = window[index];
				if (!LooksHeapPointer(regions, rawLevel))
					continue;
				const uintptr_t candidateLevel = static_cast<uintptr_t>(rawLevel);
				// 自指结构（TArray/容器）会在这里被误判，先排掉。
				if (candidateLevel == world)
					continue;
				uint64_t levelVtable = 0;
				if (!ReadU64(pid, candidateLevel, levelVtable) ||
					levelVtable < libUE4 || levelVtable >= moduleLimit ||
					(levelVtable & 3) != 0)
					continue;
				uint64_t ownerWindow[0x10]{};
				if (!ReadMem(pid, candidateLevel + 0x60, ownerWindow, sizeof(ownerWindow)))
					continue;
				for (size_t ownerIndex = 0; ownerIndex < 0x10; ++ownerIndex)
				{
					if (ownerWindow[ownerIndex] == value)
					{
						level = candidateLevel;
						levelOffset = plOffset;
						ownerOffset = static_cast<uint32_t>(0x60 + ownerIndex * 8);
						score += 8;
						// 赛季 SDK：PersistentLevel 固定 0xF8、OwningWorld 固定 0xA8
						if (plOffset == 0xF8)
							score += 4;
						if (ownerOffset == 0xA8)
							score += 4;
						break;
					}
				}
				if (level != 0)
					break;
			}

			if (level == 0)
				continue;

			if (score >= 10)
			{
				Candidate hit{};
				hit.slot = pageAddress + offset;
				hit.world = world;
				hit.level = level;
				hit.levelOffset = levelOffset;
				hit.ownerOffset = ownerOffset;
				hit.score = score;
				found.push_back(hit);
				std::sort(found.begin(), found.end(), [](const Candidate &a, const Candidate &b) { return a.score > b.score; });
				if (found.size() > static_cast<size_t>(maxHits))
					found.pop_back();
			}
		}
		}
		idx += runLen;
	}

	int count = 0;
	std::string summary;
	char line[192]{};
	std::snprintf(line, sizeof(line),
				  "pages=%llu failed=%llu cand=%llu vt=%llu hits=%zu; ",
				  static_cast<unsigned long long>(pagesScanned),
				  static_cast<unsigned long long>(pagesFailed),
				  static_cast<unsigned long long>(candidates),
				  static_cast<unsigned long long>(vtableHits),
				  found.size());
	summary += line;
	for (const Candidate &hit : found)
	{
		if (count >= maxHits)
			break;
		hits[count].slot = hit.slot;
		hits[count].world = hit.world;
		hits[count].level = hit.level;
		hits[count].levelOffset = hit.levelOffset;
		hits[count].ownerOffset = hit.ownerOffset;
		hits[count].score = hit.score;
		++count;
		std::snprintf(line, sizeof(line),
					  "slot=+0x%llX world=0x%llX level=0x%llX plOff=0x%X ownOff=0x%X score=%d; ",
					  static_cast<unsigned long long>(hit.slot - libUE4),
					  static_cast<unsigned long long>(hit.world),
					  static_cast<unsigned long long>(hit.level),
					  hit.levelOffset,
					  hit.ownerOffset,
					  hit.score);
		summary += line;
	}
	std::snprintf(detail, detailSize, "%s", summary.c_str());
	return count;
}

namespace
{
bool LooksObjectPointer(uintptr_t value, uintptr_t libUE4, uintptr_t moduleEnd)
{
	if (value < kHeapLow || value >= kHeapHigh || (value & 7) != 0)
		return false;
	if (value >= libUE4 && value < moduleEnd)
		return false;
	return true;
}

} // namespace

bool ValidateWorld(pid_t pid,
				   uintptr_t world,
				   uintptr_t libUE4,
				   uintptr_t moduleEnd,
				   char *detail,
				   size_t detailSize)
{
	if (driver == nullptr || pid <= 0 || world == 0)
	{
		std::snprintf(detail, detailSize, "invalid args");
		return false;
	}
	if (world < kHeapLow || world >= kHeapHigh || (world & 0xF) != 0)
	{
		std::snprintf(detail, detailSize, "world=0x%llX 非堆指针对齐",
					  static_cast<unsigned long long>(world));
		return false;
	}

	uint64_t vtable = 0;
	if (!ReadU64(pid, world, vtable) || vtable == 0)
	{
		std::snprintf(detail, detailSize, "读 world 头失败");
		return false;
	}
	if (libUE4 != 0 && moduleEnd > libUE4 &&
		(vtable < libUE4 || vtable >= moduleEnd))
	{
		std::snprintf(detail, detailSize,
					  "world=0x%llX vtable=0x%llX 不在模块内",
					  static_cast<unsigned long long>(world),
					  static_cast<unsigned long long>(vtable));
		return false;
	}

	uint64_t levelRaw = 0;
	if (!ReadU64(pid, world + 0xF8, levelRaw))
	{
		std::snprintf(detail, detailSize, "读 world+0xF8 失败");
		return false;
	}
	if (levelRaw < kHeapLow || levelRaw >= kHeapHigh || (levelRaw & 7) != 0)
	{
		std::snprintf(detail, detailSize,
					  "world=0x%llX PersistentLevel 无效 0x%llX",
					  static_cast<unsigned long long>(world),
					  static_cast<unsigned long long>(levelRaw));
		return false;
	}
	if (static_cast<uintptr_t>(levelRaw) == world)
	{
		std::snprintf(detail, detailSize,
					  "world=0x%llX PersistentLevel 自指（伪对象）",
					  static_cast<unsigned long long>(world));
		return false;
	}
	if (libUE4 != 0 && moduleEnd > libUE4)
	{
		uint64_t levelVtable = 0;
		if (!ReadU64(pid, static_cast<uintptr_t>(levelRaw), levelVtable) ||
			levelVtable < libUE4 || levelVtable >= moduleEnd)
		{
			std::snprintf(detail, detailSize,
						  "world=0x%llX level=0x%llX vtable=0x%llX 不在模块内",
						  static_cast<unsigned long long>(world),
						  static_cast<unsigned long long>(levelRaw),
						  static_cast<unsigned long long>(levelVtable));
			return false;
		}
	}

	uint64_t owner = 0;
	if (!ReadU64(pid, static_cast<uintptr_t>(levelRaw) + 0xA8, owner) ||
		owner != world)
	{
		std::snprintf(detail, detailSize,
					  "world=0x%llX level=0x%llX OwningWorld=0x%llX 不回指",
					  static_cast<unsigned long long>(world),
					  static_cast<unsigned long long>(levelRaw),
					  static_cast<unsigned long long>(owner));
		return false;
	}

	LevelActorProbe probe{};
	if (!ProbeLevelActors(pid, static_cast<uintptr_t>(levelRaw), libUE4,
						  moduleEnd, probe))
	{
		std::snprintf(detail, detailSize,
					  "world=0x%llX level=0x%llX Actor chain empty/unreadable "
					  "(map not ready or fake world)",
					  static_cast<unsigned long long>(world),
					  static_cast<unsigned long long>(levelRaw));
		return false;
	}

	std::snprintf(detail, detailSize,
				  "world=0x%llX vtable=0x%llX level=0x%llX actors=%d "
				  "chain=%s 校验通过",
				  static_cast<unsigned long long>(world),
				  static_cast<unsigned long long>(vtable),
				  static_cast<unsigned long long>(levelRaw),
				  probe.count,
				  LevelActorModeName(probe.mode));
	return true;
}

bool ValidateGNames(pid_t pid,
					uintptr_t gnamesAddress,
					char *detail,
					size_t detailSize)
{
	if (driver == nullptr || pid <= 0 || gnamesAddress == 0)
	{
		std::snprintf(detail, detailSize, "invalid args");
		return false;
	}

	uint64_t blocks0 = 0;
	if (!ReadU64(pid, gnamesAddress + 0x38, blocks0) ||
		blocks0 < kHeapLow || blocks0 >= kHeapHigh)
	{
		std::snprintf(detail, detailSize,
					  "FNamePool+0x38 Blocks[0]=0x%llX 无效",
					  static_cast<unsigned long long>(blocks0));
		return false;
	}

	uint8_t entry[16]{};
	if (!ReadMem(pid, static_cast<uintptr_t>(blocks0), entry, sizeof(entry)))
	{
		std::snprintf(detail, detailSize, "读 Blocks[0] 失败");
		return false;
	}
	uint16_t header = 0;
	std::memcpy(&header, entry, sizeof(header));
	const uint32_t length = header >> 6;
	if (length == 0 || length > 1024)
	{
		std::snprintf(detail, detailSize,
					  "entry0 header=0x%04X 长度=%u 异常",
					  static_cast<unsigned>(header), length);
		return false;
	}

	std::snprintf(detail, detailSize,
				  "FNamePool Blocks[0]=0x%llX entry0 len=%u wide=%d",
				  static_cast<unsigned long long>(blocks0),
				  length,
				  static_cast<int>(header & 1));
	return true;
}

struct ObjectsArray
{
	uintptr_t objectsAddress = 0;
	int32_t numElements = 0;
	int32_t numChunks = 0;
	int usedCandidate = -1;
	uint64_t chunkPointers[256]{};
};

// 解析 FUObjectArray：ObjObjects、NumElements（+0x8/+0xC/+0x14/+0x18 逐个试）、
// Chunk 指针表。FindWorldViaObjects / FindWorldViaActorOuter 共用。
bool OpenObjectsArray(pid_t pid,
					  uintptr_t libUE4,
					  uintptr_t moduleEnd,
					  uintptr_t uobjectArrayOffset,
					  const std::vector<Region> &regions,
					  ObjectsArray &array,
					  char *detail,
					  size_t detailSize)
{
	const uintptr_t arrayAddress = libUE4 + uobjectArrayOffset;
	uint8_t head[0x40]{};
	if (!ReadMem(pid, arrayAddress, head, sizeof(head)))
	{
		std::snprintf(detail, detailSize,
					  "读 FUObjectArray(+0x%llX) 失败",
					  static_cast<unsigned long long>(uobjectArrayOffset));
		return 0;
	}

	uint64_t objectsRaw = 0;
	std::memcpy(&objectsRaw, head + 0x10, sizeof(objectsRaw));
	if (!LooksHeapPointer(regions, objectsRaw))
	{
		std::snprintf(detail, detailSize,
					  "ObjObjects.Objects=0x%llX 非堆指针 (head=%02X%02X%02X%02X "
					  "%02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X)",
					  static_cast<unsigned long long>(objectsRaw),
					  head[0], head[1], head[2], head[3],
					  head[4], head[5], head[6], head[7],
					  head[8], head[9], head[10], head[11],
					  head[12], head[13], head[14], head[15]);
		return 0;
	}

	// TUObjectArray::NumElements 在不同版本里落在 +0x8/+0xC/+0x14/+0x18（相对
	// ObjObjects），逐个探测，取第一个落在合理区间且 Chunk 指针可读的。
	int32_t countCandidates[4]{};
	std::memcpy(&countCandidates[0], head + 0x18, sizeof(int32_t));
	std::memcpy(&countCandidates[1], head + 0x1c, sizeof(int32_t));
	std::memcpy(&countCandidates[2], head + 0x24, sizeof(int32_t));
	std::memcpy(&countCandidates[3], head + 0x28, sizeof(int32_t));

	const uintptr_t objectsAddress = static_cast<uintptr_t>(objectsRaw);
	int32_t numElements = 0;
	int32_t numChunks = 0;
	int usedCandidate = -1;
	uint64_t chunkPointers[256]{};
	for (int i = 0; i < 4; ++i)
	{
		const int32_t candidate = countCandidates[i];
		if (candidate < 0x1000 || candidate > 0x400000)
			continue;
		const int32_t chunks = (candidate + 0xFFFF) >> 16;
		if (chunks <= 0 || chunks > 256)
			continue;
		if (!ReadMem(pid, objectsAddress, chunkPointers,
					 static_cast<size_t>(chunks) * sizeof(uint64_t)))
			continue;
		if (!LooksHeapPointer(regions, chunkPointers[0]))
			continue;
		uint64_t firstObject = 0;
		if (!ReadU64(pid, static_cast<uintptr_t>(chunkPointers[0]),
					 firstObject) ||
			!LooksObjectPointer(static_cast<uintptr_t>(firstObject),
								libUE4, moduleEnd))
			continue;
		numElements = candidate;
		numChunks = chunks;
		usedCandidate = i;
		break;
	}
	if (usedCandidate < 0)
	{
		std::snprintf(detail, detailSize,
					  "FUObjectArray 校验失败: cnt=[%d %d %d %d] Objects=0x%llX",
					  countCandidates[0], countCandidates[1],
					  countCandidates[2], countCandidates[3],
					  static_cast<unsigned long long>(objectsRaw));
		return 0;
	}

	EMU_LOGI("objects-scan: Objects=0x%llX NumElements=%d chunks=%d (field+0x%X)",
			 static_cast<unsigned long long>(objectsAddress),
			 numElements, numChunks, 0x8 + usedCandidate * 4);
	array.objectsAddress = objectsAddress;
	array.numElements = numElements;
	array.numChunks = numChunks;
	array.usedCandidate = usedCandidate;
	for (int i = 0; i < numChunks; ++i)
		array.chunkPointers[i] = chunkPointers[i];
	return true;
}

uintptr_t FindWorldViaObjects(pid_t pid,
							  uintptr_t libUE4,
							  uintptr_t moduleEnd,
							  uintptr_t uobjectArrayOffset,
							  char *detail,
							  size_t detailSize)
{
	if (driver == nullptr || pid <= 0 || libUE4 == 0 || uobjectArrayOffset == 0)
	{
		std::snprintf(detail, detailSize, "invalid args");
		return 0;
	}

	std::vector<Region> regions;
	if (!ParseMaps(pid, regions) || regions.empty())
	{
		std::snprintf(detail, detailSize, "read /proc/%d/maps failed", pid);
		return 0;
	}

	if (moduleEnd <= libUE4)
		moduleEnd = libUE4 + 0x40000000ULL;

	ObjectsArray array{};
	if (!OpenObjectsArray(pid, libUE4, moduleEnd, uobjectArrayOffset, regions,
						  array, detail, detailSize))
		return 0;
	const uintptr_t objectsAddress = array.objectsAddress;
	const int32_t numElements = array.numElements;
	const int32_t numChunks = array.numChunks;
	const uint64_t *chunkPointers = array.chunkPointers;

	std::vector<uint8_t> block(256 * 0x18);
	uint64_t scanned = 0;
	uint64_t heapObjects = 0;
	uint64_t levelHits = 0;
	uintptr_t found = 0;
	uintptr_t foundLevel = 0;
	uint64_t structuralHits = 0;
	uint64_t deadHits = 0;
	int bestScore = -1;
	int foundMode = -1;
	int32_t foundActors = 0;
	struct ScanCandidate
	{
		uintptr_t world = 0;
		uintptr_t level = 0;
		int32_t actors = 0;
		int mode = -1;
		int score = 0;
	};
	ScanCandidate candidates[8]{};
	int candidateCount = 0;
	const time_t started = ::time(nullptr);

	for (int32_t chunk = 0; chunk < numChunks; ++chunk)
	{
		const uintptr_t chunkBase =
			static_cast<uintptr_t>(chunkPointers[chunk]);
		if (!LooksHeapPointer(regions, chunkBase))
			continue;
		const int32_t remaining = numElements - chunk * 0x10000;
		const int32_t items = remaining > 0x10000 ? 0x10000 : remaining;
		for (int32_t offset = 0; offset < items; offset += 256)
		{
			if (::time(nullptr) - started > 600)
			{
				std::snprintf(detail, detailSize,
							  "objects-scan 600s 超时 scanned=%llu heap=%llu level=%llu",
							  static_cast<unsigned long long>(scanned),
							  static_cast<unsigned long long>(heapObjects),
							  static_cast<unsigned long long>(levelHits));
				return 0;
			}
			const int32_t n = items - offset > 256 ? 256 : items - offset;
			if (!ReadMem(pid, chunkBase + static_cast<uintptr_t>(offset) * 0x18,
						 block.data(), static_cast<size_t>(n) * 0x18))
			{
				scanned += n;
				continue;
			}
			for (int32_t k = 0; k < n; ++k)
			{
				uint64_t objectRaw = 0;
				std::memcpy(&objectRaw, block.data() + static_cast<size_t>(k) * 0x18,
							sizeof(objectRaw));
				++scanned;
				const uintptr_t object = static_cast<uintptr_t>(objectRaw);
				if (!LooksObjectPointer(object, libUE4, moduleEnd))
					continue;
				++heapObjects;

				uint8_t header[0x100]{};
				if (!ReadMem(pid, object, header, sizeof(header)))
					continue;
				uint64_t vtable = 0;
				std::memcpy(&vtable, header, sizeof(vtable));
				if (vtable < libUE4 || vtable >= moduleEnd ||
					(vtable & 3) != 0)
					continue;
				uint64_t levelRaw = 0;
				std::memcpy(&levelRaw, header + 0xF8, sizeof(levelRaw));
				if (levelRaw < kHeapLow || levelRaw >= kHeapHigh ||
					(levelRaw & 7) != 0)
					continue;
				uint64_t owner = 0;
				if (!ReadU64(pid, static_cast<uintptr_t>(levelRaw) + 0xA8,
						 owner))
					continue;
				++levelHits;
				if (owner != object)
					continue;
				++structuralHits;

				LevelActorProbe probe{};
				if (!ProbeLevelActors(pid, static_cast<uintptr_t>(levelRaw),
									  libUE4, moduleEnd, probe))
				{
					++deadHits;
					if (deadHits <= 3)
					{
						EMU_LOGW("objects-scan reject: world=0x%llX "
								 "level=0x%llX owner ok but actors empty "
								 "(map still loading?)",
								 static_cast<unsigned long long>(object),
								 static_cast<unsigned long long>(levelRaw));
					}
					continue;
				}

				int score = 100 + probe.count;
				if (score > 2000)
					score = 2000;
				uint64_t gameStateProbe = 0;
				if (ReadU64(pid, object + 0x140, gameStateProbe) &&
					LooksObjectPointerValue(gameStateProbe, libUE4, moduleEnd))
					score += 50;
				if (score > bestScore)
				{
					bestScore = score;
					found = object;
					foundLevel = static_cast<uintptr_t>(levelRaw);
					foundMode = probe.mode;
					foundActors = probe.count;
					EMU_LOGI("objects-scan candidate: world=0x%llX "
							 "level=0x%llX actors=%d chain=%s score=%d",
							 static_cast<unsigned long long>(found),
							 static_cast<unsigned long long>(foundLevel),
							 foundActors, LevelActorModeName(foundMode), score);
				}
				if (candidateCount < 8)
				{
					ScanCandidate &slot = candidates[candidateCount++];
					slot.world = object;
					slot.level = static_cast<uintptr_t>(levelRaw);
					slot.actors = probe.count;
					slot.mode = probe.mode;
					slot.score = score;
				}
			}
			if ((scanned % 65536) < 256)
			{
				EMU_LOGI("objects-scan: scanned=%llu heap=%llu level=%llu/%llu",
						 static_cast<unsigned long long>(scanned),
						 static_cast<unsigned long long>(heapObjects),
						 static_cast<unsigned long long>(levelHits),
						 static_cast<unsigned long long>(numElements));
			}
		}
	}

	for (int i = 0; i < candidateCount; ++i)
	{
		EMU_LOGI("objects-scan cand[%d]: world=0x%llX level=0x%llX actors=%d "
				 "chain=%s score=%d",
				 i,
				 static_cast<unsigned long long>(candidates[i].world),
				 static_cast<unsigned long long>(candidates[i].level),
				 candidates[i].actors,
				 LevelActorModeName(candidates[i].mode),
				 candidates[i].score);
	}
	EMU_LOGI("objects-scan summary: structural=%llu live=%d dead=%llu "
			 "scanned=%llu heap=%llu level=%llu total=%d",
			 static_cast<unsigned long long>(structuralHits),
			 candidateCount,
			 static_cast<unsigned long long>(deadHits),
			 static_cast<unsigned long long>(scanned),
			 static_cast<unsigned long long>(heapObjects),
			 static_cast<unsigned long long>(levelHits),
			 numElements);

	if (found == 0)
	{
		std::snprintf(detail, detailSize,
					  "objects-scan MISS: no live world (structural=%llu "
					  "dead=%llu) scanned=%llu heap=%llu level=%llu total=%d",
					  static_cast<unsigned long long>(structuralHits),
					  static_cast<unsigned long long>(deadHits),
					  static_cast<unsigned long long>(scanned),
					  static_cast<unsigned long long>(heapObjects),
					  static_cast<unsigned long long>(levelHits),
					  numElements);
		return 0;
	}

	// 命中后再验一次 GameState(0x140) 是否像堆指针，只用于打分/日志。
	uint64_t gameState = 0;
	const bool hasGameState =
		ReadU64(pid, found + 0x140, gameState) &&
		LooksHeapPointer(regions, gameState);
	std::snprintf(detail, detailSize,
				  "HIT(live) world=0x%llX level=0x%llX actors=%d "
				  "chain=%s gameState=0x%llX(%d) structural=%llu dead=%llu "
				  "scanned=%llu heap=%llu level=%llu total=%d",
				  static_cast<unsigned long long>(found),
				  static_cast<unsigned long long>(foundLevel),
				  foundActors,
				  LevelActorModeName(foundMode),
				  static_cast<unsigned long long>(gameState),
				  hasGameState ? 1 : 0,
				  static_cast<unsigned long long>(structuralHits),
				  static_cast<unsigned long long>(deadHits),
				  static_cast<unsigned long long>(scanned),
				  static_cast<unsigned long long>(heapObjects),
				  static_cast<unsigned long long>(levelHits),
				  numElements);
	return found;
}

// v13: World 反查。枚举 FUObjectArray：UObject::OuterPrivate(0x10) 是 ULevel，
// ULevel::OwningWorld(0xA8) 拿回 UWorld，再用 UWorld::PersistentLevel(0xF8) 回指
// 和活 Actor 链验活。isCandidate 只用于优先命中（类名），最终以结构 + Actor 链为准；
// 结构验活成功但类名不匹配的候选记为 loose，作为兜底仍可用。
uintptr_t FindWorldViaActorOuter(pid_t pid,
								 uintptr_t libUE4,
								 uintptr_t moduleEnd,
								 uintptr_t uobjectArrayOffset,
								 bool (*isCandidate)(uintptr_t object, void *ctx),
								 void *ctx,
								 char *detail,
								 size_t detailSize)
{
	if (driver == nullptr || pid <= 0 || libUE4 == 0 || uobjectArrayOffset == 0)
	{
		std::snprintf(detail, detailSize, "world-recover invalid args");
		return 0;
	}

	std::vector<Region> regions;
	if (!ParseMaps(pid, regions) || regions.empty())
	{
		std::snprintf(detail, detailSize, "read /proc/%d/maps failed", pid);
		return 0;
	}

	if (moduleEnd <= libUE4)
		moduleEnd = libUE4 + 0x40000000ULL;

	ObjectsArray array{};
	if (!OpenObjectsArray(pid, libUE4, moduleEnd, uobjectArrayOffset, regions,
						  array, detail, detailSize))
		return 0;

	std::vector<uint8_t> block(256 * 0x18);
	uint64_t scanned = 0;
	uint64_t structural = 0;
	uint64_t named = 0;
	int rejected = 0;
	uintptr_t looseWorld = 0;
	uintptr_t looseLevel = 0;
	const time_t started = ::time(nullptr);

	for (int32_t chunk = 0; chunk < array.numChunks; ++chunk)
	{
		const uintptr_t chunkBase =
			static_cast<uintptr_t>(array.chunkPointers[chunk]);
		if (!LooksHeapPointer(regions, chunkBase))
			continue;
		const int32_t remaining = array.numElements - chunk * 0x10000;
		const int32_t items = remaining > 0x10000 ? 0x10000 : remaining;
		for (int32_t offset = 0; offset < items; offset += 256)
		{
			if (::time(nullptr) - started > 600)
			{
				std::snprintf(detail, detailSize,
							  "world-recover timeout scanned=%llu structural=%llu",
							  static_cast<unsigned long long>(scanned),
							  static_cast<unsigned long long>(structural));
				return 0;
			}
			const int32_t n = items - offset > 256 ? 256 : items - offset;
			if (!ReadMem(pid, chunkBase + static_cast<uintptr_t>(offset) * 0x18,
						 block.data(), static_cast<size_t>(n) * 0x18))
			{
				scanned += n;
				continue;
			}
			for (int32_t k = 0; k < n; ++k)
			{
				uint64_t objectRaw = 0;
				std::memcpy(&objectRaw, block.data() + static_cast<size_t>(k) * 0x18,
							sizeof(objectRaw));
				++scanned;
				const uintptr_t object = static_cast<uintptr_t>(objectRaw);
				if (!LooksObjectPointer(object, libUE4, moduleEnd))
					continue;

				uint8_t header[0x100]{};
				if (!ReadMem(pid, object, header, sizeof(header)))
					continue;
				uint64_t vtable = 0;
				std::memcpy(&vtable, header, sizeof(vtable));
				if (vtable < libUE4 || vtable >= moduleEnd || (vtable & 3) != 0)
					continue;

				// AActor 的 Outer 是它所在的 ULevel（关卡内 Actor 都这样）。
				uint64_t outer = 0;
				std::memcpy(&outer, header + 0x10, sizeof(outer));
				if (outer < kHeapLow || outer >= kHeapHigh || (outer & 7) != 0)
					continue;
				uint64_t world = 0;
				if (!ReadU64(pid, static_cast<uintptr_t>(outer) + 0xA8, world) ||
					world < kHeapLow || world >= kHeapHigh || (world & 0xF) != 0)
					continue;
				uint64_t levelBack = 0;
				if (!ReadU64(pid, static_cast<uintptr_t>(world) + 0xF8, levelBack) ||
					levelBack != outer)
					continue;
				++structural;

				LevelActorProbe probe{};
				if (!ProbeLevelActors(pid, static_cast<uintptr_t>(outer), libUE4,
									  moduleEnd, probe))
				{
					++rejected;
					if (rejected <= 3)
					{
						EMU_LOGW("world-recover reject: world=0x%llX level=0x%llX "
								 "actor chain empty",
								 static_cast<unsigned long long>(world),
								 static_cast<unsigned long long>(outer));
					}
					continue;
				}
				if (looseWorld == 0)
				{
					looseWorld = static_cast<uintptr_t>(world);
					looseLevel = static_cast<uintptr_t>(outer);
				}
				if (isCandidate != nullptr && isCandidate(object, ctx))
				{
					++named;
					std::snprintf(detail, detailSize,
								  "world-recover HIT: world=0x%llX level=0x%llX "
								  "via=0x%llX actors=%d chain=%s structural=%llu "
								  "scanned=%llu",
								  static_cast<unsigned long long>(world),
								  static_cast<unsigned long long>(outer),
								  static_cast<unsigned long long>(object),
								  probe.count,
								  LevelActorModeName(probe.mode),
								  static_cast<unsigned long long>(structural),
								  static_cast<unsigned long long>(scanned));
					return static_cast<uintptr_t>(world);
				}
			}
		}
	}

	if (looseWorld != 0)
	{
		std::snprintf(detail, detailSize,
					  "world-recover HIT(loose): world=0x%llX level=0x%llX "
					  "structural=%llu named=%llu scanned=%llu",
					  static_cast<unsigned long long>(looseWorld),
					  static_cast<unsigned long long>(looseLevel),
					  static_cast<unsigned long long>(structural),
					  static_cast<unsigned long long>(named),
					  static_cast<unsigned long long>(scanned));
		return looseWorld;
	}

	std::snprintf(detail, detailSize,
				  "world-recover MISS: no actor-derived world "
				  "(structural=%llu named=%llu rejected=%d scanned=%llu total=%d)",
				  static_cast<unsigned long long>(structural),
				  static_cast<unsigned long long>(named),
				  rejected,
				  static_cast<unsigned long long>(scanned),
				  array.numElements);
	return 0;
}
}
