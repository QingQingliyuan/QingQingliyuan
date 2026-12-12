#include "BridgeLocator.h"

#include "coord_driver_bridge.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_set>

namespace
{
constexpr uint64_t kPtrLow = 0x10000000ULL;
constexpr uint64_t kPtrHigh = 0x10000000000ULL;
constexpr uint64_t kChunk = 64 * 1024;
constexpr uint64_t kMaxSegmentScan = 48ULL * 1024 * 1024;
constexpr uint64_t kMaxTotalScan = 96ULL * 1024 * 1024;

// v17 P0: 方法体预检窗口与拒绝日志上限。
constexpr uint64_t kMaddPrecheckSpan = 0x800;
constexpr uint64_t kCtxReadableSpan = 0x200;
constexpr size_t kMaxRejectLog = 48;

// v17 P2: 代码段兜底扫描参数。
constexpr uint64_t kExecChunk = 1ULL * 1024 * 1024;
// v18: 512MB 一轮要烧 4~5 秒 CPU（实测 03:15:28 -> 03:15:39 之间 fps 掉到 12）。
// 兜底本来就只是“万一桥形状变了”的保险，压到 64MB 足够覆盖 .text 前段，
// 再配合 emu_runtime 侧的失败闩锁，避免每轮重复扫。
constexpr uint64_t kMaxExecScan = 64ULL * 1024 * 1024;
constexpr uint64_t kMaxFallbackDataScan = 32ULL * 1024 * 1024;
constexpr uint64_t kHeadBacktrack = 0x800;
constexpr size_t kMaxHits = 256;
constexpr size_t kMaxHeads = 24;

// MADD/SMADDL: (insn & 0x7FE08000) == 0x1B000000 / 0x1B200000
// sf 位被掩掉，所以 0x9B.. 与 0x1B.. 都能命中。
constexpr uint32_t kMaddMask = 0x7FE08000U;
constexpr uint32_t kMaddValue = 0x1B000000U;
constexpr uint32_t kSmaddlValue = 0x1B200000U;

uint64_t Untag(uint64_t value)
{
	return value & 0x00FFFFFFFFFFFFFFULL;
}

bool IsPointer(uint64_t value)
{
	return value > kPtrLow && value < kPtrHigh && value != 0x7F800001ULL;
}

bool ReadMem(uint64_t address, void *buffer, size_t size)
{
	return CoordDriverBridge::Read(address, buffer, size);
}

bool IsMaddWord(uint32_t insn)
{
	return (insn & kMaddMask) == kMaddValue;
}

bool IsSmaddlWord(uint32_t insn)
{
	return (insn & kMaddMask) == kSmaddlValue;
}

// P0: 方法体前 0x800 字节内必须有 MADD/SMADDL，否则不可能是解密函数。
uint32_t CountMaddNear(uint64_t entry)
{
	uint8_t buffer[kMaddPrecheckSpan] = {};
	if (!ReadMem(entry, buffer, sizeof(buffer)))
	{
		// 读不到半段就按已读到的部分算；整段读失败返回 0 由调用方丢弃。
		uint8_t head[0x100] = {};
		if (!ReadMem(entry, head, sizeof(head)))
			return 0;
		uint32_t count = 0;
		for (size_t offset = 0; offset + 4 <= sizeof(head); offset += 4)
		{
			uint32_t insn = 0;
			std::memcpy(&insn, head + offset, sizeof(insn));
			if (IsMaddWord(insn) || IsSmaddlWord(insn))
				++count;
		}
		return count;
	}

	uint32_t count = 0;
	for (size_t offset = 0; offset + 4 <= sizeof(buffer); offset += 4)
	{
		uint32_t insn = 0;
		std::memcpy(&insn, buffer + offset, sizeof(insn));
		if (IsMaddWord(insn) || IsSmaddlWord(insn))
			++count;
	}
	return count;
}

struct Segment
{
	uint64_t begin = 0;
	uint64_t end = 0;
	uint64_t fileEnd = 0;
};

bool ReadElfWritableSegments(uint64_t libUE4, std::vector<Segment> &segments)
{
	uint8_t header[64] = {};
	if (!ReadMem(libUE4, header, sizeof(header)))
		return false;
	if (!(header[0] == 0x7F && header[1] == 'E' && header[2] == 'L' && header[3] == 'F'))
		return false;

	uint64_t phoff = 0;
	uint16_t phentsize = 0;
	uint16_t phnum = 0;
	std::memcpy(&phoff, header + 0x20, sizeof(phoff));
	std::memcpy(&phentsize, header + 0x36, sizeof(phentsize));
	std::memcpy(&phnum, header + 0x38, sizeof(phnum));
	if (phnum == 0 || phnum > 128 || phentsize < 56)
		return false;

	std::vector<uint8_t> phdrs(static_cast<size_t>(phentsize) * phnum);
	if (!ReadMem(libUE4 + phoff, phdrs.data(), phdrs.size()))
		return false;

	for (uint16_t index = 0; index < phnum; ++index)
	{
		const uint8_t *ph = phdrs.data() + static_cast<size_t>(index) * phentsize;
		uint32_t type = 0;
		uint32_t flags = 0;
		uint64_t vaddr = 0;
		uint64_t filesz = 0;
		uint64_t memsz = 0;
		std::memcpy(&type, ph + 0x00, sizeof(type));
		std::memcpy(&flags, ph + 0x04, sizeof(flags));
		std::memcpy(&vaddr, ph + 0x10, sizeof(vaddr));
		std::memcpy(&filesz, ph + 0x20, sizeof(filesz));
		std::memcpy(&memsz, ph + 0x28, sizeof(memsz));
		if (type != 1 || (flags & 0x2) == 0 || memsz < 8)
			continue;
		Segment segment;
		segment.begin = libUE4 + vaddr;
		segment.end = segment.begin + memsz;
		segment.fileEnd = segment.begin + std::min(filesz, memsz);
		segments.push_back(segment);
	}
	return !segments.empty();
}

bool InExec(const std::vector<std::pair<uintptr_t, uintptr_t>> &regions, uint64_t address)
{
	for (const auto &region : regions)
	{
		if (address >= region.first && address < region.second)
			return true;
	}
	return false;
}

// 函数头特征：stp x?,x?,[sp,#-imm]!  /  sub sp,sp,#imm
bool IsPrologue(uint32_t insn)
{
	// stp (pre-index, 64-bit) with Rn = SP
	if ((insn & 0xFFC00000U) == 0xA9800000U &&
		((insn >> 5) & 0x1FU) == 31U &&
		((insn >> 23) & 0x3U) == 3U)
		return true;
	// sub sp, sp, #imm  /  sub sp, sp, #imm, lsl #12
	if ((insn & 0xFFC003FFU) == 0xD10003FFU)
		return true;
	if ((insn & 0xFFC003FFU) == 0xD14003FFU)
		return true;
	return false;
}

bool IsBoundary(uint32_t insn)
{
	// ret / b / bl / br / blr：函数边界
	if (insn == 0xD65F03C0U) // ret
		return true;
	if ((insn & 0x7C000000U) == 0x14000000U) // b / bl (bit31 = BL)
		return true;
	if ((insn & 0xFFFFFC1FU) == 0xD61F0000U) // br
		return true;
	if ((insn & 0xFFFFFC1FU) == 0xD63F0000U) // blr
		return true;
	return false;
}

// P2: 命中点回溯到函数头；中途遇到 ret 说明命中和头不在同一个函数里。
uint64_t BacktrackHead(uint64_t hit)
{
	const uint64_t backStart = hit > kHeadBacktrack ? hit - kHeadBacktrack : 0;
	const size_t span = static_cast<size_t>(hit - backStart) + 4;
	std::vector<uint8_t> window(span, 0);
	if (!ReadMem(backStart, window.data(), span))
		return 0;

	for (uint64_t cursor = hit - 4; cursor >= backStart + 4; cursor -= 4)
	{
		uint32_t insn = 0;
		std::memcpy(&insn, window.data() + (cursor - backStart), sizeof(insn));
		uint32_t before = 0;
		std::memcpy(&before, window.data() + (cursor - 4 - backStart), sizeof(before));

		if (!IsPrologue(insn))
			continue;
		// 头的前一条必须是边界，否则可能是函数中间的分支目标。
		if (!IsBoundary(before))
			continue;
		// 头到命中点之间不允许出现 ret。
		bool crossedRet = false;
		for (uint64_t scan = cursor; scan < hit; scan += 4)
		{
			uint32_t word = 0;
			std::memcpy(&word, window.data() + (scan - backStart), sizeof(word));
			if (word == 0xD65F03C0U)
			{
				crossedRet = true;
				break;
			}
		}
		if (crossedRet)
			continue;
		return cursor;
	}
	return 0;
}
} // namespace

namespace coord_dec
{
BridgeScanResult Scan(uint64_t libUE4, size_t maxCandidates)
{
	BridgeScanResult result;
	if (!IsPointer(libUE4))
	{
		result.message = "libUE4 base is not a pointer";
		return result;
	}

	std::vector<Segment> segments;
	if (!ReadElfWritableSegments(libUE4, segments))
	{
		result.message = "ELF header/program headers unreadable";
		return result;
	}
	result.segments = segments.size();

	// Prefer file-backed data segments, then large bss tails.
	std::sort(segments.begin(), segments.end(), [](const Segment &a, const Segment &b) {
		const bool fa = a.fileEnd > a.begin;
		const bool fb = b.fileEnd > b.begin;
		if (fa != fb)
			return fa > fb;
		return a.begin < b.begin;
	});

	const auto execRegions = CoordDriverBridge::GetScanRegions();

	// Image extent from the segment table, not a magic span: heap objects can
	// sit directly past a large module.
	uint64_t imageLow = libUE4;
	uint64_t imageHigh = libUE4;
	for (const Segment &segment : segments)
		imageHigh = std::max(imageHigh, segment.end);

	std::vector<BridgeCandidate> found;
	std::unordered_set<uint64_t> seenObjects;
	std::unordered_map<uint64_t, uint32_t> maddByEntry;
	uint64_t total = 0;
	size_t logged = 0;

	auto Reject = [&](const char *reason, uint64_t slot, uint64_t pointer, uint64_t ctx,
					  uint64_t entry, uint64_t detail) {
		++result.rejected;
		if (logged >= kMaxRejectLog)
			return;
		++logged;
		std::printf("[bridge] reject slot=0x%llX object=0x%llX ctx=0x%llX entry=0x%llX reason=%s detail=0x%llX\n",
					static_cast<unsigned long long>(slot),
					static_cast<unsigned long long>(pointer),
					static_cast<unsigned long long>(ctx),
					static_cast<unsigned long long>(entry),
					reason,
					static_cast<unsigned long long>(detail));
	};

	for (const Segment &segment : segments)
	{
		if (total >= kMaxTotalScan)
			break;
		const uint64_t segmentCap = std::min<uint64_t>(segment.end - segment.begin, kMaxSegmentScan);
		const uint64_t scanEnd = segment.begin + std::min(segmentCap, kMaxTotalScan - total);
		total += scanEnd - segment.begin;
		result.bytesScanned += scanEnd - segment.begin;

		std::vector<uint8_t> chunk(kChunk);
		for (uint64_t cursor = segment.begin; cursor < scanEnd; cursor += kChunk)
		{
			const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk, scanEnd - cursor));
			if (!ReadMem(cursor, chunk.data(), want))
				continue;
			for (size_t offset = 0; offset + 8 <= want; offset += 8)
			{
				uint64_t raw = 0;
				std::memcpy(&raw, chunk.data() + offset, sizeof(raw));
				const uint64_t pointer = Untag(raw);
				++result.slotsTested;
				if (!IsPointer(pointer) || (pointer & 0x7) != 0)
					continue;
				if (pointer >= imageLow && pointer < imageHigh)
					continue; // relocation into the module itself
				++result.pointerLike;
				if (seenObjects.count(pointer))
					continue;

				uint8_t object[0x100] = {};
				if (!ReadMem(pointer - 8, object, sizeof(object)))
					continue;

				uint64_t ctx = 0;
				uint64_t self = 0;
				uint64_t entry = 0;
				std::memcpy(&ctx, object + 0x00, sizeof(ctx));       // *(p - 8)
				std::memcpy(&self, object + 0x08, sizeof(self));      // *p
				std::memcpy(&entry, object + 0xA8, sizeof(entry));    // *(p + 0xA0)
				++result.shapeOk;

				// v18: 真机日志显示 156215 个候选的 self 全是同一个值、
				// entry 也全是同一个地址 —— 这版桥对象不是严格自回指。
				// self 降级为加分项，硬条件交给 ctx 可读 + entry 在 exec +
				// 方法体内有 MADD，并按 entry 去重（同 entry 只读一次 0x800）。
				const uint64_t selfU = Untag(self);
				const bool selfBack =
					selfU == pointer ||
					(selfU >= pointer && selfU < pointer + 0x400) ||
					(selfU + 0x400 >= pointer && selfU < pointer);
				if (!selfBack)
					++result.rejectSelf; // 只计数，不丢弃

				// P0-2: ctx 必须 8 字节对齐且 ctx-8 起 0x200 字节可读。
				if (!IsPointer(Untag(ctx)) || (Untag(ctx) & 0x7) != 0)
				{
					++result.rejectAlign;
					Reject("align", cursor + offset, pointer, Untag(ctx), Untag(entry), Untag(ctx) & 0x7);
					continue;
				}
				uint8_t ctxProbe[kCtxReadableSpan] = {};
				if (!ReadMem(Untag(ctx) - 8, ctxProbe, sizeof(ctxProbe)))
				{
					++result.rejectRead;
					Reject("read", cursor + offset, pointer, Untag(ctx), Untag(entry), 0);
					continue;
				}

				// P0-3: entry 必须落在可执行段。
				if (!IsPointer(Untag(entry)) || !InExec(execRegions, Untag(entry)))
				{
					++result.rejectExec;
					Reject("exec", cursor + offset, pointer, Untag(ctx), Untag(entry), 0);
					continue;
				}

				// P0-4: 方法体前 0x800 字节内必须有 MADD/SMADDL。
				// 同一 entry 只读一次：真机里几十万候选会收敛到少数几个 entry。
				const uint64_t entryU = Untag(entry);
				uint32_t madd = 0;
				const auto cachedMadd = maddByEntry.find(entryU);
				if (cachedMadd != maddByEntry.end())
				{
					madd = cachedMadd->second;
				}
				else
				{
					madd = CountMaddNear(entryU);
					maddByEntry.emplace(entryU, madd);
				}
				if (madd == 0)
				{
					++result.rejectNoMadd;
					Reject("no-madd", cursor + offset, pointer, Untag(ctx), entryU, 0);
					continue;
				}

				BridgeCandidate candidate;
				candidate.slot = cursor + offset;
				candidate.object = pointer;
				candidate.ctx = Untag(ctx);
				candidate.entry = Untag(entry);
				candidate.entryOffset = 0xA0;
				candidate.score = 1 + static_cast<int>(std::min<uint32_t>(madd, 8)) * 2;
				if (selfBack)
					candidate.score += 6; // 自引用是强特征
				if (candidate.object >= segment.begin && candidate.object < segment.end)
					candidate.score += 1; // static singleton
				if (candidate.slot < segment.fileEnd)
					candidate.score += 1; // file-backed slot

				seenObjects.insert(pointer);
				found.push_back(candidate);
			}
		}
	}

	std::sort(found.begin(), found.end(), [](const BridgeCandidate &a, const BridgeCandidate &b) {
		if (a.score != b.score)
			return a.score > b.score;
		return a.slot < b.slot;
	});
	if (found.size() > maxCandidates)
		found.resize(maxCandidates);
	result.candidates = std::move(found);
	result.ok = !result.candidates.empty();
	result.message = result.ok ? "ok" : "no candidate passed identity+madd verification";
	return result;
}

// P2: 桥候选全被拒时的代码段兜底。
// 1) 扫可执行段找 SMADDL + 紧随其后的 STP/STR [sp]（hash 结果落栈的特征）；
// 2) 从命中点回溯函数头；
// 3) 用 ctx-8 指针表反查哪张表的 +0xA0 正好等于这个 entry；
// 4) 最终由 find_dec 裁判，这里只提供入口。
BridgeScanResult ScanCodeFallback(uint64_t libUE4, size_t maxCandidates)
{
	BridgeScanResult result;
	result.fallback = true;
	if (!IsPointer(libUE4))
	{
		result.message = "fallback: libUE4 base is not a pointer";
		return result;
	}

	std::vector<Segment> segments;
	if (!ReadElfWritableSegments(libUE4, segments))
	{
		result.message = "fallback: ELF header/program headers unreadable";
		return result;
	}
	result.segments = segments.size();

	const auto execRegions = CoordDriverBridge::GetScanRegions();
	if (execRegions.empty())
	{
		result.message = "fallback: no executable region from /proc/maps";
		return result;
	}

	std::vector<uint64_t> hits;
	std::vector<uint8_t> chunk(kExecChunk);
	uint64_t scanned = 0;

	for (const auto &region : execRegions)
	{
		if (hits.size() >= kMaxHits || scanned >= kMaxExecScan)
			break;
		const uint64_t regionSize = region.second - region.first;
		const uint64_t limit = std::min<uint64_t>(regionSize, kMaxExecScan - scanned);
		uint64_t cursor = region.first;
		const uint64_t regionEnd = region.first + limit;
		while (cursor < regionEnd && hits.size() < kMaxHits)
		{
			const size_t want = static_cast<size_t>(std::min<uint64_t>(kExecChunk, regionEnd - cursor));
			if (!ReadMem(cursor, chunk.data(), want))
				break;
			scanned += want;
			for (size_t offset = 0; offset + 4 * 9 <= want; offset += 4)
			{
				uint32_t insn = 0;
				std::memcpy(&insn, chunk.data() + offset, sizeof(insn));
				if (!IsSmaddlWord(insn))
					continue;
				// 紧随其后的 8 条里找 STP/STR 到 [sp]（hash 结果落栈）。
				bool spilled = false;
				for (size_t step = 1; step <= 8; ++step)
				{
					uint32_t next = 0;
					std::memcpy(&next, chunk.data() + offset + step * 4, sizeof(next));
					// STP/STNP 任意寻址模式（含 pre/post index）
					const uint32_t pairOp = next & 0x3F000000U;
					const bool stp = pairOp == 0x29000000U || pairOp == 0x28000000U;
					// STR/STUR 任意寻址模式
					const uint32_t strOp = next & 0x3F000000U;
					const bool str = strOp == 0x39000000U || strOp == 0x38000000U;
					if ((stp || str) && (((next >> 5) & 0x1FU) == 31U))
					{
						spilled = true;
						break;
					}
				}
				if (!spilled)
					continue;
				hits.push_back(cursor + offset);
				if (hits.size() >= kMaxHits)
					break;
			}
			cursor += want;
		}
	}

	result.bytesScanned = scanned;
	if (hits.empty())
	{
		result.message = "fallback: no smaddl+sp-store pattern in executable segments";
		return result;
	}

	std::vector<uint64_t> heads;
	std::unordered_set<uint64_t> headSet;
	for (uint64_t hit : hits)
	{
		if (heads.size() >= kMaxHeads)
			break;
		const uint64_t head = BacktrackHead(hit);
		if (head == 0 || headSet.count(head))
			continue;
		if (!InExec(execRegions, head))
			continue;
		headSet.insert(head);
		heads.push_back(head);
		std::printf("[bridge] fallback head=0x%llX hit=0x%llX madd=%u\n",
					static_cast<unsigned long long>(head),
					static_cast<unsigned long long>(hit),
					CountMaddNear(head));
	}
	result.fallbackHeads = heads.size();
	if (heads.empty())
	{
		result.message = "fallback: smaddl hits found but no function head recovered";
		return result;
	}

	// ctx 反查：在可写段里找 8 字节槽 p，使 *(p+0xA0) 等于某个 head。
	std::sort(segments.begin(), segments.end(), [](const Segment &a, const Segment &b) {
		const bool fa = a.fileEnd > a.begin;
		const bool fb = b.fileEnd > b.begin;
		if (fa != fb)
			return fa > fb;
		return a.begin < b.begin;
	});

	std::vector<BridgeCandidate> found;
	std::unordered_set<uint64_t> seenObjects;
	uint64_t total = 0;
	for (const Segment &segment : segments)
	{
		if (total >= kMaxFallbackDataScan || found.size() >= maxCandidates)
			break;
		const uint64_t segmentCap = std::min<uint64_t>(segment.end - segment.begin, kMaxSegmentScan);
		const uint64_t scanEnd = segment.begin + std::min(segmentCap, kMaxFallbackDataScan - total);
		total += scanEnd - segment.begin;
		result.bytesScanned += scanEnd - segment.begin;

		std::vector<uint8_t> data(kChunk);
		for (uint64_t cursor = segment.begin; cursor < scanEnd; cursor += kChunk)
		{
			const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk, scanEnd - cursor));
			if (!ReadMem(cursor, data.data(), want))
				continue;
			for (size_t offset = 0; offset + 8 <= want; offset += 8)
			{
				uint64_t raw = 0;
				std::memcpy(&raw, data.data() + offset, sizeof(raw));
				const uint64_t pointer = Untag(raw);
				++result.slotsTested;
				if (!IsPointer(pointer) || (pointer & 0x7) != 0)
					continue;
				++result.pointerLike;
				if (seenObjects.count(pointer))
					continue;

				uint8_t object[0x100] = {};
				if (!ReadMem(pointer - 8, object, sizeof(object)))
					continue;
				uint64_t ctx = 0;
				uint64_t entry = 0;
				std::memcpy(&ctx, object + 0x00, sizeof(ctx));
				// v18: 真机里 32 个 SMADDL 函数头没有任何一个出现在 +0xA0，
				// 说明这版桥对象的 entry 字段不在 0xA0。这里不再写死偏移，
				// 而是在整个对象里找“哪个槽等于某个函数头”，并记录偏移。
				uint32_t entryOff = 0;
				bool entryFound = false;
				for (uint32_t off = 0; off + 8 <= sizeof(object); off += 8)
				{
					uint64_t raw = 0;
					std::memcpy(&raw, object + off, sizeof(raw));
					if (!headSet.count(Untag(raw)))
						continue;
					entry = raw;
					entryOff = off;
					entryFound = true;
					break;
				}
				++result.shapeOk;
				if (!entryFound)
					continue;
				if (result.entryOffsets.size() < 16 &&
					std::find(result.entryOffsets.begin(), result.entryOffsets.end(), entryOff) == result.entryOffsets.end())
				{
					result.entryOffsets.push_back(entryOff);
					std::printf("[bridge] fallback entry offset +0x%X object=0x%llX entry=0x%llX\n",
								entryOff,
								static_cast<unsigned long long>(pointer),
								static_cast<unsigned long long>(Untag(entry)));
				}
				if (!IsPointer(Untag(ctx)) || (Untag(ctx) & 0x7) != 0)
				{
					++result.rejectAlign;
					continue;
				}
				uint8_t ctxProbe[kCtxReadableSpan] = {};
				if (!ReadMem(Untag(ctx) - 8, ctxProbe, sizeof(ctxProbe)))
				{
					++result.rejectRead;
					continue;
				}
				BridgeCandidate candidate;
				candidate.slot = cursor + offset;
				candidate.object = pointer;
				candidate.ctx = Untag(ctx);
				candidate.entry = Untag(entry);
				candidate.entryOffset = entryOff;
				candidate.score = 1;
				seenObjects.insert(pointer);
				found.push_back(candidate);
				if (found.size() >= maxCandidates)
					break;
			}
		}
	}

	result.candidates = std::move(found);
	result.ok = !result.candidates.empty();
	if (result.ok)
	{
		result.message = "fallback: smaddl head matched a bridge ctx table";
	}
	else
	{
		result.message = "fallback: heads found but no ctx table references them";
	}
	return result;
}
}