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
// v19: 0x800 太大 —— 假候选的方法体只有 0x08~0x150 字节，0x800 会数到
// 下一个函数的 MADD，四个假候选因此全部通过预检，再在 find_dec 里死掉。
// 收紧到 0x200（128 条指令）并且遇 ret 即停，等于只看“本函数”。
constexpr uint64_t kMaddPrecheckSpan = 0x200;
constexpr uint64_t kCtxReadableSpan = 0x200;
constexpr size_t kMaxRejectLog = 48;
// v19: 每个候选都要读 + 解码 0x200 字节，真机几十万候选会重复读同一个
// entry。按 entry 缓存判定结果，一次扫描内只算一次。
constexpr size_t kMaxEntryProbe = 4096;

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

// v19: 解密例程的“算法指纹”。
// find_dec 真正需要的是 find_binary_search_end 那三件事：
//   1) 方法体内有 MADD/SMADDL（hash 混合）；
//   2) 该 MADD 的结果被 STP/STR 落到 [sp]（hash_end）；
//   3) 之后还能找到第二条 MADD/UMADDL 做 48 步长的环地址计算。
// 只数第 1 条会把“下一个函数的 MADD”算进来，所以这里：
//   - 窗口收到 0x200，且遇到 ret 立刻停（只看本函数）；
//   - 额外统计“MADD 之后 8 条内有没有 STP/STR [sp]”和“有没有第二条 MADD”。
// 调用方用 HasAlgorithmShape 做门，CountMaddNear 只用于打分/日志。
struct EntryFingerprint
{
	uint32_t madd = 0;        // MADD/SMADDL 条数（本函数内）
	bool stackStore = false;  // MADD 结果落栈
	bool secondMadd = false;  // 第二条 MADD/UMADDL（环地址计算）
	uint32_t insns = 0;       // 本函数指令数
	bool truncated = false;   // 0x200 内没遇到 ret（可能不是函数头）
};

// STP/STR 到 [sp]：任意寻址模式，Rn == SP。
bool IsStackStore(uint32_t insn)
{
	const uint32_t cls = insn & 0x3F000000U;
	const bool stp = cls == 0x29000000U || cls == 0x28000000U;
	const bool str = cls == 0x39000000U || cls == 0x38000000U;
	return (stp || str) && (((insn >> 5) & 0x1FU) == 31U);
}

EntryFingerprint FingerprintEntry(uint64_t entry)
{
	EntryFingerprint fp;
	uint8_t buffer[kMaddPrecheckSpan] = {};
	if (!ReadMem(entry, buffer, sizeof(buffer)))
	{
		uint8_t head[0x100] = {};
		if (!ReadMem(entry, head, sizeof(head)))
			return fp;
		std::memcpy(buffer, head, sizeof(head));
	}

	const size_t limit = sizeof(buffer) / 4;
	bool sawRet = false;
	size_t maddAt[8] = {};
	size_t maddCount = 0;
	for (size_t i = 0; i < limit; ++i)
	{
		uint32_t insn = 0;
		std::memcpy(&insn, buffer + i * 4, sizeof(insn));
		if (insn == 0xD65F03C0U) // ret
		{
			sawRet = true;
			fp.insns = static_cast<uint32_t>(i + 1);
			break;
		}
		if (IsMaddWord(insn) || IsSmaddlWord(insn))
		{
			if (maddCount < 8)
				maddAt[maddCount] = i;
			++maddCount;
		}
	}
	if (!sawRet)
	{
		fp.truncated = true;
		fp.insns = static_cast<uint32_t>(limit);
	}
	fp.madd = static_cast<uint32_t>(maddCount);
	fp.secondMadd = maddCount >= 2;

	// hash_end：MADD 之后 8 条内出现 STP/STR [sp]。
	for (size_t k = 0; k < maddCount && k < 8; ++k)
	{
		for (size_t step = 1; step <= 8; ++step)
		{
			const size_t idx = maddAt[k] + step;
			if (idx >= limit)
				break;
			uint32_t next = 0;
			std::memcpy(&next, buffer + idx * 4, sizeof(next));
			if (next == 0xD65F03C0U)
				break;
			if (IsStackStore(next))
			{
				fp.stackStore = true;
				break;
			}
		}
		if (fp.stackStore)
			break;
	}
	return fp;
}

uint32_t CountMaddNear(uint64_t entry)
{
	return FingerprintEntry(entry).madd;
}

// 门：必须有 MADD，且（结果落栈 或 有第二条 MADD）。两条都不满足的，
// find_binary_search_end 必死，直接不占候选名额。
bool HasAlgorithmShape(const EntryFingerprint &fp)
{
	if (fp.madd == 0)
		return false;
	return fp.stackStore || fp.secondMadd;
}

// 打分：越像解密例程越高。
int AlgorithmScore(const EntryFingerprint &fp)
{
	int score = 0;
	score += static_cast<int>(std::min<uint32_t>(fp.madd, 4)) * 3;
	if (fp.stackStore)
		score += 12; // hash_end 是 find_dec 的第一关
	if (fp.secondMadd)
		score += 8;  // 环地址计算
	if (!fp.truncated)
		score += 6;  // 0x200 内收尾，说明 entry 真的是函数头
	if (fp.insns > 0x20 && fp.insns < 0x180)
		score += 4;  // 规模合理
	return score;
}

struct Segment
{
	uint64_t begin = 0;
	uint64_t end = 0;
	uint64_t fileEnd = 0;
};

bool ReadElfProgramSegments(uint64_t libUE4, uint32_t requiredFlags,
						   std::vector<Segment> &segments)
{
	segments.clear();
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
		if (type != 1 || (flags & requiredFlags) != requiredFlags || memsz < 8)
			continue;
		Segment segment;
		segment.begin = libUE4 + vaddr;
		segment.end = segment.begin + memsz;
		segment.fileEnd = segment.begin + std::min(filesz, memsz);
		segments.push_back(segment);
	}
	return true;
}

bool ReadElfWritableSegments(uint64_t libUE4, std::vector<Segment> &segments)
{
	if (!ReadElfProgramSegments(libUE4, 0x2, segments))
		return false;
	return !segments.empty();
}

// v27: 模块自身范围（所有 PT_LOAD 的 [min vaddr, max vaddr+memsz)）。
// 以前拿 /proc/maps 全进程 exec 段去判 entry，按地址升序 + 64MB 预算，
// 永远停在 libc/libart，够不到 0x7374003000 的 libUE4 —— 这就是
// fallback heads=0 的真正原因。
bool ComputeModuleExtent(uint64_t libUE4, uint64_t &begin, uint64_t &end)
{
	begin = 0;
	end = 0;
	if (!IsPointer(libUE4))
		return false;
	std::vector<Segment> segments;
	if (!ReadElfProgramSegments(libUE4, 0, segments))
		return false;
	if (segments.empty())
		return false;
	begin = segments.front().begin;
	end = segments.front().end;
	for (const Segment &segment : segments)
	{
		begin = std::min(begin, segment.begin);
		end = std::max(end, segment.end);
	}
	return end > begin;
}

// v27: 模块内可执行段（PF_X），供 exec 门与兜底扫描共用。
bool ReadModuleExecSegments(uint64_t libUE4, std::vector<Segment> &segments,
							uint64_t &moduleBegin, uint64_t &moduleEnd)
{
	moduleBegin = 0;
	moduleEnd = 0;
	if (!ComputeModuleExtent(libUE4, moduleBegin, moduleEnd))
		return false;
	if (!ReadElfProgramSegments(libUE4, 0x1, segments))
		return false;
	return !segments.empty();
}

bool InSegments(const std::vector<Segment> &segments, uint64_t address)
{
	for (const Segment &segment : segments)
	{
		if (address >= segment.begin && address < segment.end)
			return true;
	}
	return false;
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
bool ModuleExtent(uint64_t libUE4, uint64_t &begin, uint64_t &end)
{
	return ComputeModuleExtent(libUE4, begin, end);
}

bool ModuleExecContains(uint64_t libUE4, uint64_t address,
						uint64_t *moduleBegin, uint64_t *moduleEnd)
{
	std::vector<Segment> segments;
	uint64_t begin = 0;
	uint64_t end = 0;
	if (!ReadModuleExecSegments(libUE4, segments, begin, end))
		return false;
	if (moduleBegin)
		*moduleBegin = begin;
	if (moduleEnd)
		*moduleEnd = end;
	return InSegments(segments, Untag(address));
}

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

	// v27: entry 门改判「在 libUE4 模块内可执行段」，而不是全进程 exec。
	// 真机 exec=155689 主导、候选 entry 减 libUE4 ≈ 630MB 在堆里，
	// 旧门把这些全放过，白读几十万次 0x200 字节。
	std::vector<Segment> moduleExec;
	uint64_t moduleBegin = 0;
	uint64_t moduleEnd = 0;
	const bool moduleOk =
		ReadModuleExecSegments(libUE4, moduleExec, moduleBegin, moduleEnd);
	result.moduleBegin = moduleBegin;
	result.moduleEnd = moduleEnd;
	result.moduleExecSegments = moduleExec.size();

	std::vector<BridgeCandidate> found;
	std::unordered_set<uint64_t> seenObjects;
	std::unordered_map<uint64_t, EntryFingerprint> fpByEntry;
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

				// v27: 读 0x120，才能把 +0x00..+0x100 全部 8 字节槽当 entry 候选。
				uint8_t object[0x120] = {};
				if (!ReadMem(pointer - 8, object, sizeof(object)))
					continue;
				// v27: 同一个对象只判一次。以前只给「通过」的对象去重，
				// 156k 个假候选反复读同一块内存、反复反汇编同一个 entry。
				seenObjects.insert(pointer);

				uint64_t ctx = 0;
				uint64_t self = 0;
				std::memcpy(&ctx, object + 0x00, sizeof(ctx));       // *(p - 8)
				std::memcpy(&self, object + 0x08, sizeof(self));      // *p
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

				// v27: entry 字段偏移自动探测 + 两档 exec 门。
				// 旧版写死 +0xA0：真机 12 个假候选的 +0xA0 全是同一个
				// 模块外堆地址，等于每个对象都白读一次。现在按槽位扫
				// 0x00..0xF8，只认「libUE4 模块内可执行段」里的指针，
				// 并分别统计「全进程都不 exec」与「exec 但在别的映射」。
				uint64_t entry = 0;
				uint32_t entryOff = 0xA0;
				bool sawPointerSlot = false;
				bool sawGlobalExec = false;

				auto probeSlot = [&](uint32_t off) -> bool {
					uint64_t raw = 0;
					std::memcpy(&raw, object + 8 + off, sizeof(raw));
					const uint64_t slotEntry = Untag(raw);
					if (!IsPointer(slotEntry))
						return false;
					sawPointerSlot = true;
					if (!InExec(execRegions, slotEntry))
						return false;
					sawGlobalExec = true;
					if (moduleOk && !InSegments(moduleExec, slotEntry))
						return false;
					entry = raw;
					entryOff = off;
					return true;
				};

				bool entryOk = probeSlot(0xA0);
				if (!entryOk)
				{
					for (uint32_t off = 0; off <= 0xF8; off += 8)
					{
						if (off == 0xA0)
							continue;
						++result.entryOffsetProbes;
						if (probeSlot(off))
						{
							entryOk = true;
							break;
						}
					}
				}
				if (!entryOk)
				{
					const char *reason = "entry-shape";
					if (!sawPointerSlot)
					{
						++result.rejectEntryShape;
					}
					else if (sawGlobalExec)
					{
						++result.rejectExec;
						++result.rejectExecModule;
						reason = "exec-module";
					}
					else
					{
						++result.rejectExec;
						++result.rejectExecGlobal;
						reason = "exec-global";
					}
					Reject(reason, cursor + offset, pointer, Untag(ctx), 0, 0);
					continue;
				}
				if (entryOff != 0xA0 && result.entryOffsets.size() < 16 &&
					std::find(result.entryOffsets.begin(), result.entryOffsets.end(),
							  entryOff) == result.entryOffsets.end())
				{
					result.entryOffsets.push_back(entryOff);
					std::printf("[bridge] entry offset +0x%X object=0x%llX entry=0x%llX\n",
								entryOff,
								static_cast<unsigned long long>(pointer),
								static_cast<unsigned long long>(Untag(entry)));
				}

				if (!IsPointer(Untag(ctx)) || (Untag(ctx) & 0x7) != 0)
				{
					++result.rejectAlign;
					Reject("align", cursor + offset, pointer, Untag(ctx), Untag(entry), Untag(ctx) & 0x7);
					continue;
				}
				// 只读 8 字节探活，不再读 0x200。
				uint64_t ctxHead = 0;
				if (!ReadMem(Untag(ctx) - 8, &ctxHead, sizeof(ctxHead)))
				{
					++result.rejectRead;
					Reject("read", cursor + offset, pointer, Untag(ctx), Untag(entry), 0);
					continue;
				}

				// P0-4 / v19: 用“算法指纹”当门，而不是“附近有没有 MADD”。
				// 同一 entry 只读一次：真机里几十万候选会收敛到少数几个 entry。
				const uint64_t entryU = Untag(entry);
				const auto cachedFp = fpByEntry.find(entryU);
				const EntryFingerprint fp = (cachedFp != fpByEntry.end())
												? cachedFp->second
												: FingerprintEntry(entryU);
				if (cachedFp == fpByEntry.end() && fpByEntry.size() < kMaxEntryProbe)
					fpByEntry.emplace(entryU, fp);
				if (fp.madd == 0)
				{
					++result.rejectNoMadd;
					Reject("no-madd", cursor + offset, pointer, Untag(ctx), entryU, 0);
					continue;
				}
				if (!HasAlgorithmShape(fp))
				{
					++result.rejectShape;
					Reject("no-hash-end", cursor + offset, pointer, Untag(ctx), entryU, fp.insns);
					continue;
				}

				BridgeCandidate candidate;
				candidate.slot = cursor + offset;
				candidate.object = pointer;
				candidate.ctx = Untag(ctx);
				candidate.entry = Untag(entry);
				candidate.entryOffset = entryOff;
				candidate.score = AlgorithmScore(fp);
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
	// v27: 扫 libUE4 自己的 PF_X 段，而不是全进程 exec。
	// 旧路径按地址升序 + 64MB 预算，先被 libc/libart 吃光，
	// 永远到不了 0x7374003000 的 libUE4，heads=0 是必然结果。
	std::vector<Segment> execSegments;
	uint64_t moduleBegin = 0;
	uint64_t moduleEnd = 0;
	const bool moduleOk =
		ReadModuleExecSegments(libUE4, execSegments, moduleBegin, moduleEnd);
	result.moduleBegin = moduleBegin;
	result.moduleEnd = moduleEnd;
	result.moduleExecSegments = execSegments.size();
	if (!moduleOk)
	{
		result.message = "fallback: libUE4 executable segments unreadable";
		return result;
	}

	std::vector<uint64_t> hits;
	std::vector<uint8_t> chunk(kExecChunk);
	uint64_t scanned = 0;

	for (const Segment &region : execSegments)
	{
		if (hits.size() >= kMaxHits || scanned >= kMaxExecScan)
			break;
		const uint64_t regionSize = region.end - region.begin;
		const uint64_t limit = std::min<uint64_t>(regionSize, kMaxExecScan - scanned);
		uint64_t cursor = region.begin;
		const uint64_t regionEnd = region.begin + limit;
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
		// v27: 模块内 PF_X 段是主判据；/proc/maps 的 exec 列表只做二次校验，
		// 拿不到就跳过，不再因为列表为空把好头全丢。
		if (!InSegments(execSegments, head))
			continue;
		if (!execRegions.empty() && !InExec(execRegions, head))
			continue;
		// v19: 回溯出来的头也过同一道算法指纹门，别再把“某个带 MADD 的
		// 普通函数”当成解密入口。
		const EntryFingerprint fp = FingerprintEntry(head);
		if (!HasAlgorithmShape(fp))
			continue;
		headSet.insert(head);
		heads.push_back(head);
		std::printf("[bridge] fallback head=0x%llX hit=0x%llX madd=%u sp=%d madd2=%d insns=%u score=%d\n",
					static_cast<unsigned long long>(head),
					static_cast<unsigned long long>(hit),
					fp.madd, fp.stackStore ? 1 : 0, fp.secondMadd ? 1 : 0,
					fp.insns, AlgorithmScore(fp));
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
	std::unordered_map<uint64_t, EntryFingerprint> headFp;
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
				// v19: 只探 8 字节，别为每个候选读 0x200。
				uint64_t ctxHead = 0;
				if (!ReadMem(Untag(ctx) - 8, &ctxHead, sizeof(ctxHead)))
				{
					++result.rejectRead;
					continue;
				}
				const uint64_t entryU = Untag(entry);
				const auto cachedFp = headFp.find(entryU);
				const EntryFingerprint fp = (cachedFp != headFp.end())
												? cachedFp->second
												: FingerprintEntry(entryU);
				if (cachedFp == headFp.end() && headFp.size() < kMaxEntryProbe)
					headFp.emplace(entryU, fp);
				if (!HasAlgorithmShape(fp))
				{
					++result.rejectShape;
					continue;
				}
				BridgeCandidate candidate;
				candidate.slot = cursor + offset;
				candidate.object = pointer;
				candidate.ctx = Untag(ctx);
				candidate.entry = Untag(entry);
				candidate.entryOffset = entryOff;
				candidate.score = AlgorithmScore(fp);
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

// v27: 已知 entry 反查桥对象。
// 场景：ReadPipelineInfo 给出的 auxFn = libUE4 + 0xA7000C0 是唯一落在
// 模块可执行段里的锚点（decryptFn 在 libtersafe，模块外 −50MB）。
// 这时不需要“猜哪个对象像桥”，直接反查：哪个可写槽 p 指向一个对象，
// 该对象某个 8 字节槽正好等于 entry。
BridgeScanResult ScanForEntry(uint64_t libUE4, uint64_t entry, size_t maxCandidates,
							  uint64_t maxBytes)
{
	BridgeScanResult result;
	result.fallback = true;
	entry = Untag(entry);
	if (!IsPointer(libUE4) || !IsPointer(entry))
	{
		result.message = "entry-scan: libUE4/entry is not a pointer";
		return result;
	}
	uint64_t moduleBegin = 0;
	uint64_t moduleEnd = 0;
	if (!ComputeModuleExtent(libUE4, moduleBegin, moduleEnd))
	{
		result.message = "entry-scan: module extent unreadable";
		return result;
	}
	result.moduleBegin = moduleBegin;
	result.moduleEnd = moduleEnd;

	std::vector<Segment> segments;
	if (!ReadElfWritableSegments(libUE4, segments))
	{
		result.message = "entry-scan: writable segments unreadable";
		return result;
	}
	result.segments = segments.size();
	if (maxBytes == 0)
		maxBytes = kMaxTotalScan;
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
	size_t logged = 0;

	for (const Segment &segment : segments)
	{
		if (total >= maxBytes || found.size() >= maxCandidates)
			break;
		const uint64_t segmentCap = std::min<uint64_t>(segment.end - segment.begin, kMaxSegmentScan);
		const uint64_t scanEnd = segment.begin + std::min(segmentCap, maxBytes - total);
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
				// 桥对象在堆上；模块内的槽是重定位，不是桥。
				if (pointer >= moduleBegin && pointer < moduleEnd)
					continue;
				++result.pointerLike;
				if (seenObjects.count(pointer))
					continue;
				seenObjects.insert(pointer);

				uint8_t object[0x120] = {};
				if (!ReadMem(pointer - 8, object, sizeof(object)))
				{
					++result.rejectRead;
					continue;
				}
				++result.shapeOk;

				uint32_t entryOff = 0;
				bool hit = false;
				for (uint32_t off = 0; off <= 0xF8; off += 8)
				{
					uint64_t slotValue = 0;
					std::memcpy(&slotValue, object + 8 + off, sizeof(slotValue));
					if (Untag(slotValue) != entry)
						continue;
					entryOff = off;
					hit = true;
					break;
				}
				if (!hit)
					continue;
				++result.entryOffsetProbes;

				uint64_t ctx = 0;
				std::memcpy(&ctx, object, sizeof(ctx)); // *(p - 8)
				ctx = Untag(ctx);
				if (!IsPointer(ctx) || (ctx & 0x7) != 0)
				{
					++result.rejectAlign;
					if (logged < kMaxRejectLog)
					{
						++logged;
						std::printf("[bridge] entry-scan reject slot=0x%llX object=0x%llX "
									"ctx=0x%llX off=+0x%X reason=align\n",
									static_cast<unsigned long long>(cursor + offset),
									static_cast<unsigned long long>(pointer),
									static_cast<unsigned long long>(ctx),
									entryOff);
					}
					continue;
				}
				uint64_t ctxHead = 0;
				if (!ReadMem(ctx - 8, &ctxHead, sizeof(ctxHead)))
				{
					++result.rejectRead;
					continue;
				}

				BridgeCandidate candidate;
				candidate.slot = cursor + offset;
				candidate.object = pointer;
				candidate.ctx = ctx;
				candidate.entry = entry;
				candidate.entryOffset = entryOff;
				candidate.score = 100; // 精确命中 entry，不用再比分数
				if (result.entryOffsets.size() < 16 &&
					std::find(result.entryOffsets.begin(), result.entryOffsets.end(),
							  entryOff) == result.entryOffsets.end())
					result.entryOffsets.push_back(entryOff);
				std::printf("[bridge] entry-scan hit slot=0x%llX object=0x%llX ctx=0x%llX "
							"entry=0x%llX off=+0x%X\n",
							static_cast<unsigned long long>(candidate.slot),
							static_cast<unsigned long long>(pointer),
							static_cast<unsigned long long>(ctx),
							static_cast<unsigned long long>(entry),
							entryOff);
				found.push_back(candidate);
				if (found.size() >= maxCandidates)
					break;
			}
		}
	}

	result.candidates = std::move(found);
	result.ok = !result.candidates.empty();
	result.message = result.ok ? "entry-scan: exact entry reference found"
							   : "entry-scan: no writable slot references entry";
	return result;
}
}
