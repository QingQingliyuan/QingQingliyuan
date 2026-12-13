#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace coord_dec
{
struct BridgeCandidate
{
	uint64_t slot = 0;    // address of the pointer slot inside libUE4
	uint64_t object = 0;  // bridge object the slot points at
	uint64_t ctx = 0;     // u64[object - 8]
	uint64_t entry = 0;   // u64[object + entryOffset]
	uint32_t entryOffset = 0xA0; // v18: 真机版本不一定是 0xA0，兜底扫描会实测
	int score = 0;
};

struct BridgeScanResult
{
	bool ok = false;
	bool fallback = false;      // true: produced by the code-segment scan
	const char *message = "";
	uint64_t segments = 0;
	uint64_t bytesScanned = 0;
	uint64_t slotsTested = 0;
	uint64_t pointerLike = 0;
	uint64_t shapeOk = 0;
	uint64_t rejected = 0;
	uint64_t rejectSelf = 0;
	uint64_t rejectAlign = 0;
	uint64_t rejectRead = 0;
	uint64_t rejectExec = 0;
	uint64_t rejectNoMadd = 0;
	uint64_t rejectShape = 0;   // v19: 有 MADD 但缺 hash_end/第二条 MADD
	uint64_t fallbackHeads = 0;
	// v26: exec 门拆成两档，下一局一眼能判「entry 落在别的映射」还是
	// 「落在模块里但不是可执行段」。
	uint64_t rejectExecGlobal = 0;  // 全进程 exec 区间里都没有
	uint64_t rejectExecModule = 0;  // 全进程 exec 里有，但不在 libUE4 模块内
	uint64_t rejectEntryShape = 0;  // 对象里所有 8 字节槽都不是模块内指针
	// v26: 模块范围（ELF PT_LOAD 的 [min vaddr, max vaddr+memsz)），
	// 兜底扫描和 exec 门都用它，而不是全进程 maps。
	uint64_t moduleBegin = 0;
	uint64_t moduleEnd = 0;
	uint64_t moduleExecSegments = 0;
	uint64_t entryOffsetProbes = 0; // v26: entry 偏移自动探测次数
	std::vector<uint32_t> entryOffsets; // 兜底扫描实测到的 entry 字段偏移
	std::vector<BridgeCandidate> candidates;
};

// Version-independent replacement for the hardcoded kDecryptJumpout.
// Walks the writable PT_LOAD segments of the mapped libUE4 image and looks
// for a pointer slot S where:
//   p = *S, ctx = *(p - 8), entry = *(p + 0xA0)
// and both ctx/entry are plausible pointers. The winner is confirmed later
// by actually running FindDec + Unicorn on the entry routine.
//
// v17: 只做“形状”检查已经证明会放出假候选（ctx 未对齐、entry 落在
// 普通函数体里、方法体内一条 MADD 都没有）。现在额外要求：
//   1) object[0] 自回指（self == p，Untag 后比较）；
//   2) ctx 8 字节对齐，且 ctx-8 起 0x200 字节可读；
//   3) entry 落在 /proc/<pid>/maps 的可执行区间；
//   4) [entry, entry+0x800) 内至少有一条 MADD/SMADDL。
// 被拒候选打印原因，不再占用候选名额。
BridgeScanResult Scan(uint64_t libUE4, size_t maxCandidates = 16);

// v17 P2: 桥候选全被拒时的代码段兜底。
// 在可执行段里扫 SMADDL + STP/STR [sp] 组合，回溯到函数头，再用
// ctx-8 指针表反查（哪张表的 +0xA0 正好等于这个 entry）。
// 结果仍然交给 find_dec 做最终裁判，不看分数。
BridgeScanResult ScanCodeFallback(uint64_t libUE4, size_t maxCandidates = 8);

// v26: libUE4 的模块范围（ELF PT_LOAD 的 [min vaddr, max vaddr+memsz)）。
// 兜底扫描、exec 门、pipeline 锚点都用它判定「这个地址在不在游戏模块里」，
// 而不是拿全进程 maps 的可执行段列表去碰运气 —— 后者按地址升序取前 64MB
// 永远停在 libc/libart，够不到 0x7374003000 的 libUE4。
bool ModuleExtent(uint64_t libUE4, uint64_t &begin, uint64_t &end);

// v27: 单地址判定 —— address 是否落在 libUE4 自身的 PF_X 段里。
// pipeline 锚点（auxFn = libUE4 + 0xA7000C0）与 entry 门共用这一个判据，
// 不再各自拼 /proc/maps 的 exec 列表。
bool ModuleExecContains(uint64_t libUE4, uint64_t address,
						uint64_t *moduleBegin = nullptr,
						uint64_t *moduleEnd = nullptr);

// v27: 已知 entry 反查桥对象。
// 真机日志里 auxFn = libUE4 + 0xA7000C0 是唯一落在模块内的锚点，
// decryptFn 在 libtersafe 里（模块外 −50MB）。这里不再盲目扫 96MB 找
// “形状像桥”的对象，而是直接问：哪个可写槽 p 满足 *p 不在模块内、
// 且 *(p + off) == entry（off ∈ [0,0x100) 步长 8）。命中即用
// ctx = *(p - 8)，并回填实测 entryOffset。
BridgeScanResult ScanForEntry(uint64_t libUE4, uint64_t entry,
							  size_t maxCandidates = 8,
							  uint64_t maxBytes = 32ULL * 1024 * 1024);
}
