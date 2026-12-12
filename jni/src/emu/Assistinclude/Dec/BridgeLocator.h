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
}
