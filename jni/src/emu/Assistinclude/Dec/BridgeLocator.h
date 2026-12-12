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
	uint64_t entry = 0;   // u64[object + 0xA0]
	int score = 0;
};

struct BridgeScanResult
{
	bool ok = false;
	const char *message = "";
	uint64_t segments = 0;
	uint64_t bytesScanned = 0;
	uint64_t slotsTested = 0;
	uint64_t pointerLike = 0;
	std::vector<BridgeCandidate> candidates;
};

// Version-independent replacement for the hardcoded kDecryptJumpout.
// Walks the writable PT_LOAD segments of the mapped libUE4 image and looks
// for a pointer slot S where:
//   p = *S, ctx = *(p - 8), entry = *(p + 0xA0)
// and both ctx/entry are plausible pointers. The winner is confirmed later
// by actually running FindDec + Unicorn on the entry routine.
BridgeScanResult Scan(uint64_t libUE4, size_t maxCandidates = 16);
}
