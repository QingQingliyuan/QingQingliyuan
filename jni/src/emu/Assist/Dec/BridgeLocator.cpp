#include "BridgeLocator.h"

#include "coord_driver_bridge.h"

#include <algorithm>
#include <cstring>
#include <unordered_set>

namespace
{
constexpr uint64_t kPtrLow = 0x10000000ULL;
constexpr uint64_t kPtrHigh = 0x10000000000ULL;
constexpr uint64_t kChunk = 64 * 1024;
constexpr uint64_t kMaxSegmentScan = 48ULL * 1024 * 1024;
constexpr uint64_t kMaxTotalScan = 96ULL * 1024 * 1024;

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
}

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
	auto InExec = [&](uint64_t address) {
		for (const auto &region : execRegions)
		{
			if (address >= region.first && address < region.second)
				return true;
		}
		return false;
	};

	// Image extent from the segment table, not a magic span: heap objects can
	// sit directly past a large module.
	uint64_t imageLow = libUE4;
	uint64_t imageHigh = libUE4;
	for (const Segment &segment : segments)
		imageHigh = std::max(imageHigh, segment.end);

	std::vector<BridgeCandidate> found;
	std::unordered_set<uint64_t> seenObjects;
	uint64_t total = 0;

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
				bool readOk = ReadMem(pointer - 8, object, sizeof(object));
				if (!readOk)
					continue;

				uint64_t ctx = 0;
				uint64_t self = 0;
				uint64_t entry = 0;
				std::memcpy(&ctx, object + 0x00, sizeof(ctx));       // *(p - 8)
				std::memcpy(&self, object + 0x08, sizeof(self));      // *p
				std::memcpy(&entry, object + 0xA8, sizeof(entry));    // *(p + 0xA0)
				if (!IsPointer(Untag(ctx)) || !IsPointer(Untag(entry)))
					continue;

				uint32_t insn = 0;
				if (!ReadMem(Untag(entry), &insn, sizeof(insn)) || insn == 0 || insn == 0xFFFFFFFFU)
					continue;

				BridgeCandidate candidate;
				candidate.slot = cursor + offset;
				candidate.object = pointer;
				candidate.ctx = Untag(ctx);
				candidate.entry = Untag(entry);
				candidate.score = 1;
				if (!InExec(candidate.entry))
				{
					if (!execRegions.empty())
						continue;
				}
				else
				{
					candidate.score += 4;
				}
				if (IsPointer(Untag(self)))
					candidate.score += 2; // vtable-like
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
	result.message = result.ok ? "ok" : "no candidate matched the bridge shape";
	return result;
}
}
