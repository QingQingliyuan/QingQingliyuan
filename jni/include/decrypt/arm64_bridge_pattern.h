#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace coord_dec
{
namespace pattern
{

// ARM64 Data-processing (3 source):
//   MADD  (32/64): 0x1B000000 / 0x9B000000 -> (insn & 0x7FE08000) == 0x1B000000
//   SMADDL (64):   0x9B200000              -> (insn & 0x7FE08000) == 0x1B200000
//   MUL / SMULL 是 Ra==31 (XZR/WZR) 的别名，不属于累加混合的 MADD/SMADDL。
constexpr uint32_t kMaddMask = 0x7FE08000U;
constexpr uint32_t kMaddValue = 0x1B000000U;
constexpr uint32_t kSmaddlValue = 0x1B200000U;
constexpr uint32_t kRaMask = 0x00007C00U;

struct EntryFingerprint
{
	uint32_t madd = 0;        // 本函数内有效 MADD/SMADDL（排除 Ra==31 的 MUL/SMULL）
	bool stackStore = false;  // 某条 MADD/SMADDL 的结果寄存器 Rd 被 STP/STR 落到 [sp]
	bool secondMadd = false;  // 存在第二条有效 MADD/SMADDL
	uint32_t insns = 0;       // 本函数指令数
	bool truncated = false;   // 扫描窗内未遇到 ret
};

inline bool IsMaddWord(uint32_t insn)
{
	return (insn & kMaddMask) == kMaddValue && (insn & kRaMask) != kRaMask;
}

inline bool IsSmaddlWord(uint32_t insn)
{
	return (insn & kMaddMask) == kSmaddlValue && (insn & kRaMask) != kRaMask;
}

// 仅匹配以 SP 为基址的 GPR 存储（排除 LDP/LDR 与 SIMD Q/D/S）。
// matchReg >= 0 时同时校验存入寄存器的编号 Rt（或 STP 的 Rt/Rt2）是否匹配。
inline bool IsStackStore(uint32_t insn, int matchReg = -1)
{
	const uint32_t rn = (insn >> 5) & 0x1FU;
	if (rn != 31U)
		return false;

	const uint32_t rt = insn & 0x1FU;
	// GPR STP (32/64, signed/pre/post; bit26 V=0, bit22 L=0)
	if ((insn & 0x7E400000U) == 0x28000000U)
	{
		if (matchReg < 0)
			return true;
		const uint32_t rt2 = (insn >> 10) & 0x1FU;
		return rt == static_cast<uint32_t>(matchReg) ||
			   rt2 == static_cast<uint32_t>(matchReg);
	}

	// GPR STR / STUR (32/64; bit26 V=0, opc=00, 排除 LDR 与字节/半字存储)
	if ((insn & 0xBEC00000U) == 0xB8000000U)
	{
		if (matchReg < 0)
			return true;
		return rt == static_cast<uint32_t>(matchReg);
	}

	return false;
}

inline EntryFingerprint FingerprintCodeBuffer(const uint8_t *buffer, size_t byteSize)
{
	EntryFingerprint fp;
	if (!buffer || byteSize < 4)
		return fp;

	const size_t limit = byteSize / 4;
	bool sawRet = false;
	size_t maddAt[16] = {};
	uint32_t maddRd[16] = {};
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
			if (maddCount < 16)
			{
				maddAt[maddCount] = i;
				maddRd[maddCount] = insn & 0x1FU;
			}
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

	// hash_end 要求：MADD/SMADDL 之后 16 条内存在将同一寄存器 Rd 落到 [sp] 的 STP/STR。
	const size_t checkCount = maddCount < 16 ? maddCount : 16;
	for (size_t k = 0; k < checkCount; ++k)
	{
		const uint32_t rd = maddRd[k];
		if (rd >= 31U)
			continue;
		for (size_t step = 1; step <= 16; ++step)
		{
			const size_t idx = maddAt[k] + step;
			if (idx >= limit)
				break;
			uint32_t next = 0;
			std::memcpy(&next, buffer + idx * 4, sizeof(next));
			if (next == 0xD65F03C0U || (next & 0xFC000000U) == 0x14000000U)
				break;
			if (IsStackStore(next, static_cast<int>(rd)))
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

inline bool HasAlgorithmShape(const EntryFingerprint &fp)
{
	return fp.madd > 0 && fp.stackStore;
}

} // namespace pattern
} // namespace coord_dec
