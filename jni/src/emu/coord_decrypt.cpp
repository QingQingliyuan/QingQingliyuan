#include "coord_decrypt.h"

#include "coord_driver_bridge.h"
#include "emu_runtime.h"
#include "Assistinclude/Dec/BridgeLocator.h"
#include "Assistinclude/Dec/ExecuteDec.h"
#include "Assistinclude/Dec/FindDec.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <iterator>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unicorn/unicorn.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern pid_t game_pid;

namespace
{
// 0 = auto: BridgeLocator walks libUE4's writable segments at runtime.
// The 2025-12 build's 0x0E738950 now lands inside unrelated code.
constexpr uint64_t kDecryptJumpout = 0;
constexpr uint64_t kLegacyJumpout20251205 = 0x0E738950;
constexpr uint64_t kDecryptKeyOffset = 0x210;
// kDecryptKeyOffset is a struct field of the component, not a constant of the
// algorithm. Probe a small set around the old value and keep the first one
// whose all_params emulation succeeds.
// v17 P3: 0x210 这一批是上一版盲猜的偏移；component dump 里
// +0x1E0..+0x240 基本全 0，读出来必然是 0。现在优先按 component
// 实际内容动态挑（8 字节对齐、值是指针、目标可读），这里只保留
// 一组旧的候选做兜底，顺序也按 dump 里“像指针表”的槽位重排。
constexpr uint64_t kKeyOffsetCandidates[] = {
	0x00, 0x08, 0x10, 0x28, 0x30, 0x50, 0xE8, 0xF0,
	0x240, 0x248, 0x268, 0x270, 0x210, 0x208, 0x218, 0x200,
};
constexpr uint64_t kKeyOffsetScanSpan = 0x300;
constexpr size_t kMaxKeyOffsetCandidates = 24;
constexpr uint64_t kEntryStride = 48;
constexpr uint64_t kPoolHeadSkip = 16;
constexpr uint64_t kRefreshFrames = 60;
constexpr uint64_t kMaxShellcodeLoadSize = 128ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxShellcodeDumpSize = 128ULL * 1024ULL * 1024ULL;
// v14: capstone 的 cs_disasm(count=0) 会把整段都反汇编成 cs_insn（每条
// ~240B + detail），119MB 的 .text 会直接 OOM。find_dec 只需要入口函数
// 前后的一小段（create_method 上限 20000 条 ≈ 80KB），所以固定取窗口。
// v19: 原窗口 256KB + 1280KB = 1.5MB，每个候选都要 pread 384 次 +
// capstone 反汇编 37 万条，4 个候选直接把渲染线程饿死（fps 117 -> 9.3）。
// find_dec 的 create_method 上限是 20000 条 ≈ 80KB，所以前向 256KB 足够，
// 后向只需覆盖函数头之前的少量指令。
constexpr uint64_t kAnalysisWindowBack = 32ULL * 1024ULL;
constexpr uint64_t kAnalysisWindowForward = 128ULL * 1024ULL;
constexpr size_t kDumpPageSize = 4096;

// v19: 闭环自证。
// component dump 实测（0x745DC1CA00）：
//   +0x148: 20 81 AE C8 / 00 F6 3B 49 / 00 3A 83 46 = (-357.4k, +769.4k, +16.8k)
//   +0x220: 同一组三浮点（ComponentToWorld.Translation 的副本）
//   +0x180: 00 00 80 3F ×3 = (1,1,1)，是 RelativeScale3D，不是坐标
//   +0x168: 不是对齐的 12 字节三元组
// 所以只认 +0x220 与 +0x148，并且要求至少一个分量 > 1000，
// 把 (1,1,1) 这类缩放/单位向量排除掉。
// 以前没有任何一条链路自证，假候选跑通也能被当成成功；现在用明文坐标
// 当裁判，容差 1.5% 或 64 单位（地图 800k 量级下已经很宽）。
// v24: 坐标偏移必须和它的 FEncHandler 成对出现。
//   ComponentToWorld(0x210) 是 FEncTransform(0x30)：
//     +0x210 FQuat / +0x220 FVector translation / +0x22C FVector scale
//     +0x238 FEncHandler
//   FEncVector(0x10)：
//     +0x000 X,Y,Z / +0x00C FEncHandler
// 旧代码只读 +0x220/+0x148 就当世界坐标，完全没看 Index。
// 真人那份 Index != 0xFFFF 时那三个 float 是密文，被直接丢进 W2S，
// 画出来就是「方框存在但全挤在地图中间」。
struct PlainSite
{
	uint64_t posOffset;
	uint64_t handlerOffset;
};
constexpr PlainSite kPlainSites[] = {
	{0x220, 0x238},
	{0x148, 0x154},
	// 部分 Actor 把 ComponentToWorld 副本放在 0x160（dump 里出现过第二份）
	{0x160, 0x16C},
};
constexpr uint16_t kEncIndexPlain = 0xFFFF;
// v25 (2026-12-31 侧会话资料 + 22:28 实测): 合法 FEncHandler 只有
//   bEncrypted ∈ {0,1}；Index==0xFFFF 表示无槽，此时 bEncrypted 必须为 0。
// 22:28 局内实测 site=+0x160 读到 Index=0xF600 bEnc=59 / Index=0xE3E0 bEnc=-79，
// 是取错字段的垃圾值，不能当作「密文组件」去驱动桥扫描。
inline bool IsPlausibleEncHandler(uint16_t index, int8_t bEncrypted)
{
	if (bEncrypted != 0 && bEncrypted != 1)
		return false;
	if (index == kEncIndexPlain && bEncrypted != 0)
		return false;
	return true;
}
// v26: 密文日志去重必须按 component 分开记。
// 旧实现是「一个全局槽 + 一个全局计数」：真机一局里有 11 个密文 component
// 每帧轮转，每切一次 component 就判定为“新对象”打一行，再叠加每 256 次
// 一行 —— 07:45~07:46 两分钟刷了 32989 行（占全日志 87%）。
// 而 emu_log 的 LogV 是 ::write(fd) 同步写 + __android_log_print，
// 渲染线程直接被 syscall 拖到 fps=2.2。
// 现在每个 component 各自计数：首次 + 每 30 s 一行，与轮转无关。
struct EncCipherStamp
{
	uint64_t hits = 0;
	uint64_t lastMs = 0;
};
std::unordered_map<uint64_t, EncCipherStamp> g_encCipherSeen;
constexpr uint64_t kEncCipherLogIntervalMs = 30000;
constexpr size_t kEncCipherMapLimit = 512;

uint64_t MonoMs()
{
	using namespace std::chrono;
	return static_cast<uint64_t>(
		duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

// 返回 true 表示这一次该打日志（首次 / 距上次 >= 30 s）。
bool ShouldLogCipherComponent(uint64_t component, uint64_t &hits)
{
	const uint64_t now = MonoMs();
	auto it = g_encCipherSeen.find(component);
	if (it == g_encCipherSeen.end())
	{
		// 上限保护：密文 component 会随 actor 复用漂移，别让 map 无限长。
		if (g_encCipherSeen.size() >= kEncCipherMapLimit)
			g_encCipherSeen.clear();
		EncCipherStamp stamp;
		stamp.hits = 1;
		stamp.lastMs = now;
		g_encCipherSeen.emplace(component, stamp);
		hits = 1;
		return true;
	}
	++it->second.hits;
	hits = it->second.hits;
	if (now - it->second.lastMs >= kEncCipherLogIntervalMs)
	{
		it->second.lastMs = now;
		return true;
	}
	return false;
}
constexpr float kPlainPosMinMagnitude = 1000.0f;
constexpr float kMaxWorldCoordCm = 100000.0f;
constexpr float kPlainPosToleranceRatio = 0.015f;
constexpr float kPlainPosToleranceAbs = 64.0f;
constexpr uint64_t kFailedComponentCooldownMs = 1000;
constexpr size_t kFailedComponentMapLimit = 512;
// 连续多少次“和明文对不上”就判定当前链路是假的并丢弃缓存。
constexpr uint32_t kSelfCheckFailLimit = 12;
uint32_t g_selfCheckFails = 0;
uint64_t g_selfCheckRef = 0;

struct FailedComponentStamp
{
	uint64_t lastFailMs = 0;
	bool outOfRange = false;
};
std::unordered_map<uint64_t, FailedComponentStamp> g_failedComponents;

using CoordDecrypt::Coordinate;

struct DecryptContext
{
	uint64_t libUE4 = 0;
	uint64_t decryptCtx = 0;
	uint64_t decryptV87 = 0;
	uint64_t decryptEntry = 0;
	uint64_t bridgeSlot = 0;
	uint64_t bridgeObject = 0;
	uint64_t keyOffset = kDecryptKeyOffset;
	uint64_t tls = 0;
	uint64_t lastPoolPtr = 0;
	uint64_t frame = 0;
	bool enabled = false;
	bool unicornReady = false;
	bool paramsReady = false;
	// v20: 明文直读。component 的 +0x220/+0x148 就是 ComponentToWorld.Translation，
	// 桥仿真三轮 0 命中后以这条为准，Unicorn 只保留 fallback 身份。
	bool plainReady = false;
	uint64_t plainComponent = 0;
	Coordinate lastPlain{};
	uint64_t lastPlainFrame = 0;
	// v23: 桥扫描（96MB 扫段 + 反汇编）只允许在后台 Probe 里跑。
	// 渲染线程的 TryRead 一旦踩进去，就是日志里 136 次 init FAIL、
	// 76 秒里每次 0.56 秒、fps 掉到 0.8 的根因。
	bool heavyScanAllowed = false;
	// v23: 同帧同 component 只读一次明文，避免 50 个 actor × 2 次 pread/帧。
	uint64_t cacheComponent = 0;
	uint64_t cacheFrame = 0;
	uint64_t cacheMs = 0;
	Coordinate cacheCoord{};
	bool cacheValid = false;
};

struct DecryptSlot
{
	uint64_t ring = 0;
	uint64_t stamp = 0;
};

DecryptContext g_context;
coord_dec::FindDec g_findDec;
std::unordered_map<uint64_t, DecryptSlot> g_slots;
std::mutex g_mutex;

// v15: 12 个桥候选的 entry 只相差几百字节，64KB 对齐后落在同一个分析窗口。
// 窗口字节只读一次、反汇编只跑一次，避免每次探测把渲染线程卡十几秒。
uint64_t g_cachedShellcodeBase = 0;
uint64_t g_cachedShellcodeSize = 0;
std::vector<uint8_t> g_cachedShellcode;

// v16 诊断：find_dec 失败时把候选方法的反汇编 + component 结构落盘，
// 供离线补 finder 模式（每把加密不同，只能靠真机样本迭代）。
constexpr const char *kEvidenceDisasmPath = "/data/local/tmp/dfm_dec.txt";
int g_evidenceCandidates = 0;
bool g_componentDumped = false;
std::unordered_set<uint64_t> g_dumpedComponents;
std::unordered_set<uint64_t> g_dumpedEvidenceEntries;

void AppendEvidenceLine(const char *format, ...)
{
	FILE *file = std::fopen(kEvidenceDisasmPath, "a");
	if (!file)
		return;
	va_list args;
	va_start(args, format);
	std::vfprintf(file, format, args);
	va_end(args);
	std::fputc('\n', file);
	std::fclose(file);
}

std::vector<uint64_t> BuildKeyOffsetCandidates(uint64_t component);

uint64_t Untag(uint64_t value)
{
	return value & 0x00FFFFFFFFFFFFFFULL;
}

bool IsPointer(uint64_t value)
{
	return value > 0x10000000ULL && value < 0x10000000000ULL && value != 0x7F800001ULL;
}

bool IsFiniteCoordinate(const Coordinate &value)
{
	return std::isfinite(value.x) &&
		   std::isfinite(value.y) &&
		   std::isfinite(value.z);
}

bool IsValidEmuCoordinate(const Coordinate &value)
{
	if (!IsFiniteCoordinate(value))
		return false;
	if (std::fabs(value.x) <= 1.0f &&
		std::fabs(value.y) <= 1.0f &&
		std::fabs(value.z) <= 1.0f)
	{
		return false;
	}
	if (std::fabs(value.x - 100.0f) < 2.0f &&
		std::fabs(value.y - 100.0f) < 2.0f)
	{
		return false;
	}
	if (std::fabs(value.x) > 10.0f &&
		std::fabs(value.x + value.y) < 0.05f)
	{
		return false;
	}
	return std::fabs(value.x) <= kMaxWorldCoordCm &&
		   std::fabs(value.y) <= kMaxWorldCoordCm &&
		   std::fabs(value.z) <= kMaxWorldCoordCm;
}

bool ReadMemory(uint64_t address, void *buffer, size_t size);

// 读 component 里的明文世界坐标（ComponentToWorld.Translation）。
// 只读，不写；读不到、加密态或越界/哨兵值就返回 false。
bool ReadPlainPosition(uint64_t component, Coordinate &out, bool *outOfRange = nullptr)
{
	if (outOfRange)
		*outOfRange = false;
	if (!IsPointer(component))
		return false;
	for (const PlainSite &site : kPlainSites)
	{
		// v24: 读完整 4B FEncHandler（+0x0 uint16 Index, +0x2 int8 bEncrypted, +0x3 uint8 flags）。
		// Index != 0xFFFF 或 bEncrypted != 0 说明这一份是密文，跳过，不能拿去投影。
		uint32_t rawHandler = 0;
		if (!ReadMemory(component + site.handlerOffset, &rawHandler, sizeof(rawHandler)))
			continue;
		const uint16_t index = static_cast<uint16_t>(rawHandler & 0xFFFFU);
		const int8_t bEncrypted = static_cast<int8_t>((rawHandler >> 16) & 0xFFU);
		// v25: bEnc 非 0/1 或 Index==0xFFFF 却带 bEnc 的，是错误 site 的垃圾值，直接跳过不记密文。
		if (!IsPlausibleEncHandler(index, bEncrypted))
			continue;
		if (index != kEncIndexPlain || bEncrypted != 0)
		{
			uint64_t hits = 0;
			if (ShouldLogCipherComponent(component, hits))
			{
				std::printf("[enc] component=0x%llX site=+0x%llX Index=0x%04X bEnc=%d 密文，跳过明文直读 (hits=%llu)\n",
							static_cast<unsigned long long>(component),
							static_cast<unsigned long long>(site.posOffset),
							static_cast<unsigned>(index),
							static_cast<int>(bEncrypted),
							static_cast<unsigned long long>(hits));
			}
			continue;
		}
		Coordinate value{};
		if (!ReadMemory(component + site.posOffset, &value, sizeof(value)))
			continue;
		if (!IsFiniteCoordinate(value))
			continue;
		// 世界坐标量级：地图有效区域 <= 100000 cm。用最大分量排除 (1,1,1) 缩放向量，
		// 同时按 IsValidEmuCoordinate 拦截 (-357385, 769888, 16797) 这类越界/哨兵/共线值。
		const float mag = std::max(std::fabs(value.x),
								  std::max(std::fabs(value.y), std::fabs(value.z)));
		if (mag < kPlainPosMinMagnitude)
			continue;
		if (!IsValidEmuCoordinate(value))
		{
			if (outOfRange)
				*outOfRange = true;
			continue;
		}
		out = value;
		return true;
	}
	return false;
}

bool PositionMatches(const Coordinate &decoded, const Coordinate &plain)
{
	const float dx = std::fabs(decoded.x - plain.x);
	const float dy = std::fabs(decoded.y - plain.y);
	const float dz = std::fabs(decoded.z - plain.z);
	const float scale = std::max(1.0f, std::max(std::fabs(plain.x),
								  std::max(std::fabs(plain.y), std::fabs(plain.z))));
	const float tol = std::max(kPlainPosToleranceAbs, scale * kPlainPosToleranceRatio);
	return dx <= tol && dy <= tol && dz <= tol;
}

// v20: 明文模式。传送/复活本来就会瞬移，所以跳变只计数+打日志，不否决；
// 真正要挡的 (1,1,1) 已经在 ReadPlainPosition 的幅值门里处理掉了。
constexpr float kPlainJumpLimit = 200000.0f;
uint64_t g_plainJumps = 0;

bool ReadPlainPositionTracked(uint64_t component, Coordinate &out, uint64_t frame, bool *outOfRange = nullptr)
{
	if (!ReadPlainPosition(component, out, outOfRange))
		return false;
	if (g_context.plainComponent == component && g_context.lastPlainFrame != 0)
	{
		const float dx = std::fabs(out.x - g_context.lastPlain.x);
		const float dy = std::fabs(out.y - g_context.lastPlain.y);
		const float dz = std::fabs(out.z - g_context.lastPlain.z);
		if (std::max(dx, std::max(dy, dz)) > kPlainJumpLimit)
		{
			++g_plainJumps;
			if (g_plainJumps <= 4 || (g_plainJumps % 64) == 0)
			{
				std::printf("[plain] jump #%llu component=0x%llX (%.0f,%.0f,%.0f) -> (%.0f,%.0f,%.0f)\n",
							static_cast<unsigned long long>(g_plainJumps),
							static_cast<unsigned long long>(component),
							g_context.lastPlain.x, g_context.lastPlain.y, g_context.lastPlain.z,
							out.x, out.y, out.z);
			}
		}
	}
	g_context.plainComponent = component;
	g_context.lastPlain = out;
	g_context.lastPlainFrame = frame;
	return true;
}

bool ReadMemory(uint64_t address, void *buffer, size_t size)
{
	return CoordDriverBridge::Read(Untag(address), buffer, size);
}

void ResetAceSlotDecoder();

void CloseDecryptLocked()
{
	if (g_context.unicornReady)
		coord_dec::close_unicorn();
	ResetAceSlotDecoder();
	g_context = {};
	g_findDec.~FindDec();
	new (&g_findDec) coord_dec::FindDec();
	g_slots.clear();
	g_cachedShellcodeBase = 0;
	g_cachedShellcodeSize = 0;
	std::vector<uint8_t>().swap(g_cachedShellcode);
	g_plainJumps = 0;
	g_encCipherSeen.clear();
	g_failedComponents.clear();
}

void DumpComponentOnce(uint64_t component)
{
	const uint64_t cleanComponent = Untag(component);
	if (g_componentDumped || !IsPointer(cleanComponent))
		return;
	if (!g_dumpedComponents.insert(cleanComponent).second)
		return;
	g_componentDumped = true;

	const std::vector<uint64_t> candidates = BuildKeyOffsetCandidates(component);
	std::string candList;
	const size_t showCount = std::min<size_t>(candidates.size(), 16);
	for (size_t i = 0; i < showCount; ++i)
	{
		char item[24]{};
		std::snprintf(item, sizeof(item), "%s0x%llX",
					  i == 0 ? "" : ",",
					  static_cast<unsigned long long>(candidates[i]));
		candList += item;
	}
	if (candidates.size() > showCount)
		candList += ",...";

	// v18: 加宽到 0x600 并追加 8 字节槽解读，key 候选不再靠猜。
	uint8_t buffer[0x600]{};
	if (!ReadMemory(component, buffer, sizeof(buffer)))
		return;
	FILE *dump = std::fopen(kEvidenceDisasmPath, "a");
	if (!dump)
		return;
	std::fprintf(dump,
				 "\n=== component 0x%llX  (+0x0..+0x600, keyOffset candidates: %s) ===\n",
				 static_cast<unsigned long long>(component),
				 candList.empty() ? "none" : candList.c_str());
	for (size_t offset = 0; offset < sizeof(buffer); offset += 16)
	{
		std::fprintf(dump, "0x%04zX:", offset);
		for (size_t i = 0; i < 16; ++i)
			std::fprintf(dump, " %02X", buffer[offset + i]);
		std::fprintf(dump, "\n");
	}
	std::fprintf(dump, "--- u64 slots (offset: value  [kind]) ---\n");
	for (size_t offset = 0; offset + 8 <= sizeof(buffer); offset += 8)
	{
		uint64_t raw = 0;
		std::memcpy(&raw, buffer + offset, sizeof(raw));
		const uint64_t untagged = raw & 0x00FFFFFFFFFFFFFFULL;
		const char *kind = "zero";
		if (raw == 0)
			kind = "zero";
		else if (IsPointer(untagged))
			kind = "ptr";
		else if ((raw & 0xFFFFFFFF00000000ULL) == 0 && raw < 0x10000)
			kind = "small";
		else
		{
			float f = 0.0f;
			std::memcpy(&f, &raw, sizeof(f));
			if (std::isfinite(f) && std::fabs(f) > 1e-6f && std::fabs(f) < 1e9f)
				kind = "float";
			else
				kind = "raw";
		}
		std::fprintf(dump, "  +0x%03zX: 0x%016llX  [%s]\n",
					 offset,
					 static_cast<unsigned long long>(raw),
					 kind);
	}
	std::fclose(dump);
}

bool ParseContextLegacy(uint64_t libUE4, uint64_t &context, uint64_t &entry)
{
	uint64_t bridge = 0;
	if (!ReadMemory(libUE4 + kDecryptJumpout + 12, &bridge, sizeof(bridge)))
		return false;

	const uint64_t shellcode = Untag(bridge);
	uint64_t rawContext = 0;
	uint64_t rawEntry = 0;
	if (!IsPointer(shellcode) ||
		!ReadMemory(shellcode - 8, &rawContext, sizeof(rawContext)) ||
		!ReadMemory(shellcode + 0xA0, &rawEntry, sizeof(rawEntry)))
		return false;

	context = Untag(rawContext);
	entry = Untag(rawEntry);
	return IsPointer(context) && IsPointer(entry);
}

// Recent libUE4 builds moved the decrypt engine; the old jumpout offset now
// lands in the middle of unrelated code. When kDecryptJumpout is 0 we walk
// libUE4's writable segments instead and let EnsureInitialized confirm each
// candidate by running FindDec + Unicorn on it.
std::vector<coord_dec::BridgeCandidate> LocateCandidates(uint64_t libUE4, std::string &detail)
{
	std::vector<coord_dec::BridgeCandidate> result;
	if (kDecryptJumpout != 0)
	{
		uint64_t context = 0;
		uint64_t entry = 0;
		if (ParseContextLegacy(libUE4, context, entry))
		{
			result.push_back({0, 0, context, entry, 99});
			detail = "legacy jumpout";
		}
		else
		{
			detail = "legacy jumpout unreadable";
		}
		return result;
	}

	coord_dec::BridgeScanResult scan = coord_dec::Scan(libUE4, 12);
	char buffer[768]{};
	std::snprintf(buffer, sizeof(buffer),
				  "%s module=0x%llX..0x%llX execSegs=%llu segments=%llu bytes=%llu "
				  "slots=%llu ptrLike=%llu cand=%zu "
				  "reject=%llu[self=%llu align=%llu read=%llu exec=%llu(G=%llu M=%llu) "
				  "madd=%llu shape=%llu entryShape=%llu probes=%llu]",
				  scan.message,
				  static_cast<unsigned long long>(scan.moduleBegin),
				  static_cast<unsigned long long>(scan.moduleEnd),
				  static_cast<unsigned long long>(scan.moduleExecSegments),
				  static_cast<unsigned long long>(scan.segments),
				  static_cast<unsigned long long>(scan.bytesScanned),
				  static_cast<unsigned long long>(scan.slotsTested),
				  static_cast<unsigned long long>(scan.pointerLike),
				  scan.candidates.size(),
				  static_cast<unsigned long long>(scan.rejected),
				  static_cast<unsigned long long>(scan.rejectSelf),
				  static_cast<unsigned long long>(scan.rejectAlign),
				  static_cast<unsigned long long>(scan.rejectRead),
				  static_cast<unsigned long long>(scan.rejectExec),
				  static_cast<unsigned long long>(scan.rejectExecGlobal),
				  static_cast<unsigned long long>(scan.rejectExecModule),
				  static_cast<unsigned long long>(scan.rejectNoMadd),
				  static_cast<unsigned long long>(scan.rejectShape),
				  static_cast<unsigned long long>(scan.rejectEntryShape),
				  static_cast<unsigned long long>(scan.entryOffsetProbes));
	detail = buffer;

	if (scan.candidates.empty())
	{
		// P2: 桥候选全被拒 → 扫 SMADDL + STP/STR [sp]，回溯函数头，
		// 再用 ctx-8 指针表反查；最终仍由 find_dec 裁判。
		const auto fallback = coord_dec::ScanCodeFallback(libUE4, 8);
		std::printf("[bridge] fallback: %s heads=%llu cand=%zu\n",
					fallback.message,
					static_cast<unsigned long long>(fallback.fallbackHeads),
					fallback.candidates.size());
		if (!fallback.candidates.empty())
		{
			detail += " | ";
			detail += fallback.message;
			return fallback.candidates;
		}
	}
	result = scan.candidates;
	return result;
}

bool LoadShellcode(uint64_t entry, uint64_t &base, std::vector<uint8_t> &data)
{
	auto regions = CoordDriverBridge::GetScanRegions();
	for (const auto &region : regions)
	{
		if (entry >= region.first && entry < region.second)
		{
			const uint64_t regionSize = region.second - region.first;
			if (regionSize == 0)
				return false;

			// v14: 无论段多大都只取入口附近的窗口。旧逻辑只对 >128MB 的段
			// 截窗口，876KB/4.8MB/119MB 这几个候选仍然整段反汇编，119MB
			// 那条会 OOM（也解释了为什么修好 capstone 后必须同时改这里）。
			// 64KB 对齐：多个候选函数（相邻 ~0x500）共用同一个窗口，
			// 这样下面的缓存能命中 11/12 次。
			uint64_t windowStart = entry > kAnalysisWindowBack
									   ? entry - kAnalysisWindowBack
									   : region.first;
			windowStart &= ~0xFFFFULL;
			if (windowStart < region.first)
				windowStart = region.first;
			uint64_t windowEnd = entry + kAnalysisWindowForward;
			windowEnd = (windowEnd + 0xFFFF) & ~0xFFFFULL;
			if (windowEnd > region.second)
				windowEnd = region.second;
			base = windowStart;
			const uint64_t windowSize = windowEnd - windowStart;
			if (windowSize == 0 || windowSize > kMaxShellcodeLoadSize)
				return false;
			if (g_cachedShellcodeBase == base &&
				g_cachedShellcodeSize == windowSize &&
				g_cachedShellcode.size() == windowSize)
			{
				data = g_cachedShellcode;
				return true;
			}
			data.assign(static_cast<size_t>(windowSize), 0);
			for (uint64_t offset = 0; offset < windowSize; offset += 4096)
			{
				const size_t chunk = static_cast<size_t>(
					std::min<uint64_t>(4096, windowSize - offset));
				if (!ReadMemory(base + offset, data.data() + offset, chunk))
					return false;
			}
			g_cachedShellcodeBase = base;
			g_cachedShellcodeSize = windowSize;
			g_cachedShellcode = data;
			return true;
		}
	}
	return false;
}

uint64_t ResolveAnalysisEntry(uint64_t entry, uint64_t base, const std::vector<uint8_t> &data)
{
	if (entry < base || entry - base + sizeof(uint32_t) > data.size())
		return 0;

	uint32_t instruction = 0;
	std::memcpy(&instruction, data.data() + (entry - base), sizeof(instruction));
	if ((instruction & 0x7C000000U) != 0x14000000U)
		return entry;

	int64_t immediate = static_cast<int64_t>(instruction & 0x03FFFFFFU);
	if ((immediate & (1LL << 25)) != 0)
		immediate |= ~((1LL << 26) - 1);
	const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(entry) + immediate * 4);
	return target >= base && target - base < data.size() ? target : entry;
}

struct DumpPageStatus
{
	uint64_t address = 0;
	size_t size = 0;
	bool read = false;
};

bool EnsureDirectory(const std::string &path, std::string &error)
{
	if (::mkdir(path.c_str(), 0777) == 0 || errno == EEXIST)
		return true;
	error = std::string("创建目录失败: ") + path + " (" + std::strerror(errno) + ")";
	return false;
}

std::string MakeDumpTimestamp()
{
	const auto now = std::chrono::system_clock::now();
	const auto milliseconds =
		std::chrono::duration_cast<std::chrono::milliseconds>(
			now.time_since_epoch()) %
		1000;
	const std::time_t currentTime =
		std::chrono::system_clock::to_time_t(now);
	std::tm localTime{};
	localtime_r(&currentTime, &localTime);
	char dateTime[32]{};
	std::strftime(
		dateTime,
		sizeof(dateTime),
		"%Y-%m-%d_%H-%M-%S",
		&localTime);
	char timestamp[48]{};
	std::snprintf(
		timestamp,
		sizeof(timestamp),
		"%s_%03lld",
		dateTime,
		static_cast<long long>(milliseconds.count()));
	return timestamp;
}

uint64_t Fnv1a64(const std::vector<uint8_t> &data)
{
	uint64_t hash = 14695981039346656037ULL;
	for (const uint8_t value : data)
	{
		hash ^= value;
		hash *= 1099511628211ULL;
	}
	return hash;
}

void WriteHexDump(
	std::ofstream &file,
	uint64_t base,
	const std::vector<uint8_t> &data)
{
	static constexpr char kHex[] = "0123456789ABCDEF";
	char line[128]{};
	for (size_t offset = 0; offset < data.size(); offset += 16)
	{
		char *cursor = line;
		const int prefixLength = std::snprintf(
			line,
			sizeof(line),
			"%016llX  ",
			static_cast<unsigned long long>(base + offset));
		if (prefixLength <= 0)
			return;
		cursor += prefixLength;

		for (size_t column = 0; column < 16; ++column)
		{
			if (offset + column < data.size())
			{
				const uint8_t value = data[offset + column];
				*cursor++ = kHex[value >> 4];
				*cursor++ = kHex[value & 0x0F];
			}
			else
			{
				*cursor++ = ' ';
				*cursor++ = ' ';
			}
			*cursor++ = ' ';
			if (column == 7)
				*cursor++ = ' ';
		}

		*cursor++ = ' ';
		*cursor++ = '|';
		for (size_t column = 0; column < 16; ++column)
		{
			if (offset + column >= data.size())
			{
				*cursor++ = ' ';
				continue;
			}
			const uint8_t value = data[offset + column];
			*cursor++ =
				value >= 0x20 && value <= 0x7E
					? static_cast<char>(value)
					: '.';
		}
		*cursor++ = '|';
		*cursor++ = '\n';
		file.write(line, static_cast<std::streamsize>(cursor - line));
	}
}

// v17 P3: 失败时给出断在哪一级（param.offset[i] 的下标）、哪一步
// （root 不是指针 / 读失败 / 中间指针无效），不再只回一个 false。
bool ResolveMemoryParam(coord_dec::param &param, std::string *detail)
{
	auto fail = [&](const char *stage, size_t level, uint64_t address) {
		if (detail)
		{
			char buffer[192]{};
			std::snprintf(buffer, sizeof(buffer),
						  "%s level=%zu addr=0x%llX root=0x%llX size=%u disp=%d chain=%zu",
						  stage,
						  level,
						  static_cast<unsigned long long>(address),
						  static_cast<unsigned long long>(param.value),
						  param.size,
						  param.disp,
						  param.offset.size());
			*detail = buffer;
		}
		return false;
	};

	if (param.size == 0 || param.size > sizeof(param.value))
		return fail("size", 0, param.value);
	if (param.offset.empty())
		return true;

	uint64_t pointer = Untag(param.value);
	if (!IsPointer(pointer))
		return fail("root-not-pointer", 0, pointer);

	for (size_t i = 0; i < param.offset.size(); ++i)
	{
		const uint64_t address = pointer + static_cast<int64_t>(param.offset[i]);
		if (i + 1 == param.offset.size())
		{
			uint64_t value = 0;
			if (!ReadMemory(address, &value, param.size))
				return fail("leaf-read", i, address);
			param.value = value;
			return true;
		}

		uint64_t next = 0;
		if (!ReadMemory(address, &next, sizeof(next)))
			return fail("hop-read", i, address);
		pointer = Untag(next);
		if (!IsPointer(pointer))
			return fail("hop-not-pointer", i, address);
	}
	return fail("chain-end", param.offset.size(), pointer);
}

bool PrepareParameters(uint64_t component, uint64_t keyOffset, std::string *failReason = nullptr)
{
	// v27 P3: keyOffset 处前 16 字节原值。component dump 里
	// +0x1E0..+0x240 基本全 0，0x210 读出来是 0 —— 这一行直接给出
	// 「这个偏移到底有没有东西」，不用再翻 dump。
	uint64_t keyHead[2] = {0, 0};
	const bool keyReadable =
		ReadMemory(component + keyOffset, keyHead, sizeof(keyHead));
	std::printf("[bridge] keyOff=0x%llX head=%s0x%016llX 0x%016llX\n",
				static_cast<unsigned long long>(keyOffset),
				keyReadable ? "" : "UNREADABLE ",
				static_cast<unsigned long long>(keyHead[0]),
				static_cast<unsigned long long>(keyHead[1]));

	CoordDriverBridge::Environment environment{};
	if (!CoordDriverBridge::GetGameThreadEnvironment(environment))
	{
		std::printf("[bridge] params FAIL keyOff=0x%llX stage=environment "
					"head=0x%016llX 0x%016llX\n",
					static_cast<unsigned long long>(keyOffset),
					static_cast<unsigned long long>(keyHead[0]),
					static_cast<unsigned long long>(keyHead[1]));
		if (failReason)
			*failReason = "stage=environment";
		return false;
	}

	const int execResult = coord_dec::execute_all_params(g_context.decryptCtx,
														component + keyOffset,
														environment.tls,
														g_findDec.analyze.varParams,
														g_findDec.mem_param_list,
														environment.pacgaLo,
														environment.pacgaHi);
	if (execResult != 0)
	{
		// v17 P3: execute_all_params 的返回码 + 第一个失败 param 的
		// name/offset/size，配合 ResolveMemoryParam 的 level 一起看。
		const coord_dec::param *first = g_findDec.mem_param_list.empty()
											? nullptr
											: &g_findDec.mem_param_list.front();
		if (first)
		{
			std::printf("[bridge] params FAIL keyOff=0x%llX stage=execute ret=%d "
						"param=%s size=%u disp=%d chain=%zu varParams=%zu memParams=%zu "
						"head=0x%016llX 0x%016llX\n",
						static_cast<unsigned long long>(keyOffset),
						execResult,
						first->name.c_str(),
						first->size,
						first->disp,
						first->offset.size(),
						g_findDec.analyze.varParams.size(),
						g_findDec.mem_param_list.size(),
						static_cast<unsigned long long>(keyHead[0]),
						static_cast<unsigned long long>(keyHead[1]));
			if (failReason)
			{
				char reason[128]{};
				std::snprintf(reason, sizeof(reason),
							  "execute ret=%d param=%s",
							  execResult,
							  first->name.c_str());
				*failReason = reason;
			}
		}
		else
		{
			std::printf("[bridge] params FAIL keyOff=0x%llX stage=execute ret=%d "
						"varParams=%zu memParams=0 head=0x%016llX 0x%016llX\n",
						static_cast<unsigned long long>(keyOffset),
						execResult,
						g_findDec.analyze.varParams.size(),
						static_cast<unsigned long long>(keyHead[0]),
						static_cast<unsigned long long>(keyHead[1]));
			if (failReason)
			{
				char reason[64]{};
				std::snprintf(reason, sizeof(reason), "execute ret=%d memParams=0", execResult);
				*failReason = reason;
			}
		}
		return false;
	}

	for (auto &param : g_findDec.mem_param_list)
	{
		std::string detail;
		const uint64_t rootBefore = param.value;
		if (!ResolveMemoryParam(param, &detail))
		{
			std::printf("[bridge] params FAIL keyOff=0x%llX stage=resolve param=%s %s "
						"head=0x%016llX 0x%016llX\n",
						static_cast<unsigned long long>(keyOffset),
						param.name.c_str(),
						detail.c_str(),
						static_cast<unsigned long long>(keyHead[0]),
						static_cast<unsigned long long>(keyHead[1]));
			if (failReason)
			{
				*failReason = "resolve param=" + param.name + " " + detail;
			}
			return false;
		}
		std::printf("[bridge] params ok keyOff=0x%llX param=%s chain=%zu root=0x%llX -> 0x%llX\n",
					static_cast<unsigned long long>(keyOffset),
					param.name.c_str(),
					param.offset.size(),
					static_cast<unsigned long long>(rootBefore),
					static_cast<unsigned long long>(param.value));
	}

	g_findDec.setup_param();
	g_context.tls = environment.tls;
	g_context.keyOffset = keyOffset;
	g_context.paramsReady = true;
	return true;
}

// v17 P3: 按 component 实际内容生成 keyOffset 候选。
// 只收 8 字节对齐、值落在指针区间、目标可读的槽位；带指针表的
// 槽位（目标前 8 字节又是指针）排在前面。
std::vector<uint64_t> BuildKeyOffsetCandidates(uint64_t component)
{
	std::vector<uint64_t> ordered;
	std::vector<uint64_t> plain;
	if (!IsPointer(component))
	{
		ordered.assign(std::begin(kKeyOffsetCandidates), std::end(kKeyOffsetCandidates));
		return ordered;
	}

	uint8_t buffer[kKeyOffsetScanSpan] = {};
	const size_t readable = ReadMemory(component, buffer, sizeof(buffer))
								? sizeof(buffer)
								: 0;
	for (size_t offset = 0; offset + 8 <= readable; offset += 8)
	{
		uint64_t raw = 0;
		std::memcpy(&raw, buffer + offset, sizeof(raw));
		const uint64_t pointer = Untag(raw);
		if (!IsPointer(pointer))
			continue;
		uint64_t head = 0;
		const bool tableLike = ReadMemory(pointer, &head, sizeof(head)) && IsPointer(Untag(head));
		(tableLike ? ordered : plain).push_back(offset);
		if (ordered.size() + plain.size() >= kMaxKeyOffsetCandidates)
			break;
	}

	std::vector<uint64_t> result;
	result.reserve(kMaxKeyOffsetCandidates);
	for (uint64_t offset : ordered)
		result.push_back(offset);
	for (uint64_t offset : plain)
	{
		if (result.size() >= kMaxKeyOffsetCandidates)
			break;
		result.push_back(offset);
	}
	// 兜底：动态挑不到就退回旧候选表。
	for (uint64_t offset : kKeyOffsetCandidates)
	{
		if (result.size() >= kMaxKeyOffsetCandidates)
			break;
		if (std::find(result.begin(), result.end(), offset) == result.end())
			result.push_back(offset);
	}
	return result;
}

bool TryInitFromBridge(uint64_t context, uint64_t entry, uint64_t component)
{
	static int s_probeSeq = 0;
	++s_probeSeq;
	AppendEvidenceLine(
		"\n=== probe #%d t=%lld pid=%d libUE4=0x%llX component=0x%llX ===",
		s_probeSeq,
		static_cast<long long>(std::time(nullptr)),
		static_cast<int>(game_pid),
		static_cast<unsigned long long>(g_context.libUE4),
		static_cast<unsigned long long>(component));

	DumpComponentOnce(component);

	uint64_t shellcodeBase = 0;
	std::vector<uint8_t> shellcode;
	uint64_t analysisEntry = 0;
	if (!LoadShellcode(entry, shellcodeBase, shellcode))
	{
		std::printf("[bridge] FAIL: LoadShellcode entry=0x%llX\n",
					static_cast<unsigned long long>(entry));
		AppendEvidenceLine("[stage] load_shellcode entry=0x%llX base=0x%llX size=%zu",
						   static_cast<unsigned long long>(entry),
						   static_cast<unsigned long long>(shellcodeBase),
						   shellcode.size());
		emu::SetLastError("外部模拟：LoadShellcode 失败 entry=0x%llX",
						  static_cast<unsigned long long>(entry));
		return false;
	}
	if ((analysisEntry = ResolveAnalysisEntry(entry, shellcodeBase, shellcode)) == 0)
	{
		std::printf("[bridge] FAIL: ResolveAnalysisEntry entry=0x%llX\n",
					static_cast<unsigned long long>(entry));
		AppendEvidenceLine("[stage] resolve_entry entry=0x%llX base=0x%llX analysis=0x%llX",
						   static_cast<unsigned long long>(entry),
						   static_cast<unsigned long long>(shellcodeBase),
						   static_cast<unsigned long long>(analysisEntry));
		emu::SetLastError("外部模拟：ResolveAnalysisEntry 失败");
		return false;
	}
	if (g_findDec.set(shellcodeBase, shellcode.data(), static_cast<uint32_t>(shellcode.size())) != 0)
	{
		std::printf("[bridge] FAIL: FindDec.set base=0x%llX size=%zu\n",
					static_cast<unsigned long long>(shellcodeBase), shellcode.size());
		AppendEvidenceLine("[stage] finddec_set base=0x%llX size=%zu",
						   static_cast<unsigned long long>(shellcodeBase),
						   shellcode.size());
		emu::SetLastError("外部模拟：FindDec.set 失败 size=%zu", shellcode.size());
		return false;
	}
	if (g_findDec.find_dec(analysisEntry) != 0)
	{
		const uint64_t methodEnd = g_findDec.analyzed_end_address();
		const uint32_t maddCount = g_findDec.analyzed_madd_count();
		const uint64_t methodSize = g_findDec.analyzed_method_size();
		const uint32_t methodInsns = g_findDec.analyzed_insn_count();
		// v17 P1: madd 现在是方法内计数；size/insns 同时打印，
		// madd=0 size=0x14 这种一眼就能看出是方法体太小。
		std::printf("[bridge] FAIL: find_dec entry=0x%llX end=0x%llX size=0x%llX insns=%u madd=%u\n",
					static_cast<unsigned long long>(analysisEntry),
					static_cast<unsigned long long>(methodEnd),
					static_cast<unsigned long long>(methodSize),
					methodInsns,
					maddCount);
		// v36: find_dec 断在哪一级（create_method / hash_binary_search /
		// index_calc / patch）必须落到日志。旧实现只打 size/madd，
		// 面板只有一句「外部模拟失败」，等于没给排查信息。
		const char *findDecReason =
			g_findDec.last_error.empty() ? "unknown" : g_findDec.last_error.c_str();
		std::printf("[bridge] find_dec reason: %s\n", findDecReason);
		AppendEvidenceLine("[stage] find_dec reason=%s", findDecReason);
		AppendEvidenceLine("[stage] find_dec analysis=0x%llX end=0x%llX size=0x%llX insns=%u madd=%u",
						   static_cast<unsigned long long>(analysisEntry),
						   static_cast<unsigned long long>(methodEnd),
						   static_cast<unsigned long long>(methodSize),
						   methodInsns,
						   maddCount);
		// 面板状态行只有 160 字节，中文原因会被截断；这里给短结论，
		// 完整原因看 QingQingliyuan_emu.log 与 dfm_dec.txt 的 find_dec reason 行。
		emu::SetLastError("外部模拟：find_dec 失败 madd=%u，原因见日志 find_dec reason",
						  maddCount);
		if (g_evidenceCandidates < 6 &&
			g_dumpedEvidenceEntries.insert(analysisEntry).second)
		{
			++g_evidenceCandidates;
			const uint32_t dumpInsns =
				std::min<uint32_t>(std::max<uint32_t>(methodInsns + 8U, 32U), 400U);
			FILE *dump = std::fopen(kEvidenceDisasmPath, "a");
			if (dump)
			{
				std::fprintf(dump,
							 "\n=== cand %d ctx=0x%llX entry=0x%llX analysis=0x%llX end=0x%llX insns=%u madd=%u ===\n",
							 g_evidenceCandidates,
							 static_cast<unsigned long long>(context),
							 static_cast<unsigned long long>(entry),
							 static_cast<unsigned long long>(analysisEntry),
							 static_cast<unsigned long long>(methodEnd),
							 methodInsns,
							 maddCount);
				g_findDec.dump_entry_text(dump, analysisEntry, dumpInsns);
				std::fclose(dump);
				std::printf("[bridge] evidence appended: %s (cand %d, insns=%u)\n",
							kEvidenceDisasmPath, g_evidenceCandidates, dumpInsns);
				if (g_evidenceCandidates <= 3)
				{
					// 日志里也留一份当前方法体（上限 400 条），避免溢出到后续函数。
					std::printf("--- cand %d disasm @0x%llX (limit %u) ---\n",
								g_evidenceCandidates,
								static_cast<unsigned long long>(analysisEntry),
								dumpInsns);
					g_findDec.dump_entry_text(stdout, analysisEntry, dumpInsns);
					std::printf("--- end cand %d ---\n", g_evidenceCandidates);
				}
			}
		}
		return false;
	}
	if (coord_dec::init_unicorn(g_findDec) != 0)
	{
		std::printf("[bridge] FAIL: init_unicorn\n");
		AppendEvidenceLine("[stage] unicorn_init");
		emu::SetLastError("外部模拟：init_unicorn 失败");
		return false;
	}

	g_context.decryptCtx = context;
	g_context.decryptEntry = entry;
	g_context.unicornReady = true;
	g_context.decryptV87 = coord_dec::execute_v87_compute(context);
	if (g_findDec.pool_ptr_offset != 0 && g_context.decryptV87 == 0)
	{
		AppendEvidenceLine("[stage] v87_compute ctx=0x%llX poolOff=0x%X",
						   static_cast<unsigned long long>(context),
						   g_findDec.pool_ptr_offset);
		emu::SetLastError("外部模拟：v87 计算失败");
		return false;
	}
	// v17 P3: 候选按 component 实际内容动态生成（指针表槽位优先），
	// 旧的 0x210 系列只做兜底。
	const std::vector<uint64_t> keyOffsets = BuildKeyOffsetCandidates(component);
	std::printf("[bridge] key offset candidates: %zu (first=0x%llX)\n",
				keyOffsets.size(),
				static_cast<unsigned long long>(keyOffsets.empty() ? 0 : keyOffsets.front()));
	std::string lastRejectReason;
	for (const uint64_t keyOffset : keyOffsets)
	{
		std::string rejectReason;
		if (PrepareParameters(component, keyOffset, &rejectReason))
		{
			AppendEvidenceLine("[stage] OK component=0x%llX keyOffset=0x%llX entry=0x%llX",
							   static_cast<unsigned long long>(component),
							   static_cast<unsigned long long>(keyOffset),
							   static_cast<unsigned long long>(entry));
			return true;
		}
		lastRejectReason = rejectReason;
		std::printf("[bridge] key offset 0x%llX rejected\n",
					static_cast<unsigned long long>(keyOffset));
		AppendEvidenceLine("[stage] keyoffset off=0x%llX rejected%s%s",
						   static_cast<unsigned long long>(keyOffset),
						   rejectReason.empty() ? "" : " ",
						   rejectReason.c_str());
	}
	if (IsPointer(component))
	{
		emu::SetLastError("外部模拟：keyOffset 候选全部被拒(%zu)%s%s",
						  keyOffsets.size(),
						  lastRejectReason.empty() ? "" : " ",
						  lastRejectReason.c_str());
		return false;
	}
	AppendEvidenceLine("[stage] OK component=0x0 keyOffset=0x0 entry=0x%llX",
					   static_cast<unsigned long long>(entry));
	// Diagnosis mode: no component supplied, emulation itself is still valid.
	return true;
}

// v27: pipeline 锚点探针。
// ReadPipelineInfo 给出 libUE4 + 0x200beb60/0x200bebb8 两个函数指针。
// 真机实测：mode=2 decryptFn=0x7370F9AD18 在模块外（libtersafe，−50MB），
// auxFn=0x737E7030C0 = libUE4 + 0xA7000C0 是唯一落在模块可执行段里的锚点。
// 于是不必再盲扫 96MB：直接拿 auxFn 反查哪个可写槽引用了它，
// 拿到的 ctx 就是桥上下文。失败也把三个槽值原样打出来，下一局不用再猜。
bool PipelineAnchoredProbe(uint64_t libUE4, uint64_t component,
						   coord_dec::BridgeCandidate &candidate)
{
	candidate = {};
	// 直接读三个全局槽，不调 ReadPipelineInfo：那个符号在 CoordDecrypt
	// 命名空间里且定义在本文件后半段，匿名 namespace 里用不了。
	uint8_t modeByte = 0;
	uint64_t decryptFn = 0;
	uint64_t auxFn = 0;
	if (!ReadMemory(libUE4 + 0x200beb68, &modeByte, sizeof(modeByte)) ||
		!ReadMemory(libUE4 + 0x200beb60, &decryptFn, sizeof(decryptFn)) ||
		!ReadMemory(libUE4 + 0x200bebb8, &auxFn, sizeof(auxFn)))
	{
		std::printf("[bridge] pipeline probe: pipeline slots unreadable libUE4=0x%llX\n",
					static_cast<unsigned long long>(libUE4));
		return false;
	}
	const uint64_t auxU = Untag(auxFn);
	const uint64_t decU = Untag(decryptFn);
	uint64_t moduleBegin = 0;
	uint64_t moduleEnd = 0;
	const bool auxInModule =
		IsPointer(auxU) &&
		coord_dec::ModuleExecContains(libUE4, auxU, &moduleBegin, &moduleEnd);
	const bool decInModule =
		IsPointer(decU) && coord_dec::ModuleExecContains(libUE4, decU);
	std::printf("[bridge] pipeline mode=%u decryptFn=0x%llX auxFn=0x%llX "
				"module=0x%llX..0x%llX auxInModule=%d decInModule=%d\n",
				static_cast<unsigned>(modeByte),
				static_cast<unsigned long long>(decU),
				static_cast<unsigned long long>(auxU),
				static_cast<unsigned long long>(moduleBegin),
				static_cast<unsigned long long>(moduleEnd),
				auxInModule ? 1 : 0,
				decInModule ? 1 : 0);
	if (!auxInModule)
		return false;

	const coord_dec::BridgeScanResult scan =
		coord_dec::ScanForEntry(libUE4, auxU, 4);
	std::printf("[bridge] pipeline entry-scan: %s cand=%zu slots=%llu ptrLike=%llu\n",
				scan.message,
				scan.candidates.size(),
				static_cast<unsigned long long>(scan.slotsTested),
				static_cast<unsigned long long>(scan.pointerLike));
	if (scan.candidates.empty())
		return false;

	candidate = scan.candidates.front();
	if (!TryInitFromBridge(candidate.ctx, candidate.entry, component))
	{
		std::printf("[bridge] pipeline probe: TryInitFromBridge rejected ctx=0x%llX entry=0x%llX\n",
					static_cast<unsigned long long>(candidate.ctx),
					static_cast<unsigned long long>(candidate.entry));
		CloseDecryptLocked();
		g_context.libUE4 = libUE4;
		return false;
	}
	return true;
}

struct AceSlotState
{
	bool ready = false;
	uint64_t ctx = 0;
	uint64_t slotBase = 0;
	uint64_t slotRegionEnd = 0;
	uint64_t pacgaFull = 0;
	uint32_t keyZ = 0;
	uint32_t seed = 0;
	int remoteKgslFd = -1;
	int localKgslFd = -1;
	uint64_t lastInitFailMs = 0;
	uint64_t missCount = 0;
	std::unordered_map<uint64_t, uint64_t> compToSlot;
	std::unordered_map<uint64_t, uint32_t> kgslK32Cache;
};

AceSlotState g_aceSlot;

constexpr uint64_t kAceSlotStride = 0x3a8;
constexpr size_t kAceMaxSlots = 256;
constexpr unsigned long kKgslIoctlGpuObjInfo = 0xc0300947UL;
constexpr long kSysPidfdOpen = 434;
constexpr long kSysPidfdGetfd = 438;

struct KgslGpuObjInfo
{
	uint64_t gpuaddr;
	uint64_t flags;
	uint64_t size;
	uint64_t va_len;
	uint64_t va_addr;
	uint32_t id;
	uint32_t padding;
};

inline uint64_t Ror64(uint64_t v, unsigned n)
{
	n &= 63u;
	return n == 0 ? v : ((v >> n) | (v << (64u - n)));
}

inline uint32_t Ror32(uint32_t v, unsigned n)
{
	n &= 31u;
	return n == 0 ? v : ((v >> n) | (v << (32u - n)));
}

inline uint64_t ComputeAceTag(uint64_t hnd, uint32_t seed)
{
	const uint32_t w11 = (static_cast<uint32_t>(hnd) + seed) & 0xFFFFu;
	const uint64_t x12 = Ror64(static_cast<uint64_t>(seed), 24);
	const uint64_t x10 = hnd ^ (static_cast<uint64_t>(w11) << 32);
	return x10 - x12;
}

inline void SipRound(uint64_t &v0, uint64_t &v1, uint64_t &v2, uint64_t &v3)
{
	v0 += v1;
	v1 = Ror64(v1, 51) ^ v0;
	v0 = Ror64(v0, 32);
	v2 += v3;
	v3 = Ror64(v3, 48) ^ v2;
	v0 += v3;
	v3 = Ror64(v3, 43) ^ v0;
	v2 += v1;
	v1 = Ror64(v1, 47) ^ v2;
	v2 = Ror64(v2, 32);
}

inline uint64_t ComputeAceKeyXy(uint32_t k32, uint32_t keyZ, uint64_t slotCnt, uint64_t slotAddr)
{
	const uint64_t kz = static_cast<uint64_t>(keyZ);
	uint64_t v0 = 0x736f6d6570736575ULL ^ kz;
	uint64_t v1 = 0xfa580bd8112e1378ULL ^ kz;
	uint64_t v2 = 0x6c7967656e657261ULL ^ kz;
	uint64_t v3 = 0xea521ddb45705c20ULL ^ kz ^ (static_cast<uint64_t>(k32) << 32);
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	const uint64_t m0 = (static_cast<uint64_t>(k32) << 32) | 0x434e4546ULL;
	v0 ^= m0;
	v3 ^= slotCnt;
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	v0 ^= slotCnt;
	v3 ^= slotAddr;
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	v0 ^= slotAddr;
	v3 ^= 0x1800000000000000ULL;
	SipRound(v0, v1, v2, v3);
	SipRound(v0, v1, v2, v3);
	v0 ^= 0x1800000000000000ULL;
	v2 ^= 0xffULL;
	for (int i = 0; i < 4; ++i)
		SipRound(v0, v1, v2, v3);
	return v0 ^ v1 ^ v2 ^ v3;
}

inline uint64_t DecodeAce64(uint64_t enc, uint64_t key)
{
	const uint64_t x13 = Ror64(key, 6);
	const uint64_t x8 = x13 - enc;
	const uint32_t w12 = Ror32(static_cast<uint32_t>(key), 29);
	const uint32_t w11 = static_cast<uint32_t>(x8) + w12;
	return x8 ^ (static_cast<uint64_t>(w11) << 32);
}

void ResetAceSlotDecoder()
{
	if (g_aceSlot.localKgslFd >= 0)
	{
		::close(g_aceSlot.localKgslFd);
		g_aceSlot.localKgslFd = -1;
	}
	g_aceSlot.ready = false;
	g_aceSlot.ctx = 0;
	g_aceSlot.slotBase = 0;
	g_aceSlot.slotRegionEnd = 0;
	g_aceSlot.pacgaFull = 0;
	g_aceSlot.keyZ = 0;
	g_aceSlot.seed = 0;
	g_aceSlot.remoteKgslFd = -1;
	g_aceSlot.missCount = 0;
	g_aceSlot.compToSlot.clear();
	g_aceSlot.kgslK32Cache.clear();
}

std::unordered_set<int> CollectTargetKgslFds(pid_t pid)
{
	std::unordered_set<int> fds;
	if (pid <= 0)
		return fds;
	char dirPath[64];
	std::snprintf(dirPath, sizeof(dirPath), "/proc/%d/fd", static_cast<int>(pid));
	DIR *dir = ::opendir(dirPath);
	if (!dir)
		return fds;
	struct dirent *ent = nullptr;
	while ((ent = ::readdir(dir)) != nullptr)
	{
		if (ent->d_name[0] < '0' || ent->d_name[0] > '9')
			continue;
		char linkPath[128];
		char target[256];
		std::snprintf(linkPath, sizeof(linkPath), "%s/%s", dirPath, ent->d_name);
		const ssize_t n = ::readlink(linkPath, target, sizeof(target) - 1);
		if (n > 0)
		{
			target[n] = '\0';
			if (std::strstr(target, "kgsl-3d0") != nullptr)
				fds.insert(std::atoi(ent->d_name));
		}
	}
	::closedir(dir);
	return fds;
}

int DupRemoteFd(pid_t pid, int remoteFd)
{
	if (pid <= 0 || remoteFd < 0)
		return -1;
	const int pidfd = static_cast<int>(::syscall(kSysPidfdOpen, pid, 0));
	if (pidfd < 0)
		return -1;
	const int dupFd = static_cast<int>(::syscall(kSysPidfdGetfd, pidfd, remoteFd, 0));
	::close(pidfd);
	return dupFd;
}

struct ProbeUcState
{
	uint64_t tls = 0;
	uint64_t pacga = 0;
	uint64_t lr = 0;
	std::unordered_set<uint64_t> mappedPages;
	std::vector<uint64_t> visitedPages;
};

bool ProbeHookUnmapped(uc_engine *uc, uc_mem_type /*type*/, uint64_t address, int /*size*/,
                       int64_t /*value*/, void *userData)
{
	auto *st = static_cast<ProbeUcState *>(userData);
	const uint64_t pageTagged = address & ~0xFFFULL;
	const uint64_t pageClean = Untag(address) & ~0xFFFULL;
	if (st->mappedPages.count(pageTagged))
		return false;
	uint8_t buf[4096];
	if (!ReadMemory(pageClean, buf, sizeof(buf)))
		return false;
	if (uc_mem_map(uc, pageTagged, 4096, UC_PROT_ALL) != UC_ERR_OK)
		return false;
	uc_mem_write(uc, pageTagged, buf, sizeof(buf));
	st->mappedPages.insert(pageTagged);
	st->visitedPages.push_back(pageClean);
	if (pageTagged != pageClean && !st->mappedPages.count(pageClean))
	{
		if (uc_mem_map(uc, pageClean, 4096, UC_PROT_ALL) == UC_ERR_OK)
		{
			uc_mem_write(uc, pageClean, buf, sizeof(buf));
			st->mappedPages.insert(pageClean);
		}
	}
	return true;
}

void ProbeHookCode(uc_engine *uc, uint64_t address, uint32_t /*size*/, void *userData)
{
	auto *st = static_cast<ProbeUcState *>(userData);
	if (address == st->lr)
	{
		uc_emu_stop(uc);
		return;
	}
	uint32_t w = 0;
	if (uc_mem_read(uc, address, &w, 4) != UC_ERR_OK)
		return;
	if ((w & 0xFFF00000u) == 0xD5300000u)
	{
		const int rt = static_cast<int>(w & 0x1Fu);
		const uint64_t val = ((w & 0xFFFFFFE0u) == 0xD53BD040u) ? st->tls : 0xb444c004ULL;
		if (rt < 31)
			uc_reg_write(uc, UC_ARM64_REG_X0 + rt, &val);
		const uint64_t nextPc = address + 4;
		uc_reg_write(uc, UC_ARM64_REG_PC, &nextPc);
	}
	else if ((w & 0xFFE0FC00u) == 0x9AC03000u)
	{
		const int rd = static_cast<int>(w & 0x1Fu);
		if (rd < 31)
			uc_reg_write(uc, UC_ARM64_REG_X0 + rd, &st->pacga);
		const uint64_t nextPc = address + 4;
		uc_reg_write(uc, UC_ARM64_REG_PC, &nextPc);
	}
}

void ProbeHookIntr(uc_engine *uc, uint32_t /*intno*/, void * /*userData*/)
{
	uint64_t x8 = 0;
	uint64_t x1 = 0;
	uc_reg_read(uc, UC_ARM64_REG_X8, &x8);
	uc_reg_read(uc, UC_ARM64_REG_X1, &x1);
	if (x8 == 29 && x1 == kKgslIoctlGpuObjInfo)
	{
		uint64_t zero = 0;
		uc_reg_write(uc, UC_ARM64_REG_X0, &zero);
		return;
	}
	uc_emu_stop(uc);
}

bool InitAceSlotDecoder(uint64_t component)
{
	if (g_aceSlot.ready)
		return true;
	const uint64_t nowMs = MonoMs();
	if (g_aceSlot.lastInitFailMs != 0 && nowMs - g_aceSlot.lastInitFailMs < 2000)
		return false;
	if (!IsPointer(component) || !IsPointer(g_context.libUE4))
		return false;

	CoordDecrypt::PipelineInfo pi{};
	if (!CoordDecrypt::ReadPipelineInfo(g_context.libUE4, pi) || !IsPointer(pi.decryptFn))
	{
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	uint64_t pacga = 0;
	if (!CoordDriverBridge::ComputePacga(0x6c0fff71ULL, 0xd16e1610ULL, pacga) ||
		(pacga >> 32) == 0)
	{
		std::printf("[ace-slot] init FAIL: ComputePacga unavailable\n");
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	CoordDriverBridge::Environment env{};
	CoordDriverBridge::GetGameThreadEnvironment(env);
	if (env.tls == 0)
	{
		std::printf("[ace-slot] init FAIL: tls=0\n");
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	const auto kgslFds = CollectTargetKgslFds(game_pid);
	if (kgslFds.empty())
	{
		std::printf("[ace-slot] init FAIL: no /dev/kgsl-3d0 fd in pid=%d\n", static_cast<int>(game_pid));
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	uc_engine *uc = nullptr;
	if (uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc) != UC_ERR_OK || !uc)
	{
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}
	uint64_t cpacr = 0;
	uc_reg_read(uc, UC_ARM64_REG_CPACR_EL1, &cpacr);
	cpacr |= (3ULL << 20);
	uc_reg_write(uc, UC_ARM64_REG_CPACR_EL1, &cpacr);

	constexpr uint64_t kProbeStack = 0x7000000000ULL;
	constexpr uint64_t kProbeStackSize = 0x100000ULL;
	constexpr uint64_t kProbeSp = kProbeStack + 0x80000ULL;
	constexpr uint64_t kProbeLr = 0x6df78c2b1cULL;
	if (uc_mem_map(uc, kProbeStack, kProbeStackSize, UC_PROT_ALL) != UC_ERR_OK)
	{
		uc_close(uc);
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	ProbeUcState st;
	st.tls = env.tls;
	st.pacga = pacga;
	st.lr = g_context.libUE4 + 0x884ab1cULL;
	(void)kProbeLr;

	uc_hook hUnmap = 0, hCode = 0, hIntr = 0;
	uc_hook_add(uc, &hUnmap,
	            UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
	            reinterpret_cast<void *>(&ProbeHookUnmapped), &st, 1, 0);
	uc_hook_add(uc, &hCode, UC_HOOK_CODE,
	            reinterpret_cast<void *>(&ProbeHookCode), &st, 1, 0);
	uc_hook_add(uc, &hIntr, UC_HOOK_INTR,
	            reinterpret_cast<void *>(&ProbeHookIntr), &st, 1, 0);

	uint8_t q0[16] = {};
	ReadMemory(component + 0x220, q0, 12);
	uint64_t x0 = component + 0x238;
	uint64_t sp = kProbeSp;
	uint64_t fp = kProbeSp + 0x100;
	uc_reg_write(uc, UC_ARM64_REG_SP, &sp);
	uc_reg_write(uc, UC_ARM64_REG_FP, &fp);
	uc_reg_write(uc, UC_ARM64_REG_LR, &st.lr);
	uc_reg_write(uc, UC_ARM64_REG_X0, &x0);
	uc_reg_write(uc, UC_ARM64_REG_Q0, q0);
	uc_emu_start(uc, pi.decryptFn, st.lr, 2000000, 200000);
	uc_close(uc);

	uint64_t foundCtx = 0;
	uint32_t foundSeed = 0;
	int foundRemoteFd = -1;
	for (uint64_t p : st.visitedPages)
	{
		uint32_t s = 0;
		int fdVal = -1;
		if (ReadMemory(p + 0x1030, &s, sizeof(s)) && s != 0 &&
			ReadMemory(p + 0x1670, &fdVal, sizeof(fdVal)) && kgslFds.count(fdVal))
		{
			foundCtx = p;
			foundSeed = s;
			foundRemoteFd = fdVal;
			break;
		}
	}
	if (foundCtx == 0)
	{
		std::printf("[ace-slot] init FAIL: ctx not found in %zu visited pages\n",
		            st.visitedPages.size());
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	const int localFd = DupRemoteFd(game_pid, foundRemoteFd);
	if (localFd < 0)
	{
		std::printf("[ace-slot] init FAIL: pidfd_getfd(pid=%d, fd=%d) errno=%d\n",
		            static_cast<int>(game_pid), foundRemoteFd, errno);
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	const uint64_t targetTag = ComputeAceTag(component + 0x238, foundSeed);
	auto regions = CoordDriverBridge::GetScanRegions();
	std::sort(regions.begin(), regions.end(), [&](const auto &a, const auto &b) {
		const uint64_t da = (a.first > pi.decryptFn) ? (a.first - pi.decryptFn) : (pi.decryptFn - a.first);
		const uint64_t db = (b.first > pi.decryptFn) ? (b.first - pi.decryptFn) : (pi.decryptFn - b.first);
		return da < db;
	});

	uint64_t foundSlotBase = 0;
	uint64_t foundRegionEnd = 0;
	std::vector<uint8_t> chunk(65536);
	for (const auto &reg : regions)
	{
		if (reg.second <= reg.first)
			continue;
		const uint64_t rSize = reg.second - reg.first;
		if (rSize > 32ULL * 1024ULL * 1024ULL)
			continue;
		const uint64_t dist = (reg.first > pi.decryptFn) ? (reg.first - pi.decryptFn) : (pi.decryptFn - reg.first);
		if (dist > 64ULL * 1024ULL * 1024ULL)
			break;
		for (uint64_t addr = reg.first; addr < reg.second; addr += chunk.size())
		{
			const size_t toRead = static_cast<size_t>(std::min<uint64_t>(chunk.size(), reg.second - addr));
			if (!ReadMemory(addr, chunk.data(), toRead))
				continue;
			for (size_t off = 0; off + 8 <= toRead; off += 8)
			{
				uint64_t val = 0;
				std::memcpy(&val, chunk.data() + off, 8);
				if (val == targetTag)
				{
					const uint64_t hit = addr + off;
					if (hit >= reg.first + 0x390)
					{
						const uint64_t rem = (hit - 0x390 - reg.first) % kAceSlotStride;
						foundSlotBase = reg.first + rem;
						foundRegionEnd = reg.second;
						break;
					}
				}
			}
			if (foundSlotBase != 0)
				break;
		}
		if (foundSlotBase != 0)
			break;
	}

	if (foundSlotBase == 0)
	{
		std::printf("[ace-slot] init FAIL: slotBase not found for tag=0x%llX ctx=0x%llX seed=0x%X\n",
		            static_cast<unsigned long long>(targetTag),
		            static_cast<unsigned long long>(foundCtx),
		            foundSeed);
		::close(localFd);
		g_aceSlot.lastInitFailMs = nowMs;
		return false;
	}

	ResetAceSlotDecoder();
	g_aceSlot.ready = true;
	g_aceSlot.ctx = foundCtx;
	g_aceSlot.slotBase = foundSlotBase;
	g_aceSlot.slotRegionEnd = foundRegionEnd;
	g_aceSlot.pacgaFull = pacga;
	g_aceSlot.keyZ = static_cast<uint32_t>(pacga >> 32);
	g_aceSlot.seed = foundSeed;
	g_aceSlot.remoteKgslFd = foundRemoteFd;
	g_aceSlot.localKgslFd = localFd;
	std::printf("[ace-slot] init OK: ctx=0x%llX seed=0x%X kgslFd=%d->%d keyZ=0x%X slotBase=0x%llX\n",
	            static_cast<unsigned long long>(foundCtx),
	            foundSeed,
	            foundRemoteFd,
	            localFd,
	            g_aceSlot.keyZ,
	            static_cast<unsigned long long>(foundSlotBase));
	return true;
}

bool AceSlotDecode(uint64_t component, Coordinate &out)
{
	if (!g_aceSlot.ready || !IsPointer(component))
		return false;

	const uint64_t targetTag = ComputeAceTag(component + 0x238, g_aceSlot.seed);
	uint64_t slotAddr = 0;

	auto it = g_aceSlot.compToSlot.find(component);
	if (it != g_aceSlot.compToSlot.end())
	{
		uint64_t checkTag = 0;
		if (ReadMemory(it->second + 0x390, &checkTag, sizeof(checkTag)) && checkTag == targetTag)
		{
			slotAddr = it->second;
		}
		else
		{
			g_aceSlot.compToSlot.erase(it);
		}
	}

	if (slotAddr == 0)
	{
		const uint64_t maxBytes = std::min<uint64_t>(
			kAceMaxSlots * kAceSlotStride,
			g_aceSlot.slotRegionEnd > g_aceSlot.slotBase ? (g_aceSlot.slotRegionEnd - g_aceSlot.slotBase) : 0);
		std::vector<uint8_t> table(static_cast<size_t>(maxBytes), 0);
		for (size_t off = 0; off < table.size(); off += 61440)
		{
			const size_t n = std::min<size_t>(61440, table.size() - off);
			ReadMemory(g_aceSlot.slotBase + off, table.data() + off, n);
		}
		for (size_t idx = 0; (idx + 1) * kAceSlotStride <= table.size(); ++idx)
		{
			const size_t baseOff = idx * kAceSlotStride;
			uint64_t tag = 0;
			std::memcpy(&tag, table.data() + baseOff + 0x390, 8);
			if (tag == targetTag)
			{
				slotAddr = g_aceSlot.slotBase + baseOff;
				if (g_aceSlot.compToSlot.size() >= 1024)
					g_aceSlot.compToSlot.clear();
				g_aceSlot.compToSlot[component] = slotAddr;
				break;
			}
		}
	}

	if (slotAddr == 0)
	{
		++g_aceSlot.missCount;
		if ((g_aceSlot.missCount % 32) == 0)
		{
			uint32_t newSeed = 0;
			if (ReadMemory(g_aceSlot.ctx + 0x1030, &newSeed, sizeof(newSeed)) && newSeed != 0)
				g_aceSlot.seed = newSeed;
		}
		return false;
	}
	g_aceSlot.missCount = 0;

	uint8_t slotData[0x370] = {};
	if (!ReadMemory(slotAddr, slotData, sizeof(slotData)))
		return false;

	uint64_t cnt = 0;
	uint64_t encXy = 0;
	uint64_t encZ = 0;
	uint32_t ids[4] = {};
	std::memcpy(&cnt, slotData + 0x000, 8);
	std::memcpy(&encXy, slotData + 0x010, 8);
	std::memcpy(&encZ, slotData + 0x018, 8);
	std::memcpy(&ids[0], slotData + 0x350, 4);
	std::memcpy(&ids[1], slotData + 0x360, 12);

	const uint64_t idCacheKey = (static_cast<uint64_t>(ids[0]) << 48) ^
	                            (static_cast<uint64_t>(ids[1]) << 32) ^
	                            (static_cast<uint64_t>(ids[2]) << 16) ^
	                            static_cast<uint64_t>(ids[3]);
	uint32_t k32 = 0;
	auto kIt = g_aceSlot.kgslK32Cache.find(idCacheKey);
	if (kIt != g_aceSlot.kgslK32Cache.end())
	{
		k32 = kIt->second;
	}
	else
	{
		for (int j = 0; j < 4; ++j)
		{
			KgslGpuObjInfo info{};
			info.id = ids[j];
			if (::ioctl(g_aceSlot.localKgslFd, kKgslIoctlGpuObjInfo, &info) != 0)
				return false;
			k32 |= (static_cast<uint32_t>((info.flags >> 8) & 0xFFu) << (j * 8));
		}
		if (g_aceSlot.kgslK32Cache.size() >= 1024)
			g_aceSlot.kgslK32Cache.clear();
		g_aceSlot.kgslK32Cache[idCacheKey] = k32;
	}

	const uint64_t keyXy = ComputeAceKeyXy(k32, g_aceSlot.keyZ, cnt, slotAddr);
	const uint64_t rawXy = DecodeAce64(encXy, keyXy);
	const uint64_t rawZ = DecodeAce64(encZ, static_cast<uint64_t>(g_aceSlot.keyZ));

	Coordinate decoded{};
	std::memcpy(&decoded.x, &rawXy, 4);
	std::memcpy(&decoded.y, reinterpret_cast<const uint8_t *>(&rawXy) + 4, 4);
	std::memcpy(&decoded.z, &rawZ, 4);
	if (!IsValidEmuCoordinate(decoded))
		return false;

	out = decoded;
	return true;
}

bool EnsureInitialized(uint64_t component)
{
	// v20: 明文直读优先。component 可读就直接就绪，完全不进桥扫描。
	if (g_context.plainReady && IsPointer(component) && component == g_context.plainComponent)
		return true;
	if (IsPointer(component))
	{
		Coordinate plain{};
		if (ReadPlainPosition(component, plain))
		{
			g_context.plainReady = true;
			g_context.plainComponent = component;
			g_context.lastPlain = plain;
			g_context.lastPlainFrame = g_context.frame;
			std::printf("[plain] ready component=0x%llX (%.1f,%.1f,%.1f) 跳过桥扫描\n",
						static_cast<unsigned long long>(component),
						plain.x, plain.y, plain.z);
			return true;
		}
	}
	if (g_context.unicornReady && g_context.paramsReady)
		return true;
	// v23: 桥扫描是重活（96MB 扫段 + 1258 万 slot + 反汇编）。
	// 只允许后台 Probe 触发；渲染线程的 TryRead 走到这里直接返回 false，
	// 让本帧跳过这个 actor，而不是把渲染线程卡 0.5~1 秒。
	if (!g_context.heavyScanAllowed)
		return false;
	if (!IsPointer(g_context.libUE4))
	{
		std::printf("[bridge] init FAIL: libUE4 invalid 0x%llX\n",
					static_cast<unsigned long long>(g_context.libUE4));
		emu::SetLastError("外部模拟：libUE4 无效 0x%llX",
						  static_cast<unsigned long long>(g_context.libUE4));
		return false;
	}
	if (component != 0 && !IsPointer(component))
	{
		std::printf("[bridge] init FAIL: component invalid 0x%llX\n",
					static_cast<unsigned long long>(component));
		emu::SetLastError("外部模拟：组件指针无效 0x%llX",
						  static_cast<unsigned long long>(component));
		return false;
	}

	const uint64_t libUE4 = g_context.libUE4;
	const uint64_t frame = g_context.frame;

	if (component != 0 && InitAceSlotDecoder(component))
	{
		g_context.paramsReady = true;
		g_context.unicornReady = true;
		return true;
	}

	// v27: 先走 pipeline 锚点（1 次反查，成本可忽略）。
	// auxFn 落在模块内就直接用它反查桥对象；成功即返回，失败才落回全段扫描。
	{
		coord_dec::BridgeCandidate anchored;
		if (PipelineAnchoredProbe(libUE4, component, anchored))
		{
			g_context.bridgeSlot = anchored.slot;
			g_context.bridgeObject = anchored.object;
			std::printf("[bridge] accepted via pipeline anchor slot=0x%llX object=0x%llX "
						"ctx=0x%llX entry=0x%llX off=+0x%X\n",
						static_cast<unsigned long long>(anchored.slot),
						static_cast<unsigned long long>(anchored.object),
						static_cast<unsigned long long>(anchored.ctx),
						static_cast<unsigned long long>(anchored.entry),
						anchored.entryOffset);
			std::printf("[bridge] init OK: keyOff=0x%llX ringOff=0x%llX indexOff=%lld poolOff=0x%X v87=%d\n",
						static_cast<unsigned long long>(g_context.keyOffset),
						static_cast<unsigned long long>(g_findDec.get_ring_offset()),
						static_cast<long long>(g_findDec.index_offset),
						g_findDec.pool_ptr_offset,
						g_findDec.v87_supported ? 1 : 0);
			return true;
		}
		g_context.libUE4 = libUE4;
		g_context.frame = frame;
	}

	std::string detail;
	const auto candidates = LocateCandidates(libUE4, detail);
	std::printf("[bridge] locate: %s\n", detail.c_str());
	if (candidates.empty())
	{
		std::printf("[bridge] init FAIL: no bridge candidate\n");
		AppendEvidenceLine("[stage] locate_candidates empty libUE4=0x%llX component=0x%llX %s",
						   static_cast<unsigned long long>(libUE4),
						   static_cast<unsigned long long>(component),
						   detail.c_str());
		emu::SetLastError("外部模拟：未扫到有效桥候选");
		return false;
	}

	for (const auto &candidate : candidates)
	{
		std::printf("[bridge] try slot=0x%llX object=0x%llX ctx=0x%llX entry=0x%llX score=%d\n",
					static_cast<unsigned long long>(candidate.slot),
					static_cast<unsigned long long>(candidate.object),
					static_cast<unsigned long long>(candidate.ctx),
					static_cast<unsigned long long>(candidate.entry),
					candidate.score);
		if (!TryInitFromBridge(candidate.ctx, candidate.entry, component))
		{
			CloseDecryptLocked();
			g_context.libUE4 = libUE4;
			g_context.frame = frame;
			continue;
		}
		g_context.bridgeSlot = candidate.slot;
		g_context.bridgeObject = candidate.object;
		std::printf("[bridge] accepted slot=0x%llX object=0x%llX entry=0x%llX\n",
					static_cast<unsigned long long>(candidate.slot),
					static_cast<unsigned long long>(candidate.object),
					static_cast<unsigned long long>(candidate.entry));
		std::printf("[bridge] init OK: keyOff=0x%llX ringOff=0x%llX indexOff=%lld poolOff=0x%X v87=%d\n",
					static_cast<unsigned long long>(g_context.keyOffset),
					static_cast<unsigned long long>(g_findDec.get_ring_offset()),
					static_cast<long long>(g_findDec.index_offset),
					g_findDec.pool_ptr_offset,
					g_findDec.v87_supported ? 1 : 0);
		return true;
	}
	std::printf("[bridge] init FAIL: all %zu candidates rejected\n", candidates.size());
	return false;
}

void RefreshPoolPointer()
{
	if (!g_context.paramsReady || g_context.decryptV87 == 0 || g_findDec.pool_ptr_offset == 0)
		return;

	uint64_t poolPointer = 0;
	if (!ReadMemory(g_context.decryptV87 + g_findDec.pool_ptr_offset, &poolPointer, sizeof(poolPointer)) || poolPointer == 0)
		return;
	if (g_context.lastPoolPtr != 0 && g_context.lastPoolPtr != poolPointer)
		g_slots.clear();
	g_context.lastPoolPtr = poolPointer;
}
} // namespace

extern "C" int qh_dec_read_mem(uint64_t address, void *buffer, unsigned long size)
{
	return ReadMemory(address, buffer, static_cast<size_t>(size)) ? 0 : -1;
}

namespace CoordDecrypt
{
void Tick(bool enabled, uint64_t libUE4)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	if (!enabled)
	{
		if (g_context.enabled || g_context.unicornReady)
			CloseDecryptLocked();
		return;
	}

	if (g_context.libUE4 != 0 && g_context.libUE4 != libUE4)
		CloseDecryptLocked();
	g_context.enabled = true;
	g_context.libUE4 = libUE4;
	++g_context.frame;
}

bool TryRead(uint64_t component, Coordinate &out)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	if (!g_context.enabled || !IsPointer(component))
		return false;
	const uint64_t nowMs = MonoMs();
	auto recordFailure = [&](bool outOfRange) {
		if (!g_context.plainReady && !g_context.paramsReady)
			return;
		if (g_failedComponents.size() >= kFailedComponentMapLimit &&
			g_failedComponents.find(component) == g_failedComponents.end())
		{
			g_failedComponents.clear();
		}
		g_failedComponents[component] = {nowMs, outOfRange};
	};
	if ((g_context.plainReady || g_context.paramsReady))
	{
		auto failIt = g_failedComponents.find(component);
		if (failIt != g_failedComponents.end() &&
			nowMs - failIt->second.lastFailMs < kFailedComponentCooldownMs)
		{
			return false;
		}
	}
	// v23: 同帧同 component 的明文读结果直接复用。50 个 actor 每帧各读 2 次
	// pread64 在 1 FPS 时是 100 次/秒，叠上桥扫描就是压死渲染线程的最后一根。
	if (g_context.cacheValid &&
		g_context.cacheComponent == component &&
		g_context.cacheFrame == g_context.frame &&
		nowMs - g_context.cacheMs < 8)
	{
		out = g_context.cacheCoord;
		return true;
	}
	// v20: 明文快路径。v17/v18/v19 三轮里桥路径 0 命中（新版 libUE4 没有
	// 「+0xA0 存解密入口」的桥对象），而 component 的 +0x220/+0x148 本来就是
	// 明文世界坐标。先直读，读不到才退回仿真。
	bool plainOutOfRange = false;
	if (ReadPlainPositionTracked(component, out, g_context.frame, &plainOutOfRange))
	{
		g_failedComponents.erase(component);
		g_context.plainReady = true;
		g_context.cacheComponent = component;
		g_context.cacheFrame = g_context.frame;
		g_context.cacheMs = nowMs;
		g_context.cacheCoord = out;
		g_context.cacheValid = true;
		return true;
	}
	g_context.cacheValid = false;
	if (!g_context.paramsReady && !EnsureInitialized(component))
	{
		recordFailure(plainOutOfRange);
		return false;
	}

	if (g_aceSlot.ready)
	{
		if (AceSlotDecode(component, out))
		{
			g_failedComponents.erase(component);
			g_context.cacheComponent = component;
			g_context.cacheFrame = g_context.frame;
			g_context.cacheMs = nowMs;
			g_context.cacheCoord = out;
			g_context.cacheValid = true;
			return true;
		}
		recordFailure(plainOutOfRange);
		return false;
	}

	RefreshPoolPointer();
	DecryptSlot *slot = nullptr;
	auto it = g_slots.find(component);
	const bool stale = it != g_slots.end() && g_context.frame - it->second.stamp >= kRefreshFrames;
	if (it == g_slots.end() || it->second.ring == 0 || stale)
	{
		uint64_t ring = 0;
		if (coord_dec::execute_hash_binary_search(g_context.decryptCtx,
										component + g_context.keyOffset,
											static_cast<uint32_t>(g_context.frame),
											ring,
											g_context.tls) == 0 && IsPointer(Untag(ring)))
		{
			DecryptSlot &newSlot = g_slots[component];
			newSlot.ring = Untag(ring);
			newSlot.stamp = g_context.frame;
			slot = &newSlot;
		}
		else if (it != g_slots.end() && it->second.ring != 0)
		{
			slot = &it->second;
		}
		else
		{
			recordFailure(plainOutOfRange);
			return false;
		}
	}
	else
	{
		slot = &it->second;
	}

	const uint64_t indexAddress = slot->ring + g_findDec.index_offset;
	uint64_t index = 0;
	uint64_t indexAfter = 0;
	Coordinate decoded{};
	bool stable = false;
	for (int attempt = 0; attempt < 2; ++attempt)
	{
		if (!ReadMemory(indexAddress, &index, sizeof(index)))
			break;
		const uint64_t poolSlot = g_findDec.decode_ring_slot(index);
		const uint64_t coordinateAddress = slot->ring + g_findDec.get_ring_offset() +
										   kPoolHeadSkip + kEntryStride * poolSlot;
		if (!ReadMemory(coordinateAddress, &decoded, sizeof(decoded)) ||
			!ReadMemory(indexAddress, &indexAfter, sizeof(indexAfter)))
			break;
		if (index == indexAfter)
		{
			stable = true;
			break;
		}
	}

	if (!stable || !IsValidEmuCoordinate(decoded))
	{
		const bool decodedOutOfRange =
			stable && IsFiniteCoordinate(decoded) && !IsValidEmuCoordinate(decoded);
		recordFailure(plainOutOfRange || decodedOutOfRange);
		return false;
	}

	// v19 闭环自证：解密结果必须和 component 里的明文世界坐标对得上。
	// 对不上说明这条链路（桥对象/key offset/ring/index 表达式）是假的，
	// 以前会直接把假坐标返回给 ESP，画出一堆乱飘的框。
	Coordinate plain{};
	if (ReadPlainPosition(component, plain))
	{
		if (!PositionMatches(decoded, plain))
		{
			++g_selfCheckFails;
			if (g_selfCheckRef != component ||
				g_selfCheckFails == 1 ||
				(g_selfCheckFails % 32) == 0)
			{
				g_selfCheckRef = component;
				std::printf("[bridge] selfcheck MISMATCH #%u component=0x%llX "
							"decoded=(%.1f,%.1f,%.1f) plain=(%.1f,%.1f,%.1f)\n",
							g_selfCheckFails,
							static_cast<unsigned long long>(component),
							decoded.x, decoded.y, decoded.z,
							plain.x, plain.y, plain.z);
			}
			if (g_selfCheckFails >= kSelfCheckFailLimit)
			{
				// 连续失败到阈值：判定当前桥/参数全错，丢弃缓存等下一轮重扫。
				std::printf("[bridge] selfcheck 连续 %u 次不匹配，判定当前链路无效，重置\n",
							g_selfCheckFails);
				g_selfCheckFails = 0;
				g_selfCheckRef = 0;
				g_slots.clear();
				CloseDecryptLocked();
			}
			recordFailure(plainOutOfRange);
			return false;
		}
		g_selfCheckFails = 0;
	}

	g_failedComponents.erase(component);
	out = decoded;
	return true;
}

bool IsComponentOutOfRange(uint64_t component)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	auto it = g_failedComponents.find(component);
	return it != g_failedComponents.end() && it->second.outOfRange;
}

bool GetActor(uint64_t libUE4, uint64_t component, Coordinate &out)
{
	Tick(true, libUE4);
	return TryRead(component, out);
}

ShellcodeDumpResult DumpShellcode(uint64_t libUE4)
{
	ShellcodeDumpResult result{};
	if (!IsPointer(libUE4))
	{
		result.message = "DumpShellcode失败: libUE4未就绪，请先开启辅助";
		return result;
	}

	uint64_t bridgeAddress = 0;
	uint64_t rawBridge = 0;
	uint64_t shellcodeBridge = 0;
	uint64_t rawContext = 0;
	uint64_t rawEntry = 0;
	uint64_t entry = 0;
	if (kDecryptJumpout != 0)
	{
		bridgeAddress = libUE4 + kDecryptJumpout + 12;
		if (!ReadMemory(bridgeAddress, &rawBridge, sizeof(rawBridge)))
		{
			result.message = "DumpShellcode失败: 无法读取跳板字段";
			return result;
		}
		shellcodeBridge = Untag(rawBridge);
		if (!IsPointer(shellcodeBridge) ||
			!ReadMemory(shellcodeBridge - 8, &rawContext, sizeof(rawContext)) ||
			!ReadMemory(shellcodeBridge + 0xA0, &rawEntry, sizeof(rawEntry)))
		{
			result.message = "DumpShellcode失败: 跳板无效或上下文/入口读取失败";
			return result;
		}
		entry = Untag(rawEntry);
	}
	else
	{
		entry = g_context.decryptEntry;
		rawEntry = entry;
		rawContext = g_context.decryptCtx;
		shellcodeBridge = g_context.bridgeObject;
		bridgeAddress = g_context.bridgeSlot;
	}
	if (!IsPointer(entry))
	{
		result.message = "DumpShellcode失败: 解密入口指针无效";
		return result;
	}

	const auto regions = CoordDriverBridge::GetScanRegions();
	uint64_t regionBase = 0;
	uint64_t regionEnd = 0;
	for (const auto &region : regions)
	{
		if (entry >= region.first && entry < region.second)
		{
			regionBase = region.first;
			regionEnd = region.second;
			break;
		}
	}
	if (regionBase == 0 || regionEnd <= regionBase)
	{
		result.message = "DumpShellcode失败: 扫描区中找不到入口所属内存区";
		return result;
	}

	if (regionEnd - regionBase > kMaxShellcodeDumpSize)
	{
		// New build: entry may live inside a 300MB+ .text. Dump a window.
		constexpr uint64_t kDumpBack = 8ULL * 1024 * 1024;
		constexpr uint64_t kDumpForward = 8ULL * 1024 * 1024;
		regionBase = entry > kDumpBack ? (entry - kDumpBack) & ~0xFFFULL : regionBase;
		regionEnd = (entry + kDumpForward + 0xFFF) & ~0xFFFULL;
	}
	const uint64_t regionSize = regionEnd - regionBase;

	std::vector<uint8_t> shellcode(
		static_cast<size_t>(regionSize),
		0);
	std::vector<DumpPageStatus> pages;
	pages.reserve(
		static_cast<size_t>(
			(regionSize + kDumpPageSize - 1) /
			kDumpPageSize));
	for (uint64_t offset = 0; offset < regionSize; offset += kDumpPageSize)
	{
		const size_t pageSize =
			static_cast<size_t>(
				std::min<uint64_t>(
					kDumpPageSize,
					regionSize - offset));
		const bool pageRead = ReadMemory(
			regionBase + offset,
			shellcode.data() + offset,
			pageSize);
		pages.push_back({regionBase + offset, pageSize, pageRead});
		if (pageRead)
			++result.pagesRead;
		else
			++result.pagesFailed;
	}

	std::string error;
	const std::string rootDirectory = "/sdcard/shellcode";
	if (!EnsureDirectory(rootDirectory, error))
	{
		result.message = "DumpShellcode失败: " + error;
		return result;
	}
	result.directory = rootDirectory + "/" + MakeDumpTimestamp();
	if (!EnsureDirectory(result.directory, error))
	{
		result.message = "DumpShellcode失败: " + error;
		return result;
	}

	result.binaryPath = result.directory + "/shellcode.bin";
	result.textPath = result.directory + "/shellcode.txt";
	std::ofstream binaryFile(
		result.binaryPath,
		std::ios::binary | std::ios::trunc);
	if (!binaryFile.is_open())
	{
		result.message = "DumpShellcode失败: 无法创建shellcode.bin";
		return result;
	}
	binaryFile.write(
		reinterpret_cast<const char *>(shellcode.data()),
		static_cast<std::streamsize>(shellcode.size()));
	binaryFile.close();
	if (!binaryFile)
	{
		result.message = "DumpShellcode失败: shellcode.bin写入不完整";
		return result;
	}

	std::ofstream textFile(result.textPath, std::ios::trunc);
	if (!textFile.is_open())
	{
		result.message = "DumpShellcode失败: 无法创建shellcode.txt";
		return result;
	}

	textFile << "================ Shellcode Dump Report ================\n";
	textFile << "Directory            : " << result.directory << '\n';
	textFile << "Binary file          : " << result.binaryPath << '\n';
	textFile << "libUE4               : 0x" << std::hex << std::uppercase << libUE4 << '\n';
	textFile << "Jump offset          : 0x" << kDecryptJumpout << '\n';
	textFile << "Bridge field         : 0x" << bridgeAddress << '\n';
	textFile << "Bridge raw           : 0x" << rawBridge << '\n';
	textFile << "Bridge untagged      : 0x" << shellcodeBridge << '\n';
	textFile << "Context field        : 0x" << shellcodeBridge - 8 << '\n';
	textFile << "Context raw          : 0x" << rawContext << '\n';
	textFile << "Context untagged     : 0x" << Untag(rawContext) << '\n';
	textFile << "Entry field          : 0x" << shellcodeBridge + 0xA0 << '\n';
	textFile << "Entry raw            : 0x" << rawEntry << '\n';
	textFile << "Entry untagged       : 0x" << entry << '\n';
	textFile << "Region base          : 0x" << regionBase << '\n';
	textFile << "Region end           : 0x" << regionEnd << '\n';
	textFile << "Region size          : 0x" << regionSize << " (" << std::dec << regionSize << " bytes)\n";
	textFile << "Entry region offset  : 0x" << std::hex << entry - regionBase << '\n';
	textFile << "FNV-1a 64            : 0x" << Fnv1a64(shellcode) << '\n';
	textFile << "Pages read           : " << std::dec << result.pagesRead << '\n';
	textFile << "Pages failed         : " << result.pagesFailed << '\n';
	textFile << "Failed page fill     : 00\n";

	textFile << "\n================ All Scan Regions ================\n";
	for (size_t index = 0; index < regions.size(); ++index)
	{
		const auto &region = regions[index];
		textFile << '[' << std::dec << index << "] 0x"
				 << std::hex << region.first << " - 0x" << region.second
				 << " size=0x" << region.second - region.first;
		if (entry >= region.first && entry < region.second)
			textFile << "  <ENTRY>";
		textFile << '\n';
	}

	textFile << "\n================ Page Read Map ================\n";
	for (size_t index = 0; index < pages.size(); ++index)
	{
		const DumpPageStatus &page = pages[index];
		textFile << '[' << std::dec << index << "] 0x"
				 << std::hex << page.address
				 << " size=0x" << page.size
				 << " status=" << (page.read ? "OK" : "FAILED_ZERO_FILLED")
				 << '\n';
	}

	textFile << "\n================ Full Hex + ASCII Dump ================\n";
	WriteHexDump(textFile, regionBase, shellcode);
	textFile.close();
	if (!textFile)
	{
		result.message = "DumpShellcode失败: shellcode.txt写入不完整";
		return result;
	}

	result.saved = true;
	result.complete = result.pagesFailed == 0;
	result.base = regionBase;
	result.entry = entry;
	result.size = shellcode.size();
	std::ostringstream message;
	message << "DumpShellcode保存成功: " << result.directory
			<< "，0x" << std::hex << std::uppercase << result.size
			<< "字节";
	if (!result.complete)
		message << "，失败页" << std::dec << result.pagesFailed << "个(已填0)";
	result.message = message.str();
	std::printf(
		"[ShellcodeDump] %s\n",
		result.message.c_str());
	return result;
}

bool Probe(uint64_t libUE4, uint64_t component)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	if (!IsPointer(libUE4))
		return false;
	if (g_context.libUE4 != 0 && g_context.libUE4 != libUE4)
		CloseDecryptLocked();
	g_context.enabled = true;
	g_context.libUE4 = libUE4;
	++g_context.frame;
	// v23: Probe 是后台线程的入口，只有这里放开桥扫描。
	g_context.heavyScanAllowed = true;
	g_context.cacheValid = false;
	// v20: 明文可读就算 Probe 成功，不再跑 100MB 扫段 + 反汇编。
	if (IsPointer(component))
	{
		Coordinate plain{};
		if (ReadPlainPosition(component, plain))
		{
			g_context.plainReady = true;
			g_context.plainComponent = component;
			g_context.lastPlain = plain;
			g_context.lastPlainFrame = g_context.frame;
			// v23: 明文命中也要收回扫描权限，否则后续 TryRead 里
			// EnsureInitialized 仍会走桥扫描。
			g_context.heavyScanAllowed = false;
			return true;
		}
	}
	const bool ready = EnsureInitialized(component);
	// 扫描结束立刻收回权限：即使 EnsureInitialized 内部重置了上下文，也要保持 enabled=true，
	// 避免把后续其它明文组件的 TryRead 一并关掉。
	g_context.enabled = true;
	g_context.libUE4 = libUE4;
	g_context.heavyScanAllowed = false;
	return ready;
}

// v24: 只读探针。不依赖 Unicorn / 桥链路，任何时候都能调。
bool ReadEncInfo(uint64_t component, EncInfo &info)
{
	info = {};
	if (!IsPointer(component))
		return false;
	for (const PlainSite &site : kPlainSites)
	{
		EncInfo probe{};
		probe.sourceOffset = site.posOffset;
		if (!ReadMemory(component + site.handlerOffset, &probe.index,
						sizeof(probe.index)))
			continue;
		probe.readOk = true;
		if (!ReadMemory(component + site.handlerOffset + 2, &probe.bEncrypted,
						sizeof(probe.bEncrypted)))
			probe.bEncrypted = 0;
		if (!ReadMemory(component + site.handlerOffset + 3, &probe.flags,
						sizeof(probe.flags)))
			probe.flags = 0;
		// v25: 只接受合法的 FEncHandler（bEnc ∈ {0,1}；Index==0xFFFF 时 bEnc 必须为 0）。
		// 该 site 读到垃圾就继续试下一个 site；全部不合法则返回 false（组件按无效处理、等重捕）。
		if (!IsPlausibleEncHandler(probe.index, probe.bEncrypted))
			continue;
		info = probe;
		return true;
	}
	return false;
}

// v24: 读运行时解密管线全局槽。
// libUE4 + 0x200beb68 = MODE，+0x200beb60 = 解密函数指针，
// +0x200bebb8 = 另一个注册原语。
// 这三个才是 DecVector(0x11cecb20) 真正依赖的东西。
bool ReadPipelineInfo(uint64_t libUE4, PipelineInfo &info)
{
	info = {};
	if (!IsPointer(libUE4))
		return false;
	if (!ReadMemory(libUE4 + 0x200beb68, &info.mode, sizeof(info.mode)))
		return false;
	if (!ReadMemory(libUE4 + 0x200beb60, &info.decryptFn, sizeof(info.decryptFn)))
		info.decryptFn = 0;
	if (!ReadMemory(libUE4 + 0x200bebb8, &info.auxFn, sizeof(info.auxFn)))
		info.auxFn = 0;
	info.readOk = true;
	return true;
}

bool GetDebugInfo(DebugInfo &info)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	info = {};
	info.libUE4 = g_context.libUE4;
	info.bridgeSlot = g_context.bridgeSlot;
	info.bridgeObject = g_context.bridgeObject;
	info.ctx = g_context.decryptCtx;
	info.entry = g_context.decryptEntry;
	info.v87 = g_context.decryptV87;
	info.keyOffset = g_context.keyOffset;
	info.ringOffset = g_findDec.get_ring_offset();
	info.indexOffset = g_findDec.index_offset;
	info.poolPtrOffset = g_findDec.pool_ptr_offset;
	info.v87Supported = g_findDec.v87_supported;
	info.unicornReady = g_context.unicornReady;
	info.paramsReady = g_context.paramsReady;
	// v20: 0=未就绪 / 1=明文直读 / 2=桥仿真
	info.mode = g_context.plainReady ? 1 : (g_context.unicornReady ? 2 : 0);
	return g_context.plainReady || g_context.unicornReady;
}

void Reset()
{
	std::lock_guard<std::mutex> lock(g_mutex);
	CloseDecryptLocked();
	g_evidenceCandidates = 0;
	g_componentDumped = false;
	g_dumpedComponents.clear();
	g_dumpedEvidenceEntries.clear();
}
} // namespace CoordDecrypt
