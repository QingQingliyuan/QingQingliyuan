#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace qingqingliyuan
{
struct WorldSlot
{
	uintptr_t slot = 0;      // 全局槽绝对地址（libUE4 内）
	uintptr_t world = 0;     // 槽里存的 UWorld*
	uintptr_t level = 0;     // PersistentLevel
	uint32_t levelOffset = 0;  // UWorld::PersistentLevel 命中的偏移
	uint32_t ownerOffset = 0;  // ULevel::OwningWorld 命中的偏移
	int score = 0;
};

// 在 libUE4 的 RW 映射里扫一个全局槽：值是堆指针、对象首 qword 是模块内
// vtable、且 PersistentLevel -> OwningWorld 回指自身。阻塞，放工作线程跑。
// 返回命中的槽数量（最多 maxHits，按分数排序），detail 里带过程统计。
int FindGWorldSlots(pid_t pid,
					uintptr_t libUE4,
					WorldSlot *hits,
					int maxHits,
					uintptr_t *moduleEnd,
					char *detail,
					size_t detailSize,
					const std::atomic<uintptr_t> *abortWhenNonZero = nullptr);

// 校验一个 UWorld*：PersistentLevel(+0xF8) 可读，且 Level::OwningWorld(+0xA8)
// 回指自身。detail 里写失败原因或命中信息。
// libUE4/moduleEnd 非 0 时额外校验 world vtable 落在模块内。
bool ValidateWorld(pid_t pid,
				   uintptr_t world,
				   uintptr_t libUE4,
				   uintptr_t moduleEnd,
				   char *detail,
				   size_t detailSize);

// 用本赛季 FUObjectArray 枚举全部 UObject，按 World+0xF8 -> Level -> +0xA8
// 回指 找到 UWorld 实例。uobjectArrayOffset 为模块内偏移（本赛季 0x2011eb58）。
// 返回 UWorld*，0 表示没找到；detail 里带元素数/扫描量/命中详情。
uintptr_t FindWorldViaObjects(pid_t pid,
							  uintptr_t libUE4,
							  uintptr_t moduleEnd,
							  uintptr_t uobjectArrayOffset,
							  char *detail,
							  size_t detailSize);

// 读 FNamePool Blocks[0] 校验 GNames 偏移是否有效，detail 写结果。
bool ValidateGNames(pid_t pid,
					uintptr_t gnamesAddress,
					char *detail,
					size_t detailSize);

// v13：World 反查。枚举 FUObjectArray，把 UObject::OuterPrivate(0x10) 当 ULevel，
// 经 ULevel::OwningWorld(0xA8) 拿回 UWorld，并要求 UWorld::PersistentLevel(0xF8)
// 回指该 level、Actor 链非空。isCandidate 只用于优先命中（类名可为空）。
uintptr_t FindWorldViaActorOuter(pid_t pid,
								 uintptr_t libUE4,
								 uintptr_t moduleEnd,
								 uintptr_t uobjectArrayOffset,
								 bool (*isCandidate)(uintptr_t object, void *ctx),
								 void *ctx,
								 char *detail,
								 size_t detailSize);
}
