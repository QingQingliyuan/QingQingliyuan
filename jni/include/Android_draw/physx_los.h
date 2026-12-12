#pragma once

// 设为 1 可重新开启 NBG-PhysX / NBG_PHYSX 调试日志。
#ifndef PHYSX_LOS_ENABLE_LOGGING
#define PHYSX_LOS_ENABLE_LOGGING 0
#endif

#include <cstddef>
#include <cstdint>
#include <vector>

namespace PhysXLos {

using ReadMemFn = bool (*)(uintptr_t address, void *buffer, size_t size, void *user);

struct Stats {
    bool started = false;
    bool enabled = false;
    bool ready = false;
    uintptr_t scene = 0;
    uint32_t actorCount = 0;
    uint32_t staticActorCount = 0;
    uint32_t dynamicActorCount = 0;
    uint32_t shapeCount = 0;
    uint32_t geometryCount = 0;
    uint64_t triangleCount = 0;
    uint32_t dynamicShapeCount = 0;
    uint32_t dynamicGeometryCount = 0;
    uint64_t dynamicTriangleCount = 0;
    uint32_t rebuildCount = 0;
    uint32_t dynamicRebuildCount = 0;
    uint32_t failedBuildCount = 0;
    uint32_t buildStage = 0;
    uint32_t processedActorCount = 0;
    uint64_t queryCount = 0;
    uint64_t blockedCount = 0;
    uint64_t lastBuildMs = 0;
};

struct DebugTriangle {
    float xyz[9] = {};
};

struct DebugHit {
    bool hit = false;
    float distance = 0.0f;
    float point[3] = {};
    uint32_t geometryId = 0;
    uint32_t primitiveId = 0;
    int32_t geometryType = -1;
    uint32_t totalTriangles = 0;
    std::vector<DebugTriangle> triangles;
};

// moduleBase 是 libUE4.so 的 ELF load bias；目标内存只通过 readFn 读取。
bool Start(uintptr_t moduleBase, ReadMemFn readFn, void *user);
void Stop();
void SetEnabled(bool enabled);
bool IsReady();
void UpdateObserverPosition(float x, float y, float z);
void RequestRefresh();

// 检测有限线段 [from, to]。后端未就绪时 fail-open，返回可见。
bool IsVisible(float fromX, float fromY, float fromZ,
               float toX, float toY, float toZ);

bool GetFirstRayHit(float originX, float originY, float originZ,
                    float directionX, float directionY, float directionZ,
                    float maxDistance, float &hitDistance,
                    float &hitX, float &hitY, float &hitZ);

// 返回准星命中的碰撞模型附近最多 96 个三角形的复用快照。
bool GetCrosshairHit(float originX, float originY, float originZ,
                     float directionX, float directionY, float directionZ,
                     float maxDistance, DebugHit &out);

Stats GetStats();

} // namespace PhysXLos
