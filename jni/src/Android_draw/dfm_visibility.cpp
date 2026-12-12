#include "dfm_visibility.h"

#include "draw.h"
#include "physx_los.h"
#include "driver/driver.h"

#include <memory>
#include <mutex>

namespace dfm::visibility
{
namespace
{
std::mutex g_lifecycleMutex;
std::unique_ptr<paradise_driver> g_modelReader;
pid_t g_modelPid = 0;
std::uintptr_t g_modelBase = 0;
bool g_requested = false;
bool g_modelStarted = false;

bool ModelRead(
    std::uintptr_t address,
    void *buffer,
    std::size_t size,
    void *)
{
    if (g_modelReader && g_modelPid > 0)
    {
        return g_modelReader->read_process(
            g_modelPid,
            address,
            buffer,
            size);
    }
    return driver != nullptr &&
           game_pid > 0 &&
           driver->read_process(
               game_pid,
               address,
               buffer,
               size);
}

void StopModelLocked()
{
    PhysXLos::Stop();
    g_modelReader.reset();
    g_modelPid = 0;
    g_modelBase = 0;
    g_modelStarted = false;
}
} // namespace

void BeginFrame(bool enabled)
{
    g_requested = enabled;
    if (!enabled)
    {
        PhysXLos::SetEnabled(false);
        return;
    }

    if (game_pid <= 0 || libUE4 == 0 || driver == nullptr)
    {
        PhysXLos::SetEnabled(false);
        return;
    }

    // 稳态帧不进入生命周期互斥锁，也不读取统计互斥锁。
    if (g_modelStarted &&
        g_modelPid == game_pid &&
        g_modelBase == libUE4)
    {
        PhysXLos::SetEnabled(true);
        return;
    }

    std::lock_guard<std::mutex> lock(g_lifecycleMutex);
    if (g_modelStarted &&
        g_modelPid == game_pid &&
        g_modelBase == libUE4)
    {
        PhysXLos::SetEnabled(true);
        return;
    }

    if (g_modelStarted)
        StopModelLocked();

    // 与参考工程一致，模型构建线程使用独立驱动 fd，避免和逐帧 ESP、
    // 回调固定使用当前游戏 PID。
    g_modelReader = std::make_unique<paradise_driver>();
    g_modelReader->initialize(game_pid);
    g_modelPid = game_pid;
    g_modelBase = libUE4;

    if (!PhysXLos::Start(libUE4, ModelRead, nullptr))
    {
        StopModelLocked();
        return;
    }
    g_modelStarted = true;
    PhysXLos::SetEnabled(true);
}

bool Check(
    std::uintptr_t,
    std::uintptr_t,
    paradise_driver *)
{
    return true;
}

bool CheckPoint(
    float fromX,
    float fromY,
    float fromZ,
    float toX,
    float toY,
    float toZ)
{
    if (!g_requested)
        return true;
    return PhysXLos::IsVisible(
        fromX,
        fromY,
        fromZ,
        toX,
        toY,
        toZ);
}

void UpdateObserverPosition(float x, float y, float z)
{
    if (g_requested)
        PhysXLos::UpdateObserverPosition(x, y, z);
}

void EndFrame()
{
}

void Reset()
{
    std::lock_guard<std::mutex> lock(g_lifecycleMutex);
    g_requested = false;
    StopModelLocked();
}

} // namespace dfm::visibility
