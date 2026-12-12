#pragma once

#include <cstdint>

class paradise_driver;

namespace dfm::visibility
{
// BeginFrame/EndFrame delimit one ESP frame so trackers for actors that are no
// longer present can be discarded without building a second actor set.
void BeginFrame(bool enabled);
bool Check(std::uintptr_t actor,
           std::uintptr_t mesh,
           paradise_driver *memory);
bool CheckPoint(float fromX,
                float fromY,
                float fromZ,
                float toX,
                float toY,
                float toZ);
void UpdateObserverPosition(float x, float y, float z);
void EndFrame();
void Reset();
} // namespace dfm::visibility
