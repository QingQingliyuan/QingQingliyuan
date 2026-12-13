#include "decrypt/babao_coordinate_decoder.h"

#include <cmath>

namespace qingqingliyuan::babao
{
std::uint64_t ClearPointerTag(std::uint64_t rawComponent) noexcept
{
    return rawComponent & kPointerTagMask;
}

bool IsValidComponent(std::uint64_t component) noexcept
{
    return component >= kMinimumComponent &&
           component <= kMaximumComponent &&
           (component & UINT64_C(7)) == 0;
}

bool IsValidCoordinate(const Vector3 &position) noexcept
{
    if (!std::isfinite(position.x) ||
        !std::isfinite(position.y) ||
        !std::isfinite(position.z))
    {
        return false;
    }

    const float absoluteX = std::fabs(position.x);
    const float absoluteY = std::fabs(position.y);
    if (absoluteX <= 1.0f && absoluteY <= 1.0f)
        return false;

    if (std::fabs(position.x - 100.0f) < 2.0f &&
        std::fabs(position.y - 100.0f) < 2.0f)
    {
        return false;
    }

    if (absoluteX > kMaximumCoordinate ||
        absoluteY > kMaximumCoordinate ||
        std::fabs(position.z) > kMaximumCoordinate)
    {
        return false;
    }
    return true;
}
} // namespace qingqingliyuan::babao