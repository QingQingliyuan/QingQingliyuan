#pragma once

#include <array>
#include <cstdint>

struct ImDrawList;

namespace DFMLootEsp
{
    inline constexpr std::uint32_t kDefaultItemColor = 0xFFB4B4B4;
    inline constexpr std::array<std::uint32_t, 6> kItemTierColors = {
        0xFFFFFFFF,
        0xFF60FF40,
        0xFFFFA040,
        0xFFFF60C0,
        0xFF40D0FF,
        0xFF6060FF};

    constexpr std::uint32_t ItemTierColor(std::uint32_t tier)
    {
        return tier >= 1 && tier <= kItemTierColors.size()
                   ? kItemTierColors[tier - 1]
                   : kDefaultItemColor;
    }

    const char *FindItemName(std::uint64_t id);
    void Draw(ImDrawList *draw);
}
