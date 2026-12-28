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

    struct Stats
    {
        int totalLootActors = 0;
        int drawnLoot = 0;
        int containers = 0;
        int materials = 0;
        int keycards = 0;
        int doors = 0;
        int computers = 0;
        int deadBoxes = 0;
    };

    struct RadarLootItem
    {
        float x = 0.0f;
        float y = 0.0f;
        float z = 0.0f;
        float distance = 0.0f;
        std::uint32_t color = kDefaultItemColor;
        char text[96] = {};
    };

    const char *FindItemName(std::uint64_t id);
    Stats GetStats();
    std::size_t CopyRadarLoot(RadarLootItem *out, std::size_t maxCount);
    void Draw(ImDrawList *draw);
}
