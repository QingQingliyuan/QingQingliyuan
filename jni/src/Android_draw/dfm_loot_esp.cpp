#include "dfm_loot_esp.h"

#include "Offsets.h"
#include "UEhelper.h"
#include "config.h"
#include "dfm_esp_runtime.h"
#include "draw.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace
{
    constexpr float kContainerCategory = 10.0f;
    constexpr float kComputerCategory = 30.0f;
    constexpr float kListHorizontalRange = 60.0f;
    constexpr int kComputerBoxId = 0x384;
    constexpr int kMaxListAdjustments = 32;
    constexpr std::size_t kMaxLootActorCount = 65536;

    constexpr ImU32 kInteractorColor = 0xFF00D7FF;
    constexpr ImU32 kBotBoxColor = 0xFFFFFFFF;
    constexpr ImU32 kPlayerBoxColor = 0xFF60FF60;

    struct ItemDefinition
    {
        uint64_t id;
        uint32_t tier;
        uint32_t price;
        const char *name;
    };

    constexpr ItemDefinition kItemDefinitions[] = {
#include "dfm_loot_items.inc"
    };

    using DFMEspRuntime::ActorRecord;
    using DFMEspRuntime::BigMapInfo;
    using DFMEspRuntime::DrawCenteredText;
    using DFMEspRuntime::DrawOutlinedText;
    using DFMEspRuntime::FrameContext;
    using DFMEspRuntime::GetBigMapInfo;
    using DFMEspRuntime::InsideBigMap;
    using DFMEspRuntime::InsideScreen;
    using DFMEspRuntime::IsPointer;
    using DFMEspRuntime::IsWorldVector;
    using DFMEspRuntime::Project;
    using DFMEspRuntime::ProjectBigMap;
    using DFMEspRuntime::ProjectedPoint;
    using DFMEspRuntime::ReadUtf16;
    using DFMEspRuntime::kBigMapTextSize;

    struct LootRecord
    {
        std::string text;
        Vector3 position;
        ProjectedPoint projected;
        ImU32 color = kInteractorColor;
    };

    std::unordered_map<uint64_t, const ItemDefinition *> g_itemDefinitions;
    std::mutex g_lootStatsMutex;
    DFMLootEsp::Stats g_lootStats{};
    std::vector<DFMLootEsp::RadarLootItem> g_radarLootCache;

    int ReadComputerPassword(
        uintptr_t actor,
        uint8_t mode)
    {
        if (mode != 1)
            return 0;

        uintptr_t data =
            driver->read<uintptr_t>(
                actor + Offset::InteractorHackPC::PasswordData);
        if (!IsPointer(data))
            return 0;

        std::string password = ReadUtf16(data, 32);
        if (password.empty())
            return 0;

        int value = 0;
        for (char character : password)
        {
            if (character < '0' || character > '9')
                return 0;
            value = value * 10 + character - '0';
        }
        return value;
    }

    bool ReadPosition(uintptr_t actor, Vector3 &position)
    {
        const uintptr_t root =
            driver->read<uintptr_t>(
                actor + Offset::Actor::RootComponent);
        return IsPointer(root) &&
               driver->read(
                   root + Offset::Component::Position,
                   &position,
                   sizeof(position)) &&
               IsWorldVector(position);
    }

    bool IsSpecialContainer(const std::string &className)
    {
        static constexpr std::array<const char *, 6> names = {
            "BP_Interactor_SingleItemContainer_Cabinet_C",
            "BP_Interactor_SingleItemContainer_Filecabinet_C",
            "BP_Interactor_SingleItemContainer_AgitationLorry_C",
            "BP_Interactor_SingleItemContainer_Toilet_C",
            "BP_Interactor_SingleItemContainer_WeaponBox_C",
            "BP_Interactor_SingleItemContainer_DeltaShells_C"};
        for (const char *name : names)
        {
            if (className.find(name) != std::string::npos)
                return true;
        }
        return false;
    }

    bool IsContainerOpened(
        uintptr_t actor,
        const std::string &className)
    {
        uintptr_t offset =
            IsSpecialContainer(className)
                ? Offset::InteractorContainer::SpecialOpened
                : Offset::OpenBox::bIsOpened;
        return driver->read<uint8_t>(actor + offset) == 1;
    }

    bool IsComputerOpened(
        uintptr_t actor,
        uint8_t mode)
    {
        uintptr_t offset =
            mode == 1
                ? Offset::InteractorHackPC::AlternateSuccess
                : Offset::InteractorHackPC::MorseCodeSuccess;
        return driver->read<uint8_t>(actor + offset) == 1;
    }

    void EnsureItemDefinitions()
    {
        if (!g_itemDefinitions.empty())
            return;

        constexpr size_t count =
            sizeof(kItemDefinitions) / sizeof(kItemDefinitions[0]);
        g_itemDefinitions.reserve(count);
        for (const ItemDefinition &item : kItemDefinitions)
            g_itemDefinitions.emplace(item.id, &item);
    }

    const ItemDefinition *FindItem(uint64_t id)
    {
        auto found = g_itemDefinitions.find(id);
        if (found == g_itemDefinitions.end())
            return nullptr;
        return found->second;
    }

    const ItemDefinition *ReadItemDefinition(uintptr_t actor)
    {
        int inventoryType =
            driver->read<int>(
                actor + Offset::PickupBase::InventoryType);
        if (inventoryType != 0)
        {
            std::string idText =
                DFMEspRuntime::NameByIndex(inventoryType);
            uint64_t id =
                std::strtoull(idText.c_str(), nullptr, 10);
            if (id != 0)
            {
                const ItemDefinition *item = FindItem(id);
                if (item)
                    return item;
            }
        }

        uint64_t itemId =
            driver->read<uint64_t>(
                actor + Offset::InventoryPickup::ItemIDCategory);
        uint64_t id =
            static_cast<uint32_t>(itemId) * UINT64_C(10000) +
            static_cast<uint32_t>(itemId >> 32);
        if (id == 0)
            return nullptr;
        return FindItem(id);
    }

    bool PreparePasswordDoor(
        uintptr_t actor,
        LootRecord &record)
    {
        int count =
            driver->read<int>(
                actor + Offset::InteractorCodedLock::PasswordCount);
        if (count < 1)
            return false;

        uintptr_t data =
            driver->read<uintptr_t>(
                actor + Offset::InteractorCodedLock::PwdStrData);
        if (!IsPointer(data))
            return false;

        if (config.hide_opened_container &&
            driver->read<int>(
                actor +
                Offset::InteractorCodedLock::PassWordCorrectType) != 0)
        {
            return false;
        }

        record.text = "密码[" + ReadUtf16(data, 32) + "]";
        return true;
    }

    bool PrepareComputer(
        uintptr_t actor,
        LootRecord &record)
    {
        int boxId =
            driver->read<int>(
                actor + Offset::InteractorHackPC::BoxId);
        if (boxId != kComputerBoxId)
            return false;

        uint8_t mode =
            driver->read<uint8_t>(
                actor + Offset::InteractorHackPC::PasswordMode);
        int password = ReadComputerPassword(actor, mode);
        if (password < 1)
            return false;

        if (config.hide_opened_container &&
            IsComputerOpened(actor, mode))
        {
            return false;
        }

        record.text =
            "电脑[" + std::to_string(password) + "]";
        return true;
    }

    bool PrepareContainer(
        uintptr_t actor,
        const std::string &className,
        LootRecord &record)
    {
        int boxId =
            driver->read<int>(
                actor + Offset::OpenBox::BoxId);
        if (boxId == 0 || boxId > 10000)
            return false;

        bool opened = IsContainerOpened(actor, className);
        if (opened && config.hide_opened_container)
            return false;

        switch (boxId)
        {
        case 0x398:
            if (!config.safe_box)
                return false;
            record.text = "保险箱";
            break;
        case 0x3A9:
            record.text = "服务器";
            break;
        case 0x3AF:
            if (!config.air_box)
                return false;
            record.text = "航空箱";
            break;
        case 0x3B6:
            if (!config.safe_box)
                return false;
            record.text = "小保险";
            break;
        default:
            if (!config.show_unknown_container)
                return false;
            record.text = std::to_string(boxId);
            break;
        }

        if (opened)
            record.text += "(已开)";
        return true;
    }

    bool PrepareDeadBody(
        uintptr_t actor,
        LootRecord &record)
    {
        bool opened =
            driver->read<uint8_t>(
                actor + Offset::DeadBox::bLooted) == 1;
        if (opened && config.hide_opened_box)
            return false;

        uintptr_t ownerPlayerState =
            driver->read<uintptr_t>(
                actor + Offset::DeadBox::OwnerPlayerState);
        if (IsPointer(ownerPlayerState))
        {
            if (!config.player_box ||
                (driver->read<uint8_t>(
                     ownerPlayerState +
                     Offset::PlayerState::DeathState) &
                 1) == 0)
            {
                return false;
            }

            uintptr_t nameData =
                driver->read<uintptr_t>(
                    ownerPlayerState +
                    Offset::PlayerState::NamePtr);
            record.text =
                ReadUtf16(nameData, 32) + "的盒子";
        }
        else
        {
            if (!config.bot_box)
                return false;
            record.text = "人机盒";
        }

        if (opened)
            record.text += "(已开)";
        return true;
    }

    bool PrepareMaterial(
        uintptr_t actor,
        LootRecord &record)
    {
        const ItemDefinition *item = ReadItemDefinition(actor);
        if (!item)
            return false;

        float price = static_cast<float>(item->price) / 10000.0f;
        uintptr_t itemPointer =
            driver->read<uintptr_t>(
                actor + Offset::InventoryPickup::ItemPtr);
        if (IsPointer(itemPointer))
        {
            int currentPrice =
                driver->read<int>(
                    itemPointer + Offset::Item::ItemValue);
            float value = static_cast<float>(currentPrice) / 10000.0f;
            if (value != 0.0f)
                price = value;
        }

        const bool isKeycard =
            item->name != nullptr &&
            (std::strstr(item->name, "门卡") != nullptr ||
             std::strstr(item->name, "房卡") != nullptr ||
             std::strstr(item->name, "钥匙") != nullptr);
        if (isKeycard && !config.dfm_keycard)
            return false;

        const bool isVoucher =
            item->name != nullptr &&
            std::strstr(item->name, "券") != nullptr;
        if (isVoucher && !config.loot_voucher)
            return false;

        if (!isKeycard && price < static_cast<float>(config.item_price))
            return false;

        record.color = isKeycard
            ? 0xFFFF60FF
            : DFMLootEsp::ItemTierColor(item->tier);

        record.text =
            std::string(isKeycard ? "[门卡] " : "") +
            std::string(item->name) +
            "(" +
            std::to_string(static_cast<int>(price)) +
            "w)";
        return true;
    }

    bool PrepareLoot(
        const ActorRecord &actorRecord,
        const FrameContext &frame,
        LootRecord &record)
    {
        uintptr_t actor = actorRecord.actor;
        bool isDevice = false;

        if (actorRecord.className.find("BP_DeathBoxScav2") !=
            std::string::npos)
        {
            if (!config.bot_box)
                return false;
            record.text = "人机盒子";
            record.color = kBotBoxColor;
        }
        else if (actorRecord.className.find("BP_RewardBox") !=
                 std::string::npos)
        {
            if (!config.player_box)
                return false;
            record.text = "真人盒子";
            record.color = kPlayerBoxColor;
        }
        else if (actorRecord.className.find(
                     "NC_BP_Inventory_DeadBody_C") !=
                 std::string::npos)
        {
            if (!PrepareDeadBody(actor, record))
                return false;
        }
        else if (actorRecord.className.find("BP_Interactor_CodedLock") !=
            std::string::npos)
        {
            if (!config.password_door || !PreparePasswordDoor(actor, record))
                return false;
            isDevice = true;
        }
        else
        {
            float category =
                driver->read<float>(
                    actor + Offset::InteractorBase::Category);
            if (category == kComputerCategory)
            {
                if (!config.computer || !PrepareComputer(actor, record))
                    return false;
                isDevice = true;
            }
            else
            {
                bool prepared = false;
                if (category == kContainerCategory &&
                    config.container)
                {
                    prepared =
                        PrepareContainer(
                        actor,
                        actorRecord.className,
                        record);
                }

                if (!prepared)
                {
                    if (!config.material ||
                        actorRecord.className.find("InventoryPickup") ==
                            std::string::npos ||
                        !PrepareMaterial(actor, record))
                    {
                        return false;
                    }
                }
            }
        }

        if (!ReadPosition(actor, record.position))
            return false;

        float distance =
            getDistance3d(
                frame.view.Location,
                record.position) /
            100.0f;
        if (!std::isfinite(distance))
            return false;

        if (isDevice &&
            distance >
                static_cast<float>(
                    config.password_computer_distance))
        {
            return false;
        }
        if (!isDevice &&
            config.dfm_loot_max_distance > 0 &&
            distance > static_cast<float>(config.dfm_loot_max_distance))
        {
            return false;
        }

        record.text +=
            "(" +
            std::to_string(static_cast<int>(distance)) +
            "m)";
        record.projected =
            Project(record.position, frame.projection);
        return true;
    }

    ImVec2 ResolveListPosition(
        const ImVec2 &projected,
        const std::vector<ImVec2> &occupied,
        float fontHeight,
        float rowHeight)
    {
        ImVec2 position = projected;
        for (int adjustment = 0;
             adjustment < kMaxListAdjustments;
             ++adjustment)
        {
            bool overlap = false;
            for (const ImVec2 &used : occupied)
            {
                if (std::fabs(position.x - used.x) <
                        kListHorizontalRange &&
                    std::fabs(position.y - used.y) < fontHeight)
                {
                    position.y -= rowHeight;
                    overlap = true;
                    break;
                }
            }
            if (!overlap)
                break;
        }
        return position;
    }

    void DrawBigMapLoot(
        ImDrawList *draw,
        const BigMapInfo &info,
        const LootRecord &record)
    {
        ImVec2 point = ProjectBigMap(record.position, info);
        if (!InsideBigMap(point))
            return;

        DrawOutlinedText(
            draw,
            ImVec2(
                static_cast<float>(static_cast<int>(point.x)),
                static_cast<float>(static_cast<int>(point.y))),
            record.text,
            record.color,
            kBigMapTextSize);
    }
}

namespace DFMLootEsp
{
    const char *FindItemName(uint64_t id)
    {
        EnsureItemDefinitions();
        const ItemDefinition *item = FindItem(id);
        return item ? item->name : nullptr;
    }

    Stats GetStats()
    {
        std::lock_guard<std::mutex> lock(g_lootStatsMutex);
        return g_lootStats;
    }

    std::size_t CopyRadarLoot(RadarLootItem *out, std::size_t maxCount)
    {
        if (!out || maxCount == 0)
            return 0;
        std::lock_guard<std::mutex> lock(g_lootStatsMutex);
        const std::size_t n = std::min(maxCount, g_radarLootCache.size());
        for (std::size_t i = 0; i < n; ++i)
            out[i] = g_radarLootCache[i];
        return n;
    }

    void Draw(ImDrawList *draw)
    {
        if (!draw)
            return;

        DFMEspRuntime::CheckActorRecordAbi();
        EnsureItemDefinitions();

        FrameContext frame;
        if (!DFMEspRuntime::GetFrame(frame))
            return;

        const auto &actors =
            DFMEspRuntime::GetActors(frame.world);
        if (actors.size() > kMaxLootActorCount)
            return;
        BigMapInfo bigMapInfo;
        bool drawBigMap =
            config.big_map &&
            GetBigMapInfo(frame, bigMapInfo);
        std::vector<ImVec2> occupied;
        occupied.reserve(actors.size());
        int fontHeight =
            static_cast<int>(ImGui::GetFontSize() + 0.5f);
        float rowHeight =
            static_cast<float>(fontHeight * 5 / 6);

        Stats frameStats{};
        std::vector<RadarLootItem> radarLoot;
        radarLoot.reserve(128);

        for (const ActorRecord &actor : actors)
        {
            if (!actor.loot)
                continue;
            ++frameStats.totalLootActors;
            LootRecord record;
            if (!PrepareLoot(actor, frame, record))
                continue;

            ++frameStats.drawnLoot;
            if (actor.className.find("CodedLock") != std::string::npos)
                ++frameStats.doors;
            else if (actor.className.find("DeadBody") != std::string::npos ||
                     actor.className.find("DeathBox") != std::string::npos ||
                     actor.className.find("RewardBox") != std::string::npos)
                ++frameStats.deadBoxes;
            else if (record.text.find("电脑[") == 0)
                ++frameStats.computers;
            else if (record.text.find("[门卡]") == 0)
                ++frameStats.keycards;
            else if (actor.className.find("InventoryPickup") != std::string::npos)
                ++frameStats.materials;
            else
                ++frameStats.containers;

            if (radarLoot.size() < 128)
            {
                RadarLootItem r{};
                r.x = record.position.x;
                r.y = record.position.y;
                r.z = record.position.z;
                r.distance = getDistance3d(frame.view.Location, record.position) / 100.0f;
                r.color = record.color;
                std::snprintf(r.text, sizeof(r.text), "%s", record.text.c_str());
                radarLoot.push_back(r);
            }

            if (drawBigMap)
                DrawBigMapLoot(
                    draw,
                    bigMapInfo,
                    record);

            if (record.projected.depth < 1.0f ||
                !InsideScreen(record.projected.screen))
            {
                continue;
            }

            ImVec2 position =
                ResolveListPosition(
                    record.projected.screen,
                    occupied,
                    static_cast<float>(fontHeight),
                    rowHeight);
            DrawCenteredText(
                draw,
                position,
                record.text,
                record.color);
            occupied.push_back(position);
        }

        std::lock_guard<std::mutex> lock(g_lootStatsMutex);
        g_lootStats = frameStats;
        g_radarLootCache = std::move(radarLoot);
    }
}
