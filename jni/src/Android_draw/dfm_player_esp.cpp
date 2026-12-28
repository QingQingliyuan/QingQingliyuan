#include "dfm_player_esp.h"

#include "Offsets.h"
#include "UEhelper.h"
#include "config.h"
#include "dfm_aimbot.h"
#include "dfm_esp_runtime.h"
#include "dfm_loot_esp.h"
#include "dfm_visibility.h"
#include "dfm_web_radar.h"
#include "draw.h"
#include "physx_los.h"
#include "Android_draw/coordinate_diagnostics.h"
#include "decrypt/breakpoint_decrypt.h"
#include "decrypt/dfm_coordinate_mapping.h"
#include "decrypt/udp_coordinate_table.h"
#include "emu/emu_log.h"
#include "emu/emu_runtime.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace
{
    constexpr uintptr_t kEquipmentArray = 0x1D8;
    constexpr float kDefaultCapsuleHalfHeightCm = 90.0f;

    constexpr int kBoneCount = 80;
    constexpr int kBoneStride = 48;
    constexpr int kBoneBytes = kBoneCount * kBoneStride;

    constexpr ImU32 kPlayerColor = 0xFF0000FF;
    constexpr ImU32 kBotColor = 0xFFFFFFFF;
    constexpr ImU32 kVisibleColor = 0xFF00FF00;
    constexpr ImU32 kHealthBackground = 0xC8282828;
    constexpr ImU32 kRadarGridColor = 0x50FFFFFF;
    constexpr ImU32 kBigMapLocalColor = 0xA000FF00;

    constexpr int kRadarRadius = 200;
    constexpr int kRadarInnerRadius = 50;
    constexpr int kRadarMarkerRadius = 6;
    constexpr float kRadarWorldScale = 200.0f;
    constexpr float kRadarMarkerLimit = 195.0f;
    constexpr int kBigMapLocalRadius = 6;
    constexpr int kBigMapPlayerRadius = 5;

    enum BoneSlot : size_t
    {
        Head,
        Neck,
        Pelvis,
        LeftShoulder,
        LeftElbow,
        LeftHand,
        RightShoulder,
        RightElbow,
        RightHand,
        LeftHip,
        LeftKnee,
        LeftFoot,
        RightHip,
        RightKnee,
        RightFoot,
        BoneSlotCount
    };

    constexpr std::array<int, BoneSlotCount> kBoneIndices = {
        32, 31, 1,
        6, 7, 8,
        34, 35, 36,
        58, 59, 60,
        62, 63, 64};

    using DFMEspRuntime::ActorRecord;
    using DFMEspRuntime::BigMapInfo;
    using DFMEspRuntime::DrawCenteredText;
    using DFMEspRuntime::DrawOutlinedText;
    using DFMEspRuntime::FrameContext;
    using DFMEspRuntime::GetBigMapInfo;
    using DFMEspRuntime::InsideBigMap;
    using DFMEspRuntime::InsideScreen;
    using DFMEspRuntime::IsFiniteVector;
    using DFMEspRuntime::IsPointer;
    using DFMEspRuntime::IsWorldVector;
    using DFMEspRuntime::Project;
    using DFMEspRuntime::ProjectBigMap;
    using DFMEspRuntime::ProjectedPoint;
    using DFMEspRuntime::Projection;
    using DFMEspRuntime::ReadFString;
    using DFMEspRuntime::kBigMapTextSize;

    struct BoneData
    {
        std::array<Vector3, BoneSlotCount> world{};
        std::array<ImVec2, BoneSlotCount> screen{};
        std::array<float, BoneSlotCount> depth{};
        std::array<bool, BoneSlotCount> blocked{};
    };

    struct EquipmentData
    {
        int helmet = 0;
        int helmetCurrent = 0;
        int helmetMaximum = 0;
        int armor = 0;
        int armorCurrent = 0;
        int armorMaximum = 0;
        int backpack = 0;
        int attachment = 0;
    };

    struct PlayerData
    {
        uintptr_t actor = 0;
        uintptr_t mesh = 0;
        uintptr_t playerState = 0;
        bool isBot = false;
        bool down = false;
        bool aimReady = false;
        bool visible = false;
        bool memoryFallback = false;
        bool udpPosition = false;   // 位置来自 UDP 解密坐标表
        int team = 0;
        float health = 0.0f;
        float maxHealth = 0.0f;
        float capsuleHalfHeight = kDefaultCapsuleHalfHeightCm;
        float distance = 0.0f;
        float weight = 0.0f;
        Vector3 velocity{};
        Vector3 position{};
        Vector3 actorPosition{};
        ProjectedPoint positionScreen{};
        BoneData bones{};
        std::string name;
        std::string weapon;
        EquipmentData equipment{};
        ImU32 color = kPlayerColor;
    };

    struct ColoredTextSegment
    {
        std::string text;
        ImU32 color = IM_COL32(255, 255, 255, 255);
    };

    bool g_radarDragging = false;
    int g_radarDragOffsetX = 0;
    int g_radarDragOffsetY = 0;
    DFMPlayerEsp::Stats g_espStats{};
    QingQingliyuanCoordinates::Diagnostics g_coordinateDiagnostics{};
    std::uint64_t g_coordinateFrame = 0;

    // ---- UDP 解密 → 坐标表（大肥鱼粥 4.9 链路） ----
    // g_unpackPackets  ：内存采样次数（与 UDP 包数无关，仅 UI 计数）
    // g_unpackCoordinates：成功拿到坐标的次数
    // g_udpCoordHits   ：本帧有玩家命中 UDP 坐标表的次数
    // g_udpMessageCursor：已消费到的消息 ts_ns 水位，避免重复 Ingest
    std::uint64_t g_unpackPackets = 0;
    std::uint64_t g_unpackCoordinates = 0;
    std::uint64_t g_udpCoordHits = 0;
    std::uint64_t g_udpMessageCursor = 0;
    std::unordered_set<std::uint32_t> g_udpMatchedIds;

    constexpr ImU32 kUdpRadarColor = 0xFF00FF7F;
    constexpr ImU32 kUdpScreenColor = 0xFF00FF7F;
    constexpr int kUdpRadarMarkerRadius = 4;
    constexpr float kUdpUnmatchedMaxDistanceCm = 60000.0f;
    constexpr int kUdpMaxScreenDots = 24;
    constexpr float kUdpBodyHeightCm = 180.0f;
    constexpr float kUdpMinBoxHalfWidth = 4.0f;

    // 每帧把 UDP 管线新解出的消息灌进坐标表。
    void PollUdpCoords()
    {
        if (!config.udp_decrypt)
            return;
        qingqingliyuan::udp::CoordinateTable &table =
            qingqingliyuan::udp::SharedCoordinates();
        qingqingliyuan::udp::SharedPipeline().DrainNew(
            g_udpMessageCursor,
            [&table](const qingqingliyuan::udp::Message &message) {
                table.Ingest(message);
            });
    }

    // 解密页计数：内存采样 / 坐标成功
    inline void CountUnpackSample()
    {
        ++g_unpackPackets;
    }
    inline void CountUnpackCoordinate()
    {
        ++g_unpackCoordinates;
    }

    struct PlayerTransformResult
    {
        bool memoryFallback = false;
        bool udp = false;
        float capsuleHalfHeight = kDefaultCapsuleHalfHeightCm;
    };

    bool IsFiniteTransform(const FTransform &transform)
    {
        return std::isfinite(transform.Rotation.x) &&
               std::isfinite(transform.Rotation.y) &&
               std::isfinite(transform.Rotation.z) &&
               std::isfinite(transform.Rotation.w) &&
               IsFiniteVector(transform.Translation) &&
               std::isfinite(transform.Scale3D.x) &&
               std::isfinite(transform.Scale3D.y) &&
               std::isfinite(transform.Scale3D.z) &&
               !(transform.Scale3D.x == 0.0f &&
                 transform.Scale3D.y == 0.0f &&
                 transform.Scale3D.z == 0.0f);
    }

    bool IsFiniteTransformBasis(const FTransform &transform)
    {
        return std::isfinite(transform.Rotation.x) &&
               std::isfinite(transform.Rotation.y) &&
               std::isfinite(transform.Rotation.z) &&
               std::isfinite(transform.Rotation.w) &&
               std::isfinite(transform.Scale3D.x) &&
               std::isfinite(transform.Scale3D.y) &&
               std::isfinite(transform.Scale3D.z);
    }

    bool IsPlausibleScale(const Vector3 &scale)
    {
        if (!IsFiniteVector(scale))
            return false;
        return std::fabs(scale.x) >= 0.01f &&
               std::fabs(scale.y) >= 0.01f &&
               std::fabs(scale.z) >= 0.01f &&
               std::fabs(scale.x) <= 10.0f &&
               std::fabs(scale.y) <= 10.0f &&
               std::fabs(scale.z) <= 10.0f;
    }

    bool NormalizeQuaternion(Quat &rotation)
    {
        const float lengthSquared =
            rotation.x * rotation.x +
            rotation.y * rotation.y +
            rotation.z * rotation.z +
            rotation.w * rotation.w;
        if (!std::isfinite(lengthSquared) ||
            lengthSquared < 0.25f ||
            lengthSquared > 4.0f)
        {
            return false;
        }

        const float inverseLength =
            1.0f / std::sqrt(lengthSquared);
        rotation.x *= inverseLength;
        rotation.y *= inverseLength;
        rotation.z *= inverseLength;
        rotation.w *= inverseLength;
        return true;
    }

    std::string HeroTag(int64_t heroId)
    {
        int id = static_cast<int>(heroId % 10000);
        switch (id)
        {
        case 25:
            return "[威龙]";
        case 26:
            return "[骇爪]";
        case 27:
            return "[蜂医]";
        case 28:
            return "[露娜]";
        case 29:
            return "[牧羊人]";
        case 30:
            return "[红狼]";
        case 35:
            return "[乌鲁鲁]";
        case 36:
            return "[蛊]";
        case 37:
            return "[深蓝]";
        case 38:
            return "[无名]";
        case 39:
            return "[疾风]";
        case 40:
            return "[银翼]";
        case 41:
            return "[比特]";
        case 42:
            return "[赤枭]";
        case 43:
        case 44:
            return "[赛伊德]";
        case 45:
            return "[蝶]";
        case 46:
            return "[回响]";
        case 47:
            return "[液氮]";
        default:
            return "[" + std::to_string(id) + "]";
        }
    }

    bool IsAiClassName(const std::string &className)
    {
        return className.find("_AI_") != std::string::npos ||
               className.find("AI_") != std::string::npos ||
               className.find("AICharacter") != std::string::npos;
    }

    std::string SpecialAiTag(const std::string &className, bool &isBoss)
    {
        isBoss = false;
        if (className.find("Boss") != std::string::npos)
        {
            isBoss = true;
            return "[Boss]";
        }
        if (className.find("ShielderLight") != std::string::npos)
            return "[盾兵]";
        if (className.find("Firebat") != std::string::npos)
            return "[喷火]";
        if (className.find("HeavyMachineGun") != std::string::npos)
            return "[重机枪]";
        if (className.find("Sniper") != std::string::npos)
            return "[狙击]";
        if (className.find("Shark") != std::string::npos)
            return "[鲨鱼AI]";
        if (className.find("Crocodile") != std::string::npos)
            return "[鳄鱼AI]";
        if (className.find("Maurice") != std::string::npos)
            return "[莫里斯]";
        if (className.find("SafeHouse") != std::string::npos ||
            className.find("Range") != std::string::npos)
            return "[靶场]";
        return "";
    }

    uintptr_t BotNameAddress(uintptr_t actor)
    {
        uintptr_t name =
            driver->read<uintptr_t>(
                actor + Offset::Actor::BotNameData);
        if (!IsPointer(name))
            return 0;

        name = driver->read<uintptr_t>(name + 0x20);
        if (!IsPointer(name))
            return 0;

        name = driver->read<uintptr_t>(name + 0x38);
        if (!IsPointer(name))
            return 0;

        name = driver->read<uintptr_t>(name + 0x20);
        if (!IsPointer(name))
            return 0;

        name = driver->read<uintptr_t>(name);
        return IsPointer(name) ? name : 0;
    }

    bool ReadHealth(
        uintptr_t actor,
        float &current,
        float &maximum)
    {
        uintptr_t healthManager =
            driver->read<uintptr_t>(
                actor + Offset::Actor::HealthMgrComponent);
        uintptr_t health =
            IsPointer(healthManager)
                ? driver->read<uintptr_t>(
                      healthManager + Offset::HealthComponent::HealthBase)
                : 0;
        if (!IsPointer(health))
            return false;

        current =
            driver->read<float>(
                health + Offset::HealthComponent::CurrentHealth);
        maximum =
            driver->read<float>(
                health + Offset::HealthComponent::MaxHealth);
        if (!std::isfinite(current) ||
            !std::isfinite(maximum))
        {
            return false;
        }

        if (current <= 0.0f && maximum <= 0.0f)
        {
            float state =
                driver->read<float>(
                    health + Offset::HealthComponent::DeadState);
            if (!std::isfinite(state) || state != 3.0f)
                return false;
        }
        return true;
    }

    float ReadWeight(uintptr_t actor)
    {
        uintptr_t first =
            driver->read<uintptr_t>(
                actor + Offset::Actor::WeightBase);
        uintptr_t second =
            IsPointer(first) ? driver->read<uintptr_t>(first) : 0;
        uintptr_t third =
            IsPointer(second)
                ? driver->read<uintptr_t>(
                      second + Offset::Weight::Mid)
                : 0;
        uintptr_t fourth =
            IsPointer(third) ? driver->read<uintptr_t>(third) : 0;
        if (!IsPointer(fourth))
            return 0.0f;

        float value =
            driver->read<float>(
                fourth + Offset::Weight::Value);
        return std::isfinite(value) && value >= 0.0f ? value : 0.0f;
    }

    EquipmentData ReadEquipment(uintptr_t actor)
    {
        EquipmentData result;
        uintptr_t component =
            driver->read<uintptr_t>(
                actor + Offset::Actor::ArmorList);
        if (!IsPointer(component))
            return result;

        MyTArray items =
            driver->read<MyTArray>(
                component + kEquipmentArray);
        if (!IsPointer(items.address) ||
            items.count <= 0 ||
            items.count > 512 ||
            items.max < items.count)
        {
            return result;
        }

        struct EquipmentEntry
        {
            uint64_t id;
            uint8_t unused[16];
            float current;
            float maximum;
            uint8_t tail[16];
        };
        static_assert(sizeof(EquipmentEntry) == 48);

        for (int i = 0; i < items.count; ++i)
        {
            EquipmentEntry entry{};
            if (!driver->read(
                    items.address +
                        static_cast<uintptr_t>(i) * sizeof(EquipmentEntry),
                    &entry,
                    sizeof(entry)))
            {
                continue;
            }

            uint64_t category = entry.id / 10000000ULL;
            int value =
                static_cast<int>((entry.id / 1000ULL) % 10000ULL);
            if (category == 1101)
            {
                result.helmet = value;
                result.helmetCurrent =
                    static_cast<int>(entry.current);
                result.helmetMaximum =
                    static_cast<int>(entry.maximum);
            }
            else if (category == 1105)
            {
                result.armor = value;
                result.armorCurrent =
                    static_cast<int>(entry.current);
                result.armorMaximum =
                    static_cast<int>(entry.maximum);
            }
            else if (category == 1107)
            {
                result.attachment = value;
            }
            else if (category == 1108)
            {
                result.backpack = value;
            }
        }
        return result;
    }

    template <size_t Size>
    void AppendTierSegment(
        std::array<ColoredTextSegment, Size> &segments,
        size_t &count,
        const char *label,
        int tier)
    {
        if (tier <= 0 || count >= segments.size())
            return;

        std::string text;
        if (count != 0)
            text.push_back(' ');
        text += label;
        text += std::to_string(tier);
        segments[count++] = {
            std::move(text),
            DFMLootEsp::ItemTierColor(
                static_cast<uint32_t>(tier))};
    }

    template <size_t Size>
    void AppendDurabilitySegment(
        std::array<ColoredTextSegment, Size> &segments,
        size_t &count,
        const char *label,
        int tier,
        int current,
        int maximum)
    {
        if (tier <= 0 || count >= segments.size())
            return;

        char value[48]{};
        std::snprintf(
            value,
            sizeof(value),
            "%s(%d/%d)",
            label,
            current,
            maximum);
        std::string text;
        if (count != 0)
            text.push_back(' ');
        text += value;
        segments[count++] = {
            std::move(text),
            DFMLootEsp::ItemTierColor(
                static_cast<uint32_t>(tier))};
    }

    template <size_t Size>
    void DrawCenteredSegments(
        ImDrawList *draw,
        const ImVec2 &anchor,
        const std::array<ColoredTextSegment, Size> &segments,
        size_t count)
    {
        if (!draw || count == 0)
            return;

        count = std::min(count, segments.size());
        std::array<float, Size> widths{};
        float totalWidth = 0.0f;
        for (size_t index = 0; index < count; ++index)
        {
            widths[index] =
                ImGui::CalcTextSize(
                    segments[index].text.c_str()).x;
            totalWidth += widths[index];
        }

        float x = anchor.x - totalWidth * 0.5f;
        for (size_t index = 0; index < count; ++index)
        {
            DrawOutlinedText(
                draw,
                ImVec2(x, anchor.y),
                segments[index].text,
                segments[index].color);
            x += widths[index];
        }
    }

    bool DrawEquipmentLevels(
        ImDrawList *draw,
        const ImVec2 &anchor,
        const EquipmentData &equipment)
    {
        std::array<ColoredTextSegment, 4> segments{};
        size_t count = 0;
        AppendTierSegment(
            segments, count, "头.", equipment.helmet);
        AppendTierSegment(
            segments, count, "甲.", equipment.armor);
        AppendTierSegment(
            segments, count, "包.", equipment.backpack);
        AppendTierSegment(
            segments, count, "挂.", equipment.attachment);
        DrawCenteredSegments(draw, anchor, segments, count);
        return count != 0;
    }

    bool DrawEquipmentDurability(
        ImDrawList *draw,
        const ImVec2 &anchor,
        const EquipmentData &equipment)
    {
        std::array<ColoredTextSegment, 2> segments{};
        size_t count = 0;
        AppendDurabilitySegment(
            segments,
            count,
            "头耐",
            equipment.helmet,
            equipment.helmetCurrent,
            equipment.helmetMaximum);
        AppendDurabilitySegment(
            segments,
            count,
            "甲耐",
            equipment.armor,
            equipment.armorCurrent,
            equipment.armorMaximum);
        DrawCenteredSegments(draw, anchor, segments, count);
        return count != 0;
    }

    void DrawCrosshairModel(
        ImDrawList *draw,
        const FrameContext &frame)
    {
        if (!draw || !config.model_draw)
            return;

        // 模型射线固定 30 Hz 更新，绘制帧复用最近结果，避免高刷新率
        // 下重复执行相同的 Embree 相交和三角形复制。
        static double nextQueryTime = 0.0;
        static PhysXLos::DebugHit hit;
        const double now = ImGui::GetTime();
        if (now >= nextQueryTime)
        {
            nextQueryTime = now + (1.0 / 30.0);
            const float pitch =
                frame.view.Rotation.Pitch *
                static_cast<float>(M_PI / 180.0);
            const float yaw =
                frame.view.Rotation.Yaw *
                static_cast<float>(M_PI / 180.0);
            const Vector3 direction(
                std::cos(yaw) * std::cos(pitch),
                std::sin(yaw) * std::cos(pitch),
                std::sin(pitch));
            (void)PhysXLos::GetCrosshairHit(
                frame.view.Location.x,
                frame.view.Location.y,
                frame.view.Location.z,
                direction.x,
                direction.y,
                direction.z,
                100000.0f,
                hit);
        }
        if (!hit.hit)
            return;

        for (const PhysXLos::DebugTriangle &triangle : hit.triangles)
        {
            const Vector3 world0(
                triangle.xyz[0],
                triangle.xyz[1],
                triangle.xyz[2]);
            const Vector3 world1(
                triangle.xyz[3],
                triangle.xyz[4],
                triangle.xyz[5]);
            const Vector3 world2(
                triangle.xyz[6],
                triangle.xyz[7],
                triangle.xyz[8]);
            const ProjectedPoint point0 =
                Project(world0, frame.projection);
            const ProjectedPoint point1 =
                Project(world1, frame.projection);
            const ProjectedPoint point2 =
                Project(world2, frame.projection);
            if (point0.depth < 1.0f ||
                point1.depth < 1.0f ||
                point2.depth < 1.0f)
            {
                continue;
            }

            draw->AddTriangle(
                point0.screen,
                point1.screen,
                point2.screen,
                IM_COL32(255, 255, 255, 220),
                0.8f);
        }
    }

    inline bool ReadDriverMem(uintptr_t addr, void *buf, size_t size)
    {
        if (!driver)
            return false;
        return config.frame_unlock
            ? driver->read_fast(addr, buf, size)
            : driver->read(addr, buf, size);
    }

    inline float ActiveRadarWorldScale()
    {
        const float zoom = std::clamp(
            static_cast<float>(config.map_zoom) / 100.0f, 0.25f, 4.0f);
        const float rangeCm =
            static_cast<float>(std::clamp(config.dfm_radar_range_m, 100, 800)) * 100.0f;
        return (rangeCm / static_cast<float>(kRadarRadius)) / zoom;
    }

    inline float ActiveRadarMarkerRadius()
    {
        if (config.icon_follow_avatar)
            return std::clamp(static_cast<float>(config.avatar_size) * 0.25f, 3.0f, 14.0f);
        return static_cast<float>(kRadarMarkerRadius);
    }

    inline float ActiveBigMapMarkerRadius()
    {
        if (config.icon_follow_avatar)
            return std::clamp(static_cast<float>(config.avatar_size) * 0.22f, 3.0f, 12.0f);
        return static_cast<float>(kBigMapPlayerRadius);
    }

    inline void ApplyPresetRadarAnchor()
    {
        if (config.radar_move || config.map_position <= 0 ||
            abs_ScreenX <= 0 || abs_ScreenY <= 0)
        {
            return;
        }
        const float pad = static_cast<float>(kRadarRadius) + 36.0f;
        switch (config.map_position)
        {
        case 1: // 居中
            config.radar_center_x = abs_ScreenX / 2;
            config.radar_center_y = abs_ScreenY / 2;
            break;
        case 2: // 右下
            config.radar_center_x = static_cast<int>(std::max(pad, static_cast<float>(abs_ScreenX) - pad));
            config.radar_center_y = static_cast<int>(std::max(pad, static_cast<float>(abs_ScreenY) - pad));
            break;
        case 3: // 右上
            config.radar_center_x = static_cast<int>(std::max(pad, static_cast<float>(abs_ScreenX) - pad));
            config.radar_center_y = static_cast<int>(pad);
            break;
        case 4: // 左侧
            config.radar_center_x = static_cast<int>(pad);
            config.radar_center_y = abs_ScreenY / 2;
            break;
        default:
            break;
        }
    }

    bool ReadPlayerTransform(
        uintptr_t actor,
        uintptr_t mesh,
        const Vector3 &observer,
        FTransform &component,
        PlayerTransformResult &result)
    {
        result = {};
        if (!driver)
            return false;

        ++g_coordinateDiagnostics.sampled;
        CountUnpackSample();

        uint64_t rawRoot = 0;
        const bool rootPointerRead = driver->read(
            actor + Offset::Actor::RootComponent,
            &rawRoot, sizeof(rawRoot));
        const uintptr_t root = static_cast<uintptr_t>(
            QingQingliyuanBreakpointDecrypt::ClearPointerTag(rawRoot));
        const bool rootPointerValid = rootPointerRead &&
            QingQingliyuanBreakpointDecrypt::IsValidComponentPtr(root);

        const uintptr_t capsule =
            driver->read<uintptr_t>(
                actor + Offset::Character::CapsuleComponent);
        if (IsPointer(capsule))
        {
            const float liveHalfHeight =
                driver->read<float>(
                    capsule + Offset::CapsuleComp::HalfHeight);
            if (std::isfinite(liveHalfHeight) &&
                liveHalfHeight >= 20.0f &&
                liveHalfHeight <= 150.0f)
            {
                result.capsuleHalfHeight = liveHalfHeight;
            }
        }

        const std::uint64_t worldSession = static_cast<std::uint64_t>(game_world());

        // 外部模拟解密（Unicorn）：按 RootComponent 查坐标环。
        if (config.emu_decrypt && rootPointerValid)
        {
            emu::SetComponentHint(root);
            float ex = 0.0f, ey = 0.0f, ez = 0.0f;
            if (emu::TryReadCoordinate(root, ex, ey, ez))
            {
                const float finalZ = ez + static_cast<float>(config.coordinate_compensation);
                if (dfm::coord::SharedMapping().RecordExternalResult(
                        actor, root, mesh,
                        dfm::coord::CoordinateSource::EmuDecrypt,
                        {ex, ey, finalZ},
                        g_coordinateFrame,
                        worldSession,
                        config.dfm_region,
                        config.dfm_coord_log))
                {
                    component = {};
                    component.Rotation.w = 1.0f;
                    component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                    component.Translation = Vector3{ex, ey, finalZ};
                    result.memoryFallback = true;
                    result.udp = true;
                    ++g_espStats.coordOk;
                    ++g_espStats.coordEmu;
                    ++g_coordinateDiagnostics.succeeded;
                    CountUnpackCoordinate();
                    g_coordinateDiagnostics.lastSource =
                        QingQingliyuanCoordinates::Source::Emu;
                    g_coordinateDiagnostics.lastX = ex;
                    g_coordinateDiagnostics.lastY = ey;
                    g_coordinateDiagnostics.lastZ = finalZ;
                    return true;
                }
            }
        }

        // 断点解密优先（非驱动采样管线：坐标表命中 -> FEnc 门禁 -> 跳变抑制/Last-Good Hold）。
        bool bpEncryptedDetected = false;
        if (config.breakpoint_decrypt || config.breakpoint_decrypt_v2)
        {
            QingQingliyuanBreakpointDecrypt::SampleRequest bpReq{};
            bpReq.actor = actor;
            bpReq.root = rootPointerValid ? root : 0;
            bpReq.mesh = IsPointer(mesh) ? mesh : 0;
            bpReq.observer[0] = observer.x;
            bpReq.observer[1] = observer.y;
            bpReq.observer[2] = observer.z;
            bpReq.frame_index = g_coordinateFrame;
            bpReq.session_id = worldSession;
            bpReq.jump_threshold_cm = static_cast<float>(config.dfm_jump_threshold_cm);
            bpReq.hold_max_frames = static_cast<std::uint32_t>(config.dfm_hold_max_frames);
            bpReq.compensation_z = static_cast<float>(config.coordinate_compensation);
            bpReq.allow_plain_fallback = !config.dfm_coord_mapping;
            bpReq.allow_jump_suppression = config.dfm_jump_suppress;
            bpReq.allow_last_good_hold = config.dfm_last_good_hold;

            QingQingliyuanBreakpointDecrypt::SampleResult bpRes{};
            const bool bpOk = QingQingliyuanBreakpointDecrypt::SampleCoordinate(bpReq, bpRes);
            bpEncryptedDetected = bpRes.encrypted_detected;

            if (bpOk && (bpRes.from_breakpoint_table ||
                         bpRes.source == QingQingliyuanBreakpointDecrypt::SampleSource::LastGoodHold ||
                         !config.dfm_coord_mapping))
            {
                const dfm::coord::CoordinateSource mappedSrc =
                    bpRes.from_breakpoint_table
                        ? dfm::coord::CoordinateSource::BreakpointDecrypt
                        : (bpRes.held_last_good
                               ? dfm::coord::CoordinateSource::LastGoodHold
                               : dfm::coord::CoordinateSource::RootComponent);
                if (dfm::coord::SharedMapping().RecordExternalResult(
                        actor, root, mesh,
                        mappedSrc,
                        {bpRes.x, bpRes.y, bpRes.z},
                        g_coordinateFrame,
                        worldSession,
                        config.dfm_region,
                        config.dfm_coord_log))
                {
                    component = {};
                    component.Rotation.w = 1.0f;
                    component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                    component.Translation = Vector3{bpRes.x, bpRes.y, bpRes.z};
                    result.memoryFallback = true;
                    result.udp = true;
                    ++g_espStats.coordOk;
                    if (bpRes.from_breakpoint_table)
                    {
                        ++g_espStats.coordBp;
                        g_coordinateDiagnostics.lastSource =
                            QingQingliyuanCoordinates::Source::Breakpoint;
                    }
                    else if (bpRes.held_last_good)
                    {
                        ++g_espStats.coordHold;
                        g_coordinateDiagnostics.lastSource =
                            QingQingliyuanCoordinates::Source::LastGoodHold;
                    }
                    else
                    {
                        ++g_espStats.coordRoot;
                        g_coordinateDiagnostics.lastSource =
                            QingQingliyuanCoordinates::Source::Root;
                    }
                    ++g_coordinateDiagnostics.succeeded;
                    CountUnpackCoordinate();
                    g_coordinateDiagnostics.lastX = bpRes.x;
                    g_coordinateDiagnostics.lastY = bpRes.y;
                    g_coordinateDiagnostics.lastZ = bpRes.z;
                    return true;
                }
            }
        }

        // UDP 坐标表查询
        float udpX = 0.0f, udpY = 0.0f, udpZ = 0.0f;
        std::uint32_t udpMatchedId = 0;
        const bool udpLookupHit =
            config.udp_decrypt &&
            qingqingliyuan::udp::SharedCoordinates().Lookup(
                actor, udpX, udpY, udpZ, &udpMatchedId);
        const bool udpDecoding =
            qingqingliyuan::udp::SharedPipeline().GetStats().state ==
            qingqingliyuan::udp::PipelineState::Decoding;

        // 读取 Mesh ComponentToWorld（并按 FEncHandler 过滤密文）
        ++g_coordinateDiagnostics.mesh.attempted;
        FTransform meshTransform{};
        bool meshReadOk =
            IsPointer(mesh) &&
            ReadDriverMem(
                mesh + Offset::Mesh::Transform,
                &meshTransform,
                sizeof(meshTransform));
        bool meshEncrypted = false;
        if (meshReadOk)
        {
            uint32_t rawHandler = 0;
            std::memcpy(&rawHandler, meshTransform.TailPad, sizeof(rawHandler));
            const auto meshHandler =
                QingQingliyuanBreakpointDecrypt::DecodeFEncHandler(rawHandler);
            if (meshHandler.IsEncrypted())
            {
                meshEncrypted = true;
                meshReadOk = false;
            }
        }
        g_coordinateDiagnostics.mesh.readOk += meshReadOk;
        bool meshTransformOk = meshReadOk && IsFiniteTransformBasis(meshTransform);
        if (meshTransformOk)
        {
            Quat normalized = meshTransform.Rotation;
            const bool meshBasisOk =
                NormalizeQuaternion(normalized) &&
                IsPlausibleScale(meshTransform.Scale3D);
            if (meshBasisOk)
                meshTransform.Rotation = normalized;
            else
                meshTransformOk = false;
        }
        if (meshTransformOk)
        {
            component = meshTransform;
        }
        else
        {
            component = {};
            component.Rotation.w = 1.0f;
            component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
        }

        const bool meshTranslationOk =
            meshReadOk &&
            dfm::coord::IsReasonableCoordinate(
                {meshTransform.Translation.x,
                 meshTransform.Translation.y,
                 meshTransform.Translation.z});
        const bool meshPositionOk = meshTransformOk && meshTranslationOk;
        g_coordinateDiagnostics.mesh.valid += meshPositionOk;
        if (meshTranslationOk)
            ++g_espStats.coordMeshValid;

        // 读取 RootComponent ComponentToWorld（并按 FEncHandler 过滤密文，密文时尝试 FEncVector/Copy）
        FTransform rootTransform{};
        if (rootPointerValid)
            ++g_coordinateDiagnostics.root.attempted;
        bool rootReadOk = rootPointerValid &&
            ReadDriverMem(root + Offset::Component::Transform,
                          &rootTransform, sizeof(rootTransform));
        bool rootEncrypted = false;
        if (rootReadOk)
        {
            uint32_t rawHandler = 0;
            std::memcpy(&rawHandler, rootTransform.TailPad, sizeof(rawHandler));
            const auto rootHandler =
                QingQingliyuanBreakpointDecrypt::DecodeFEncHandler(rawHandler);
            if (rootHandler.IsEncrypted())
            {
                rootEncrypted = true;
                rootReadOk = false;
                QingQingliyuanBreakpointDecrypt::FEncVectorData encVec{};
                if (QingQingliyuanBreakpointDecrypt::ReadFEncVector(
                        root + QingQingliyuanBreakpointDecrypt::kCompEncVectorOff, encVec) &&
                    !encVec.handler.IsEncrypted() &&
                    dfm::coord::IsReasonableCoordinate({encVec.xyz[0], encVec.xyz[1], encVec.xyz[2]}))
                {
                    rootTransform = {};
                    rootTransform.Rotation.w = 1.0f;
                    rootTransform.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                    rootTransform.Translation = Vector3{encVec.xyz[0], encVec.xyz[1], encVec.xyz[2]};
                    rootReadOk = true;
                }
            }
        }
        g_coordinateDiagnostics.root.readOk += rootReadOk;
        const bool rootTransformBasisOk =
            rootReadOk && IsFiniteTransformBasis(rootTransform);
        const bool rootTranslationOk =
            rootReadOk &&
            dfm::coord::IsReasonableCoordinate(
                {rootTransform.Translation.x,
                 rootTransform.Translation.y,
                 rootTransform.Translation.z});
        const bool rootTransformPositionOk =
            rootTransformBasisOk && rootTranslationOk;
        g_coordinateDiagnostics.root.valid += rootTransformPositionOk;
        if (rootTranslationOk)
            ++g_espStats.coordRootValid;

        // 读取 AActor::ReplicatedMovement.Location（并按 FEncHandler 过滤密文）
        Vector3 repPos{};
        bool repReadOk =
            ReadDriverMem(actor + Offset::RepMovement::LocationAbs, &repPos, sizeof(repPos));
        bool repEncrypted = false;
        if (repReadOk)
        {
            QingQingliyuanBreakpointDecrypt::FEncHandler repHandler{};
            if (QingQingliyuanBreakpointDecrypt::ReadFEncHandler(
                    actor + Offset::RepMovement::LocationHandlerAbs, repHandler) &&
                repHandler.IsEncrypted())
            {
                repEncrypted = true;
                repReadOk = false;
            }
        }

        // 优先走 DFM 坐标管线（不再用 V14 的旧 candidate 覆盖）
        if (config.dfm_coord_mapping)
        {
            dfm::coord::MappingInput mapIn{};
            mapIn.actor = actor;
            mapIn.root = root;
            mapIn.mesh = mesh;
            mapIn.observer = {observer.x, observer.y, observer.z};
            mapIn.frameIndex = g_coordinateFrame;
            mapIn.sessionId = worldSession;
            mapIn.regionCode = config.dfm_region;
            mapIn.coordinateCompensation = static_cast<float>(config.coordinate_compensation);
            mapIn.allowJumpSuppression = config.dfm_jump_suppress;
            mapIn.allowLastGoodHold = config.dfm_last_good_hold;
            mapIn.jumpThresholdCm = static_cast<float>(config.dfm_jump_threshold_cm);
            mapIn.holdMaxFrames = static_cast<std::uint32_t>(config.dfm_hold_max_frames);
            mapIn.sourcePriorityMode = config.dfm_coord_priority;
            mapIn.enableCoordLog = config.dfm_coord_log;
            mapIn.udpEnabled = config.udp_decrypt;
            mapIn.udpRunningOk = udpDecoding;
            mapIn.coordInterpEnabled =
                config.coordinate_decrypt || config.dfm_coord_interpreter;

            if (config.udp_priority && udpLookupHit && udpDecoding)
            {
                mapIn.udpInterpreter = {true, {udpX, udpY, udpZ}, false};
            }
            // 原生 DFM 坐标解释器若未就绪，不把中间值注入 coordInterpreter
            mapIn.coordInterpreter = {false, {}, false};
            if (repReadOk)
            {
                mapIn.replicatedMovement = {true, {repPos.x, repPos.y, repPos.z}, false};
            }
            if (rootReadOk)
            {
                mapIn.rootComponent = {
                    true,
                    {rootTransform.Translation.x,
                     rootTransform.Translation.y,
                     rootTransform.Translation.z},
                    rootTransformBasisOk};
            }
            if (meshReadOk)
            {
                mapIn.meshComponent = {
                    true,
                    {meshTransform.Translation.x,
                     meshTransform.Translation.y,
                     meshTransform.Translation.z},
                    meshTransformOk};
            }

            const dfm::coord::MappingResult mapped =
                dfm::coord::SharedMapping().Resolve(mapIn);
            if (!mapped.valid)
            {
                ++g_espStats.coordFail;
                if (bpEncryptedDetected || meshEncrypted || rootEncrypted || repEncrypted ||
                    mapped.rejectReason == dfm::coord::RejectReason::Range ||
                    mapped.rejectReason == dfm::coord::RejectReason::Nan ||
                    !rootPointerValid)
                {
                    ++g_espStats.coordSuspect;
                }
                ++g_coordinateDiagnostics.failed;
                return false;
            }

            component.Translation = Vector3{
                mapped.position.x,
                mapped.position.y,
                mapped.position.z};
            if (config.udp_decrypt &&
                mapped.source != dfm::coord::CoordinateSource::DfmUdpInterpreter)
            {
                qingqingliyuan::udp::SharedCoordinates().Associate(
                    actor,
                    component.Translation.x,
                    component.Translation.y,
                    component.Translation.z,
                    400.0f);
            }

            result.memoryFallback =
                mapped.source != dfm::coord::CoordinateSource::MeshComponentToWorld;
            // 无有效 Mesh 骨骼基（或来自 UDP/Hold）时使用统一胶囊体，避免错误骨骼矩阵画飞
            result.udp = !meshTransformOk ||
                mapped.source == dfm::coord::CoordinateSource::DfmUdpInterpreter;

            ++g_espStats.coordOk;
            ++g_coordinateDiagnostics.succeeded;
            CountUnpackCoordinate();

            switch (mapped.source)
            {
            case dfm::coord::CoordinateSource::DfmUdpInterpreter:
                ++g_espStats.coordUdp;
                if (udpLookupHit)
                {
                    ++g_udpCoordHits;
                    g_udpMatchedIds.insert(udpMatchedId);
                }
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::Udp;
                break;
            case dfm::coord::CoordinateSource::CoordinateDfmInterpreter:
                ++g_espStats.coordInterp;
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::CoordInterp;
                break;
            case dfm::coord::CoordinateSource::RootComponent:
                ++g_espStats.coordRoot;
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::Root;
                ++g_coordinateDiagnostics.root.selected;
                break;
            case dfm::coord::CoordinateSource::MeshComponentToWorld:
                ++g_espStats.coordMesh;
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::Mesh;
                ++g_coordinateDiagnostics.mesh.selected;
                break;
            case dfm::coord::CoordinateSource::ReplicatedMovement:
                ++g_espStats.coordRep;
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::RepMovement;
                break;
            case dfm::coord::CoordinateSource::LastGoodHold:
                ++g_espStats.coordHold;
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::LastGoodHold;
                break;
            default:
                g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::None;
                break;
            }
            g_coordinateDiagnostics.lastX = mapped.position.x;
            g_coordinateDiagnostics.lastY = mapped.position.y;
            g_coordinateDiagnostics.lastZ = mapped.position.z;
            return true;
        }

        // 未启用 DFM 坐标映射开关时的兜底路径（仍严格执行范围与有限性校验）
        const bool repValid =
            repReadOk &&
            dfm::coord::IsReasonableCoordinate({repPos.x, repPos.y, repPos.z});
        if (config.udp_decrypt && config.udp_priority && udpLookupHit &&
            dfm::coord::IsReasonableCoordinate({udpX, udpY, udpZ}))
        {
            component = {};
            component.Rotation.w = 1.0f;
            component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
            component.Translation = Vector3{
                udpX, udpY, udpZ + static_cast<float>(config.coordinate_compensation)};
            result.memoryFallback = true;
            result.udp = true;
            ++g_espStats.coordOk;
            ++g_espStats.coordUdp;
            ++g_coordinateDiagnostics.succeeded;
            CountUnpackCoordinate();
            ++g_udpCoordHits;
            g_udpMatchedIds.insert(udpMatchedId);
            g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::Udp;
            g_coordinateDiagnostics.lastX = component.Translation.x;
            g_coordinateDiagnostics.lastY = component.Translation.y;
            g_coordinateDiagnostics.lastZ = component.Translation.z;
            return true;
        }
        if (repValid)
        {
            component.Translation = Vector3{
                repPos.x, repPos.y, repPos.z + static_cast<float>(config.coordinate_compensation)};
            result.memoryFallback = true;
            result.udp = !meshTransformOk;
            ++g_espStats.coordOk;
            ++g_espStats.coordRep;
            ++g_coordinateDiagnostics.succeeded;
            CountUnpackCoordinate();
            g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::RepMovement;
            g_coordinateDiagnostics.lastX = component.Translation.x;
            g_coordinateDiagnostics.lastY = component.Translation.y;
            g_coordinateDiagnostics.lastZ = component.Translation.z;
            return true;
        }
        if (rootTranslationOk)
        {
            component.Translation = Vector3{
                rootTransform.Translation.x,
                rootTransform.Translation.y,
                rootTransform.Translation.z + static_cast<float>(config.coordinate_compensation)};
            result.memoryFallback = true;
            result.udp = !meshTransformOk;
            ++g_espStats.coordOk;
            ++g_espStats.coordRoot;
            ++g_coordinateDiagnostics.succeeded;
            ++g_coordinateDiagnostics.root.selected;
            CountUnpackCoordinate();
            g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::Root;
            g_coordinateDiagnostics.lastX = component.Translation.x;
            g_coordinateDiagnostics.lastY = component.Translation.y;
            g_coordinateDiagnostics.lastZ = component.Translation.z;
            return true;
        }
        if (meshTranslationOk)
        {
            component.Translation = Vector3{
                meshTransform.Translation.x,
                meshTransform.Translation.y,
                meshTransform.Translation.z + static_cast<float>(config.coordinate_compensation)};
            result.memoryFallback = false;
            result.udp = !meshTransformOk;
            ++g_espStats.coordOk;
            ++g_espStats.coordMesh;
            ++g_coordinateDiagnostics.succeeded;
            ++g_coordinateDiagnostics.mesh.selected;
            CountUnpackCoordinate();
            g_coordinateDiagnostics.lastSource = QingQingliyuanCoordinates::Source::Mesh;
            g_coordinateDiagnostics.lastX = component.Translation.x;
            g_coordinateDiagnostics.lastY = component.Translation.y;
            g_coordinateDiagnostics.lastZ = component.Translation.z;
            return true;
        }

        ++g_espStats.coordFail;
        ++g_espStats.coordSuspect;
        ++g_coordinateDiagnostics.failed;
        return false;
    }

    bool ReadBones(
        uintptr_t mesh,
        const FTransform &component,
        const Projection &projection,
        BoneData &bones,
        Vector3 &position,
        const Vector3 *anchor = nullptr)
    {
        MyTArray boneArray =
            driver->read<MyTArray>(mesh + Offset::Mesh::BoneArray);
        if (!IsPointer(boneArray.address))
        {
            boneArray =
                driver->read<MyTArray>(
                    mesh + Offset::Mesh::BoneArray);
        }
        if (!IsPointer(boneArray.address) ||
            boneArray.count < 65 ||
            boneArray.count > 1024)
        {
            return false;
        }

        std::array<uint8_t, kBoneBytes> buffer{};
        if (!ReadDriverMem(
                boneArray.address,
                buffer.data(),
                buffer.size()))
        {
            return false;
        }

        FMatrix componentMatrix = TransformToMatrix(component);
        FTransform anchorLocal{};
        bool anchorReady = anchor != nullptr;
        if (anchorReady)
        {
            std::memcpy(
                &anchorLocal,
                buffer.data() +
                    static_cast<size_t>(kBoneIndices[Pelvis]) *
                        kBoneStride,
                sizeof(anchorLocal));
            anchorReady = IsFiniteTransform(anchorLocal) &&
                          IsWorldVector(*anchor);
        }
        if (anchorReady)
        {
            // Match the full-source flow: keep Mesh rotation/scale and
            // solve only ComponentToWorld translation so pelvis (bone 1)
            // lands exactly on the capsule/root anchor.
            componentMatrix.M[3][0] =
                anchor->x -
                (anchorLocal.Translation.x * componentMatrix.M[0][0] +
                 anchorLocal.Translation.y * componentMatrix.M[1][0] +
                 anchorLocal.Translation.z * componentMatrix.M[2][0]);
            componentMatrix.M[3][1] =
                anchor->y -
                (anchorLocal.Translation.x * componentMatrix.M[0][1] +
                 anchorLocal.Translation.y * componentMatrix.M[1][1] +
                 anchorLocal.Translation.z * componentMatrix.M[2][1]);
            componentMatrix.M[3][2] =
                anchor->z -
                (anchorLocal.Translation.x * componentMatrix.M[0][2] +
                 anchorLocal.Translation.y * componentMatrix.M[1][2] +
                 anchorLocal.Translation.z * componentMatrix.M[2][2]);
        }
        for (size_t slot = 0; slot < kBoneIndices.size(); ++slot)
        {
            FTransform local{};
            std::memcpy(
                &local,
                buffer.data() +
                    static_cast<size_t>(kBoneIndices[slot]) * kBoneStride,
                sizeof(local));
            if (!IsFiniteTransform(local))
                return false;

            FMatrix worldMatrix =
                MatrixMulti(
                    TransformToMatrix(local),
                    componentMatrix);
            bones.world[slot] = MarixToVector(worldMatrix);
            ProjectedPoint projected =
                Project(bones.world[slot], projection);
            bones.screen[slot] = projected.screen;
            bones.depth[slot] = projected.depth;
        }
        // The first world point in the sample's 0x141-byte render record is
        // bone 32 (Head), not ComponentToWorld.Translation.  That same point
        // drives the main projection-validity test, distance and edge arrow.
        position = bones.world[Head];
        return true;
    }

    bool PreparePlayer(
        const ActorRecord &actorRecord,
        const FrameContext &frame,
        PlayerData &player)
    {
        uintptr_t actor = actorRecord.actor;
        if (actor == frame.pawn)
        {
            return false;
        }

        // v11：自定义类名过滤（逗号分隔，子串匹配）；默认关闭 = 全画。
        if (config.class_filter_enable && !config.class_filter.empty())
        {
            bool matched = false;
            const std::string &filter = config.class_filter;
            size_t begin = 0;
            while (begin <= filter.size())
            {
                const size_t comma = filter.find(',', begin);
                std::string token = filter.substr(
                    begin,
                    comma == std::string::npos
                        ? std::string::npos
                        : comma - begin);
                const size_t first = token.find_first_not_of(" \t\r\n");
                const size_t last = token.find_last_not_of(" \t\r\n");
                if (first != std::string::npos)
                    token = token.substr(first, last - first + 1);
                else
                    token.clear();
                if (!token.empty() &&
                    actorRecord.className.find(token) != std::string::npos)
                {
                    matched = true;
                    break;
                }
                if (comma == std::string::npos)
                    break;
                begin = comma + 1;
            }
            if (!matched)
                return false;
        }

        player.actor = actor;
        player.mesh =
            driver->read<uintptr_t>(
                actor + Offset::Actor::Mesh);
        // v10：Mesh/Health 偏移在本赛季会漂移，不再作为硬门槛。
        // 类名含 Character/Pawn 的对象即使 Mesh 读不到也继续，
        // ReadPlayerTransform 会用 RootComponent 位置兜底画方框。
        if (!IsPointer(player.mesh) &&
            actorRecord.className.find("Character") == std::string::npos &&
            actorRecord.className.find("Pawn") == std::string::npos)
        {
            return false;
        }
        if (!ReadHealth(actor, player.health, player.maxHealth))
        {
            player.health = 100.0f;
            player.maxHealth = 100.0f;
        }
        player.playerState =
            driver->read<uintptr_t>(
                actor + Offset::Actor::PlayerState);
        const uint8_t stateDead =
            IsPointer(player.playerState)
                ? driver->read<uint8_t>(
                    player.playerState + Offset::PlayerState::DeathState)
                : 0;
        player.down =
            player.health <= 0.0f ||
            (stateDead & 1u) != 0u;
        if (player.down)
            return false;
        const std::string actorClassName =
            !actorRecord.className.empty()
                ? actorRecord.className
                : DFMEspRuntime::GetActorClassName(actor);
        const bool classIsAi = IsAiClassName(actorClassName);
        uint32_t botValue = 0;
        const bool botReadOk = driver->read(
            actor + Offset::Actor::BotValue, &botValue, sizeof(botValue));
        constexpr uint32_t kBotMask =
            static_cast<uint32_t>(Offset::Constants::BOT_IDENTIFIER);
        const bool bitIsBot = botReadOk &&
            (((botValue & kBotMask) != 0u) || (botValue == kBotMask));
        player.isBot = classIsAi || bitIsBot;

        {
            static std::unordered_map<uintptr_t, uint64_t> loggedBotActors;
            static size_t totalBotLogs = 0;
            if (loggedBotActors.size() > 256)
                loggedBotActors.clear();
            const uint64_t packedState =
                (static_cast<uint64_t>(classIsAi ? 1u : 0u) << 33) |
                (static_cast<uint64_t>(botReadOk ? 1u : 0u) << 32) |
                botValue;
            auto itLog = loggedBotActors.find(actor);
            if (totalBotLogs < 64 &&
                (itLog == loggedBotActors.end() || itLog->second != packedState))
            {
                loggedBotActors[actor] = packedState;
                ++totalBotLogs;
                EMU_LOGI("player-bot-check: actor=0x%llX class=%s classIsAi=%d "
                         "ps=0x%llX read_ok=%d botValue=0x%X(%u) mask=0x%X bitIsBot=%d isBot=%d",
                         static_cast<unsigned long long>(actor),
                         actorClassName.c_str(),
                         classIsAi ? 1 : 0,
                         static_cast<unsigned long long>(player.playerState),
                         botReadOk ? 1 : 0,
                         botValue,
                         botValue,
                         kBotMask,
                         bitIsBot ? 1 : 0,
                         player.isBot ? 1 : 0);
            }
        }

        if (config.ignore_bot && player.isBot)
            return false;
        bool isBossAi = false;
        const std::string aiTag = SpecialAiTag(actorClassName, isBossAi);
        if (config.dfm_boss_ai_highlight && isBossAi)
            player.color = 0xFF00A5FF; // 橙金高亮 Boss AI
        else
            player.color = player.isBot ? kBotColor : kPlayerColor;

        if (player.isBot && !IsPointer(player.playerState))
        {
            uintptr_t name = BotNameAddress(actor);
            std::string baseName =
                name
                    ? DFMEspRuntime::ReadUtf16(name, 32)
                    : "人机";
            player.name = (config.identity && !aiTag.empty())
                ? (aiTag + " " + baseName)
                : baseName;
        }
        else
        {
            const uintptr_t teamComponent =
                driver->read<uintptr_t>(
                    player.actor + Offset::Actor::TeamMgrComponent);
            player.team = IsPointer(teamComponent)
                ? driver->read<int>(
                    teamComponent + Offset::TeamComponent::TeamID)
                : driver->read<int>(
                    player.playerState + Offset::PlayerState::TeamID);
            if (frame.team != 0 && player.team == frame.team &&
                !config.teammate &&
                !config.shooting_range_mode)
                return false;

            uint8_t exitState =
                driver->read<uint8_t>(
                    player.playerState + Offset::PlayerState::ExitStatus);
            if (exitState == 3)
                return false;

            if (config.large_battlefield_mode)
            {
                int camp =
                    driver->read<int>(
                        player.playerState + Offset::PlayerState::Camp);
                if (frame.camp != 0 && camp == frame.camp &&
                    !config.teammate &&
                    !config.shooting_range_mode)
                    return false;
            }

            int64_t heroId =
                driver->read<int64_t>(
                    player.playerState + Offset::PlayerState::HeroID);
            std::string displayName =
                ReadFString(
                    player.playerState + Offset::PlayerState::NamePtr);

            player.name =
                std::to_string(player.team) + ". " +
                HeroTag(heroId) +
                displayName;
        }
        return true;
    }

    bool FinishPlayer(
        const FrameContext &frame,
        PlayerData &player,
        const FTransform &component)
    {
        // 统一按 DFM 实体胶囊/脚底原点锚定：
        // - 有有效 Mesh 骨骼基时，将 Pelvis 锚定到最终有效坐标 player.actorPosition，
        //   使骨骼/方框/血条共用同一最终坐标与同一帧相机矩阵；
        // - 无有效骨骼基或读取失败时，构造以该最终坐标为胶囊中心的统一胶囊点集，仅画框与血条。
        if (!player.udpPosition &&
            ReadBones(
                player.mesh,
                component,
                frame.projection,
                player.bones,
                player.position,
                &player.actorPosition))
        {
            // 骨骼模式下，以骨骼和同一帧矩阵正常投影
        }
        else
        {
            player.udpPosition = true;
            const Vector3 anchor = component.Translation;
            if (!dfm::coord::IsReasonableCoordinate({anchor.x, anchor.y, anchor.z}))
                return false;
            const Vector3 headWorld{
                anchor.x,
                anchor.y,
                anchor.z + player.capsuleHalfHeight * 0.85f};
            const Vector3 footWorld{
                anchor.x,
                anchor.y,
                anchor.z - player.capsuleHalfHeight};
            player.bones.world[Pelvis] = anchor;
            player.bones.world[Head] = headWorld;
            player.bones.world[Neck] = Vector3{
                anchor.x,
                anchor.y,
                anchor.z + player.capsuleHalfHeight * 0.65f};
            player.bones.world[LeftFoot] = footWorld;
            player.bones.world[RightFoot] = footWorld;
            for (size_t slot = 0; slot < BoneSlotCount; ++slot)
            {
                if (slot == Pelvis || slot == Head || slot == Neck ||
                    slot == LeftFoot || slot == RightFoot)
                {
                    continue;
                }
                player.bones.world[slot] = anchor;
            }
            for (size_t slot = 0; slot < BoneSlotCount; ++slot)
            {
                const ProjectedPoint projected =
                    Project(player.bones.world[slot], frame.projection);
                player.bones.screen[slot] = projected.screen;
                player.bones.depth[slot] = projected.depth;
            }
            player.position = player.bones.world[Head];
        }

        player.bones.blocked.fill(true);

        player.positionScreen =
            Project(player.position, frame.projection);
        player.distance =
            getDistance3d(
                frame.view.Location,
                player.position) /
            100.0f;
        if (!std::isfinite(player.distance))
            return false;

        if (config.aimbot || config.dfm_coord_assist)
        {
            uintptr_t movement =
                driver->read<uintptr_t>(
                    player.actor +
                    Offset::Actor::CharacterMovement);
            if (IsPointer(movement))
            {
                driver->read(
                    movement +
                        Offset::Movement::VelocityX,
                    &player.velocity,
                    sizeof(player.velocity));
                if (!IsFiniteVector(player.velocity))
                    player.velocity = {};
            }
        }

        if (!player.isBot)
        {
            const uintptr_t weaponRoot =
                driver->read<uintptr_t>(player.actor + 0x1020);
            const uintptr_t weaponData = IsPointer(weaponRoot)
                ? driver->read<uintptr_t>(weaponRoot + 0x588)
                : 0;
            const uintptr_t weapon = IsPointer(weaponData)
                ? weaponData
                : driver->read<uintptr_t>(
                    player.actor + Offset::Actor::WeaponPtr);
            if (IsPointer(weapon))
            {
                uint64_t weaponId = IsPointer(weaponData)
                    ? driver->read<uint64_t>(weapon + 0x838)
                    : driver->read<uint64_t>(
                        weapon + Offset::Weapon::WeaponID);
                const char *weaponName =
                    DFMLootEsp::FindItemName(weaponId);
                if (weaponName)
                    player.weapon = weaponName;
            }

            player.equipment = ReadEquipment(player.actor);
            player.weight = ReadWeight(player.actor);
        }
        player.aimReady = true;
        return true;
    }

    float PlayerSpan(
        const PlayerData &player,
        float multiplier)
    {
        const ImVec2 &head = player.bones.screen[Head];
        const ImVec2 &feet = player.bones.screen[Pelvis];
        return std::max(
                   std::fabs(head.x - feet.x),
                   std::fabs(head.y - feet.y)) *
               multiplier;
    }

    void DrawInfo(ImDrawList *draw, const PlayerData &player)
    {
        constexpr float lineHeight = 20.0f;
        float y = player.bones.screen[Head].y - lineHeight;
        const float x = player.bones.screen[Head].x;

        if (config.distance)
        {
            y -= lineHeight;
            char text[24]{};
            std::snprintf(
                text,
                sizeof(text),
                "%dm",
                static_cast<int>(player.distance));
            DrawCenteredText(draw, ImVec2(x, y), text);
        }
        if (config.name)
        {
            y -= lineHeight;
            DrawCenteredText(draw, ImVec2(x, y), player.name);
        }
        if (config.avatar)
        {
            const float radius = std::clamp(
                static_cast<float>(config.avatar_size) * 0.45f, 6.0f, 36.0f);
            const ImVec2 badgeCenter(x, y - lineHeight * 0.6f - radius);
            draw->AddCircleFilled(badgeCenter, radius, 0xCC191D26);
            draw->AddCircle(badgeCenter, radius, player.color, 0, 1.5f);
            char badgeText[8]{};
            if (player.isBot)
                std::snprintf(badgeText, sizeof(badgeText), "AI");
            else
                std::snprintf(badgeText, sizeof(badgeText), "%d", player.team);
            DrawCenteredText(draw, ImVec2(badgeCenter.x, badgeCenter.y - 8.0f), badgeText, player.color);
            y -= (radius * 2.0f + 4.0f);
        }
        if (config.equipment && !player.isBot)
        {
            const ImVec2 equipmentAnchor(
                x, y - lineHeight);
            if (DrawEquipmentLevels(
                    draw,
                    equipmentAnchor,
                    player.equipment))
            {
                y -= lineHeight;
            }
            if (static_cast<int>(player.distance) <= 149)
            {
                const ImVec2 durabilityAnchor(
                    x, y - lineHeight);
                if (DrawEquipmentDurability(
                        draw,
                        durabilityAnchor,
                        player.equipment))
                {
                    y -= lineHeight;
                }
            }
        }
        if (config.weight &&
            !player.isBot &&
            player.weight >= 1.0f)
        {
            y -= lineHeight;
            char text[24]{};
            std::snprintf(
                text,
                sizeof(text),
                "%dkg",
                static_cast<int>(player.weight));
            DrawCenteredText(draw, ImVec2(x, y), text);
        }
        if (config.weapon &&
            !player.isBot &&
            !player.weapon.empty())
        {
            DrawCenteredText(
                draw,
                ImVec2(
                    player.bones.screen[Pelvis].x,
                    player.bones.screen[Pelvis].y +
                        PlayerSpan(player, 1.4f) +
                        4.0f),
                player.weapon);
        }
    }

    ImU32 BoneColor(const PlayerData &player, BoneSlot endpoint)
    {
        if (config.visualize && !player.bones.blocked[endpoint])
            return kVisibleColor;
        return player.color;
    }

    void DrawBoneLine(
        ImDrawList *draw,
        const PlayerData &player,
        BoneSlot from,
        BoneSlot to,
        BoneSlot visibilityProbe)
    {
        draw->AddLine(
            player.bones.screen[from],
            player.bones.screen[to],
            BoneColor(player, visibilityProbe),
            std::clamp(config.dfm_box_thickness, 1.0f, 4.0f));
    }

    void DrawSkeleton(
        ImDrawList *draw,
        const PlayerData &player)
    {
        const float lineWidth = std::clamp(config.dfm_box_thickness, 1.0f, 4.0f);
        const float headRadius =
            std::fabs(
                player.bones.screen[Head].y -
                player.bones.screen[Neck].y) *
            1.1f;
        draw->AddCircle(
            player.bones.screen[Head],
            headRadius,
            BoneColor(player, Head),
            0,
            lineWidth);

        // The sample calls a pelvis ray but deliberately does not consume it:
        // neck -> pelvis reuses the neck ray; every other segment uses its
        // destination endpoint ray.
        DrawBoneLine(draw, player, Neck, Pelvis, Neck);
        DrawBoneLine(draw, player, Neck, LeftShoulder, LeftShoulder);
        DrawBoneLine(draw, player, Neck, RightShoulder, RightShoulder);
        DrawBoneLine(draw, player, Pelvis, LeftHip, LeftHip);
        DrawBoneLine(draw, player, Pelvis, RightHip, RightHip);

        DrawBoneLine(draw, player, LeftShoulder, LeftElbow, LeftElbow);
        DrawBoneLine(draw, player, LeftElbow, LeftHand, LeftHand);
        DrawBoneLine(draw, player, RightShoulder, RightElbow, RightElbow);
        DrawBoneLine(draw, player, RightElbow, RightHand, RightHand);

        DrawBoneLine(draw, player, LeftHip, LeftKnee, LeftKnee);
        DrawBoneLine(draw, player, LeftKnee, LeftFoot, LeftFoot);
        DrawBoneLine(draw, player, RightHip, RightKnee, RightKnee);
        DrawBoneLine(draw, player, RightKnee, RightFoot, RightFoot);
    }

    void DrawBox(
        ImDrawList *draw,
        const PlayerData &player)
    {
        float span = PlayerSpan(player, 1.4f);
        float halfWidth = span * 0.65f;
        const ImVec2 &feet = player.bones.screen[Pelvis];
        ImVec2 minimum(
            feet.x - halfWidth,
            feet.y - span);
        ImVec2 maximum(
            minimum.x + halfWidth * 2.0f,
            minimum.y + span * 2.0f);
        ImVec2 topRight(maximum.x, minimum.y);
        ImVec2 bottomLeft(minimum.x, maximum.y);
        const float lineWidth = std::clamp(config.dfm_box_thickness, 1.0f, 4.0f);
        draw->AddLine(minimum, topRight, player.color, lineWidth);
        draw->AddLine(topRight, maximum, player.color, lineWidth);
        draw->AddLine(maximum, bottomLeft, player.color, lineWidth);
        draw->AddLine(bottomLeft, minimum, player.color, lineWidth);
    }

    void DrawHealth(
        ImDrawList *draw,
        const PlayerData &player)
    {
        if (player.maxHealth <= 0.0f)
            return;

        float ratio =
            std::clamp(
                player.health / player.maxHealth,
                0.0f,
                1.0f);

        if (config.health_bar)
        {
            float span = PlayerSpan(player, 1.3f);
            float height = span * 2.0f;
            const ImVec2 &feet = player.bones.screen[Pelvis];
            float x = feet.x - span * 0.65f - 9.0f;
            float y = feet.y - span;

            draw->AddRectFilled(
                ImVec2(x, y),
                ImVec2(x + 4.0f, y + height),
                kHealthBackground);

            float filled = height * ratio;
            draw->AddRectFilled(
                ImVec2(x, y + height - filled),
                ImVec2(x + 4.0f, y + height),
                kVisibleColor);
        }

        if (config.health_ring)
        {
            const ImVec2 center = player.bones.screen[Head];
            const float radius = std::clamp(
                std::fabs(player.bones.screen[Head].y - player.bones.screen[Neck].y) * 1.45f,
                8.0f, 32.0f);
            constexpr float kPi = 3.14159265f;
            draw->AddCircle(center, radius, kHealthBackground, 24, 2.5f);
            draw->PathClear();
            draw->PathArcTo(
                center,
                radius,
                -kPi * 0.5f,
                -kPi * 0.5f + 2.0f * kPi * ratio,
                24);
            draw->PathStroke(kVisibleColor, 0, 2.5f);
        }
    }

    void DrawOffscreenArrow(
        ImDrawList *draw,
        const PlayerData &player)
    {
        float centerX = abs_ScreenX * 0.5f;
        float centerY = abs_ScreenY * 0.5f;
        float dx = player.positionScreen.screen.x - centerX;
        float dy = player.positionScreen.screen.y - centerY;
        float length = std::sqrt(dx * dx + dy * dy);
        if (length < 1.0f)
            return;

        dx /= length;
        dy /= length;
        float edgeDistance = 1000000000.0f;

        if (dx != 0.0f)
        {
            float edgeX =
                dx > 0.0f
                    ? static_cast<float>(abs_ScreenX - 50)
                    : 50.0f;
            float distance = (edgeX - centerX) / dx;
            if (distance > 0.0f)
                edgeDistance = distance;
        }
        if (dy != 0.0f)
        {
            float edgeY =
                dy > 0.0f
                    ? static_cast<float>(abs_ScreenY - 50)
                    : 50.0f;
            float distance = (edgeY - centerY) / dy;
            if (distance > 0.0f && distance < edgeDistance)
                edgeDistance = distance;
        }
        if (edgeDistance >= 1000000000.0f)
            return;

        ImVec2 border(
            centerX + dx * edgeDistance,
            centerY + dy * edgeDistance);
        ImVec2 tip(
            border.x + dx * 20.0f,
            border.y + dy * 20.0f);
        ImVec2 left(
            border.x - dy * 10.0f,
            border.y + dx * 10.0f);
        ImVec2 right(
            border.x + dy * 10.0f,
            border.y - dx * 10.0f);
        draw->AddTriangleFilled(tip, left, right, player.color);
    }

    bool IsPlayerOnScreen(const PlayerData &player)
    {
        const ImVec2 &pelvis = player.bones.screen[Pelvis];
        return player.positionScreen.depth >= 1.0f &&
               InsideScreen(player.positionScreen.screen) &&
               pelvis.x > -200.0f &&
               pelvis.x < static_cast<float>(abs_ScreenX + 200) &&
               pelvis.y > -200.0f &&
               pelvis.y < static_cast<float>(abs_ScreenY + 200);
    }

    void DrawPlayerRecord(
        ImDrawList *draw,
        const PlayerData &player)
    {
        if (!IsPlayerOnScreen(player))
        {
            if (config.outofscreen)
                DrawOffscreenArrow(draw, player);
            return;
        }

        if (config.line)
        {
            draw->AddLine(
                ImVec2(
                    abs_ScreenX * 0.5f,
                    0.0f),
                ImVec2(
                    player.bones.screen[Head].x,
                    player.bones.screen[Head].y - 100.0f),
                player.color);
        }

        DrawInfo(draw, player);

        if (player.udpPosition)
        {
            // 无骨骼时以同一最终坐标的胶囊中心/头点统一画框、中心线与血条
            const ImVec2 &head = player.bones.screen[Head];
            const ImVec2 &feet = player.bones.screen[LeftFoot];
            draw->AddCircleFilled(head, 3.5f, player.color);
            draw->AddCircleFilled(feet, 2.5f, player.color);
            if (config.box && !player.down)
                DrawBox(draw, player);
        }
        else
        {
            if (config.bone && !player.down)
                DrawSkeleton(draw, player);
            if (config.box && !player.down)
                DrawBox(draw, player);
        }
        if (config.health)
            DrawHealth(draw, player);
    }

    void DrawRadarPlayer(
        ImDrawList *draw,
        const FrameContext &frame,
        const PlayerData &player);

    void DrawBigMapPlayer(
        ImDrawList *draw,
        const BigMapInfo &info,
        const PlayerData &player);



    void DrawRadarBackground(ImDrawList *draw)
    {
        if (!config.radar)
            return;

        ImGuiIO &io = ImGui::GetIO();
        if (config.radar_move && io.MouseDown[0])
        {
            int mouseX = static_cast<int>(io.MousePos.x);
            int mouseY = static_cast<int>(io.MousePos.y);
            if (ImGui::IsMouseClicked(0))
            {
                int offsetX = mouseX - config.radar_center_x;
                int offsetY = mouseY - config.radar_center_y;
                uint32_t distanceSquared =
                    static_cast<uint32_t>(offsetX) *
                        static_cast<uint32_t>(offsetX) +
                    static_cast<uint32_t>(offsetY) *
                        static_cast<uint32_t>(offsetY);
                if (distanceSquared <=
                    static_cast<uint32_t>(
                        kRadarRadius * kRadarRadius))
                {
                    g_radarDragOffsetX = offsetX;
                    g_radarDragOffsetY = offsetY;
                    g_radarDragging = true;
                    config.radar_center_x =
                        mouseX - g_radarDragOffsetX;
                    config.radar_center_y =
                        mouseY - g_radarDragOffsetY;
                }
            }
            else if (g_radarDragging)
            {
                config.radar_center_x =
                    mouseX - g_radarDragOffsetX;
                config.radar_center_y =
                    mouseY - g_radarDragOffsetY;
            }
        }
        else
        {
            g_radarDragging = false;
        }

        ApplyPresetRadarAnchor();
        ImVec2 center(
            static_cast<float>(config.radar_center_x),
            static_cast<float>(config.radar_center_y));
        draw->AddCircleFilled(
            center,
            static_cast<float>(kRadarRadius),
            IM_COL32(16, 18, 24, 150));
        draw->AddCircle(
            center,
            static_cast<float>(kRadarRadius),
            IM_COL32(255, 255, 255, 220),
            48,
            1.2f);
        const int nodes = std::clamp(config.radar_nodes, 0, 4);
        for (int ring = 1; ring < nodes; ++ring)
        {
            const float r = static_cast<float>(kRadarRadius) *
                            (static_cast<float>(ring) / static_cast<float>(nodes));
            draw->AddCircle(center, r, kRadarGridColor, 36, 1.0f);
        }
        draw->AddCircleFilled(center, 3.5f, IM_COL32(76, 194, 255, 255));
        draw->AddLine(
            ImVec2(
                center.x - static_cast<float>(kRadarRadius),
                center.y),
            ImVec2(
                center.x + static_cast<float>(kRadarRadius),
                center.y),
            kRadarGridColor);
        draw->AddLine(
            ImVec2(
                center.x,
                center.y - static_cast<float>(kRadarRadius)),
            ImVec2(
                center.x,
                center.y + static_cast<float>(kRadarRadius)),
            kRadarGridColor);
    }

    // UDP 坐标雷达点：把「没有匹配到 actor」的 UDP 坐标也画出来。
    // 内存遍历漏人 / 掉帧 / 距离超限时，解出来的位置依然在雷达上可见。
    void DrawUdpRadarDots(
        ImDrawList *draw,
        const FrameContext &frame)
    {
        if (!config.radar || !config.udp_decrypt)
            return;

        const std::vector<qingqingliyuan::udp::CoordSample> samples =
            qingqingliyuan::udp::SharedCoordinates().Snapshot(64);
        if (samples.empty())
            return;

        const ImVec2 radarCenter(
            static_cast<float>(config.radar_center_x),
            static_cast<float>(config.radar_center_y));
        const float angle =
            (frame.view.Rotation.Yaw - 90.0f) * 0.01745329238474369f;
        float sine = 0.0f;
        float cosine = 0.0f;
        ::sincosf(angle, &sine, &cosine);

        const float worldScale = ActiveRadarWorldScale();
        for (const qingqingliyuan::udp::CoordSample &sample : samples)
        {
            if (g_udpMatchedIds.count(sample.id) != 0)
                continue;
            const float deltaX =
                (frame.view.Location.x - sample.x) / worldScale;
            const float deltaY =
                (frame.view.Location.y - sample.y) / worldScale;
            float markerX = deltaY * sine + deltaX * cosine;
            float markerY = deltaY * cosine - deltaX * sine;
            const float markerDistance =
                std::sqrt(markerX * markerX + markerY * markerY);
            if (markerDistance > kRadarMarkerLimit)
            {
                markerX = markerX * kRadarMarkerLimit / markerDistance;
                markerY = markerY * kRadarMarkerLimit / markerDistance;
            }
            draw->AddCircleFilled(
                ImVec2(radarCenter.x + markerX, radarCenter.y + markerY),
                static_cast<float>(kUdpRadarMarkerRadius),
                kUdpRadarColor);
        }
    }

    // UDP 坐标屏上点：用当前相机把「未匹配到 actor」的 UDP 坐标投影到屏幕，
    // 直接看到人在哪（不依赖骨骼/方框链路）。超过 600m 的不画，避免噪声。
    // UDP 坐标屏上渲染：不依赖 actor 记录、不依赖骨骼矩阵。
    // 每个解出的坐标画「人形立杆（脚→头 180cm）+ 方框 + id/距离」，
    // 内存遍历漏人、掉帧、距离超限时依然能看到人在哪。
    void DrawUdpScreenDots(
        ImDrawList *draw,
        const FrameContext &frame)
    {
        if (!config.udp_decrypt)
            return;

        const std::vector<qingqingliyuan::udp::CoordSample> samples =
            qingqingliyuan::udp::SharedCoordinates().Snapshot(64);
        if (samples.empty())
            return;

        int drawn = 0;
        for (const qingqingliyuan::udp::CoordSample &sample : samples)
        {
            if (drawn >= kUdpMaxScreenDots)
                break;
            if (g_udpMatchedIds.count(sample.id) != 0)
                continue;

            const Vector3 feet{sample.x, sample.y, sample.z};
            if (!IsWorldVector(feet))
                continue;
            const float distance = getDistance3d(frame.view.Location, feet);
            if (!std::isfinite(distance) ||
                distance > kUdpUnmatchedMaxDistanceCm)
                continue;

            const Vector3 head{
                sample.x,
                sample.y,
                sample.z + kUdpBodyHeightCm};
            const ProjectedPoint feetPoint = Project(feet, frame.projection);
            const ProjectedPoint headPoint = Project(head, frame.projection);
            if (feetPoint.depth < 1.0f || headPoint.depth < 1.0f)
                continue;

            const ImVec2 feetScreen(feetPoint.screen.x, feetPoint.screen.y);
            const ImVec2 headScreen(headPoint.screen.x, headPoint.screen.y);
            if (!InsideScreen(feetScreen) && !InsideScreen(headScreen))
                continue;

            const float height =
                std::fabs(feetScreen.y - headScreen.y);
            if (!std::isfinite(height) || height < 2.0f)
                continue;
            const float halfWidth =
                std::max(height * 0.28f, kUdpMinBoxHalfWidth);

            draw->AddLine(headScreen, feetScreen, kUdpScreenColor, 1.6f);
            draw->AddCircleFilled(headScreen, 3.0f, kUdpScreenColor);
            if (config.box)
            {
                draw->AddRect(
                    ImVec2(headScreen.x - halfWidth, headScreen.y),
                    ImVec2(headScreen.x + halfWidth, feetScreen.y),
                    kUdpScreenColor,
                    0.0f,
                    0,
                    1.2f);
            }

            char label[64]{};
            std::snprintf(
                label,
                sizeof(label),
                "%08X  %.0fm",
                static_cast<unsigned int>(sample.id),
                distance / 100.0f);
            draw->AddText(
                ImVec2(headScreen.x + halfWidth + 3.0f,
                       headScreen.y - 4.0f),
                kUdpScreenColor,
                label);
            ++drawn;
        }
    }

    void DrawRadarPlayer(
        ImDrawList *draw,
        const FrameContext &frame,
        const PlayerData &player)
    {
        if (!config.radar)
            return;

        const float worldScale = ActiveRadarWorldScale();
        float deltaX =
            (frame.view.Location.x - player.position.x) /
            worldScale;
        float deltaY =
            (frame.view.Location.y - player.position.y) /
            worldScale;
        float angle =
            (frame.view.Rotation.Yaw - 90.0f) *
            0.01745329238474369f;
        float sine = 0.0f;
        float cosine = 0.0f;
        ::sincosf(angle, &sine, &cosine);

        int markerX =
            static_cast<int>(
                deltaY * sine +
                deltaX * cosine);
        int markerY =
            static_cast<int>(
                deltaY * cosine -
                deltaX * sine);
        uint32_t distanceSquared =
            static_cast<uint32_t>(
                static_cast<int64_t>(markerX) * markerX +
                static_cast<int64_t>(markerY) * markerY);
        float markerDistance =
            std::sqrt(static_cast<float>(distanceSquared));
        if (markerDistance > kRadarMarkerLimit)
        {
            markerX =
                static_cast<int>(
                    static_cast<float>(markerX) *
                    kRadarMarkerLimit /
                    markerDistance);
            markerY =
                static_cast<int>(
                    static_cast<float>(markerY) *
                    kRadarMarkerLimit /
                    markerDistance);
        }

        draw->AddCircleFilled(
            ImVec2(
                static_cast<float>(
                    config.radar_center_x + markerX),
                static_cast<float>(
                    config.radar_center_y + markerY)),
            ActiveRadarMarkerRadius(),
            player.color);
    }

    bool ReadLocalMapPosition(
        const FrameContext &frame,
        Vector3 &position)
    {


        uintptr_t root =
            driver->read<uintptr_t>(
                frame.pawn + Offset::Actor::RootComponent);
        if (!IsPointer(root) ||
            !driver->read(
                root + Offset::Component::Position,
                &position,
                sizeof(position)))
        {
            return false;
        }

        return IsWorldVector(position);
    }

    void DrawBigMapLocal(
        ImDrawList *draw,
        const FrameContext &frame,
        const BigMapInfo &info)
    {
        Vector3 position;
        if (!ReadLocalMapPosition(frame, position))
            return;

        ImVec2 point = ProjectBigMap(position, info);
        draw->AddCircleFilled(
            ImVec2(
                static_cast<float>(static_cast<int>(point.x)),
                static_cast<float>(static_cast<int>(point.y))),
            static_cast<float>(kBigMapLocalRadius),
            kBigMapLocalColor);
    }

    void DrawBigMapPlayer(
        ImDrawList *draw,
        const BigMapInfo &info,
        const PlayerData &player)
    {
        ImVec2 point =
            ProjectBigMap(player.actorPosition, info);
        if (!InsideBigMap(point))
            return;

        int x = static_cast<int>(point.x);
        int y = static_cast<int>(point.y);
        draw->AddCircleFilled(
            ImVec2(
                static_cast<float>(x),
                static_cast<float>(y)),
            ActiveBigMapMarkerRadius(),
            player.color);
        DrawCenteredText(
            draw,
            ImVec2(
                static_cast<float>(x),
                static_cast<float>(y - 20)),
            player.name,
            player.color,
            kBigMapTextSize);
    }
}

namespace QingQingliyuanCoordinates
{
    Diagnostics GetDiagnostics() noexcept { return g_coordinateDiagnostics; }
    const char *SourceName(Source source) noexcept
    {
        switch (source)
        {
        case Source::None: return "None";
        case Source::Mesh: return "Mesh transform";
        case Source::Root: return "Root transform";
        case Source::Udp: return "UDP decrypt";
        case Source::Emu: return "外部模拟解密";
        case Source::Breakpoint: return "断点解密";
        case Source::CoordInterp: return "CoordInterp";
        case Source::RepMovement: return "RepMovement";
        case Source::LastGoodHold: return "LastGoodHold";
        }
        return "Unknown";
    }
    void ResetDiagnostics() noexcept
    {
        g_coordinateDiagnostics = {};
        g_coordinateFrame = 0;
    }
}

namespace DFMPlayerEsp
{
    void Reset()
    {
        DFMAimbot::Reset();
        dfm::visibility::Reset();
        dfm::coord::SharedMapping().Reset();
        g_espStats = {};
        QingQingliyuanCoordinates::ResetDiagnostics();
        g_udpMatchedIds.clear();
        g_radarDragging = false;
        g_radarDragOffsetX = 0;
        g_radarDragOffsetY = 0;
    }

    void Shutdown()
    {
        DFMAimbot::Shutdown();
        dfm::visibility::Reset();
        dfm::coord::SharedMapping().Reset();
        g_espStats = {};
        QingQingliyuanCoordinates::ResetDiagnostics();
    }

    Stats GetStats()
    {
        return g_espStats;
    }

    void GetUnpackCounters(unsigned long long &packets,
                           unsigned long long &coordinates)
    {
        packets = g_unpackPackets;
        coordinates = g_unpackCoordinates;
    }

    void ResetUnpackCounters()
    {
        g_unpackPackets = 0;
        g_unpackCoordinates = 0;
        g_udpCoordHits = 0;
        g_udpMessageCursor = 0;
        g_udpMatchedIds.clear();
        qingqingliyuan::udp::SharedCoordinates().Reset();
    }

    void GetUdpCoordCounters(unsigned long long &hits,
                             unsigned long long &tableSize,
                             unsigned long long &walked,
                             unsigned long long &scanned)
    {
        const qingqingliyuan::udp::CoordinateStats stats =
            qingqingliyuan::udp::SharedCoordinates().GetStats();
        hits = g_udpCoordHits;
        tableSize = static_cast<unsigned long long>(stats.table_size);
        walked = static_cast<unsigned long long>(stats.walked_coords);
        scanned = static_cast<unsigned long long>(stats.scanned_coords);
    }

    void Draw(ImDrawList *draw)
    {
        g_coordinateDiagnostics = {};
        g_coordinateDiagnostics.frame = ++g_coordinateFrame;
        if (!draw)
            return;

        // UDP 解密结果 → 坐标表（每帧一次，与相机帧是否建立无关）
        g_udpMatchedIds.clear();
        PollUdpCoords();

        {
            const auto udpStats = qingqingliyuan::udp::SharedPipeline().GetStats();
            dfm::coord::SharedMapping().BeginFrame(
                g_coordinateFrame,
                static_cast<std::uint64_t>(game_world()),
                config.dfm_region,
                config.udp_decrypt,
                udpStats.state == qingqingliyuan::udp::PipelineState::Decoding,
                config.coordinate_decrypt || config.dfm_coord_interpreter);
        }

        // 模型构建不依赖相机帧是否已经建立，避免相机偏移异常时模型永远不启动。
        const bool modelRequested =
            config.model_draw || config.visualize ||
            ((config.aimbot || config.dfm_coord_assist) && config.model_miss_prevention);
        dfm::visibility::BeginFrame(modelRequested);

        FrameContext frame;
        if (!DFMEspRuntime::GetFrame(frame))
        {
            if (config.dfm_web_radar)
            {
                DFMWebRadar::FrameSnapshot emptySnap{};
                emptySnap.ready = false;
                emptySnap.frameIndex = g_coordinateFrame;
                emptySnap.region = active_region_slug();
                DFMWebRadar::PublishFrame(emptySnap);
            }
            DFMAimbot::Update(
                nullptr,
                nullptr,
                0,
                DFMAimbot::kNoCandidate,
                draw);
            return;
        }

        dfm::visibility::UpdateObserverPosition(
            frame.view.Location.x,
            frame.view.Location.y,
            frame.view.Location.z);
        DrawCrosshairModel(draw, frame);
        DFMEspRuntime::ProbeHudButtonViews(frame, config.dfm_hud_button_view);

        const std::vector<ActorRecord> &actors =
            DFMEspRuntime::GetActors(frame.world);
        g_espStats = {};
        g_espStats.actorRecords =
            static_cast<int>(actors.size());

        BigMapInfo bigMapInfo{};
        const bool drawBigMap =
            config.big_map && GetBigMapInfo(frame, bigMapInfo);
        if (drawBigMap)
            DrawBigMapLocal(draw, frame, bigMapInfo);

        // v11：PreparePlayer 内部有多次驱动读，全量 Actor 下每帧重跑会拖死帧率。
        // 静态属性列表缓存 1 秒，位置/骨骼仍每帧刷新。
        static std::vector<PlayerData> s_preparedPlayers;
        static long long s_preparedStamp = -1;
        static uintptr_t s_preparedWorld = 0;
        const long long prepareNow =
            static_cast<long long>(std::time(nullptr));
        if (prepareNow != s_preparedStamp || frame.world != s_preparedWorld)
        {
            s_preparedStamp = prepareNow;
            s_preparedWorld = frame.world;
            s_preparedPlayers.clear();
            s_preparedPlayers.reserve(actors.size());
            for (const ActorRecord &record : actors)
            {
                PlayerData player{};
                if (PreparePlayer(record, frame, player))
                    s_preparedPlayers.push_back(std::move(player));
            }
        }
        g_espStats.preparedPlayers =
            static_cast<int>(s_preparedPlayers.size());
        std::vector<PlayerData> &players = s_preparedPlayers;

        for (PlayerData &player : players)
        {
            FTransform component{};
            PlayerTransformResult transformResult{};
            if (!ReadPlayerTransform(
                    player.actor,
                    player.mesh,
                    frame.view.Location,
                    component,
                    transformResult))
            {
                ++g_espStats.transformFailure;
                continue;
            }
            ++g_espStats.transformSuccess;
            player.memoryFallback = transformResult.memoryFallback;
            player.udpPosition = transformResult.udp;
            player.capsuleHalfHeight =
                transformResult.capsuleHalfHeight;
            if (transformResult.memoryFallback)
                ++g_espStats.memoryFallback;

            player.actorPosition = component.Translation;
            if (drawBigMap)
                DrawBigMapPlayer(
                    draw,
                    bigMapInfo,
                    player);

            if (FinishPlayer(frame, player, component))
            {
                ++g_espStats.boneSuccess;
                player.visible = true;
                player.bones.blocked.fill(false);
                if (config.visualize)
                {
                    player.visible = false;
                    for (size_t slot = 0;
                         slot < BoneSlotCount;
                         ++slot)
                    {
                        const Vector3 &point =
                            player.bones.world[slot];
                        const bool visible =
                            dfm::visibility::CheckPoint(
                            frame.view.Location.x,
                            frame.view.Location.y,
                            frame.view.Location.z,
                            point.x,
                            point.y,
                            point.z);
                        player.bones.blocked[slot] = !visible;
                        player.visible |= visible;
                    }
                }
            }
            else
            {
                ++g_espStats.boneFailure;
            }
        }



        std::vector<DFMAimbot::Candidate> aimCandidates;
        const bool aimEnabled = config.aimbot || config.dfm_coord_assist;
        if (aimEnabled)
        {
            aimCandidates.reserve(players.size());
            for (size_t playerIndex = 0;
                 playerIndex < players.size();
                 ++playerIndex)
            {
                const PlayerData &player = players[playerIndex];
                if (!player.aimReady ||
                    (config.aim_ignore_down && player.down) ||
                    player.bones.depth[Head] < 1.0f)
                    continue;
                if (!config.aimbot && config.dfm_coord_assist && !player.udpPosition &&
                    !player.memoryFallback)
                {
                    // 仅开坐标辅助且未开全局自瞄时，依然支持对所有已解析玩家引导；
                    // 若未开全局自瞄，仍保持同一候选筛选逻辑。
                }

                ImVec2 headScreen =
                    player.bones.screen[Head];
                const float aimDeltaX =
                    headScreen.x -
                    static_cast<float>(abs_ScreenX) * 0.5f;
                const float aimDeltaY =
                    headScreen.y -
                    static_cast<float>(abs_ScreenY) * 0.5f;
                const float aimRange =
                    static_cast<float>(config.aim_range);
                if (!std::isfinite(headScreen.x) ||
                    !std::isfinite(headScreen.y) ||
                    aimDeltaX * aimDeltaX + aimDeltaY * aimDeltaY >
                        aimRange * aimRange)
                {
                    continue;
                }

                DFMAimbot::Candidate candidate;
                candidate.blocked.fill(false);
                candidate.middleBlocked.fill(false);
                candidate.actor = player.actor;
                candidate.down = player.down;
                candidate.headProjected =
                    player.bones.depth[Head] >= 1.0f;
                candidate.distance = player.distance;
                candidate.velocity = player.velocity;
                for (size_t slot = 0;
                     slot < BoneSlotCount;
                     ++slot)
                {
                    candidate.world[slot] =
                        player.bones.world[slot];
                    candidate.screen[slot] =
                        player.bones.screen[slot];
                    candidate.blocked[slot] =
                        player.bones.blocked[slot];
                }
                const Vector3 &head =
                    candidate.world[Head];
                const Vector3 &pelvis =
                    candidate.world[Pelvis];
                const Vector3 middleOne{
                    head.x + (pelvis.x - head.x) * 0.33333f,
                    head.y + (pelvis.y - head.y) * 0.33333f,
                    head.z + (pelvis.z - head.z) * 0.33333f};
                const Vector3 middleTwo{
                    head.x + (pelvis.x - head.x) * 0.66667f,
                    head.y + (pelvis.y - head.y) * 0.66667f,
                    head.z + (pelvis.z - head.z) * 0.66667f};
                if (config.model_miss_prevention)
                {
                    candidate.middleBlocked.fill(true);
                    const auto visiblePoint =
                        [&](const Vector3 &point) {
                            return dfm::visibility::CheckPoint(
                                frame.view.Location.x,
                                frame.view.Location.y,
                                frame.view.Location.z,
                                point.x,
                                point.y,
                                point.z);
                        };

                    bool foundVisible = false;
                    if (config.visualize)
                    {
                        const size_t first =
                            config.aim_bone_priority == 0
                                ? Head
                                : Pelvis;
                        foundVisible = !candidate.blocked[first];
                        if (!foundVisible)
                        {
                            const size_t middleFirst =
                                config.aim_bone_priority == 0 ? 0 : 1;
                            const size_t middleSecond =
                                config.aim_bone_priority == 0 ? 1 : 0;
                            const Vector3 &firstMiddle =
                                middleFirst == 0 ? middleOne : middleTwo;
                            candidate.middleBlocked[middleFirst] =
                                !visiblePoint(firstMiddle);
                            foundVisible =
                                !candidate.middleBlocked[middleFirst];
                            if (!foundVisible)
                            {
                                const Vector3 &secondMiddle =
                                    middleSecond == 0
                                        ? middleOne
                                        : middleTwo;
                                candidate.middleBlocked[middleSecond] =
                                    !visiblePoint(secondMiddle);
                                foundVisible =
                                    !candidate.middleBlocked[middleSecond];
                            }
                        }
                        foundVisible |= player.visible;
                    }
                    else
                    {
                        candidate.blocked.fill(true);
                        const size_t first =
                            config.aim_bone_priority == 0
                                ? Head
                                : Pelvis;
                        const size_t last =
                            config.aim_bone_priority == 0
                                ? Pelvis
                                : Head;
                        const auto testBone =
                            [&](size_t slot) {
                                if (foundVisible)
                                    return;
                                candidate.blocked[slot] =
                                    !visiblePoint(candidate.world[slot]);
                                foundVisible =
                                    !candidate.blocked[slot];
                            };
                        const auto testMiddle =
                            [&](size_t index,
                                const Vector3 &point) {
                                if (foundVisible)
                                    return;
                                candidate.middleBlocked[index] =
                                    !visiblePoint(point);
                                foundVisible =
                                    !candidate.middleBlocked[index];
                            };

                        testBone(first);
                        if (config.aim_bone_priority == 0)
                        {
                            testMiddle(0, middleOne);
                            testMiddle(1, middleTwo);
                        }
                        else
                        {
                            testMiddle(1, middleTwo);
                            testMiddle(0, middleOne);
                        }
                        testBone(last);
                        constexpr std::array<size_t, 12> remainder = {
                            LeftShoulder,
                            RightShoulder,
                            LeftElbow,
                            RightElbow,
                            LeftHand,
                            RightHand,
                            LeftHip,
                            RightHip,
                            LeftKnee,
                            RightKnee,
                            LeftFoot,
                            RightFoot};
                        for (const size_t slot : remainder)
                            testBone(slot);
                    }

                    if (!foundVisible)
                        continue;
                }
                aimCandidates.emplace_back(
                    std::move(candidate));
            }
        }
        dfm::visibility::EndFrame();

        const size_t selectedIndex =
            DFMAimbot::SelectCandidateIndex(
                &frame,
                aimCandidates.data(),
                aimCandidates.size());

        DrawRadarBackground(draw);

        for (const PlayerData &player : players)
        {
            if (!player.aimReady)
                continue;
            if (config.dfm_player_max_distance > 0 &&
                player.distance > static_cast<float>(config.dfm_player_max_distance))
                continue;
            ++g_espStats.readyPlayers;
            if (player.positionScreen.depth >= 1.0f)
                ++g_espStats.frontPlayers;
            if (IsPlayerOnScreen(player))
                ++g_espStats.screenPlayers;
            DrawRadarPlayer(draw, frame, player);
            DrawPlayerRecord(draw, player);
            if (IsPlayerOnScreen(player) || config.outofscreen)
                ++g_espStats.drawnPlayers;
        }

        DrawUdpRadarDots(draw, frame);
        DrawUdpScreenDots(draw, frame);

        DFMAimbot::Update(
            &frame,
            aimEnabled ? aimCandidates.data() : nullptr,
            aimEnabled ? aimCandidates.size() : 0,
            aimEnabled ? selectedIndex : DFMAimbot::kNoCandidate,
            draw);

        if (config.dfm_web_radar)
        {
            DFMWebRadar::FrameSnapshot webSnap{};
            webSnap.ready = true;
            webSnap.frameIndex = g_coordinateFrame;
            webSnap.region = active_region_slug();
            webSnap.selfX = frame.view.Location.x;
            webSnap.selfY = frame.view.Location.y;
            webSnap.selfZ = frame.view.Location.z;
            webSnap.selfYaw = frame.view.Rotation.Yaw;
            webSnap.viewPitch = frame.view.Rotation.Pitch;
            webSnap.elevation = frame.view.Location.z;
            webSnap.players.reserve(players.size());
            for (const PlayerData &player : players)
            {
                if (!player.aimReady)
                    continue;
                DFMWebRadar::RadarPlayerEntry entry{};
                entry.actor = static_cast<std::uint64_t>(player.actor);
                entry.team = player.team;
                entry.isBot = player.isBot;
                entry.isBoss = (player.color == 0xFF00A5FF);
                entry.x = player.actorPosition.x;
                entry.y = player.actorPosition.y;
                entry.z = player.actorPosition.z;
                entry.health = player.health;
                entry.maxHealth = player.maxHealth;
                entry.distance = player.distance;
                entry.name = player.name;
                entry.weapon = player.weapon;
                webSnap.players.push_back(std::move(entry));
            }
            DFMLootEsp::RadarLootItem lootBuf[96]{};
            const std::size_t lootCount = DFMLootEsp::CopyRadarLoot(lootBuf, 96);
            webSnap.loot.reserve(lootCount);
            for (std::size_t i = 0; i < lootCount; ++i)
            {
                DFMWebRadar::RadarLootEntry le{};
                le.x = lootBuf[i].x;
                le.y = lootBuf[i].y;
                le.z = lootBuf[i].z;
                le.distance = lootBuf[i].distance;
                le.color = lootBuf[i].color;
                le.text = lootBuf[i].text;
                webSnap.loot.push_back(std::move(le));
            }
            DFMWebRadar::PublishFrame(webSnap);
        }
    }
}
