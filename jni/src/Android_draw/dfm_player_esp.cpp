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
#include <string_view>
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
    // v81: 顶部居中显示屏内人数；射线统一下移，给人数留出位于射线上方的空间。
    // v86: v85 实拍中人数标签与顶部罗盘当前方向 [103] 重叠。
    // 罗盘下沿约 y=100，标签下移到 118，射线汇聚点再下移到 190，
    // 保持"人数在罗盘下方、射线起点上方"且三者不再叠字。
    constexpr float kRayOriginY = 190.0f;
    constexpr float kPlayerCountY = 118.0f;
    constexpr float kPlayerCountFontSize = 48.0f;
    constexpr ImU32 kPlayerCountColor = IM_COL32(255, 224, 96, 255);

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
        bool syntheticBones = false; // v59: 无真实骨骼矩阵，使用脚底锚点生成的站姿模板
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
        char text[48]{};
        ImU32 color = IM_COL32(255, 255, 255, 255);
    };

    // ---- v102: 渲染代理明文变换探测（诊断） ----
    // 游戏把加密变换解密后交给渲染代理（Mesh 组件持有的一个堆对象），代理内部保存着逐帧
    // 更新的明文世界变换。这里在 Mesh 组件 [0, 0xA00) 的指针对齐字段里找这样的对象：
    // 对 Mesh 明文实体，用已知坐标校准出 (meshOff, objOff)；对加密实体记录候选对象坐标。
    // 每帧只处理有限个候选，避免阻塞绘制；每个 actor 只探测一次。
    struct ProxyProbeState
    {
        uintptr_t actor = 0;
        uintptr_t mesh = 0;
        Vector3 ref{};
        int encrypted = 0;
        std::vector<std::pair<uint32_t, uint64_t>> candidates; // (meshOff, ptr)
        size_t next = 0;
        uint32_t hits = 0;
        float bestDist = 1e30f;
        uint32_t bestMeshOff = 0;
        uint32_t bestObjOff = 0;
        Vector3 bestPos{};
        std::vector<std::string> hitLines;
    };

    void ProbeSceneProxyTransform(uintptr_t actor, uintptr_t mesh, const Vector3 &ref, int encrypted)
    {
        static std::vector<std::unique_ptr<ProxyProbeState>> queue;
        static std::unordered_set<uintptr_t> finished;
        if (finished.find(actor) != finished.end() || !IsPointer(mesh))
            return;
        if (queue.empty() || queue.back()->actor != actor)
        {
            for (const auto &st : queue)
                if (st->actor == actor)
                    return;
            if (queue.size() >= 12)
                return;
            auto st = std::make_unique<ProxyProbeState>();
            st->actor = actor;
            st->mesh = mesh;
            st->ref = ref;
            st->encrypted = encrypted;
            uint8_t comp[0xA00]{};
            if (!driver->read(mesh, comp, sizeof(comp)))
            {
                finished.insert(actor);
                return;
            }
            uint32_t inRange = 0;
            for (uint32_t off = 0x40; off + 8 <= sizeof(comp); off += 8)
            {
                uint64_t v = 0;
                std::memcpy(&v, comp + off, sizeof(v));
                // 本机堆指针为 40 位量级（如 0x69D7278BC0 / 0x71A20549C0）
                if (v < 0x1000000000ULL || v >= 0x100000000000ULL)
                    continue;
                ++inRange;
                if ((v & 0xFULL) != 0)
                    continue;
                if (v == mesh || v == actor)
                    continue;
                st->candidates.emplace_back(off, v);
            }
            EMU_LOGI("proxy-probe-scan: actor=0x%llX mesh=0x%llX bytes=%u inRange=%u aligned=%u words: %016llX %016llX %016llX %016llX %016llX %016llX",
                     static_cast<unsigned long long>(actor), static_cast<unsigned long long>(mesh),
                     static_cast<unsigned>(sizeof(comp)), inRange,
                     static_cast<unsigned>(st->candidates.size()),
                     [&]{ uint64_t w = 0; std::memcpy(&w, comp + 0x1D8, 8); return static_cast<unsigned long long>(w); }(),
                     [&]{ uint64_t w = 0; std::memcpy(&w, comp + 0x210, 8); return static_cast<unsigned long long>(w); }(),
                     [&]{ uint64_t w = 0; std::memcpy(&w, comp + 0x240, 8); return static_cast<unsigned long long>(w); }(),
                     [&]{ uint64_t w = 0; std::memcpy(&w, comp + 0x300, 8); return static_cast<unsigned long long>(w); }(),
                     [&]{ uint64_t w = 0; std::memcpy(&w, comp + 0x480, 8); return static_cast<unsigned long long>(w); }(),
                     [&]{ uint64_t w = 0; std::memcpy(&w, comp + 0x600, 8); return static_cast<unsigned long long>(w); }());
            queue.push_back(std::move(st));
            return;
        }

        ProxyProbeState &st = *queue.back();
        if (st.next >= st.candidates.size())
        {
            EMU_LOGI("proxy-probe: actor=0x%llX mesh=0x%llX enc=%d ref=(%.1f,%.1f,%.1f) cands=%u hits=%u "
                     "best: meshOff=0x%X objOff=0x%X d=%.0f xyz=(%.1f,%.1f,%.1f)",
                     static_cast<unsigned long long>(actor), static_cast<unsigned long long>(mesh),
                     encrypted, ref.x, ref.y, ref.z,
                     static_cast<unsigned>(st.candidates.size()), st.hits,
                     st.bestMeshOff, st.bestObjOff, st.bestDist,
                     st.bestPos.x, st.bestPos.y, st.bestPos.z);
            for (const std::string &line : st.hitLines)
                EMU_LOGI("%s", line.c_str());
            finished.insert(actor);
            queue.pop_back();
            return;
        }

        size_t budget = 24;
        uint8_t obj[0x300]{};
        while (budget-- > 0 && st.next < st.candidates.size())
        {
            const auto cand = st.candidates[st.next++];
            if (!driver->read(cand.second, obj, sizeof(obj)))
                continue;
            for (uint32_t o = 0; o + 12 <= sizeof(obj); o += 4)
            {
                float xyz[3];
                std::memcpy(xyz, obj + o, sizeof(xyz));
                if (!std::isfinite(xyz[0]) || !std::isfinite(xyz[1]) || !std::isfinite(xyz[2]))
                    continue;
                const float dx = xyz[0] - ref.x, dy = xyz[1] - ref.y, dz = xyz[2] - ref.z;
                const float d = std::sqrt(dx * dx + dy * dy + dz * dz);
                if (d < st.bestDist)
                {
                    st.bestDist = d;
                    st.bestMeshOff = cand.first;
                    st.bestObjOff = o;
                    st.bestPos = Vector3{xyz[0], xyz[1], xyz[2]};
                }
                if (d <= 200.0f)
                {
                    ++st.hits;
                    if (st.hitLines.size() < 8)
                    {
                        char buf[160];
                        std::snprintf(buf, sizeof(buf),
                                      "proxy-probe-hit: actor=0x%llX meshOff=0x%X obj=0x%llX objOff=0x%X d=%.1f xyz=(%.1f,%.1f,%.1f)",
                                      static_cast<unsigned long long>(actor), cand.first,
                                      static_cast<unsigned long long>(cand.second), o, d, xyz[0], xyz[1], xyz[2]);
                        st.hitLines.emplace_back(buf);
                    }
                }
            }
        }
    }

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

        // v95: 旧逻辑在 current<=0 且 max<=0 时还要求 DeadState==3 才认账，否则
        // return false -> 调用方把生命重置成 100/100，已经成盒的尸体也被当成活人绘制。
        // 现在只要读到的当前生命是有限值且 <=0，就直接判为死亡（由调用方过滤）。
        if (current <= 0.0f)
            return true;
        if (maximum <= 0.0f)
            return false;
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

        constexpr int kEquipChunk = 64;
        EquipmentEntry chunk[kEquipChunk]{};
        for (int base = 0; base < items.count; base += kEquipChunk)
        {
            const int batchCount = std::min(items.count - base, kEquipChunk);
            const bool bulkOk = driver->read(
                items.address +
                    static_cast<uintptr_t>(base) * sizeof(EquipmentEntry),
                chunk,
                static_cast<size_t>(batchCount) * sizeof(EquipmentEntry));
            for (int j = 0; j < batchCount; ++j)
            {
                EquipmentEntry entry{};
                if (bulkOk)
                {
                    entry = chunk[j];
                }
                else if (!driver->read(
                             items.address +
                                 static_cast<uintptr_t>(base + j) * sizeof(EquipmentEntry),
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

        ColoredTextSegment &seg = segments[count++];
        std::snprintf(
            seg.text,
            sizeof(seg.text),
            "%s%s%d",
            count > 1 ? " " : "",
            label,
            tier);
        seg.color = DFMLootEsp::ItemTierColor(
            static_cast<uint32_t>(tier));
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

        ColoredTextSegment &seg = segments[count++];
        std::snprintf(
            seg.text,
            sizeof(seg.text),
            "%s%s(%d/%d)",
            count > 1 ? " " : "",
            label,
            current,
            maximum);
        seg.color = DFMLootEsp::ItemTierColor(
            static_cast<uint32_t>(tier));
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
                ImGui::CalcTextSize(segments[index].text).x;
            totalWidth += widths[index];
        }

        float x = anchor.x - totalWidth * 0.5f;
        for (size_t index = 0; index < count; ++index)
        {
            const char *txt = segments[index].text;
            if (txt[0] != '\0')
            {
                const ImU32 color = segments[index].color;
                const ImU32 outline = color & 0xFF000000u;
                for (int oy = -1; oy <= 1; ++oy)
                {
                    for (int ox = -1; ox <= 1; ++ox)
                    {
                        if (ox == 0 && oy == 0)
                            continue;
                        draw->AddText(
                            ImVec2(x + static_cast<float>(ox), anchor.y + static_cast<float>(oy)),
                            outline,
                            txt);
                    }
                }
                draw->AddText(ImVec2(x, anchor.y), color, txt);
            }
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

    // ---- v62: 真人玩家位置外推（RepMovement.LinearVelocity 明文 + 断点锚点）----
    // 断点表给出的是"游戏读取组件变换那一刻"的脚底位置。真人角色在两次读取之间会移动，
    // 旧逻辑把旧锚点一直当成当前位置（框不跟人），超过 10s 后直接 unavailable（不绘制）。
    // RepMovement.LinearVelocity(actor+0x9C) 是服务器随复制下发的明文速度：
    // 真机实测 v=(573,-80) 对应 1.06s 位移 (602,-67)、(568,-63) cm/s，量级方向一致。
    // 这里为每个走过断点表的 actor 维护预测位置：新锚点到达即校准；
    // 两锚点之间/锚点断档时用明文速度积分推进。
    struct MotionTrack
    {
        bool valid = false;
        float anchorX = 0.0f, anchorY = 0.0f, anchorZ = 0.0f;
        float px = 0.0f, py = 0.0f, pz = 0.0f;
        float vx = 0.0f, vy = 0.0f, vz = 0.0f;
        uint64_t predMs = 0;
        uint64_t velMs = 0;
        uint64_t lastAnchorSeenMs = 0;
        uint64_t anchorMoveMs = 0;
        bool staleHiddenLogged = false;
        uint64_t hiddenAtMs = 0;
        uint64_t recoverFreshSinceMs = 0;
        bool hasRep = false;
        uint64_t repSigLo = 0;
        uint64_t repSigHi = 0;
        uint64_t repChangeMs = 0;
        // v84: 该 actor 的 RepMovement.Location 是否真的随复制更新过。
        // 真人玩家实测 rep_age 可达 61~111s（该字段对加密角色根本不刷新），
        // 只有断点锚点可用；此时不能套用面向 AI 的 2.5s 隐藏阈值。
        bool repEverFresh = false;
        // v66: 战争迷雾期间服务器停止复制该玩家的 RepMovement，LocationAbs 与
        // LinearVelocity 同时冻结。保留冻结前最后一次新鲜的非零速度，做有限时长滑行。
        bool hasCoastVel = false;
        float coastVx = 0.0f, coastVy = 0.0f, coastVz = 0.0f;
    };
    std::unordered_map<uintptr_t, MotionTrack> g_motionTracks;
    constexpr float kMotionMaxSpeedCmPerSec = 1200.0f;
    constexpr float kMotionMinSpeedCmPerSec = 20.0f;
    constexpr uint64_t kMotionVelHoldMs = 250;
    // 真机实测同一真人 actor 的断点锚点间隔可达 34~57s；20s 过期会让它在两次锚点之间
    // 再次"消失"。延长到 65s：期间位置停在最后一次可信预测值/随新鲜速度推进，
    // actor 一旦不在快照里就自然不再绘制，不会留下已消失目标的框。
    constexpr uint64_t kMotionMaxPredictMs = 65000;
    // 只有 RepMovement.Location 密文仍在被服务器复制改写时，LinearVelocity 才是新鲜的。
    // 真机反例：0x6A8BA85560 的 RepMovement 64 字节在 6 秒内逐字节不变，速度字段冻结在
    // (581,57,0)；若继续积分会把它当"一直直线奔跑"画出几十米外的幽灵框。停滞超过该窗口
    // 即把预测速度清零，停在最后一次可信预测位置等断点锚点/复制恢复。
    // v72: v71 把冻结后的速度保留并外推 4.5s，真机出现"空楼梯上的绿色骨骼幽灵框"。
    // 迷雾期服务器已不再复制该玩家，任何外推都是猜测：只信任仍在更新的明文速度
    // (<=400ms)，之后 450ms 内把速度衰减到 0；曾处于运动状态的轨迹若 900ms 内
    // 锚点与 RepMovement 都没有新数据，直接隐藏，不再把猜测位置画出来。
    constexpr uint64_t kMotionRepFreshMs = 400;
    constexpr uint64_t kMotionCoastDecayMs = 450;
    // v83: v77 的 900ms 比断点锚点的正常刷新间隔还短。v82 实测同一真人
    // 0x6A27065560 的锚点约每 1.0~1.26s 更新一次，900ms 档每轮都在下一次
    // 锚点到达前先隐藏、随后又恢复，造成"一会儿绘制一会儿不绘制"。
    // 放宽到 2500ms（允许连丢两次刷新），期间速度早已在 850ms 衰减为 0，
    // 只停在最后可信位置；超过 2500ms 才隐藏，避免重新出现长滑行幽灵。
    constexpr uint64_t kMotionStaleHideMs = 2500;
    // v84: 纯断点解密真人（RepMovement 从不更新）的锚点间隔实测可达 15s。
    // 这类轨迹只按锚点间隔判定，超时才隐藏；速度在 850ms 后已归零，
    // 位置停在最后一次解出的锚点，不做长距离外推。
    constexpr uint64_t kMotionStaleHideNoRepMs = 20000;
    // v73: 目标在复制边缘来回进出时，锚点可能只短暂恢复一两帧又断档；立即重画会闪。
    // 一旦因陈旧被隐藏，须连续 kMotionRecoverMs 都有新鲜数据才重新显示。
    constexpr uint64_t kMotionRecoverMs = 200;
    // v71: 断点表节点自身的时间戳可能已过去数毫秒到上百毫秒；新锚点到达时按该年龄先补一步，
    // 否则预测从"到达时刻"才开始积分，天然落后一个采样年龄。
    constexpr float kMotionAnchorMaxAgeMs = 200.0f;

    uint64_t MotionNowMs()
    {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    bool AdvanceMotionPrediction(
        uintptr_t actor,
        bool haveAnchor,
        const Vector3 &anchor,
        float anchorAgeMs,
        uint64_t nowMs,
        Vector3 &outPos,
        bool *staleHidden = nullptr)
    {
        if (staleHidden)
            *staleHidden = false;
        auto it = g_motionTracks.find(actor);
        if (it == g_motionTracks.end() && !haveAnchor)
            return false;
        if (g_motionTracks.size() > 512 && it == g_motionTracks.end())
            g_motionTracks.clear();
        MotionTrack &st = g_motionTracks[actor];

        bool repFresh = false;
        uint8_t repRaw[16]{};
        if (ReadDriverMem(actor + Offset::RepMovement::LocationAbs, repRaw, sizeof(repRaw)))
        {
            uint64_t lo = 0, hi = 0;
            std::memcpy(&lo, repRaw, sizeof(lo));
            std::memcpy(&hi, repRaw + 8, sizeof(hi));
            if (!st.hasRep || lo != st.repSigLo || hi != st.repSigHi)
            {
                const bool repChanged = st.hasRep && (lo != st.repSigLo || hi != st.repSigHi);
                st.hasRep = true;
                st.repSigLo = lo;
                st.repSigHi = hi;
                st.repChangeMs = nowMs;
                if (repChanged)
                    st.repEverFresh = true;
            }
            repFresh = nowMs >= st.repChangeMs && nowMs - st.repChangeMs <= kMotionRepFreshMs;
        }
        if (!repFresh)
        {
            const uint64_t sinceChange = (st.repChangeMs != 0 && nowMs > st.repChangeMs)
                                             ? (nowMs - st.repChangeMs)
                                             : 0;
            if (st.hasCoastVel && sinceChange <= kMotionRepFreshMs + kMotionCoastDecayMs)
            {
                const float remain =
                    sinceChange <= kMotionRepFreshMs
                        ? 1.0f
                        : 1.0f - static_cast<float>(sinceChange - kMotionRepFreshMs) /
                                     static_cast<float>(kMotionCoastDecayMs);
                st.vx = st.coastVx * remain;
                st.vy = st.coastVy * remain;
                st.vz = st.coastVz * remain;
            }
            else
            {
                st.vx = 0.0f;
                st.vy = 0.0f;
                st.vz = 0.0f;
            }
        }
        else
        {
        float rawVel[3]{};
        if (ReadDriverMem(actor + Offset::RepMovement::Offset, rawVel, sizeof(rawVel)))
        {
            const float vx = rawVel[0], vy = rawVel[1], vz = rawVel[2];
            const bool finite = std::isfinite(vx) && std::isfinite(vy) && std::isfinite(vz);
            const float horiz = std::sqrt(vx * vx + vy * vy);
            if (finite && horiz <= kMotionMaxSpeedCmPerSec && std::fabs(vz) <= kMotionMaxSpeedCmPerSec)
            {
                if (horiz >= kMotionMinSpeedCmPerSec || std::fabs(vz) >= kMotionMinSpeedCmPerSec)
                {
                    st.vx = vx;
                    st.vy = vy;
                    st.vz = vz;
                    st.velMs = nowMs;
                    st.hasCoastVel = true;
                    st.coastVx = vx;
                    st.coastVy = vy;
                    st.coastVz = vz;
                }
                else if (st.velMs == 0 || nowMs - st.velMs > kMotionVelHoldMs)
                {
                    // 停稳：速度清零。短于 kMotionVelHoldMs 的零值视为复制写回的瞬态，沿用上次速度。
                    st.vx = 0.0f;
                    st.vy = 0.0f;
                    st.vz = 0.0f;
                    st.hasCoastVel = false;
                }
            }
        }
        }

        if (haveAnchor)
        {
            const float dx = anchor.x - st.anchorX;
            const float dy = anchor.y - st.anchorY;
            const float dz = anchor.z - st.anchorZ;
            const bool fresh = !st.valid || (dx * dx + dy * dy + dz * dz) > 0.25f;
            if (fresh)
            {
                st.valid = true;
                st.anchorX = anchor.x;
                st.anchorY = anchor.y;
                st.anchorZ = anchor.z;
                st.anchorMoveMs = nowMs;
                float ageSec = std::isfinite(anchorAgeMs) ? anchorAgeMs : 0.0f;
                if (ageSec < 0.0f)
                    ageSec = 0.0f;
                if (ageSec > kMotionAnchorMaxAgeMs)
                    ageSec = kMotionAnchorMaxAgeMs;
                ageSec *= 0.001f;
                // 用刚校准的速度把锚点从其自身时间戳推进到当前时刻。
                st.px = anchor.x + st.vx * ageSec;
                st.py = anchor.y + st.vy * ageSec;
                st.pz = anchor.z + st.vz * ageSec;
                st.predMs = nowMs;
            }
            st.lastAnchorSeenMs = nowMs;
        }
        if (!st.valid)
            return false;
        // v72: 仅当最后一次已知状态是"在移动"时才做迷雾隐藏；真正静止的玩家速度会
        // 持续写入 0 并在新鲜窗口内清掉 hasCoastVel，仍照常按最后锚点绘制。
        const uint64_t sinceAnchorMove =
            (st.anchorMoveMs != 0 && nowMs > st.anchorMoveMs) ? nowMs - st.anchorMoveMs : 0;
        const uint64_t sinceRepChange =
            (st.repChangeMs != 0 && nowMs > st.repChangeMs) ? nowMs - st.repChangeMs : 0;
        const uint64_t sinceData = std::min(sinceAnchorMove, sinceRepChange);
        // v84: 真机 09:02 日志：真人 0x6A2DF2AAB0 的断点锚点 09:02:05.421 → 09:02:20.252
        // 间隔 14.8s，而 rep_age=61~111s（RepMovement 从未刷新）。v83 的 2500ms 阈值
        // 让这种"纯断点解密、无明文复制"的真人每轮锚点后 2.5s 就消失十几秒。
        // 对 rep 从未新鲜过的轨迹，只按断点锚点间隔判定，放宽到 kMotionStaleHideNoRepMs；
        // 速度早已衰减到 0，位置停在最后一次解密锚点，不滑行、不产生远端幽灵。
        const uint64_t hideThresholdMs =
            st.repEverFresh ? kMotionStaleHideMs : kMotionStaleHideNoRepMs;
        if (st.hasCoastVel && sinceData > hideThresholdMs)
        {
            st.vx = 0.0f;
            st.vy = 0.0f;
            st.vz = 0.0f;
            if (st.hiddenAtMs == 0)
                st.hiddenAtMs = nowMs;
            st.recoverFreshSinceMs = 0;
            if (staleHidden)
                *staleHidden = true;
            if (!st.staleHiddenLogged)
            {
                st.staleHiddenLogged = true;
                EMU_LOGI("motion-stale-hide: actor=0x%llX anchor_age=%llums rep_age=%llums coast_speed=%.0fcm/s -> hide ghost",
                         static_cast<unsigned long long>(actor),
                         static_cast<unsigned long long>(sinceAnchorMove),
                         static_cast<unsigned long long>(sinceRepChange),
                         static_cast<double>(std::sqrt(st.coastVx * st.coastVx + st.coastVy * st.coastVy)));
            }
            return false;
        }
        if (st.hiddenAtMs != 0)
        {
            // 已隐藏的轨迹：连续新鲜 200ms 才放行，避免闪现后又消失的抖动。
            if (st.recoverFreshSinceMs == 0)
                st.recoverFreshSinceMs = nowMs;
            if (nowMs < st.recoverFreshSinceMs || nowMs - st.recoverFreshSinceMs < kMotionRecoverMs)
            {
                if (staleHidden)
                    *staleHidden = true;
                return false;
            }
            st.hiddenAtMs = 0;
            st.recoverFreshSinceMs = 0;
        }
        if (sinceData <= hideThresholdMs)
            st.staleHiddenLogged = false;
        if (nowMs < st.predMs)
            st.predMs = nowMs;
        uint64_t dtMs = nowMs - st.predMs;
        if (dtMs > 500)
            dtMs = 500; // 掉帧/卡顿后最多补 0.5s，避免一次跳太远触发速度门禁
        if (dtMs > 0)
        {
            const float dt = static_cast<float>(dtMs) / 1000.0f;
            st.px += st.vx * dt;
            st.py += st.vy * dt;
            st.pz += st.vz * dt;
            st.predMs = nowMs;
        }
        if (st.lastAnchorSeenMs != 0 && nowMs > st.lastAnchorSeenMs &&
            nowMs - st.lastAnchorSeenMs > kMotionMaxPredictMs)
        {
            g_motionTracks.erase(actor);
            return false;
        }
        outPos = Vector3{st.px, st.py, st.pz};
        return true;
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

        // v54: 速度门禁统一参数：12m/s；疑似态保持 24 帧（200ms@120fps）且轨迹自洽才重锚。
        constexpr float kVelocityGateMaxSpeedCmPerSec = 1200.0f;
        constexpr std::uint32_t kVelocityGateReanchorFrames = 24;
        // 外部直通结果（外部模拟 / 断点解密）同样走速度门禁。
        dfm::coord::ExternalGatePolicy externalGate{};
        // v90: TwT 硬件断点通道（method 6/7）的坐标由内核断点直接回传，且快照约 900ms
        // 才准备一次；旧的逐帧/12m/s 跳变门禁会把正常奔跑位移误判为瞬移并在快照
        // 刷新时整段剔除目标，造成“漏人”。vecbp 下关闭跳变抑制，改为范围的
        // IsReasonableCoordinate 与断点表年龄校验把关；其余解密方式保持原门禁。
        externalGate.allowJumpSuppression =
            config.dfm_jump_suppress;
        externalGate.allowLastGoodHold = config.dfm_last_good_hold;
        externalGate.maxSpeedCmPerSec = kVelocityGateMaxSpeedCmPerSec;
        externalGate.reanchorFrames = kVelocityGateReanchorFrames;
        externalGate.holdMaxFrames =
            static_cast<std::uint32_t>(config.dfm_hold_max_frames);

        // 外部模拟解密（Unicorn）：按 RootComponent 查坐标环。
        if (config.emu_decrypt && rootPointerValid)
        {
            emu::SetComponentHint(root);
            float ex = 0.0f, ey = 0.0f, ez = 0.0f;
            if (emu::TryReadCoordinate(root, ex, ey, ez))
            {
                const float finalZ = ez + static_cast<float>(config.coordinate_compensation);
                const dfm::coord::MappingResult mapped =
                    dfm::coord::SharedMapping().RecordExternalResult(
                        actor, root, mesh,
                        dfm::coord::CoordinateSource::EmuDecrypt,
                        {ex, ey, finalZ},
                        g_coordinateFrame,
                        worldSession,
                        config.dfm_region,
                        config.dfm_coord_log,
                        externalGate);
                if (mapped.valid)
                {
                    component = {};
                    component.Rotation.w = 1.0f;
                    component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                    component.Translation = Vector3{
                        mapped.position.x, mapped.position.y, mapped.position.z};
                    result.memoryFallback = true;
                    result.udp = true;
                    ++g_espStats.coordOk;
                    if (mapped.heldLastGood)
                        ++g_espStats.coordHold;
                    else
                        ++g_espStats.coordEmu;
                    ++g_coordinateDiagnostics.succeeded;
                    CountUnpackCoordinate();
                    g_coordinateDiagnostics.lastSource = mapped.heldLastGood
                        ? QingQingliyuanCoordinates::Source::LastGoodHold
                        : QingQingliyuanCoordinates::Source::Emu;
                    g_coordinateDiagnostics.lastX = mapped.position.x;
                    g_coordinateDiagnostics.lastY = mapped.position.y;
                    g_coordinateDiagnostics.lastZ = mapped.position.z;
                    return true;
                }
            }
        }

        // 断点解密优先（非驱动采样管线：坐标表命中 -> FEnc 门禁 -> 跳变抑制/Last-Good Hold）。
        bool bpEncryptedDetected = false;
        if (config.breakpoint_decrypt || config.breakpoint_decrypt_v2 || config.breakpoint_vec ||
            config.emu_dynkey)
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
            // v99: 坐标映射开启时，内存明文可用的实体不走断点表（人机框被表值钉死的修复）。
            bpReq.prefer_plain_source = config.dfm_coord_mapping;
            bpReq.allow_jump_suppression =
                config.dfm_jump_suppress;
            bpReq.allow_last_good_hold = config.dfm_last_good_hold;
            // v106: 动态取钥（无断点外部模拟）——登记密文组件给模拟线程，解出后写回同一张坐标表。
            bpReq.request_dynkey = config.emu_dynkey;

            QingQingliyuanBreakpointDecrypt::SampleResult bpRes{};
            const bool bpOk = QingQingliyuanBreakpointDecrypt::SampleCoordinate(bpReq, bpRes);
            bpEncryptedDetected = bpRes.encrypted_detected;
            if (bpRes.table_skipped_plain)
            {
                static std::unordered_set<uint64_t> s_tableSkippedLogged;
                if (s_tableSkippedLogged.size() < 256)
                {
                    const auto inserted = s_tableSkippedLogged.insert(actor);
                    if (inserted.second)
                    {
                        EMU_LOGI("bp-table-skipped-plain: actor=0x%llX (Mesh/Root 明文可用，忽略断点表记录)",
                                 static_cast<unsigned long long>(actor));
                    }
                }
            }

            // ---- v62: 从原始表值取锚点并推进预测（仅走过断点表的 actor 才有轨迹）----
            bool motionHaveAnchor = false;
            Vector3 motionAnchor{};
            if (bpOk && (bpRes.from_breakpoint_table || bpRes.held_last_good))
            {
                const dfm::coord::Vec3 rawPt{bpRes.raw_x, bpRes.raw_y, bpRes.raw_z};
                if (dfm::coord::IsReasonableCoordinate(rawPt))
                {
                    motionAnchor = Vector3{rawPt.x, rawPt.y, rawPt.z};
                    motionHaveAnchor = true;
                }
            }
            Vector3 motionPos{};
            bool motionStaleHidden = false;
            const bool motionOk = AdvanceMotionPrediction(
                actor, motionHaveAnchor, motionAnchor,
                static_cast<float>(bpRes.matched_age_ms), MotionNowMs(), motionPos, &motionStaleHidden);
            const bool bpDirect = bpOk && (bpRes.from_breakpoint_table ||
                                           bpRes.source == QingQingliyuanBreakpointDecrypt::SampleSource::LastGoodHold ||
                                           !config.dfm_coord_mapping);

            // v77: 真机实测 v76 让陈旧断点轨迹继续落到下方 Mesh/Root/Mapping 兜底时，
            // 同一帧仍会被 Mapping 的 LastGoodHold 用旧坐标画出一次，且真人 Mesh 平移
            // 是密文无法接管。这里对已判定陈旧的轨迹整帧直接停画，杜绝残留幽灵帧。
            if (motionStaleHidden)
                return false;
            if (bpDirect || motionOk)
            {
                if (bpRes.from_breakpoint_table)
                {
                    // v49 诊断：记录断点表命中的来源槽（x0 基准 + 写入偏移 + 键类型）。
                    struct BpAttrState
                    {
                        uint64_t sig = 0;
                        float x = 0.0f;
                        float y = 0.0f;
                        float z = 0.0f;
                        uint32_t count = 0;
                    };
                    static std::unordered_map<uintptr_t, BpAttrState> s_bpAttr;
                    static size_t s_bpAttrLogs = 0;
                    if (s_bpAttr.size() > 256)
                        s_bpAttr.clear();
                    const uint64_t sig =
                        bpRes.matched_base ^
                        (static_cast<uint64_t>(bpRes.matched_store_off) << 40) ^
                        (static_cast<uint64_t>(bpRes.matched_key_kind) << 52);
                    BpAttrState &attr = s_bpAttr[actor];
                    const bool attrChanged =
                        attr.count == 0 || attr.sig != sig ||
                        std::fabs(attr.x - bpRes.x) > 300.0f ||
                        std::fabs(attr.y - bpRes.y) > 300.0f ||
                        std::fabs(attr.z - bpRes.z) > 300.0f;
                    if (attrChanged)
                    {
                        attr.sig = sig;
                        attr.x = bpRes.x;
                        attr.y = bpRes.y;
                        attr.z = bpRes.z;
                    }
                    ++attr.count;
                    if (attrChanged && s_bpAttrLogs < 20000)
                    {
                        ++s_bpAttrLogs;
                        EMU_LOGI("vecbp-attr: actor=0x%llX root=0x%llX mesh=0x%llX key=0x%llX kind=%s "
                                 "base=0x%llX off=0x%X tag=0x%X age=%llums pos=(%.1f,%.1f,%.1f) n=%u",
                                 static_cast<unsigned long long>(actor),
                                 static_cast<unsigned long long>(root),
                                 static_cast<unsigned long long>(mesh),
                                 static_cast<unsigned long long>(bpRes.matched_key),
                                 QingQingliyuanBreakpointDecrypt::KeyKindName(bpRes.matched_key_kind),
                                 static_cast<unsigned long long>(bpRes.matched_base),
                                 bpRes.matched_store_off,
                                 bpRes.matched_tag,
                                 static_cast<unsigned long long>(bpRes.matched_age_ms),
                                 bpRes.x, bpRes.y, bpRes.z,
                                 attr.count);
                    }
                }
                const dfm::coord::CoordinateSource mappedSrc =
                    motionOk
                        ? dfm::coord::CoordinateSource::BreakpointDecrypt
                        : (bpRes.from_breakpoint_table
                               ? dfm::coord::CoordinateSource::BreakpointDecrypt
                               : (bpRes.held_last_good
                                      ? dfm::coord::CoordinateSource::LastGoodHold
                                      : dfm::coord::CoordinateSource::RootComponent));
                const float feedX = motionOk ? motionPos.x : bpRes.x;
                const float feedY = motionOk ? motionPos.y : bpRes.y;
                const float feedZ = motionOk ? motionPos.z : bpRes.z;
                const dfm::coord::MappingResult mapped =
                    dfm::coord::SharedMapping().RecordExternalResult(
                        actor, root, mesh,
                        mappedSrc,
                        {feedX, feedY, feedZ},
                        g_coordinateFrame,
                        worldSession,
                        config.dfm_region,
                        config.dfm_coord_log,
                        [&]() {
                            // v71: Breakpoint 是已通过明文门禁的帧内坐标表，锚点校正本来就是
                            // "预测值 → 真值" 的正常前跳。旧策略一进入疑似态就回退 lastGood
                            // 并要求连续 24 帧(120fps 下 200ms) 才重锚，把每次校正都变成一次
                            // 冻结+跳变。对断点源只保留 1 帧的合理性检查，次帧即重锚。
                            dfm::coord::ExternalGatePolicy gate = externalGate;
                            gate.maxSpeedCmPerSec = 1800.0f;
                            gate.reanchorFrames = 1;
                            return gate;
                        }());
                if (mapped.valid)
                {
                    component = {};
                    component.Rotation.w = 1.0f;
                    component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                    component.Translation = Vector3{
                        mapped.position.x, mapped.position.y, mapped.position.z};
                    result.memoryFallback = true;
                    result.udp = true;
                    ++g_espStats.coordOk;
                    const bool held = mapped.heldLastGood || (!motionOk && bpRes.held_last_good) ||
                                      mapped.source == dfm::coord::CoordinateSource::LastGoodHold;
                    if (held)
                    {
                        ++g_espStats.coordHold;
                        g_coordinateDiagnostics.lastSource =
                            QingQingliyuanCoordinates::Source::LastGoodHold;
                    }
                    else if (mapped.source == dfm::coord::CoordinateSource::BreakpointDecrypt)
                    {
                        if (config.emu_dynkey)
                        {
                            // v106: 表值来自 Unicorn 离线解密（无断点），按外部模拟来源统计/显示。
                            ++g_espStats.coordEmu;
                            g_coordinateDiagnostics.lastSource =
                                QingQingliyuanCoordinates::Source::Emu;
                        }
                        else
                        {
                            ++g_espStats.coordBp;
                            g_coordinateDiagnostics.lastSource =
                                QingQingliyuanCoordinates::Source::Breakpoint;
                        }
                    }
                    else
                    {
                        ++g_espStats.coordRoot;
                        g_coordinateDiagnostics.lastSource =
                            QingQingliyuanCoordinates::Source::Root;
                    }
                    ++g_coordinateDiagnostics.succeeded;
                    CountUnpackCoordinate();
                    g_coordinateDiagnostics.lastX = mapped.position.x;
                    g_coordinateDiagnostics.lastY = mapped.position.y;
                    g_coordinateDiagnostics.lastZ = mapped.position.z;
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

        // v26: ACE 密文伪值拦截。实测 RepMovement 会把 ACE 密文形态的伪值当明文接受：
        // (-189.8,189.8,0.0)、(-377.5,377.5,-1193.5)、(-0.1,0.1,-816.1)。
        // 共同形态 X == -Y（严格镜像）、|X|>0、Z <= 0，且量级远小于真实世界坐标
        // （真实值在 ±数万 cm）。这类值不是世界坐标，不能进坐标映射。
        if (repReadOk &&
            std::fabs(repPos.x + repPos.y) <= 0.05f &&
            std::fabs(repPos.x) > 0.0f &&
            repPos.z <= 0.0f)
        {
            repReadOk = false;
        }
        const bool repTranslationOk =
            repReadOk &&
            dfm::coord::IsReasonableCoordinate({repPos.x, repPos.y, repPos.z});
        if (config.emu_decrypt && rootPointerValid &&
            emu::IsComponentOutOfRange(root) &&
            !meshTranslationOk && !rootTranslationOk && !repTranslationOk)
        {
            ++g_espStats.coordFail;
            ++g_coordinateDiagnostics.failed;
            return false;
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
            mapIn.allowJumpSuppression =
                config.dfm_jump_suppress;
            mapIn.allowLastGoodHold = config.dfm_last_good_hold;
            mapIn.jumpThresholdCm = static_cast<float>(config.dfm_jump_threshold_cm);
            mapIn.holdMaxFrames = static_cast<std::uint32_t>(config.dfm_hold_max_frames);
            // v54: 速度门禁 12m/s；疑似跳变回退上一有效值，保持 24 帧且轨迹自洽才重新锚定
            mapIn.maxSpeedCmPerSec = kVelocityGateMaxSpeedCmPerSec;
            mapIn.reanchorFrames = kVelocityGateReanchorFrames;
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
            // v57: 解密得到的 component.Translation 是 Mesh 组件原点（站在地面的脚底原点）。
            // UE 骨架的 Pelvis 局部高度约 +halfHeight，直接保留在矩阵结果里；
            // 旧代码把 Pelvis 强行放到脚底锚点，导致整副骨骼/方框下沉约一个骨盆高度。
            componentMatrix.M[3][0] = anchor->x;
            componentMatrix.M[3][1] = anchor->y;
            componentMatrix.M[3][2] = anchor->z;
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
        auto rejectLog = [&](const char *why) {
            static std::unordered_map<uintptr_t, std::pair<long long, std::string>> s_reject;
            const long long sec = static_cast<long long>(std::time(nullptr));
            auto it = s_reject.find(actor);
            if (it == s_reject.end() || it->second.first != sec || it->second.second != why)
            {
                if (s_reject.size() > 512)
                    s_reject.clear();
                s_reject[actor] = {sec, why};
                EMU_LOGI("prepare-reject: actor=0x%llX why=%s player=%d loot=%d cls=%s",
                         static_cast<unsigned long long>(actor), why,
                         actorRecord.player ? 1 : 0, actorRecord.loot ? 1 : 0,
                         actorRecord.className.c_str());
            }
        };
        if (actor == frame.pawn)
        {
            rejectLog("self-pawn");
            return false;
        }
        // v67: 玩家 ESP 只接受快照里真正的角色记录。
        // 死亡盒 NC_BP_Inventory_DeadBody_C 等掉落物在快照里是 loot=true/player=false，
        // 旧代码不检查 record.player，只要 +0x3D0 恰好是可读指针就把它当角色画玩家框，
        // 表现为"人死了变成盒子还绘制"。
        if (!actorRecord.player || actorRecord.loot)
        {
            if (actorRecord.player || actorRecord.className.find("Character") != std::string::npos ||
                actorRecord.className.find("Pawn") != std::string::npos)
                rejectLog("record-not-player");
            return false;
        }
        if (actorRecord.className.find("DeadBody") != std::string::npos ||
            actorRecord.className.find("DeathBox") != std::string::npos ||
            actorRecord.className.find("Corpse") != std::string::npos)
        {
            rejectLog("dead-body-class");
            return false;
        }

        // v11：自定义类名过滤（逗号分隔，子串匹配）；默认关闭 = 全画。
        if (config.class_filter_enable && !config.class_filter.empty())
        {
            bool matched = false;
            const std::string_view filter(config.class_filter);
            size_t begin = 0;
            while (begin <= filter.size())
            {
                const size_t comma = filter.find(',', begin);
                std::string_view token = filter.substr(
                    begin,
                    comma == std::string_view::npos
                        ? std::string_view::npos
                        : comma - begin);
                const size_t first = token.find_first_not_of(" \t\r\n");
                const size_t last = token.find_last_not_of(" \t\r\n");
                if (first != std::string_view::npos)
                    token = token.substr(first, last - first + 1);
                else
                    token = {};
                if (!token.empty() &&
                    actorRecord.className.find(token) != std::string::npos)
                {
                    matched = true;
                    break;
                }
                if (comma == std::string_view::npos)
                    break;
                begin = comma + 1;
            }
            if (!matched)
            {
                rejectLog("class-filter");
                return false;
            }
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
            rejectLog("no-mesh-or-class");
            return false;
        }
        if (!ReadHealth(actor, player.health, player.maxHealth))
        {
            player.health = 100.0f;
            player.maxHealth = 100.0f;
        }
        // v95: AGPCharacterBase::LastIsDead（actor+0xE35）。玩家被打死、尸体尚未
        // 被拾取成盒期间，角色 actor 仍留在 ULevel 的 Actors 里且类名仍是
        // NC_BP_DFMCharacter_C；只靠 Health 偶尔读到旧值，结果给“已经成盒的人”
        // 继续画玩家框。这里用 LastIsDead 作为独立判死信号，命中即不进入绘制。
        {
            const unsigned lastIsDead =
                static_cast<unsigned>(driver->read<uint8_t>(actor + Offset::Actor::BotIsDead));
            static std::unordered_map<uintptr_t, unsigned> s_lastIsDeadSeen;
            auto dit = s_lastIsDeadSeen.find(actor);
            if (dit == s_lastIsDeadSeen.end())
            {
                if (s_lastIsDeadSeen.size() < 512)
                {
                    s_lastIsDeadSeen[actor] = lastIsDead;
                    EMU_LOGI("dead-probe: actor=0x%llX cls=%s cur=%.2f max=%.2f lastIsDead=%u",
                             static_cast<unsigned long long>(actor), actorRecord.className.c_str(),
                             player.health, player.maxHealth, lastIsDead);
                }
            }
            else if (dit->second != lastIsDead)
            {
                dit->second = lastIsDead;
                EMU_LOGI("dead-probe-change: actor=0x%llX cls=%s cur=%.2f max=%.2f lastIsDead=%u",
                         static_cast<unsigned long long>(actor), actorRecord.className.c_str(),
                         player.health, player.maxHealth, lastIsDead);
            }
            if (lastIsDead != 0)
            {
                rejectLog("last-is-dead");
                return false;
            }
        }
        player.playerState =
            driver->read<uintptr_t>(
                actor + Offset::Actor::PlayerState);
        // v80: 真机取证 PlayerState::DeathState 对这些 health=100/max=100 的活人角色
        // 同样读到 1（所有真人整队被 v67 的 (stateDead&1) 条件误杀，prep 只剩 AI/垃圾
        // 对象，画面上近身真人完全没有框）。该字节不能单独判死；只信 HealthComponent。
        player.down = player.health <= 0.0f;
        if (player.down)
        {
            const uint8_t stateDead =
                IsPointer(player.playerState)
                    ? driver->read<uint8_t>(
                        player.playerState + Offset::PlayerState::DeathState)
                    : 0;
            static std::unordered_map<uintptr_t, long long> s_downDetailLog;
            const long long sec = static_cast<long long>(std::time(nullptr));
            auto dit = s_downDetailLog.find(actor);
            if (dit == s_downDetailLog.end() || dit->second != sec)
            {
                s_downDetailLog[actor] = sec;
                EMU_LOGI("prepare-down: actor=0x%llX cls=%s health=%.2f max=%.2f stateDead=%u ps=0x%llX",
                         static_cast<unsigned long long>(actor), actorRecord.className.c_str(),
                         player.health, player.maxHealth, static_cast<unsigned>(stateDead),
                         static_cast<unsigned long long>(player.playerState));
            }
            return false;
        }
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
        {
            rejectLog("ignore-bot");
            return false;
        }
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
            const int tmTeam = IsPointer(teamComponent)
                ? driver->read<int>(
                    teamComponent + Offset::TeamComponent::TeamID)
                : 0;
            const int tmCamp = IsPointer(teamComponent)
                ? driver->read<int>(
                    teamComponent + Offset::TeamComponent::FactionID)
                : 0;
            const int psTeam = IsPointer(player.playerState)
                ? driver->read<int>(
                    player.playerState + Offset::PlayerState::TeamID)
                : 0;
            const int psCamp = IsPointer(player.playerState)
                ? driver->read<int>(
                    player.playerState + Offset::PlayerState::Camp)
                : 0;
            player.team = tmTeam != 0 ? tmTeam : psTeam;
            // v85 队友屏蔽重写：
            // 1) TeamMgr.TeamID 与 PlayerState.TeamID 任一与本地相同即队友；
            // 2) 本地队伍读不到时（或大战场模式）用阵营 Camp 兜底；
            // 3) 已判定为队友的 actor 记住，防止某一帧字段瞬时读到 0 被放行而闪烁。
            const bool sameTeam =
                frame.team != 0 &&
                ((tmTeam != 0 && tmTeam == frame.team) ||
                 (psTeam != 0 && psTeam == frame.team));
            const bool campUsable =
                frame.camp != 0 &&
                (config.large_battlefield_mode || frame.team == 0);
            const bool sameCamp =
                campUsable &&
                ((tmCamp != 0 && tmCamp == frame.camp) ||
                 (psCamp != 0 && psCamp == frame.camp));
            static std::unordered_map<uintptr_t, uint64_t> s_knownTeammates;
            const uint64_t teamNowMs = MotionNowMs();
            if (s_knownTeammates.size() > 256)
                s_knownTeammates.clear();
            const bool anyTeamRead = tmTeam != 0 || psTeam != 0;
            const bool contradictsTeammate = frame.team != 0 && anyTeamRead && !sameTeam;
            if (sameTeam || sameCamp)
                s_knownTeammates[player.actor] = teamNowMs;
            else if (contradictsTeammate &&
                     s_knownTeammates.find(player.actor) != s_knownTeammates.end())
                s_knownTeammates.erase(player.actor); // 地址被复用成敌人
            const bool knownTeammate =
                s_knownTeammates.find(player.actor) != s_knownTeammates.end();
            const bool hideWanted =
                config.block_teammate && !config.shooting_range_mode;
            const bool hideTeammate =
                hideWanted && (sameTeam || sameCamp || knownTeammate);
            {
                static std::unordered_map<uintptr_t, uint64_t> s_teamLogged;
                static size_t s_teamLogs = 0;
                const uint64_t sig =
                    (static_cast<uint64_t>(tmTeam & 0xFFFF) << 48) |
                    (static_cast<uint64_t>(psTeam & 0xFFFF) << 32) |
                    (static_cast<uint64_t>(tmCamp & 0xFFFF) << 16) |
                    static_cast<uint64_t>(psCamp & 0xFFFF) |
                    (static_cast<uint64_t>(knownTeammate ? 1 : 0) << 63);
                auto it = s_teamLogged.find(player.actor);
                if (s_teamLogs < 96 &&
                    (it == s_teamLogged.end() || it->second != sig))
                {
                    s_teamLogged[player.actor] = sig;
                    ++s_teamLogs;
                    EMU_LOGI("team-filter: actor=0x%llX selfTeam=%d selfCamp=%d "
                             "tmTeam=%d psTeam=%d tmCamp=%d psCamp=%d "
                             "sameTeam=%d sameCamp=%d known=%d block=%d hide=%d",
                             static_cast<unsigned long long>(player.actor),
                             frame.team, frame.camp, tmTeam, psTeam,
                             tmCamp, psCamp, sameTeam ? 1 : 0,
                             sameCamp ? 1 : 0, knownTeammate ? 1 : 0,
                             hideWanted ? 1 : 0,
                             hideTeammate ? 1 : 0);
                }
            }
            if (hideTeammate)
            {
                rejectLog(sameTeam ? "teammate-team" :
                          (sameCamp ? "teammate-camp" : "teammate-known"));
                return false;
            }

            uint8_t exitState =
                driver->read<uint8_t>(
                    player.playerState + Offset::PlayerState::ExitStatus);
            if (exitState == 3)
            {
                rejectLog("exit-status-3");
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

    // v68: 读取角色真实朝向（弧度）。优先 AActor::ReplicatedMovement.Rotation（FRotator，
    // 明文，随复制下发），无效时退回 Mesh/RootComponent 的 ComponentToWorld 四元数。
    bool ReadCharacterFacingYaw(
        uintptr_t actor,
        uintptr_t mesh,
        float &yawRad,
        const char *&source,
        float *meshComponentYaw = nullptr,
        bool *meshComponentOk = nullptr)
    {
        yawRad = 0.0f;
        source = "none";
        if (meshComponentYaw)
            *meshComponentYaw = 0.0f;
        if (meshComponentOk)
            *meshComponentOk = false;
        auto fromQuat = [](const FTransform &tf, float &outYaw) -> bool {
            const Quat &q = tf.Rotation;
            if (!std::isfinite(q.x) || !std::isfinite(q.y) ||
                !std::isfinite(q.z) || !std::isfinite(q.w))
                return false;
            const float n2 = q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w;
            if (std::fabs(n2 - 1.0f) > 0.15f)
                return false;
            // UE FQuat 旋转单位 X 轴得到水平前向。
            const float fx = 1.0f - 2.0f * (q.y * q.y + q.z * q.z);
            const float fy = 2.0f * (q.x * q.y + q.w * q.z);
            if (fx * fx + fy * fy < 0.01f)
                return false;
            outYaw = std::atan2(fy, fx);
            return std::isfinite(outYaw);
        };
        bool repOk = false;
        float repYaw = 0.0f;
        FRotator rot{};
        if (ReadDriverMem(actor + Offset::RepMovement::Offset + Offset::RepMovement::Rotation,
                          &rot, sizeof(rot)) &&
            std::isfinite(rot.Pitch) && std::isfinite(rot.Yaw) && std::isfinite(rot.Roll) &&
            std::fabs(rot.Pitch) <= 89.5f && std::fabs(rot.Roll) <= 90.0f &&
            std::fabs(rot.Yaw) <= 3600.0f)
        {
            repYaw = rot.Yaw * 0.01745329238474369f;
            repOk = true;
        }
        bool meshOk = false;
        float meshYaw = 0.0f;
        if (IsPointer(mesh))
        {
            FTransform tf{};
            if (ReadDriverMem(mesh + Offset::Mesh::Transform, &tf, sizeof(tf)))
                meshOk = fromQuat(tf, meshYaw);
        }
        // v69 实测：远端真人 rep/root 给出的是角色朝向（如 8.4°），Mesh 组件四元数恒为
        // 角色朝向-90°（如 -79°）——骨骼局部空间的前向是组件 +Y。真实骨骼必须用 Mesh
        // 自己的四元数还原，直接套 rep 朝向会整体偏 90°。
        if (meshComponentYaw && meshOk)
            *meshComponentYaw = meshYaw;
        if (meshComponentOk)
            *meshComponentOk = meshOk;
        bool rootOk = false;
        float rootYaw = 0.0f;
        // v75: rep/mesh 都读到时无需再为诊断读取 RootComponent 四元数；每帧每目标省一次
        // 跨进程结构读取，也移除 v69 遗留的 facing-probe 日志与哈希查找。
        if (!repOk && !meshOk)
        {
            const uintptr_t rootRaw = driver->read<uintptr_t>(actor + Offset::Actor::RootComponent);
            const uintptr_t root = QingQingliyuanBreakpointDecrypt::ClearPointerTag(rootRaw);
            if (IsPointer(root))
            {
                FTransform tf{};
                if (ReadDriverMem(root + Offset::Component::Transform, &tf, sizeof(tf)))
                    rootOk = fromQuat(tf, rootYaw);
            }
        }
        if (repOk)
        {
            yawRad = repYaw;
            source = "rep";
            return true;
        }
        if (meshOk)
        {
            yawRad = meshYaw;
            source = "mesh";
            return true;
        }
        if (rootOk)
        {
            yawRad = rootYaw;
            source = "root";
            return true;
        }
        return false;
    }

    bool FinishPlayer(
        const FrameContext &frame,
        PlayerData &player,
        const FTransform &component)
    {
        float facingYaw = 0.0f;
        const char *facingSrc = "none";
        float meshComponentYaw = 0.0f;
        bool meshComponentOk = false;
        const bool hasFacing = ReadCharacterFacingYaw(player.actor, player.mesh, facingYaw, facingSrc,
                                                      &meshComponentYaw, &meshComponentOk);
        {
            struct FacingLogKey
            {
                const char *src = nullptr;
                int yawDeciDeg = 0;
            };
            static std::unordered_map<uintptr_t, FacingLogKey> s_faceLogged;
            if (s_faceLogged.size() < 96)
            {
                const float yawDeg = hasFacing ? facingYaw * 57.29578f : 0.0f;
                const int yawDeciDeg = static_cast<int>(std::lround(yawDeg * 10.0f));
                auto it = s_faceLogged.find(player.actor);
                if (it == s_faceLogged.end() || it->second.src != facingSrc ||
                    it->second.yawDeciDeg != yawDeciDeg)
                {
                    s_faceLogged[player.actor] = {facingSrc, yawDeciDeg};
                    EMU_LOGI("player-facing: actor=0x%llX yaw=%.1f src=%s ok=%d udp=%d isBot=%d",
                             static_cast<unsigned long long>(player.actor),
                             yawDeg,
                             facingSrc, hasFacing ? 1 : 0, player.udpPosition ? 1 : 0, player.isBot ? 1 : 0);
                }
            }
        }
        // v59: 优先使用真实骨骼；断点路径此前因 udpPosition=true 永远跳过 ReadBones，
        // 只画头/脚两个点。现在先安全探测：骨数组可读且各关节落在脚底锚点的
        // 合理人体范围内才采用；否则回退到以脚底为原点的 15 关节站姿模板。
        bool usedRealBones = false;
        if (!player.udpPosition)
        {
            usedRealBones = ReadBones(
                player.mesh,
                component,
                frame.projection,
                player.bones,
                player.position,
                &player.actorPosition);
        }
        // v93: 恢复用真实骨骼矩阵拟合卧倒/蹲姿；v92 强制站姿模板会让倒地目标
        // 的框竖着立在空处，偏离更大。
        else if (config.bone && IsPointer(player.mesh))
        {
            const Vector3 anchor = component.Translation;
            const float hh = player.capsuleHalfHeight;
            BoneData probed{};
            Vector3 probedHead{};
            bool plausible = false;
            float headDz = 0.0f, pelvisDz = 0.0f, footDz = 0.0f;
            FTransform probeComponent = component;
            float boneYaw = 0.0f;
            bool haveBoneYaw = false;
            if (meshComponentOk)
            {
                boneYaw = meshComponentYaw;
                haveBoneYaw = true;
            }
            else if (hasFacing)
            {
                // 无 Mesh 四元数时按真机实测关系回退：mesh = actor - 90°。
                boneYaw = facingYaw - 1.5707963267948966f;
                haveBoneYaw = true;
            }
            if (haveBoneYaw)
            {
                const float half = boneYaw * 0.5f;
                probeComponent.Rotation = Quat{0.0f, 0.0f, std::sin(half), std::cos(half)};
                probeComponent.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
            }
            if (ReadBones(
                    player.mesh,
                    probeComponent,
                    frame.projection,
                    probed,
                    probedHead,
                    &player.actorPosition))
            {
                bool finite = true;
                for (size_t slot = 0; slot < BoneSlotCount; ++slot)
                {
                    const Vector3 &w = probed.world[slot];
                    if (!std::isfinite(w.x) || !std::isfinite(w.y) ||
                        !std::isfinite(w.z))
                    {
                        finite = false;
                        break;
                    }
                }
                headDz = probed.world[Head].z - anchor.z;
                pelvisDz = probed.world[Pelvis].z - anchor.z;
                footDz = std::max(
                    probed.world[LeftFoot].z,
                    probed.world[RightFoot].z) - anchor.z;
                plausible = finite &&
                            headDz > hh * 0.80f && headDz < hh * 2.40f &&
                            pelvisDz > hh * 0.45f && pelvisDz < hh * 1.60f &&
                            footDz > -hh * 0.45f && footDz < hh * 0.45f;
            }
            static std::unordered_map<uintptr_t, bool> s_bpBoneProbeLogged;
            static size_t s_bpBoneProbeLogs = 0;
            if (s_bpBoneProbeLogs < 96 &&
                s_bpBoneProbeLogged.find(player.actor) ==
                    s_bpBoneProbeLogged.end())
            {
                s_bpBoneProbeLogged[player.actor] = plausible;
                ++s_bpBoneProbeLogs;
                EMU_LOGI("bp-bones-probe: actor=0x%llX ok=%d head_dz=%.1f "
                         "pelvis_dz=%.1f foot_dz=%.1f hh=%.1f",
                         static_cast<unsigned long long>(player.actor),
                         plausible ? 1 : 0,
                         headDz, pelvisDz, footDz, hh);
            }
            if (plausible)
            {
                player.bones = probed;
                player.position = probedHead;
                usedRealBones = true;
            }
        }
        if (usedRealBones)
        {
            player.syntheticBones = false;
        }
        else
        {
            player.udpPosition = true;
            player.syntheticBones = true;
            const Vector3 anchor = component.Translation;
            if (!dfm::coord::IsReasonableCoordinate({anchor.x, anchor.y, anchor.z}))
                return false;
            // v57/v58 真机校准：网格坐标投影落在角色脚底。
            // halfHeight≈90cm：foot=0、pelvis=1.00*hh、neck=1.55*hh、
            // head=1.72*hh（骨骼点），叠加头顶半径后上缘约 1.93*hh≈174cm。
            // v59: 补齐肩/肘/手/髋/膝/脚共 15 个关节；左右沿相机 right 轴展开，
            // 使断点加密角色在无可靠朝向时也有一副完整、跟随坐标与大小的 12 线骨骼。
            const float hh = player.capsuleHalfHeight;
            Vector3 right = frame.projection.right;
            Vector3 forwardAxis{0.0f, 0.0f, 0.0f};
            const bool oriented = hasFacing;
            if (oriented)
            {
                // v68: 不再永远朝向相机做广告牌。用角色真实朝向的右向量/前向量展开骨架，
                // 角色转身时肩线、髋线和前伸的手臂随朝向一起旋转。
                right = Vector3{-std::sin(facingYaw), std::cos(facingYaw), 0.0f};
                forwardAxis = Vector3{std::cos(facingYaw), std::sin(facingYaw), 0.0f};
            }
            const auto joint = [&](float side, float fwd, float up) -> Vector3 {
                const float lateral = side * hh;
                const float forward = fwd * hh;
                return Vector3{
                    anchor.x + right.x * lateral + forwardAxis.x * forward,
                    anchor.y + right.y * lateral + forwardAxis.y * forward,
                    anchor.z + right.z * lateral + forwardAxis.z * forward + hh * up};
            };
            // 有真实朝向：双臂略前伸持枪，侧视也能看出人物面朝哪边；无朝向：保持旧广告牌站姿。
            const float elbowFwd = oriented ? 0.10f : 0.0f;
            const float handFwd = oriented ? 0.30f : 0.0f;
            const float handSide = oriented ? 0.10f : 0.25f;
            const float handUp = oriented ? 1.10f : 1.00f;
            player.bones.world[Head] = joint(0.0f, 0.0f, 1.72f);
            player.bones.world[Neck] = joint(0.0f, 0.0f, 1.55f);
            player.bones.world[Pelvis] = joint(0.0f, 0.0f, 1.00f);
            player.bones.world[LeftShoulder] = joint(-0.23f, 0.0f, 1.48f);
            player.bones.world[RightShoulder] = joint(0.23f, 0.0f, 1.48f);
            player.bones.world[LeftElbow] = joint(-0.30f, elbowFwd, 1.23f);
            player.bones.world[RightElbow] = joint(0.30f, elbowFwd, 1.23f);
            player.bones.world[LeftHand] = joint(-handSide, handFwd, handUp);
            player.bones.world[RightHand] = joint(handSide, handFwd, handUp);
            player.bones.world[LeftHip] = joint(-0.12f, 0.0f, 1.00f);
            player.bones.world[RightHip] = joint(0.12f, 0.0f, 1.00f);
            player.bones.world[LeftKnee] = joint(-0.17f, 0.03f, 0.52f);
            player.bones.world[RightKnee] = joint(0.17f, 0.03f, 0.52f);
            player.bones.world[LeftFoot] = joint(-0.18f, 0.0f, 0.0f);
            player.bones.world[RightFoot] = joint(0.18f, 0.0f, 0.0f);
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

        player.positionScreen.screen = player.bones.screen[Head];
        player.positionScreen.depth = player.bones.depth[Head];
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
            if (config.weapon || config.dfm_web_radar)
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
            }

            if (config.equipment)
                player.equipment = ReadEquipment(player.actor);
            if (config.weight)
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

    struct PlayerBoxBounds
    {
        ImVec2 minimum{};
        ImVec2 maximum{};
        float Height() const { return maximum.y - minimum.y; }
        float Width() const { return maximum.x - minimum.x; }
    };

    // v57: 方框按真实人体上下缘取景，不再把 Pelvis（髋部）当脚底。
    // - udpPosition 为 true 时 FinishPlayer 走合成胶囊：Head=锚点+0.85*halfHeight、
    //   LeftFoot=锚点-halfHeight，直接以头顶与胶囊底为上下缘；
    // - 真实骨骼模式用 Head/Neck 投影补头顶、LeftFoot/RightFoot 投影补踝到鞋底，
    //   避免旧算法 pelvis ± 1.4*(head-pelvis) 让下缘伸到脚底以下、整体观感偏下。
    bool ComputePlayerBoxBounds(
        const PlayerData &player,
        PlayerBoxBounds &out,
        float widthRatio = 0.55f)
    {
        const ImVec2 &head = player.bones.screen[Head];
        const ImVec2 &neck = player.bones.screen[Neck];
        const ImVec2 &pelvis = player.bones.screen[Pelvis];
        const ImVec2 &leftFoot = player.bones.screen[LeftFoot];
        const ImVec2 &rightFoot = player.bones.screen[RightFoot];
        const auto finitePoint = [](const ImVec2 &p) {
            return std::isfinite(p.x) && std::isfinite(p.y);
        };
        if (!finitePoint(head) || !finitePoint(neck) || !finitePoint(pelvis) ||
            pelvis.y <= head.y)
        {
            return false;
        }

        float top = head.y;
        float bottom = pelvis.y;
        const float skullCap =
            std::max(1.5f, std::fabs(neck.y - head.y) * 0.9f);
        if (player.syntheticBones)
        {
            // 合成胶囊（断点解密 / UDP 兜底）：脚点即胶囊底，不再额外向下加边距。
            if (!finitePoint(leftFoot) || leftFoot.y <= pelvis.y)
                return false;
            top = head.y - skullCap;
            bottom = leftFoot.y;
        }
        else if (finitePoint(leftFoot) && finitePoint(rightFoot) &&
                 leftFoot.y > pelvis.y && rightFoot.y > pelvis.y)
        {
            // 真实骨骼：脚骨在踝部，按小腿投影长度补一小段鞋底厚度。
            const float footY = std::max(leftFoot.y, rightFoot.y);
            const float legUnit = std::max(1.0f, footY - pelvis.y);
            top = head.y - skullCap;
            bottom = footY + std::min(6.0f, legUnit * 0.06f);
        }
        else
        {
            // 脚骨投影异常时的保守回退，仍以头骨为上限。
            const float span = PlayerSpan(player, 1.4f);
            if (!std::isfinite(span) || span <= 0.0f)
                return false;
            top = head.y - skullCap;
            bottom = pelvis.y + span;
        }

        const float height = bottom - top;
        if (!std::isfinite(height) || height < 2.0f)
            return false;
        const float centerX = (head.x + pelvis.x) * 0.5f;
        const float width = std::max(height * widthRatio, 6.0f);
        out.minimum = ImVec2(centerX - width * 0.5f, top);
        out.maximum = ImVec2(centerX + width * 0.5f, bottom);
        return finitePoint(out.minimum) && finitePoint(out.maximum);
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
        PlayerBoxBounds bounds{};
        if (!ComputePlayerBoxBounds(player, bounds))
            return;
        const ImVec2 minimum = bounds.minimum;
        const ImVec2 maximum = bounds.maximum;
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
            PlayerBoxBounds bounds{};
            if (!ComputePlayerBoxBounds(player, bounds))
                return;
            const float height = bounds.Height();
            const float x = bounds.minimum.x - 9.0f;
            const float y = bounds.minimum.y;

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
                    kRayOriginY),
                ImVec2(
                    player.bones.screen[Head].x,
                    player.bones.screen[Head].y - 100.0f),
                player.color);
        }

        DrawInfo(draw, player);

        if (player.syntheticBones)
        {
            // 无真实骨骼矩阵：头/脚锚点用于定框，站姿模板用于完整骨骼线。
            const ImVec2 &head = player.bones.screen[Head];
            const ImVec2 &feet = player.bones.screen[LeftFoot];
            draw->AddCircleFilled(head, 3.5f, player.color);
            draw->AddCircleFilled(feet, 2.5f, player.color);
            if (config.bone && !player.down)
                DrawSkeleton(draw, player);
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
        // v60: 统计按帧清零。v59 只在 GetFrame 成功后才清 g_espStats，Frame 失败
        // （GWorld 未定位等）时 loop 心跳打印的还是上一帧的 actors/drawn/screen，
        // 看起来像“还在绘制”，实际屏幕已空。清零后心跳如实反映本帧没画。
        g_espStats = {};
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

        // v74：旧缓存每到整秒就在渲染帧里同步 PreparePlayer 全部 Actor（名称/队伍/装备
        // 多次驱动读），Actor 60~80 时形成周期性单帧尖峰，表现为"每隔一下卡一下"。
        // 改为双缓冲增量刷新：后台 staging 每帧只处理 kPreparePerFrame 个 Actor，全部完成
        // 后一次性 swap；刷新期间继续使用旧缓存，位置/骨骼仍逐帧读取。
        static std::vector<PlayerData> s_preparedPlayers;
        static std::vector<PlayerData> s_preparedStaging;
        // v78: actors 由每帧扫描重建，顺序/成员会在刷新途中变化；增量刷新必须针对
        // 开始时拍下的稳定快照迭代，否则按下标推进可能跳过刚移动位置的角色（近身敌人漏绘）。
        static std::vector<ActorRecord> s_prepareSnapshot;
        static size_t s_prepareCursor = 0;
        static bool s_prepareInProgress = false;
        static long long s_preparedStamp = -1;
        static uintptr_t s_preparedWorld = 0;
        const long long prepareNow =
            static_cast<long long>(std::time(nullptr));
        if (frame.world != s_preparedWorld)
        {
            // 切图/新对局只发生一次，直接同步建立首份缓存。
            s_preparedWorld = frame.world;
            s_preparedStamp = prepareNow;
            s_prepareInProgress = false;
            s_prepareCursor = 0;
            s_preparedStaging.clear();
            s_preparedPlayers.clear();
            s_preparedPlayers.reserve(actors.size());
            for (const ActorRecord &record : actors)
            {
                PlayerData player{};
                if (PreparePlayer(record, frame, player))
                    s_preparedPlayers.push_back(std::move(player));
            }
        }
        else
        {
            if (!s_prepareInProgress && prepareNow != s_preparedStamp)
            {
                s_prepareInProgress = true;
                s_prepareCursor = 0;
                s_prepareSnapshot = actors;
                s_preparedStaging.clear();
                s_preparedStaging.reserve(s_prepareSnapshot.size());
                s_preparedStamp = prepareNow;
            }
            if (s_prepareInProgress)
            {
                constexpr size_t kPreparePerFrame = 4;
                const size_t target =
                    std::min(s_prepareSnapshot.size(), s_prepareCursor + kPreparePerFrame);
                for (; s_prepareCursor < target; ++s_prepareCursor)
                {
                    PlayerData player{};
                    if (PreparePlayer(s_prepareSnapshot[s_prepareCursor], frame, player))
                        s_preparedStaging.push_back(std::move(player));
                }
                if (s_prepareCursor >= s_prepareSnapshot.size())
                {
                    s_preparedPlayers.swap(s_preparedStaging);
                    s_preparedStaging.clear();
                    s_prepareSnapshot.clear();
                    s_prepareInProgress = false;
                    s_prepareCursor = 0;
                }
            }
        }
        g_espStats.preparedPlayers =
            static_cast<int>(s_preparedPlayers.size());
        std::vector<PlayerData> &players = s_preparedPlayers;

        // v67: 缓存最多 1 秒；若角色在这 1 秒内死亡/变成盒子，这里每帧复检并立即停画。
        players.erase(
            std::remove_if(players.begin(), players.end(), [&](PlayerData &p) {
                // v80: DeathState 位在本赛季对活人也会置 1，不能作为每帧淘汰依据；
                // v95: 增加 AGPCharacterBase::LastIsDead 每帧复检，Health 读到旧值时
                // 也能在角色成盒的同一帧停画。
                if (driver->read<uint8_t>(p.actor + Offset::Actor::BotIsDead) != 0)
                {
                    p.down = true;
                    return true;
                }
                const uintptr_t hm = driver->read<uintptr_t>(p.actor + Offset::Actor::HealthMgrComponent);
                const uintptr_t hb = IsPointer(hm)
                    ? driver->read<uintptr_t>(hm + Offset::HealthComponent::HealthBase) : 0;
                if (IsPointer(hb))
                {
                    const float cur = driver->read<float>(hb + Offset::HealthComponent::CurrentHealth);
                    if (std::isfinite(cur) && cur <= 0.0f)
                    {
                        p.down = true;
                        return true;
                    }
                }
                return false;
            }),
            players.end());

    for (PlayerData &player : players)
    {
        FTransform component{};
        PlayerTransformResult transformResult{};
        const bool playerTfOk = ReadPlayerTransform(
            player.actor,
            player.mesh,
            frame.view.Location,
            component,
            transformResult);
        if (playerTfOk && config.dfm_proxy_probe)
        {
            // v102 诊断：扫描 Mesh 组件的指针字段，寻找持有逐帧明文世界变换的渲染代理对象。
            ProbeSceneProxyTransform(player.actor, player.mesh, component.Translation,
                                     player.udpPosition ? 1 : 0);
        }
        if (!playerTfOk)
        {
                ++g_espStats.transformFailure;
                static std::unordered_map<uintptr_t, long long> s_tfFailLog;
                if (s_tfFailLog.size() > 512)
                    s_tfFailLog.clear();
                auto fit = s_tfFailLog.find(player.actor);
                if (fit == s_tfFailLog.end() || fit->second != prepareNow)
                {
                    s_tfFailLog[player.actor] = prepareNow;
                    EMU_LOGI("player-tf-fail: actor=0x%llX mesh=0x%llX isBot=%d udp=%d team=%d name=%s",
                             static_cast<unsigned long long>(player.actor),
                             static_cast<unsigned long long>(player.mesh),
                             player.isBot ? 1 : 0, player.udpPosition ? 1 : 0,
                             player.team, player.name.c_str());
                }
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
                static std::unordered_map<uintptr_t, long long> s_finishFailLog;
                if (s_finishFailLog.size() > 512)
                    s_finishFailLog.clear();
                auto fit = s_finishFailLog.find(player.actor);
                if (fit == s_finishFailLog.end() || fit->second != prepareNow)
                {
                    s_finishFailLog[player.actor] = prepareNow;
                    EMU_LOGI("player-finish-fail: actor=0x%llX isBot=%d pos=(%.1f,%.1f,%.1f) name=%s",
                             static_cast<unsigned long long>(player.actor),
                             player.isBot ? 1 : 0,
                             component.Translation.x, component.Translation.y, component.Translation.z,
                             player.name.c_str());
                }
                ++g_espStats.boneFailure;
            }
        }



        static std::vector<DFMAimbot::Candidate> aimCandidates;
        aimCandidates.clear();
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
            const bool onScreen = IsPlayerOnScreen(player);
            if (onScreen)
                ++g_espStats.screenPlayers;
            DrawRadarPlayer(draw, frame, player);
            DrawPlayerRecord(draw, player);
            if (onScreen || config.outofscreen)
                ++g_espStats.drawnPlayers;
        }

        // v81: 屏内人数固定显示在顶部中央、所有射线起点的上方。
        if (g_espStats.screenPlayers > 0)
        {
            char countText[32]{};
            std::snprintf(countText, sizeof(countText), "人数: %d", g_espStats.screenPlayers);
            DrawCenteredText(
                draw,
                ImVec2(static_cast<float>(abs_ScreenX) * 0.5f, kPlayerCountY),
                countText,
                kPlayerCountColor,
                kPlayerCountFontSize);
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
            static DFMWebRadar::FrameSnapshot webSnap;
            webSnap.players.clear();
            webSnap.loot.clear();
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
