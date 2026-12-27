#include "dfm_player_esp.h"

#include "Offsets.h"
#include "UEhelper.h"
#include "config.h"
#include "dfm_aimbot.h"
#include "dfm_esp_runtime.h"
#include "dfm_loot_esp.h"
#include "dfm_visibility.h"
#include "draw.h"
#include "physx_los.h"
#include "decrypt/coordinate_selection.h"
#include "decrypt/breakpoint_decrypt.h"
#include "decrypt/udp_coordinate_table.h"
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
    constexpr uintptr_t kActorKind = 0x94;
    constexpr uintptr_t kActorDisabled = 0;
    constexpr uintptr_t kEquipmentArray = 0x1D8;
    constexpr uintptr_t kLiveMeshRotation = 0x1D0;
    constexpr float kDefaultCapsuleHalfHeightCm = 90.0f;

    constexpr int kBoneCount = 80;
    constexpr int kBoneStride = 48;
    constexpr int kBoneBytes = kBoneCount * kBoneStride;
    constexpr uintptr_t kComponentVelocityOffset = 0x190;
    constexpr float kUdpPredictionMaxSeconds = 0.35f;
    constexpr float kMemoryVelocityBlend = 0.35f;
    constexpr float kMemoryOnlyVelocityScale = 0.5f;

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
        bool udpPosition = false;   // 仅位置模式（无可用骨骼旋转或 ReadBones 失败）
        bool hasAnchor = false;     // 坐标来自 Root/RepMovement/Actor 胶囊中心，ReadBones 需锚定 Pelvis
        bool positionCenterOrigin = false; // 仅位置模式下原点为胶囊中心（z±halfHeight），否则为脚底原点（z+2*halfHeight）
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

    // 坐标解密：记录每个 Actor 上一帧采用的位置，用于「候选矩阵」的
    // 时间连续性挑选。加密状态下状态位可能不可信，但同一实体的坐标
    // 不会在一帧内跨越大半张地图，这个约束比 flag 更可靠。
    struct LastActorPosition
    {
        Vector3 position{};
        std::uint64_t frame = 0;
    };
    std::unordered_map<uintptr_t, LastActorPosition> g_lastActorPositions;

// v24: RepMovement 读取统计。这三个计数直接回答
// “远端真人的坐标到底密不密”。
uint64_t g_repAttempted = 0;
uint64_t g_repReadOk = 0;
uint64_t g_repEncrypted = 0;
uint64_t g_repValid = 0;
uint64_t g_repEncryptedSeen = 0;

    // v26: [rep] 日志按 actor 去重。
    // 旧实现是全局计数 g_repEncryptedSeen（前 8 条 + 每 256 条），而远端
    // 真人 actor 每帧都在轮转，计数一旦跨过 8 就直接把整段静音 —— 既刷不
    // 出问题也不给信息。改成每个 actor 只在其 Index 变化时打一行，并限制
    // 单次统计窗口内的总行数，保证日志量可控又能看到滚动 Index。
    struct RepCipherStamp
    {
        uint16_t index = 0xFFFF;
        uint64_t hits = 0;
        uint64_t lastMs = 0;
    };
    std::unordered_map<uintptr_t, RepCipherStamp> g_repCipherSeen;
    constexpr uint64_t kRepCipherLogIntervalMs = 5000;
    constexpr size_t kRepCipherMapLimit = 512;

    uint64_t RepMonoMs()
    {
        using namespace std::chrono;
        return static_cast<uint64_t>(
            duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
    }

    // 返回 true 表示这一次该打日志：该 actor 首次出现密文、Index 变了、
    // 或距上次打印超过 5 s。
    bool ShouldLogRepCipher(uintptr_t actor, uint16_t index, uint64_t &hits)
    {
        const uint64_t now = RepMonoMs();
        auto it = g_repCipherSeen.find(actor);
        if (it == g_repCipherSeen.end())
        {
            if (g_repCipherSeen.size() >= kRepCipherMapLimit)
                g_repCipherSeen.clear();
            RepCipherStamp stamp;
            stamp.index = index;
            stamp.hits = 1;
            stamp.lastMs = now;
            g_repCipherSeen.emplace(actor, stamp);
            hits = 1;
            return true;
        }
        ++it->second.hits;
        hits = it->second.hits;
        const bool indexChanged = it->second.index != index;
        const bool stale = now - it->second.lastMs >= kRepCipherLogIntervalMs;
        if (!indexChanged && !stale)
            return false;
        it->second.index = index;
        it->second.lastMs = now;
        return true;
    }

    float CandidateDistance(const Vector3 &a, const Vector3 &b)
    {
        const float dx = a.x - b.x;
        const float dy = a.y - b.y;
        const float dz = a.z - b.z;
        return std::sqrt(dx * dx + dy * dy + dz * dz);
    }

    bool IsPlausibleDecryptedPosition(const Vector3 &position)
    {
        if (!qingqingliyuan::babao::IsValidCoordinate(
                {position.x, position.y, position.z}))
            return false;
        // v24: 拒掉“单一标量被当三元组读”的坐标。
        // 真机日志里三个不同 actor 落在同一条直线上：
        //   (-299.47,  299.47, -1105.47)   y == -x, z - x == -806
        //   (-437.13,  437.13, -1243.13)
        //   (-313.96,  313.96, -1119.96)
        // 世界坐标不可能这样。这是步长/偏移错读的特征，
        // 当坐标用会把所有实体投到同一个点。
        const float ax = std::fabs(position.x);
        const float ay = std::fabs(position.y);
        if (ax > 1.0f && ay > 1.0f)
        {
            const float sum = std::fabs(position.x + position.y);
            const float scale = std::max(ax, ay);
            if (sum <= scale * 0.002f)
                return false;  // y ≈ -x
        }
        return true;
    }

    // v36: 普通坐标解密的密文门禁。
    // USceneComponent 的三处坐标副本各自带一个 FEncHandler：
    //   +0x220 ComponentToWorld.Translation -> handler +0x238
    //   +0x148 FEncVector                   -> handler +0x154
    //   +0x160 副本                         -> handler +0x16C
    // uint16 Index == 0xFFFF 才是明文。以前只有 RepMovement 看了 Index，
    // mesh/root 完全没看，密文三个 float 被当世界坐标直接送进 W2S，
    // 表现就是「框有、位置全对不上或全挤在地图中心」。
    // 单个站点读到非 0xFFFF 有可能只是那 2 字节不是 handler，
    // 所以要求至少 2 个站点同时命中才判定密文。
    // 判据必须是完整 FEncHandler（4 字节），而不是「低 16 位不是 0xFFFF」。
    // 实测 component dump（emu_component 0x714C584720）：
    //   +0x154 = 66 00 01 07 -> Index=0x0066 bEncrypted=1 flags=0x07  (真 handler)
    //   +0x238 = 04 00 01 0F -> Index=0x0004 bEncrypted=1 flags=0x0F  (真 handler)
    //   +0x16C = EC 44 31 43 -> 不是 handler（落在坐标尾巴上）
    // 只看 Index != 0xFFFF 会让 +0x16C 恒真，明文组件被误判成密文后
    // 整帧坐标被丢干净，表现成「开了坐标解密反而一个框都没有」。
    // 现在要求 Index != 0xFFFF 且 bEncrypted == 1，两处同时命中才算密文。
    int CountEncryptedSites(uintptr_t component)
    {
        if (!driver || !IsPointer(component))
            return 0;
        struct EncHandlerBytes
        {
            uint16_t index;
            int8_t bEncrypted;
            uint8_t flags;
        };
        static_assert(sizeof(EncHandlerBytes) == 4, "FEncHandler 必须是 4 字节");
        static constexpr uintptr_t kHandlerOffsets[] = {0x238, 0x154, 0x16C};
        int hits = 0;
        for (uintptr_t offset : kHandlerOffsets)
        {
            EncHandlerBytes handler{};
            if (!driver->read(component + offset, &handler, sizeof(handler)))
                continue;
            if (handler.index != 0xFFFF && handler.bEncrypted == 1)
                ++hits;
        }
        return hits;
    }

    // 每个 component 30 s 最多一行：密文 component 会让整帧框全错位，
    // 日志里必须能看出是哪个组件被判成密文，否则无从排查。
    std::unordered_map<uintptr_t, uint64_t> g_componentCipherSeen;
    void MaybeLogComponentCipher(uintptr_t actor, uintptr_t component, const char *tag)
    {
        constexpr uint64_t kIntervalMs = 30000;
        constexpr size_t kLimit = 256;
        const uint64_t now = RepMonoMs();
        auto it = g_componentCipherSeen.find(component);
        if (it != g_componentCipherSeen.end())
        {
            if (now - it->second < kIntervalMs)
                return;
            it->second = now;
        }
        else
        {
            if (g_componentCipherSeen.size() >= kLimit)
                g_componentCipherSeen.clear();
            g_componentCipherSeen.emplace(component, now);
        }
        std::printf("[enc] %s actor=0x%llX component=0x%llX FEncHandler 命中 2+ 处"
                    "（bEncrypted=1，密文；已从普通坐标解密剔除）\n",
                    tag,
                    static_cast<unsigned long long>(actor),
                    static_cast<unsigned long long>(component));
    }

    // v26「坐标解密」= 候选矩阵挑选（A/B 已删）：
    //   1) RepMovement / Mesh / Root 三个候选；
    //   2) 有历史位置时按时间连续性选，没有历史时按离相机最近选；
    //   3) RepMovement 最低惩罚（远端真人权威坐标），Mesh/Root 加惩罚。
    bool PickDecryptedCandidate(
        uintptr_t actor,
        bool meshValid,
        const Vector3 &meshPosition,
        bool rootValid,
        const Vector3 &rootPosition,
        bool repValid,
        const Vector3 &repPosition,
        const Vector3 &observer,
        Vector3 &out,
        QingQingliyuanCoordinates::Source &source)
    {
        struct Candidate
        {
            Vector3 position{};
            QingQingliyuanCoordinates::Source source = QingQingliyuanCoordinates::Source::None;
            float penalty = 0.0f;
        };
        Candidate candidates[5]{};
        size_t count = 0;
        const auto addCandidate =
            [&](const Vector3 &position, QingQingliyuanCoordinates::Source kind, float penalty)
        {
            if (count >= 5 || !IsPlausibleDecryptedPosition(position))
                return;
            candidates[count++] = {position, kind, penalty};
        };
        // v24: RepMovement 是远端真人玩家的权威坐标来源，
        // ComponentToWorld 对他们不成立。给最低惩罚（负值）。
        if (repValid)
            addCandidate(repPosition, QingQingliyuanCoordinates::Source::RepMovement, -1000.0f);
        if (meshValid)
            addCandidate(meshPosition, QingQingliyuanCoordinates::Source::Mesh, 5000.0f);
        if (rootValid)
            addCandidate(rootPosition, QingQingliyuanCoordinates::Source::Root, 8000.0f);
        if (count == 0)
            return false;

        const auto last = g_lastActorPositions.find(actor);
        const bool hasLast = last != g_lastActorPositions.end() &&
            g_coordinateFrame >= last->second.frame &&
            g_coordinateFrame - last->second.frame <= 8;

        float bestScore = std::numeric_limits<float>::max();
        size_t best = 0;
        for (size_t index = 0; index < count; ++index)
        {
            float score = 0.0f;
            if (hasLast)
            {
                score = CandidateDistance(candidates[index].position,
                                          last->second.position);
                // 允许载具/传送等突变，但把大跳变排到最后。
                if (score > 10000.0f)
                    score += 100000.0f;
            }
            else
            {
                score = CandidateDistance(candidates[index].position, observer);
            }
            score += candidates[index].penalty;
            if (score < bestScore)
            {
                bestScore = score;
                best = index;
            }
        }

        out = candidates[best].position;
        source = candidates[best].source;
        g_lastActorPositions[actor] = {out, g_coordinateFrame};
        if (g_lastActorPositions.size() > 512)
        {
            for (auto it = g_lastActorPositions.begin();
                 it != g_lastActorPositions.end();)
            {
                if (g_coordinateFrame - it->second.frame > 32)
                    it = g_lastActorPositions.erase(it);
                else
                    ++it;
            }
        }
        return true;
    }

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
        bool hasAnchor = false;
        bool positionCenterOrigin = false;
        float capsuleHalfHeight = kDefaultCapsuleHalfHeightCm;
    };

    void EnsureRuntimeServices()
    {
        // Position data is read from the current game structures.  The existing
        // Driver remains the source for actor metadata, camera, bones,
        // equipment and input state.
    }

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

    bool ReadLiveMeshRotation(uintptr_t mesh, Quat &rotation)
    {
        rotation = {};
        return driver != nullptr &&
               IsPointer(mesh) &&
               driver->read(
                   mesh + kLiveMeshRotation,
                   &rotation,
                   sizeof(rotation)) &&
               NormalizeQuaternion(rotation);
    }

    uint64_t SteadyNowNs()
    {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    bool ReadComponentVelocity(
        uintptr_t root,
        Vector3 &velocity)
    {
        if (!IsPointer(root) ||
            !driver->read(
                root + kComponentVelocityOffset,
                &velocity,
                sizeof(velocity)) ||
            !IsFiniteVector(velocity))
        {
            return false;
        }
        const float speed = std::sqrt(
            velocity.x * velocity.x +
            velocity.y * velocity.y +
            velocity.z * velocity.z);
        return std::isfinite(speed) && speed < 2500.0f;
    }

    Quat BoneRotatorToQuaternion(FRotator rotation)
    {
        constexpr float kDegreesToRadians =
            static_cast<float>(M_PI) / 180.0f;
        const float pitch = rotation.Pitch * kDegreesToRadians * 0.5f;
        const float yaw = rotation.Yaw * kDegreesToRadians * 0.5f;
        const float roll = rotation.Roll * kDegreesToRadians * 0.5f;
        const float sp = std::sin(pitch);
        const float cp = std::cos(pitch);
        const float sy = std::sin(yaw);
        const float cy = std::cos(yaw);
        const float sr = std::sin(roll);
        const float cr = std::cos(roll);
        return Quat{
            cr * sp * sy - sr * cp * cy,
            -cr * sp * cy - sr * cp * sy,
            cr * cp * sy - sr * sp * cy,
            cr * cp * cy + sr * sp * sy};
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

    float ReadCapsuleHalfHeight(uintptr_t actor)
    {
        if (!driver || !IsPointer(actor))
            return kDefaultCapsuleHalfHeightCm;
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
                return liveHalfHeight;
            }
        }
        return kDefaultCapsuleHalfHeightCm;
    }

    // FEncTransform(+0x210) 中 Rotation(+0x00) 与 Scale3D(+0x1C) 未加密；
    // 当只有位置被解密（BP/Emu）时尝试提取 Mesh 旋转与缩放，以便正确还原骨骼。
    bool TryPopulateMeshBasis(uintptr_t mesh, FTransform &component)
    {
        if (!driver || !IsPointer(mesh))
            return false;
        FTransform meshTf{};
        if (!driver->read(mesh + Offset::Mesh::Transform, &meshTf, sizeof(meshTf)))
            return false;
        if (!IsFiniteTransformBasis(meshTf))
            return false;
        Quat normalized = meshTf.Rotation;
        if (!NormalizeQuaternion(normalized) || !IsPlausibleScale(meshTf.Scale3D))
            return false;
        component.Rotation = normalized;
        component.Scale3D = meshTf.Scale3D;
        return true;
    }

    void ApplyExternalDecryptedTransform(
        uintptr_t actor,
        uintptr_t mesh,
        const Vector3 &pos,
        bool matchedMesh,
        bool centerOrigin,
        FTransform &component,
        PlayerTransformResult &result)
    {
        component = {};
        const bool basisOk = TryPopulateMeshBasis(mesh, component);
        if (!basisOk)
        {
            component.Rotation.w = 1.0f;
            component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
        }
        component.Translation = Vector3{
            pos.x,
            pos.y,
            pos.z + static_cast<float>(config.coordinate_compensation)};
        result.capsuleHalfHeight = ReadCapsuleHalfHeight(actor);
        result.memoryFallback = true;
        result.udp = !basisOk;
        result.hasAnchor = basisOk && !matchedMesh;
        result.positionCenterOrigin = result.udp && centerOrigin;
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

        std::uint64_t rawComponent = 0;
        const bool rootPointerRead = driver->read(
            actor + Offset::Actor::RootComponent,
            &rawComponent, sizeof(rawComponent));
        const uintptr_t root = static_cast<uintptr_t>(
            qingqingliyuan::babao::ClearPointerTag(rawComponent));
        const bool rootPointerValid = rootPointerRead &&
            qingqingliyuan::babao::IsValidComponent(root);

        // 外部模拟解密（Unicorn）：按 RootComponent 查坐标环。
        // 优先从 FEncTransform(+0x210) 填充未加密的 Rotation/Scale3D；不可用时退回「仅位置」模式。
        if (config.emu_decrypt && rootPointerValid)
        {
            emu::SetComponentHint(root);
            float ex = 0.0f, ey = 0.0f, ez = 0.0f;
            if (emu::TryReadCoordinate(root, ex, ey, ez))
            {
                ApplyExternalDecryptedTransform(
                    actor,
                    mesh,
                    Vector3{ex, ey, ez},
                    false,
                    true,
                    component,
                    result);
                ++g_espStats.coordOk;
                ++g_espStats.coordEmu;
                ++g_coordinateDiagnostics.succeeded;
                CountUnpackCoordinate();
                g_coordinateDiagnostics.lastSource =
                    QingQingliyuanCoordinates::Source::Emu;
                g_coordinateDiagnostics.lastX = ex;
                g_coordinateDiagnostics.lastY = ey;
                g_coordinateDiagnostics.lastZ = ez;
                return true;
            }
        }

        // v40: 断点解密（decrypt_method==4）：查命中表。
        // 原模块的键是 ptr（FEncHandler*）；这里依次试 RootComponent、actor、mesh。
        // 优先读取 Mesh FEncTransform 中未加密的 Rotation/Scale3D；不可用时按「仅位置」模式绘制。
        if (config.breakpoint_decrypt)
        {
            float bx = 0.0f, by = 0.0f, bz = 0.0f;
            bool matchedMesh = false;
            bool hit = rootPointerValid &&
                QingQingliyuanBreakpointDecrypt::TryReadCoordinate(root, bx, by, bz);
            if (!hit && actor != 0 && actor != root)
                hit = QingQingliyuanBreakpointDecrypt::TryReadCoordinate(actor, bx, by, bz);
            if (!hit && mesh != 0 && mesh != root && mesh != actor)
            {
                hit = QingQingliyuanBreakpointDecrypt::TryReadCoordinate(mesh, bx, by, bz);
                matchedMesh = hit;
            }
            if (hit)
            {
                ApplyExternalDecryptedTransform(
                    actor,
                    mesh,
                    Vector3{bx, by, bz},
                    matchedMesh,
                    !matchedMesh,
                    component,
                    result);
                ++g_espStats.coordOk;
                ++g_espStats.coordBp;
                ++g_coordinateDiagnostics.succeeded;
                CountUnpackCoordinate();
                g_coordinateDiagnostics.lastSource =
                    QingQingliyuanCoordinates::Source::Breakpoint;
                g_coordinateDiagnostics.lastX = bx;
                g_coordinateDiagnostics.lastY = by;
                g_coordinateDiagnostics.lastZ = bz;
                return true;
            }
        }

        // 解密方式 = UDP 且「UDP 优先」时，先用解出来的坐标；
        // 没命中（或未开优先）才走内存直读。
        if (config.udp_decrypt && config.udp_priority)
        {
            float ux = 0.0f, uy = 0.0f, uz = 0.0f;
            std::uint32_t matched = 0;
            if (qingqingliyuan::udp::SharedCoordinates().Lookup(
                    actor, ux, uy, uz, &matched))
            {
                component = {};
                component.Rotation.w = 1.0f;
                component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                component.Translation = Vector3{
                    ux,
                    uy,
                    uz + static_cast<float>(config.coordinate_compensation)};
                result.capsuleHalfHeight = ReadCapsuleHalfHeight(actor);
                result.memoryFallback = true;
                result.udp = true;
                result.hasAnchor = false;
                result.positionCenterOrigin = false;
                ++g_espStats.coordOk;
                ++g_espStats.coordUdp;
                ++g_coordinateDiagnostics.succeeded;
                CountUnpackCoordinate();
                ++g_udpCoordHits;
                g_udpMatchedIds.insert(matched);
                g_coordinateDiagnostics.lastSource =
                    QingQingliyuanCoordinates::Source::Udp;
                g_coordinateDiagnostics.lastX = ux;
                g_coordinateDiagnostics.lastY = uy;
                g_coordinateDiagnostics.lastZ = uz;
                return true;
            }
        }

        ++g_coordinateDiagnostics.mesh.attempted;
        const bool meshReadOk =
            driver->read(
                mesh + Offset::Mesh::Transform,
                &component,
                sizeof(component));
        g_coordinateDiagnostics.mesh.readOk += meshReadOk;
        bool meshTransformOk = meshReadOk && IsFiniteTransformBasis(component);
        bool meshBasisOk = false;
        if (meshTransformOk)
        {
            Quat normalized = component.Rotation;
            meshBasisOk =
                NormalizeQuaternion(normalized) &&
                IsPlausibleScale(component.Scale3D);
            if (meshBasisOk)
                component.Rotation = normalized;
        }
        if (!meshBasisOk)
            meshTransformOk = false;
        // v14：世界坐标只看平移是否合理。四元数/缩放被改写时 basis 会失败，
        // 但 Translation 仍然是引擎算好的世界坐标，不该跟着一起丢。
        // v36: 但密文必须丢 —— 先看 FEncHandler，再看平移。
        const int meshCipherSites = meshReadOk ? CountEncryptedSites(mesh) : 0;
        const bool meshCipher = meshCipherSites >= 2;
        if (meshCipher)
            MaybeLogComponentCipher(actor, mesh, "mesh");
        const bool meshTranslationOk =
            meshReadOk && !meshCipher && IsWorldVector(component.Translation);
        const bool meshPositionOk = meshTransformOk && meshTranslationOk;
        g_coordinateDiagnostics.mesh.valid += meshPositionOk;
        if (meshTranslationOk)
            ++g_espStats.coordMeshValid;

        if (!meshTransformOk)
        {
            component = {};
            component.Rotation.w = 1.0f;
            component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
        }

        Quat liveMeshRotation{};
        const bool liveMeshRotationOk =
            ReadLiveMeshRotation(mesh, liveMeshRotation);

        FTransform rootTransform{};
        if (rootPointerValid) ++g_coordinateDiagnostics.root.attempted;
        const bool rootReadOk = rootPointerValid &&
            driver->read(root + Offset::Component::Transform,
                &rootTransform, sizeof(rootTransform));
        g_coordinateDiagnostics.root.readOk += rootReadOk;
        // v36: root 侧同样的密文门禁（声明必须在 rootReadOk 之后）。
        const int rootCipherSites = rootReadOk ? CountEncryptedSites(root) : 0;
        const bool rootCipher = rootCipherSites >= 2;
        if (rootCipher)
            MaybeLogComponentCipher(actor, root, "root");
        const bool rootTransformBasisOk =
            rootReadOk &&
            IsFiniteTransformBasis(rootTransform);

        const bool rootTranslationOk =
            rootReadOk && !rootCipher && IsWorldVector(rootTransform.Translation);
        const bool rootTransformPositionOk =
            rootTransformBasisOk &&
            rootTranslationOk;
        g_coordinateDiagnostics.root.valid += rootTransformPositionOk;
        if (rootTranslationOk)
            ++g_espStats.coordRootValid;

        const auto mode = static_cast<QingQingliyuanCoordinates::Mode>(
            std::clamp(config.coordinate_mode, 0, 2));
        // v24: 远端真人玩家的坐标在 AActor::ReplicatedMovement(0x9C) 里的
        // FRepMovement::Location(0x18)，带自己的 FEncHandler(+0xC)。
        // 旧代码从来没读过它，所以远端玩家只能靠 ComponentToWorld
        // —— 而那一块对远端是陈旧值或密文，画出来就挤在地图中间。
        Vector3 repPosition{};
        bool repValid = false;
        bool repEncrypted = false;
        uint16_t repIndex = 0xFFFF;
        if (IsPointer(actor))
        {
            const bool repIndexOk = driver->read(
                actor + Offset::RepMovement::LocationHandlerAbs,
                &repIndex, sizeof(repIndex));
            const bool repPosOk = driver->read(
                actor + Offset::RepMovement::LocationAbs,
                &repPosition, sizeof(repPosition));
            repEncrypted = repIndexOk && repIndex != 0xFFFF;
            // 密文就不能当坐标用；交给后续解密链路。
            repValid = repPosOk && !repEncrypted &&
                IsWorldVector(repPosition);
            ++g_repAttempted;
            g_repReadOk += repPosOk;
            g_repEncrypted += repEncrypted;
            g_repValid += repValid;
            if (repEncrypted)
            {
                // 这是关键事实：远端真人的 EncHandler 不是 0xFFFF。
                ++g_repEncryptedSeen;
                uint64_t repHits = 0;
                if (ShouldLogRepCipher(actor, repIndex, repHits))
                {
                    std::printf("[rep] actor=0x%llX Index=0x%04X "
                                "raw=(%.1f,%.1f,%.1f) 密文 (hits=%llu)\n",
                                static_cast<unsigned long long>(actor),
                                static_cast<unsigned>(repIndex),
                                repPosition.x, repPosition.y, repPosition.z,
                                static_cast<unsigned long long>(repHits));
                }
            }
        }

        // v40：断点采样尚未命中时，不要让人物完全消失。退而求其次用可读的
        // RepMovement / Root / Mesh 平移当“近似坐标”画人（允许目标挤在一起），
        // 但以胶囊中心为原点，避免低头时方框贴在地面。
        if (config.breakpoint_decrypt && !meshTranslationOk && !rootTranslationOk && !repValid)
        {
            Vector3 approx{};
            bool haveApprox = false;
            bool centerOrigin = true;
            if (IsFiniteVector(repPosition) &&
                (repPosition.x != 0.0f || repPosition.y != 0.0f || repPosition.z != 0.0f))
            {
                approx = repPosition;
                haveApprox = true;
                centerOrigin = true;
            }
            else if (rootReadOk && IsFiniteVector(rootTransform.Translation) &&
                     (rootTransform.Translation.x != 0.0f ||
                      rootTransform.Translation.y != 0.0f ||
                      rootTransform.Translation.z != 0.0f))
            {
                approx = rootTransform.Translation;
                haveApprox = true;
                centerOrigin = true;
            }
            else if (meshReadOk && IsFiniteVector(component.Translation) &&
                     (component.Translation.x != 0.0f ||
                      component.Translation.y != 0.0f ||
                      component.Translation.z != 0.0f))
            {
                approx = component.Translation;
                haveApprox = true;
                centerOrigin = false;
            }
            if (haveApprox)
            {
                component = {};
                component.Rotation.w = 1.0f;
                component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                component.Translation = Vector3{
                    approx.x,
                    approx.y,
                    approx.z + static_cast<float>(config.coordinate_compensation)};
                result.capsuleHalfHeight = ReadCapsuleHalfHeight(actor);
                result.memoryFallback = true;
                result.udp = true;
                result.hasAnchor = false;
                result.positionCenterOrigin = centerOrigin;
                ++g_espStats.coordOk;
                ++g_coordinateDiagnostics.succeeded;
                CountUnpackCoordinate();
                g_coordinateDiagnostics.lastSource =
                    QingQingliyuanCoordinates::Source::Breakpoint;
                g_coordinateDiagnostics.lastX = approx.x;
                g_coordinateDiagnostics.lastY = approx.y;
                g_coordinateDiagnostics.lastZ = approx.z;
                return true;
            }
            return false;
        }

        QingQingliyuanCoordinates::SelectionInput input{};
        input.observer = {observer.x, observer.y, observer.z};
        input.meshPosition = {component.Translation.x, component.Translation.y, component.Translation.z};
        input.rootPosition = {rootTransform.Translation.x, rootTransform.Translation.y, rootTransform.Translation.z};
        input.meshValid = meshTranslationOk;
        input.rootValid = rootTranslationOk;
        // v24: 远端真人玩家的坐标走 RepMovement。
        // repValid 已在上面按 EncHandler 过滤过密文。
        input.repMovementValid = repValid;
        input.repMovement = {repPosition.x, repPosition.y, repPosition.z};
        // Original mode preserves the legacy relative-location fallback.
        if (mode == QingQingliyuanCoordinates::Mode::Original && !input.rootValid && rootPointerValid)
        {
            Vector3 relative{};
            const bool relativeReadOk = driver->read(root + Offset::Component::Position,
                &relative, sizeof(relative));
            input.rootValid = relativeReadOk && IsWorldVector(relative);
            // Stats count candidate availability per actor, not individual reads.
            g_coordinateDiagnostics.root.readOk += !rootReadOk && relativeReadOk;
            g_coordinateDiagnostics.root.valid += input.rootValid;
            input.rootPosition = {relative.x, relative.y, relative.z};
        }
        QingQingliyuanCoordinates::SelectionResult selected{};
        // 坐标解密（候选矩阵）：加密账号的 A/B 状态位可能被改写，
        // 这里不再信任 flag，用「坐标本身合理 + 帧间连续」来挑选。
        // 只要该模式开启，就先走候选矩阵；挑不出再回落到标准选择。
        if (config.coordinate_decrypt)
        {
            Vector3 decrypted{};
            QingQingliyuanCoordinates::Source decryptedSource =
                QingQingliyuanCoordinates::Source::None;
            if (PickDecryptedCandidate(
                    actor,
                    meshPositionOk,
                    component.Translation,
                    rootTransformPositionOk,
                    rootTransform.Translation,
                    repValid,
                    repPosition,
                    observer,
                    decrypted,
                    decryptedSource))
            {
                selected.valid = true;
                selected.position = {decrypted.x, decrypted.y, decrypted.z};
                selected.source = decryptedSource;
            }
        }
        if (!selected.valid)
            selected = QingQingliyuanCoordinates::Select(input, mode);

        result.capsuleHalfHeight = ReadCapsuleHalfHeight(actor);

        if (!selected.valid)
        {
            // UDP 解密兜底：内存候选全废时，用解出来的坐标表按 actor 命中。
            if (config.udp_decrypt)
            {
                float ux = 0.0f, uy = 0.0f, uz = 0.0f;
                std::uint32_t matched = 0;
                if (qingqingliyuan::udp::SharedCoordinates().Lookup(
                        actor, ux, uy, uz, &matched))
                {
                    component = {};
                    component.Rotation.w = 1.0f;
                    component.Scale3D = Vector3{1.0f, 1.0f, 1.0f};
                    component.Translation = Vector3{
                        ux,
                        uy,
                        uz + static_cast<float>(config.coordinate_compensation)};
                    result.memoryFallback = true;
                    result.udp = true;
                    result.hasAnchor = false;
                    result.positionCenterOrigin = false;
                    ++g_espStats.coordOk;
                    ++g_espStats.coordUdp;
                    ++g_coordinateDiagnostics.succeeded;
                    CountUnpackCoordinate();
                    ++g_udpCoordHits;
                    g_udpMatchedIds.insert(matched);
                    g_coordinateDiagnostics.lastSource =
                        QingQingliyuanCoordinates::Source::Udp;
                    g_coordinateDiagnostics.lastX = ux;
                    g_coordinateDiagnostics.lastY = uy;
                    g_coordinateDiagnostics.lastZ = uz;
                    return true;
                }
            }
            ++g_espStats.coordFail;
            if (!rootPointerValid)
            {
                ++g_espStats.coordSuspect;
            }
            ++g_coordinateDiagnostics.failed;
            return false;
        }
        // Preserve mesh rotation/scale for bones; replace only the selected origin.
        component.Translation = Vector3{selected.position.x, selected.position.y, selected.position.z};
        // 内存坐标可信 → 顺手把 UDP 样本按位置就近绑定到这个 actor。
        // 这是 id 语义未闭合时的通用解法：绑定一次后 Lookup 直接命中。
        if (config.udp_decrypt)
        {
            qingqingliyuan::udp::SharedCoordinates().Associate(
                actor,
                component.Translation.x,
                component.Translation.y,
                component.Translation.z,
                400.0f);
        }
        result.memoryFallback = selected.source != QingQingliyuanCoordinates::Source::Mesh;
        // 没有可信 Mesh 旋转时一律进入仅位置模式，禁止再用默认 Rotation.w=1 推算骨骼。
        result.udp = !meshTransformOk;
        result.hasAnchor = meshTransformOk &&
            selected.source != QingQingliyuanCoordinates::Source::Mesh;
        result.positionCenterOrigin = result.udp &&
            selected.source != QingQingliyuanCoordinates::Source::Mesh;
        g_lastActorPositions[actor] = {
            Vector3{selected.position.x, selected.position.y, selected.position.z},
            g_coordinateFrame};
        ++g_espStats.coordOk;
        switch (selected.source)
        {
        case QingQingliyuanCoordinates::Source::Mesh: ++g_espStats.coordMesh; break;
        case QingQingliyuanCoordinates::Source::Root: ++g_espStats.coordRoot; break;
        default: break;
        }
        ++g_coordinateDiagnostics.succeeded;
        CountUnpackCoordinate();
        g_coordinateDiagnostics.lastSource = selected.source;
        g_coordinateDiagnostics.lastX = selected.position.x;
        g_coordinateDiagnostics.lastY = selected.position.y;
        g_coordinateDiagnostics.lastZ = selected.position.z;
        switch (selected.source)
        {
        case QingQingliyuanCoordinates::Source::Mesh: ++g_coordinateDiagnostics.mesh.selected; break;
        case QingQingliyuanCoordinates::Source::Root: ++g_coordinateDiagnostics.root.selected; break;
        default: break;
        }

        return true;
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
        if (!driver->read(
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
        player.isBot =
            driver->read<uint32_t>(actor + Offset::Actor::BotValue) != 0;

        if (config.ignore_bot && player.isBot)
            return false;
        player.color = player.isBot ? kBotColor : kPlayerColor;

        if (player.isBot && !IsPointer(player.playerState))
        {
            uintptr_t name = BotNameAddress(actor);
            player.name =
                name
                    ? DFMEspRuntime::ReadUtf16(name, 32)
                    : "人机";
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
        // UDP 坐标来自服务端记录，只有位置，没有可信的 Mesh 旋转/缩放。
        // 拿 Mesh 骨骼矩阵去解算会把点甩到天边，所以 UDP 路径直接用解出的
        // 坐标当锚点，构造一个最小可见点集（头/脚），方框、雷达、屏上点
        // 和距离都落在人身上。
        auto populatePositionOnly = [&](const Vector3 &anchor)
        {
            for (size_t slot = 0; slot < BoneSlotCount; ++slot)
                player.bones.world[slot] = anchor;
            if (player.positionCenterOrigin)
            {
                player.bones.world[Head] = Vector3{
                    anchor.x,
                    anchor.y,
                    anchor.z + player.capsuleHalfHeight};
                const Vector3 feetWorld{
                    anchor.x,
                    anchor.y,
                    anchor.z - player.capsuleHalfHeight};
                player.bones.world[LeftFoot] = feetWorld;
                player.bones.world[RightFoot] = feetWorld;
            }
            else
            {
                player.bones.world[Head] = Vector3{
                    anchor.x,
                    anchor.y,
                    anchor.z + player.capsuleHalfHeight * 2.0f};
                player.bones.world[LeftFoot] = anchor;
                player.bones.world[RightFoot] = anchor;
            }
            for (size_t slot = 0; slot < BoneSlotCount; ++slot)
            {
                const ProjectedPoint projected =
                    Project(player.bones.world[slot], frame.projection);
                player.bones.screen[slot] = projected.screen;
                player.bones.depth[slot] = projected.depth;
            }
            player.position = player.bones.world[Head];
        };

        if (player.udpPosition)
        {
            populatePositionOnly(component.Translation);
        }
        else if (!ReadBones(
                     player.mesh,
                     component,
                     frame.projection,
                     player.bones,
                     player.position,
                     player.hasAnchor ? &component.Translation : nullptr))
        {
            // 若骨骼数组不可读（例如远距/遮挡裁剪），但坐标本身来自已校验解密源，
            // 回退到仅位置模式，避免整个人消失。
            if (player.memoryFallback || config.breakpoint_decrypt || config.emu_decrypt)
            {
                player.udpPosition = true;
                player.positionCenterOrigin = player.hasAnchor || player.positionCenterOrigin;
                populatePositionOnly(component.Translation);
            }
            else
            {
                return false;
            }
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

        if (config.aimbot)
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
            const float weaponY = player.udpPosition
                ? ((player.positionCenterOrigin
                        ? player.bones.screen[LeftFoot].y
                        : player.bones.screen[Pelvis].y) +
                   8.0f)
                : (player.bones.screen[Pelvis].y +
                   PlayerSpan(player, 1.4f) +
                   4.0f);
            const float weaponX = player.udpPosition
                ? player.bones.screen[Head].x
                : player.bones.screen[Pelvis].x;
            DrawCenteredText(
                draw,
                ImVec2(weaponX, weaponY),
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
            1.0f);
    }

    void DrawSkeleton(
        ImDrawList *draw,
        const PlayerData &player)
    {
        const float headRadius =
            std::fabs(
                player.bones.screen[Head].y -
                player.bones.screen[Neck].y) *
            1.1f;
        draw->AddCircle(
            player.bones.screen[Head],
            headRadius,
            BoneColor(player, Head));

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
        draw->AddLine(minimum, topRight, player.color, 1.0f);
        draw->AddLine(topRight, maximum, player.color, 1.0f);
        draw->AddLine(maximum, bottomLeft, player.color, 1.0f);
        draw->AddLine(bottomLeft, minimum, player.color, 1.0f);
    }

    void DrawHealth(
        ImDrawList *draw,
        const PlayerData &player)
    {
        if (player.maxHealth <= 0.0f)
            return;

        float x = 0.0f;
        float y = 0.0f;
        float height = 0.0f;
        if (player.udpPosition)
        {
            const ImVec2 &head = player.bones.screen[Head];
            const ImVec2 &feet = player.positionCenterOrigin
                ? player.bones.screen[LeftFoot]
                : player.bones.screen[Pelvis];
            const float topY = std::min(head.y, feet.y) - 4.0f;
            const float bottomY = std::max(head.y, feet.y) + 4.0f;
            height = std::max(bottomY - topY, 12.0f);
            const float halfWidth = std::max(height * 0.30f, 6.0f);
            const float centerX = (head.x + feet.x) * 0.5f;
            x = centerX - halfWidth - 9.0f;
            y = topY;
        }
        else
        {
            const float span = PlayerSpan(player, 1.3f);
            height = span * 2.0f;
            const ImVec2 &feet = player.bones.screen[Pelvis];
            x = feet.x - span * 0.65f - 9.0f;
            y = feet.y - span;
        }

        draw->AddRectFilled(
            ImVec2(x, y),
            ImVec2(x + 4.0f, y + height),
            kHealthBackground);

        float ratio =
            std::clamp(
                player.health / player.maxHealth,
                0.0f,
                1.0f);
        float filled = height * ratio;
        draw->AddRectFilled(
            ImVec2(x, y + height - filled),
            ImVec2(x + 4.0f, y + height),
            kVisibleColor);
    }

    void DrawOffscreenArrow(
        ImDrawList *draw,
        const FrameContext &frame,
        const PlayerData &player)
    {
        // Project() 在目标位于相机后方 (forward < 1) 时会写死 (-100000, -100000)，
        // 因此不能用 positionScreen - center 算方向（否则所有身后目标全指向左上角）。
        // 直接把相对相机的世界向量投影到相机 right / up 平面，实现 360° 准确指示。
        const float centerX = abs_ScreenX * 0.5f;
        const float centerY = abs_ScreenY * 0.5f;
        const Vector3 delta(
            player.position.x - frame.projection.camera.x,
            player.position.y - frame.projection.camera.y,
            player.position.z - frame.projection.camera.z);
        const float right =
            delta.x * frame.projection.right.x +
            delta.y * frame.projection.right.y +
            delta.z * frame.projection.right.z;
        const float up =
            delta.x * frame.projection.up.x +
            delta.y * frame.projection.up.y +
            delta.z * frame.projection.up.z;
        const float fx = frame.projection.focalX > 1.0f ? frame.projection.focalX : 1.0f;
        const float fy = frame.projection.focalY > 1.0f ? frame.projection.focalY : 1.0f;
        float dx = right * fx;
        float dy = -up * fy;
        float length = std::sqrt(dx * dx + dy * dy);
        if (length < 1e-3f)
        {
            const float forward =
                delta.x * frame.projection.forward.x +
                delta.y * frame.projection.forward.y +
                delta.z * frame.projection.forward.z;
            if (forward >= 0.0f)
                return;
            // 正后方时指向下边缘提示回头
            dx = 0.0f;
            dy = 1.0f;
            length = 1.0f;
        }

        dx /= length;
        dy /= length;
        float edgeDistance = 1000000000.0f;

        if (std::fabs(dx) > 1e-5f)
        {
            float edgeX =
                dx > 0.0f
                    ? static_cast<float>(abs_ScreenX - 50)
                    : 50.0f;
            float distance = (edgeX - centerX) / dx;
            if (distance > 0.0f)
                edgeDistance = distance;
        }
        if (std::fabs(dy) > 1e-5f)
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
        ImVec2 rightPt(
            border.x + dy * 10.0f,
            border.y - dx * 10.0f);
        draw->AddTriangleFilled(tip, left, rightPt, player.color);
    }

    bool IsPlayerOnScreen(const PlayerData &player)
    {
        if (player.positionScreen.depth >= 1.0f &&
            InsideScreen(player.positionScreen.screen))
        {
            const ImVec2 &pelvis = player.bones.screen[Pelvis];
            return pelvis.x > -200.0f &&
                   pelvis.x < static_cast<float>(abs_ScreenX + 200) &&
                   pelvis.y > -200.0f &&
                   pelvis.y < static_cast<float>(abs_ScreenY + 200);
        }
        // 头部刚超出屏幕顶边但躯干/脚底仍在屏幕内时，保留在屏内绘制避免方框闪烁切走
        if (player.bones.depth[Pelvis] >= 1.0f &&
            InsideScreen(player.bones.screen[Pelvis]))
        {
            return true;
        }
        if (player.udpPosition && player.positionCenterOrigin &&
            player.bones.depth[LeftFoot] >= 1.0f &&
            InsideScreen(player.bones.screen[LeftFoot]))
        {
            return true;
        }
        return false;
    }

    void DrawPlayerRecord(
        ImDrawList *draw,
        const FrameContext &frame,
        const PlayerData &player)
    {
        if (!IsPlayerOnScreen(player))
        {
            if (config.outofscreen)
                DrawOffscreenArrow(draw, frame, player);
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
            // 仅位置模式（无可靠旋转/骨骼）：按头顶到脚底（或中心胶囊上下界）对齐竖杆与方框，不再用默认旋转推算骨骼 AABB。
            const ImVec2 &head = player.bones.screen[Head];
            const ImVec2 &feet = player.positionCenterOrigin
                ? player.bones.screen[LeftFoot]
                : player.bones.screen[Pelvis];
            if (config.line)
            {
                draw->AddLine(
                    head,
                    feet,
                    player.color,
                    1.5f);
            }
            draw->AddCircleFilled(head, 4.0f, player.color);
            draw->AddCircleFilled(player.bones.screen[Pelvis], 3.0f, player.color);
            if (config.box)
            {
                const float topY = std::min(head.y, feet.y) - 4.0f;
                const float bottomY = std::max(head.y, feet.y) + 4.0f;
                const float height = std::max(bottomY - topY, 12.0f);
                const float halfWidth = std::max(height * 0.30f, 6.0f);
                const float centerX = (head.x + feet.x) * 0.5f;
                draw->AddRect(
                    ImVec2(centerX - halfWidth, topY),
                    ImVec2(centerX + halfWidth, bottomY),
                    player.color,
                    0.0f,
                    0,
                    1.0f);
            }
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

        ImVec2 center(
            static_cast<float>(config.radar_center_x),
            static_cast<float>(config.radar_center_y));
        draw->AddCircle(
            center,
            static_cast<float>(kRadarRadius),
            IM_COL32(255, 255, 255, 255));
        draw->AddCircle(
            center,
            static_cast<float>(kRadarInnerRadius),
            IM_COL32(255, 255, 255, 255));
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

        for (const qingqingliyuan::udp::CoordSample &sample : samples)
        {
            if (g_udpMatchedIds.count(sample.id) != 0)
                continue;
            const float deltaX =
                (frame.view.Location.x - sample.x) / kRadarWorldScale;
            const float deltaY =
                (frame.view.Location.y - sample.y) / kRadarWorldScale;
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

        float deltaX =
            (frame.view.Location.x - player.position.x) /
            kRadarWorldScale;
        float deltaY =
            (frame.view.Location.y - player.position.y) /
            kRadarWorldScale;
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
            static_cast<float>(kRadarMarkerRadius),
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
            static_cast<float>(kBigMapPlayerRadius),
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
    void ResetDiagnostics() noexcept
    {
        g_coordinateDiagnostics = {};
        g_coordinateFrame = 0;
        g_lastActorPositions.clear();
    }
}

namespace DFMPlayerEsp
{
    void Reset()
    {
        DFMAimbot::Reset();
        dfm::visibility::Reset();
        g_espStats = {};
        QingQingliyuanCoordinates::ResetDiagnostics();
        g_udpMatchedIds.clear();
        g_lastActorPositions.clear();
        g_radarDragging = false;
        g_radarDragOffsetX = 0;
        g_radarDragOffsetY = 0;
    }

    void Shutdown()
    {
        DFMAimbot::Shutdown();
        dfm::visibility::Reset();
        g_espStats = {};
        QingQingliyuanCoordinates::ResetDiagnostics();
        g_lastActorPositions.clear();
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

        EnsureRuntimeServices();

        // UDP 解密结果 → 坐标表（每帧一次，与相机帧是否建立无关）
        g_udpMatchedIds.clear();
        PollUdpCoords();

        // 模型构建不依赖相机帧是否已经建立，避免相机偏移异常时模型永远不启动。
        const bool modelRequested =
            config.model_draw || config.visualize ||
            (config.aimbot && config.model_miss_prevention);
        dfm::visibility::BeginFrame(modelRequested);

        FrameContext frame;
        if (!DFMEspRuntime::GetFrame(frame))
        {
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
            player.hasAnchor = transformResult.hasAnchor;
            player.positionCenterOrigin = transformResult.positionCenterOrigin;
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
        if (config.aimbot)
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

        for (const PlayerData &player : players)
        {
            if (!player.aimReady)
                continue;
            ++g_espStats.readyPlayers;
            if (player.positionScreen.depth >= 1.0f)
                ++g_espStats.frontPlayers;
            if (IsPlayerOnScreen(player))
                ++g_espStats.screenPlayers;
            DrawRadarPlayer(draw, frame, player);
            DrawPlayerRecord(draw, frame, player);
            if (IsPlayerOnScreen(player) || config.outofscreen)
                ++g_espStats.drawnPlayers;
        }

        DrawUdpRadarDots(draw, frame);
        DrawUdpScreenDots(draw, frame);

        DFMAimbot::Update(
            &frame,
            aimCandidates.data(),
            aimCandidates.size(),
            selectedIndex,
            draw);
    }
}
