#include "dfm_esp_runtime.h"

#include "Offsets.h"
#include "config.h"
#include "draw.h"
#include "emu/emu_log.h"
#include "world_locator.h"

#include <algorithm>
#include <atomic>
#include <cfloat>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <mutex>

namespace DFMEspRuntime
{
    template <>
    void RequireActorRecordAbi<sizeof(ActorRecord)>()
    {
    }
}

namespace
{
    constexpr uintptr_t kMinPointer = 0x10000;
    constexpr uintptr_t kMaxPointer = 0x10000000000ULL;

    constexpr uintptr_t kEngineWorldOwner = 0x910;
    constexpr uintptr_t kWorldFromOwner = 0x70;
    constexpr uintptr_t kCameraPov = 0x37D0;
    constexpr int kHudControllerMapMaxCount = 5000;
    constexpr uintptr_t kMinHudController = 0x100000;
    constexpr const char *kMiniMapName = "WBP_MiniMap_Mobile_C";
    constexpr const char *kBigMapKeyword = "DFBigMap";

    // unpacked.so 0x5C8A68 表
    const char *const kMapViewNames[] = {
        "WBP_Map_Main",
        "BigMapHUDView",
        "DFBigMapHUDView",
        "SOLBigMapHUDView_Main",
        "RaidBigMapHUDView_Main",
        "BreakthroughBigMapHUDView",
        "SeamlessEntryBigMapHudView",
    };
    // unpacked.so 0x5C8A38 表
    const char *const kReflectionNames[] = {
        "Function",
        "Class",
        "Struct",
        "Enum",
        "Package",
        "Property",
    };
    const char *const kBigMapControllerNames[] = {
        "DFMapHUDController",
        "DFBigMap",
    };
    constexpr float kContainerCategory = 10.0f;
    constexpr float kComputerCategory = 30.0f;

    // v14：人物路径的默认类名过滤。日志里 1114 个类绝大多数是场景/系统
    // Actor（PlayerStart / DFMWorldSettings / LevelBounds / Volume /
    // AcousticPortal / POIResident / BigPhysicsProxy / BigMeshGroup /
    // Terrain / TeamStart / Collision / CutScene / WeaponModular ...）。
    // 这些不再进人物绘制；掉落物仍走独立的 loot 判定。
    constexpr const char *kNoiseClassKeywords[] = {
        "PlayerStart",
        "WorldSettings",
        "LevelBounds",
        "Volume",
        "AcousticPortal",
        "SpatialAudio",
        "OpenWorldBuiltActor",
        "POIResident",
        "BigPhysicsProxy",
        "BigMeshGroup",
        "Terrain",
        "TeamStart",
        "Collision",
        "CutScene",
        "WeaponModular",
        "PhysicsBullet",
        "IKEndEffector",
        "SplinePath",
        "HelicopterMovePath",
        "SOLTrain",
        "DefaultCards",
        "StaticMeshActor",
        "NavMesh",
        "Landscape",
        "Fog",
        "PostProcess",
        "Decal",
        "Sky",
        "Light",
        "Camera",
        "Trigger",
        "BlockingVolume",
        "ContainerVolume",
        "DesReplicationActor",
        "EmptyHand",
    };

    bool IsCharacterClassName(const std::string &name)
    {
        return name.find("Character") != std::string::npos ||
               name.find("Pawn") != std::string::npos ||
               name.find("PlayerController") != std::string::npos;
    }

    bool IsNoiseClassName(const std::string &name)
    {
        for (const char *keyword : kNoiseClassKeywords)
        {
            if (name.find(keyword) != std::string::npos)
                return true;
        }
        return false;
    }
    constexpr std::chrono::milliseconds kActorRefreshInterval(900);
    constexpr std::size_t kMaxScannedActorPointers = 200000;
    constexpr std::size_t kMaxCachedActorRecords = 65536;

    struct ActorCache
    {
        uintptr_t world = 0;
        uintptr_t namePool = 0;
        pid_t pid = 0;
        std::chrono::steady_clock::time_point nextRefresh{};
        std::vector<DFMEspRuntime::ActorRecord> actors;
    };

    ActorCache g_actorCache;
    std::unordered_map<int, std::string> g_nameCache;
    int g_frameNumber = -1;
    bool g_frameValid = false;
    DFMEspRuntime::FrameContext g_frame;
    int g_bigMapFrameNumber = -1;
    bool g_bigMapValid = false;
    DFMEspRuntime::BigMapInfo g_bigMapInfo;
    char g_runtimeStatus[128] = "尚未建立Frame";


    void SetRuntimeStatus(const char *status)
    {
        std::snprintf(
            g_runtimeStatus,
            sizeof(g_runtimeStatus),
            "%s",
            status ? status : "unknown");
    }

    static_assert(
        sizeof(DFMEspRuntime::BigMapInfo) == 24,
        "BigMapInfo must match unpacked.so");

    void AddSizedText(
        ImDrawList *draw,
        const ImVec2 &position,
        ImU32 color,
        const char *text,
        float fontSize)
    {
        if (fontSize > 0.0f)
        {
            draw->AddText(
                ImGui::GetFont(),
                fontSize,
                position,
                color,
                text);
            return;
        }
        draw->AddText(position, color, text);
    }

    ImVec2 MeasureText(
        const char *text,
        float fontSize)
    {
        if (fontSize > 0.0f)
        {
            return ImGui::GetFont()->CalcTextSizeA(
                fontSize,
                FLT_MAX,
                0.0f,
                text);
        }
        return ImGui::CalcTextSize(text);
    }

    bool IsObject(uintptr_t value)
    {
        return value > 0x10000000 &&
               value < kMaxPointer &&
               (value & 0x3) == 0;
    }

    bool IsValidView(const MinimalViewInfo &view)
    {
        return DFMEspRuntime::IsWorldVector(view.Location) &&
               std::isfinite(view.Rotation.Pitch) &&
               std::isfinite(view.Rotation.Yaw) &&
               std::isfinite(view.Rotation.Roll) &&
               std::isfinite(view.FOV) &&
               view.FOV > 1.0f &&
               view.FOV < 180.0f;
    }

    bool BuildProjection(
        const MinimalViewInfo &view,
        DFMEspRuntime::Projection &projection)
    {
        if (!IsValidView(view) || abs_ScreenX <= 0 || abs_ScreenY <= 0)
            return false;

        FMatrix matrix = RotatorToMatrix(view.Rotation);
        projection.camera = view.Location;
        projection.forward =
            Vector3(matrix.M[0][0], matrix.M[0][1], matrix.M[0][2]);
        projection.right =
            Vector3(matrix.M[1][0], matrix.M[1][1], matrix.M[1][2]);
        projection.up =
            Vector3(matrix.M[2][0], matrix.M[2][1], matrix.M[2][2]);
        projection.centerX = abs_ScreenX * 0.5f;
        projection.centerY = abs_ScreenY * 0.5f;

        float tangent =
            std::tan(view.FOV * static_cast<float>(M_PI) / 360.0f);
        if (!std::isfinite(tangent) || std::fabs(tangent) < 0.000001f)
            return false;
        projection.focal = projection.centerX / tangent;

        return true;
    }

    void ReportFrameFailure(const char *step, const char *detail)
    {
        char message[192]{};
        std::snprintf(message, sizeof(message), "Frame失败: %s%s%s",
                      step,
                      (detail != nullptr && *detail != '\0') ? " " : "",
                      (detail != nullptr) ? detail : "");
        SetRuntimeStatus(message);
        static long long lastSecond = -1;
        const long long now = static_cast<long long>(std::time(nullptr));
        if (now != lastSecond)
        {
            lastSecond = now;
            EMU_LOGW("%s", message);
        }
    }

    // ===== v9: 本赛季 Pawn / 相机偏移候选 =====
    // SDK_Classes.hpp 已确认 APlayerController::AcknowledgedPawn = 0x3F0；
    // AController::Pawn(0x3A0) 在历史赛季可用，保留为候选。
    constexpr uint32_t kPawnOffsets[] = {0x3F0, 0x3A0, 0x398, 0x3A8, 0x3B0};
    // SDK 确认 PlayerCameraManager = 0x408；0x400(MyHUD)/0x410/0x418 仅作兜底。
    constexpr uint32_t kCameraMgrOffsets[] = {0x408, 0x400, 0x410, 0x418};

    uintptr_t ReadPawnCandidate(uintptr_t controller, uint32_t *usedOffset)
    {
        if (!IsObject(controller))
            return 0;
        for (uint32_t offset : kPawnOffsets)
        {
            const uintptr_t pawn = driver->read<uintptr_t>(controller + offset);
            if (!IsObject(pawn))
                continue;
            // 排除落在 PlayerState / Component 上的伪指针：ClassPrivate 必须可读。
            const uintptr_t classPrivate =
                driver->read<uintptr_t>(pawn + Offset::UObject::ClassPrivate);
            if (!DFMEspRuntime::IsPointer(classPrivate))
                continue;
            if (usedOffset != nullptr)
                *usedOffset = offset;
            return pawn;
        }
        return 0;
    }

    uintptr_t ReadCameraCandidate(uintptr_t controller, uint32_t *usedOffset)
    {
        if (!IsObject(controller))
            return 0;
        for (uint32_t offset : kCameraMgrOffsets)
        {
            const uintptr_t camera = driver->read<uintptr_t>(controller + offset);
            if (!DFMEspRuntime::IsPointer(camera))
                continue;
            if (usedOffset != nullptr)
                *usedOffset = offset;
            return camera;
        }
        return 0;
    }

    // Actor 世界坐标：RootComponent(0x180) -> ComponentToWorld(0x210).Translation(0x10)，
    // 失败再退 CapsuleComponent(0x3E0) 与 Actor 自身（同一 FTransform 布局）。
    bool ReadActorLocation(uintptr_t actor, Vector3 &out)
    {
        const uintptr_t root =
            driver->read<uintptr_t>(actor + Offset::Actor::RootComponent);
        if (DFMEspRuntime::IsPointer(root))
        {
            Vector3 location{};
            if (driver->read(root + Offset::Component::Position2,
                             &location, sizeof(location)) &&
                DFMEspRuntime::IsWorldVector(location))
            {
                out = location;
                return true;
            }
        }
        const uintptr_t capsule =
            driver->read<uintptr_t>(actor + Offset::Character::CapsuleComponent);
        if (DFMEspRuntime::IsPointer(capsule))
        {
            Vector3 location{};
            if (driver->read(capsule + Offset::Component::Position2,
                             &location, sizeof(location)) &&
                DFMEspRuntime::IsWorldVector(location))
            {
                out = location;
                return true;
            }
        }
        return false;
    }

    // 相机 POV 全部失效时，用本地 Pawn 合成视角：
    //   位置 = Pawn 世界坐标 + 眼高
    //   旋转 = ControlRotation 候选 → Pawn ViewYaw/ViewPitch
    //   FOV  = 90
    bool BuildSyntheticView(uintptr_t pawn,
                            uintptr_t controller,
                            MinimalViewInfo &view,
                            const char **rotationSource)
    {
        Vector3 location{};
        if (!ReadActorLocation(pawn, location))
            return false;

        float eyeHeight = driver->read<float>(pawn + Offset::Pawn::BaseEyeHeight);
        if (!(eyeHeight > 1.0f && eyeHeight < 300.0f))
        {
            const uintptr_t capsule =
                driver->read<uintptr_t>(
                    pawn + Offset::Character::CapsuleComponent);
            eyeHeight = DFMEspRuntime::IsPointer(capsule)
                ? driver->read<float>(capsule + Offset::CapsuleComp::HalfHeight)
                : 0.0f;
            if (!(eyeHeight > 1.0f && eyeHeight < 300.0f))
                eyeHeight = 64.0f;
        }

        FRotator rotation{};
        const char *source = "none";
        bool haveRotation = false;
        static const uint32_t kControlRotationOffsets[] = {
            0x3D8, 0x3E0, 0x3D0, 0x3E8};
        // v23 P2: ControlRotation 帧间一致性。
        // 真机日志：0x3D8 会间歇性读到垃圾（yaw 在 214.8 / 98.2 / 0 之间乱跳），
        // yaw=0 的合成视角会把所有实体投到屏幕正前方 —— 这就是
        // 「方框全挤在中间 / 一个都画不出来」的直接原因。
        // 判据：单帧 yaw 跳 >60° 而 pitch 几乎没变 → 判垃圾，跳过该候选；
        //       连续两帧都是同一个新 yaw（真的甩视角）才接受。
        static FRotator s_lastCtrl{};
        static bool s_hasLastCtrl = false;
        static uintptr_t s_lastCtrlController = 0;
        static float s_pendingYaw = 0.0f;
        static int s_pendingCount = 0;
        if (s_lastCtrlController != controller)
        {
            s_hasLastCtrl = false;
            s_lastCtrlController = controller;
            s_pendingCount = 0;
        }
        for (uint32_t offset : kControlRotationOffsets)
        {
            FRotator probe{};
            if (!driver->read(controller + offset, &probe, sizeof(probe)))
                continue;
            if (!std::isfinite(probe.Pitch) ||
                !std::isfinite(probe.Yaw) ||
                !std::isfinite(probe.Roll))
                continue;
            if (std::fabs(probe.Pitch) > 89.0f ||
                std::fabs(probe.Yaw) > 720.0f ||
                std::fabs(probe.Roll) > 90.0f)
                continue;
            if (probe.Pitch == 0.0f && probe.Yaw == 0.0f &&
                probe.Roll == 0.0f)
                continue;
            if (s_hasLastCtrl)
            {
                float dYaw = std::fabs(probe.Yaw - s_lastCtrl.Yaw);
                if (dYaw > 180.0f)
                    dYaw = 360.0f - dYaw;
                const float dPitch =
                    std::fabs(probe.Pitch - s_lastCtrl.Pitch);
                if (dYaw > 60.0f && dPitch < 30.0f)
                {
                    // 只跳 yaw 不跳 pitch：单帧垃圾，要求连续两帧同值。
                    if (s_pendingCount > 0 &&
                        std::fabs(probe.Yaw - s_pendingYaw) < 10.0f)
                    {
                        ++s_pendingCount;
                    }
                    else
                    {
                        s_pendingYaw = probe.Yaw;
                        s_pendingCount = 1;
                    }
                    if (s_pendingCount < 2)
                        continue;
                }
            }
            s_pendingCount = 0;
            rotation = probe;
            source = "ctrl";
            haveRotation = true;
            break;
        }
        if (haveRotation)
        {
            s_lastCtrl = rotation;
            s_hasLastCtrl = true;
        }
        if (!haveRotation)
        {
            const float yaw =
                driver->read<float>(pawn + Offset::Actor::ViewYaw);
            const float pitch =
                driver->read<float>(pawn + Offset::Actor::ViewPitch);
            if (std::isfinite(yaw) && std::isfinite(pitch) &&
                std::fabs(yaw) <= 720.0f && std::fabs(pitch) <= 89.0f &&
                !(yaw == 0.0f && pitch == 0.0f))
            {
                rotation.Pitch = pitch;
                rotation.Yaw = yaw;
                rotation.Roll = 0.0f;
                source = "view";
                haveRotation = true;
                s_lastCtrl = rotation;
                s_hasLastCtrl = true;
            }
        }
        // v23: 全部候选都失败时沿用上一帧的有效旋转，绝不拿 yaw=0 去投影。
        // yaw=0 表示朝 +X 轴，屏幕上所有实体都会塌到正前方。
        if (!haveRotation && s_hasLastCtrl)
        {
            rotation = s_lastCtrl;
            source = "hold";
            haveRotation = true;
        }

        view.Location = Vector3(location.x, location.y, location.z + eyeHeight);
        view.Rotation = rotation;
        view.FOV = 90.0f;
        if (rotationSource != nullptr)
            *rotationSource = source;
        return IsValidView(view);
    }

    // 相机 POV 两套候选：旧赛季直读 vs CameraCachePrivate(0x2D60)+POV(0x10)。
    // 本赛季 SDK 没有解出 CameraCache 偏移，哪套能读出合法视角就用哪套。
    struct CameraCandidate
    {
        uintptr_t location;
        uintptr_t rotation;
        uintptr_t fov;
        const char *name;
    };

    bool ReadCameraPov(uintptr_t cameraManager,
                       const Vector3 &anchor,
                       bool hasAnchor,
                       MinimalViewInfo &view,
                       const char **source)
    {
        static const CameraCandidate kCandidates[] = {
            {0x37C0, 0x37D0, 0x37DC, "direct(0x37C0)"},
            {0x2D70, 0x2D80, 0x2D8C, "cache(0x2D60)"},
        };
        for (const CameraCandidate &candidate : kCandidates)
        {
            MinimalViewInfo probe{};
            bool ok = driver->read(cameraManager + candidate.location,
                                   &probe.Location, sizeof(probe.Location));
            ok = ok && driver->read(cameraManager + candidate.rotation,
                                    &probe.Rotation, sizeof(probe.Rotation));
            ok = ok && driver->read(cameraManager + candidate.fov,
                                    &probe.FOV, sizeof(probe.FOV));
            if (!ok || !IsValidView(probe))
                continue;
            // v10：候选必须贴近本地 Pawn，否则就是命中了垃圾字段。
            if (hasAnchor)
            {
                const float dx = probe.Location.x - anchor.x;
                const float dy = probe.Location.y - anchor.y;
                const float dz = probe.Location.z - anchor.z;
                if (dx * dx + dy * dy + dz * dz > 4000.0f * 4000.0f)
                    continue;
            }
            view = probe;
            if (source != nullptr)
                *source = candidate.name;
            return true;
        }
        return false;
    }

    // ===== v10: PlayerCameraManager POV 扫描 =====
    // 本赛季 SDK 未解出 CameraCachePrivate。按「POV.Location 必须贴近本地 Pawn」
    // 的强约束在 0x370..0x4380 内分帧扫描，命中后缓存偏移。
    std::atomic<uint32_t> g_povScanCursor(0x370);
    std::atomic<uint32_t> g_povFoundOffset(0);
    std::atomic<uintptr_t> g_povFoundCamera(0);

    bool ReadPovAt(uintptr_t cameraManager, uint32_t offset,
                   MinimalViewInfo &view)
    {
        Vector3 location{};
        FRotator rotation{};
        float fov = 0.0f;
        if (!driver->read(cameraManager + offset,
                          &location, sizeof(location)) ||
            !driver->read(cameraManager + offset + 0x10,
                          &rotation, sizeof(rotation)) ||
            !driver->read(cameraManager + offset + 0x1C,
                          &fov, sizeof(fov)))
            return false;
        if (!DFMEspRuntime::IsWorldVector(location))
            return false;
        if (!std::isfinite(rotation.Pitch) ||
            !std::isfinite(rotation.Yaw) ||
            !std::isfinite(rotation.Roll))
            return false;
        if (std::fabs(rotation.Pitch) > 89.0f ||
            std::fabs(rotation.Yaw) > 720.0f ||
            std::fabs(rotation.Roll) > 90.0f)
            return false;
        if (!(fov > 20.0f && fov < 140.0f))
            return false;
        view.Location = location;
        view.Rotation = rotation;
        view.FOV = fov;
        return true;
    }

    bool TryCachedCameraPov(uintptr_t cameraManager,
                            const Vector3 &anchor,
                            bool hasAnchor,
                            MinimalViewInfo &view)
    {
        const uint32_t cachedOffset = g_povFoundOffset.load();
        if (cachedOffset == 0 ||
            g_povFoundCamera.load() != cameraManager)
            return false;
        MinimalViewInfo probe{};
        if (!ReadPovAt(cameraManager, cachedOffset, probe))
            return false;
        if (hasAnchor)
        {
            const float dx = probe.Location.x - anchor.x;
            const float dy = probe.Location.y - anchor.y;
            const float dz = probe.Location.z - anchor.z;
            if (dx * dx + dy * dy + dz * dz > 4000.0f * 4000.0f)
            {
                g_povFoundOffset.store(0);
                g_povFoundCamera.store(0);
                return false;
            }
        }
        view = probe;
        return true;
    }

    bool ScanCameraPov(uintptr_t cameraManager,
                       const Vector3 &anchor,
                       MinimalViewInfo &view,
                       uint32_t &foundOffset)
    {
        uint32_t cursor = g_povScanCursor.load();
        if (cursor < 0x370 || cursor >= 0x4380)
            cursor = 0x370;
        constexpr uint32_t kStep = 8;
        constexpr uint32_t kBudget = 128; // 每帧最多 128 个候选
        uint32_t scanned = 0;
        while (cursor + 0x20 <= 0x4380 && scanned < kBudget)
        {
            MinimalViewInfo probe{};
            if (ReadPovAt(cameraManager, cursor, probe))
            {
                const float dx = probe.Location.x - anchor.x;
                const float dy = probe.Location.y - anchor.y;
                const float dz = probe.Location.z - anchor.z;
                if (dx * dx + dy * dy + dz * dz <= 2500.0f * 2500.0f)
                {
                    view = probe;
                    foundOffset = cursor;
                    g_povFoundOffset.store(cursor);
                    g_povFoundCamera.store(cameraManager);
                    g_povScanCursor.store(0x370);
                    return true;
                }
            }
            cursor += kStep;
            ++scanned;
        }
        g_povScanCursor.store(cursor >= 0x4380 ? 0x370 : cursor);
        return false;
    }

    // 本赛季 UWorld::OwningGameInstance 的偏移在个别账号/构建上会漂移，
    // 0x190 读出来可能是 4 字节对齐的伪指针（例如 0x...DFC）。
    // 这里按候选偏移逐个验证到 LocalPlayer -> PlayerController -> Camera，
    // 只要有一条链能读出合法 POV 就采用。
    bool TryResolveGameInstance(uintptr_t world,
                                DFMEspRuntime::FrameContext &frame,
                                char *detail,
                                size_t detailSize)
    {
        static const uint32_t kGameInstanceOffsets[] = {
            0x190, 0x188, 0x198, 0x1A0, 0x1A8, 0x1B0,
            0x1B8, 0x1C0, 0x180, 0x178, 0x1D0, 0x1E0};
        static const uint32_t kLocalPlayerControllerOffsets[] = {
            0x30, 0x38, 0x28, 0x40};
        static const uint32_t kLocalPlayersOffsets[] = {
            0x38, 0x40, 0x30, 0x48, 0x50};

        int pointerCandidates = 0;
        for (uint32_t giOffset : kGameInstanceOffsets)
        {
            const uintptr_t gameInstance =
                driver->read<uintptr_t>(world + giOffset);
            if (!DFMEspRuntime::IsPointer(gameInstance))
                continue;
            ++pointerCandidates;

            for (uint32_t playersOffset : kLocalPlayersOffsets)
            {
                const uintptr_t localPlayers =
                    driver->read<uintptr_t>(gameInstance + playersOffset);
                if (!DFMEspRuntime::IsPointer(localPlayers))
                    continue;
                const uintptr_t localPlayer =
                    driver->read<uintptr_t>(localPlayers);
                if (!DFMEspRuntime::IsPointer(localPlayer))
                    continue;

                for (uint32_t pcOffset : kLocalPlayerControllerOffsets)
                {
                    const uintptr_t controller =
                        driver->read<uintptr_t>(localPlayer + pcOffset);
                    if (!IsObject(controller))
                        continue;
                    uint32_t pawnOffset = 0;
                    uint32_t cameraOffset = 0;
                    const uintptr_t pawn =
                        ReadPawnCandidate(controller, &pawnOffset);
                    const uintptr_t camera =
                        ReadCameraCandidate(controller, &cameraOffset);
                    if (!IsObject(pawn))
                        continue;

                    frame.controller = controller;
                    frame.pawn = pawn;
                    frame.cameraManager = camera;
                    std::snprintf(
                        detail, detailSize,
                        "giOff=0x%X gi=0x%llX playersOff=0x%X lpOff=0x%X "
                        "lp=0x%llX pc=0x%llX pawn=0x%llX pawnOff=0x%X "
                        "cam=0x%llX camOff=0x%X",
                        giOffset,
                        static_cast<unsigned long long>(gameInstance),
                        playersOffset,
                        pcOffset,
                        static_cast<unsigned long long>(localPlayer),
                        static_cast<unsigned long long>(controller),
                        static_cast<unsigned long long>(pawn),
                        pawnOffset,
                        static_cast<unsigned long long>(camera),
                        cameraOffset);
                    return true;
                }
            }
        }

        std::snprintf(
            detail, detailSize,
            "world=0x%llX giCandidates=%d | 190=0x%llX 198=0x%llX "
            "1A0=0x%llX 1A8=0x%llX 1B0=0x%llX",
            static_cast<unsigned long long>(world),
            pointerCandidates,
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x190)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x198)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x1A0)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x1A8)),
            static_cast<unsigned long long>(
                driver->read<uintptr_t>(world + 0x1B0)));
        return false;
    }

    // 兜底：PlayerController 本身也是 ULevel 里的 Actor。
    // 直接从已缓存的 Actor 列表里找 Controller，再验证 Pawn + Camera。
    bool TryResolveFromActors(uintptr_t world,
                              DFMEspRuntime::FrameContext &frame,
                              char *detail,
                              size_t detailSize)
    {
        const std::vector<DFMEspRuntime::ActorRecord> &actors =
            DFMEspRuntime::GetActors(world);
        int controllerCandidates = 0;
        std::string sample;
        for (int pass = 0; pass < 2; ++pass)
        {
            for (const DFMEspRuntime::ActorRecord &record : actors)
            {
                const bool preferred =
                    record.className.find("PlayerController") != std::string::npos;
                const bool anyController =
                    record.className.find("Controller") != std::string::npos;
                if (!anyController)
                    continue;
                if (pass == 0 && !preferred)
                    continue;
                if (pass == 1 && preferred)
                    continue;
                if (++controllerCandidates <= 4)
                {
                    if (!sample.empty())
                        sample += ",";
                    sample += record.className;
                }

                const uintptr_t controller = record.actor;
                uint32_t pawnOffset = 0;
                uint32_t cameraOffset = 0;
                const uintptr_t pawn =
                    ReadPawnCandidate(controller, &pawnOffset);
                const uintptr_t camera =
                    ReadCameraCandidate(controller, &cameraOffset);
                if (!IsObject(pawn))
                    continue;

                frame.controller = controller;
                frame.pawn = pawn;
                frame.cameraManager = camera;
                std::snprintf(
                    detail, detailSize,
                    "actors=%zu ctrl=%d pc=0x%llX pawn=0x%llX pawnOff=0x%X "
                    "cam=0x%llX camOff=0x%X",
                    actors.size(),
                    controllerCandidates,
                    static_cast<unsigned long long>(controller),
                    static_cast<unsigned long long>(pawn),
                    pawnOffset,
                    static_cast<unsigned long long>(camera),
                    cameraOffset);
                return true;
            }
        }

        std::snprintf(
            detail, detailSize,
            "actors=%zu controllers=%d sample=%s",
            actors.size(),
            controllerCandidates,
            sample.empty() ? "none" : sample.c_str());
        return false;
    }

    // v13：类名解析（定义在本文件后段），以及“无 World 兜底”的候选判定。
    std::string ObjectClassName(uintptr_t object);

    bool IsPlayerLikeObject(uintptr_t object, void *ctx)
    {
        (void)ctx;
        static const char *const kHints[] = {"PlayerController", "Character_",
                                             "Pawn", "BP_Character"};
        const std::string name = ObjectClassName(object);
        if (name.empty())
            return false;
        for (const char *hint : kHints)
        {
            if (name.find(hint) != std::string::npos)
                return true;
        }
        return false;
    }

    bool BuildFrame(DFMEspRuntime::FrameContext &frame)
    {
        using DFMEspRuntime::IsPointer;

        if (!driver || !IsPointer(libUE4) || !IsPointer(GName))
        {
            ReportFrameFailure("driver/libUE4/GName", "");
            return false;
        }

        // 本赛季 GWorld 无静态偏移：优先用运行时 GObjects 枚举/槽扫描
        // 维护的 UWorld*，没有再退回全局槽（若配置了偏移）。
        frame.world = game_world();
        if (!IsPointer(frame.world) && Offset::Module::GWorld != 0)
            frame.world =
                driver->read<uintptr_t>(libUE4 + Offset::Module::GWorld);
        if (!IsPointer(frame.world))
        {
            char detail[96]{};
            std::snprintf(detail, sizeof(detail),
                          "slotOff=0x%llX direct=0x%llX",
                          static_cast<unsigned long long>(Offset::Module::GWorld),
                          static_cast<unsigned long long>(game_world()));
            ReportFrameFailure("GWorld 未定位", detail);
            return false;
        }


        // 先按多个 UWorld::OwningGameInstance 候选偏移解 LocalPlayer 链；
        // 全部失败时再从 ULevel Actor 列表里直接抓 PlayerController。
        char resolveDetail[224]{};
        bool resolved = TryResolveGameInstance(
            frame.world, frame, resolveDetail, sizeof(resolveDetail));
        if (!resolved)
        {
            static long long s_lastFallbackLog = -1;
            const long long fallbackNow =
                static_cast<long long>(std::time(nullptr));
            if (fallbackNow != s_lastFallbackLog)
            {
                s_lastFallbackLog = fallbackNow;
                EMU_LOGW("Frame回退: GameInstance/LocalPlayer 未命中（%s），"
                         "改从 Actor 列表找 PlayerController",
                         resolveDetail);
            }
            resolved = TryResolveFromActors(
                frame.world, frame, resolveDetail, sizeof(resolveDetail));
            if (!resolved)
            {
                // 最后一道：当前 world 可能是槽扫描命中的孪生 World，
                // 用 FUObjectArray 另找一个 UWorld 再试。10 秒最多一次。
                static uintptr_t s_altWorld = 0;
                static long long s_lastAltScan = -100;
                const long long nowSec =
                    static_cast<long long>(std::time(nullptr));
                if (nowSec - s_lastAltScan >= 10)
                {
                    s_lastAltScan = nowSec;
                    char scanDetail[256]{};
                    const uintptr_t altWorld = qingqingliyuan::FindWorldViaObjects(
                        game_pid,
                        libUE4,
                        libUE4 + 0x40000000ULL,
                        Offset::Module::GUObject,
                        scanDetail,
                        sizeof(scanDetail));
                    if (altWorld != 0 && altWorld != frame.world)
                    {
                        s_altWorld = altWorld;
                        EMU_LOGI("Frame回退: GObjects 另找 world=0x%llX | %s",
                                 static_cast<unsigned long long>(altWorld),
                                 scanDetail);
                    }
                }
                if (s_altWorld != 0 && s_altWorld != frame.world)
                {
                    resolved = TryResolveGameInstance(
                        s_altWorld, frame, resolveDetail, sizeof(resolveDetail));
                    if (!resolved)
                        resolved = TryResolveFromActors(
                            s_altWorld, frame,
                            resolveDetail, sizeof(resolveDetail));
                    if (resolved)
                    {
                        frame.world = s_altWorld;
                        EMU_LOGI("Frame回退成功(alt world): %s", resolveDetail);
                    }
                }
            }
            else
                EMU_LOGI("Frame回退成功: %s", resolveDetail);
            if (!resolved)
            {
                ReportFrameFailure("LocalPlayer/Actors", resolveDetail);
                return false;
            }
        }

        uint32_t pawnOffset = 0;
        uint32_t cameraOffset = 0;
        frame.pawn = ReadPawnCandidate(frame.controller, &pawnOffset);
        frame.cameraManager =
            ReadCameraCandidate(frame.controller, &cameraOffset);
        if (!IsObject(frame.pawn))
        {
            char detail[128]{};
            std::snprintf(detail, sizeof(detail),
                          "pc=0x%llX pawn=0x%llX pawnOff=0x%X "
                          "cam=0x%llX camOff=0x%X",
                          static_cast<unsigned long long>(frame.controller),
                          static_cast<unsigned long long>(frame.pawn),
                          pawnOffset,
                          static_cast<unsigned long long>(frame.cameraManager),
                          cameraOffset);
            ReportFrameFailure("Pawn/Camera", detail);
            return false;
        }

        // PlayerState 只用于队伍/阵营配色，读不到不再中断绘制。
        frame.playerState =
            driver->read<uintptr_t>(
                frame.pawn + Offset::Actor::PlayerState);
        frame.team = 0;
        frame.camp = 0;
        if (IsPointer(frame.playerState))
        {
            const uintptr_t teamComponent =
                driver->read<uintptr_t>(
                    frame.pawn + Offset::Actor::TeamMgrComponent);
            if (IsPointer(teamComponent))
            {
                frame.team = driver->read<int>(
                    teamComponent + Offset::TeamComponent::TeamID);
                frame.camp = driver->read<int>(
                    teamComponent + Offset::TeamComponent::FactionID);
            }
            else
            {
                frame.team = driver->read<int>(
                    frame.playerState + Offset::PlayerState::TeamID);
                frame.camp = driver->read<int>(
                    frame.playerState + Offset::PlayerState::Camp);
            }
        }

        // v10：POV 解析顺序
        //   1) 扫描缓存偏移（贴近 Pawn 的 POV）
        //   2) 旧候选 0x37C0 / 0x2D70（带距离校验）
        //   3) 0x370..0x4380 分帧扫描
        //   4) Pawn 合成视角（旋转多候选）
        const char *cameraSource = nullptr;
        MinimalViewInfo view{};
        bool haveView = false;
        Vector3 pawnLocation{};
        const bool hasPawnLocation =
            ReadActorLocation(frame.pawn, pawnLocation);
        if (DFMEspRuntime::IsPointer(frame.cameraManager))
        {
            if (TryCachedCameraPov(frame.cameraManager, pawnLocation,
                                   hasPawnLocation, view))
            {
                cameraSource = "scan-cache";
                haveView = true;
            }
            else if (ReadCameraPov(frame.cameraManager, pawnLocation,
                                   hasPawnLocation, view, &cameraSource))
            {
                haveView = true;
            }
            else if (hasPawnLocation)
            {
                uint32_t foundOffset = 0;
                if (ScanCameraPov(frame.cameraManager, pawnLocation, view,
                                  foundOffset))
                {
                    static char s_scanSource[40];
                    std::snprintf(s_scanSource, sizeof(s_scanSource),
                                  "scan(0x%X)", foundOffset);
                    cameraSource = s_scanSource;
                    haveView = true;
                }
            }
        }
        const char *rotationSource = nullptr;
        // v22：POV 真伪硬门 —— 这是「所有方框挤在屏幕中间」的根因修复。
        //
        // 实测坐标：本地 Pawn Root=(-13575,-27321,537)，scan-cache POV
        // 位置=(-13431,-27409,536)，距离 1.7 m —— 位置是对的（第一人称）。
        // 但同一时刻 POV 的 yaw 在 -144.9 / -105.7 / -129.1 / -151.0 之间
        // 每秒跳 30~50°，而 ControlRotation(0x3D8) 是 183° 稳定。也就是说
        // 命中的偏移只对了一半：位置在 Pawn 身上，旋转是别的字段。
        //
        // 假旋转的后果：所有实体 dot(delta, forward) < 1，Project() 走
        // forward<1 分支 → screen = center + right，于是全部方框塌缩到屏幕
        // 中间，距离标签却仍然「看着正常」（因为距离只用位置算）。
        //
        // 判据：
        //   1) 距离 ≤ 300 cm → 第一人称，位置合格；
        //      300~1200 cm → 第三人称，还要求 Pawn 眼点投影落在屏幕中心；
        //      > 1200 cm → 直接判假。
        //   2) 能读到 ControlRotation 时，POV 的 yaw/pitch 必须与之一致
        //      （≤30°）。UE 的第一人称相机旋转就等于 ControlRotation，
        //      不一致说明读到的是别的对象/字段。
        // 不满足 → 丢弃该 POV、清掉缓存偏移，本帧回落到 Pawn 合成视角。
        if (haveView && hasPawnLocation)
        {
            const float dx = view.Location.x - pawnLocation.x;
            const float dy = view.Location.y - pawnLocation.y;
            const float dz = view.Location.z - pawnLocation.z;
            const float distance = std::sqrt(dx * dx + dy * dy + dz * dz);

            bool plausible = distance <= 300.0f;
            if (!plausible && distance <= 1200.0f)
            {
                DFMEspRuntime::Projection probeProjection{};
                if (BuildProjection(view, probeProjection))
                {
                    const Vector3 eye{
                        pawnLocation.x,
                        pawnLocation.y,
                        pawnLocation.z + 64.0f};
                    const DFMEspRuntime::ProjectedPoint point =
                        DFMEspRuntime::Project(eye, probeProjection);
                    plausible =
                        point.depth > 20.0f &&
                        std::fabs(point.screen.x - probeProjection.centerX) <=
                            probeProjection.centerX * 0.60f &&
                        std::fabs(point.screen.y - probeProjection.centerY) <=
                            probeProjection.centerY * 0.70f;
                }
            }

            // 旋转一致性：ControlRotation 是玩家的瞄准方向，相机必须跟着它。
            float controlYaw = 0.0f;
            float controlPitch = 0.0f;
            bool haveControl = false;
            if (DFMEspRuntime::IsPointer(frame.controller))
            {
                static const uint32_t kControlOffsets[] = {
                    0x3D8, 0x3E0, 0x3D0, 0x3E8};
                for (uint32_t offset : kControlOffsets)
                {
                    FRotator probe{};
                    if (!driver->read(frame.controller + offset,
                                      &probe, sizeof(probe)))
                        continue;
                    if (!std::isfinite(probe.Pitch) ||
                        !std::isfinite(probe.Yaw) ||
                        !std::isfinite(probe.Roll))
                        continue;
                    if (std::fabs(probe.Pitch) > 89.0f ||
                        std::fabs(probe.Yaw) > 720.0f)
                        continue;
                    if (probe.Pitch == 0.0f && probe.Yaw == 0.0f)
                        continue;
                    controlYaw = probe.Yaw;
                    controlPitch = probe.Pitch;
                    haveControl = true;
                    break;
                }
            }
            if (plausible && haveControl)
            {
                float dYaw = std::fabs(view.Rotation.Yaw - controlYaw);
                if (dYaw > 180.0f)
                    dYaw = 360.0f - dYaw;
                const float dPitch =
                    std::fabs(view.Rotation.Pitch - controlPitch);
                if (dYaw > 30.0f || dPitch > 30.0f)
                    plausible = false;
            }
            // 读不到 ControlRotation 时的兜底判据：相机不会原地每秒转 30°+。
            if (plausible && !haveControl)
            {
                static MinimalViewInfo s_lastPov{};
                static bool s_hasLastPov = false;
                if (s_hasLastPov)
                {
                    const float dLoc =
                        std::fabs(view.Location.x - s_lastPov.Location.x) +
                        std::fabs(view.Location.y - s_lastPov.Location.y) +
                        std::fabs(view.Location.z - s_lastPov.Location.z);
                    float dYaw = std::fabs(view.Rotation.Yaw -
                                           s_lastPov.Rotation.Yaw);
                    if (dYaw > 180.0f)
                        dYaw = 360.0f - dYaw;
                    const float dPitch =
                        std::fabs(view.Rotation.Pitch -
                                  s_lastPov.Rotation.Pitch);
                    if (dLoc < 600.0f && (dYaw > 20.0f || dPitch > 20.0f))
                        plausible = false;
                }
                s_lastPov = view;
                s_hasLastPov = true;
            }

            static long long lastCamLog = -1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (now != lastCamLog)
            {
                lastCamLog = now;
                EMU_LOGI("camera-check: src=%s pawn=(%.0f,%.0f,%.0f) "
                         "cam=(%.0f,%.0f,%.0f) dist=%.0f rot=(%.1f,%.1f,%.1f) "
                         "ctrl=(%.1f,%.1f) plausible=%d",
                         cameraSource ? cameraSource : "unknown",
                         pawnLocation.x, pawnLocation.y, pawnLocation.z,
                         view.Location.x, view.Location.y, view.Location.z,
                         distance,
                         view.Rotation.Pitch, view.Rotation.Yaw,
                         view.Rotation.Roll,
                         controlPitch, controlYaw,
                         plausible ? 1 : 0);
            }
            if (!plausible)
            {
                // 假 POV：清掉扫描缓存，下一帧从 0x370 重新扫；
                // 本帧直接落到 Pawn 合成视角（用 ControlRotation，稳定）。
                g_povFoundOffset.store(0);
                g_povFoundCamera.store(0);
                g_povScanCursor.store(0x370);
                haveView = false;
                cameraSource = nullptr;
                view = MinimalViewInfo{};
            }
        }
        if (!haveView &&
            BuildSyntheticView(frame.pawn, frame.controller, view,
                               &rotationSource))
        {
            static char s_syntheticSource[48];
            std::snprintf(s_syntheticSource, sizeof(s_syntheticSource),
                          "synthetic(pawn,%s)",
                          rotationSource != nullptr ? rotationSource : "none");
            cameraSource = s_syntheticSource;
            haveView = true;
        }
        if (!haveView || !BuildProjection(view, frame.projection))
        {
            char detail[160]{};
            std::snprintf(detail, sizeof(detail),
                          "cam=0x%llX pawn=0x%llX loc=(%.0f,%.0f,%.0f) "
                          "rot=(%.1f,%.1f,%.1f) fov=%.1f",
                          static_cast<unsigned long long>(frame.cameraManager),
                          static_cast<unsigned long long>(frame.pawn),
                          view.Location.x, view.Location.y,
                          view.Location.z,
                          view.Rotation.Pitch, view.Rotation.Yaw,
                          view.Rotation.Roll, view.FOV);
            ReportFrameFailure("CameraPOV/Projection", detail);
            return false;
        }
        frame.view = view;
        {
            static const char *lastSource = nullptr;
            static long long lastLog = -1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (lastSource != cameraSource || now != lastLog)
            {
                lastSource = cameraSource;
                lastLog = now;
                EMU_LOGI("camera source=%s loc=(%.0f,%.0f,%.0f) "
                         "rot=(%.1f,%.1f,%.1f) fov=%.1f",
                         cameraSource ? cameraSource : "unknown",
                         frame.view.Location.x, frame.view.Location.y,
                         frame.view.Location.z,
                         frame.view.Rotation.Pitch,
                         frame.view.Rotation.Yaw,
                         frame.view.Rotation.Roll,
                         frame.view.FOV);
            }
        }
        SetRuntimeStatus("Frame已建立");
        {
            static long long lastOk = -1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (now != lastOk)
            {
                lastOk = now;
                EMU_LOGI("Frame OK: world=0x%llX pc=0x%llX pawn=0x%llX "
                         "cam=0x%llX fov=%.1f",
                         static_cast<unsigned long long>(frame.world),
                         static_cast<unsigned long long>(frame.controller),
                         static_cast<unsigned long long>(frame.pawn),
                         static_cast<unsigned long long>(frame.cameraManager),
                         frame.view.FOV);
            }
        }
        return true;
    }

    template <std::size_t N>
    bool ContainsAny(
        const std::string &text,
        const char *const (&list)[N])
    {
        for (const char *item : list)
        {
            if (text.find(item) != std::string::npos)
                return true;
        }
        return false;
    }

    std::string ObjectName(uintptr_t object)
    {
        return DFMEspRuntime::NameByIndex(
            driver->read<int>(
                object + Offset::UObject::NamePrivate));
    }

    std::string ObjectClassName(uintptr_t object)
    {
        uintptr_t classPrivate =
            driver->read<uintptr_t>(
                object + Offset::UObject::ClassPrivate);
        if (!DFMEspRuntime::IsPointer(classPrivate))
            return {};
        return ObjectName(classPrivate);
    }

    // unpacked.so sub_3CD19C:
    // APlayerController::MyHUD -> NewHudManager -> HudEntity -> HudControllerMap
    //   -> 每个 UHudController 依次取 {0x38, 0x88, 0x220, 0x238} 上的 HudView
    //   -> View / View->Class 的 FName 命中大地图名单即选中
    //   -> bigMapController 由 Controller / View 名字是否含
    //      "DFMapHUDController" / "DFBigMap" 决定 (影响视口读取偏移)
    uintptr_t FindBigMapView(
        uintptr_t playerController,
        bool &bigMapController)
    {
        using DFMEspRuntime::IsPointer;

        bigMapController = false;
        if (!playerController || !GName)
            return 0;

        uintptr_t myHUD =
            driver->read<uintptr_t>(
                playerController + Offset::PlayerController::MyHUD);
        uintptr_t hudManager =
            myHUD
                ? driver->read<uintptr_t>(
                      myHUD + Offset::HUD::NewHudManager)
                : 0;
        uintptr_t hudEntity =
            hudManager
                ? driver->read<uintptr_t>(
                      hudManager + Offset::HUD::HudEntity)
                : 0;
        if (!hudEntity)
            return 0;

        uintptr_t elements =
            driver->read<uintptr_t>(
                hudEntity + Offset::HUD::HudControllerMap);
        int count =
            driver->read<int>(
                hudEntity + Offset::HUD::HudControllerMap +
                sizeof(uintptr_t));
        if (!elements ||
            count <= 0 ||
            count > kHudControllerMapMaxCount)
        {
            return 0;
        }

        std::unordered_set<uintptr_t> seenControllers;
        std::unordered_set<uintptr_t> seenViews;
        for (int i = 0; i < count; ++i)
        {
            uintptr_t controller =
                driver->read<uintptr_t>(
                    elements +
                    Offset::HUD::HudControllerMapValue +
                    static_cast<uintptr_t>(i) *
                        Offset::HUD::HudControllerMapStride);
            if (controller < kMinHudController ||
                !IsPointer(controller) ||
                !seenControllers.emplace(controller).second)
            {
                continue;
            }

            for (uintptr_t off : Offset::HUD::HudControllerViewOffsets)
            {
                uintptr_t view =
                    driver->read<uintptr_t>(controller + off);
                if (!IsPointer(view) ||
                    !seenViews.emplace(view).second)
                {
                    continue;
                }

                std::string viewName = ObjectName(view);
                std::string viewClassName = ObjectClassName(view);
                if (viewName.empty() && viewClassName.empty())
                    continue;
                if (ContainsAny(viewClassName, kReflectionNames))
                    continue;
                if (viewName == kMiniMapName ||
                    viewClassName == kMiniMapName)
                {
                    continue;
                }
                if (!ContainsAny(viewName, kMapViewNames) &&
                    !ContainsAny(viewClassName, kMapViewNames))
                {
                    continue;
                }

                std::string controllerName = ObjectName(controller);
                std::string controllerClassName =
                    ObjectClassName(controller);
                bigMapController =
                    ContainsAny(
                        controllerName,
                        kBigMapControllerNames) ||
                    ContainsAny(
                        controllerClassName,
                        kBigMapControllerNames) ||
                    viewName.find(kBigMapKeyword) !=
                        std::string::npos ||
                    viewClassName.find(kBigMapKeyword) !=
                        std::string::npos;
                return view;
            }
        }
        return 0;
    }

    void AddLevel(std::vector<uintptr_t> &levels, uintptr_t level)
    {
        if (!DFMEspRuntime::IsPointer(level))
            return;
        if (std::find(levels.begin(), levels.end(), level) == levels.end())
            levels.push_back(level);
    }

    // 本赛季 ULevel 已把 Actors 搬进 ULevelActorContainer（ActorCluster）：
    //   ULevel::ActorCluster(0xC8) -> ULevelActorContainer::Actors(0x28 Data / 0x30 Num)
    // 同时保留旧赛季两条链作为兜底，命中的模式缓存下来。
    struct ClassStats
    {
        int count = 0;
        int mesh = 0;
        int state = 0;
        int health = 0;
    };

    std::unordered_map<std::string, ClassStats> g_classStats;

    // v11：把 Actor 类名清单输出到日志，用户据此挑可用类名。
    // v14：30 秒一次、只列前 20，避免每轮刷新都刷 1000+ 行。
    void DumpActorClasses()
    {
        static long long lastDump = -100;
        const long long now = static_cast<long long>(std::time(nullptr));
        if (now - lastDump < 30)
            return;
        lastDump = now;
        if (!config.class_log_dump || g_classStats.empty())
            return;
        std::vector<std::pair<std::string, ClassStats>> sorted(
            g_classStats.begin(), g_classStats.end());
        std::sort(sorted.begin(), sorted.end(),
                  [](const std::pair<std::string, ClassStats> &a,
                     const std::pair<std::string, ClassStats> &b) {
                      return a.second.count > b.second.count;
                  });
        EMU_LOGI("ActorClassDump: classes=%zu", sorted.size());
        std::size_t shown = 0;
        for (const auto &entry : sorted)
        {
            if (shown >= 20)
                break;
            EMU_LOGI("  class=%s count=%d mesh=%d state=%d health=%d",
                     entry.first.empty() ? "(none)" : entry.first.c_str(),
                     entry.second.count, entry.second.mesh,
                     entry.second.state, entry.second.health);
            ++shown;
        }
        std::string candidates;
        int candidateShown = 0;
        for (const auto &entry : sorted)
        {
            if (candidateShown >= 16)
                break;
            if (entry.second.mesh > 0 && entry.second.state > 0 &&
                entry.second.health > 0 && !entry.first.empty())
            {
                if (!candidates.empty())
                    candidates += ",";
                candidates += entry.first;
                ++candidateShown;
            }
        }
        if (!candidates.empty())
            EMU_LOGI("ActorClassDump: 候选玩家类名=%s", candidates.c_str());
    }

    // v18: 原来只有一个全局模式缓存，6 个 level 的链各不相同，每 0.9 秒
    // 互相顶掉 -> 每轮刷 6 行日志 + 6 次三选一探测。改成按 level 缓存。
    std::atomic<int> g_levelActorMode{-1};
    std::unordered_map<uintptr_t, int> g_levelActorModeByLevel;
    std::mutex g_levelActorModeMutex;
    // 每个 level 只打印一次命中日志，避免刷屏。
    std::unordered_set<uintptr_t> g_levelActorLogged;
    const char *const kLevelActorModeNames[3] = {
        "ActorCluster(0xC8)+0x28", "Legacy(0x98)", "Internal(0x1F0)"};

    bool ReadLevelActors(uintptr_t level, int mode,
                         uintptr_t &address, int32_t &count)
    {
        address = 0;
        count = 0;
        if (mode == 0)
        {
            const uintptr_t cluster =
                driver->read<uintptr_t>(level + Offset::Level::ActorCluster);
            if (!DFMEspRuntime::IsPointer(cluster))
                return false;
            address = driver->read<uintptr_t>(
                cluster + Offset::Level::ActorClusterActors);
            count = driver->read<int32_t>(
                cluster + Offset::Level::ActorClusterActorsCount);
        }
        else if (mode == 1)
        {
            address = driver->read<uintptr_t>(
                level + Offset::Level::ActorArray);
            count = driver->read<int32_t>(
                level + Offset::Level::ActorCount);
        }
        else
        {
            address = driver->read<uintptr_t>(
                level + Offset::Level::ActorArrayFallback);
            count = driver->read<int32_t>(
                level + Offset::Level::ActorCountFallback);
        }
        if (!DFMEspRuntime::IsPointer(address) || count <= 0 || count > 10000)
            return false;
        return IsObject(driver->read<uintptr_t>(address));
    }

    bool ResolveLevelActors(uintptr_t level, uintptr_t &address,
                            int32_t &count, int &mode)
    {
        // 先查这个 level 自己上次命中的模式（O(1)，不打日志）。
        int cached = -1;
        {
            std::lock_guard<std::mutex> lock(g_levelActorModeMutex);
            const auto it = g_levelActorModeByLevel.find(level);
            if (it != g_levelActorModeByLevel.end())
                cached = it->second;
        }
        if (cached >= 0 && ReadLevelActors(level, cached, address, count))
        {
            mode = cached;
            return true;
        }
        for (int candidate = 0; candidate < 3; ++candidate)
        {
            if (ReadLevelActors(level, candidate, address, count))
            {
                mode = candidate;
                bool logIt = false;
                {
                    std::lock_guard<std::mutex> lock(g_levelActorModeMutex);
                    g_levelActorModeByLevel[level] = candidate;
                    if (g_levelActorLogged.size() < 256)
                        logIt = g_levelActorLogged.insert(level).second;
                }
                g_levelActorMode.store(candidate);
                if (logIt)
                {
                    EMU_LOGI("ULevel 数组链命中: %s level=0x%llX addr=0x%llX "
                             "count=%d",
                             kLevelActorModeNames[candidate],
                             static_cast<unsigned long long>(level),
                             static_cast<unsigned long long>(address),
                             count);
                }
                return true;
            }
        }
        return false;
    }

    void RefreshActors(uintptr_t world)
    {
        const auto refreshStarted = std::chrono::steady_clock::now();
        g_actorCache.actors.clear();
        g_classStats.clear();

        std::vector<uintptr_t> levels;
        levels.reserve(32);
        AddLevel(
            levels,
            driver->read<uintptr_t>(
                world + Offset::World::ULevel));

        MyTArray worldLevels =
            driver->read<MyTArray>(
                world + Offset::World::Levels);
        if (DFMEspRuntime::IsPointer(worldLevels.address) &&
            worldLevels.count > 0 &&
            worldLevels.count <= 512 &&
            worldLevels.max >= worldLevels.count)
        {
            for (int i = 0; i < worldLevels.count; ++i)
            {
                AddLevel(
                    levels,
                    driver->read<uintptr_t>(
                        worldLevels.address +
                        static_cast<uintptr_t>(i) * sizeof(uintptr_t)));
            }
        }

        std::unordered_set<uintptr_t> seen;
        seen.reserve(4096);
        g_actorCache.actors.reserve(1024);
        std::size_t scannedActorPointers = 0;
        std::size_t validActors = 0, meshActors = 0, stateActors = 0, healthActors = 0;

        auto appendActor = [&](uintptr_t actor, uint32_t slot) {
            if (!IsObject(actor) || !seen.emplace(actor).second)
                return;
            const int nameIndex = driver->read<int>(
                actor + Offset::Actor::ActorID);
            std::string className =
                DFMEspRuntime::NameByIndex(nameIndex);
            // v14：人物只认 Character / Pawn / PlayerController，
            // 并排除同名的场景类；不再「未知类名一律当玩家」。
            bool player = IsCharacterClassName(className) &&
                !IsNoiseClassName(className);
            bool loot =
                className.find("InventoryPickup") != std::string::npos ||
                className.find("BP_Interactor_CodedLock") != std::string::npos ||
                className.find("BP_DeathBoxScav2") != std::string::npos ||
                className.find("BP_RewardBox") != std::string::npos ||
                className.find("NC_BP_Inventory_DeadBody_C") != std::string::npos;
            if (!player && !loot) {
                const float category = driver->read<float>(
                    actor + Offset::InteractorBase::Category);
                loot = category == kContainerCategory ||
                       category == kComputerCategory;
            }
            if (IsObject(actor)) {
                const bool hasMesh =
                    driver->read<uintptr_t>(actor + Offset::Actor::Mesh) != 0;
                const bool hasState =
                    driver->read<uintptr_t>(actor + Offset::Actor::PlayerState) != 0;
                const bool hasHealth =
                    driver->read<uintptr_t>(actor + Offset::Actor::HealthMgrComponent) != 0;
                if (hasMesh) ++meshActors;
                if (hasState) ++stateActors;
                if (hasHealth) ++healthActors;
                ClassStats &stat = g_classStats[className];
                ++stat.count;
                if (hasMesh) ++stat.mesh;
                if (hasState) ++stat.state;
                if (hasHealth) ++stat.health;
            }
            // 场景/系统类直接丢弃；未知类名默认也丢，想全画可在「过滤」页
            // 打开「未知类名也画」。
            if (!player && !loot && !config.class_filter_unknown)
                return;
            if (player || loot) {
                DFMEspRuntime::ActorRecord record{};
                record.actor = actor;
                record.className = std::move(className);
                record.player = player;
                record.loot = loot;
                g_actorCache.actors.push_back(std::move(record));
            }
        };

        const uintptr_t gameState = driver->read<uintptr_t>(
            world + Offset::World::GameState);
        const uintptr_t pureArray = gameState
            ? driver->read<uintptr_t>(
                gameState + Offset::CurrentSeason::PureActorArray)
            : 0;
        const int pureCount = gameState
            ? driver->read<int>(
                gameState + Offset::CurrentSeason::PureActorCount)
            : 0;
        // 人物绘制统一使用已验证的 ULevel Actors 链。

        // 当前版本人物绘制主链：PersistentLevel -> ActorCluster -> Actors TArray
        // （旧链 0x98 / 0x1F0 自动兜底）。
        int activeActorMode = -1;
        int32_t activeActorCount = 0;
        int levelIndex = 0;
        // v13: 每个 level 一行日志；v14 改为 30 秒一次，避免刷屏。
        static long long s_lastLevelLogSec = -100;
        const long long levelLogNow = static_cast<long long>(std::time(nullptr));
        const bool verboseLevelLog = levelLogNow - s_lastLevelLogSec >= 30;
        if (verboseLevelLog)
            s_lastLevelLogSec = levelLogNow;
        // v19: 以前这里对 265 个 level 每个都打一行 EMU_LOGI，30 秒一次
        // 刷出 265 行（实测 03:35:27 那一秒 550 行），写盘 + 格式化直接
        // 把渲染线程拖到 9 FPS。现在只详细打前 8 个命中/前 4 个未命中，
        // 其余聚合成一行汇总。
        constexpr int kLevelLogHitCap = 8;
        constexpr int kLevelLogMissCap = 4;
        int levelLogHits = 0;
        int levelLogMisses = 0;
        int levelLogOkTotal = 0;
        int levelLogMissTotal = 0;
        int levelLogActorsTotal = 0;
        for (uintptr_t level : levels) {
                const int thisLevel = levelIndex++;
                if (scannedActorPointers >= kMaxScannedActorPointers ||
                    g_actorCache.actors.size() >= kMaxCachedActorRecords)
                    break;
                uintptr_t actorAddress = 0;
                int32_t actorCount = 0;
                int actorMode = -1;
                if (!ResolveLevelActors(level, actorAddress, actorCount,
                                        actorMode))
                {
                    ++levelLogMissTotal;
                    if (verboseLevelLog && levelLogMisses < kLevelLogMissCap)
                    {
                        ++levelLogMisses;
                        EMU_LOGW("ULevel 数组链未命中 level[%d]=0x%llX cluster=0x%llX "
                                 "a98=0x%llX/%d a1f0=0x%llX/%d",
                                 thisLevel,
                                 static_cast<unsigned long long>(level),
                                 static_cast<unsigned long long>(driver->read<uintptr_t>(
                                     level + Offset::Level::ActorCluster)),
                                 static_cast<unsigned long long>(driver->read<uintptr_t>(
                                     level + Offset::Level::ActorArray)),
                                 driver->read<int32_t>(level + Offset::Level::ActorCount),
                                 static_cast<unsigned long long>(driver->read<uintptr_t>(
                                     level + Offset::Level::ActorArrayFallback)),
                                 driver->read<int32_t>(level + Offset::Level::ActorCountFallback));
                    }
                    continue;
                }
                activeActorMode = actorMode;
                ++levelLogOkTotal;
                levelLogActorsTotal += actorCount;
                if (verboseLevelLog && levelLogHits < kLevelLogHitCap)
                {
                    ++levelLogHits;
                    EMU_LOGI("level[%d]=0x%llX chain=%s n=%d", thisLevel,
                             static_cast<unsigned long long>(level),
                             kLevelActorModeNames[actorMode], actorCount);
                }
                activeActorCount += actorCount;
                for (int i = 0;
                     i < actorCount &&
                     scannedActorPointers < kMaxScannedActorPointers &&
                     g_actorCache.actors.size() < kMaxCachedActorRecords;
                     ++i, ++scannedActorPointers) {
                    appendActor(driver->read<uintptr_t>(
                        actorAddress + static_cast<uintptr_t>(i) * 8),
                        static_cast<uint32_t>(i));
                }
            }
        g_actorCache.world = world;
        g_actorCache.namePool = GName;
        g_actorCache.pid = game_pid;
        g_actorCache.nextRefresh =
            std::chrono::steady_clock::now() + kActorRefreshInterval;
        char status[128]{};
        std::snprintf(
            status,
            sizeof(status),
            "Actors=%zu scan=%zu mesh=%zu state=%zu hp=%zu chain=%s n=%d",
            g_actorCache.actors.size(), scannedActorPointers, meshActors, stateActors, healthActors,
            activeActorMode >= 0 ? kLevelActorModeNames[activeActorMode] : "none",
            activeActorCount);
        SetRuntimeStatus(status);
        DumpActorClasses();
        const long long elapsedMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - refreshStarted)
                .count();
        if (verboseLevelLog)
            EMU_LOGI("RefreshActors: world=0x%llX levels=%zu actors=%zu chain=%s "
                     "n=%d ms=%lld",
                     static_cast<unsigned long long>(world), levels.size(),
                     g_actorCache.actors.size(),
                     activeActorMode >= 0 ? kLevelActorModeNames[activeActorMode] : "none",
                     activeActorCount, elapsedMs);
        if (verboseLevelLog && (levelLogOkTotal > kLevelLogHitCap ||
                                levelLogMissTotal > kLevelLogMissCap))
        {
            EMU_LOGI("levels 汇总: ok=%d miss=%d actors=%d (逐条仅打印前 %d/%d)",
                     levelLogOkTotal, levelLogMissTotal, levelLogActorsTotal,
                     kLevelLogHitCap, kLevelLogMissCap);
        }
        if (elapsedMs > 200)
        {
            EMU_LOGW("RefreshActors 慢: %lld ms actors=%zu chain=%s n=%d",
                     elapsedMs,
                     g_actorCache.actors.size(),
                     activeActorMode >= 0 ? kLevelActorModeNames[activeActorMode] : "none",
                     activeActorCount);
        }
    }
}

namespace DFMEspRuntime
{
    bool IsPointer(uintptr_t value)
    {
        return value >= kMinPointer && value < kMaxPointer;
    }

    bool IsFiniteVector(const Vector3 &value)
    {
        return std::isfinite(value.x) &&
               std::isfinite(value.y) &&
               std::isfinite(value.z) &&
               std::fabs(value.x) <= 1000000.0f &&
               std::fabs(value.y) <= 1000000.0f &&
               std::fabs(value.z) <= 1000000.0f;
    }

    bool IsWorldVector(const Vector3 &value)
    {
        return IsFiniteVector(value) &&
               !(value.x == 0.0f && value.y == 0.0f && value.z == 0.0f);
    }

    static bool LooksPrintableName(const std::string &name)
    {
        if (name.empty() || name.size() > 96)
            return false;
        for (unsigned char ch : name)
        {
            if (ch < 0x20 || ch > 0x7E)
                return false;
        }
        return true;
    }

    std::string NameByIndex(int index)
    {
        if (index < 0)
            return {};

        auto found = g_nameCache.find(index);
        if (found != g_nameCache.end())
            return found->second;

        // 本赛季 SDK: BlocksBit=18；旧赛季: 15。用可打印性自动定档并缓存。
        static std::atomic<int> g_nameBlockBits{-1};
        int bits = g_nameBlockBits.load();
        if (bits < 0)
            bits = 18;

        std::string name = GetName(GName, static_cast<uint32_t>(index), bits);
        if (!LooksPrintableName(name))
        {
            const int other = (bits == 18) ? 15 : 18;
            std::string alternate =
                GetName(GName, static_cast<uint32_t>(index), other);
            if (LooksPrintableName(alternate))
            {
                if (g_nameBlockBits.exchange(other) != other)
                {
                    EMU_LOGI("FNameBlocksBit 自动定档: %d (index=%d name=\"%s\")",
                             other, index, alternate.c_str());
                }
                name = std::move(alternate);
            }
            else if (!LooksPrintableName(name))
            {
                g_nameBlockBits.store(bits);
                name.clear();
            }
        }
        else if (g_nameBlockBits.load() < 0)
        {
            g_nameBlockBits.store(bits);
        }

        if (g_nameCache.size() >= 8192)
            g_nameCache.clear();
        g_nameCache.emplace(index, name);
        return name;
    }

    void AppendUtf8(std::string &text, uint32_t codePoint)
    {
        if (codePoint <= 0x7F)
        {
            text.push_back(static_cast<char>(codePoint));
        }
        else if (codePoint <= 0x7FF)
        {
            text.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
            text.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
        else if (codePoint <= 0xFFFF)
        {
            text.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
            text.push_back(
                static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
        else
        {
            text.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
            text.push_back(
                static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
            text.push_back(
                static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
    }

    std::string ReadUtf16(uintptr_t address, int count)
    {
        if (!IsPointer(address) || count <= 0 || count > 64)
            return {};

        std::vector<uint16_t> utf16(static_cast<size_t>(count));
        if (!driver->read(
                address,
                utf16.data(),
                utf16.size() * sizeof(uint16_t)))
        {
            return {};
        }

        std::string result;
        result.reserve(static_cast<size_t>(count) * 3);
        for (int i = 0;
             i < count && utf16[static_cast<size_t>(i)] != 0;
             ++i)
        {
            uint32_t codePoint = utf16[static_cast<size_t>(i)];
            if (codePoint >= 0xD800 &&
                codePoint <= 0xDBFF &&
                i + 1 < count)
            {
                uint32_t low = utf16[static_cast<size_t>(i + 1)];
                if (low >= 0xDC00 && low <= 0xDFFF)
                {
                    codePoint =
                        0x10000 +
                        ((codePoint - 0xD800) << 10) +
                        (low - 0xDC00);
                    ++i;
                }
            }
            AppendUtf8(result, codePoint);
        }
        return result;
    }

    std::string ReadFString(uintptr_t address)
    {
        uintptr_t data = driver->read<uintptr_t>(address);
        int count =
            driver->read<int>(address + sizeof(uintptr_t));
        return ReadUtf16(data, count);
    }

    bool GetFrame(FrameContext &frame)
    {
        int frameNumber = ImGui::GetFrameCount();
        if (frameNumber != g_frameNumber)
        {
            g_frameNumber = frameNumber;
            g_frame = FrameContext{};
            g_frameValid = BuildFrame(g_frame);
        }

        if (g_frameValid)
            frame = g_frame;
        return g_frameValid;
    }

    const char *Status()
    {
        return g_runtimeStatus;
    }

    ProjectedPoint Project(
        const Vector3 &world,
        const Projection &projection)
    {
        Vector3 delta(
            world.x - projection.camera.x,
            world.y - projection.camera.y,
            world.z - projection.camera.z);

        float forward =
            delta.x * projection.forward.x +
            delta.y * projection.forward.y +
            delta.z * projection.forward.z;
        float right =
            delta.x * projection.right.x +
            delta.y * projection.right.y +
            delta.z * projection.right.z;
        float up =
            delta.x * projection.up.x +
            delta.y * projection.up.y +
            delta.z * projection.up.z;

        ProjectedPoint result;
        result.depth = forward;
        if (forward >= 1.0f)
        {
            float scale = projection.focal / forward;
            result.screen.x = projection.centerX + right * scale;
            result.screen.y = projection.centerY - up * scale;
        }
        else
        {
            // v22：点在相机后方/贴脸时，绝不能把屏幕坐标落回屏幕中心 ——
            // 老实现返回 center+right，right 量级只有几百，于是所有背对
            // 实体都被堆在屏幕正中，看起来就是「方框全挤在地图中间」。
            // 这里推到屏幕外很远，depth 保持负值，调用方按 depth<1 丢弃。
            result.screen.x = -100000.0f - std::fabs(right);
            result.screen.y = -100000.0f - std::fabs(up);
        }
        return result;
    }

    bool InsideScreen(const ImVec2 &point)
    {
        return point.x >= 0.0f &&
               point.x <= static_cast<float>(abs_ScreenX) &&
               point.y >= 0.0f &&
               point.y <= static_cast<float>(abs_ScreenY);
    }

    bool GetBigMapInfo(
        const FrameContext &frame,
        BigMapInfo &info)
    {
        int frameNumber = ImGui::GetFrameCount();
        if (frameNumber != g_bigMapFrameNumber)
        {
            g_bigMapFrameNumber = frameNumber;
            g_bigMapValid = false;
            g_bigMapInfo = BigMapInfo{};

            bool bigMapController = false;
            uintptr_t view =
                FindBigMapView(frame.controller, bigMapController);
            uintptr_t opened =
                bigMapController
                    ? Offset::DFMapBaseHUDView::BigMapOpenDF
                    : Offset::DFMapBaseHUDView::BigMapOpen;
            uintptr_t viewport =
                bigMapController
                    ? Offset::DFMapBaseHUDView::BigMapViewportDF
                    : Offset::DFMapBaseHUDView::BigMapViewport;
            if (view &&
                (driver->read<uint8_t>(view + opened) & 1) != 0 &&
                driver->read(
                    view + viewport,
                    &g_bigMapInfo,
                    sizeof(g_bigMapInfo)) &&
                !(g_bigMapInfo.width <= 0.0f) &&
                !(g_bigMapInfo.height <= 0.0f))
            {
                g_bigMapValid = true;
            }
        }

        if (g_bigMapValid)
            info = g_bigMapInfo;
        return g_bigMapValid;
    }

    ImVec2 ProjectBigMap(
        const Vector3 &world,
        const BigMapInfo &info)
    {
        float mapX = 0.0f;
        float mapY = 0.0f;
        if (info.worldOffsetX == 400062)
        {
            float transformedX =
                332280.53125f - info.originX;
            float transformedY =
                static_cast<float>(info.worldOffsetY) *
                    0.8889654278755188f -
                info.originY;
            mapX = transformedX - world.y;
            mapY = world.x + transformedY;
        }
        else if (info.worldOffsetX == 330062)
        {
            mapX =
                332289.90625f -
                world.y -
                info.originX;
            mapY =
                world.x +
                static_cast<float>(info.worldOffsetY) *
                    0.9980499744415283f -
                info.originY;
        }
        else
        {
            mapX =
                world.x +
                static_cast<float>(info.worldOffsetX) -
                info.originX;
            mapY =
                world.y +
                static_cast<float>(info.worldOffsetY) -
                info.originY;
        }

        return ImVec2(
            mapX / info.width *
                static_cast<float>(abs_ScreenX),
            mapY / info.height *
                static_cast<float>(abs_ScreenY));
    }

    bool InsideBigMap(const ImVec2 &point)
    {
        return !(point.x < 0.0f ||
                 point.x > static_cast<float>(abs_ScreenX) ||
                 point.y < 0.0f ||
                 point.y > static_cast<float>(abs_ScreenY));
    }

    void DrawOutlinedText(
        ImDrawList *draw,
        const ImVec2 &position,
        const std::string &text,
        ImU32 color,
        float fontSize)
    {
        if (!draw || text.empty())
            return;

        ImU32 outline = color & 0xFF000000u;
        for (int y = -1; y <= 1; ++y)
        {
            for (int x = -1; x <= 1; ++x)
            {
                if (x == 0 && y == 0)
                    continue;
                AddSizedText(
                    draw,
                    ImVec2(
                        position.x + static_cast<float>(x),
                        position.y + static_cast<float>(y)),
                    outline,
                    text.c_str(),
                    fontSize);
            }
        }
        AddSizedText(
            draw,
            position,
            color,
            text.c_str(),
            fontSize);
    }

    void DrawCenteredText(
        ImDrawList *draw,
        const ImVec2 &anchor,
        const std::string &text,
        ImU32 color,
        float fontSize)
    {
        if (text.empty())
            return;

        ImVec2 size =
            MeasureText(text.c_str(), fontSize);
        ImVec2 position;
        if (fontSize > 0.0f)
        {
            int width =
                static_cast<int>(std::ceil(size.x));
            position = ImVec2(
                static_cast<float>(
                    static_cast<int>(anchor.x) -
                    width / 2),
                static_cast<float>(
                    static_cast<int>(anchor.y)));
        }
        else
        {
            position = ImVec2(
                anchor.x - size.x * 0.5f,
                anchor.y);
        }
        DrawOutlinedText(
            draw,
            position,
            text,
            color,
            fontSize);
    }

    const std::vector<ActorRecord> &GetActors(uintptr_t world)
    {
        const auto now = std::chrono::steady_clock::now();
        if (g_actorCache.world != world ||
            g_actorCache.namePool != GName ||
            g_actorCache.pid != game_pid ||
            now >= g_actorCache.nextRefresh)
        {
            if (g_actorCache.namePool != GName ||
                g_actorCache.pid != game_pid)
            {
                g_nameCache.clear();
            }
            RefreshActors(world);
        }
        return g_actorCache.actors;
    }

    uintptr_t RecoverWorldViaObjects(char *detail, size_t detailSize)
    {
        if (game_pid <= 0 || libUE4 == 0 || Offset::Module::GUObject == 0)
        {
            if (detail != nullptr && detailSize > 0)
                std::snprintf(detail, detailSize, "world-recover 未就绪");
            return 0;
        }
        return qingqingliyuan::FindWorldViaActorOuter(
            game_pid, libUE4, libUE4 + 0x40000000ULL, Offset::Module::GUObject,
            IsPlayerLikeObject, nullptr, detail, detailSize);
    }

    void Reset()
    {
        g_frameNumber = -1;
        g_frameValid = false;
        g_frame = FrameContext{};
        g_bigMapFrameNumber = -1;
        g_bigMapValid = false;
        g_bigMapInfo = BigMapInfo{};
        g_actorCache = ActorCache{};
        g_nameCache.clear();
        SetRuntimeStatus("已重置");
    }
}
