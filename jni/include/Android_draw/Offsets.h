#pragma once
#include <cstdint>
#include <cstring>
namespace Offset {
    namespace Module {
        // 2026-12-12 本赛季 SDK（com.tencent.tmgp.dfm）整表替换。
        // SDK Logs.txt: "Couldn't find refrence to GWorld/GEngine" —— 本赛季
        // GWorld/GEngine 无静态偏移，运行时用 GObjects 枚举或全局槽扫描定位。
        inline uintptr_t GWorld = 0x0;              // 未知，运行时定位
        inline uintptr_t GName = 0x200f7d00;        // FNamePool
        inline uintptr_t GUObject = 0x2011eb58;     // FUObjectArray
        inline uintptr_t ObjObjects = 0x2011eb68;   // FUObjectArray + 0x10
        inline uintptr_t NativeAndroidApp = 0x1f627b80;
        inline uintptr_t GEngine = 0x0;             // 未知
    }
/*
全局地址（本赛季 SDK）:
全局名称表 GNames: ModuleBase + 0x200f7d00
全局对象数组 UObjectArray: ModuleBase + 0x2011eb58
对象数组内容 FUObjectArray::ObjObjects: ModuleBase + 0x2011eb68
全局世界对象 UWorld: 无静态偏移（GObjects 枚举 / 槽扫描）
全局引擎对象 Engine: 无静态偏移
*/
    namespace CurrentSeason {
        constexpr uintptr_t PhysX = 0x202F7400;
        constexpr uintptr_t PureActorArray = 0x388;
        constexpr uintptr_t PureActorCount = 0x390;
        constexpr uintptr_t PureActorStride = 0x3F8;
        constexpr uintptr_t Pawn = 0x3F0;
        constexpr uintptr_t CameraLocation = 0x37C0;
        constexpr uintptr_t CameraRotation = 0x37D0;
        constexpr uintptr_t CameraYaw = 0x37B0;
        constexpr uintptr_t CameraFov = 0x37DC;
        constexpr uintptr_t Action = 0x1B48;
        constexpr uintptr_t LootFilter = 0xE64;
        constexpr uintptr_t AimState = 0x1020;
        constexpr uintptr_t AimStateOffset = 0x372;
        constexpr uintptr_t Downed = 0xE5C;
        constexpr uintptr_t Filter = 0xE64;
        constexpr uintptr_t RoleId = 0x3DF0;
        constexpr uintptr_t HeadDurability = 0x74;
        constexpr uintptr_t ArmorDurability = 0x9C;
    }

    namespace World {
        constexpr uintptr_t ULevel = 0xF8;                  // UWorld::PersistentLevel
        constexpr uintptr_t GameState = 0x140;              // UWorld::GameState
        constexpr uintptr_t Levels = 0x158;                 // UWorld::Levels TArray<ULevel*> AllocatorInstance
        constexpr uintptr_t LevelsCount = 0x158;            // UWorld::Levels.ArrayNu
        constexpr uintptr_t LevelCollections = 0x168;       // UWorld::LevelCollections AllocatorInstance
        constexpr uintptr_t LevelCollectionsCount = 0x168;  // UWorld::LevelCollections.ArrayNum
        constexpr uintptr_t ActiveLevelCollectionIndex = 0x178; // FActorIterator 使用的当前 LevelCollection
        constexpr uintptr_t GameInstance = 0x190;           // UWorld::OwningGameInstance
        constexpr uintptr_t NetDriver = 0x30;               // UWorld::NetDriver
    }

    namespace NetDriver {
        constexpr uintptr_t ServerConnection = 0x98;        // UNetDriver::ServerConnection
        constexpr uintptr_t ClientConnections = 0xA0;       // UNetDriver::ClientConnections TArray<UNetConnection*>
        constexpr uintptr_t ClientConnectionsCount = 0x98;  // ClientConnections.ArrayNum
    }

    namespace NetConnection {
        constexpr uintptr_t OpenChannels = 0x70;            // UNetConnection::OpenChannels TArray<UChannel*>
        constexpr uintptr_t OpenChannelsCount = 0x78;       // OpenChannels.ArrayNum
    }

    namespace ActorChannel {
        constexpr uintptr_t Actor = 0x70;                   // UActorChannel::Actor (AActor*)
    }

    namespace GameState {
        inline uintptr_t InteractSystemComponent = 0x848; // ADFMGameState::InteractSystemComponent
        inline uintptr_t MapConfig = 0x6E8;               // ADFMGameState::MapConfig (+0x10 = uint32 mapId)
    }

    namespace InteractSystem {
        inline uintptr_t CachedFilterPickups = 0x7F8;     // UInteractSystem::CachedFilterPickups
        inline uintptr_t CachedFilterDeadBodies = 0x7E8;  // UInteractSystem::CachedFilterDeadBodies
    }

    namespace InteractorExitTrigger {
        constexpr uintptr_t CurScreenType = 0x11A8;          // AInteractor_ExitTrigger::CurScreenType
        constexpr uintptr_t CountDownState = 0x1208;         // AInteractor_ExitTrigger::CountDownState
    }

    namespace CameraCachePrivate {
        inline uintptr_t Offset = 0x2D60;                // APlayerCameraManager::CameraCachePrivate
        constexpr uintptr_t POV = 0x10;                     // FCameraCacheEntry::POV
        constexpr uintptr_t Location = 0x0;                // FMinimalViewInfo::Location
        constexpr uintptr_t Rotation = 0x10;                // FMinimalViewInfo::Rotation
        constexpr uintptr_t FOV = 0x1C;                     // FMinimalViewInfo::FOV
        constexpr uintptr_t PCOwner = 0x370;                // APlayerCameraManager::PCOwner (Class.cpp:6332)
        constexpr uintptr_t GetCamRotVtIdx = 0x788;         // GetCameraRotation_Implementation vtable byte offset
    }

    namespace Level {
        // 本赛季 SDK：ULevel 已改为 UE5 结构，Actors 搬进 ULevelActorContainer。
        //   ULevel::ActorCluster      = 0xC8  (ULevelActorContainer*)
        //   ULevelActorContainer::Actors TArray = +0x28(Data) / +0x30(Count)
        constexpr uintptr_t ActorCluster = 0xC8;
        constexpr uintptr_t ActorClusterActors = 0x28;
        constexpr uintptr_t ActorClusterActorsCount = 0x30;
        constexpr uintptr_t ActorArray1 = 0x1F0;            // 内部Actor列表
        constexpr uintptr_t ActorCount = 0xA0;              // ULevel::Actors.Num
        constexpr uintptr_t ActorArray = 0x98;              // ULevel::Actors.Data
        constexpr uintptr_t ActorCountFallback = 0x1F8;     // 另一套内部列表数量
        constexpr uintptr_t ActorArrayFallback = 0x1F0;     // 另一套内部列表入口
        constexpr uintptr_t OwningWorld = 0xA8;             // ULevel::OwningWorld (Class.cpp:10980)
        constexpr uintptr_t bIsVisible = 0x1E4;             // ULevel::bIsVisible bit 0x20 (Class.cpp:10999)
        constexpr uintptr_t WorldSettings = 0x240;          // ULevel::WorldSettings
        constexpr uintptr_t CachedLevelCollection = 0x248;  // FActorIterator_next 读取的 LevelCollection 指针
    }

    namespace GameInstance {
        constexpr uintptr_t LocalPlayerPtr = 0x38;          // UGameInstance::LocalPlayers (TArray AllocatorInstance)
        constexpr uintptr_t LocalPlayerPtr2 = 0x0;          // ULocalPlayer*[0]
    }

    namespace LocalPlayer {
        constexpr uintptr_t PlayerController = 0x30;        // UPlayer::PlayerController
    }

    namespace PlayerController {
        constexpr uintptr_t CameraMgr = 0x408;              // APlayerController::PlayerCameraManager
        constexpr uintptr_t Pawn = 0x3F0;                   // APlayerController::AcknowledgedPawn (SDK 2026-12 确认；0x3A0 旧值仅作候选)
        constexpr uintptr_t MyHUD = 0x400;                  // APlayerController::MyHUD
        constexpr uintptr_t NetConnection = 0x568;          // APlayerController::NetConnection
        // 注: BigMapViewport 属于 UDFMapBaseHUDView, 不在 PlayerController 上,
        //     见 Offset::DFMapBaseHUDView::BigMapViewport。
    }

    namespace HUD {
        // 大地图 View 获取链路 (unpacked.so sub_3CD19C 逆向):
        // APlayerController::MyHUD(0x400)
        //   -> ADFMHUDBase::NewHudManager(0x4A8)
        //   -> UDFMNewHUDManager::HudEntity(0xE0)
        //   -> UHudEntity::HudControllerMap(0x28) / Count(0x30)
        //   -> 遍历 entry: controller = *(elements + 0x8 + 0x18 * i)
        //   -> controller + {0x38, 0x88, 0x220, 0x238} 逐槽取 HudView
        //   -> View / View->Class 的 FName 命中大地图名单即选中
        inline uintptr_t NewHudManager = 0x4A8;             // ADFMHUDBase::NewHudManager
        inline uintptr_t HudEntity = 0xE0;                  // UHudManager::HudEntity
        constexpr uintptr_t HudControllerMap = 0x28;        // UHudEntity::HudControllerMap
        constexpr uintptr_t HudControllerMapValue = 0x8;    // TMap entry value(UHudController*)
        constexpr uintptr_t HudControllerMapStride = 0x18;  // TMap entry stride(当前 TMap 布局)
        // unpacked.so 0x5C89F8 表 (stride 0x10, 附带名称):
        //   0x38 "HudView" / 0x88 "View" / 0x220 "DFMapHUDView" / 0x238 "MapHUDView"
        constexpr uintptr_t HudControllerViewOffsets[4] = {0x38, 0x88, 0x220, 0x238};
        constexpr uintptr_t MapControllerUVSwapAndReserve = 0xD8; // UDFMapBaseHUDController::UVSwapAndReserve
        constexpr uintptr_t MapControllerWorldCenter = 0xE4;      // UDFMapBaseHUDController::WorldCenter
        constexpr uintptr_t MapControllerWorldExtent = 0xF0;      // UDFMapBaseHUDController::WorldExtent
    }

    namespace Widget {
        constexpr uintptr_t Visibility = 0x11E;              // UWidget::Visibility
    }

    namespace BaseUIView {
        constexpr uintptr_t ViewName = 0x328;                // UBaseUIView::ViewName
        constexpr uintptr_t DynamicRoot = 0x340;             // UBaseUIView::DynamicRoot
        constexpr uintptr_t bInFadeIn = 0x3D0;               // UBaseUIView::bInFadeIn
        constexpr uintptr_t bInFadeOut = 0x3D1;              // UBaseUIView::bInFadeOut
    }

    namespace BaseHudView {
        constexpr uintptr_t bInFadeOut = 0x369;              // UBaseHudView::bInFadeOut
    }

    namespace DFMapBaseHUDView {
        // SDK 反射: UDFMapBaseHUDView 明确字段从 Class.cpp 读取。
        // IDA 确认: 0x430/0x440/0x558/0x560/0x868/0x870 位于 SDK Pad 内，
        //          由 UDFMapBaseHUDView 坐标互转函数和 UDFBigMapHUDView_SOL Tick 写入确认。
        // 新版国服 (SDK com.tencent.tmgp.dfm + IDA libUE 双确认, 2026-06):
        //   UDFMapBaseHUDView 整体 +0x28 位移。
        // —— SDK 命名字段 (确定) ——
        constexpr uintptr_t WorldCenter = 0x50C;             // SDK: WorldCenter (旧 0x4E4, +0x28)
        constexpr uintptr_t WorldExtent = 0x518;             // SDK: WorldExtent (旧 0x4F0, +0x28)
        constexpr uintptr_t MapSize = 0x590;                 // SDK: MapSize (旧 0x568, +0x28)
        constexpr uintptr_t CurrentScale = 0x598;            // SDK: CurrentScale (旧 0x570, +0x28)
        constexpr uintptr_t CurrentMapUVPos = 0x59C;         // SDK: CurrentMapUVPos (旧 0x574, +0x28)
        // —— Pad 内字段 (IDA 2026-07 逆向确认, 旧值均 +0x28) ——
        constexpr uintptr_t MapOriginOffset = 0x458;        // IDA确认: 旧0x430+0x28, STR pattern at CD673C8
        constexpr uintptr_t MapRotationAngle = 0x468;       // IDA确认: 旧0x440+0x28, STR pattern at CD673D4
        constexpr uintptr_t MapAspectScale = 0x478;         // IDA确认: 旧0x450+0x28, ADD/STR at CD653A8
        constexpr uintptr_t MapTransformScale = 0x580;      // IDA确认: 旧0x558+0x28, LDR squared at CD5B010
        constexpr uintptr_t MapTransformSwap = 0x588;       // IDA确认: 旧0x560+0x28, LDR S2 at CD5E438
        constexpr uintptr_t VisibleWorldMin = 0x890;        // 旧0x868+0x28
        constexpr uintptr_t VisibleWorldSize = 0x898;       // 旧0x870+0x28
        // —— 大地图视口参数 (24 字节) ——
        // 布局 (unpacked.so 0x35320C-0x353B30 反汇编确认):
        //   +0x00 float originX   +0x04 float originY
        //   +0x08 float width     +0x0C float height   (两者 <= 0 视为无效)
        //   +0x10 int32 worldOffsetX (== 400062 / 330062 时走特殊地图变换)
        //   +0x14 int32 worldOffsetY (scvtf 转 float 后参与运算)
        // 从 FindBigMapView() 拿到的 View 上读, 不是 PlayerController。
        // unpacked.so sub_3D0384: off = isBigMapController ? 2232 : 2104, 读 (view + off - 32)。
        inline uintptr_t BigMapViewport = 0x818;             // 2104 - 32
        inline uintptr_t BigMapViewportDF = 0x898;           // 2232 - 32 (DFMapHUDController / DFBigMap)
        // —— 大地图是否已打开 (1 字节, bit0) ——
        // unpacked.so sub_3D0284: off = isBigMapController ? 2484 : 2356, 读 1 字节 & 1。
        // 为 0 表示玩家当前没有打开大地图, 此时视口里是上一次的旧数据。
        inline uintptr_t BigMapOpen = 0x934;                 // 2356 (= BigMapViewport   + 0x11C)
        inline uintptr_t BigMapOpenDF = 0x9B4;               // 2484 (= BigMapViewportDF + 0x11C)
    }

    namespace DFBigMapHUDViewSOL {
        constexpr uintptr_t ViewPortSize = 0x1028;           // IDA UpdateAspectRatio 确认 (旧 0xF98)
        constexpr uintptr_t MapSizeInViewport = 0x1030;      // IDA UpdateAspectRatio 确认 (旧 0xFA0)
        constexpr uintptr_t ViewPortSizeAlt = 0xEB8;         // 兜底 (其他变体类)
        constexpr uintptr_t MapSizeInViewportAlt = 0xEC0;    // 兜底
    }

    namespace MapInfo {
        constexpr uintptr_t ThisMapInfoComponent = 0x428;   // UDFMapBaseHUDView::ThisMapInfoComponent
        constexpr uintptr_t MapItemViewControllerArr = 0x118;
        constexpr uintptr_t MapIconData = 0x88;             // UMapIconViewController::MapIconData
        constexpr uintptr_t MapIconType = 0x8;              // FDFMMapIconData::MapIconType
        constexpr uintptr_t MapIconLocation = 0xC;          // FDFMMapIconData::IconLocation
        constexpr uintptr_t MapIconActor = 0x28;            // FDFMMapIconData::Actor
        constexpr uintptr_t EvacRefActor = 0x348;           // UDFMEvacRefMapIconViewController::EvacRefActor
    }

    // v24: AActor::ReplicatedMovement（FRepMovement，Size 0x38）
    // 远端玩家（真人）的权威坐标在这里，不在 ComponentToWorld —— 后者只对
    // 本地模拟的 actor（自己/人机）成立。逆向确认：
    //   OnRep_ReplicatedMovement @ 0x1043f744
    //   0x1043f71c: add x0, x0, #0x9c ; ret     <- 访问器直接返回 actor+0x9C
    //   0x1043f7d4: ldr w9,[x0,#8] / str w9,[x8,#0x114]
    //   0x1043f7dc: add x11,x8,#0x10c  <- LinearVelocity(0xC) @ +0x0C, Location @ +0x18
    // 布局（SDK_Structs.hpp FRepMovement）：
    //   +0x00 LinearVelocity(FVector 0xC)
    //   +0x0C AngularVelocity(FVector 0xC)
    //   +0x18 Location(FEncVector 0x10)  <- X/Y/Z + EncHandler(+0xC)
    //   +0x28 Rotation(FRotator 0xC)
    //   +0x34 bSimulatedPhysicSleep / bRepPhysics / 量化枚举
    namespace RepMovement {
        constexpr uintptr_t Offset = 0x9C;                  // AActor::ReplicatedMovement
        constexpr uintptr_t LinearVelocity = 0x00;          // FVector
        constexpr uintptr_t AngularVelocity = 0x0C;         // FVector
        constexpr uintptr_t Location = 0x18;                // FEncVector
        constexpr uintptr_t LocationHandler = 0x24;         // FEncHandler (Location + 0xC)
        constexpr uintptr_t Rotation = 0x28;                // FRotator
        constexpr uintptr_t Flags = 0x34;                   // bRepPhysics bit1 等
        // 常用绝对偏移，省一次加法
        constexpr uintptr_t LocationAbs = 0xB4;             // 0x9C + 0x18
        constexpr uintptr_t LocationHandlerAbs = 0xC0;      // 0x9C + 0x24
    }

    namespace Connection {
        constexpr uintptr_t LocalPlayerState = 0x390;       // APawn::PlayerState (Class.cpp:1767)
        inline uintptr_t FireComponent = 0x1020;            // Pawn -> Blackboard
        inline uintptr_t FireState = 0x63C;                // GPBlackboardComponent::bIsFiring
        inline uintptr_t FireButton = 0x657;               // GPBlackboardComponent::bPressFireButton
        constexpr uintptr_t RootComponent = 0x180;          // AActor::RootComponent (Class.cpp:804)
    }

    namespace Scope {
        inline uintptr_t Blackboard = 0x1020;              // Pawn -> Blackboard 指针
        inline uintptr_t bIsZooming = 0x63B;                // GPBlackboardComponent::bIsZooming
    }

    namespace Camera {
        constexpr uintptr_t Position = 0x10;               // FTransform::Translation
        constexpr uintptr_t Position2 = 0x10;              // FTransform::Translation (USceneComponent::ComponentToWorld+0x10)
        constexpr uintptr_t CameraCache = 0x03E0;
    }

    namespace Controller {
        constexpr uintptr_t ControlRotation = 0x3D8;        // AController::ControlRotation (Class.cpp:1923)
        constexpr uintptr_t RotationYaw = 0x3DC;            // ControlRotation.Yaw (+0x4)
    }

    namespace Actor {
        constexpr uintptr_t ActorFlags = 0x0090;            // AActor bitflags (bit0=bHidden)
        constexpr uintptr_t ClassPrivate = 0x8;             // UObject::ClassPrivate (UClass*) — DFM 非标准布局
        constexpr uintptr_t RootComponent = 0x180;          // AActor::RootComponent (Class.cpp:804)
        constexpr uintptr_t ActorType = 0x47C;              // ACHARACTER::CrouchedEyeHeight (复用为类型判别 Class.cpp:1827)
        constexpr uintptr_t ActorID = 0x1C;                 // UObject::NamePrivate.ComparisonIndex
        inline uintptr_t BotValue = 0xE5C;               // 用户指定人机字段；读取类型/掩码需单独确认
        inline uintptr_t BotIsDead = 0xE35;              // AGPCharacterBase::LastIsDead
        inline uintptr_t BotDataPtr = 0x3C70;               // ADFMCharacter::CharacterTags (Class.cpp:122987)
        inline uintptr_t BotNameData = 0x3DF0;              // unpacked.so sub_3D5E64 人机名称链起点
        constexpr uintptr_t BattleClassType = 0xF8;         // BattleClassComp 子字段(兵种类型)
        constexpr uintptr_t PlayerState = 0x390;            // APawn::PlayerState (Class.cpp:1767)
        constexpr uintptr_t Mesh = 0x3D0;                   // ACharacter::Mesh (Class.cpp:1812)
        inline uintptr_t WeaponPtr = 0x1788;                // AGPCharacterBase::CacheCurWeapon (Class.cpp:72381)
        inline uintptr_t ArmorList = 0x24E0;                // ADFMCharacter::CharacterEquipComponentCache (Class.cpp:122056)
        inline uintptr_t HealthMgrComponent = 0x10B8;       // AGPCharacterBase::HealthComp (CN Class.cpp:72228)
        inline uintptr_t TeamMgrComponent = 0x10C0;         // AGPCharacterBase::TeamComp (CN Class.cpp:72229)
        inline uintptr_t PcPassword = 0x1054;               // 互动密码字段(电脑)
        inline uintptr_t DoorPassword = 0x10B0;             // 互动密码字段(门)
        constexpr uintptr_t WeightBase = 0x200;
        constexpr uintptr_t CharacterMovement = 0x3D8;    // ACharacter::CharacterMovement (UCharacterMovementComponent*)
        constexpr uintptr_t ReplicatedMovementX = 0x9C;  // AActor::ReplicatedMovement.X
        constexpr uintptr_t ReplicatedMovementY = 0x9C;  // AActor::ReplicatedMovement.Y
        constexpr uintptr_t ReplicatedMovementZ = 0x9C;  // AActor::ReplicatedMovement.Z
        inline uintptr_t ViewPitch = 0x1CD0;
        inline uintptr_t ViewYaw = 0x1CD4;
    }

    namespace Movement {
        constexpr uintptr_t VelocityX = 0x010C;             // UCharacterMovementComponent::Velocity.X
        constexpr uintptr_t VelocityY = 0x0110;
        constexpr uintptr_t VelocityZ = 0x0114;
    }

    namespace Weight {
        // LinYuKernel 体重(负重)链 (sub_34F030 逆向, 2026-06):
        //   Actor+WeightBase(0x200) -> [+0] -> +Mid -> [+0] -> float @Value(0x148)
        //   共 5 次解引用; Mid 取自 LinYuKernel v358 分支 (读取方案0=0x140, 方案!=0=0x138)
        constexpr uintptr_t Mid   = 0x140;   // 读不到就改 0x138
        constexpr uintptr_t Value = 0x148;
    }

    namespace OpenBox {
        inline uintptr_t BoxId = 0x2488;                 // AInventoryPickup_OpenBox::boxId
        inline uintptr_t BoxLevel = 0x248C;              // AInventoryPickup_OpenBox::boxLevel
        inline uintptr_t bIsOpened = 0x2492;             // AInventoryPickup_OpenBox::bIsOpened
    }

    namespace InteractorBase {
        inline uintptr_t Category = 0xE64;
        inline uintptr_t CurQuality = 0x894;             // AInteractorBase::CurQuality
    }

    namespace PickupBase {
        constexpr uintptr_t PickupTypeFlags = 0x3E8;        // LinYu: == 0x1000101 → InventoryPickup
        inline uintptr_t InventoryType = 0xFF8;          // APickupBase::InventoryType
        inline uintptr_t StackCount = 0x1000;             // APickupBase::StackCount
    }

    namespace InventoryBase {
        constexpr uintptr_t ItemInfo = 0x378;               // AGPInventoryBase::ItemInfo
        inline uintptr_t InventoryId = 0xB68;            // AGPInventoryBase::InventoryId
    }

    namespace InventoryItemInfo {
        constexpr uintptr_t ItemID = 0x10;                  // FInventoryItemInfo::ItemID
        constexpr uintptr_t ItemCount = 0x38;               // FInventoryItemInfo::ItemCount
        inline uintptr_t Coins = 0x6D0;                  // FInventoryItemInfo::Coins
    }

    namespace InventoryPickup {
        inline uintptr_t ItemPtr = 0x11A8;               // AInventoryPickup SDK 漏标子指针
        inline uintptr_t PickupItemInfo = 0x1240;        // AInventoryPickup::PickupItemInfo
        inline uintptr_t ItemIDCategory = 0x11F8;        // PickupItemInfo + FItemID::Category
        inline uintptr_t ItemIDSequence = 0x11FC;        // PickupItemInfo + FItemID::Sequence
        inline uintptr_t ItemState = 0x1CA0;             // AInventoryPickup::ItemState
        inline uintptr_t bIsPickupContainer = 0x1DB8;    // AInventoryPickup::bIsPickupContainer
        inline uintptr_t bIsSingleItem = 0x1DB9;         // AInventoryPickup::bIsSingleItem
    }

    namespace Item {
        constexpr uintptr_t ItemLevel = 0x68;               // ItemPtr物品等级
        constexpr uintptr_t ItemValue = 0xD8;               // ItemPtr物品价值
        // 显示名多跳链: itemPtr +Hop0 → +Hop1 → +Hop2 → +Tail → FName.
        inline uintptr_t DisplayNameHop0 = 0x18;
        inline uintptr_t DisplayNameHop1 = 0x18;
        inline uintptr_t DisplayNameHop2 = 0x28;
        inline uintptr_t DisplayNameTail = 0x10;
    }

    namespace FUObjectArray {
        constexpr uintptr_t ObjObjects = 0x10;
    }

    namespace TUObjectArray {
        constexpr uintptr_t NumElements = 0x4;
        constexpr uintptr_t Objects = 0x10;
        constexpr int32_t NumElementsPerChunk = 0x10000;
    }

    namespace FUObjectItem {
        constexpr uintptr_t Object = 0x0;
        constexpr uintptr_t Size = 0x18;
        constexpr uintptr_t FlagsByte = 0x0B;
    }

    namespace UStruct {
        constexpr uintptr_t SuperStruct = 0x40;
    }

    namespace DFMCharacter {
        inline uintptr_t InteractorComponent = 0x2948;   // ADFMCharacter::InteractorComponent
    }

    namespace InteractorComponent {
        inline uintptr_t OwnerPawn = 0x570;              // UDFMInteractorComponentBase::OwnerPawn
        inline uintptr_t AllConsiderableSingleInteractors = 0x5A0;
        inline uintptr_t MostPotentialAllInteractors = 0x5B0;
        inline uintptr_t AllPotentialInteractors = 0x930;
        inline uintptr_t GridInteractorArr = 0xA10;      // UDFMInteractorComponentBase::GridInteractorArr
        inline uintptr_t ClientOverlapInteractorArr = 0xA48;
    }

    namespace InteractorCodedLock {
        inline uintptr_t Door = 0x10E0;                  // AInteractor_CodedLock::Door (AInteractor_DoorBase*) — 去重 key
        inline uintptr_t bUseLongPassWord = 0x10ED;      // AInteractor_CodedLock::bUseLongPassWord (bit0)
        inline uintptr_t PwdDigitsNum = 0x10F0;          // AInteractor_CodedLock::PwdDigitsNum (int32)
        inline uintptr_t Pwd = 0x1120;                   // AInteractor_CodedLock::Pwd (TArray<int32>) {Data*,Count,Max}
        inline uintptr_t PasswordCount = 0x10D8;
        inline uintptr_t PwdStrData = 0x1138;            // AInteractor_CodedLock::PwdStr.Data (TCHAR*)
        inline uintptr_t LongPwdDigitsNum = 0x1170;      // AInteractor_CodedLock::LongPwdDigitsNum (int32)
        inline uintptr_t LongPwdReplicated = 0x11A8;     // AInteractor_CodedLock::LongPwdReplicated (TArray<uint8>) {Data*,Count,Max}
        inline uintptr_t PassWordCorrectType = 0x1380;   // AInteractor_CodedLock::PassWordCorrectType (int32) — !=0 表示已开
    }

    namespace InteractorHackPC {
        inline uintptr_t BoxId = 0x10C8;                 // AInteractor_HackPC::boxId (uint32) — 去重 key
        inline uintptr_t MorseCodeSuccess = 0x0;      // FMorseCodeSuccessInfo::bSuccess 所在字节 (bit0)
        inline uintptr_t PasswordMode = 0x1100;
        inline uintptr_t AlternateSuccess = 0x1268;
        inline uintptr_t PasswordData = 0x1280;
    }

    namespace InteractorContainer {
        inline uintptr_t BoxId = 0x1070;                 // AInteractor_SingleItemContainer/AInteractor_HackPC::boxId
        inline uintptr_t SpecialOpened = 0x1090;          // 特殊容器已开启标志
        inline uintptr_t CachedPickups = 0x1128;         // AInteractor_SingleItemContainer::CachedPickups
        inline uintptr_t CachedOpenBox = 0x1180;         // AInteractor_SingleItemContainer::CachedOpenBox
        inline uintptr_t TestItemID = 0x11A8;            // AInteractor_SingleItemContainer::TestItemID
        inline uintptr_t CachedLotteryComp = 0x14B8;     // AInteractor_SingleItemContainer::CachedLotteryComp
        inline uintptr_t CachedReplaceComp = 0x1468;     // AInteractor_SingleItemContainer::CachedReplaceComp
        inline uintptr_t DropItemsForReplace = 0x14C0;   // AInteractor_SingleItemContainer::DropItems_ForReplace
    }

    namespace PointDropItem {
        constexpr uintptr_t ItemID = 0x0;                   // FPointDropItem::ItemID
        constexpr uintptr_t Price = 0x30;                   // FPointDropItem::Price
        constexpr uintptr_t SellPrice = 0x34;               // FPointDropItem::SellPrice
        constexpr uintptr_t Size = 0x98;                    // sizeof(FPointDropItem)
    }

    namespace InteractorContainerLottery {
        constexpr uintptr_t NextItemID = 0x1D8;             // UInteractorContainerLotteryComponent::NextItemID
    }

    namespace ReplaceCompPickupInfo {
        constexpr uintptr_t ItemID = 0x18;                  // FReplaceCompPickupInfo::ItemID
        constexpr uintptr_t InventoryPickup = 0x20;         // FReplaceCompPickupInfo::InventoryPickup
        constexpr uintptr_t DecidedGeneratedItemId = 0x58;  // FReplaceCompPickupInfo::DecidedGeneratedItemId
    }

    namespace InteractorContainerReplace {
        constexpr uintptr_t GeneratingItemPickupInfo = 0x348; // UInteractorContainerReplaceComponent::GeneratingItemPickupInfo
    }

    namespace ContainerSpawnPoint {
        constexpr uintptr_t BoxId = 0x388;                  // AContainerSpawnPoint::boxId
        constexpr uintptr_t InteractorClass = 0x418;        // AContainerSpawnPoint::InteractorClass
    }

    namespace Class {
        constexpr uintptr_t NamePrivate = 0x1C;             // UClass 继承 UObject 的 NamePrivate.ComparisonIndex (class 级稳定)
    }

    namespace UObject {
        constexpr uintptr_t ClassPrivate = 0x08;
        constexpr uintptr_t OuterPrivate = 0x10;
        constexpr uintptr_t ObjectFlags = 0x18;
        constexpr uintptr_t NamePrivate = 0x1C;
        constexpr uintptr_t InternalIndex = 0x24;
    }

    namespace Component {
        constexpr uintptr_t Position = 0x168;               // USceneComponent::RelativeLocation (Class.cpp:1216)
        constexpr uintptr_t RelativeRotation = 0x178;       // USceneComponent::RelativeRotation
        constexpr uintptr_t RelativeScale3D = 0x184;        // USceneComponent::RelativeScale3D
        constexpr uintptr_t Position2 = 0x220;              // ComponentToWorld.Translation (USceneComponent+0x210+0x10)
        constexpr uintptr_t Position3 = 0x180;              // ComponentToWorld.Translation (USceneComponent+0x210+0x10)
        constexpr uintptr_t Transform = 0x210;              // USceneComponent::ComponentToWorld (FTransform)
    }

    namespace HealthComponent {
        inline uintptr_t HealthBase = 0x280;                // UGPHealthDataComponent::HealthBase
        constexpr uintptr_t CurrentHealth = 0x38;           // FHealthBase::CurrentHealth
        constexpr uintptr_t MaxHealth = 0x54;               // FHealthBase::MaxHealth
        constexpr uintptr_t DeadState = 0x134;              // FHealthBase::DeathState
    }

    namespace TeamComponent {
        constexpr uintptr_t FactionID = 0x108;              // UGPTeamComponent::FactionID
        constexpr uintptr_t TeamID = 0x108;                 // UGPTeamComponent::TeamID
    }

    namespace PlayerState {
        constexpr uintptr_t DeathState = 0x4AC;             // AGPPlayerState::bDead 位字段
        constexpr uintptr_t NamePtr = 0x470;                // APlayerState::PlayerNamePrivate (FString)
        constexpr uintptr_t Uin = 0x490;                    // ABasePlayerState::Uin (uint64)
        constexpr uintptr_t MemberInfoList = 0x4E0;         // AGPPlayerState::MemberInfoList (TArray<FTeamMemberInfo>)
        inline uintptr_t TeamID = 0x658;                    // AGPPlayerState::TeamID (int32)
        inline uintptr_t Camp = 0x65C;                      // AGPPlayerState::Camp (int32)
        inline uintptr_t ForcesType = 0x660;                // AGPPlayerState::ForcesType (EBattleFieldForcesType)
        inline uintptr_t HeroID = 0x9F0;                    // 用户指定 PlayerState 相对偏移
        inline uintptr_t ExitStatus = 0xF08;                // ADFMPlayerState::ExitState (EExitState)
    }

    namespace Mesh {
        constexpr uintptr_t LastRenderTime = 0x2F0;         // UPrimitiveComponent::LastRenderTime
        constexpr uintptr_t LastRenderTimeOnScreen = 0x2F4; // UPrimitiveComponent::LastRenderTimeOnScreen
        constexpr uintptr_t Transform = 0x210;              // USceneComponent::ComponentToWorld (FTransform)
        inline uintptr_t BoneArray = 0x750;                 // 用户指定 Bone：相对 Mesh，运行时布局待验证
        constexpr uintptr_t BoneNamePtr = 0x60;            // SkeletalMesh::Skeleton 引用
        constexpr uintptr_t BoneNameArrayOffset = 0x1A8;    // USkeleton::ReferenceSkeleton.RawRefBoneInfo
        constexpr uintptr_t BoneNameCountOffset = 0x8;      // FReferenceSkeleton 内骨骼数量
        constexpr uintptr_t BoneNameIdSize = 0xC;           // FMeshBoneInfo 内 FName + ParentIndex
    }

    namespace Weapon {
        inline uintptr_t WeaponID = 0x838;                  // AWeaponBase::WeaponID 配置 ID
        constexpr uintptr_t WeaponDataFiringComp = 0x1458; // AWeaponBase::WeaponDataFiringComp
        constexpr uintptr_t BulletSpeed = 0x5E8;           // WeaponDataFiringComp::BulletSpeed
        inline uintptr_t CompData1 = 0x0270;
        inline uintptr_t CompCount1 = 0x0278;
        inline uintptr_t CompData2 = 0x0280;
        inline uintptr_t CompCount2 = 0x0288;
        inline uintptr_t FireModeInstData = 0x0450;
        inline uintptr_t FireModeInstCount = 0x0458;
        inline uintptr_t FireModeInstance = 0x08;
        inline uintptr_t FireModeParams = 0x00C8;
        inline uintptr_t InitSpeed = 0x6C;
        inline uintptr_t Gravity = 0x74;
    }

    namespace Armor {
        constexpr uintptr_t ArmorData = 0x1D8;              // CharacterEquipComponent 内护甲数据
        constexpr uintptr_t HelmetValue = 0x30;             // 头盔配置 ItemValue  (type1 * 0x30)
        constexpr uintptr_t HelmetHP = 0x48;                // 头盔耐久度          (type1 * 0x30 + 0x18)
        constexpr uintptr_t ArmorValue = 0xF0;              // 防弹衣配置 ItemValue (type5 * 0x30)
        constexpr uintptr_t ArmorHP = 0x108;                // 防弹衣耐久度        (type5 * 0x30 + 0x18)
        constexpr uintptr_t BackpackValue = 0x180;          // 背包配置 ItemValue   (type8 * 0x30)
    }

    namespace DeadBox {
        inline uintptr_t OwnerPlayerState = 0x2680;        // 死亡盒所属 PlayerState
        // AInventoryPickup_DeadBody 死亡掉落箱
        inline uintptr_t bClientSearchDone = 0x2068;       // AInventoryPickup_Container::bClientSearchDone
        inline uintptr_t bIsAI = 0x2662;                    // 是否 AI 死亡箱位
        inline uintptr_t LootingCharacterOwner = 0x2668;    // 死亡盒所属角色
        inline uintptr_t RelatedXXBody = 0x2670;            // 关联死亡盒实例
        inline uintptr_t bLooted = 0x2678;                  // 是否已被搜过位
        inline uintptr_t PlayerName = 0x2530;               // 死者玩家名 FString
        inline uintptr_t DeadBodyBoxInfo = 0x2780;          // 掉落物列表 TArray
        inline uintptr_t OwnedInterlayerOpenBox = 0x28D8;   // 关联内层打开盒
        constexpr uintptr_t BoxStatus = 0x0;                // 箱子状态(deref 后第一个字段)
    }

    namespace Projectile {
        // 子弹/抛射物 (AProjectileBase + UProjectileMovementComponent)
        constexpr uintptr_t MovementComponent = 0x0398;     // AProjectileBase::ProjectileMovement
        constexpr uintptr_t Guid = 0x03B0;                  // AProjectileBase 内唯一标识 GUID
        constexpr uintptr_t RuntimeContext = 0x03F8;        // 子弹运行时上下文
        constexpr uintptr_t Velocity = 0x10C;              // UMovementComponent::Velocity (FVector)
        constexpr uintptr_t InitialSpeed = 0x134;          // UProjectileMovementComponent::InitialSpeed
        constexpr uintptr_t MaxSpeed = 0x138;              // UProjectileMovementComponent::MaxSpeed
        constexpr uintptr_t GravityScale = 0x150;          // UProjectileMovementComponent::ProjectileGravityScale
        constexpr uintptr_t RepTrajectoryData = 0x02A0;     // 复制弹道数据
        constexpr uintptr_t LocalTrajectory = 0x02E8;       // 本地预测弹道
        constexpr uintptr_t RemoteTrajectory = 0x0330;      // 远端实际弹道
        // FProjectileTrajectoryData 内部偏移
        constexpr uintptr_t TrajectoryData = 0x0000;        // 弹道数组起始
        constexpr uintptr_t TrajectoryFront = 0x0010;       // 数组头索引
        constexpr uintptr_t TrajectoryRear = 0x0014;        // 数组尾索引
        constexpr uintptr_t ItemTime = 0x0004;              // FTrajectoryItem::Time
        constexpr uintptr_t ItemPosition = 0x0008;          // FTrajectoryItem::Position (FVector)
        constexpr uintptr_t ItemVelocity = 0x0014;          // FTrajectoryItem::Velocity (FVector)
        constexpr uintptr_t ItemRotator = 0x0020;           // FTrajectoryItem::Rotator (FRotator)
        constexpr size_t TrajectoryItemSize = 0x30;         // sizeof(FTrajectoryItem)
    }

    namespace Throwable {
        constexpr uintptr_t InitialLifeSpan = 0xD4;          // AActor::InitialLifeSpan (float, 总生存秒数)
        constexpr uintptr_t PoolStateValue = 0x0704;            // RepPoolState.PoolStateValue (uint32, 对象池状态)
        constexpr uintptr_t OwnerActor = 0x7E8;               // AGPWeaponBulletThrowableProjectile::OwnerActor (AActor*)
        constexpr uintptr_t ExplosionPredictBeginTime = 0x07FC; // 爆炸预测开始时间 (绝对世界时间戳)
        constexpr uintptr_t ExplosionSeconds = 0x0800;          // 引信时间 (静态配置)
        constexpr uintptr_t ExplosionDurationSeconds = 0x0804;  // 爆炸效果持续时间
        constexpr uintptr_t DamageDistance = 0x089C;            // ProjectileInfo.DamageDistance (爆炸伤害半径)
        constexpr uintptr_t FullDamageDistance = 0x08A0;        // ProjectileInfo.FullExplodeDamageDistance (全伤半径)
    }

    namespace FireArea {
        constexpr uintptr_t FireLifeTime = 0x0370;              // AFireArea::FireAreaParam.FireLifeTime (float)
        constexpr uintptr_t FireRadius = 0x0374;                // AFireArea::FireAreaParam.FireRadius (float)
        constexpr uintptr_t OwnerCharacter = 0x0398;            // AFireArea::OwnerCharacter (AGPCharacter*)
    }

    namespace GameStateTime {
        constexpr uintptr_t ReplicatedWorldTimeSeconds = 0x39C; // AGameStateBase::ReplicatedWorldTimeSeconds (float)
    }

    namespace Pawn {
        constexpr uintptr_t BaseEyeHeight = 0x37C;         // APawn::BaseEyeHeight (Class.cpp:1761)
    }

    namespace Character {
        constexpr uintptr_t CapsuleComponent = 0x3E0;      // ACharacter::CapsuleComponent (Class.cpp:1814)
        constexpr uintptr_t CrouchedEyeHeight = 0x47C;     // ACHARACTER::CrouchedEyeHeight (Class.cpp:1827)
    }

    namespace CapsuleComp {
        inline uintptr_t HalfHeight = 0x5C0;               // UCapsuleComponent::CapsuleHalfHeight
    }

    namespace Constants {
        constexpr float PLAYER_ACTOR_TYPE = 40.0f;          // ACHARACTER::CrouchedEyeHeight 默认值(玩家=40, 其他=64/0)
        constexpr int BOT_IDENTIFIER = 256;                 // BotValue 字段中机器人标识值
        constexpr int EXIT_STATUS = 3;                      // EExitState::Exited 枚举值
        constexpr float HEAD_OFFSET = 180.0f;               // 标准 ACharacter 全高 (2*halfHeight)
        constexpr float BONE_HEAD_OFFSET = 7.0f;            // Head 骨头中心到头顶视觉补偿
        constexpr int BONE_BUFFER_SIZE = 4096;              // 骨骼数据读取缓冲区
        constexpr int BONE_TRANSFORM_SIZE = 48;             // sizeof(FTransform) = 16+16+16
        constexpr int BONE_DATA_SIZE = 3360;                // 单次读取骨骼字节数 (70 骨骼)
    }

    namespace BulletAim {
        // 多跳读取: WeaponActor+0x0270 → InstanceComponents → 遍历找FiringComponent
        //   → FiringComponent+0x0410 → FireModeClassList[0]+0x20 → FireModeParam
        //   → FireModeParam+0x6C (InitSpeed), +0x74 (Gravity)
        constexpr uintptr_t InstanceComponents = 0x0270;
        constexpr uintptr_t FireModeClassList = 0x0410;
        constexpr uintptr_t FireModeParamInEntry = 0x20;     // FGPWeaponFireModeInfo::FireModeParam
        constexpr uintptr_t FireModeInitSpeed = 0x6C;        // BulletBaseParam(0x48) + InitSpeed(0x24)
        constexpr uintptr_t FireModeGravity = 0x74;          // BulletBaseParam(0x48) + Gravity(0x2C)
    }
}
