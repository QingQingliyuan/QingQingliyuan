#pragma once

#include "ImGui/imgui.h"
#include "UEhelper.h"

#include <cstdint>
#include <cstddef>
#include <string>
#include <sys/types.h>
#include <vector>

namespace DFMEspRuntime
{
    inline constexpr float kBigMapTextSize = 16.0f;

    struct Projection
    {
        Vector3 camera;
        Vector3 forward;
        Vector3 right;
        Vector3 up;
        float centerX = 0.0f;
        float centerY = 0.0f;
        float focal = 0.0f;
        float focalX = 0.0f;
        float focalY = 0.0f;
    };

    struct ProjectedPoint
    {
        ImVec2 screen{};
        float depth = 0.0f;
    };

    struct BigMapInfo
    {
        float originX = 0.0f;
        float originY = 0.0f;
        float width = 0.0f;
        float height = 0.0f;
        int32_t worldOffsetX = 0;
        int32_t worldOffsetY = 0;
    };

    struct FrameContext
    {
        uintptr_t world = 0;
        uintptr_t controller = 0;
        uintptr_t pawn = 0;
        uintptr_t playerState = 0;
        uintptr_t cameraManager = 0;
        int team = 0;
        int camp = 0;
        MinimalViewInfo view{};
        Projection projection{};
    };

    struct ActorRecord
    {
        uintptr_t actor = 0;
        std::string className;
        bool player = false;
        bool loot = false;
    };

    // Bind callers to the record layout used by this runtime.
    template <std::size_t Size>
    void RequireActorRecordAbi();

    template <>
    void RequireActorRecordAbi<sizeof(ActorRecord)>();

    inline void CheckActorRecordAbi()
    {
        RequireActorRecordAbi<sizeof(ActorRecord)>();
    }

    bool IsPointer(uintptr_t value);
    bool IsFiniteVector(const Vector3 &value);
    bool IsWorldVector(const Vector3 &value);
    std::string NameByIndex(int index);
    void AppendUtf8(std::string &text, uint32_t codePoint);
    std::string ReadUtf16(uintptr_t address, int count);
    std::string ReadFString(uintptr_t address);
    std::string GetActorClassName(uintptr_t actor);

    bool GetFrame(FrameContext &frame);
    // 最近一次 Frame 构建状态（供 HUD / 日志用）
    const char *Status();
    ProjectedPoint Project(
        const Vector3 &world,
        const Projection &projection);
    bool InsideScreen(const ImVec2 &point);
    void DrawCenteredText(
        ImDrawList *draw,
        const ImVec2 &anchor,
        const std::string &text,
        ImU32 color = IM_COL32(255, 255, 255, 255),
        float fontSize = 0.0f);
    void DrawOutlinedText(
        ImDrawList *draw,
        const ImVec2 &position,
        const std::string &text,
        ImU32 color = IM_COL32(255, 255, 255, 255),
        float fontSize = 0.0f);
    bool GetBigMapInfo(
        const FrameContext &frame,
        BigMapInfo &info);
    ImVec2 ProjectBigMap(
        const Vector3 &world,
        const BigMapInfo &info);
    bool InsideBigMap(const ImVec2 &point);
    const std::vector<ActorRecord> &GetActors(uintptr_t world);

    // v13：World 定位失败时用 GObjects 反查（Actor.Outer -> ULevel -> OwningWorld）。
    // v30：提供显式 (pid, ue4, namePool) 重载，修复冷启动 init_game() 尚未发布全局
    // game_pid/libUE4/GName 时后台 StartObjectsScan 调反查必然返回未就绪的 bug。
    uintptr_t RecoverWorldViaObjects(pid_t pid,
                                     uintptr_t ue4,
                                     uintptr_t namePool,
                                     char *detail,
                                     size_t detailSize);
    uintptr_t RecoverWorldViaObjects(char *detail, size_t detailSize);

    void Reset();

    void SetFovScale(float scale);
    float GetFovScale();
    const char *ProjectionDiag();

    struct HudButtonProbeStatus
    {
        bool enabled = false;
        bool hudReady = false;
        bool jumpButtonFound = false;
        bool fireButtonFound = false;
        uint8_t jumpVisibility = 0;
        uint8_t fireVisibility = 0;
        uintptr_t jumpView = 0;
        uintptr_t fireView = 0;
        char summary[160] = "未探测";
    };

    void ProbeHudButtonViews(const FrameContext &frame, bool enabled);
    HudButtonProbeStatus GetHudButtonProbeStatus();
}
