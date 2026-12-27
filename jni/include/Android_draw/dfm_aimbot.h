#pragma once

#include "dfm_esp_runtime.h"

#include <array>
#include <cstddef>
#include <cstdint>

namespace DFMAimbot
{
    inline constexpr size_t kAimPointCount = 15;
    inline constexpr size_t kNoCandidate = static_cast<size_t>(-1);

    struct Candidate
    {
        uintptr_t actor = 0;
        bool down = false;
        bool headProjected = false;
        float distance = 0.0f;
        Vector3 velocity{};
        std::array<Vector3, kAimPointCount> world{};
        std::array<ImVec2, kAimPointCount> screen{};
        std::array<bool, kAimPointCount> blocked{};
        std::array<bool, 2> middleBlocked{};
    };

    struct Status
    {
        bool enabled = false;
        bool coordAssist = false;
        bool autoTrigger = false;
        bool firing = false;
        bool scoping = false;
        bool targetLocked = false;
        bool autoTriggerFiring = false;
        int runMode = 0;
        int touchMode = 0;
        uintptr_t lockedActor = 0;
        float errorDeg = 0.0f;
        char channelName[48] = "待机";
        char note[96] = "-";
    };

    size_t SelectCandidateIndex(
        const DFMEspRuntime::FrameContext *frame,
        const Candidate *candidates,
        size_t count);
    void Update(
        const DFMEspRuntime::FrameContext *frame,
        const Candidate *candidates,
        size_t count,
        size_t selectedIndex,
        ImDrawList *draw);
    Status GetStatus();
    void Reset();
    void Shutdown();
}
