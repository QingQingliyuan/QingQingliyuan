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
    void Reset();
    void Shutdown();
}
