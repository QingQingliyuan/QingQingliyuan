#pragma once

#include <cstdint>

namespace QingQingliyuanCoordinates
{
enum class Source : int
{
    None = 0,
    Mesh = 1,
    Root = 2,
    Udp = 3,
    Emu = 4,
    Breakpoint = 5,
    CoordInterp = 6,
    RepMovement = 7,
    LastGoodHold = 8,
};

struct CandidateStats
{
    std::uint32_t attempted = 0;
    std::uint32_t readOk = 0;
    std::uint32_t valid = 0;
    std::uint32_t selected = 0;
};

struct Diagnostics
{
    std::uint64_t frame = 0;
    std::uint32_t sampled = 0;
    std::uint32_t succeeded = 0;
    std::uint32_t failed = 0;
    CandidateStats mesh{}, root{};
    Source lastSource = Source::None;
    float lastX = 0, lastY = 0, lastZ = 0;
};

// Produced and consumed on the existing render/UI thread. No background scanner.
Diagnostics GetDiagnostics() noexcept;
const char *SourceName(Source source) noexcept;
void ResetDiagnostics() noexcept;
}
