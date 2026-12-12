#pragma once

#include <cstdint>

namespace QingQingliyuanCoordinates
{
enum class Mode : int { Automatic = 0, Original = 1, CandidateA = 2, CandidateB = 3, Mesh = 4 };
enum class Source : int
{
    None = 0,
    CandidateA = 1,
    CandidateB = 2,
    Mesh = 3,
    Root = 4,
    Udp = 5,
    Emu = 6,
    // v24: AActor::ReplicatedMovement(0x9C)->Location(0x18)
    // 远端真人玩家的权威坐标，ComponentToWorld 对他们不成立。
    RepMovement = 7,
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
    CandidateStats candidateA{}, candidateB{}, mesh{}, root{};
    Source lastSource = Source::None;
    float lastX = 0, lastY = 0, lastZ = 0;
};

// Produced and consumed on the existing render/UI thread. No background scanner.
Diagnostics GetDiagnostics() noexcept;
const char *SourceName(Source source) noexcept;
void ResetDiagnostics() noexcept;
}
