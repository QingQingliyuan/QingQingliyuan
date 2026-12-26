#pragma once

#include <cstdint>

namespace QingQingliyuanCoordinates
{
// v26：A(+0x168 RelativeLocation) / B(+0x220) 两个候选整条链路删除。
// 真机日志每帧 [A0 B0 M0 R24]，A/B 在远端 actor 上恒为 0，纯属白读。
enum class Mode : int { Automatic = 0, Original = 1, Mesh = 2 };
enum class Source : int
{
    None = 0,
    Mesh = 3,
    Root = 4,
    Udp = 5,
    Emu = 6,
    // v24: AActor::ReplicatedMovement(0x9C)->Location(0x18)
    // 远端真人玩家的权威坐标，ComponentToWorld 对他们不成立。
    RepMovement = 7,
    // v40: 断点解密（decrypt_method==4）—— TwT 硬件断点命中后查坐标表。
    Breakpoint = 8,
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
