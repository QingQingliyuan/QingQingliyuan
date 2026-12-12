#include "decrypt/coordinate_selection.h"

#include <cmath>

namespace JoJoCoordinates
{
SelectionResult Select(const SelectionInput &input, Mode mode) noexcept
{
    using jojo::babao::SourceType;
    if (!std::isfinite(input.observer.x) || !std::isfinite(input.observer.y) ||
        !std::isfinite(input.observer.z)) return {};
    const auto legacyValid = [](const jojo::babao::Vector3 &v) {
        return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z) &&
            !(v.x == 0 && v.y == 0 && v.z == 0);
    };
    if (mode == Mode::CandidateA || mode == Mode::CandidateB || mode == Mode::Automatic)
    {
        auto snapshot = input.snapshot;
        if (mode == Mode::CandidateA) snapshot.candidateBRead = false;
        if (mode == Mode::CandidateB) snapshot.candidateARead = false;
        const auto decoded = jojo::babao::Decode(snapshot, input.observer);
        if (decoded.valid)
            return {true, decoded.position,
                decoded.sourceType == SourceType::CandidateA ? Source::CandidateA : Source::CandidateB};
        if (mode != Mode::Automatic) return {};
        // Invalid observer/distance must not be bypassed with a legacy fallback.
        if (decoded.failure == jojo::babao::Failure::InvalidObserver ||
            decoded.failure == jojo::babao::Failure::DistanceOutOfRange)
            return {};
    }
    else if (mode != Mode::Original && mode != Mode::Mesh)
        return {};

    if (input.meshValid && legacyValid(input.meshPosition))
        return {true, input.meshPosition, Source::Mesh};
    if (mode != Mode::Mesh && input.rootValid && legacyValid(input.rootPosition))
        return {true, input.rootPosition, Source::Root};
    return {};
}

const char *SourceName(Source source) noexcept
{
    switch (source)
    {
    case Source::None: return "None";
    case Source::CandidateA: return "A (+0x168)";
    case Source::CandidateB: return "B (+0x220)";
    case Source::Mesh: return "Mesh transform";
    case Source::Root: return "Root transform";
    case Source::Udp: return "UDP decrypt";
    case Source::Emu: return "外部模拟解密";
    }
    return "Unknown";
}
}
