#include "decrypt/coordinate_selection.h"

#include <cmath>

namespace QingQingliyuanCoordinates
{
SelectionResult Select(const SelectionInput &input, Mode mode) noexcept
{
    using qingqingliyuan::babao::SourceType;
    if (!std::isfinite(input.observer.x) || !std::isfinite(input.observer.y) ||
        !std::isfinite(input.observer.z)) return {};
    const auto legacyValid = [](const qingqingliyuan::babao::Vector3 &v) {
        return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z) &&
            !(v.x == 0 && v.y == 0 && v.z == 0);
    };

    // v14：自动模式先吃「世界坐标」——RootComponent / Mesh 的
    // ComponentToWorld.Translation 是引擎自己算出来的，不受 RelativeLocation
    // 被改写的影响。A/B 候选放到后面兜底，避免直读值合法但整体偏移。
    if (mode == Mode::Automatic)
    {
        // v24: RepMovement 优先于 ComponentToWorld。
        // 对远端真人玩家，后者是陈旧值或被写成密文；
        // 前者是服务端下发并经 OnRep 应用的位置。
        if (input.repMovementValid && legacyValid(input.repMovement))
            return {true, input.repMovement, Source::RepMovement};
        if (input.rootValid && legacyValid(input.rootPosition))
            return {true, input.rootPosition, Source::Root};
        if (input.meshValid && legacyValid(input.meshPosition))
            return {true, input.meshPosition, Source::Mesh};
    }

    if (mode == Mode::CandidateA || mode == Mode::CandidateB || mode == Mode::Automatic)
    {
        auto snapshot = input.snapshot;
        if (mode == Mode::CandidateA) snapshot.candidateBRead = false;
        if (mode == Mode::CandidateB) snapshot.candidateARead = false;
        const auto decoded = qingqingliyuan::babao::Decode(snapshot, input.observer);
        if (decoded.valid)
            return {true, decoded.position,
                decoded.sourceType == SourceType::CandidateA ? Source::CandidateA : Source::CandidateB};
        if (mode != Mode::Automatic) return {};
        // Invalid observer/distance must not be bypassed with a legacy fallback.
        if (decoded.failure == qingqingliyuan::babao::Failure::InvalidObserver ||
            decoded.failure == qingqingliyuan::babao::Failure::DistanceOutOfRange)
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
    case Source::RepMovement: return "RepMovement (+0xB4)";
    }
    return "Unknown";
}
}
