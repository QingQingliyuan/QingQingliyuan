#include "decrypt/coordinate_selection.h"

#include <cmath>

namespace QingQingliyuanCoordinates
{
SelectionResult Select(const SelectionInput &input, Mode mode) noexcept
{
    if (!std::isfinite(input.observer.x) || !std::isfinite(input.observer.y) ||
        !std::isfinite(input.observer.z)) return {};
    const auto legacyValid = [](const qingqingliyuan::babao::Vector3 &v) {
        return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z) &&
            !(v.x == 0 && v.y == 0 && v.z == 0);
    };

    // v26: A/B 候选整条链路删除。远端真人玩家的权威坐标来自
    // AActor::ReplicatedMovement，其次才是引擎算出的 ComponentToWorld。
    switch (mode)
    {
    case Mode::Automatic:
        if (input.repMovementValid && legacyValid(input.repMovement))
            return {true, input.repMovement, Source::RepMovement};
        if (input.rootValid && legacyValid(input.rootPosition))
            return {true, input.rootPosition, Source::Root};
        if (input.meshValid && legacyValid(input.meshPosition))
            return {true, input.meshPosition, Source::Mesh};
        return {};
    case Mode::Original:
        if (input.rootValid && legacyValid(input.rootPosition))
            return {true, input.rootPosition, Source::Root};
        if (input.meshValid && legacyValid(input.meshPosition))
            return {true, input.meshPosition, Source::Mesh};
        return {};
    case Mode::Mesh:
        if (input.meshValid && legacyValid(input.meshPosition))
            return {true, input.meshPosition, Source::Mesh};
        return {};
    }
    return {};
}

const char *SourceName(Source source) noexcept
{
    switch (source)
    {
    case Source::None: return "None";
    case Source::Mesh: return "Mesh transform";
    case Source::Root: return "Root transform";
    case Source::Udp: return "UDP decrypt";
    case Source::Emu: return "外部模拟解密";
    case Source::RepMovement: return "RepMovement (+0xB4)";
    case Source::Breakpoint: return "断点解密";
    }
    return "Unknown";
}
}
