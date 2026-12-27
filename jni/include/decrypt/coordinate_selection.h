#pragma once

#include "decrypt/babao_coordinate_decoder.h"
#include "Android_draw/coordinate_diagnostics.h"

namespace QingQingliyuanCoordinates
{
struct SelectionInput
{
    qingqingliyuan::babao::EntitySnapshot snapshot{};
    qingqingliyuan::babao::Vector3 observer{};
    qingqingliyuan::babao::Vector3 meshPosition{};
    qingqingliyuan::babao::Vector3 rootPosition{};
    bool meshValid = false;
    bool rootValid = false;
};
struct SelectionResult
{
    bool valid = false;
    qingqingliyuan::babao::Vector3 position{};
    Source source = Source::None;
};
// Automatic: documented A -> B -> validated mesh -> validated root.
// Original: validated mesh -> validated root. Forced modes never silently switch.
SelectionResult Select(const SelectionInput &input, Mode mode) noexcept;
}

