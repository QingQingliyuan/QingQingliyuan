#pragma once

#include "decrypt/babao_coordinate_decoder.h"
#include "Android_draw/coordinate_diagnostics.h"

namespace QingQingliyuanCoordinates
{
struct SelectionInput
{
    qingqingliyuan::babao::Vector3 observer{};
    qingqingliyuan::babao::Vector3 meshPosition{};
    qingqingliyuan::babao::Vector3 rootPosition{};
    // v24: AActor::ReplicatedMovement(0x9C)->Location(0x18)。
    // 远端真人玩家的权威坐标；ComponentToWorld 对远端不成立。
    qingqingliyuan::babao::Vector3 repMovement{};
    bool meshValid = false;
    bool rootValid = false;
    bool repMovementValid = false;
};
struct SelectionResult
{
    bool valid = false;
    qingqingliyuan::babao::Vector3 position{};
    Source source = Source::None;
};
// v26: A/B 候选整条链路删除。
// Automatic: validated RepMovement -> validated root -> validated mesh.
// Original: validated root -> validated mesh（Root 不合法时才退 RelativeLocation）。
// Mesh: 只吃 Mesh transform。强制模式不会静默切换。
SelectionResult Select(const SelectionInput &input, Mode mode) noexcept;
}
