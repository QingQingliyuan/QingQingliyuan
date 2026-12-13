#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace qingqingliyuan::babao
{
constexpr std::uint64_t kPointerTagMask = UINT64_C(0x00FFFFFFFFFFFFFF);
constexpr std::uint64_t kMinimumComponent = UINT64_C(0x10000001);
constexpr std::uint64_t kMaximumComponent = UINT64_C(0xFFFFFFFFFF);
constexpr float kMaximumCoordinate = 5000000.0f;
constexpr std::int32_t kInvalidDistanceMeters = 999999;

struct Vector3
{
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

static_assert(sizeof(Vector3) == 12, "Vector3 snapshot layout changed");
static_assert(std::is_standard_layout<Vector3>::value, "Vector3 must be standard layout");
static_assert(offsetof(Vector3, z) == 8, "Vector3 offsets changed");

std::uint64_t ClearPointerTag(std::uint64_t rawComponent) noexcept;
bool IsValidComponent(std::uint64_t component) noexcept;
bool IsValidCoordinate(const Vector3 &position) noexcept;
} // namespace qingqingliyuan::babao
