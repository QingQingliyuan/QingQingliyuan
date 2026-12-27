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

struct CoordinateA
{
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    std::uint16_t tag = 0;
    std::uint8_t flag = 0;
    std::uint8_t reserved = 0;
};

static_assert(sizeof(Vector3) == 12, "Vector3 snapshot layout changed");
static_assert(sizeof(CoordinateA) == 16, "CoordinateA snapshot layout changed");
static_assert(std::is_standard_layout<Vector3>::value, "Vector3 must be standard layout");
static_assert(std::is_standard_layout<CoordinateA>::value, "CoordinateA must be standard layout");
static_assert(offsetof(Vector3, z) == 8, "Vector3 offsets changed");
static_assert(offsetof(CoordinateA, tag) == 12, "CoordinateA tag offset changed");
static_assert(offsetof(CoordinateA, flag) == 14, "CoordinateA flag offset changed");

// A caller may populate this structure from an engine-owned dump, replay log,
// unit-test fixture, or other offline capture. The decoder performs no reads.
struct EntitySnapshot
{
    std::uint64_t rawComponent = 0;
    bool candidateARead = false;
    CoordinateA candidateA{};
    bool candidateBRead = false;
    Vector3 candidateB{};
};

enum class SourceType : std::int32_t
{
    CandidateA = 0,
    CandidateB = 3,
    Invalid = -1,
};

enum class Failure : std::uint8_t
{
    None = 0,
    InvalidComponent,
    NoValidCandidate,
    InvalidObserver,
    DistanceOutOfRange,
};

struct Result
{
    bool valid = false;
    Vector3 position{};
    SourceType sourceType = SourceType::Invalid;
    std::int32_t distanceMeters = kInvalidDistanceMeters;
    std::uint64_t component = 0;
    Failure failure = Failure::InvalidComponent;
};

std::uint64_t ClearPointerTag(std::uint64_t rawComponent) noexcept;
bool IsValidComponent(std::uint64_t component) noexcept;
bool IsValidCoordinate(const Vector3 &position) noexcept;
bool IsCandidateAStatusValid(const CoordinateA &candidate) noexcept;
// Failure precedence: component, candidates, observer, distance. On failure,
// position/source/distance retain their invalid defaults; component is untagged.
// observer may be at the origin, but each component must be finite.
Result Decode(const EntitySnapshot &snapshot, const Vector3 &observer) noexcept;
const char *FailureName(Failure failure) noexcept;
} // namespace qingqingliyuan::babao

