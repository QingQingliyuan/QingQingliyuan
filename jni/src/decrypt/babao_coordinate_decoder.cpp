#include "decrypt/babao_coordinate_decoder.h"

#include <cmath>
#include <limits>

namespace qingqingliyuan::babao
{
std::uint64_t ClearPointerTag(std::uint64_t rawComponent) noexcept
{
    return rawComponent & kPointerTagMask;
}

bool IsValidComponent(std::uint64_t component) noexcept
{
    return component >= kMinimumComponent &&
           component <= kMaximumComponent &&
           (component & UINT64_C(7)) == 0;
}

bool IsValidCoordinate(const Vector3 &position) noexcept
{
    if (!std::isfinite(position.x) ||
        !std::isfinite(position.y) ||
        !std::isfinite(position.z))
    {
        return false;
    }

    const float absoluteX = std::fabs(position.x);
    const float absoluteY = std::fabs(position.y);
    // Equivalent to the former final (> 1 || > 1) check, without a second
    // horizontal-magnitude comparison on valid coordinates.
    if (absoluteX <= 1.0f && absoluteY <= 1.0f)
        return false;

    if (std::fabs(position.x - 100.0f) < 2.0f &&
        std::fabs(position.y - 100.0f) < 2.0f)
    {
        return false;
    }

    if (absoluteX > kMaximumCoordinate ||
        absoluteY > kMaximumCoordinate ||
        std::fabs(position.z) > kMaximumCoordinate)
    {
        return false;
    }
    return true;
}

bool IsCandidateAStatusValid(const CoordinateA &candidate) noexcept
{
    return candidate.flag == 0 || candidate.tag == UINT16_C(0xFFFF);
}

Result Decode(const EntitySnapshot &snapshot, const Vector3 &observer) noexcept
{
    Result result;
    result.component = ClearPointerTag(snapshot.rawComponent);
    if (!IsValidComponent(result.component))
        return result;

    Vector3 selected{};
    SourceType selectedSource = SourceType::Invalid;
    // v14：B 是 USceneComponent::ComponentToWorld.Translation（引擎算好的
    // 世界坐标），A 是 RelativeLocation（本作里会被写坏/加密，直读值看着
    // 合法但整体偏移）。默认先 B，B 不可用才退回 A。
    if (snapshot.candidateBRead &&
        IsValidCoordinate(snapshot.candidateB))
    {
        selected = snapshot.candidateB;
        selectedSource = SourceType::CandidateB;
    }

    if (selectedSource == SourceType::Invalid &&
        snapshot.candidateARead &&
        IsCandidateAStatusValid(snapshot.candidateA))
    {
        const Vector3 candidate{
            snapshot.candidateA.x,
            snapshot.candidateA.y,
            snapshot.candidateA.z};
        if (IsValidCoordinate(candidate))
        {
            selected = candidate;
            selectedSource = SourceType::CandidateA;
        }
    }

    if (selectedSource == SourceType::Invalid)
    {
        result.failure = Failure::NoValidCandidate;
        return result;
    }

    const double dx = static_cast<double>(selected.x) - observer.x;
    const double dy = static_cast<double>(selected.y) - observer.y;
    const double dz = static_cast<double>(selected.z) - observer.z;
    const double centimeters = std::sqrt(dx * dx + dy * dy + dz * dz);
    const double meters = centimeters * 0.01;
    // Conversion truncates toward zero. Values in [INT32_MAX, INT32_MAX + 1)
    // are representable after truncation; INT32_MAX + 1 is the exclusive limit.
    constexpr double kDistanceExclusiveLimit =
        static_cast<double>(std::numeric_limits<std::int32_t>::max()) + 1.0;
    // sqrt is nonnegative. This single ordered comparison also rejects NaN
    // and +Inf, keeping three observer finiteness checks off the valid path.
    // All finite float inputs fit safely in the double intermediate products.
    if (!(meters < kDistanceExclusiveLimit))
    {
        result.failure =
            (!std::isfinite(observer.x) || !std::isfinite(observer.y) ||
             !std::isfinite(observer.z))
                ? Failure::InvalidObserver
                : Failure::DistanceOutOfRange;
        return result;
    }

    result.valid = true;
    result.position = selected;
    result.sourceType = selectedSource;
    result.distanceMeters = static_cast<std::int32_t>(meters);
    result.failure = Failure::None;
    return result;
}

const char *FailureName(Failure failure) noexcept
{
    switch (failure)
    {
    case Failure::None:
        return "none";
    case Failure::InvalidComponent:
        return "invalid_component";
    case Failure::NoValidCandidate:
        return "no_valid_candidate";
    case Failure::InvalidObserver:
        return "invalid_observer";
    case Failure::DistanceOutOfRange:
        return "distance_out_of_range";
    }
    return "unknown";
}
} // namespace qingqingliyuan::babao

