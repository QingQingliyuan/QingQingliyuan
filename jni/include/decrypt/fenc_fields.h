#pragma once

// v107: FEnc 字段布局 / handler 解码 / 坐标合法性 —— 纯常量与纯函数，不含任何数据来源。
// 断点解密3（TwT 硬件断点）与 外部模拟解密（动态取钥，Unicorn）各自独立取数，
// 只共用这一层「编码格式」定义，互不借用对方的采集结果。

#include <cmath>
#include <cstdint>

namespace QingQingliyuanFEnc
{

// 组件 / Actor 内的 FEnc 字段偏移（NOTES_v24.md）
inline constexpr uint64_t kRepLocationAbs = 0xB4ULL;          // AActor::ReplicatedMovement.Location
inline constexpr uint64_t kRepHandlerAbs = 0xC0ULL;           // 其 FEncHandler
inline constexpr uint64_t kCompEncVectorOff = 0x148ULL;       // RelativeLocation FEncVector
inline constexpr uint64_t kCompEncVectorHandlerOff = 0x154ULL;
inline constexpr uint64_t kCompCopyOff = 0x160ULL;
inline constexpr uint64_t kCompCopyHandlerOff = 0x16CULL;
inline constexpr uint64_t kCompCopyAltHandlerOff = 0x174ULL;
inline constexpr uint64_t kCompTransformOff = 0x210ULL;       // FEncTransform 基址
inline constexpr uint64_t kCompTranslationOff = 0x220ULL;     // ComponentToWorld 平移（密文 12B）
inline constexpr uint64_t kCompTransformHandlerOff = 0x238ULL;

inline constexpr uint16_t kPlainHandlerIndex = 0xFFFFU;
inline constexpr float kMaxWorldCoordCm = 100000.0f;

// FEncHandler（4B）：+0x0 uint16 Index(0xFFFF=明文), +0x2 int8 bEncrypted, +0x3 uint8 flags
struct FEncHandler
{
    bool read_ok = false;
    uint16_t index = kPlainHandlerIndex;
    int8_t b_encrypted = 0;
    uint8_t flags = 0;
    uint32_t raw_u32 = 0;

    bool IsPlain() const noexcept
    {
        return read_ok && index == kPlainHandlerIndex && b_encrypted == 0;
    }
    bool IsEncrypted() const noexcept
    {
        return read_ok &&
               (b_encrypted != 0 ||
                (index != kPlainHandlerIndex && (index != 0 || flags != 0)));
    }
    bool IsUnmarkedZero() const noexcept
    {
        return read_ok && raw_u32 == 0;
    }
    bool IsDynamic() const noexcept { return (flags & 0x01u) != 0; }
    bool IsShareKey() const noexcept { return (flags & 0x02u) != 0; }
};

inline FEncHandler DecodeFEncHandler(uint32_t raw) noexcept
{
    FEncHandler h{};
    h.read_ok = true;
    h.raw_u32 = raw;
    h.index = static_cast<uint16_t>(raw & 0xFFFFU);
    h.b_encrypted = static_cast<int8_t>((raw >> 16) & 0xFFU);
    h.flags = static_cast<uint8_t>((raw >> 24) & 0xFFU);
    return h;
}

inline bool AllFiniteNonZero(const float v[3]) noexcept
{
    if (v == nullptr)
        return false;
    for (int i = 0; i < 3; ++i)
    {
        if (!std::isfinite(v[i]))
            return false;
    }
    return v[0] != 0.0f || v[1] != 0.0f || v[2] != 0.0f;
}

// 坐标合法性校验：有限值 / 非零 / 非原点 / 非 (100,100) 哨兵 / 非共线密文 y == -x / 世界范围内
inline bool IsValidWorldCoord(const float v[3]) noexcept
{
    if (v == nullptr || !AllFiniteNonZero(v))
        return false;
    if (std::fabs(v[0]) <= 1.0f &&
        std::fabs(v[1]) <= 1.0f &&
        std::fabs(v[2]) <= 1.0f)
    {
        return false;
    }
    if (std::fabs(v[0] - 100.0f) < 2.0f &&
        std::fabs(v[1] - 100.0f) < 2.0f)
    {
        return false;
    }
    // NOTES_v24 §4：被标量密文广播的假坐标特征 y == -x
    if (std::fabs(v[0]) > 10.0f &&
        std::fabs(v[0] + v[1]) < 0.05f)
    {
        return false;
    }
    return std::fabs(v[0]) <= kMaxWorldCoordCm &&
           std::fabs(v[1]) <= kMaxWorldCoordCm &&
           std::fabs(v[2]) <= kMaxWorldCoordCm;
}

} // namespace QingQingliyuanFEnc
