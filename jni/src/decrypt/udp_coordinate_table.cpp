#include "decrypt/udp_coordinate_table.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>

namespace qingqingliyuan::udp
{
namespace
{

constexpr std::size_t kMaxTableEntries = 512;
// 坐标时效：UDP 位置是流式的，超过这个窗口没更新就认为人已不在原处。
// 800ms 约等于 24~48 帧，足以跨过一次掉包，又不至于画出残影。
constexpr std::uint64_t kSampleTtlNs = 800ull * 1000ull * 1000ull;
constexpr float kMaxAbsCoordinate = 5000000.0f;
constexpr float kMinWorldMagnitude = 100.0f;

inline std::uint32_t Be32(const std::uint8_t *p) noexcept
{
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

inline std::uint16_t Be16(const std::uint8_t *p) noexcept
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(p[0]) << 8) |
        static_cast<std::uint16_t>(p[1]));
}

inline float AsFloat(std::uint32_t bits) noexcept
{
    float value = 0.0f;
    std::memcpy(&value, &bits, sizeof(value));
    return value;
}

inline std::uint64_t NowNs() noexcept
{
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<nanoseconds>(steady_clock::now().time_since_epoch())
            .count());
}

inline bool Finite(float value) noexcept
{
    return std::isfinite(value);
}

// 判定一组世界坐标是否可信：有限、量程内、不是原点附近、不是 (100,100) 哨兵
bool PlausibleWorld(float x, float y, float z) noexcept
{
    if (!Finite(x) || !Finite(y) || !Finite(z))
        return false;
    const float ax = std::fabs(x);
    const float ay = std::fabs(y);
    const float az = std::fabs(z);
    if (ax > kMaxAbsCoordinate || ay > kMaxAbsCoordinate || az > kMaxAbsCoordinate)
        return false;
    if (ax < 1.0f && ay < 1.0f && az < 1.0f)
        return false;
    if (std::fabs(x - 100.0f) < 2.0f && std::fabs(y - 100.0f) < 2.0f)
        return false;
    return true;
}

// sub_4F6B34 第一层 switch 的定长表（index = subtype - 3）
//   -1 表示变长，单独计算
constexpr int kFixedLen[] = {
    6,    // 3
    18,   // 4
    14,   // 5
    2,    // 6
    44,   // 7
    3,    // 8
    2,    // 9
    14,   // 10
    10,   // 11
    10,   // 12
    7,    // 13
    -1,   // 14 变长
    9,    // 15
    2,    // 16
    21,   // 17
    3,    // 18
    2,    // 19
    4,    // 20
    2,    // 21
    -1,   // 22 变长
    10,   // 23
    13,   // 24  ← 坐标
    13,   // 25  ← 坐标
    -1,   // 26 变长 ← 坐标
};

// subtype == 2 的包装表（payload[3] ^ 0x80 → 真实 subtype / 长度）
// 从 payload.so 偏移 0x12BBCC / 0x12BBE8 直接读出
constexpr std::uint8_t kWrapType[] = {
    0x05, 0x06, 0x07, 0x04, 0x08, 0x09, 0x0C, 0x0A, 0x0D, 0x0E, 0x0F, 0x10, 0x11,
    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D};
constexpr std::uint8_t kWrapLen[] = {
    16, 26, 20, 7, 9, 11, 6, 11, 8, 5, 10, 8, 10,
    8,  9,  9,  17, 44, 19, 52, 6, 6, 7, 13, 8};
constexpr std::size_t kWrapCount = sizeof(kWrapType) / sizeof(kWrapType[0]);

struct Found
{
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    std::uint32_t subtype = 0;
    bool ok = false;
    bool walked = false;
};

// 变长 subtype 的长度；返回 0 表示结构不合法
std::size_t VariableLength(std::uint32_t subtype, const std::uint8_t *p,
                           std::size_t rem) noexcept
{
    if (subtype == 14)
    {
        if (rem < 13)
            return 0;
        const std::uint32_t v41 = Be32(p + 9);
        if (v41 > 0x80 || rem - 13 < v41)
            return 0;
        if (rem - (v41 + 13) < 4)
            return 0;
        const std::uint32_t v43 = Be32(p + v41 + 13);
        if (v43 > 0x40)
            return 0;
        return static_cast<std::size_t>(v41) + v43 + 50;
    }
    if (subtype == 22)
    {
        if (rem < 17)
            return 0;
        const std::uint32_t v44 = Be32(p + 13);
        if (v44 < 1 || v44 > 64 || rem - 17 < v44)
            return 0;
        if (p[v44 + 16] != 0)
            return 0;
        const std::size_t v45 = static_cast<std::size_t>(v44) + 17;
        if (rem - v45 < 14)
            return 0;
        const std::uint32_t v46 = Be16(p + v45 + 12);
        if (v46 > 0x18)
            return 0;
        const std::size_t v47 = v45 + 14;
        if (rem - v47 < v46)
            return 0;
        const std::size_t v48 = v47 + v46;
        if (rem - v48 < 0x12)
            return 0;
        const std::uint32_t v49 = p[v48 + 17];
        if (v49 > 0x29)
            return 0;
        const std::size_t v50 = v48 + 18;
        const std::size_t v51 = 21 * static_cast<std::size_t>(v49);
        if (v51 > rem - v50)
            return 0;
        const std::size_t v52 = v51 + v50;
        if (rem == v52)
            return 0;
        const std::uint32_t v53 = p[v52];
        if (v53 > 0xA)
            return 0;
        const std::size_t v54 = v52 + 1;
        const std::size_t v55 = 13 * static_cast<std::size_t>(v53);
        if (rem - v54 < v55)
            return 0;
        const std::size_t v56 = v54 + v55;
        if (rem - v56 < 8)
            return 0;
        const std::uint32_t v58 = Be32(p + v56 + 4);
        if (v58 > 0x14)
            return 0;
        const std::size_t v59 = 33 * static_cast<std::size_t>(v58);
        if (rem - v56 - 8 < v59)
            return 0;
        if (rem - v56 - 8 - v59 < 4)
            return 0;
        return v56 + v59 + 12;
    }
    if (subtype == 26)
    {
        if (rem < 0x1A)
            return 0;
        if (Be32(p + 22) > 2)
            return 0;
        return 4 * static_cast<std::size_t>(p[25]) + 30;
    }
    return 0;
}

// 走一个记录流（sub_4F6B34 的输入格式），取出可信坐标
std::size_t WalkStream(const std::uint8_t *data, std::size_t size,
                       Found &found) noexcept
{
    std::size_t cursor = 1;
    std::size_t extracted = 0;
    while (cursor < size)
    {
        const std::uint8_t *p = data + cursor;
        const std::size_t rem = size - cursor;
        const std::uint32_t subtype = p[0];
        if (subtype == 0 || subtype > 0x98)
            break;

        std::size_t advance = 0;
        std::uint32_t effective = subtype;
        if (subtype == 2)
        {
            if (rem < 4)
                break;
            const std::uint32_t k = static_cast<std::uint32_t>(p[3] ^ 0x80U);
            if (k >= kWrapCount)
                break;
            effective = kWrapType[k];
            advance = kWrapLen[k];
        }
        else if (subtype >= 3 && subtype <= 26)
        {
            const int fixed = kFixedLen[subtype - 3];
            if (fixed < 0)
                advance = VariableLength(subtype, p, rem);
            else
                advance = static_cast<std::size_t>(fixed);
        }
        else
        {
            break;
        }
        if (advance == 0 || advance > rem)
            break;

        // 坐标写点（sub_4F6B34 第二层 switch）
        float x = 0.0f, y = 0.0f, z = 0.0f;
        bool have = false;
        if (effective == 24 || effective == 25)
        {
            if (rem >= 13)
            {
                x = AsFloat(Be32(p + 1));
                y = AsFloat(Be32(p + 5));
                z = AsFloat(Be32(p + 9));
                have = true;
            }
        }
        else if (effective == 26)
        {
            if (rem >= 21)
            {
                x = AsFloat(Be32(p + 1));
                y = AsFloat(Be32(p + 5));
                z = AsFloat(Be32(p + 17));
                have = true;
            }
        }
        else if (subtype == 2 && (p[3] ^ 0x80U) == 0)
        {
            // 包装 0x80：x@payload[5], 小字段 @payload[10], 尾部 @payload[12]
            if (rem >= 16)
            {
                x = AsFloat(Be32(p + 5));
                y = AsFloat(Be32(p + 9));
                z = AsFloat(Be32(p + 12));
                have = true;
            }
        }
        if (have && PlausibleWorld(x, y, z))
        {
            found.x = x;
            found.y = y;
            found.z = z;
            found.subtype = effective;
            found.ok = true;
            found.walked = true;
            ++extracted;
        }
        cursor += advance;
    }
    return extracted;
}

// 兜底扫描：找「三个连续 BE dword 解释成合理 float」
bool ScanStream(const std::uint8_t *data, std::size_t size,
                Found &found) noexcept
{
    bool best = false;
    float bestScore = 0.0f;
    for (std::size_t offset = 1; offset + 12 <= size; ++offset)
    {
        const float x = AsFloat(Be32(data + offset));
        const float y = AsFloat(Be32(data + offset + 4));
        const float z = AsFloat(Be32(data + offset + 8));
        if (!PlausibleWorld(x, y, z))
            continue;
        // 世界坐标通常量级在 1e3..1e6；给靠近 subtype 后第一个 dword 的偏移加权
        const float magnitude =
            std::max(std::fabs(x), std::fabs(y));
        if (magnitude < kMinWorldMagnitude)
            continue;
        float score = magnitude;
        if (offset == 1)
            score *= 4.0f;
        else if (offset <= 9)
            score *= 2.0f;
        if (!best || score > bestScore)
        {
            best = true;
            bestScore = score;
            found.x = x;
            found.y = y;
            found.z = z;
            found.subtype = data[0];
        }
    }
    if (best)
        found.ok = true;
    return best;
}

} // namespace

std::size_t CoordinateTable::Ingest(const Message &message)
{
    // v37: 大肥鱼粥 5.8 新增 0x43F，与 0x40A 共用同一分支与 0x20 固定头。
    if (message.type != kTypeB && message.type != kTypeA &&
        message.type != kTypeC)
        return 0;
    const std::vector<std::uint8_t> &body = message.body;
    if (body.size() < 16)
        return 0;
    if (Be32(body.data() + 4) != kSubMagic)
        return 0;

    std::size_t written = 0;
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.messages;

    // v37: 0x43F 与 0x40A 同分支、同 0x20 固定头，一并走这条解析路。
    if (message.type == kTypeA || message.type == kTypeC)
    {
        // 0x40A / 0x43F：+16 stream_id，+20 u16be payload_len，+22 起是记录流
        if (body.size() < 22)
            return 0;
        const std::uint32_t payload_len = Be16(body.data() + 20);
        if (payload_len == 0 || body.size() < 22 + payload_len)
            return 0;
        const std::uint8_t *payload = body.data() + 22;
        Found found{};
        if (WalkStream(payload, payload_len, found) == 0)
            ScanStream(payload, payload_len, found);
        if (!found.ok)
        {
            ++stats_.rejected;
            return 0;
        }
        ++stats_.records;
        CoordSample sample{};
        sample.id = message.stream_id;
        sample.subtype = found.subtype;
        sample.x = found.x;
        sample.y = found.y;
        sample.z = found.z;
        sample.ts_ns = message.ts_ns;
        sample.seq = ++seq_;
        if (found.walked)
            ++stats_.walked_coords;
        else
            ++stats_.scanned_coords;
        auto it = by_id_.find(sample.id);
        if (it == by_id_.end() && by_id_.size() >= kMaxTableEntries)
            by_id_.erase(by_id_.begin());
        by_id_[sample.id] = sample;
        stats_.last_id = sample.id;
        stats_.last_subtype = sample.subtype;
        stats_.last_x = sample.x;
        stats_.last_y = sample.y;
        stats_.last_z = sample.z;
        stats_.table_size = by_id_.size();
        return 1;
    }

    // 0x40B：+16 flag，+17 count，+18 起 { u32be id; u16be len; payload[len] }
    if (body.size() < 18)
        return 0;
    const std::uint32_t count = body[17];
    if (count > 0x40)
        return 0;
    std::size_t cursor = 18;
    for (std::uint32_t i = 0; i < count; ++i)
    {
        if (body.size() - cursor < 6)
            break;
        const std::uint32_t id = Be32(body.data() + cursor);
        const std::uint32_t len = Be16(body.data() + cursor + 4);
        const std::size_t payload_at = cursor + 6;
        if (len < 1 || len > 1300 || body.size() - payload_at < len)
            break;
        const std::uint8_t *payload = body.data() + payload_at;
        ++stats_.records;

        Found found{};
        if (WalkStream(payload, len, found) == 0)
            ScanStream(payload, len, found);
        cursor = payload_at + len;
        if (!found.ok)
        {
            ++stats_.rejected;
            continue;
        }
        CoordSample sample{};
        sample.id = id;
        sample.subtype = found.subtype;
        sample.x = found.x;
        sample.y = found.y;
        sample.z = found.z;
        sample.ts_ns = message.ts_ns;
        sample.seq = ++seq_;
        if (found.walked)
            ++stats_.walked_coords;
        else
            ++stats_.scanned_coords;
        if (by_id_.find(sample.id) == by_id_.end() &&
            by_id_.size() >= kMaxTableEntries)
            by_id_.erase(by_id_.begin());
        by_id_[sample.id] = sample;
        ++written;
        stats_.last_id = sample.id;
        stats_.last_subtype = sample.subtype;
        stats_.last_x = sample.x;
        stats_.last_y = sample.y;
        stats_.last_z = sample.z;
    }
    stats_.table_size = by_id_.size();
    return written;
}

bool CoordinateTable::Lookup(std::uintptr_t actor,
                             float &x, float &y, float &z,
                             std::uint32_t *matched_id) const
{
    if (actor == 0)
        return false;
    const std::uint32_t low = static_cast<std::uint32_t>(actor & 0xFFFFFFFFULL);
    const std::uint32_t high = static_cast<std::uint32_t>(
        (static_cast<std::uint64_t>(actor) >> 32) & 0xFFFFFFFFULL);

    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.lookups;
    const std::uint64_t now = NowNs();
    auto it = by_id_.end();
    // 1) 就近匹配学到的绑定优先（id 语义未闭合时唯一可靠路径）
    auto alias = alias_.find(actor);
    if (alias != alias_.end())
    {
        it = by_id_.find(alias->second);
        if (it == by_id_.end())
            alias_.erase(alias);
    }
    // 2) 退回位关系猜测
    if (it == by_id_.end())
        it = by_id_.find(low);
    if (it == by_id_.end())
        it = by_id_.find(high);
    if (it == by_id_.end())
    {
        ++stats_.misses;
        return false;
    }
    // 过期样本：删掉并当未命中，避免残影被当成真位置。
    if (now > it->second.ts_ns &&
        now - it->second.ts_ns > kSampleTtlNs)
    {
        by_id_.erase(it->first);
        ++stats_.expired;
        ++stats_.misses;
        return false;
    }
    if (it->first == low)
        ++stats_.hits_low32;
    else if (it->first == high)
        ++stats_.hits_high32;
    x = it->second.x;
    y = it->second.y;
    z = it->second.z;
    if (matched_id)
        *matched_id = it->first;
    return true;
}

bool CoordinateTable::Associate(std::uintptr_t actor,
                                float x, float y, float z,
                                float max_distance_cm)
{
    if (actor == 0 || !PlausibleWorld(x, y, z) || max_distance_cm <= 0.0f)
        return false;

    std::lock_guard<std::mutex> lock(mutex_);
    const std::uint64_t now = NowNs();
    std::uint32_t best_id = 0;
    float best_sq = max_distance_cm * max_distance_cm;
    for (const auto &entry : by_id_)
    {
        const CoordSample &sample = entry.second;
        if (now > sample.ts_ns && now - sample.ts_ns > kSampleTtlNs)
            continue;
        const float dx = sample.x - x;
        const float dy = sample.y - y;
        const float dz = sample.z - z;
        const float dist_sq = dx * dx + dy * dy + dz * dz;
        if (dist_sq < best_sq)
        {
            best_sq = dist_sq;
            best_id = entry.first;
        }
    }
    if (best_id == 0)
        return false;

    const auto existing = alias_.find(actor);
    if (existing == alias_.end() || existing->second != best_id)
    {
        alias_[actor] = best_id;
        ++stats_.associated;
    }
    if (alias_.size() > kMaxTableEntries)
        alias_.clear();
    return true;
}

std::vector<CoordSample> CoordinateTable::Snapshot(std::size_t max_count) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<CoordSample> out;
    out.reserve(std::min(max_count, by_id_.size()));
    const std::uint64_t now = NowNs();
    for (const auto &entry : by_id_)
    {
        if (now > entry.second.ts_ns &&
            now - entry.second.ts_ns > kSampleTtlNs)
            continue;
        out.push_back(entry.second);
    }
    std::sort(out.begin(), out.end(),
              [](const CoordSample &a, const CoordSample &b) {
                  return a.seq > b.seq;
              });
    if (out.size() > max_count)
        out.resize(max_count);
    return out;
}

void CoordinateTable::Reset()
{
    std::lock_guard<std::mutex> lock(mutex_);
    by_id_.clear();
    alias_.clear();
    stats_ = {};
    seq_ = 0;
}

CoordinateStats CoordinateTable::GetStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    CoordinateStats copy = stats_;
    copy.table_size = by_id_.size();
    return copy;
}

std::size_t CoordinateTable::Size() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return by_id_.size();
}

CoordinateTable &SharedCoordinates()
{
    static CoordinateTable instance;
    return instance;
}

} // namespace qingqingliyuan::udp
