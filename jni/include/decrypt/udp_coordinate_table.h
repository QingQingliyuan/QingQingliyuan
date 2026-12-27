// ============================================================================
//  udp_coordinate_table.h —— 把 UDP 解密出来的 0x40B 记录体解析成坐标表
//
//  这是「UDP 解密 → 看得见人」之间缺失的那一环。
//  udp_pipeline 只负责把包解开成 Message（现在带完整 body），
//  本模块负责：
//    1. 走 0x40B 记录流：{ u32be id; u16be len; payload[len] } × count
//    2. 在 payload 里按子记录表（sub_4F6B34）走位，取 subtype 24/25/26 的
//       三个 BE dword（bswap 后即 float xyz）
//    3. 走表失败时按「三连 BE dword → 合理 float」扫描兜底
//    4. 按 id 建表，供 ESP 按 actor 地址命中
//
//  子记录长度表来自 sub_4F6B34 的 v37 分支（v37 = subtype - 3）：
//    subtype :  3  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26
//    len     :  6 18 14  2 44  3  2 14 10 10  7  *  9  2 21  3  2  4  2  * 10 13 13  *
//    (* = 变长：14 = v41+v43+50，22 = 复杂，26 = 4*payload[26]+30)
//  subtype 2 是包装类型：长度取 qword_12BBE8[payload[4] ^ 0x80]。
//
//  坐标写点（sub_4F6B34 第二层 switch，v27 = &payload[1]）：
//    subtype 24 (case 21): v27[1..4] / v27[5..8] / v27[9..12] → payload[2]/[6]/[10]
//    subtype 25 (case 22): v152[16] / v152[32] / v152[36] → payload[2]/[6]/[10]
//    subtype 26 (case 23): 位置被拆到 v152[28]/[32]/[16..23]/[36]，非连续三元组
// ============================================================================
#pragma once

#include "decrypt/udp_pipeline.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace qingqingliyuan::udp
{

struct CoordSample
{
    std::uint32_t id = 0;
    std::uint32_t subtype = 0;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    std::uint64_t ts_ns = 0;
    std::uint64_t seq = 0;
};

struct CoordinateStats
{
    std::uint64_t messages = 0;        // 成功解析的 0x40B 消息
    std::uint64_t records = 0;         // 记录条数
    std::uint64_t walked_coords = 0;   // 走子记录表解析出的坐标
    std::uint64_t scanned_coords = 0;  // 扫描兜底解析出的坐标
    std::uint64_t rejected = 0;        // 数值不合格被丢弃
    std::uint64_t lookups = 0;         // ESP 查询次数
    std::uint64_t hits_low32 = 0;      // id == actor 低 32 位
    std::uint64_t hits_high32 = 0;     // id == actor 高 32 位
    std::uint64_t misses = 0;          // 查不到
    std::uint64_t expired = 0;         // 命中但已过时效（被剔除）
    std::uint64_t associated = 0;      // 通过就近匹配建立的 actor↔id 绑定
    std::uint64_t table_size = 0;
    std::uint32_t last_id = 0;
    std::uint32_t last_subtype = 0;
    float last_x = 0.0f;
    float last_y = 0.0f;
    float last_z = 0.0f;
};

class CoordinateTable
{
public:
    // 解析一条已解密消息（只处理 0x40B）。返回写入/更新的样本数。
    std::size_t Ingest(const Message &message);

    // 按 actor 地址查坐标：
    //   1. 先查就近匹配学到的别名表（actor → id）
    //   2. 再按 id == actor 低 32 位 / 高 32 位猜
    // 三个都要求样本在 TTL 内。
    bool Lookup(std::uintptr_t actor,
                float &x, float &y, float &z,
                std::uint32_t *matched_id = nullptr) const;

    // 用一次已知可信的 actor 世界坐标，就近绑定到一个 UDP 样本 id。
    // 这是 id 语义未闭合时的通用解法：位置最近且在 max_distance_cm 内即认。
    // 绑定后 Lookup 直接命中，不再依赖 id 与 actor 地址的位关系。
    bool Associate(std::uintptr_t actor,
                   float x, float y, float z,
                   float max_distance_cm = 400.0f);

    // 最近 N 条样本（供雷达直接画点，不依赖 actor 匹配）
    std::vector<CoordSample> Snapshot(std::size_t max_count) const;

    void Reset();
    CoordinateStats GetStats() const;
    std::size_t Size() const;

private:
    mutable std::mutex mutex_;
    mutable std::unordered_map<std::uint32_t, CoordSample> by_id_;
    mutable std::unordered_map<std::uintptr_t, std::uint32_t> alias_;
    mutable CoordinateStats stats_{};
    std::uint64_t seq_ = 0;
};

CoordinateTable &SharedCoordinates();

} // namespace qingqingliyuan::udp

