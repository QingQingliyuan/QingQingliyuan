#pragma once

struct ImDrawList;

namespace DFMPlayerEsp
{
    struct Stats {
        int actorRecords=0, playerRecords=0, preparedPlayers=0;
        int transformSuccess=0, transformFailure=0;
        int boneSuccess=0, boneFailure=0, drawnPlayers=0;
        int memoryFallback=0, readyPlayers=0, frontPlayers=0, screenPlayers=0;
    };
    Stats GetStats();
    // 解密页计数：内存采样数 / 坐标成功数
    void GetUnpackCounters(unsigned long long &packets,
                           unsigned long long &coordinates);
    // 解密页「清空计数」
    void ResetUnpackCounters();
    // UDP 坐标链路统计：命中 / 表大小 / 走表解出 / 扫描兜底解出
    void GetUdpCoordCounters(unsigned long long &hits,
                             unsigned long long &tableSize,
                             unsigned long long &walked,
                             unsigned long long &scanned);
    void Reset();
    void Shutdown();
    void Draw(ImDrawList *draw);
}
