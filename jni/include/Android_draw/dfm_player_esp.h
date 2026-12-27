#pragma once

struct ImDrawList;

namespace DFMPlayerEsp
{
    struct Stats {
        int actorRecords=0, playerRecords=0, preparedPlayers=0;
        int transformSuccess=0, transformFailure=0;
        int boneSuccess=0, boneFailure=0, drawnPlayers=0;
        int memoryFallback=0, readyPlayers=0, frontPlayers=0, screenPlayers=0;
        // 坐标来源统计（每帧重置）：看看到底是哪一个解密链路在出货。
        int coordOk=0, coordFail=0;
        int coordA=0, coordB=0, coordMesh=0, coordRoot=0, coordUdp=0, coordEmu=0, coordBp=0;
        // v14：A(RelativeLocation) 与 B(ComponentToWorld.Translation) 都读到
        // 但相差 >1m 的实体数 / 最大偏差(cm)。这是「坐标被改写/加密」的直接证据。
        int coordAbMismatch=0;
        float coordAbMaxCm=0.0f;
        // 本帧世界坐标候选可用数（不再要求四元数/缩放合法，只看平移）。
        int coordRootValid=0, coordMeshValid=0;
        // >0 表示本帧存在「读到了坐标字段但全部被校验拒绝」的实体，
        // 是该账号坐标加密 / 状态位异常的强信号。
        int coordSuspect=0;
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

