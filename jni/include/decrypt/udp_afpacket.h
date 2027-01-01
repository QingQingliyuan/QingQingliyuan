// ============================================================================
//  udp_afpacket.h —— UDP 抓包的用户态后端（AF_PACKET，不碰内核模块）
//
//  为什么需要它：
//    原来的两条后端（TwT / DFM）都走 ioctl，进程在纯 proc-mem 模式下
//    没有驱动 fd，udp_pipeline 会直接停用（"内核驱动未连接"）。但抓包
//    这件事本身不需要内核模块：root 下的 AF_PACKET raw socket 就能拿到
//    本机网卡上的 IP 包，按 UDP 端口过滤即可。
//
//  做法（全部用户态，无 ioctl、无 syscall 注入）：
//    1. PickGameUdpSocket(pid) 从 /proc/<pid>/net/udp{,6} + /proc/<pid>/fd
//       拿到游戏的 local_port（已连接优先）
//    2. socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP)) —— SOCK_DGRAM 时
//       内核已剥掉以太网头，收到的就是 IP 头开始
//    3. 收包后解析 IPv4 头（ihl、分片）+ UDP 头，按
//       dst_port == local_port || src_port == local_port 过滤
//    4. payload 拷进 twt::UdpCapPacket（复用同一结构，管线逻辑不用改）
//
//  权限：CAP_NET_RAW（root 下天然具备）。socket 创建失败会把 errno 写进
//  LastError()，不静默吞掉。
// ============================================================================
#pragma once

#include "driver/twt_udp_capture.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace qingqingliyuan::udp
{

struct AfPacketStats
{
    bool opened = false;
    bool bound_port = false;
    int interfaces = 0;               // 成功挂上的网卡数（多网卡同时收）
    std::uint64_t read_packets = 0;   // 从 socket 收到的 IP 包数
    std::uint64_t udp_packets = 0;    // 其中是 UDP 的
    std::uint64_t matched = 0;        // 端口命中、真正交给管线的
    std::uint64_t truncated = 0;      // payload 超过 kUdpCapMaxPayload 被截断
    std::uint64_t dropped = 0;        // 非目标端口 / 非首分片 / 解析失败
    std::uint64_t port_mismatch = 0;  // 端口不匹配丢弃数（用于自动关过滤）
    int last_errno = 0;
    std::uint16_t game_port = 0;
};

class AfPacketCapture
{
public:
    AfPacketCapture() = default;
    ~AfPacketCapture();
    AfPacketCapture(const AfPacketCapture &) = delete;
    AfPacketCapture &operator=(const AfPacketCapture &) = delete;

    // 打开 raw socket 并解析目标进程的 UDP 端口。失败时 LastError() 有原因。
    bool Open(std::int32_t pid);
    void Close();
    bool IsOpen() const;

    // 读一批，最多 max_packets 个；返回实际写入 out 的包数（端口命中的）。
    std::size_t Read(std::vector<qingqingliyuan::twt::UdpCapPacket> &out,
                     std::uint32_t max_packets);

    AfPacketStats GetStats() const;
    const char *LastError() const;

private:
    void SetError(const char *format, ...);
    bool OpenOne(int ifindex);

    mutable std::mutex mutex_;
    std::vector<int> fds_;
    std::uint16_t port_ = 0;
    // v45: 游戏在 /proc/<pid>/net/udp{,6} 里可能有多个 UDP socket（大厅/语音/战斗各一个），
    // 真正承载协议流的未必是排序第一的那个。过滤时命中任意候选端口即放行。
    std::vector<std::uint16_t> ports_;
    AfPacketStats stats_{};
    std::string error_;
    std::vector<std::uint8_t> buffer_;
};

} // namespace qingqingliyuan::udp
