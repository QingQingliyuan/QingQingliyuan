// ============================================================================
//  udp_socket_finder.h —— 从 /proc 里找出游戏进程的 UDP socket fd
//
//  为什么需要它：
//    DFM/TwT 两条抓包后端都支持「bind 到具体 socket」的精确模式：
//      - DFM: ioctl 0xC0304429（+0 版本=1、+4 pid、+8 target_fd）
//      - TwT: ioctl _IOWR('T',63,UdpCapBindReq)
//    不 bind 时驱动只能按 uid 粗匹配，同 uid 的其它 socket（登录、语音、
//    心跳）会一起进环，把环形 buffer 冲掉，真正带坐标的包反而被丢弃。
//
//  做法（纯 /proc，不需要 root，不需要 ptrace）：
//    1. 遍历 /proc/<pid>/fd/*，读 readlink，取形如 "socket:[123456]" 的 inode
//    2. 读 /proc/<pid>/net/udp 与 udp6，把 inode → {local_port, remote_port}
//    3. 挑一个「local_port != 0」的 UDP socket，优先已连接（remote_port != 0）
//       的那个；同一 inode 在多个 fd 上重复出现时取 fd 号最小的
//
//  找不到就返回 -1，调用方继续用 uid 粗匹配，不影响功能。
// ============================================================================
#pragma once

#include <cstdint>
#include <sys/types.h>
#include <vector>

namespace qingqingliyuan::udp
{

struct SocketCandidate
{
    int fd = -1;
    std::uint64_t inode = 0;
    std::uint16_t local_port = 0;
    std::uint16_t remote_port = 0;
    bool connected = false;
};

// 收集目标进程所有 UDP socket（按「已连接优先、端口非零优先、fd 小优先」排序）。
std::vector<SocketCandidate> FindUdpSockets(pid_t pid);

// 挑一个最像「游戏主通信 socket」的 fd；没有则返回 -1。
int PickGameUdpSocket(pid_t pid);

} // namespace qingqingliyuan::udp

