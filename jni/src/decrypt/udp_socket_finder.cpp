#include "decrypt/udp_socket_finder.h"

#include <android/log.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <string>
#include <unordered_map>
#include <unistd.h>
#include <vector>

#define SF_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuanUdp", __VA_ARGS__)
#define SF_LOGW(...) \
    __android_log_print(ANDROID_LOG_WARN, "QingQingliyuanUdp", __VA_ARGS__)

namespace qingqingliyuan::udp
{
namespace
{

// "socket:[123456]" → 123456
bool ParseSocketInode(const char *link, std::uint64_t &inode)
{
    if (!link)
        return false;
    const char *open = std::strchr(link, '[');
    if (!open)
        return false;
    char *end = nullptr;
    const unsigned long long value = std::strtoull(open + 1, &end, 10);
    if (!end || *end != ']' || value == 0)
        return false;
    inode = static_cast<std::uint64_t>(value);
    return true;
}

// /proc/<pid>/net/udp 行格式（空白分隔）：
//   sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
//   local_address = "0100007F:1F90"（小端 hex IP:端口）
bool ParseNetUdpFile(const char *path,
                     std::unordered_map<std::uint64_t, SocketCandidate> &out)
{
    FILE *file = std::fopen(path, "r");
    if (!file)
        return false;

    char line[512];
    bool any = false;
    // 跳过表头
    if (!std::fgets(line, sizeof(line), file))
    {
        std::fclose(file);
        return false;
    }
    while (std::fgets(line, sizeof(line), file))
    {
        // 真实行（内核 net/ipv4/udp.c）：
        //   "sl: local rem st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ..."
        unsigned int sl = 0, state = 0, txq = 0, rxq = 0;
        unsigned int tr = 0, tm = 0, retr = 0, uid = 0, timeout = 0;
        unsigned long long inode = 0;
        char local[64]{}, remote[64]{};
        if (std::sscanf(line,
                        "%u: %63s %63s %x %x:%x %x:%x %x %u %u %llu",
                        &sl, local, remote, &state, &txq, &rxq, &tr, &tm,
                        &retr, &uid, &timeout, &inode) != 12)
            continue;
        if (inode == 0)
            continue;

        const auto port_of = [](const char *addr) -> std::uint16_t {
            const char *colon = std::strrchr(addr, ':');
            if (!colon)
                return 0;
            return static_cast<std::uint16_t>(
                std::strtoul(colon + 1, nullptr, 16));
        };
        const auto ip_of = [](const char *addr) -> std::uint32_t {
            const char *colon = std::strrchr(addr, ':');
            if (!colon)
                return 0;
            const std::string ip(addr, static_cast<std::size_t>(colon - addr));
            return static_cast<std::uint32_t>(std::strtoul(ip.c_str(), nullptr, 16));
        };

        SocketCandidate candidate{};
        candidate.inode = inode;
        candidate.local_port = port_of(local);
        candidate.remote_port = port_of(remote);
        candidate.connected =
            candidate.remote_port != 0 && ip_of(remote) != 0;
        out[inode] = candidate;
        any = true;
    }
    std::fclose(file);
    return any;
}

} // namespace

std::vector<SocketCandidate> FindUdpSockets(pid_t pid)
{
    std::vector<SocketCandidate> result;
    if (pid <= 0)
        return result;

    // inode → {local_port, remote_port, connected}
    std::unordered_map<std::uint64_t, SocketCandidate> sockets;
    char path[128]{};
    std::snprintf(path, sizeof(path), "/proc/%d/net/udp", pid);
    ParseNetUdpFile(path, sockets);
    std::snprintf(path, sizeof(path), "/proc/%d/net/udp6", pid);
    ParseNetUdpFile(path, sockets);
    if (sockets.empty())
        return result;

    // fd → inode
    std::snprintf(path, sizeof(path), "/proc/%d/fd", pid);
    DIR *dir = opendir(path);
    if (!dir)
        return result;

    std::unordered_map<std::uint64_t, int> inode_to_fd;
    while (dirent *entry = readdir(dir))
    {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        char link_path[256]{};
        std::snprintf(link_path, sizeof(link_path), "%s/%s", path,
                      entry->d_name);
        char link[256]{};
        const ssize_t len = readlink(link_path, link, sizeof(link) - 1);
        if (len <= 0)
            continue;
        link[len] = '\0';
        std::uint64_t inode = 0;
        if (!ParseSocketInode(link, inode))
            continue;
        const int fd = std::atoi(entry->d_name);
        auto it = inode_to_fd.find(inode);
        if (it == inode_to_fd.end() || fd < it->second)
            inode_to_fd[inode] = fd;
    }
    closedir(dir);

    for (const auto &pair : inode_to_fd)
    {
        auto socket = sockets.find(pair.first);
        if (socket == sockets.end())
            continue;
        SocketCandidate candidate = socket->second;
        candidate.fd = pair.second;
        if (candidate.local_port == 0)
            continue;
        result.push_back(candidate);
    }

    // 排序：已连接优先 → 远端端口非零优先 → fd 小优先
    std::sort(result.begin(), result.end(),
              [](const SocketCandidate &a, const SocketCandidate &b) {
                  if (a.connected != b.connected)
                      return a.connected;
                  if (a.remote_port != b.remote_port)
                      return a.remote_port > b.remote_port;
                  return a.fd < b.fd;
              });
    return result;
}

int PickGameUdpSocket(pid_t pid)
{
    const std::vector<SocketCandidate> sockets = FindUdpSockets(pid);
    if (sockets.empty())
    {
        SF_LOGW("no UDP socket found for pid=%d (/proc/%d/net/udp)",
                pid, pid);
        return -1;
    }

    const SocketCandidate &best = sockets.front();
    SF_LOGI("game UDP socket: fd=%d inode=%llu local=%u remote=%u connected=%d "
            "(candidates=%zu)",
            best.fd, static_cast<unsigned long long>(best.inode),
            static_cast<unsigned>(best.local_port),
            static_cast<unsigned>(best.remote_port),
            best.connected ? 1 : 0, sockets.size());
    return best.fd;
}

} // namespace qingqingliyuan::udp

