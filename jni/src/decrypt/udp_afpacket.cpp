#include "decrypt/udp_afpacket.h"

#include "decrypt/udp_socket_finder.h"

#include <android/log.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>

#define AF_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuanUdp", __VA_ARGS__)
#define AF_LOGW(...) \
    __android_log_print(ANDROID_LOG_WARN, "QingQingliyuanUdp", __VA_ARGS__)

namespace qingqingliyuan::udp
{
namespace
{

constexpr std::size_t kRecvBudget = 64 * 1024;
// v26：每块可读网卡单轮最多取这么多包，避免一块忙网卡吃满整批预算。
constexpr std::uint32_t kPerFdBatch = 16;

inline std::uint16_t ReadBe16(const std::uint8_t *p) noexcept
{
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                      static_cast<std::uint16_t>(p[1]));
}

} // namespace

AfPacketCapture::~AfPacketCapture()
{
    Close();
}

void AfPacketCapture::SetError(const char *format, ...)
{
    char buffer[192]{};
    va_list args;
    va_start(args, format);
    std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    error_ = buffer;
}

bool AfPacketCapture::IsOpen() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return !fds_.empty();
}

const char *AfPacketCapture::LastError() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return error_.c_str();
}

AfPacketStats AfPacketCapture::GetStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

void AfPacketCapture::Close()
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (int fd : fds_)
    {
        if (fd >= 0)
            ::close(fd);
    }
    fds_.clear();
    port_ = 0;
    ports_.clear();
    stats_.opened = false;
    stats_.bound_port = false;
    stats_.interfaces = 0;
}

bool AfPacketCapture::OpenOne(int ifindex)
{
    // AF_PACKET + SOCK_DGRAM：内核剥掉链路层头，read() 直接给 IP 包。
    const int fd = ::socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    if (fd < 0)
    {
        stats_.last_errno = errno;
        return false;
    }

    if (ifindex > 0)
    {
        sockaddr_ll addr{};
        addr.sll_family = AF_PACKET;
        addr.sll_protocol = htons(ETH_P_IP);
        addr.sll_ifindex = ifindex;
        if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        {
            const int err = errno;
            AF_LOGW("AF_PACKET bind ifindex=%d 失败 errno=%d（%s）",
                    ifindex, err, std::strerror(err));
            ::close(fd);
            stats_.last_errno = err;
            return false;
        }
    }

    // v26：改成完全非阻塞。旧值 SO_RCVTIMEO=20ms 是 v22 留下的，
    // 那时 Read() 对每块网卡串行 recv，没数据就等满 20ms；设备上
    // 十几块网卡（wlan0/rmnet/tun/dummy…）时单帧阻塞 300~450ms，
    // 而这条路径跑在渲染线程上，FPS 直接被压到 2。
    // 现在 0 超时 + MSG_DONTWAIT，没数据立刻 EAGAIN，由 poll() 选 fd。
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    fds_.push_back(fd);
    ++stats_.interfaces;
    return true;
}

bool AfPacketCapture::Open(std::int32_t pid)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!fds_.empty())
        return true;
    if (pid <= 0)
    {
        SetError("pid 无效");
        return false;
    }

    // 1) 先找游戏的 UDP 端口。找不到也继续开 socket（只是不收窄过滤），
    //    但把原因写进 LastError，面板能看见。
    const std::vector<SocketCandidate> sockets = FindUdpSockets(pid);
    port_ = 0;
    ports_.clear();
    if (!sockets.empty())
        port_ = sockets.front().local_port;
    for (const SocketCandidate &candidate : sockets)
    {
        if (candidate.local_port == 0)
            continue;
        if (std::find(ports_.begin(), ports_.end(), candidate.local_port) == ports_.end())
            ports_.push_back(candidate.local_port);
    }

    // 2) v22：每块网卡各开一个 socket，全部挂上。
    //    老实现只绑「第一个非 lo 网卡」，游戏走 VPN/tun（GameViewer 串流）或
    //    rmnet 数据口时一个包都收不到；未绑模式的 AF_PACKET 在部分内核上又
    //    只给 ptype_all 兜底，同样会漏。多 socket 是唯一稳的写法。
    int ifCount = 0;
    char ifNames[64] = {};
    for (unsigned int index = 1; index < 64; ++index)
    {
        char name[IF_NAMESIZE]{};
        if (!::if_indextoname(index, name))
            continue;
        if (std::strcmp(name, "lo") == 0)
            continue;
        if (OpenOne(static_cast<int>(index)))
        {
            ++ifCount;
            if (std::strlen(ifNames) + std::strlen(name) + 2 < sizeof(ifNames))
            {
                if (ifNames[0] != '\0')
                    std::strcat(ifNames, ",");
                std::strcat(ifNames, name);
            }
        }
    }
    // 一块都没绑上（可能网卡名特殊）→ 退回未绑 socket，至少收 ptype_all。
    if (fds_.empty())
        (void)OpenOne(0);
    if (fds_.empty())
    {
        const int err = stats_.last_errno ? stats_.last_errno : errno;
        SetError("socket(AF_PACKET) 失败 errno=%d (%s)；需要 CAP_NET_RAW（root）",
                 err, std::strerror(err));
        AF_LOGW("AF_PACKET open failed errno=%d (%s)", err, std::strerror(err));
        return false;
    }

    stats_.opened = true;
    stats_.bound_port = port_ != 0;
    stats_.game_port = port_;
    error_.clear();
    {
        char portList[192] = {};
        for (std::size_t i = 0; i < ports_.size() && i < 16; ++i)
        {
            char one[16]{};
            std::snprintf(one, sizeof(one), "%s%u", i ? "," : "",
                          static_cast<unsigned>(ports_[i]));
            if (std::strlen(portList) + std::strlen(one) + 1 < sizeof(portList))
                std::strcat(portList, one);
        }
        AF_LOGI("AF_PACKET opened: sockets=%zu ifaces=%d[%s] game_port=%u candidates=%zu ports=[%s]",
                fds_.size(), ifCount, ifNames, static_cast<unsigned>(port_),
                sockets.size(), portList);
    }
    if (port_ == 0)
    {
        SetError("已开 AF_PACKET，但没在 /proc/%d/net/udp 里找到游戏 UDP socket（暂不过滤端口）",
                 static_cast<int>(pid));
    }
    return true;
}

std::size_t AfPacketCapture::Read(std::vector<qingqingliyuan::twt::UdpCapPacket> &out,
                                  std::uint32_t max_packets)
{
    std::lock_guard<std::mutex> lock(mutex_);
    // v30: 必须先清空输出容器。旧实现直接 push_back，而调用方先前 resize(32)
    // 导致所有真实抓到的 UDP 包被追加到 index 32 之后，ProcessBatch(got) 只读到前 got 个全 0 空槽。
    out.clear();
    if (fds_.empty())
        return 0;
    if (buffer_.size() != kRecvBudget)
        buffer_.resize(kRecvBudget);

    // v26：先 0 超时 poll，只对真正可读的网卡 recv。
    // 旧实现「每块网卡 × perSocket」盲调 recv，是掉帧的直接原因。
    std::vector<struct pollfd> pfds;
    pfds.reserve(fds_.size());
    for (int fd : fds_)
    {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfds.push_back(pfd);
    }
    if (::poll(pfds.data(), pfds.size(), 0) <= 0)
        return 0;

    std::size_t produced = 0;
    // 端口过滤连续 4096 个包全不匹配时自动放开（游戏端口不在 /proc/net/udp
    // 里也照样能拿到包），避免「抓到 0」的假死状态。
    for (std::size_t socketIndex = 0;
         socketIndex < pfds.size() && produced < max_packets; ++socketIndex)
    {
        if ((pfds[socketIndex].revents & POLLIN) == 0)
            continue;
        const int fd = pfds[socketIndex].fd;
        for (std::uint32_t n = 0; n < kPerFdBatch && produced < max_packets; ++n)
        {
            const ssize_t got = ::recv(fd, buffer_.data(), buffer_.size(), MSG_DONTWAIT);
            if (got < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                    break;
                stats_.last_errno = errno;
                ++stats_.dropped;
                break;
            }
            if (got < 20)
                continue;

            ++stats_.read_packets;
            const std::uint8_t *ip = buffer_.data();
            const std::size_t ip_len = static_cast<std::size_t>(got);

            // IPv4 头：version/ihl
            const std::uint8_t version = ip[0] >> 4;
            const std::size_t ihl = static_cast<std::size_t>(ip[0] & 0x0F) * 4;
            if (version != 4 || ihl < 20 || ip_len < ihl + 8)
            {
                ++stats_.dropped;
                continue;
            }
            if (ip[9] != 17) // IPPROTO_UDP
            {
                ++stats_.dropped;
                continue;
            }
            // 非首分片没有 UDP 头，跳过
            const std::uint16_t frag = ReadBe16(ip + 6);
            if ((frag & 0x1FFF) != 0)
            {
                ++stats_.dropped;
                continue;
            }

            const std::uint8_t *udp = ip + ihl;
            const std::uint16_t src_port = ReadBe16(udp);
            const std::uint16_t dst_port = ReadBe16(udp + 2);
            const std::uint16_t udp_len = ReadBe16(udp + 4);
            if (udp_len < 8)
            {
                ++stats_.dropped;
                continue;
            }
            ++stats_.udp_packets;

            bool portHit = port_ == 0 || src_port == port_ || dst_port == port_;
            if (!portHit && !ports_.empty())
            {
                for (std::uint16_t candidate : ports_)
                {
                    if (src_port == candidate || dst_port == candidate)
                    {
                        portHit = true;
                        break;
                    }
                }
            }
            if (!portHit)
            {
                ++stats_.port_mismatch;
                // v45: 阈值 4096 → 512。设备上非游戏 UDP 约 30 包/秒，4096 要等 2 分多钟
                // 才放开过滤，真机实测表现为「一直等待 UDP 包」；512 包约 15~20 秒。
                if (port_ != 0 && stats_.port_mismatch >= 512 &&
                    stats_.matched == 0)
                {
                    AF_LOGW("端口过滤 %u 连续 %llu 个包不匹配 → 关闭端口过滤",
                            static_cast<unsigned>(port_),
                            static_cast<unsigned long long>(stats_.port_mismatch));
                    port_ = 0;
                    stats_.bound_port = false;
                }
                else
                {
                    ++stats_.dropped;
                    continue;
                }
            }

            std::size_t payload_len = static_cast<std::size_t>(udp_len) - 8;
            const std::size_t available = ip_len - ihl - 8;
            if (payload_len > available)
                payload_len = available;
            if (payload_len == 0)
                continue;

            qingqingliyuan::twt::UdpCapPacket packet{};
            packet.src_ip = 0;
            packet.dst_ip = 0;
            std::memcpy(&packet.src_ip, ip + 12, 4);
            std::memcpy(&packet.dst_ip, ip + 16, 4);
            packet.src_port = src_port;
            packet.dst_port = dst_port;
            packet.flags = 0;
            if (payload_len > qingqingliyuan::twt::kUdpCapMaxPayload)
            {
                payload_len = qingqingliyuan::twt::kUdpCapMaxPayload;
                packet.flags |= qingqingliyuan::twt::kUdpCapFlagTrunc;
                ++stats_.truncated;
            }
            packet.payload_len = static_cast<std::uint16_t>(payload_len);
            std::memcpy(packet.payload, udp + 8, payload_len);

            out.push_back(packet);
            ++stats_.matched;
            ++produced;
        }
    }
    return produced;
}

} // namespace qingqingliyuan::udp
