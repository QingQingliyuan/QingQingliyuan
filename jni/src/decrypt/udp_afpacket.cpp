#include "decrypt/udp_afpacket.h"

#include "decrypt/udp_socket_finder.h"

#include <android/log.h>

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
#include <sys/socket.h>
#include <sys/types.h>

#define AF_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "JoJoUdp", __VA_ARGS__)
#define AF_LOGW(...) \
    __android_log_print(ANDROID_LOG_WARN, "JoJoUdp", __VA_ARGS__)

namespace jojo::udp
{
namespace
{

constexpr std::size_t kRecvBudget = 64 * 1024;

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
    return fd_ >= 0;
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
    if (fd_ >= 0)
    {
        ::close(fd_);
        fd_ = -1;
    }
    port_ = 0;
    stats_.opened = false;
    stats_.bound_port = false;
}

bool AfPacketCapture::Open(std::int32_t pid)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ >= 0)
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
    if (!sockets.empty())
        port_ = sockets.front().local_port;

    // 2) AF_PACKET + SOCK_DGRAM：内核剥掉链路层头，read() 直接给 IP 包。
    //    ETH_P_IP 只收 IPv4；UDP over IPv6 走不了这条，够用且更省。
    const int fd = ::socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    if (fd < 0)
    {
        const int err = errno;
        stats_.last_errno = err;
        SetError("socket(AF_PACKET) 失败 errno=%d (%s)；需要 CAP_NET_RAW（root）",
                 err, std::strerror(err));
        AF_LOGW("AF_PACKET open failed errno=%d (%s)", err, std::strerror(err));
        return false;
    }

    // 3) 绑到第一个非 lo 的可用网卡。绑不上就保持未绑（内核会给所有网卡）。
    int ifindex = 0;
    for (unsigned int index = 1; index < 64 && ifindex == 0; ++index)
    {
        char name[IF_NAMESIZE]{};
        if (!::if_indextoname(index, name))
            continue;
        if (std::strcmp(name, "lo") == 0)
            continue;
        ifindex = static_cast<int>(index);
    }
    if (ifindex > 0)
    {
        sockaddr_ll addr{};
        addr.sll_family = AF_PACKET;
        addr.sll_protocol = htons(ETH_P_IP);
        addr.sll_ifindex = ifindex;
        if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        {
            // 绑不上不致命：不绑的 raw socket 仍能收到全部网卡的包。
            AF_LOGW("AF_PACKET bind ifindex=%d 失败 errno=%d（继续用未绑模式）",
                    ifindex, errno);
        }
    }

    // 4) 设超时，避免 Read 阻塞渲染线程。
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 20000; // 20 ms
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    fd_ = fd;
    stats_.opened = true;
    stats_.bound_port = port_ != 0;
    stats_.game_port = port_;
    error_.clear();
    AF_LOGI("AF_PACKET opened: fd=%d ifindex=%d game_port=%u candidates=%zu",
            fd_, ifindex, static_cast<unsigned>(port_), sockets.size());
    if (port_ == 0)
    {
        SetError("已开 AF_PACKET，但没在 /proc/%d/net/udp 里找到游戏 UDP socket（暂不过滤端口）",
                 static_cast<int>(pid));
    }
    return true;
}

std::size_t AfPacketCapture::Read(std::vector<jojo::twt::UdpCapPacket> &out,
                                  std::uint32_t max_packets)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ < 0)
        return 0;
    if (buffer_.size() != kRecvBudget)
        buffer_.resize(kRecvBudget);

    std::size_t produced = 0;
    for (std::uint32_t n = 0; n < max_packets; ++n)
    {
        const ssize_t got = ::recv(fd_, buffer_.data(), buffer_.size(), 0);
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

        if (port_ != 0 && src_port != port_ && dst_port != port_)
        {
            ++stats_.dropped;
            continue;
        }

        std::size_t payload_len = static_cast<std::size_t>(udp_len) - 8;
        const std::size_t available = ip_len - ihl - 8;
        if (payload_len > available)
            payload_len = available;
        if (payload_len == 0)
            continue;

        jojo::twt::UdpCapPacket packet{};
        packet.src_ip = 0;
        packet.dst_ip = 0;
        std::memcpy(&packet.src_ip, ip + 12, 4);
        std::memcpy(&packet.dst_ip, ip + 16, 4);
        packet.src_port = src_port;
        packet.dst_port = dst_port;
        packet.flags = 0;
        if (payload_len > jojo::twt::kUdpCapMaxPayload)
        {
            payload_len = jojo::twt::kUdpCapMaxPayload;
            packet.flags |= jojo::twt::kUdpCapFlagTrunc;
            ++stats_.truncated;
        }
        packet.payload_len = static_cast<std::uint16_t>(payload_len);
        std::memcpy(packet.payload, udp + 8, payload_len);

        out.push_back(packet);
        ++stats_.matched;
        ++produced;
    }
    return produced;
}

} // namespace jojo::udp