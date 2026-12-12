#include "driver/twt_udp_capture.h"

#include <android/log.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

// TwT 驱动的 fd 安装通道：reboot 号 syscall 的四个魔数。
// 取自 kernel.h 的 c_driver 构造函数：MY_CALL(0x114514, 0x1919810, 0x2778, &fd)。
#ifndef __NR_reboot
#if defined(__aarch64__)
#define __NR_reboot 142
#else
#define __NR_reboot 169
#endif
#endif

#define TWT_INSTALL_MAGIC0 0x114514UL
#define TWT_INSTALL_MAGIC1 0x1919810UL
#define TWT_INSTALL_CMD    0x2778UL

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "JoJoTwT", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "JoJoTwT", __VA_ARGS__)

namespace jojo::twt
{
namespace
{

// 与 kernel.h 的 getFd 同逻辑：遍历 /proc/self/fd，找 anon_inode:TwT_driver。
// 驱动若已由别的进程/别的实例安装过，就走这条兜底。
int FindDriverFd()
{
    DIR *dir = opendir("/proc/self/fd");
    if (dir == nullptr)
        return -1;

    int found = -1;
    while (dirent *entry = readdir(dir))
    {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char path[256]{};
        snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);

        char link[256]{};
        const ssize_t len = readlink(path, link, sizeof(link) - 1);
        if (len <= 0)
            continue;
        link[len] = '\0';

        if (strstr(link, "TwT_driver") != nullptr &&
            strstr(link, "anon_inode:") != nullptr)
        {
            found = atoi(entry->d_name);
            break;
        }
    }
    closedir(dir);
    return found;
}

} // namespace

int UdpCapture::OpenLocked()
{
    if (fd_ >= 0)
        return fd_;

    int out_fd = -1;
    errno = 0;
    const long ret = syscall(__NR_reboot,
                             TWT_INSTALL_MAGIC0,
                             TWT_INSTALL_MAGIC1,
                             TWT_INSTALL_CMD,
                             &out_fd);
    if (out_fd < 0)
    {
        // 安装失败不一定是错：驱动可能已被本进程早先装过，走 fd 兜底
        out_fd = FindDriverFd();
        if (out_fd < 0)
        {
            stats_.last_errno = errno;
            LOGE("TwT install failed: ret=%ld errno=%d, no anon_inode fallback",
                 ret, errno);
            return -1;
        }
        LOGI("TwT fd recovered from /proc/self/fd: %d", out_fd);
    }
    else
    {
        LOGI("TwT driver installed: fd=%d (syscall ret=%ld)", out_fd, ret);
    }

    fd_ = out_fd;
    stats_.opened = true;
    return fd_;
}

bool UdpCapture::Open()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return OpenLocked() >= 0;
}

bool UdpCapture::IsOpen() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return fd_ >= 0;
}

int UdpCapture::Handle() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return fd_;
}

void UdpCapture::Close()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ >= 0)
    {
        if (stats_.running)
        {
            errno = 0;
            ioctl(fd_, TWT_UDP_CAP_STOP_CMD, 0);
        }
        close(fd_);
        fd_ = -1;
    }
    stats_.opened = false;
    stats_.running = false;
    stats_.exact_bound = false;
}

UdpCapture::~UdpCapture()
{
    Close();
}

bool UdpCapture::Enable(pid_t target_pid, uint16_t min_payload, uint16_t max_payload)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (OpenLocked() < 0)
        return false;
    if (target_pid <= 0)
    {
        stats_.last_errno = EINVAL;
        ++stats_.enable_errors;
        return false;
    }

    UdpCapInitReq req{};
    req.pid = target_pid;
    req.min_payload = min_payload;
    req.max_payload = max_payload;

    errno = 0;
    if (ioctl(fd_, TWT_UDP_CAP_ENABLE_CMD, &req) != 0)
    {
        stats_.last_errno = errno;
        ++stats_.enable_errors;
        LOGE("UDP_CAP_ENABLE failed: pid=%d errno=%d", target_pid, errno);
        return false;
    }

    stats_.running = true;
    stats_.exact_bound = false;
    stats_.captured = 0;
    stats_.overflow = 0;
    LOGI("UDP capture enabled: pid=%d min=%u max=%u",
         target_pid, min_payload, max_payload);
    return true;
}

bool UdpCapture::BindFd(pid_t target_pid, int target_fd)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ < 0 || !stats_.running)
    {
        stats_.last_errno = EBADF;
        return false;
    }
    if (target_pid <= 0 || target_fd < 0)
    {
        stats_.last_errno = EINVAL;
        return false;
    }

    UdpCapBindReq req{};
    req.version = kUdpCapBindAbiVersion;
    req.pid = target_pid;
    req.target_fd = target_fd;

    errno = 0;
    if (ioctl(fd_, TWT_UDP_CAP_BIND_FD_CMD, &req) != 0)
    {
        stats_.last_errno = errno;
        LOGE("UDP_CAP_BIND_FD failed: pid=%d fd=%d errno=%d",
             target_pid, target_fd, errno);
        return false;
    }

    stats_.exact_bound = true;
    LOGI("UDP capture bound: pid=%d fd=%d generation=%llu cutover=%llu",
         target_pid, target_fd,
         static_cast<unsigned long long>(req.out_generation),
         static_cast<unsigned long long>(req.out_cutover_ns));
    return true;
}

size_t UdpCapture::Read(std::vector<UdpCapPacket> &out, uint32_t max_packets)
{
    out.clear();
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ < 0 || !stats_.running)
        return 0;
    if (max_packets == 0)
        return 0;
    if (max_packets > kUdpCapReadMax)
        max_packets = kUdpCapReadMax;

    out.resize(max_packets);

    UdpCapReadV2Req req{};
    req.version = kUdpCapReadAbiVersion;
    req.buf = reinterpret_cast<uint64_t>(out.data());
    req.max_count = max_packets;

    errno = 0;
    if (ioctl(fd_, TWT_UDP_CAP_READ_V2_CMD, &req) != 0)
    {
        // v2 失败退回 v1（老驱动只实现 61）
        UdpCapReadReq v1{};
        v1.buf = reinterpret_cast<uint64_t>(out.data());
        v1.max_count = max_packets;
        errno = 0;
        if (ioctl(fd_, TWT_UDP_CAP_READ_CMD, &v1) != 0)
        {
            stats_.last_errno = errno;
            ++stats_.read_errors;
            out.clear();
            return 0;
        }
        // v21: out_count 由内核填写，必须夹到 [0, max_packets] 再 resize ——
        // 驱动回坏值时直接 resize(0xFFFFFFFF) 会把进程撑爆。
        const uint32_t v1_count =
            v1.out_count > max_packets ? max_packets : v1.out_count;
        out.resize(v1_count);
        stats_.overflow = v1.overflow;
        stats_.captured = v1.captured;
        stats_.exact_bound = false;
    }
    else
    {
        const uint32_t v2_count =
            req.out_count > max_packets ? max_packets : req.out_count;
        out.resize(v2_count);
        stats_.overflow = req.overflow;
        stats_.captured = req.captured;
        stats_.exact_bound = (req.out_flags & kUdpCapStateExactBound) != 0;
        stats_.running = (req.out_flags & kUdpCapStateRunning) != 0;
    }

    for (const UdpCapPacket &packet : out)
    {
        ++stats_.read_packets;
        stats_.read_bytes += packet.payload_len;
        if (packet.flags & kUdpCapFlagTrunc)
            ++stats_.truncated;
    }
    return out.size();
}

bool UdpCapture::Stop()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ < 0)
        return false;

    errno = 0;
    const bool ok = ioctl(fd_, TWT_UDP_CAP_STOP_CMD, 0) == 0;
    if (!ok)
        stats_.last_errno = errno;
    stats_.running = false;
    stats_.exact_bound = false;
    LOGI("UDP capture stop: %s", ok ? "ok" : "failed");
    return ok;
}

Stats UdpCapture::GetStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

void UdpCapture::ResetStats()
{
    std::lock_guard<std::mutex> lock(mutex_);
    const bool opened = stats_.opened;
    const bool running = stats_.running;
    stats_ = {};
    stats_.opened = opened;
    stats_.running = running;
}

UdpCapture &Shared()
{
    static UdpCapture instance;
    return instance;
}

} // namespace jojo::twt
