#include "driver/twt_udp_capture.h"

#include <android/log.h>
#include <atomic>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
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

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "QingQingliyuanTwT", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "QingQingliyuanTwT", __VA_ARGS__)

namespace qingqingliyuan::twt
{
namespace
{

bool ContainsIgnoreCase(const char *hay, const char *needle)
{
    if (!hay || !needle)
        return false;
    const size_t nlen = strlen(needle);
    if (nlen == 0)
        return true;
    for (const char *p = hay; *p; ++p)
    {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower(static_cast<unsigned char>(p[i])) ==
                   tolower(static_cast<unsigned char>(needle[i])))
            ++i;
        if (i == nlen)
            return true;
    }
    return false;
}

// 与 kernel.h / twt_client.cpp 同逻辑：遍历 /proc/self/fd，找 anon_inode:TwT_driver。
int FindDriverFd()
{
    DIR *dir = opendir("/proc/self/fd");
    if (dir == nullptr)
        return -1;

    int found = -1;
    const int selfFd = dirfd(dir);
    while (dirent *entry = readdir(dir))
    {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        const int cand = atoi(entry->d_name);
        if (cand < 0 || cand == selfFd)
            continue;

        char path[256]{};
        snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);

        char link[256]{};
        const ssize_t len = readlink(path, link, sizeof(link) - 1);
        if (len <= 0)
            continue;
        link[len] = '\0';

        if (strstr(link, "anon_inode:") != nullptr &&
            ContainsIgnoreCase(link, "TwT_driver"))
        {
            found = cand;
            break;
        }
    }
    closedir(dir);
    return found;
}

int InjectTwtFd(long *svc_ret_out = nullptr, int *svc_errno_out = nullptr)
{
    if (svc_ret_out)
        *svc_ret_out = -ENOSYS;
    if (svc_errno_out)
        *svc_errno_out = ENOSYS;
#if defined(__aarch64__)
    const char *const disableMagic = getenv("QQLY_NO_MAGIC_INSTALL");
    if (disableMagic != nullptr && strcmp(disableMagic, "1") == 0)
    {
        if (svc_ret_out)
            *svc_ret_out = -EPERM;
        if (svc_errno_out)
            *svc_errno_out = EPERM;
        return -1;
    }
    int fd_buf[2] = {-1, 0};
    register long x0 __asm__("x0") = static_cast<long>(TWT_INSTALL_MAGIC0);
    register long x1 __asm__("x1") = static_cast<long>(TWT_INSTALL_MAGIC1);
    register long x2 __asm__("x2") = static_cast<long>(TWT_INSTALL_CMD);
    register long x3 __asm__("x3") = reinterpret_cast<long>(&fd_buf[0]);
    register long x8 __asm__("x8") = __NR_reboot;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                     : "memory", "cc");
    const long svc_ret = x0;
    if (svc_ret_out)
        *svc_ret_out = svc_ret;
    int svc_err = 0;
    if (svc_ret < 0 && svc_ret >= -4095)
        svc_err = static_cast<int>(-svc_ret);
    if (svc_errno_out)
        *svc_errno_out = svc_err;
    const int out_fd = fd_buf[0];
    if (out_fd >= 0 && out_fd <= 65535 && fcntl(out_fd, F_GETFD) != -1)
        return out_fd;
    if (svc_errno_out && *svc_errno_out == 0)
        *svc_errno_out = ENODEV;
    return -1;
#else
    return -1;
#endif
}

bool TwtModulePresentInSysfs()
{
    return access("/sys/module/TwT", F_OK) == 0 ||
           access("/sys/kernel/btf/TwT", F_OK) == 0;
}

} // namespace

void UdpCapture::AttachBorrowedFd(int borrowed_fd)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (borrowed_fd < 0)
        return;
    if (fd_ >= 0 && !borrowed_fd_)
        close(fd_);
    fd_ = borrowed_fd;
    borrowed_fd_ = true;
    stats_.opened = true;
}

int UdpCapture::OpenLocked(bool allowHandshake)
{
    if (fd_ >= 0)
        return fd_;

    // v35: 三层获取 TwT fd，第 3 层（reboot 号 syscall 握手）默认关闭。
    //   1) /proc/self/fd 复用已存在的 anon_inode:TwT_driver
    //   2) 直接 open("/dev/TwT_driver") / open("/dev/TWT")
    //   3) aarch64 握手 svc #0 (142, 0x114514, 0x1919810, 0x2778, &fd)
    //      只有 allowHandshake 为真、且 QQLY_TWT_HANDSHAKE=1 才发。
    // 旧实现第 3 层无条件执行：KO 没挂钩时 142 落到厂商 reboot 实现，
    // 部分内核对 magic2 不做校验，于是「点开内核抓包」直接重启整机。
    // 现在默认路径一个 syscall 都不发，拿不到 fd 就回落用户态 AF_PACKET。
    int out_fd = FindDriverFd();
    if (out_fd >= 0)
    {
        LOGI("TwT fd adopted from /proc/self/fd: %d", out_fd);
        fd_ = out_fd;
        borrowed_fd_ = true;
        stats_.opened = true;
        return fd_;
    }

    static const char *const kDevPaths[] = {"/dev/TwT_driver", "/dev/TWT"};
    for (const char *dev : kDevPaths)
    {
        out_fd = open(dev, O_RDWR | O_CLOEXEC);
        if (out_fd >= 0)
        {
            LOGI("TwT fd opened via %s: %d", dev, out_fd);
            fd_ = out_fd;
            borrowed_fd_ = false;
            stats_.opened = true;
            return fd_;
        }
    }

    // ---- 第 3 层：reboot 号 syscall 握手（默认禁止） ----
    // 必须同时满足三个条件才发：
    //   a) 调用方显式允许（allowHandshake，仅「仅 TwT」后端传 true）
    //   b) TwtSyscallHooked() 探针确认该 syscall 已被 KO 接管
    //   c) 环境变量 QQLY_TWT_HANDSHAKE=1 二次确认
    // 只满足 a 不满足 b，就等于对未挂钩的原生 reboot 发魔术参数 ——
    // 那正是「点开内核抓包就重启」的来源。
    if (!allowHandshake)
    {
        stats_.last_errno = ENODEV;
        LOGE("TwT fd unavailable; handshake disabled (allowHandshake=0)");
        return -1;
    }
    const bool sysTwt = TwtModulePresentInSysfs();
    const bool hooked = TwtSyscallHooked();
    if (!sysTwt && !hooked)
    {
        stats_.last_errno = ENOSYS;
        LOGE("TwT handshake skipped: /sys/module/TwT & /sys/kernel/btf/TwT absent and reboot not hooked");
        return -1;
    }
    const char *const handshakeEnv = getenv("QQLY_TWT_HANDSHAKE");
    if (handshakeEnv != nullptr && strcmp(handshakeEnv, "0") == 0)
    {
        stats_.last_errno = ENOSYS;
        LOGE("TwT handshake disabled by QQLY_TWT_HANDSHAKE=0");
        return -1;
    }

    long svc_ret = 0;
    int svc_err = 0;
    out_fd = InjectTwtFd(&svc_ret, &svc_err);
    if (out_fd < 0)
        out_fd = FindDriverFd();
    if (out_fd >= 0)
    {
        LOGI("TwT fd installed via syscall 142 handshake: fd=%d svc_ret=%ld", out_fd, svc_ret);
        fd_ = out_fd;
        borrowed_fd_ = false;
        stats_.opened = true;
        stats_.last_errno = 0;
        return fd_;
    }

    stats_.last_errno = svc_err != 0 ? svc_err : ENODEV;
    LOGE("TwT fd unavailable (/proc/self/fd, /dev/TwT_driver, syscall 142 ret=%ld errno=%d:%s)",
         svc_ret, stats_.last_errno, strerror(stats_.last_errno));
    return -1;
}

bool UdpCapture::Open()
{
    std::lock_guard<std::mutex> lock(mutex_);
    // v35: Open() 是旧的无条件入口，永久禁止握手。
    return OpenLocked(false) >= 0;
}

bool UdpCapture::OpenWithoutHandshake()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return OpenLocked(false) >= 0;
}

bool TwtSyscallHooked()
{
    // 与 driver.cpp 的 RebootSyscallHooked() 同判据：KO 的 reboot_handler_pre
    // 无条件 return 0；未挂钩时原生 reboot 因 magic1 != 0xfee1dead 返回 -EINVAL。
    // 只有返回 0 才说明该 syscall 已被接管，可以安全发魔术参数。
#if defined(__aarch64__)
    errno = 0;
    const long rc = ::syscall(__NR_reboot, 0UL, 0UL, 0UL, nullptr);
    return rc == 0;
#else
    return false;
#endif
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
        if (!borrowed_fd_)
            close(fd_);
        fd_ = -1;
        borrowed_fd_ = false;
    }
    stats_.opened = false;
    stats_.running = false;
    stats_.exact_bound = false;
}

UdpCapture::~UdpCapture()
{
    Close();
}

bool UdpCapture::Enable(pid_t target_pid, uint16_t min_payload, uint16_t max_payload,
                        bool allow_handshake)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (OpenLocked(allow_handshake) < 0)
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

} // namespace qingqingliyuan::twt
