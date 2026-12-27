// ============================================================================
//  paradise_driver.cpp —— QingQingliyuan 驱动后端 DFM 实现草案
//
//  对应头文件：paradise_driver.h（替换 jni/include/driver/driver.h）
//  编译：与 paradise 版同一套 ndk-build 参数，仅需在 Android.mk 里换源文件。
//
//  设计要点
//   1. fd 安装只走一条路：syscall(142, 0x44464D50, 0x504D4644, 0, &fd)。
//      Paradise 的 0x7A3B9C4D/0x2F8E1D6B 在 dfm61.ko 里 0 命中，已彻底移除。
//   2. 读走 0xC0204403；写不走 ioctl —— DFM 的 42 条 ioctl 里没有"写目标进程
//      内存"，写能力挂在 process_mem_fops.write（KO 0x725c）上，即
//      0xC0284424 拿到的 fd 上做 pwrite64。详见 README 第 3 节。
//   3. 所有 ioctl buffer 都有 static_assert 尺寸闸门；布局未闭合的在头文件里
//      用 #error 挡住，不允许带病上线。
//   4. 高级功能（陀螺仪/隐藏/硬件断点/FPR-GPR/PAC/UDP）保留签名、返回 false，
//      保证调用方零改动且不崩。
// ============================================================================
#include "driver.h"

#include <algorithm>
#include <android/log.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
//  系统调用号
// ---------------------------------------------------------------------------
#ifndef __NR_reboot
#if defined(__aarch64__) || defined(__arm__)
#define __NR_reboot 142
#elif defined(__x86_64__)
#define __NR_reboot 169
#elif defined(__i386__)
#define __NR_reboot 88
#elif defined(SYS_reboot)
#define __NR_reboot SYS_reboot
#else
#error "__NR_reboot 无法确定，请补架构分支"
#endif
#endif

#define DRIVER_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuan", __VA_ARGS__)
#define DRIVER_LOGE(...) \
    __android_log_print(ANDROID_LOG_ERROR, "QingQingliyuan", __VA_ARGS__)
#define DRIVER_LOGW(...) \
    __android_log_print(ANDROID_LOG_WARN, "QingQingliyuan", __VA_ARGS__)

// 单次 pwrite 上限：KO process_mem_rw_core@0x7aac 是 `cmp x25,#1,lsl#12`
// 超过 0x1000 直接返回 -E2BIG(-7)，所以用户态必须切片。
static constexpr size_t kDfmWriteChunk = 0x1000;

namespace
{

bool IsDecimalName(const char *name)
{
    if (!name || *name == '\0')
        return false;
    for (const char *cursor = name; *cursor != '\0'; ++cursor)
    {
        if (!std::isdigit(static_cast<unsigned char>(*cursor)))
            return false;
    }
    return true;
}

bool HasExactCmdline(pid_t pid, const char *expected)
{
    if (pid <= 0 || !expected || *expected == '\0')
        return false;

    char path[64]{};
    std::snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    FILE *file = std::fopen(path, "rb");
    if (!file)
        return false;

    char command[256]{};
    const std::size_t length = std::fread(command, 1, sizeof(command) - 1, file);
    std::fclose(file);
    command[length] = '\0';
    return std::strcmp(command, expected) == 0;
}

pid_t FindProcessByCmdline(const char *name)
{
    DIR *directory = opendir("/proc");
    if (!directory)
        return 0;

    pid_t selected = 0;
    while (dirent *entry = readdir(directory))
    {
        if (!IsDecimalName(entry->d_name))
            continue;
        const pid_t candidate =
            static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
        if (candidate > selected && HasExactCmdline(candidate, name))
            selected = candidate;
    }
    closedir(directory);
    return selected;
}

uintptr_t FindModuleBaseInMaps(pid_t pid, const char *name)
{
    if (pid <= 0 || !name || *name == '\0')
        return 0;

    char path[64]{};
    std::snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    std::ifstream maps(path);
    if (!maps.is_open())
        return 0;

    const std::string wanted(name);
    uintptr_t base = 0;
    std::string line;
    while (std::getline(maps, line))
    {
        const std::size_t slash = line.find('/');
        if (slash == std::string::npos)
            continue;

        const std::string mappedPath = line.substr(slash);
        const std::size_t nameSlash = mappedPath.find_last_of('/');
        if (nameSlash == std::string::npos ||
            mappedPath.compare(nameSlash + 1, std::string::npos, wanted) != 0)
            continue;

        unsigned long long start = 0;
        if (std::sscanf(line.c_str(), "%llx-", &start) != 1)
            continue;
        if (base == 0 || static_cast<uintptr_t>(start) < base)
            base = static_cast<uintptr_t>(start);
    }
    return base;
}

} // namespace

// ---------------------------------------------------------------------------
//  fd 安装（v27）
//
//  安全前提 —— 上一轮整机重启的根因，必须保留：
//    aarch64 上 142 就是 __NR_reboot。dfm61.ko 用 sys_call_table 替换把它换成
//    reboot_handler_pre（无条件 return 0）。但 KO **没挂上** 时，同样的调用会
//    落到真 reboot 分支 —— 参数对不上返回 -EINVAL，一旦撞上就整机重启。
//
//  所以顺序被钉死：
//    1) 复用 /proc/self/fd 里已经装好的 fd（纯只读，零 syscall）
//    2) /sys/module 与 /proc/modules 都查不到模块 -> 直接放弃，一个 syscall 不发
//    3) syscall(142, 0, 0, 0, NULL) 探针：返回 0 才说明 142 已被 KO 接管
//    4) 只有探针通过才对 142 发魔术参数
//    5) 142 不可用时，遍历 payload 实测的其它被替换 syscall 号
//  每一步被拒都打印原因，日志里能直接看出卡在哪一格。
// ---------------------------------------------------------------------------
namespace
{
bool ContainsIgnoreCase(const char *hay, const char *needle)
{
    if (!hay || !needle)
        return false;
    const std::size_t nlen = std::strlen(needle);
    if (nlen == 0)
        return true;
    for (const char *p = hay; *p != '\0'; ++p)
    {
        std::size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               std::tolower(static_cast<unsigned char>(p[i])) ==
                   std::tolower(static_cast<unsigned char>(needle[i])))
        {
            ++i;
        }
        if (i == nlen)
            return true;
    }
    return false;
}

bool LooksLikeDfmFd(const char *link)
{
    if (link == nullptr)
        return false;
    const char *anon = std::strstr(link, "anon_inode:");
    if (anon == nullptr)
        return false;
    return ContainsIgnoreCase(anon, "dfm");
}

bool LooksLikeTwtFd(const char *link)
{
    if (link == nullptr)
        return false;
    const char *anon = std::strstr(link, "anon_inode:");
    if (anon == nullptr)
        return false;
    return ContainsIgnoreCase(anon, "TwT_driver");
}

constexpr unsigned long kDfmMagic0 = 0x44464D50UL;  // "DFMP"
constexpr unsigned long kDfmMagic1 = 0x504D4644UL;  // "PMFD"
constexpr unsigned long kTwtMagic0 = 0x114514UL;
constexpr unsigned long kTwtMagic1 = 0x1919810UL;
constexpr unsigned long kTwtInstallCmd = 0x2778UL;
constexpr uint64_t kTwtAddrMask = TWT_ADDR_MASK_48;
constexpr uint64_t kTwtPtrUntagMask = TWT_PTR_UNTAG_MASK;
constexpr std::size_t kTwtMaxXfer = 4u * 1024u * 1024u;
constexpr int kMaxPlausibleFd = 65535;

inline uint64_t NormalizeTwtTargetAddr(uintptr_t rawAddr)
{
    // 先清理指针高 8 位 TBI tag，再按 kernel_utf8.h 语义施加 48-bit 地址掩码
    const uint64_t untagged = static_cast<uint64_t>(rawAddr) & kTwtPtrUntagMask;
    return untagged & kTwtAddrMask;
}

inline uint64_t UntagTargetPtr(uintptr_t rawAddr)
{
    return static_cast<uint64_t>(rawAddr) & kTwtPtrUntagMask;
}

void LogTwtIoctlFailureThrottled(const char *op, int twtFd, pid_t targetPid,
                                 uintptr_t rawAddr, uint64_t cleanAddr,
                                 std::size_t size, int err)
{
    static std::atomic<uint64_t> s_failCount{0};
    const uint64_t n = s_failCount.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n <= 8 || (n % 512) == 0)
    {
        DRIVER_LOGW("TwT %s failed (#%llu): fd=%d pid=%d raw=0x%llX addr48=0x%llX "
                    "len=%zu errno=%d(%s)",
                    op,
                    static_cast<unsigned long long>(n),
                    twtFd,
                    static_cast<int>(targetPid),
                    static_cast<unsigned long long>(rawAddr),
                    static_cast<unsigned long long>(cleanAddr),
                    size,
                    err,
                    std::strerror(err));
    }
}

// payload _sensor_3d5fb0.asm 里 syscall_install_handler 的替换表（142 单独处理）。
constexpr long kMagicSyscallCandidates[] = {
    18, 38, 42, 163, 164,
    244, 245, 246, 247, 248, 249, 250, 251, 252,
    253, 254, 255, 256, 257, 258, 259};

bool CheckModulesList(const char *const *names, std::size_t count)
{
    for (std::size_t i = 0; i < count; ++i)
    {
        char sysPath[128]{};
        std::snprintf(sysPath, sizeof(sysPath), "/sys/module/%s", names[i]);
        if (::access(sysPath, F_OK) == 0)
            return true;
    }
    FILE *modules = std::fopen("/proc/modules", "r");
    if (modules == nullptr)
        return false;
    char line[512]{};
    bool hit = false;
    while (!hit && std::fgets(line, sizeof(line), modules) != nullptr)
    {
        // 取第一列模块名。内核里的名字常是 dfm61 / twt_driver 这类带后缀的，
        // 旧实现要求「名字后紧跟空格」，dfm61 直接被漏判 —— 于是刷了驱动
        // 仍然报 not-loaded，界面根本起不来。现在按前缀（忽略大小写）匹配。
        char token[64]{};
        std::size_t n = 0;
        while (n + 1 < sizeof(token) && line[n] != '\0' && line[n] != ' ' &&
               line[n] != '\t' && line[n] != '\n')
        {
            token[n] = line[n];
            ++n;
        }
        token[n] = '\0';
        if (n == 0)
            continue;
        for (std::size_t i = 0; i < count; ++i)
        {
            const std::size_t len = std::strlen(names[i]);
            if (len == 0 || n < len)
                continue;
            bool prefix = true;
            for (std::size_t k = 0; k < len; ++k)
            {
                if (std::tolower(static_cast<unsigned char>(token[k])) !=
                    std::tolower(static_cast<unsigned char>(names[i][k])))
                {
                    prefix = false;
                    break;
                }
            }
            if (prefix)
            {
                hit = true;
                break;
            }
        }
    }
    std::fclose(modules);
    return hit;
}

struct TwtProbeSnapshot
{
    bool sys_module_twt = false;
    bool sys_btf_twt = false;
    bool dev_twt_driver = false;
    bool dev_twt_short = false;
    bool proc_modules_twt = false;

    bool any() const
    {
        return sys_module_twt || sys_btf_twt || dev_twt_driver ||
               dev_twt_short || proc_modules_twt;
    }
};

TwtProbeSnapshot CaptureTwtProbeSnapshot()
{
    TwtProbeSnapshot snap{};
    // v1.57+ 刷入后模块名是大小写混合的 "TwT"（sysfs 区分大小写，且常从 /proc/modules 隐藏），
    // /sys/module/TwT 与 /sys/kernel/btf/TwT 是最稳定的两个有效探测点。
    snap.sys_module_twt = ::access("/sys/module/TwT", F_OK) == 0;
    snap.sys_btf_twt = ::access("/sys/kernel/btf/TwT", F_OK) == 0;
    snap.dev_twt_driver = ::access("/dev/TwT_driver", F_OK) == 0;
    snap.dev_twt_short = ::access("/dev/TWT", F_OK) == 0;
    static const char *const kTwtModules[] = {
        "twt", "TwT", "TWT", "twt_driver", "TwT_driver", "TWT_driver"};
    snap.proc_modules_twt = CheckModulesList(kTwtModules, 6);
    return snap;
}

bool DfmModuleLoaded()
{
    static const char *const kDfmModules[] = {"dfm"};
    return CheckModulesList(kDfmModules, 1);
}

bool TwtModuleLoaded()
{
    return CaptureTwtProbeSnapshot().any();
}

bool ModuleLoaded()
{
    return TwtModuleLoaded() || DfmModuleLoaded();
}

bool FdIsValidHandle(int candidate)
{
    if (candidate < 0 || candidate > kMaxPlausibleFd)
        return false;
    return ::fcntl(candidate, F_GETFD) != -1;
}

int FindAdoptedTwtFd()
{
    DIR *dir = ::opendir("/proc/self/fd");
    if (dir == nullptr)
        return -1;
    int found = -1;
    const int selfFd = ::dirfd(dir);
    while (dirent *entry = ::readdir(dir))
    {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        const int candidate = std::atoi(entry->d_name);
        if (candidate < 0 || candidate == selfFd)
            continue;
        char path[256]{};
        std::snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);
        char link[256]{};
        const ssize_t len = ::readlink(path, link, sizeof(link) - 1);
        if (len <= 0)
            continue;
        link[len] = 0;
        if (!LooksLikeTwtFd(link))
            continue;
        if (!FdIsValidHandle(candidate))
            continue;
        found = candidate;
        DRIVER_LOGI("TwT fd adopted from /proc/self/fd: %d (%s)", found, link);
        break;
    }
    ::closedir(dir);
    return found;
}

int InjectTwtDriverFd(long *svc_ret_out = nullptr, int *svc_errno_out = nullptr)
{
    if (svc_ret_out)
        *svc_ret_out = -ENOSYS;
    if (svc_errno_out)
        *svc_errno_out = ENOSYS;
#if defined(__aarch64__)
    const char *const disableMagic = std::getenv("QQLY_NO_MAGIC_INSTALL");
    if (disableMagic != nullptr && std::strcmp(disableMagic, "1") == 0)
    {
        if (svc_ret_out)
            *svc_ret_out = -EPERM;
        if (svc_errno_out)
            *svc_errno_out = EPERM;
        return -1;
    }
    // 对齐 kernel_utf8.h: MY_CALL(0x114514, 0x1919810, 0x2778, &fd)
    // 留出 8 字节缓冲兼容 4B/8B 回写，避免高 32 位 0xFF 污染成负数。
    int fd_buf[2] = {-1, 0};
    register long x0 __asm__("x0") = static_cast<long>(kTwtMagic0);
    register long x1 __asm__("x1") = static_cast<long>(kTwtMagic1);
    register long x2 __asm__("x2") = static_cast<long>(kTwtInstallCmd);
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
    if (out_fd >= 0 && out_fd <= kMaxPlausibleFd && FdIsValidHandle(out_fd))
    {
        return out_fd;
    }
    if (svc_errno_out && *svc_errno_out == 0)
        *svc_errno_out = (out_fd < 0) ? ENODEV : EBADF;
    return -1;
#else
    return -1;
#endif
}

pid_t ReadTgidForTid(pid_t tid)
{
    if (tid <= 0)
        return 0;
    char path[64]{};
    std::snprintf(path, sizeof(path), "/proc/%d/status", tid);
    FILE *file = std::fopen(path, "r");
    if (!file)
        return 0;
    char line[256]{};
    pid_t tgid = 0;
    while (std::fgets(line, sizeof(line), file) != nullptr)
    {
        if (std::strncmp(line, "Tgid:", 5) == 0)
        {
            tgid = static_cast<pid_t>(std::strtol(line + 5, nullptr, 10));
            break;
        }
    }
    std::fclose(file);
    return tgid;
}

// 0xC020442A dfm_capabilities：buffer {u32 op=1; ...} 共 0x20，返回 0 才是真 DFM fd。
// 证据：_sensor_3d5fb0.asm 0x3D6390-0x3D63B4（Q0 清零 -> str w8=1 -> ioctl）
bool DfmFdIsLive(int candidate)
{
    if (candidate < 0 || candidate > kMaxPlausibleFd)
        return false;
    uint8_t probe[0x20]{};
    *reinterpret_cast<uint32_t *>(probe) = 1u;
    errno = 0;
    const long rc = ::syscall(__NR_ioctl, candidate, DFM_IOCTL_DFM_CAPABILITIES, probe);
    return rc == 0;
}

// 142 安全探针：KO 的 reboot_handler_pre 无条件 return 0；
// 未挂钩时原生 reboot 因为 magic1 != 0xfee1dead 返回 -EINVAL。
bool RebootSyscallHooked()
{
    errno = 0;
    const long rc = ::syscall(__NR_reboot, 0UL, 0UL, 0UL, nullptr);
    return rc == 0;
}

int FindAdoptedDfmFd()
{
    DIR *dir = ::opendir("/proc/self/fd");
    if (dir == nullptr)
    {
        DRIVER_LOGW("DFM fd probe: opendir(/proc/self/fd) failed errno=%d", errno);
        return -1;
    }
    int found = -1;
    while (dirent *entry = ::readdir(dir))
    {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        char path[256]{};
        std::snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);
        char link[256]{};
        const ssize_t len = ::readlink(path, link, sizeof(link) - 1);
        if (len <= 0)
            continue;
        link[len] = 0;
        if (!LooksLikeDfmFd(link))
            continue;
        const int candidate = std::atoi(entry->d_name);
        if (!DfmFdIsLive(candidate))
        {
            DRIVER_LOGW("DFM fd candidate %d (%s) failed capabilities probe",
                        candidate, link);
            continue;
        }
        found = candidate;
        DRIVER_LOGI("DFM fd adopted from /proc/self/fd: %d (%s)", found, link);
        break;
    }
    ::closedir(dir);
    return found;
}

int TryMagicInstall(long nr)
{
    int out_fd = -1;
    errno = 0;
    const long rc = ::syscall(nr, kDfmMagic0, kDfmMagic1, 0UL, &out_fd);
    if (rc != 0)
    {
        DRIVER_LOGI("magic install nr=%ld rejected: rc=%ld errno=%d", nr, rc, errno);
        return -1;
    }
    if (out_fd < 0 || out_fd > kMaxPlausibleFd)
    {
        DRIVER_LOGI("magic install nr=%ld returned implausible fd=%d", nr, out_fd);
        return -1;
    }
    if (!DfmFdIsLive(out_fd))
    {
        DRIVER_LOGI("magic install nr=%ld fd=%d failed capabilities probe", nr, out_fd);
        ::close(out_fd);
        return -1;
    }
    DRIVER_LOGI("DFM fd installed via syscall %ld: %d", nr, out_fd);
    return out_fd;
}
} // namespace

void paradise_driver::set_twt_diag(int err, const char *fmt, ...)
{
    std::lock_guard<std::mutex> lock(diag_mutex_);
    twt_last_errno_ = err;
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(twt_diag_, sizeof(twt_diag_), fmt, args);
    va_end(args);
}

void paradise_driver::set_dfm_diag(int err, const char *fmt, ...)
{
    std::lock_guard<std::mutex> lock(diag_mutex_);
    dfm_last_errno_ = err;
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(dfm_diag_, sizeof(dfm_diag_), fmt, args);
    va_end(args);
}

const char *paradise_driver::twt_status_summary() const
{
    thread_local char s_buf[224];
    std::lock_guard<std::mutex> lock(diag_mutex_);
    if (twt_fd >= 0 && std::strncmp(twt_diag_, "connected", 9) != 0)
    {
        std::snprintf(s_buf, sizeof(s_buf), "connected(fd=%d)", twt_fd);
        return s_buf;
    }
    std::snprintf(s_buf, sizeof(s_buf), "%s", twt_diag_);
    return s_buf;
}

const char *paradise_driver::dfm_status_summary() const
{
    thread_local char s_buf[224];
    std::lock_guard<std::mutex> lock(diag_mutex_);
    if (fd >= 0 && std::strncmp(dfm_diag_, "connected", 9) != 0)
    {
        std::snprintf(s_buf, sizeof(s_buf), "connected(fd=%d)", fd);
        return s_buf;
    }
    std::snprintf(s_buf, sizeof(s_buf), "%s", dfm_diag_);
    return s_buf;
}

const char *paradise_driver::probe_diagnostic() const
{
    thread_local char s_buf[448];
    std::lock_guard<std::mutex> lock(diag_mutex_);
    std::snprintf(s_buf, sizeof(s_buf), "twt=%s dfm=%s", twt_diag_, dfm_diag_);
    return s_buf;
}

void paradise_driver::publish_twt_fd(int new_fd, bool owned, const char *via)
{
    if (new_fd < 0)
        return;
    if (twt_fd >= 0 && twt_fd != new_fd && twt_fd_owned_)
        ::close(twt_fd);

    twt_fd = new_fd;
    twt_fd_owned_ = owned;
    twt_read_v2_unsupported_ = false;
    // 主读取路径与 UDP 支路始终共享同一个 twt_fd，并清除历史探测失败锁死标志
    twt_udp_.AttachBorrowedFd(twt_fd);
    twt_udp_probe_failed_ = false;
    twt_udp_probe_errno_ = 0;

    // 切入 TwT 内核读写后，若之前降级打开过 /proc/<pid>/mem，立即释放避免残留句柄
    {
        std::lock_guard<std::mutex> lock(proc_mem_mutex);
        if (proc_mem_fd >= 0 && !proc_mem_is_dfm)
            close_proc_mem_fd_locked();
    }

    set_twt_diag(0, "connected(fd=%d,via=%s)", twt_fd, via ? via : "twt");
    backend_generation_.fetch_add(1, std::memory_order_acq_rel);
}

int paradise_driver::install_dfm_fd()
{
    // 1) 外部已经装好的 fd，直接复用（完全只读）
    const int adopted = FindAdoptedDfmFd();
    if (adopted >= 0)
    {
        set_dfm_diag(0, "connected(fd=%d,via=proc_self_fd)", adopted);
        return adopted;
    }

    // 2) DFM 模块不在 -> 不发 DFM 魔术 syscall
    const bool sysDfm = ::access("/sys/module/dfm", F_OK) == 0;
    if (!DfmModuleLoaded())
    {
        set_dfm_diag(ENODEV, "not-connected(absent:sys_dfm=%d,proc_mod=0)",
                     sysDfm ? 1 : 0);
        DRIVER_LOGI("DFM install skipped: /sys/module 与 /proc/modules 里没有 dfm");
        return -1;
    }

    const char *const disableMagic = std::getenv("QQLY_NO_MAGIC_INSTALL");
    if (disableMagic != nullptr && std::strcmp(disableMagic, "1") == 0)
    {
        set_dfm_diag(EPERM, "not-connected(disabled:QQLY_NO_MAGIC_INSTALL=1)");
        DRIVER_LOGE("DFM install skipped: QQLY_NO_MAGIC_INSTALL=1");
        return -1;
    }

    // 3) 142 安全探针：只有确认已被 KO 接管才敢发魔术
    if (RebootSyscallHooked())
    {
        DRIVER_LOGI("reboot syscall 142 hooked by KO, safe to send magic");
        const int installed = TryMagicInstall(__NR_reboot);
        if (installed >= 0)
        {
            set_dfm_diag(0, "connected(fd=%d,via=syscall142)", installed);
            return installed;
        }
    }
    else
    {
        DRIVER_LOGW("reboot syscall 142 not hooked (native -EINVAL), skipping 142");
    }

    // 4) payload 实测的其它替换槽
    for (const long nr : kMagicSyscallCandidates)
    {
        const int installed = TryMagicInstall(nr);
        if (installed >= 0)
        {
            set_dfm_diag(0, "connected(fd=%d,via=syscall%ld)", installed, nr);
            return installed;
        }
    }

    const int lastErr = errno != 0 ? errno : ENOSYS;
    set_dfm_diag(lastErr, "not-connected(handshake_failed:sys_dfm=%d,errno=%d:%s)",
                 sysDfm ? 1 : 0, lastErr, std::strerror(lastErr));
    DRIVER_LOGE("DFM install failed: module loaded but no syscall slot accepted the magic (errno=%d)",
                lastErr);
    return -1;
}

int paradise_driver::install_twt_fd(bool &owned_out, char *via_out, size_t via_len)
{
    owned_out = false;
    if (via_out && via_len > 0)
        via_out[0] = '\0';

    // 1) /proc/self/fd 复用已存在的 anon_inode:TwT_driver
    int handle = FindAdoptedTwtFd();
    if (handle >= 0)
    {
        owned_out = false;
        if (via_out && via_len > 0)
            std::snprintf(via_out, via_len, "proc_self_fd");
        return handle;
    }

    // 2) 直接打开字符设备节点（部分 TwT 构建会暴露 /dev/TwT_driver）
    int devOpenErrno = 0;
    static const char *const kDevPaths[] = {"/dev/TwT_driver", "/dev/TWT"};
    for (const char *dev : kDevPaths)
    {
        errno = 0;
        handle = ::open(dev, O_RDWR | O_CLOEXEC);
        if (handle >= 0)
        {
            DRIVER_LOGI("TwT fd opened via %s: %d", dev, handle);
            owned_out = true;
            if (via_out && via_len > 0)
                std::snprintf(via_out, via_len, "%s", dev);
            return handle;
        }
        if (errno != ENOENT && devOpenErrno == 0)
            devOpenErrno = errno;
    }

    const TwtProbeSnapshot snap = CaptureTwtProbeSnapshot();
    const char *const disableMagic = std::getenv("QQLY_NO_MAGIC_INSTALL");
    if (disableMagic != nullptr && std::strcmp(disableMagic, "1") == 0)
    {
        set_twt_diag(EPERM,
                     "not-connected(no_magic=1,sys_TwT=%d,btf_TwT=%d,dev=%d/%d,proc_mod=%d)",
                     snap.sys_module_twt ? 1 : 0,
                     snap.sys_btf_twt ? 1 : 0,
                     snap.dev_twt_driver ? 1 : 0,
                     snap.dev_twt_short ? 1 : 0,
                     snap.proc_modules_twt ? 1 : 0);
        errno = EPERM;
        return -1;
    }

    // 3) aarch64 TwT 握手 svc #0 (142, 0x114514, 0x1919810, 0x2778, &fd)
    //    对齐 kernel_utf8.h MY_CALL + getFd("TwT_driver") 兜底。
    //    注意：真机 TwT.ko 只拦截魔数 (0x114514, 0x1919810)，对 (0,0,0,NULL) 放行给原生
    //    sys_reboot 返回 -EINVAL，因此必须以 /sys/module/TwT、/sys/kernel/btf/TwT 等
    //    模块探测点作为核心准入判据；模块完全不存在且 probe142!=0 时不盲发魔数，防止重启。
    const char *const forceHandshake = std::getenv("QQLY_TWT_FORCE_HANDSHAKE");
    const bool hooked = RebootSyscallHooked();
    const int probe142Err = hooked ? 0 : errno;
    const bool force = forceHandshake != nullptr && std::strcmp(forceHandshake, "1") == 0;
    if (!snap.any() && !hooked && !force)
    {
        const int err = devOpenErrno != 0 ? devOpenErrno : ENODEV;
        set_twt_diag(err,
                     "not-connected(absent:sys_TwT=0,btf_TwT=0,dev=0/0,proc_mod=0,probe142_errno=%d)",
                     probe142Err);
        DRIVER_LOGW("TwT handshake skipped: no TwT module (/sys/module/TwT,/sys/kernel/btf/TwT) "
                    "and syscall 142 probe errno=%d",
                    probe142Err);
        errno = err;
        return -1;
    }

    long svcRet = 0;
    int svcErrno = 0;
    handle = InjectTwtDriverFd(&svcRet, &svcErrno);
    if (handle >= 0)
    {
        DRIVER_LOGI("TwT fd installed via syscall 142 handshake: fd=%d svc_ret=%ld "
                    "(sys_TwT=%d btf_TwT=%d)",
                    handle, svcRet,
                    snap.sys_module_twt ? 1 : 0,
                    snap.sys_btf_twt ? 1 : 0);
        owned_out = true;
        if (via_out && via_len > 0)
            std::snprintf(via_out, via_len, "syscall142");
        return handle;
    }

    // 对齐 kernel_utf8.h c_driver(): MY_CALL 后若 fd < 0，再扫一次 /proc/self/fd
    handle = FindAdoptedTwtFd();
    if (handle >= 0)
    {
        DRIVER_LOGI("TwT fd adopted from /proc/self/fd right after MY_CALL: fd=%d svc_ret=%ld",
                    handle, svcRet);
        owned_out = true;
        if (via_out && via_len > 0)
            std::snprintf(via_out, via_len, "syscall142+proc_fd");
        return handle;
    }

    const int finalErr = svcErrno != 0 ? svcErrno : (devOpenErrno != 0 ? devOpenErrno : ENODEV);
    set_twt_diag(finalErr,
                 "not-connected(handshake_failed:sys_TwT=%d,btf_TwT=%d,dev=%d/%d,proc_mod=%d,"
                 "dev_errno=%d,svc142_ret=%ld,errno=%d:%s)",
                 snap.sys_module_twt ? 1 : 0,
                 snap.sys_btf_twt ? 1 : 0,
                 snap.dev_twt_driver ? 1 : 0,
                 snap.dev_twt_short ? 1 : 0,
                 snap.proc_modules_twt ? 1 : 0,
                 devOpenErrno,
                 svcRet,
                 finalErr,
                 std::strerror(finalErr));
    DRIVER_LOGW("TwT install failed: sys_TwT=%d btf_TwT=%d dev=%d/%d proc_mod=%d "
                "dev_errno=%d svc142_ret=%ld errno=%d(%s)",
                snap.sys_module_twt ? 1 : 0,
                snap.sys_btf_twt ? 1 : 0,
                snap.dev_twt_driver ? 1 : 0,
                snap.dev_twt_short ? 1 : 0,
                snap.proc_modules_twt ? 1 : 0,
                devOpenErrno,
                svcRet,
                finalErr,
                std::strerror(finalErr));
    errno = finalErr;
    return -1;
}

bool paradise_driver::twt_ioctl_locked(unsigned long cmd, void *arg) const
{
    if (twt_fd < 0)
    {
        errno = EBADF;
        return false;
    }
    std::lock_guard<std::mutex> lock(twt_io_mutex_);
    errno = 0;
    return ::ioctl(twt_fd, cmd, arg) == 0;
}

int paradise_driver::twt_ioctl_int_locked(unsigned long cmd, void *arg) const
{
    if (twt_fd < 0)
    {
        errno = EBADF;
        return -1;
    }
    std::lock_guard<std::mutex> lock(twt_io_mutex_);
    errno = 0;
    return ::ioctl(twt_fd, cmd, arg);
}

void paradise_driver::ensure_connected()
{
    // 模式：0=auto(TwT 优先 -> DFM), 1=proc-only, 2=dfm, 3=twt-only
    // 未设置 QQLY_DRIVER_MODE 时默认 auto(0)，不依赖启动脚本导出。
    int mode = 0;
    const char *requestedMode = std::getenv("QQLY_DRIVER_MODE");
    if (requestedMode != nullptr && *requestedMode != '\0')
    {
        if (std::strcmp(requestedMode, "proc") == 0 ||
            std::strcmp(requestedMode, "1") == 0)
        {
            mode = 1;
        }
        else if (std::strcmp(requestedMode, "dfm") == 0 ||
                 std::strcmp(requestedMode, "paradise") == 0)
        {
            mode = 2;
        }
        else if (std::strcmp(requestedMode, "twt") == 0 ||
                 std::strcmp(requestedMode, "TWT") == 0 ||
                 std::strcmp(requestedMode, "TwT") == 0 ||
                 std::strcmp(requestedMode, "3") == 0)
        {
            mode = 3;
        }
        else if (std::strcmp(requestedMode, "kernel") == 0 ||
                 std::strcmp(requestedMode, "auto") == 0 ||
                 std::strcmp(requestedMode, "2") == 0)
        {
            mode = 0;
        }
    }

    configured_mode_ = mode;
    fd = -1;
    twt_fd = -1;
    twt_fd_owned_ = false;

    if (mode == 1)
    {
        set_twt_diag(0, "not-connected(disabled:mode=proc)");
        set_dfm_diag(0, "not-connected(disabled:mode=proc)");
    }
    else if (mode == 0)
    {
        // auto 模式：先探测 TwT 模块与握手，成功即锁定 TwT kernel 并共享 fd 给 UDP 支路；
        // TwT 未就绪时再尝试 DFM。
        bool owned = false;
        char via[64]{};
        const int openedTwt = install_twt_fd(owned, via, sizeof(via));
        if (openedTwt >= 0)
        {
            publish_twt_fd(openedTwt, owned, via);
            set_dfm_diag(0, "not-connected(skipped:twt_active)");
        }
        else
        {
            fd = install_dfm_fd();
            if (fd >= 0)
                backend_generation_.fetch_add(1, std::memory_order_acq_rel);
        }
    }
    else if (mode == 3)
    {
        set_dfm_diag(0, "not-connected(skipped:mode=twt)");
        bool owned = false;
        char via[64]{};
        const int openedTwt = install_twt_fd(owned, via, sizeof(via));
        if (openedTwt >= 0)
            publish_twt_fd(openedTwt, owned, via);
    }
    else if (mode == 2)
    {
        fd = install_dfm_fd();
        if (fd >= 0)
        {
            set_twt_diag(0, "not-connected(skipped:mode=dfm)");
            backend_generation_.fetch_add(1, std::memory_order_acq_rel);
        }
        else
        {
            // 兼容旧版 QingQingliyuan.sh 写死的 export QQLY_DRIVER_MODE=${QQLY_DRIVER_MODE:-dfm}：
            // 当本机根本无 dfm 模块而 TwT 模块已加载时，自动探测并握手激活 TwT，避免卡在 module-only -> proc-mem。
            const char *const strictEnv = std::getenv("QQLY_STRICT_DRIVER_MODE");
            const bool strictMode = strictEnv != nullptr && std::strcmp(strictEnv, "1") == 0;
            if (!strictMode && !DfmModuleLoaded() && TwtModuleLoaded())
            {
                DRIVER_LOGW("QQLY_DRIVER_MODE=dfm had no dfm module while TwT module is loaded; "
                            "auto-probing TwT handshake");
                bool owned = false;
                char via[64]{};
                const int openedTwt = install_twt_fd(owned, via, sizeof(via));
                if (openedTwt >= 0)
                {
                    char combinedVia[96]{};
                    std::snprintf(combinedVia, sizeof(combinedVia), "auto_from_dfm:%s", via);
                    publish_twt_fd(openedTwt, owned, combinedVia);
                }
            }
            else
            {
                set_twt_diag(0, "not-connected(skipped:mode=dfm)");
            }
        }
    }

    if (mode != 1 && fd < 0 && twt_fd < 0)
    {
        DRIVER_LOGE("No kernel driver (TwT/DFM) connected, falling back to pure C mode "
                    "(mode=%d %s)",
                    mode, probe_diagnostic());
    }

    DRIVER_LOGI("%s memory backend selected (mode=%d twt_fd=%d dfm_fd=%d gen=%u)",
                backend_name(), mode, twt_fd, fd, backend_generation());
}

bool paradise_driver::activate_kernel_driver(const char *reason)
{
    if (twt_fd >= 0 || fd >= 0)
        return true;
    if (configured_mode_ == 1)
        return false;

    const char *const tag = (reason && *reason) ? reason : "gate";

    // 1) 优先尝试 TwT 模块与握手
    if (TwtModuleLoaded() || configured_mode_ != 2 || !DfmModuleLoaded())
    {
        bool owned = false;
        char via[64]{};
        const int openedTwt = install_twt_fd(owned, via, sizeof(via));
        if (openedTwt >= 0)
        {
            char taggedVia[96]{};
            std::snprintf(taggedVia, sizeof(taggedVia), "%s:%s", tag, via);
            publish_twt_fd(openedTwt, owned, taggedVia);
            if (this->pid > 0)
                initialize(this->pid);
            DRIVER_LOGI("driver activated via %s: backend=%s twt_fd=%d gen=%u",
                        tag, backend_name(), twt_fd, backend_generation());
            return true;
        }
    }

    // 2) 再尝试 DFM
    if (configured_mode_ != 3 && DfmModuleLoaded())
    {
        const int openedDfm = install_dfm_fd();
        if (openedDfm >= 0)
        {
            fd = openedDfm;
            backend_generation_.fetch_add(1, std::memory_order_acq_rel);
            if (this->pid > 0)
                initialize(this->pid);
            DRIVER_LOGI("driver activated via %s: backend=%s dfm_fd=%d gen=%u",
                        tag, backend_name(), fd, backend_generation());
            return true;
        }
    }

    DRIVER_LOGW("activate_kernel_driver(%s) failed: %s", tag, probe_diagnostic());
    return false;
}

// ---------------------------------------------------------------------------
//  v27/v31 三态驱动探测（门禁用，同时支持 DFM 与 TwT）
//    DFM 或 TwT fd 已在手    -> FdReady
//    /proc/self/fd 有活 fd   -> FdReady
//    模块/设备在但 fd 拿不到 -> ModuleOnly
//    都不存在                -> NotLoaded
// ---------------------------------------------------------------------------
DriverState paradise_driver::probe_kernel_driver() const
{
    if (fd >= 0 || twt_fd >= 0)
        return DriverState::FdReady;

    DIR *dir = ::opendir("/proc/self/fd");
    if (dir != nullptr)
    {
        bool live = false;
        const int selfFd = ::dirfd(dir);
        while (dirent *entry = ::readdir(dir))
        {
            if (live)
                break;
            if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
                continue;
            const int candidate = std::atoi(entry->d_name);
            if (candidate < 0 || candidate == selfFd)
                continue;
            char path[256]{};
            std::snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);
            char link[256]{};
            const ssize_t len = ::readlink(path, link, sizeof(link) - 1);
            if (len <= 0)
                continue;
            link[len] = 0;
            if (LooksLikeDfmFd(link) && DfmFdIsLive(candidate))
            {
                DRIVER_LOGI("driver probe: live DFM fd %d -> %s", candidate, link);
                live = true;
            }
            else if (LooksLikeTwtFd(link) && FdIsValidHandle(candidate))
            {
                DRIVER_LOGI("driver probe: live TwT fd %d -> %s", candidate, link);
                live = true;
            }
        }
        ::closedir(dir);
        if (live)
            return DriverState::FdReady;
    }

    return ModuleLoaded() ? DriverState::ModuleOnly : DriverState::NotLoaded;
}

bool paradise_driver::is_any_kernel_driver_present() const
{
    return probe_kernel_driver() != DriverState::NotLoaded;
}

// ---------------------------------------------------------------------------
//  构造 / 析构
// ---------------------------------------------------------------------------
paradise_driver::paradise_driver()
    : pid(0),
      fd(-1),
      twt_fd(-1),
      twt_fd_owned_(false),
      twt_read_v2_unsupported_(false),
      twt_touch_inited_(false),
      udp_fd(-1),
      udp_syscall_number(-1),
      proc_mem_fd(-1),
      proc_mem_pid(0),
      proc_mem_is_dfm(false)
{
    ensure_connected();
}

paradise_driver::~paradise_driver()
{
    twt_udp_.Close();
    {
        std::lock_guard<std::mutex> lock(proc_mem_mutex);
        close_proc_mem_fd_locked();
    }
    if (udp_fd >= 0)
    {
        close(udp_fd);
        udp_fd = -1;
    }
    if (twt_fd >= 0)
    {
        if (twt_fd_owned_)
            close(twt_fd);
        twt_fd = -1;
        twt_fd_owned_ = false;
    }
    if (fd >= 0)
    {
        close(fd);
        fd = -1;
    }
}

void paradise_driver::close_proc_mem_fd_locked()
{
    if (proc_mem_fd >= 0)
    {
        close(proc_mem_fd);
        proc_mem_fd = -1;
    }
    proc_mem_pid = 0;
    proc_mem_is_dfm = false;
}

// ---------------------------------------------------------------------------
//  写句柄：0xC0284424 优先，失败回退 /proc/<pid>/mem
// ---------------------------------------------------------------------------
int paradise_driver::ensure_proc_mem_fd(pid_t target_pid)
{
    std::lock_guard<std::mutex> lock(proc_mem_mutex);
    if (target_pid <= 0)
        return -1;
    if (proc_mem_pid == target_pid && proc_mem_fd >= 0)
        return proc_mem_fd;

    close_proc_mem_fd_locked();

    // 第一档：DFM 内核 process_mem fd（绕 /proc 权限与 SELinux）
    if (fd >= 0)
    {
        dfm_open_process_mem_cmd cmd{};
        cmd.op = 1;
        cmd.pid = target_pid;
        cmd.fd = -1;
        // 注意：+0x0C 既是入参也是出参。用户态 _aim_5120e4.c:1177-1195 的原始
        // 写法是 memset 后 LODWORD(v515[1]) = -1（+0x08），并不预置 +0x0C；
        // 这里预置 1000 只是为了在"内核没回写"时能被下面的校验识别出来。
        cmd.timeout_ms = 1000;
        cmd.token0 = 0;
        cmd.token1 = 0;

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_OPEN_PROCESS_MEM, &cmd));
        // 四重校验（对齐 _aim_5120e4.c:1195 的原始判定）：
        //   fd 非负且是合法 fd 号 / 内核回写 timeout=1000 / 两个 token 均非 0
        // 少任何一条都说明这不是真的 process_mem 句柄，宁可退回 /proc。
        if (result == 0 &&
            cmd.fd >= 0 && cmd.fd < 65536 &&
            cmd.timeout_ms == 1000 &&
            cmd.token0 != 0 && cmd.token1 != 0)
        {
            proc_mem_fd = cmd.fd;
            proc_mem_pid = target_pid;
            proc_mem_is_dfm = true;
            DRIVER_LOGI("DFM process_mem opened for pid %d: fd=%d token=%llx/%llx",
                        target_pid, proc_mem_fd,
                        static_cast<unsigned long long>(cmd.token0),
                        static_cast<unsigned long long>(cmd.token1));
            return proc_mem_fd;
        }
        DRIVER_LOGE("DFM process_mem open rejected: ret=%d fd=%d timeout=%u "
                    "token0=%llx token1=%llx errno=%d",
                    result, cmd.fd, cmd.timeout_ms,
                    static_cast<unsigned long long>(cmd.token0),
                    static_cast<unsigned long long>(cmd.token1), errno);
    }

    // 第二档：/proc/<pid>/mem
    char path[64]{};
    std::snprintf(path, sizeof(path), "/proc/%d/mem", target_pid);
    const int memoryFd = open(path, O_RDWR | O_CLOEXEC);
    if (memoryFd < 0)
    {
        DRIVER_LOGE("open %s failed: errno=%d", path, errno);
        return -1;
    }

    proc_mem_fd = memoryFd;
    proc_mem_pid = target_pid;
    proc_mem_is_dfm = false;
    DRIVER_LOGI("proc-mem opened for pid %d", target_pid);
    return proc_mem_fd;
}

void paradise_driver::initialize(pid_t target_pid)
{
    this->pid = target_pid;
    // TwT 读写全走 ioctl，无需预打开 /proc/<pid>/mem
    if (target_pid > 0 && twt_fd < 0)
        ensure_proc_mem_fd(target_pid);
}

// ---------------------------------------------------------------------------
//  进程 / 模块查询
// ---------------------------------------------------------------------------
pid_t paradise_driver::get_pid(const char *name)
{
    if (!name || *name == '\0')
        return 0;

    if (twt_fd >= 0)
    {
        char buf[0x100]{};
        std::snprintf(buf, sizeof(buf), "%s", name);
        twt_request_cmd req{};
        req.pid = 0;
        req.addr = 0;
        req.buffer = buf;
        req.size = 0; // kernel_utf8.h get_name_pid: size 必须保持 0
        if (twt_ioctl_locked(TWT_IOCTL_GET_PID, &req) && req.pid > 0)
            return req.pid;
        const int err = errno;
        DRIVER_LOGW("TwT GET_PID(%s) ioctl miss/fail: ret_pid=%d errno=%d(%s), fallback /proc",
                    name, static_cast<int>(req.pid), err, std::strerror(err));
        return FindProcessByCmdline(name);
    }

    if (fd >= 0)
    {
        dfm_get_pid_cmd cmd{};
        strncpy(cmd.name, name, sizeof(cmd.name) - 1);
        cmd.pid = -1;

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_GET_PID, &cmd));
        if (result == 0 && cmd.pid > 0)
            return static_cast<pid_t>(cmd.pid);
        DRIVER_LOGW("mem_get_pid(DFM) failed: ret=%d errno=%d, fallback /proc", result, errno);
        return FindProcessByCmdline(name);
    }

    return FindProcessByCmdline(name);
}

uintptr_t paradise_driver::get_module_base(const char *name)
{
    return get_module_base_process(this->pid, name);
}

uintptr_t paradise_driver::get_module_base_process(pid_t target_pid, const char *name)
{
    if (!name || *name == '\0' || target_pid <= 0)
        return 0;

    if (twt_fd >= 0)
    {
        char buf[0x100]{};
        std::snprintf(buf, sizeof(buf), "%s", name);
        twt_request_cmd req{};
        req.pid = target_pid;
        req.addr = 0;
        req.buffer = buf;
        req.size = 0; // kernel_utf8.h get_module_base: size 必须保持 0
        if (twt_ioctl_locked(TWT_IOCTL_MODULE_BASE, &req) && req.addr != 0)
            return static_cast<uintptr_t>(NormalizeTwtTargetAddr(req.addr));
        const int err = errno;
        const uintptr_t from_maps = FindModuleBaseInMaps(target_pid, name);
        if (from_maps != 0)
        {
            DRIVER_LOGI("TwT MODULE_BASE(%s,pid=%d) ioctl errno=%d(%s), fallback /proc/maps = 0x%llx",
                        name, target_pid, err, std::strerror(err),
                        static_cast<unsigned long long>(from_maps));
            return from_maps;
        }
        DRIVER_LOGW("TwT MODULE_BASE(%s,pid=%d) failed: errno=%d(%s) and /proc/maps miss",
                    name, target_pid, err, std::strerror(err));
        return 0;
    }

    if (fd >= 0)
    {
        dfm_get_module_base_cmd cmd{};
        cmd.pid = target_pid;
        strncpy(cmd.name, name, sizeof(cmd.name) - 1);

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_GET_MODULE_BASE, &cmd));
        if (result == 0 && cmd.base != 0)
            return static_cast<uintptr_t>(cmd.base);

        // DFM 的模块表不一定包含所有 so（libapollo 这类 dlopen 进来的经常缺），
        // 失败时退回 /proc/<pid>/maps 兜底：UDP 密钥链要靠 apollo 基址。
        const uintptr_t from_maps = FindModuleBaseInMaps(target_pid, name);
        if (from_maps != 0)
        {
            DRIVER_LOGI("mem_get_module_base(%s) via /proc/maps = 0x%llx",
                        name, static_cast<unsigned long long>(from_maps));
            return from_maps;
        }
        DRIVER_LOGE("mem_get_module_base(%s,pid=%d) failed: ret=%d errno=%d",
                    name, target_pid, result, errno);
        return 0;
    }

    return FindModuleBaseInMaps(target_pid, name);
}

bool paradise_driver::is_process_alive(pid_t check_pid, int *alive_out)
{
    if (!alive_out || check_pid <= 0)
        return false;

    if (fd < 0)
    {
        *alive_out = (kill(check_pid, 0) == 0) ? 1 : 0;
        return true;
    }

    // 0xC048441F mem_query_signal：pid 必须 >=1，count 必须在 1..0x40
    // 内核语义：0 = 任务存在；-ESRCH = 任务不存在。
    // 注意 libc 会把内核负返回值折叠成 -1 并置 errno，所以判定必须看 errno，
    // 不能写 `result == -ESRCH`（那永远不成立）。
    dfm_query_signal_cmd cmd{};
    cmd.pid = static_cast<uint32_t>(check_pid);
    cmd.count = 1;

    errno = 0;
    const int result = static_cast<int>(
        syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_QUERY_SIGNAL, &cmd));
    if (result == 0)
    {
        *alive_out = 1;
        return true;
    }
    if (errno == ESRCH)
    {
        *alive_out = 0;
        return true;
    }

    // 布局/语义不确定时不硬判，退回 POSIX 探测
    *alive_out = (kill(check_pid, 0) == 0) ? 1 : 0;
    return true;
}

// ---------------------------------------------------------------------------
//  读：twt_fd 有效时优先走 TwT kernel read，其次 DFM 0xC0204403，最后 proc-mem
// ---------------------------------------------------------------------------
bool paradise_driver::raw_read(pid_t target_pid, uintptr_t addr, void *buffer, size_t size)
{
    if (buffer == nullptr || size == 0 || target_pid <= 0)
        return false;

    const uint64_t cleanBase48 = NormalizeTwtTargetAddr(addr);
    if (cleanBase48 == 0)
    {
        errno = EFAULT;
        return false;
    }

    if (twt_fd >= 0)
    {
        std::size_t done = 0;
        bool ok = true;
        while (done < size)
        {
            const std::size_t chunk = std::min(kTwtMaxXfer, size - done);
            const uint64_t chunkAddr = (cleanBase48 + done) & kTwtAddrMask;
            twt_request_cmd req{};
            req.pid = target_pid;
            req.addr = static_cast<uintptr_t>(chunkAddr);
            req.buffer = static_cast<char *>(buffer) + done;
            req.size = chunk;
            if (!twt_ioctl_locked(TWT_IOCTL_READ_MEM, &req))
            {
                LogTwtIoctlFailureThrottled("READ_MEM", twt_fd, target_pid,
                                            addr, chunkAddr, chunk, errno);
                ok = false;
                break;
            }
            done += chunk;
        }
        if (ok)
            return true;
        if (fd < 0)
            return false;
    }

    if (fd >= 0)
    {
        dfm_mem_rw_cmd cmd{};
        cmd.pid = static_cast<uint32_t>(target_pid);
        cmd.addr = cleanBase48;
        cmd.len = static_cast<uint64_t>(size);
        cmd.buf = reinterpret_cast<uint64_t>(buffer);

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_READ, &cmd));
        if (result == 0)
            return true;
        const int dfmErr = errno;
        if (twt_fd < 0 && twt_read_mem(target_pid, addr, buffer, size))
            return true;
        DRIVER_LOGE("mem_read(DFM,pid=%d,addr=0x%llx,len=%zu) failed: ret=%d errno=%d(%s)",
                    target_pid,
                    static_cast<unsigned long long>(cleanBase48),
                    size, result, dfmErr, std::strerror(dfmErr));
        return false;
    }

    const int memoryFd = ensure_proc_mem_fd(target_pid);
    if (memoryFd < 0)
        return false;

    std::size_t done = 0;
    while (done < size)
    {
        const ssize_t result = pread64(
            memoryFd,
            static_cast<char *>(buffer) + done,
            size - done,
            static_cast<off64_t>(cleanBase48 + done));
        if (result < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (result == 0)
            return false;
        done += static_cast<std::size_t>(result);
    }
    return true;
}

bool paradise_driver::read(uintptr_t addr, void *buffer, size_t size)
{
    return read_process(this->pid, addr, buffer, size);
}

bool paradise_driver::read_process(pid_t target_pid, uintptr_t addr, void *buffer, size_t size)
{
    return raw_read(target_pid, addr, buffer, size);
}

bool paradise_driver::read_fast(uintptr_t addr, void *buffer, size_t size)
{
    if (buffer == nullptr || size == 0 || this->pid <= 0)
        return false;

    const uint64_t cleanBase48 = NormalizeTwtTargetAddr(addr);
    if (cleanBase48 == 0)
    {
        errno = EFAULT;
        return false;
    }

    if (twt_fd >= 0)
    {
        if (!twt_read_v2_unsupported_ && size <= kTwtMaxXfer)
        {
            twt_request_cmd req{};
            req.pid = this->pid;
            req.addr = static_cast<uintptr_t>(cleanBase48);
            req.buffer = buffer;
            req.size = size;
            if (twt_ioctl_locked(TWT_IOCTL_READ_MEM_V2, &req))
                return true;
            const int v2Err = errno;
            if (v2Err == ENOTTY || v2Err == EINVAL || v2Err == ENOSYS || v2Err == EOPNOTSUPP)
            {
                twt_read_v2_unsupported_ = true;
                DRIVER_LOGW("TwT READ_MEM_V2 unsupported (errno=%d:%s), downgrading to READ_MEM v1",
                            v2Err, std::strerror(v2Err));
            }
        }
        return raw_read(this->pid, addr, buffer, size);
    }

    if (fd >= 0)
    {
        // 0xC0204405：同 0x4403 结构，读前/读后做 dc civac（见 KO mem_read_cache@0x4f9c）
        dfm_mem_rw_cmd cmd{};
        cmd.pid = static_cast<uint32_t>(this->pid);
        cmd.addr = cleanBase48;
        cmd.len = static_cast<uint64_t>(size);
        cmd.buf = reinterpret_cast<uint64_t>(buffer);

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_READ_CACHE, &cmd));
        if (result == 0)
            return true;
        return raw_read(this->pid, addr, buffer, size);
    }

    return read_process(this->pid, addr, buffer, size);
}

// ---------------------------------------------------------------------------
//  写：twt_fd 有效时优先走 TWT_IOCTL_WRITE_MEM；DFM/纯 C 走 process_mem fd + pwrite64
// ---------------------------------------------------------------------------
bool paradise_driver::raw_write(pid_t target_pid, uintptr_t addr, const void *buffer, size_t size)
{
    if (buffer == nullptr || size == 0 || target_pid <= 0)
        return false;

    const uint64_t cleanBase48 = NormalizeTwtTargetAddr(addr);
    if (cleanBase48 == 0)
    {
        errno = EFAULT;
        return false;
    }

    if (twt_fd >= 0)
    {
        std::size_t done = 0;
        while (done < size)
        {
            const std::size_t chunk = std::min(kTwtMaxXfer, size - done);
            const uint64_t chunkAddr = (cleanBase48 + done) & kTwtAddrMask;
            twt_request_cmd req{};
            req.pid = target_pid;
            req.addr = static_cast<uintptr_t>(chunkAddr);
            req.buffer = const_cast<char *>(static_cast<const char *>(buffer) + done);
            req.size = chunk;
            if (!twt_ioctl_locked(TWT_IOCTL_WRITE_MEM, &req))
            {
                LogTwtIoctlFailureThrottled("WRITE_MEM", twt_fd, target_pid,
                                            addr, chunkAddr, chunk, errno);
                return false;
            }
            done += chunk;
        }
        return true;
    }

    const int memoryFd = ensure_proc_mem_fd(target_pid);
    if (memoryFd < 0)
        return false;

    // KO 侧单次上限 0x1000（process_mem_rw_core@0x7aac），必须切片
    std::size_t done = 0;
    while (done < size)
    {
        const std::size_t chunk = std::min(kDfmWriteChunk, size - done);
        const ssize_t result = pwrite64(
            memoryFd,
            static_cast<const char *>(buffer) + done,
            chunk,
            static_cast<off64_t>(cleanBase48 + done));
        if (result < 0)
        {
            if (errno == EINTR)
                continue;
            DRIVER_LOGE("pwrite64(pid=%d,addr=0x%llx) failed: errno=%d",
                        target_pid,
                        static_cast<unsigned long long>(cleanBase48 + done),
                        errno);
            return false;
        }
        if (result == 0)
            return false;
        done += static_cast<std::size_t>(result);
    }
    return true;
}

bool paradise_driver::write(uintptr_t addr, void *buffer, size_t size)
{
    return write_process(this->pid, addr, buffer, size);
}

bool paradise_driver::write_process(pid_t target_pid, uintptr_t addr, void *buffer, size_t size)
{
    return raw_write(target_pid, addr, buffer, size);
}

bool paradise_driver::write_fast(uintptr_t addr, void *buffer, size_t size)
{
    // DFM 没有 write_fast 对应命令，合并到普通写
    return write_process(this->pid, addr, buffer, size);
}

// ---------------------------------------------------------------------------
//  降级：DFM 无对应命令
// ---------------------------------------------------------------------------
bool paradise_driver::gyro_update(float x, float y, uint32_t /*type_mask*/, bool enable)
{
    if (twt_fd >= 0)
    {
        static bool s_gyroInited = false;
        if (enable && !s_gyroInited)
        {
            int method = 0; // 0=tracepoint
            if (twt_ioctl_locked(TWT_IOCTL_GYRO_INIT, &method) || errno == EALREADY)
                s_gyroInited = true;
        }
        twt_gyro_config_cmd cfg{};
        cfg.enable = enable ? 1u : 0u;
        if (enable)
        {
            std::memcpy(&cfg.x, &x, sizeof(float));
            std::memcpy(&cfg.y, &y, sizeof(float));
        }
        return twt_ioctl_locked(TWT_IOCTL_GYRO_CONFIG, &cfg);
    }
    return false;
}

bool paradise_driver::hide_process(pid_t /*target_pid*/, bool /*hide*/)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::hide_path(const char * /*path*/, bool /*hide*/)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::list_processes(uint8_t * /*bitmap*/, size_t /*bitmap_size*/,
                                size_t *process_count_out)
{
    // TODO(布局待定: 0xc2084413) —— 只确认 count@0x100 / total@0x104
    if (process_count_out)
        *process_count_out = 0;
    return false;
}

// ---------------------------------------------------------------------------
//  UDP 抓包 —— TwT 优先，DFM 主 fd 兜底
//    TwT：独立 anon_inode（reboot 号 syscall 装 fd），ABI 见 driver/twt_udp_capture.h
//    DFM：主 fd 上 0x4010441A / 0xC028441B / 0xC0304429 / 0x0000441C，
//         包记录同样是 2088 B、payload@+40、len@+28，与 TwT 逐字节相同。
//  两条链路互斥启用，上层 udp_pipeline 不需要区分。
// ---------------------------------------------------------------------------
namespace
{
constexpr uint32_t kDfmUdpRingItems = 0x10;   // 16 项环，KO 默认值
constexpr uint32_t kDfmUdpMaxPayload = 0x800; // 2048，KO 上限
constexpr uint32_t kDfmUdpReadMax = 0x20;     // read 命令 count 上限
} // namespace

bool paradise_driver::udp_capture_init(pid_t target_pid, uint32_t queue_bytes,
                                       int backend)
{
    (void)queue_bytes; // 环形 buffer 尺寸由驱动侧决定，用户态只给项数/单包上限
    if (target_pid <= 0)
        return false;

    // ---- 1) TwT（主读取路径与 UDP 支路共享同一个 twt_fd） ----
    if (backend == 1 || (backend == 0 && (twt_fd >= 0 || fd < 0)))
    {
        if (twt_udp_enabled_ && twt_udp_pid_ == target_pid &&
            twt_udp_.GetStats().running)
            return true;

        if (twt_udp_enabled_ && twt_udp_pid_ != target_pid)
        {
            twt_udp_.Stop();
            twt_udp_enabled_ = false;
        }

        if (twt_fd < 0)
        {
            if (backend == 0 && twt_udp_probe_failed_)
            {
                DRIVER_LOGE("UDP capture auto: TwT previously failed (errno=%d), skip",
                            twt_udp_probe_errno_);
                return false;
            }
            if (!twt_available())
            {
                if (backend == 0)
                {
                    twt_udp_probe_failed_ = true;
                    twt_udp_probe_errno_ = errno != 0 ? errno : ENODEV;
                }
                DRIVER_LOGE("UDP capture: TwT fd unavailable (backend=%d %s)",
                            backend, twt_status_summary());
                return false;
            }
        }

        if (twt_udp_.Handle() != twt_fd)
            twt_udp_.AttachBorrowedFd(twt_fd);

        // 已借用主驱动共享的 twt_fd，无需在 UDP 支路重复发第二次握手
        if (twt_udp_.Enable(target_pid, 0, 0, false))
        {
            twt_udp_pid_ = target_pid;
            twt_udp_enabled_ = true;
            twt_udp_probe_failed_ = false;
            twt_udp_probe_errno_ = 0;
            DRIVER_LOGI("TwT UDP capture enabled (shared twt_fd=%d): pid=%d backend=%d",
                        twt_fd, target_pid, backend);
            return true;
        }
        const int err = twt_udp_.GetStats().last_errno;
        if (backend == 0)
        {
            twt_udp_probe_failed_ = true;
            twt_udp_probe_errno_ = err;
        }
        DRIVER_LOGE("TwT UDP capture enable failed (shared twt_fd=%d): pid=%d backend=%d errno=%d(%s)",
                    twt_fd, target_pid, backend, err, std::strerror(err));
        if (backend == 1 || fd < 0)
            return false;
    }

    // ---- 2) DFM 主 fd ----
    if (fd < 0)
    {
        DRIVER_LOGE("DFM UDP capture unavailable: no driver fd");
        return false;
    }

    if (dfm_udp_enabled_ && dfm_udp_pid_ == target_pid)
        return true;
    if (dfm_udp_enabled_)
    {
        dfm_udp_enabled_ = false;
        dfm_udp_pid_ = 0;
        dfm_udp_bound_ = false;
        syscall(__NR_ioctl, fd, DFM_IOCTL_UDP_CAPTURE_STOP, nullptr);
    }

    dfm_udp_init_cmd init{};
    init.pid = target_pid;
    init.ring_items = static_cast<uint16_t>(kDfmUdpRingItems);
    init.max_payload = static_cast<uint16_t>(kDfmUdpMaxPayload);
    if (syscall(__NR_ioctl, fd, DFM_IOCTL_UDP_CAPTURE_INIT, &init) != 0)
    {
        DRIVER_LOGE("DFM udp_capture_init failed: pid=%d errno=%d",
                    target_pid, errno);
        return false;
    }

    dfm_udp_scratch_.assign(
        static_cast<size_t>(kDfmUdpReadMax) * sizeof(qingqingliyuan::twt::UdpCapPacket), 0);
    dfm_udp_enabled_ = true;
    dfm_udp_pid_ = target_pid;
    dfm_udp_bound_ = false;
    dfm_udp_handle_ = 0;
    dfm_udp_overflow_ = 0;
    dfm_udp_captured_ = 0;
    DRIVER_LOGI("DFM UDP capture enabled: pid=%d ring=%u payload=%u",
                target_pid, kDfmUdpRingItems, kDfmUdpMaxPayload);
    return true;
}

bool paradise_driver::udp_capture_read(void *buffer, uint32_t max_records,
                                       uint32_t *records_read)
{
    if (records_read)
        *records_read = 0;
    if (buffer == nullptr || max_records == 0)
        return false;

    if (twt_udp_enabled_)
    {
        std::vector<qingqingliyuan::twt::UdpCapPacket> packets;
        const size_t got = twt_udp_.Read(packets, max_records);
        if (got == 0)
            return true; // 空读不是错误：驱动这一拍没抓到包
        std::memcpy(buffer, packets.data(),
                    got * sizeof(qingqingliyuan::twt::UdpCapPacket));
        if (records_read)
            *records_read = static_cast<uint32_t>(got);
        return true;
    }

    if (!dfm_udp_enabled_ || fd < 0)
        return false;

    const uint32_t want = std::min<uint32_t>(max_records, kDfmUdpReadMax);
    dfm_udp_read_cmd read{};
    read.buf = reinterpret_cast<uint64_t>(buffer);
    read.max_count = want;
    const long rc = syscall(__NR_ioctl, fd, DFM_IOCTL_UDP_CAPTURE_READ, &read);
    if (rc != 0)
    {
        DRIVER_LOGE("DFM udp_capture_read failed: errno=%d want=%u", errno, want);
        return false;
    }

    dfm_udp_overflow_ = read.overflow;
    dfm_udp_captured_ = read.captured;
    if (records_read)
        *records_read = std::min<uint32_t>(read.out_count, want);
    // v21: 记录数已夹紧；同时把"内核确实在抓包"这个事实透出给面板。
    if (read.out_count == 0 && read.captured == 0 && read.overflow == 0)
    {
        static uint64_t emptyReads = 0;
        if (++emptyReads == 1 || (emptyReads % 600) == 0)
        {
            DRIVER_LOGW("DFM udp_capture_read 连续空读 %llu 次（captured=0，"
                        "说明 hook 没挂到目标 socket，或还没 bind）",
                        static_cast<unsigned long long>(emptyReads));
        }
    }
    return true;
}

bool paradise_driver::udp_capture_release()
{
    if (twt_udp_enabled_)
    {
        const bool ok = twt_udp_.Stop();
        twt_udp_enabled_ = false;
        twt_udp_pid_ = 0;
        return ok;
    }
    if (!dfm_udp_enabled_)
        return false;

    bool ok = true;
    if (fd >= 0)
    {
        // 0x0000441C 无 buffer；失败只记日志，状态照样清掉
        if (syscall(__NR_ioctl, fd, DFM_IOCTL_UDP_CAPTURE_STOP, nullptr) != 0)
        {
            DRIVER_LOGE("DFM udp_capture_stop failed: errno=%d", errno);
            ok = false;
        }
    }
    dfm_udp_enabled_ = false;
    dfm_udp_pid_ = 0;
    dfm_udp_bound_ = false;
    dfm_udp_handle_ = 0;
    return ok;
}

long paradise_driver::udp_capture_syscall_number() const
{
    // v22: 只做展示，不再有任何代码路径真的发这个 syscall。
    // 保留 142 是因为面板/日志里要靠它说明"历史上那条通道是哪条"，
    // 方便对照旧日志。实际安装走 /proc/self/fd 只读探测。
    return 142;
}

bool paradise_driver::udp_capture_bind(pid_t target_pid, int target_fd)
{
    if (twt_udp_enabled_)
        return twt_udp_.BindFd(target_pid, target_fd);

    if (!dfm_udp_enabled_ || fd < 0 || target_pid <= 0 || target_fd < 0)
        return false;

    dfm_udp_bind_cmd bind{};
    bind.version = 1;
    bind.pid = target_pid;
    bind.target_fd = target_fd;
    if (syscall(__NR_ioctl, fd, DFM_IOCTL_UDP_CAPTURE_BIND_FD, &bind) != 0)
    {
        DRIVER_LOGE("DFM udp_capture_bind_fd failed: pid=%d fd=%d errno=%d",
                    target_pid, target_fd, errno);
        return false;
    }
    if (bind.out_handle == 0 || bind.out_ktime == 0)
    {
        // dfm_4e0950.c 的成功判据：两个输出都非零，否则视为未绑定
        DRIVER_LOGE("DFM udp_capture_bind_fd rejected: handle=0x%llx ktime=0x%llx",
                    static_cast<unsigned long long>(bind.out_handle),
                    static_cast<unsigned long long>(bind.out_ktime));
        return false;
    }
    dfm_udp_bound_ = true;
    dfm_udp_handle_ = bind.out_handle;
    DRIVER_LOGI("DFM UDP capture bound: pid=%d fd=%d handle=0x%llx",
                target_pid, target_fd,
                static_cast<unsigned long long>(bind.out_handle));
    return true;
}

qingqingliyuan::twt::Stats paradise_driver::udp_capture_stats() const
{
    if (twt_udp_enabled_ || twt_udp_.GetStats().opened)
        return twt_udp_.GetStats();

    qingqingliyuan::twt::Stats stats{};
    stats.opened = dfm_udp_enabled_;
    stats.running = dfm_udp_enabled_;
    stats.exact_bound = dfm_udp_bound_;
    stats.captured = dfm_udp_captured_;
    stats.overflow = dfm_udp_overflow_;
    return stats;
}

bool paradise_driver::udp_capture_available() const
{
    if (twt_udp_.GetStats().opened && twt_udp_.GetStats().running)
        return true;
    return dfm_udp_enabled_ && fd >= 0;
}

// v21: 内核抓包是否可能可用。与 is_kernel_driver_connected() 的区别：
//   前者只反映 DFM 主 fd（内存通道），后者把 TwT 独立 fd 也算进来。
// 已确认 TwT 装不上时返回 false 并缓存 errno，避免每帧 syscall。
bool paradise_driver::udp_capture_kernel_ready()
{
    if (dfm_udp_enabled_ && fd >= 0)
        return true;
    if (twt_udp_.GetStats().running)
        return true;
    if (fd >= 0 || twt_fd >= 0)
        return true;
    if (twt_udp_.IsOpen())
        return true;
    return false;
}

// ---------------------------------------------------------------------------
//  TwT READ_MEM —— 第二条读通道（_IOW('T', 4, twt_request_cmd) = 0x40205404）
// ---------------------------------------------------------------------------
bool paradise_driver::twt_available()
{
    if (twt_fd >= 0)
        return true;
    if (configured_mode_ == 1)
        return false;
    // 主路与 UDP 支路共用同一个 kernel_utf8.h c_driver fd：缺 fd 时按头文件握手/接管一次，
    // 成功后经 publish_twt_fd 同步挂载到 UDP 支路并递增 backend_generation_。
    bool owned = false;
    char via[64]{};
    const int opened = install_twt_fd(owned, via, sizeof(via));
    if (opened < 0)
        return false;
    char taggedVia[96]{};
    std::snprintf(taggedVia, sizeof(taggedVia), "twt_available:%s", via);
    publish_twt_fd(opened, owned, taggedVia);
    DRIVER_LOGI("driver backend updated via twt_available: %s (twt_fd=%d dfm_fd=%d gen=%u)",
                backend_name(), twt_fd, fd, backend_generation());
    return true;
}

bool paradise_driver::twt_read_mem(pid_t target_pid, uintptr_t addr,
                                   void *buffer, size_t size)
{
    if (target_pid <= 0 || buffer == nullptr || size == 0)
        return false;

    const uint64_t cleanBase48 = NormalizeTwtTargetAddr(addr);
    if (cleanBase48 == 0)
    {
        errno = EFAULT;
        return false;
    }

    if (twt_fd < 0 && !twt_available())
        return false;

    std::size_t done = 0;
    while (done < size)
    {
        const std::size_t chunk = std::min(kTwtMaxXfer, size - done);
        const uint64_t chunkAddr = (cleanBase48 + done) & kTwtAddrMask;
        twt_request_cmd request{};
        request.pid = target_pid;
        request.addr = static_cast<uintptr_t>(chunkAddr);
        request.buffer = static_cast<char *>(buffer) + done;
        request.size = chunk;
        if (!twt_ioctl_locked(TWT_IOCTL_READ_MEM, &request))
        {
            LogTwtIoctlFailureThrottled("READ_MEM(direct)", twt_fd, target_pid,
                                        addr, chunkAddr, chunk, errno);
            return false;
        }
        done += chunk;
    }
    return true;
}

// ---------------------------------------------------------------------------
// v40: TwT hardware-breakpoint ABI (kernel_utf8.h BP_* ioctls 19..30)
// ---------------------------------------------------------------------------
bool paradise_driver::twt_bp_init()
{
    if (twt_fd < 0)
    {
        if (configured_mode_ == 1)
        {
            errno = EPERM;
            return false;
        }
        bool owned = false;
        char via[64]{};
        const int opened = install_twt_fd(owned, via, sizeof(via));
        if (opened < 0)
        {
            if (errno == 0)
                errno = EBADF;
            return false;
        }
        char taggedVia[96]{};
        std::snprintf(taggedVia, sizeof(taggedVia), "twt_bp_init:%s", via);
        publish_twt_fd(opened, owned, taggedVia);
        DRIVER_LOGI("driver backend updated via twt_bp_init: %s (twt_fd=%d dfm_fd=%d gen=%u)",
                    backend_name(), twt_fd, fd, backend_generation());
    }
    if (twt_ioctl_locked(TWT_BP_INIT_CMD, nullptr))
        return true;
    // 内核 BP 子系统是全局单例：上一个持有者已经初始化过会返回 -EALREADY。
    if (errno == EALREADY)
        return true;
    DRIVER_LOGW("twt_bp_init failed: errno=%d (%s)", errno, strerror(errno));
    return false;
}

bool paradise_driver::twt_bp_check_inited()
{
    return twt_ioctl_locked(TWT_BP_CHECK_INITED, nullptr);
}

int paradise_driver::twt_bp_get_num_brps()
{
    return twt_ioctl_int_locked(TWT_BP_GET_NUM_BRPS, nullptr);
}

int paradise_driver::twt_bp_get_num_wrps()
{
    return twt_ioctl_int_locked(TWT_BP_GET_NUM_WRPS, nullptr);
}

uint64_t paradise_driver::twt_bp_inst(int32_t target_pid, uint64_t addr,
                                      uint32_t bp_len, uint32_t bp_type,
                                      uint32_t flags)
{
    const uint64_t cleanAddr = NormalizeTwtTargetAddr(static_cast<uintptr_t>(addr));
    if (twt_fd < 0 || target_pid <= 0 || cleanAddr == 0)
        return 0;
    twt_bp_inst_args args{};
    args.pid = target_pid;
    args.addr = cleanAddr;
    args.bp_len = bp_len;
    args.bp_type = bp_type;
    args.flags = flags;
    if (!twt_ioctl_locked(TWT_BP_INST, &args))
    {
        DRIVER_LOGW("twt_bp_inst failed: pid=%d addr=0x%llX len=%u type=%u flags=0x%X errno=%d (%s)",
                    target_pid, static_cast<unsigned long long>(cleanAddr),
                    bp_len, bp_type, flags, errno, strerror(errno));
        return 0;
    }
    // BP_INST 成功后把 handle 回写到 args.addr。
    return args.addr;
}

bool paradise_driver::twt_bp_uninst(uint64_t handle)
{
    if (twt_fd < 0 || handle == 0)
        return false;
    uint64_t h = handle;
    if (!twt_ioctl_locked(TWT_BP_UNINST, &h))
    {
        DRIVER_LOGW("twt_bp_uninst failed: handle=0x%llX errno=%d (%s)",
                    static_cast<unsigned long long>(handle), errno, strerror(errno));
        return false;
    }
    return true;
}

bool paradise_driver::twt_bp_get_hit_count(uint64_t handle,
                                           uint64_t *total_count,
                                           uint64_t *item_arr_count)
{
    if (twt_fd < 0 || handle == 0)
        return false;
    twt_bp_get_hit_count_arg args{};
    args.handle = handle;
    if (!twt_ioctl_locked(TWT_BP_GET_HIT_COUNT, &args))
        return false;
    if (total_count)
        *total_count = args.hit_total_count;
    if (item_arr_count)
        *item_arr_count = args.hit_item_arr_count;
    return true;
}

size_t paradise_driver::twt_bp_get_hit_items(uint64_t handle,
                                             twt_bp_hit_item *buffer,
                                             size_t max_items)
{
    if (twt_fd < 0 || handle == 0 || buffer == nullptr || max_items == 0)
        return 0;
    twt_bp_get_hit_items_args args{};
    args.handle = handle;
    args.user_buffer_ptr = reinterpret_cast<uint64_t>(buffer);
    args.max_bytes = static_cast<uint64_t>(max_items) * sizeof(twt_bp_hit_item);
    args.items_copied = 0;
    if (!twt_ioctl_locked(TWT_BP_GET_HIT_ITEMS, &args))
        return 0;
    return static_cast<size_t>(args.items_copied);
}

bool paradise_driver::hwbp_add(const HW_BP_INFO * /*info*/)
{
    // TODO(布局待定: 0x4110440f dfm_hwb_set, 0x110)
    return false;
}

bool paradise_driver::hwbp_get_hits(HWBP_HIT_ARGS * /*args*/)
{
    // TODO(布局待定: 0xc0184410 dfm_hwb_read, 0x18)
    return false;
}

bool paradise_driver::hwbp_enable(const HW_BP_INFO * /*info*/)
{
    // TODO(布局待定: 0xc010440e dfm_hwb_info, 0x10)
    return false;
}

bool paradise_driver::hwbp_clear()
{
    // TODO(布局待定: 0xc0284425 dfm_hwb_clear, 0x28)
    return false;
}

bool paradise_driver::hwbp_disable(pid_t /*target_pid*/, uintptr_t /*addr*/)
{
    // TODO(布局待定: dfm_hwb_slots 0xcc484416)
    return false;
}

bool paradise_driver::hwbp_update_tracking(const TRACKING_DATA * /*data*/)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::fpr_read(pid_t, uint32_t, uint8_t[32][16], uint32_t *, uint32_t *)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::fpr_write(pid_t, uint32_t, const uint8_t[32][16])
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::gpr_read(pid_t, uint64_t[31], uint64_t *, uint64_t *, uint64_t *)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::gpr_write(pid_t, const uint64_t[31], uint64_t, uint64_t)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::fpr_write_floats(pid_t, uint32_t, const uint32_t[8], const float[8])
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::fpr_read_modify_write(pid_t, uint32_t, uint32_t,
                                       const uint32_t[8], const float[8],
                                       uint8_t[32][16])
{
    // TODO(DFM 无对应命令)
    return false;
}

uintptr_t paradise_driver::get_main_thread_elf0(pid_t /*target_pid*/)
{
    // TODO(语义不同): DFM 的 0xC0104408 返回 tpidr_el0，不是 ELF0 基址。
    // 需要 ELF0 的调用方应改为 get_thread_tpidr_el0() + 自己算偏移。
    return 0;
}

bool paradise_driver::execute_pacga(pid_t target_pid, uint64_t value, uint64_t modifier,
                                    uint64_t *result_out, uint32_t *status_out)
{
    if (status_out)
        *status_out = 0;
    if (result_out == nullptr || target_pid <= 0)
        return false;

    if (twt_fd >= 0)
    {
        twt_pacga_request_cmd req{};
        req.pid = static_cast<int32_t>(target_pid);
        req.value = value;
        req.modifier = modifier;
        if (twt_ioctl_locked(TWT_IOCTL_EXEC_PACGA, &req) && req.ok != 0)
        {
            if (status_out)
                *status_out = static_cast<uint32_t>(req.ok);
            *result_out = req.result_pac;
            return true;
        }
        if (status_out)
            *status_out = static_cast<uint32_t>(req.ok);
        DRIVER_LOGE("mem_execute_pacga(TwT,pid=%d) failed: errno=%d(%s) ok=%d",
                    target_pid, errno, std::strerror(errno), req.ok);
        if (fd < 0)
            return false;
    }

    if (fd >= 0)
    {
        dfm_execute_pacga_cmd cmd{};
        cmd.pid = static_cast<uint32_t>(target_pid);
        cmd.value = value;
        cmd.modifier = modifier;

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_EXECUTE_PACGA, &cmd));
        if (status_out)
            *status_out = cmd.status;
        if (result != 0 || cmd.status == 0)
        {
            DRIVER_LOGE("mem_execute_pacga(DFM,pid=%d) failed: ret=%d errno=%d status=%u",
                        target_pid,
                        result,
                        errno,
                        cmd.status);
            return false;
        }
        *result_out = cmd.result;
        return true;
    }

    return false;
}

bool paradise_driver::get_thread_pacga_key(pid_t tid, uint64_t *lo, uint64_t *hi, uint32_t *algo)
{
    if (algo)
        *algo = 0;
    if (lo == nullptr || hi == nullptr || tid <= 0 || fd < 0)
        return false;

    // 0xC020440C 在原始 payload 里是「执行 PACGA」。个别 DFM 构建会把
    // APGAKEYLO/HI_EL1 回填到 +0x08/+0x10；用零操作数探一次，探完非零才算 key。
    // 回填不了时仍可走 execute_pacga() 预言机，模拟层不需要 raw key。
    dfm_execute_pacga_cmd cmd{};
    cmd.pid = static_cast<uint32_t>(tid);

    errno = 0;
    const int result = static_cast<int>(
        syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_EXECUTE_PACGA, &cmd));
    if (result == 0 && cmd.status != 0 && (cmd.value != 0 || cmd.modifier != 0))
    {
        *lo = cmd.value;
        *hi = cmd.modifier;
        return true;
    }
    return false;
}

bool paradise_driver::get_thread_pacia_key(pid_t, uint64_t *, uint64_t *, uint32_t *)
{
    // TODO(DFM 无对应命令)
    return false;
}

bool paradise_driver::bind_thread_pacga_key(pid_t, pid_t)
{
    // TODO(DFM 无对应命令)
    return false;
}

// ---------------------------------------------------------------------------
//  TLS：DFM 0xC0104408 / TwT TWT_IOCTL_GET_THREAD_TLS
// ---------------------------------------------------------------------------
uintptr_t paradise_driver::get_thread_tpidr_el0(pid_t tid)
{
    if (tid <= 0)
        return 0;

    if (twt_fd >= 0)
    {
        pid_t ownerPid = this->pid;
        if (ownerPid <= 0)
            ownerPid = ReadTgidForTid(tid);
        if (ownerPid <= 0)
            ownerPid = tid;

        twt_tls_request_cmd req{};
        req.pid = static_cast<int32_t>(ownerPid);
        req.tid = static_cast<int32_t>(tid);
        if (twt_ioctl_locked(TWT_IOCTL_GET_THREAD_TLS, &req) &&
            req.result == 0 && req.tls_value != 0)
        {
            return static_cast<uintptr_t>(req.tls_value);
        }

        if (ownerPid != tid)
        {
            twt_tls_request_cmd fallback{};
            fallback.pid = static_cast<int32_t>(tid);
            fallback.tid = static_cast<int32_t>(tid);
            if (twt_ioctl_locked(TWT_IOCTL_GET_THREAD_TLS, &fallback) &&
                fallback.result == 0 && fallback.tls_value != 0)
            {
                return static_cast<uintptr_t>(fallback.tls_value);
            }
        }
        DRIVER_LOGW("TwT get_thread_tpidr_el0(pid=%d,tid=%d) failed: errno=%d(%s) result=%d",
                    ownerPid, tid, errno, std::strerror(errno), req.result);
        if (fd < 0)
            return 0;
    }

    if (fd >= 0)
    {
        dfm_get_tls_cmd cmd{};
        cmd.tid = static_cast<uint32_t>(tid);

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_GET_TLS, &cmd));
        if (result != 0)
            return 0;
        return static_cast<uintptr_t>(cmd.tls);
    }

    return 0;
}

// ---------------------------------------------------------------------------
//  触摸：DFM 0x40104407 / TwT TOUCH_INIT + TOUCH_DOWN + TOUCH_UP
// ---------------------------------------------------------------------------
bool paradise_driver::touch_init(int screen_width, int screen_height)
{
    if (screen_width <= 0 || screen_height <= 0)
        return false;

    if (twt_fd >= 0)
    {
        if (twt_touch_inited_)
            return true;
        twt_touch_event_cmd ev{};
        ev.slot = 0; // mode=0 (fops hook)
        ev.x = 0;    // deviceIndex=0
        ev.y = 0;
        if (twt_ioctl_locked(TWT_IOCTL_TOUCH_INIT, &ev) || errno == EALREADY)
        {
            twt_touch_inited_ = true;
            DRIVER_LOGI("touch_init(%d,%d): TwT 触摸初始化成功", screen_width, screen_height);
            return true;
        }
        DRIVER_LOGW("touch_init(%d,%d): TwT TOUCH_INIT failed errno=%d(%s)",
                    screen_width, screen_height, errno, std::strerror(errno));
        if (fd < 0)
            return false;
    }

    if (fd >= 0)
    {
        DRIVER_LOGI("touch_init(%d,%d): DFM 触摸无独立 init，已记录分辨率",
                    screen_width, screen_height);
        return true;
    }

    return false;
}

namespace
{

bool DfmSendTouch(int fd, int slot, int x, int y, uint32_t down)
{
    if (fd < 0 || slot < 0 || slot > 9)
        return false;

    dfm_touch_event_cmd cmd{};
    cmd.slot = static_cast<uint32_t>(slot);
    cmd.x = static_cast<uint32_t>(x);
    cmd.y = static_cast<uint32_t>(y);
    cmd.down = down;

    errno = 0;
    return syscall(__NR_ioctl, fd, DFM_IOCTL_TOUCH_EVENT, &cmd) == 0;
}

} // namespace

bool paradise_driver::touch_down(int slot, int x, int y)
{
    if (twt_fd >= 0)
    {
        twt_touch_event_cmd ev{slot, x, y};
        return twt_ioctl_locked(TWT_IOCTL_TOUCH_DOWN, &ev);
    }
    if (fd >= 0)
        return DfmSendTouch(fd, slot, x, y, 1u);
    return false;
}

bool paradise_driver::touch_move(int slot, int x, int y)
{
    if (twt_fd >= 0)
    {
        twt_touch_event_cmd ev{slot, x, y};
        return twt_ioctl_locked(TWT_IOCTL_TOUCH_DOWN, &ev);
    }
    if (fd >= 0)
        return DfmSendTouch(fd, slot, x, y, 1u);
    return false;
}

bool paradise_driver::touch_up(int slot)
{
    if (twt_fd >= 0)
    {
        twt_touch_event_cmd ev{slot, 0, 0};
        return twt_ioctl_locked(TWT_IOCTL_TOUCH_UP, &ev);
    }
    if (fd >= 0)
        return DfmSendTouch(fd, slot, 0, 0, 0u);
    return false;
}

bool paradise_driver::touch_destroy()
{
    twt_touch_inited_ = false;
    return fd >= 0 || twt_fd >= 0;
}
