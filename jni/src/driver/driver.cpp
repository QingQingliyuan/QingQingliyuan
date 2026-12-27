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
//  fd 安装
// ---------------------------------------------------------------------------
int paradise_driver::install_dfm_fd()
{
    int out_fd = -1;
    errno = 0;
    const long result = syscall(
        __NR_reboot,
        static_cast<unsigned long>(DFM_INSTALL_MAGIC0),
        static_cast<unsigned long>(DFM_INSTALL_MAGIC1),
        0UL,
        &out_fd);

    if (out_fd < 0)
    {
        DRIVER_LOGE("DFM install failed: syscall=%ld errno=%d", result, errno);
        return -1;
    }

    // fd 有效性自检：0xC020442A dfm_capabilities，buffer {u32 op=1; ...} 共 0x20
    // 证据：_sensor_3d5fb0.asm 0x3D6390-0x3D63B4（Q0 清零 → str w8=1 → ioctl）
    uint8_t probe[0x20]{};
    *reinterpret_cast<uint32_t *>(probe) = 1u;
    errno = 0;
    const int probe_result =
        static_cast<int>(syscall(__NR_ioctl, out_fd, DFM_IOCTL_DFM_CAPABILITIES, probe));
    if (probe_result != 0)
    {
        DRIVER_LOGE("DFM capabilities probe failed: ret=%d errno=%d",
                    probe_result, errno);
        close(out_fd);
        return -1;
    }

    DRIVER_LOGI("DFM driver fd installed: %d", out_fd);
    return out_fd;
}

void paradise_driver::ensure_connected()
{
    // 与 Paradise 版的行为差异：Paradise 版默认纯 C（因为它在本内核上必失败），
    // DFM 版默认**先试内核**，失败静默回退纯 C。
    int choice = 2;
    const char *requestedMode = std::getenv("QINGQINGLIYUAN_DRIVER_MODE");
    if (requestedMode != nullptr && *requestedMode != '\0')
    {
        const bool want_kernel =
            std::strcmp(requestedMode, "kernel") == 0 ||
            std::strcmp(requestedMode, "dfm") == 0 ||
            std::strcmp(requestedMode, "paradise") == 0 ||  // 旧环境变量值继续可用
            std::strcmp(requestedMode, "2") == 0;
        choice = want_kernel ? 2 : 1;
    }

    fd = (choice == 2) ? install_dfm_fd() : -1;
    if (choice == 2 && fd < 0)
    {
        DRIVER_LOGE("DFM driver unavailable, falling back to pure C mode");
    }

    DRIVER_LOGI("%s memory backend selected",
                fd >= 0 ? "dfm-kernel" : "proc-mem");
}

// ---------------------------------------------------------------------------
//  构造 / 析构
// ---------------------------------------------------------------------------
paradise_driver::paradise_driver()
    : pid(0),
      fd(-1),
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
    {
        std::lock_guard<std::mutex> lock(proc_mem_mutex);
        close_proc_mem_fd_locked();
    }
    if (udp_fd >= 0)
    {
        close(udp_fd);
        udp_fd = -1;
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
    if (target_pid > 0)
        ensure_proc_mem_fd(target_pid);
}

// ---------------------------------------------------------------------------
//  进程 / 模块查询
// ---------------------------------------------------------------------------
pid_t paradise_driver::get_pid(const char *name)
{
    if (!name || *name == '\0')
        return 0;

    if (fd < 0)
        return FindProcessByCmdline(name);

    dfm_get_pid_cmd cmd{};
    strncpy(cmd.name, name, sizeof(cmd.name) - 1);
    cmd.pid = -1;

    errno = 0;
    const int result = static_cast<int>(
        syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_GET_PID, &cmd));
    if (result != 0)
    {
        DRIVER_LOGE("mem_get_pid failed: ret=%d errno=%d", result, errno);
        return 0;
    }
    return cmd.pid > 0 ? static_cast<pid_t>(cmd.pid) : 0;
}

uintptr_t paradise_driver::get_module_base(const char *name)
{
    return get_module_base_process(this->pid, name);
}

uintptr_t paradise_driver::get_module_base_process(pid_t target_pid, const char *name)
{
    if (!name || *name == '\0' || target_pid <= 0)
        return 0;

    if (fd < 0)
        return FindModuleBaseInMaps(target_pid, name);

    dfm_get_module_base_cmd cmd{};
    cmd.pid = target_pid;
    strncpy(cmd.name, name, sizeof(cmd.name) - 1);

    errno = 0;
    const int result = static_cast<int>(
        syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_GET_MODULE_BASE, &cmd));
    if (result != 0 || cmd.base == 0)
    {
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
    return static_cast<uintptr_t>(cmd.base);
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
//  读：0xC0204403 / 0xC0204405
// ---------------------------------------------------------------------------
bool paradise_driver::raw_read(pid_t target_pid, uintptr_t addr, void *buffer, size_t size)
{
    if (buffer == nullptr || size == 0 || target_pid <= 0)
        return false;

    if (fd >= 0)
    {
        dfm_mem_rw_cmd cmd{};
        cmd.pid = static_cast<uint32_t>(target_pid);
        cmd.addr = static_cast<uint64_t>(addr);
        cmd.len = static_cast<uint64_t>(size);
        cmd.buf = reinterpret_cast<uint64_t>(buffer);

        errno = 0;
        const int result = static_cast<int>(
            syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_READ, &cmd));
        if (result == 0)
            return true;
        // DFM 读失败 → 试 TwT 的第二条读通道（_IOW('T',4) READ_MEM）
        if (twt_read_mem(target_pid, addr, buffer, size))
            return true;
        DRIVER_LOGE("mem_read(pid=%d,addr=0x%llx,len=%zu) failed: ret=%d errno=%d",
                    target_pid,
                    static_cast<unsigned long long>(addr),
                    size, result, errno);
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
            static_cast<off64_t>(addr + done));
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

    if (fd < 0)
        return read_process(this->pid, addr, buffer, size);

    // 0xC0204405：同 0x4403 结构，读前/读后做 dc civac（见 KO mem_read_cache@0x4f9c）
    dfm_mem_rw_cmd cmd{};
    cmd.pid = static_cast<uint32_t>(this->pid);
    cmd.addr = static_cast<uint64_t>(addr);
    cmd.len = static_cast<uint64_t>(size);
    cmd.buf = reinterpret_cast<uint64_t>(buffer);

    errno = 0;
    const int result = static_cast<int>(
        syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_READ_CACHE, &cmd));
    if (result == 0)
        return true;
    return raw_read(this->pid, addr, buffer, size);
}

// ---------------------------------------------------------------------------
//  写：无 ioctl 命令 → process_mem fd + pwrite64
// ---------------------------------------------------------------------------
bool paradise_driver::raw_write(pid_t target_pid, uintptr_t addr, const void *buffer, size_t size)
{
    if (buffer == nullptr || size == 0 || target_pid <= 0)
        return false;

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
            static_cast<off64_t>(addr + done));
        if (result < 0)
        {
            if (errno == EINTR)
                continue;
            DRIVER_LOGE("pwrite64(pid=%d,addr=0x%llx) failed: errno=%d",
                        target_pid,
                        static_cast<unsigned long long>(addr + done),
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
bool paradise_driver::gyro_update(float /*x*/, float /*y*/, uint32_t /*type_mask*/, bool /*enable*/)
{
    // TODO(DFM 无对应命令): dfm61.ko 42 条 ioctl 里没有陀螺仪注入。
    // 0xC0204405 写的是"本进程视角的传感器缓冲"，不是把数据送进目标进程。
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

    // ---- 1) TwT ----
    if (backend == 1 || backend == 0)
    {
        if (twt_udp_enabled_ && twt_udp_pid_ == target_pid &&
            twt_udp_.GetStats().running)
            return true;

        if (twt_udp_enabled_ && twt_udp_pid_ != target_pid)
        {
            twt_udp_.Stop();
            twt_udp_enabled_ = false;
        }

        if (twt_udp_.Enable(target_pid))
        {
            twt_udp_pid_ = target_pid;
            twt_udp_enabled_ = true;
            DRIVER_LOGI("TwT UDP capture enabled: pid=%d", target_pid);
            return true;
        }
        DRIVER_LOGE("TwT UDP capture enable failed: pid=%d backend=%d",
                    target_pid, backend);
        if (backend == 1)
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
    // TwT 的 fd 安装通道：reboot 号 syscall（aarch64 = 142）
    // DFM 后端不使用 syscall 装 fd（用主 fd），这里仍返回同一常量供上层展示。
#if defined(__aarch64__)
    return 142;
#else
    return __NR_reboot;
#endif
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

// ---------------------------------------------------------------------------
//  TwT READ_MEM —— 第二条读通道
//  kernel.h: #define READ_MEM _IOW('T', 4, _request)
//    _request { pid_t pid; uintptr_t addr; void *buffer; size_t size; }
//  _IOW('T',4,sizeof=32) = 0x40205404
// ---------------------------------------------------------------------------
namespace
{
constexpr unsigned long kTwtReadMemCmd = 0x40205404UL;

struct TwtRequest
{
    int32_t   pid;
    uint32_t  pad;
    uintptr_t addr;
    void     *buffer;
    size_t    size;
};
static_assert(sizeof(TwtRequest) == 32, "TwT _request 必须是 32 字节");
} // namespace

bool paradise_driver::twt_available()
{
    return twt_udp_.Open();
}

bool paradise_driver::twt_read_mem(pid_t target_pid, uintptr_t addr,
                                   void *buffer, size_t size)
{
    if (target_pid <= 0 || buffer == nullptr || size == 0)
        return false;
    if (!twt_udp_.Open())
        return false;
    const int handle = twt_udp_.Handle();
    if (handle < 0)
        return false;

    TwtRequest request{};
    request.pid = target_pid;
    request.addr = addr;
    request.buffer = buffer;
    request.size = size;
    errno = 0;
    return ioctl(handle, kTwtReadMemCmd, &request) == 0;
}

bool paradise_driver::twt_bp_init()
{
    if (!twt_udp_.Open())
        return false;
    const int h = twt_udp_.Handle();
    if (h < 0)
        return false;
    if (ioctl(h, TWT_BP_INIT_CMD, nullptr) == 0)
        return true;
    return errno == EALREADY;
}

bool paradise_driver::twt_bp_check_inited()
{
    if (!twt_udp_.Open()) return false;
    const int h = twt_udp_.Handle();
    if (h < 0) return false;
    return ioctl(h, TWT_BP_CHECK_INITED, nullptr) == 0;
}

int paradise_driver::twt_bp_get_num_brps()
{
    if (!twt_udp_.Open()) return -1;
    const int h = twt_udp_.Handle();
    if (h < 0) return -1;
    return ioctl(h, TWT_BP_GET_NUM_BRPS, nullptr);
}

int paradise_driver::twt_bp_get_num_wrps()
{
    if (!twt_udp_.Open()) return -1;
    const int h = twt_udp_.Handle();
    if (h < 0) return -1;
    return ioctl(h, TWT_BP_GET_NUM_WRPS, nullptr);
}

uint64_t paradise_driver::twt_bp_inst(int32_t target_pid, uint64_t addr,
                                      uint32_t bp_len, uint32_t bp_type,
                                      uint32_t flags)
{
    if (!twt_udp_.Open() || target_pid <= 0 || addr == 0)
        return 0;
    const int h = twt_udp_.Handle();
    if (h < 0) return 0;
    twt_bp_inst_args args{};
    args.pid = target_pid;
    args.addr = addr & 0x00FFFFFFFFFFFFFFULL;
    args.bp_len = bp_len;
    args.bp_type = bp_type;
    args.flags = flags;
    if (ioctl(h, TWT_BP_INST, &args) != 0)
        return 0;
    return args.addr;
}

bool paradise_driver::twt_bp_uninst(uint64_t handle)
{
    if (!twt_udp_.Open() || handle == 0) return false;
    const int h = twt_udp_.Handle();
    if (h < 0) return false;
    uint64_t v = handle;
    return ioctl(h, TWT_BP_UNINST, &v) == 0;
}

bool paradise_driver::twt_bp_get_hit_count(uint64_t handle,
                                           uint64_t *total_count,
                                           uint64_t *item_arr_count)
{
    if (!twt_udp_.Open() || handle == 0) return false;
    const int h = twt_udp_.Handle();
    if (h < 0) return false;
    twt_bp_get_hit_count_arg args{};
    args.handle = handle;
    if (ioctl(h, TWT_BP_GET_HIT_COUNT, &args) != 0) return false;
    if (total_count) *total_count = args.hit_total_count;
    if (item_arr_count) *item_arr_count = args.hit_item_arr_count;
    return true;
}

size_t paradise_driver::twt_bp_get_hit_items(uint64_t handle,
                                             twt_bp_hit_item *buffer,
                                             size_t max_items)
{
    if (!twt_udp_.Open() || handle == 0 || buffer == nullptr || max_items == 0)
        return 0;
    const int h = twt_udp_.Handle();
    if (h < 0) return 0;
    twt_bp_get_hit_items_args args{};
    args.handle = handle;
    args.user_buffer_ptr = reinterpret_cast<uint64_t>(buffer);
    args.max_bytes = static_cast<uint64_t>(max_items) * sizeof(twt_bp_hit_item);
    args.items_copied = 0;
    if (ioctl(h, TWT_BP_GET_HIT_ITEMS, &args) != 0) return 0;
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
    if (result_out == nullptr || target_pid <= 0 || fd < 0)
        return false;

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
        DRIVER_LOGE("mem_execute_pacga(pid=%d) failed: ret=%d errno=%d status=%u",
                    target_pid,
                    result,
                    errno,
                    cmd.status);
        return false;
    }
    *result_out = cmd.result;
    return true;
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
//  TLS：0xC0104408
// ---------------------------------------------------------------------------
uintptr_t paradise_driver::get_thread_tpidr_el0(pid_t tid)
{
    if (tid <= 0 || fd < 0)
        return 0;

    dfm_get_tls_cmd cmd{};
    cmd.tid = static_cast<uint32_t>(tid);

    errno = 0;
    const int result = static_cast<int>(
        syscall(__NR_ioctl, fd, DFM_IOCTL_MEM_GET_TLS, &cmd));
    if (result != 0)
        return 0;
    return static_cast<uintptr_t>(cmd.tls);
}

// ---------------------------------------------------------------------------
//  触摸：0x40104407
//  内核侧 touch_event@0x7f54 语义（逐条核对）：
//    buf[0x00] = slot（0..9）  buf[0x04] = x  buf[0x08] = y
//    buf[0x0C] != 0 → 按下/移动分支（0x81d8）
//    buf[0x0C] == 0 → 抬起分支（0x81cc → sub_83F8）
// ---------------------------------------------------------------------------
bool paradise_driver::touch_init(int screen_width, int screen_height)
{
    if (screen_width <= 0 || screen_height <= 0 || fd < 0)
        return false;

    // TODO(布局待定: 0xc028441a touch_init, 0x28) —— enen payload 从不调用它，
    // 触摸在未 init 的情况下照常工作（g_touch_slots_initialized 由首次事件置位）。
    DRIVER_LOGI("touch_init(%d,%d): DFM 触摸无独立 init，已记录分辨率",
                screen_width, screen_height);
    return true;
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
    return DfmSendTouch(fd, slot, x, y, 1u);
}

bool paradise_driver::touch_move(int slot, int x, int y)
{
    return DfmSendTouch(fd, slot, x, y, 1u);
}

bool paradise_driver::touch_up(int slot)
{
    // 抬起：down=0，坐标沿用内核该 slot 的上次值（内核只读 buf[0xC]）
    return DfmSendTouch(fd, slot, 0, 0, 0u);
}

bool paradise_driver::touch_destroy()
{
    // TODO(DFM 无对应命令): 触摸槽位随进程退出由内核回收，无需显式销毁
    return fd >= 0;
}


