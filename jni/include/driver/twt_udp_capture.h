// ============================================================================
//  twt_udp_capture.h —— TwT 驱动 UDP 抓包后端（对接 kernel.h 提供的 ABI）
//
//  来源：用户提供的 kernel.h（class c_driver）。该驱动把 UDP 抓包做成
//  kprobe hook + 环形 buffer，用户态只需 enable / read / bind / stop 四步，
//  ABI 全部有 static_assert 锁定，可直接对接。
//
//  与 DFM（dfm61.ko）的关系：
//    - DFM 的 UDP 抓包（0x4010441A / 0xC040442C / 0xC0284430）布局未闭合，
//      本文件不碰它，paradise_driver::udp_capture_* 维持原样。
//    - TwT 是独立设备（fd 由 reboot 号 syscall 安装，或 /proc/self/fd 里找
//      anon_inode:TwT_driver），与 DFM 主 fd 互不影响，可以同时存在。
//
//  线程模型：enable/read/stop 都在调用方线程；内部只加一把互斥锁保护
//  fd 与统计，不做后台线程，避免和渲染线程抢锁。
// ============================================================================
#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <vector>

namespace qingqingliyuan::twt
{

// ---------------------------------------------------------------------------
//  ABI（逐字对齐 kernel.h，不要改字段顺序/尺寸）
// ---------------------------------------------------------------------------
#pragma pack(push, 8)

struct Request
{
    int32_t   pid;
    uintptr_t addr;
    void     *buffer;
    size_t    size;
};

constexpr uint32_t kUdpCapMaxPayload = 2048U;
constexpr uint32_t kUdpCapReadMax    = 32U;
constexpr uint32_t kUdpCapFlagTrunc  = 1U << 0;

struct UdpCapPacket
{
    uint64_t seq;
    uint64_t ts_ns;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t payload_len;
    uint16_t flags;
    uint32_t sock_uid;
    uint32_t reserved;
    uint8_t  payload[kUdpCapMaxPayload];
};

struct UdpCapInitReq
{
    int32_t  pid;
    uint32_t reserved0;
    uint16_t min_payload;
    uint16_t max_payload;
    uint32_t reserved1;
};

struct UdpCapReadReq
{
    uint64_t buf;
    uint32_t max_count;
    uint32_t out_count;
    uint64_t overflow;
    uint64_t captured;
    uint32_t reserved;
};

constexpr uint32_t kUdpCapBindAbiVersion  = 1U;
constexpr uint32_t kUdpCapReadAbiVersion  = 1U;
constexpr uint32_t kUdpCapStateRunning    = 1U << 0;
constexpr uint32_t kUdpCapStateExactBound = 1U << 1;

struct UdpCapBindReq
{
    uint32_t version;
    int32_t  pid;
    int32_t  target_fd;
    uint32_t flags;
    uint64_t out_generation;
    uint64_t out_cutover_ns;
    uint64_t reserved[2];
};

struct UdpCapReadV2Req
{
    uint32_t version;
    uint32_t reserved;
    uint64_t buf;
    uint32_t max_count;
    uint32_t out_count;
    uint64_t overflow;
    uint64_t captured;
    uint64_t generation;
    uint64_t cutover_ns;
    uint32_t out_flags;
    uint32_t reserved2;
};

#pragma pack(pop)

static_assert(sizeof(UdpCapPacket) == 2088, "UdpCapPacket ABI 必须是 2088");
static_assert(sizeof(UdpCapInitReq) == 16, "UdpCapInitReq ABI 必须是 16");
static_assert(sizeof(UdpCapReadReq) == 40, "UdpCapReadReq ABI 必须是 40");
static_assert(sizeof(UdpCapBindReq) == 48, "UdpCapBindReq ABI 必须是 48");
static_assert(sizeof(UdpCapReadV2Req) == 64, "UdpCapReadV2Req ABI 必须是 64");
static_assert(offsetof(UdpCapPacket, payload) == 40, "payload 必须在 +0x28");

// ioctl 命令：与 kernel.h 的 _IOW('T', n, T) 完全一致，用宏展开保证同值
#define TWT_MARK 'T'
#define TWT_UDP_CAP_ENABLE_CMD  _IOW(TWT_MARK, 60, qingqingliyuan::twt::UdpCapInitReq)
#define TWT_UDP_CAP_READ_CMD    _IOWR(TWT_MARK, 61, qingqingliyuan::twt::UdpCapReadReq)
#define TWT_UDP_CAP_STOP_CMD    _IO(TWT_MARK, 62)
#define TWT_UDP_CAP_BIND_FD_CMD _IOWR(TWT_MARK, 63, qingqingliyuan::twt::UdpCapBindReq)
#define TWT_UDP_CAP_READ_V2_CMD _IOWR(TWT_MARK, 64, qingqingliyuan::twt::UdpCapReadV2Req)

// ---------------------------------------------------------------------------
//  统计
// ---------------------------------------------------------------------------
struct Stats
{
    bool     opened = false;      // fd 是否拿到
    bool     running = false;     // enable 是否成功
    bool     exact_bound = false; // 是否 bind 到具体 socket
    uint64_t captured = 0;        // 内核侧累计抓包数
    uint64_t overflow = 0;        // 内核侧因环形 buffer 满丢弃数
    uint64_t read_packets = 0;    // 用户态读到的包数
    uint64_t read_bytes = 0;      // 用户态读到的 payload 字节数
    uint64_t truncated = 0;       // 被截断的包数
    uint64_t enable_errors = 0;
    uint64_t read_errors = 0;
    int      last_errno = 0;
};

// ---------------------------------------------------------------------------
//  后端
// ---------------------------------------------------------------------------
class UdpCapture
{
public:
    UdpCapture() = default;
    ~UdpCapture();
    UdpCapture(const UdpCapture &) = delete;
    UdpCapture &operator=(const UdpCapture &) = delete;

    // 打开 TwT 设备。已打开则直接返回 true。
    bool Open();
    // v35: 只复用 /proc/self/fd 与 /dev 节点，绝不发 reboot 号 syscall。
    // 自动后端（backend==0）必须走这条，避免未挂钩时触发厂商 reboot 路径。
    bool OpenWithoutHandshake();
    // 借用上层 paradise_driver 已打开的 TwT fd（不接管 close 生命周期）。
    void AttachBorrowedFd(int borrowed_fd);
    bool IsOpen() const;
    void Close();
    // 已打开的 fd（-1 表示未打开）。给同进程其它 TwT 命令（如 READ_MEM）复用。
    int  Handle() const;

    // 开始抓包。pid 用来取 uid；min/max_payload 为长度过滤（0=默认）。
    // v35: allow_handshake 默认 false。只有用户显式选「仅 TwT」才允许走
    // reboot 号 syscall 安装 fd（且还要先过 TwtSyscallHooked() 门禁）；
    // 自动后端一律只用 /proc/self/fd 与 /dev 节点。旧实现无条件握手，
    // 未挂钩时等价于直接对厂商 reboot 实现发魔术参数，表现为
    // 「点开内核抓包就重启」。
    bool Enable(pid_t target_pid, uint16_t min_payload = 0,
                uint16_t max_payload = 0, bool allow_handshake = false);

    // 绑定到目标进程的某个 socket fd（精确匹配）。失败不影响 uid 粗匹配。
    bool BindFd(pid_t target_pid, int target_fd);

    // 读一批包（内部按 kUdpCapReadMax 上限切分，最多 max_packets 个）。
    // 返回实际读到的包数；out 会被覆盖写入。
    size_t Read(std::vector<UdpCapPacket> &out, uint32_t max_packets = 32);

    // 停止并卸载 hook。
    bool Stop();

    Stats GetStats() const;
    void  ResetStats();

private:
    // v35: allowHandshake=false 时只用 /proc/self/fd 与 /dev 节点，
    // 绝不发 reboot 号 syscall（未挂钩内核上会直接重启整机）。
    int OpenLocked(bool allowHandshake);

    mutable std::mutex mutex_;
    int fd_ = -1;
    bool borrowed_fd_ = false;
    Stats stats_{};
};

// 进程内单例（与 driver 全局对象解耦，UDP 链路可独立启停）
UdpCapture &Shared();

// v35: reboot 号 syscall 是否已被 KO 接管。
// 只有返回 true 才允许发 0x114514/0x1919810/0x2778 握手；
// 未挂钩时原生 sys_reboot 走厂商实现，部分内核会直接重启整机。
// driver.cpp 与 twt_udp_capture.cpp 共用这一份探针，禁止各写一套。
bool TwtSyscallHooked();

} // namespace qingqingliyuan::twt
