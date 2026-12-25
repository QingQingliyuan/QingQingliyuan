// ============================================================================
//  udp_pipeline.h —— UDP 解密管线（抓包 → 取密钥 → 解密 → 记录）
//
//  三种解密方式并列，互不替代：
//    1. 内存直读 + 候选校验（原有，坐标解密）
//    2. UDP 解密（大肥鱼粥 4.9 的方式，本文件）
//    3. 关闭
//
//  管线每帧最多做一次（由渲染线程调用，无后台线程）：
//    Tick(pid)
//      ├─ 首次：driver->udp_capture_init(pid)（TwT 驱动 kprobe hook）
//      ├─ driver->udp_capture_read(...)  取一批 twt_udp_cap_packet
//      ├─ 攒够 ≥1 个 0x00000B00 样本包后 Harvest 一次密钥
//      └─ 逐包 Decoder::Decode，成功的进统计与最近消息环
//
//  密钥来源不可静态确定（libapollo 运行时对象链），所以这里：
//    - 先试环境变量 DFM_SGAME_PAYLOAD_KEY
//    - 再试 libapollo 对象链 + 样本包校验
//    - 都失败就如实报「未取到密钥」，不伪造坐标
// ============================================================================
#pragma once

#include "decrypt/udp_afpacket.h"
#include "decrypt/udp_key_provider.h"
#include "decrypt/udp_packet_decoder.h"
#include "driver/twt_udp_capture.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <vector>

namespace qingqingliyuan::udp
{

enum class PipelineState
{
    Idle = 0,       // 未开启
    NoDriver,       // 驱动不可用（且用户态后端也没起来）
    NoGame,         // 没有目标 pid
    WaitingData,    // 已开抓包，还没收到包
    NeedKey,        // 有包，但密钥没取到
    Decoding,       // 正常解密
};

const char *StateName(PipelineState state) noexcept;

struct PipelineStats
{
    PipelineState state = PipelineState::Idle;
    std::uint64_t ticks = 0;
    std::uint64_t packets_seen = 0;     // 从驱动读到的 UDP 包总数
    std::uint64_t packets_magic = 0;    // 其中带 0x00000B00 头的
    std::uint64_t decoded = 0;          // 成功解出 0x40A/0x40B
    std::uint64_t decoded_a = 0;
    std::uint64_t decoded_b = 0;
    // v37: 大肥鱼粥 5.8 的 0x43F（与 0x40A 同分支、同 0x20 固定头）。
    std::uint64_t decoded_c = 0;
    std::uint64_t decoded_bytes = 0;
    std::uint64_t inflate_hits = 0;     // 走过 deflate 的
    std::uint64_t key_attempts = 0;
    std::uint64_t key_candidates = 0;   // 对象链上收集到的候选密钥数
    std::uint64_t key_nodes = 0;        // 对象链遍历过的节点数
    std::uint64_t chain_container = 0;  // apollo+0x77C460 解出的容器
    std::uint64_t chain_first = 0;      // 容器 +0x18 首节点
    std::uint64_t chain_count = 0;      // 容器 +0x30 + 1
    std::uint64_t chain_strict = 0;     // 通过 RTTI 三段校验的候选
    std::uint64_t chain_relaxed = 0;    // 仅靠字段判据的候选
    std::uint64_t last_packet_len = 0;
    std::uint32_t last_type = 0;
    std::uint32_t last_stream = 0;
    std::uint32_t last_records = 0;
    KeySource key_source = KeySource::None;
    qingqingliyuan::twt::Stats capture{};
    bool capture_twt = false;           // 抓包后端：true=TwT，false=DFM 主 fd
    bool capture_userspace = false;     // v20: AF_PACKET 用户态后端（不碰 ioctl）
    bool capture_bound = false;         // 是否 bind 到具体 socket
    std::int32_t capture_fd = -1;       // 绑定的游戏 UDP socket fd（-1=没找到）
    // v14：初始化失败原因（UI 直接显示；不再每帧重试驱动 ioctl）
    char last_error[96] = {};
};

// 一条已解出的消息（保留完整明文，坐标解析要用记录体，不能只留头部）
struct Message
{
    std::uint32_t type = 0;
    std::uint32_t stream_id = 0;
    std::uint32_t record_count = 0;
    bool compressed = false;
    std::uint64_t ts_ns = 0;
    std::vector<std::uint8_t> head; // 前 64 字节（调试/UI 用）
    std::vector<std::uint8_t> body; // 完整明文（0x2CA4 头 + 记录体）
};

class Pipeline
{
public:
    // 每帧调一次；开启时返回 true。thread-safe。
    // backend: 0=自动(有 DFM fd 就用 DFM，不再隐式走 TwT),
    //          1=仅 TwT, 2=仅 DFM
    // kernel_allowed=false 时完全不碰内核 ioctl / reboot syscall：
    // 部分环境下这些调用会触发游戏自保护把进程直接重启。
    bool Tick(std::int32_t game_pid, int backend = 0, bool kernel_allowed = true);

    void Stop();
    bool Running() const;

    PipelineStats GetStats() const;
    std::vector<Message> SnapshotMessages(std::size_t max_count) const;
    // 只把 ts_ns > since_ts_ns 的新消息交给回调，不复制 body。
    // 回调在持锁期间执行，必须轻量、不得再次进入本管线。
    std::size_t DrainNew(std::uint64_t &since_ts_ns,
                         const std::function<void(const Message &)> &fn) const;
    void ResetCounters();

    // 手动注入密钥（调试用）：32 位 hex
    bool SetKeyHex(const char *hex32);
    bool HasKey() const;

    // 供离线复算/单元测试：直接喂一个包
    Outcome Feed(const std::uint8_t *data, std::size_t size);

private:
    // 调用方必须已持有 mutex_
    Outcome FeedLocked(const std::uint8_t *data, std::size_t size);

    mutable std::mutex mutex_;
    KeyProvider keys_;
    std::deque<Message> messages_;
    std::vector<std::vector<std::uint8_t>> samples_;
    PipelineStats stats_{};
    std::int32_t active_pid_ = 0;
    bool running_ = false;
    bool key_ready_ = false;
    bool harvest_tried_ = false;
    std::uint32_t bad_checksum_streak_ = 0;
    std::uint64_t last_harvest_tick_ = 0;
    std::uint64_t last_bind_tick_ = 0;
    bool bind_ok_ = false;
    // v14：驱动初始化退避。失败后不再每帧重试（旧逻辑 60 次/秒调
    // TwT reboot syscall + DFM 0x4010441A，正是「点 UDP 直接闪退」的来源）。
    int backend_mode_ = 0;
    int init_failures_ = 0;
    std::uint64_t next_init_tick_ = 0;
    bool init_disabled_ = false;
    std::vector<qingqingliyuan::twt::UdpCapPacket> read_buffer_;
    // v20: 内核门被关 / 驱动缺失时的用户态后端（AF_PACKET），
    // 完全走 socket，不发任何 ioctl。
    qingqingliyuan::udp::AfPacketCapture userspace_;
    bool userspace_mode_ = false;
    std::size_t TickUserspace(std::int32_t game_pid);
    // 内核 / 用户态两条后端共用的批处理：魔数过滤 → 采样 → 解密 → 密钥收割。
    void ProcessBatch(std::uint32_t got, std::int32_t game_pid);
    // 换进程或连续校验失败时，仅作废自动收割的 ApolloChain 会话密钥（保留手动/环境变量密钥）。
    void InvalidateApolloKeyLocked();
};

Pipeline &SharedPipeline();

} // namespace qingqingliyuan::udp
