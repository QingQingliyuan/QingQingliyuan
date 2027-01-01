#include "decrypt/udp_pipeline.h"

#include "decrypt/udp_socket_finder.h"

#include "Android_draw/draw.h"
#include "driver/driver.h"

#include <android/log.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>

#define UDP_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuanUdp", __VA_ARGS__)
#define UDP_LOGW(...) \
    __android_log_print(ANDROID_LOG_WARN, "QingQingliyuanUdp", __VA_ARGS__)

namespace qingqingliyuan::udp
{
namespace
{

constexpr std::size_t kMaxMessages = 32;
constexpr std::size_t kMaxSamples = 8;
constexpr std::size_t kMessageHeadBytes = 64;
constexpr std::uint64_t kHarvestIntervalTicks = 600; // ~5 s @120fps
constexpr std::uint32_t kReadBatch = qingqingliyuan::twt::kUdpCapReadMax;
// v20: AF_PACKET 用户态后端每轮最多取这么多包。
constexpr std::uint32_t kUserspaceBatch = 32;

std::uint64_t NowNs()
{
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<nanoseconds>(steady_clock::now().time_since_epoch())
            .count());
}

} // namespace

const char *StateName(PipelineState state) noexcept
{
    switch (state)
    {
    case PipelineState::Idle:
        return "未开启";
    case PipelineState::NoDriver:
        return "TwT 驱动不可用";
    case PipelineState::NoGame:
        return "未连接游戏";
    case PipelineState::WaitingData:
        return "已开抓包，等待 UDP 包";
    case PipelineState::NeedKey:
        return "已收到包，密钥未取到";
    case PipelineState::Decoding:
        return "正在解密";
    }
    return "未知";
}

bool Pipeline::Tick(std::int32_t game_pid, int backend, bool kernel_allowed)
{
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.ticks;

    if (!driver)
    {
        stats_.state = PipelineState::NoDriver;
        return false;
    }
    if (game_pid <= 0)
    {
        stats_.state = PipelineState::NoGame;
        if (running_)
        {
            driver->udp_capture_release();
            running_ = false;
            active_pid_ = 0;
        }
        return false;
    }

    // v20：内核抓包仍然默认关（一个 ioctl 都不发），但不再等于「不能抓」——
    // 关掉内核门时自动落到 AF_PACKET 用户态后端，纯 socket，不需要驱动。
    if (!kernel_allowed)
    {
        if (running_)
        {
            driver->udp_capture_release();
            running_ = false;
            active_pid_ = 0;
        }
        return TickUserspace(game_pid) > 0;
    }

    // v22：勾了「允许内核抓包」，但本进程根本没有可用的内核 fd
    // （DFM 主 fd 没装、/proc/self/fd 里也没有 TwT/DFM 的 anon_inode）。
    // 这种情况下一个 ioctl 都不发 —— 历史上这里会走 fd 安装 syscall，
    // 在 aarch64 上等于 reboot(142)，游戏自保护直接杀进程/重启。
    // 现在明确告知，然后老老实实走用户态 AF_PACKET。
    if (!driver->udp_capture_kernel_ready() &&
        !driver->is_kernel_driver_connected() &&
        !driver->udp_capture_twt_backend())
    {
        if (running_)
        {
            driver->udp_capture_release();
            running_ = false;
            active_pid_ = 0;
        }
        std::snprintf(stats_.last_error, sizeof(stats_.last_error),
                      "无内核驱动 fd → 用户态 AF_PACKET（零 ioctl）");
        return TickUserspace(game_pid) > 0;
    }

    // v21：用户态跑着的时候，每 ~5 s 试一次回到内核（驱动可能是后加载的，
    // 也可能用户后来把 ko 装上了）。切回成功就丢掉 AF_PACKET。
    if (userspace_mode_ && stats_.ticks % 300 == 0)
    {
        if (driver->udp_capture_init(game_pid, 0x08000010u, backend_mode_))
        {
            userspace_.Close();
            userspace_mode_ = false;
            running_ = true;
            active_pid_ = game_pid;
            bind_ok_ = false;
            last_bind_tick_ = 0;
            init_failures_ = 0;
            stats_.last_error[0] = '\0';
            UDP_LOGI("UDP capture upgraded userspace -> kernel (pid=%d backend=%s)",
                     game_pid, driver->udp_capture_twt_backend() ? "TwT" : "DFM");
        }
    }

    // 切换后端：释放旧后端，清掉退避状态，下一帧重新初始化。
    if (backend_mode_ != backend)
    {
        if (running_)
        {
            driver->udp_capture_release();
            running_ = false;
            active_pid_ = 0;
        }
        backend_mode_ = backend;
        init_failures_ = 0;
        init_disabled_ = false;
        next_init_tick_ = 0;
        bind_ok_ = false;
        samples_.clear();
        harvest_tried_ = false;
    }

    // 首次 / 换进程：开抓包
    if (!running_ || active_pid_ != game_pid)
    {
        if (running_)
            driver->udp_capture_release();
        if (init_disabled_)
        {
            stats_.state = PipelineState::NoDriver;
            return false;
        }
        if (stats_.ticks < next_init_tick_)
        {
            // 退避窗口内：不再碰驱动 ioctl，等下一轮。
            stats_.state = PipelineState::NoDriver;
            return false;
        }
        samples_.clear();
        harvest_tried_ = false;
        if (active_pid_ != 0 && active_pid_ != game_pid)
            InvalidateApolloKeyLocked();
        key_ready_ = keys_.HasKey();
        // v21：内核优先。以前这里先看 is_kernel_driver_connected()（只反映
        // DFM 主 fd），主 fd 装不上就把整条内核链路短路掉，TwT 永远轮不到。
        // 现在直接调 udp_capture_init，由驱动层决定 DFM / TwT 哪条能开。
        if (!driver->udp_capture_init(game_pid, 0x08000010u, backend_mode_))
        {
            ++init_failures_;
            stats_.capture = driver->udp_capture_stats();
            const char *backendName = backend_mode_ == 1
                                          ? "仅TwT"
                                          : backend_mode_ == 2 ? "仅DFM" : "自动";
            const int twtErr = stats_.capture.last_errno;
            // 内核确实开不起来 → 当帧就落用户态，不等 5 秒退避，
            // 也不永久停用（用户态本来就能用，没必要禁掉整条管线）。
            if (init_failures_ == 1)
            {
                UDP_LOGW("kernel UDP capture unavailable (%s errno=%d) -> userspace AF_PACKET",
                         backendName, twtErr);
                std::snprintf(stats_.last_error, sizeof(stats_.last_error),
                              "内核抓包不可用（%s errno=%d），已切用户态 AF_PACKET",
                              backendName, twtErr);
            }
            return TickUserspace(game_pid) > 0;
        }
        init_failures_ = 0;
        init_disabled_ = false;
        next_init_tick_ = 0;
        stats_.last_error[0] = '\0';
        running_ = true;
        active_pid_ = game_pid;
        bind_ok_ = false;
        last_bind_tick_ = 0;
        UDP_LOGI("UDP pipeline started: pid=%d backend=%s key=%s", game_pid,
                 driver->udp_capture_twt_backend() ? "TwT" : "DFM",
                 key_ready_ ? KeySourceName(keys_.Source()) : "none");
    }

    // 精确绑定：不 bind 时驱动按 uid 粗匹配，同 uid 的登录/语音/心跳 socket
    // 会一起进环把环形 buffer 冲掉。这里从 /proc 找游戏的 UDP socket 再 bind；
    // 找不到/失败就继续粗匹配（不影响功能，只是抓得更杂）。socket 可能比
    // 抓包晚建立，所以每 5 秒重试一次直到绑上。
    if (!bind_ok_ &&
        (last_bind_tick_ == 0 ||
         stats_.ticks - last_bind_tick_ >= kHarvestIntervalTicks))
    {
        last_bind_tick_ = stats_.ticks;
        const int socket_fd = qingqingliyuan::udp::PickGameUdpSocket(game_pid);
        stats_.capture_fd = socket_fd;
        if (socket_fd >= 0)
        {
            if (driver->udp_capture_bind(game_pid, socket_fd))
            {
                bind_ok_ = true;
                UDP_LOGI("UDP capture bound to game socket fd=%d", socket_fd);
            }
            else
            {
                UDP_LOGW("UDP capture bind failed: fd=%d (继续 uid 粗匹配)",
                         socket_fd);
            }
        }
    }

    stats_.capture = driver->udp_capture_stats();
    stats_.key_source = keys_.Source();
    stats_.capture_twt = driver->udp_capture_twt_backend();
    stats_.capture_bound = stats_.capture.exact_bound;

    // 读一批
    if (read_buffer_.size() != kReadBatch)
        read_buffer_.resize(kReadBatch);
    std::uint32_t got = 0;
    if (!driver->udp_capture_read(read_buffer_.data(), kReadBatch, &got))
    {
        // v21: 内核读到一半失效（驱动卸载 / hook 被摘）→ 不把管线判死，
        // 直接切用户态，下一帧 socket 就能续上。
        if (running_)
        {
            driver->udp_capture_release();
            running_ = false;
            active_pid_ = 0;
        }
        UDP_LOGW("kernel UDP read failed -> fallback to userspace AF_PACKET");
        std::snprintf(stats_.last_error, sizeof(stats_.last_error),
                      "内核抓包读失败，已切用户态 AF_PACKET");
        return TickUserspace(game_pid) > 0;
    }

    if (got == 0)
    {
        if (!key_ready_)
            stats_.state = PipelineState::NeedKey;
        else if (stats_.packets_seen == 0)
            stats_.state = PipelineState::WaitingData;
        return true;
    }

    ProcessBatch(got, game_pid);

    if (!key_ready_)
        stats_.state = PipelineState::NeedKey;
    else if (stats_.decoded > 0)
        stats_.state = PipelineState::Decoding;
    else
        stats_.state = PipelineState::WaitingData;
    return true;
}

void Pipeline::ProcessBatch(std::uint32_t got, std::int32_t game_pid)
{
    const std::size_t limit = std::min<std::size_t>(got, read_buffer_.size());
    for (std::size_t i = 0; i < limit; ++i)
    {
        const qingqingliyuan::twt::UdpCapPacket &packet = read_buffer_[i];
        ++stats_.packets_seen;
        // payload_len 由内核填写，必须自己夹一次：超过 2048 就是驱动返回了坏记录，
        // 再往下走会越界读 struct 尾部之外的内存。
        if (packet.payload_len < kPacketHeaderSize ||
            packet.payload_len > qingqingliyuan::twt::kUdpCapMaxPayload)
            continue;

        const std::uint8_t *payload = packet.payload;
        const std::size_t size = packet.payload_len;
        if (size < 4 ||
            (static_cast<std::uint32_t>(payload[0]) |
             (static_cast<std::uint32_t>(payload[1]) << 8) |
             (static_cast<std::uint32_t>(payload[2]) << 16) |
             (static_cast<std::uint32_t>(payload[3]) << 24)) != kPacketMagic)
            continue;

        ++stats_.packets_magic;
        stats_.last_packet_len = size;

        // 采样：给密钥搜索用（只留 8 个，避免内存膨胀）
        if (!key_ready_ && samples_.size() < kMaxSamples)
            samples_.emplace_back(payload, payload + size);

        if (!key_ready_)
            continue;

        FeedLocked(payload, size);
    }

    // 密钥没取到就周期性重试（避免每帧都扫对象链）
    if (!key_ready_ && !samples_.empty() &&
        (last_harvest_tick_ == 0 ||
         stats_.ticks - last_harvest_tick_ >= kHarvestIntervalTicks))
    {
        last_harvest_tick_ = stats_.ticks;
        ++stats_.key_attempts;
        harvest_tried_ = true;

        const std::uintptr_t apollo = driver->get_module_base_process(
            game_pid, "libapollo.so");
        const auto reader = [game_pid](std::uintptr_t addr, void *buffer,
                                       std::size_t size) {
            return driver->read_process(game_pid, addr, buffer, size);
        };
        if (keys_.Harvest(apollo, reader, samples_))
        {
            key_ready_ = true;
            bad_checksum_streak_ = 0;
            Shared().SetKey(keys_.Get());
            UDP_LOGI("UDP key harvested: %s", KeySourceName(keys_.Source()));
        }
        else
        {
            UDP_LOGW("UDP key harvest failed (apollo=0x%llx container=0x%llx "
                     "first=0x%llx count=%llu nodes=%llu candidates=%llu)",
                     static_cast<unsigned long long>(apollo),
                     static_cast<unsigned long long>(keys_.last_container),
                     static_cast<unsigned long long>(keys_.last_first_node),
                     static_cast<unsigned long long>(keys_.last_node_count),
                     static_cast<unsigned long long>(keys_.nodes_visited),
                     static_cast<unsigned long long>(keys_.candidates_seen));
        }
        stats_.key_candidates = keys_.candidates_seen;
        stats_.key_nodes = keys_.nodes_visited;
        stats_.chain_container = keys_.last_container;
        stats_.chain_first = keys_.last_first_node;
        stats_.chain_count = keys_.last_node_count;
        stats_.chain_strict = keys_.chain_strict_ok;
        stats_.chain_relaxed = keys_.chain_relaxed_ok;
    }
}

// v20: 用户态 AF_PACKET 后端。整个函数不发任何 ioctl / syscall 注入，
// 只做 socket 收发 + 复用同一套魔数过滤/采样/解密/密钥收割。
std::size_t Pipeline::TickUserspace(std::int32_t game_pid)
{
    if (userspace_mode_ && active_pid_ != 0 && active_pid_ != game_pid)
    {
        userspace_.Close();
        userspace_mode_ = false;
        active_pid_ = 0;
        InvalidateApolloKeyLocked();
    }
    if (!userspace_mode_ || !userspace_.IsOpen())
    {
        if (!userspace_.Open(game_pid))
        {
            stats_.state = PipelineState::NoDriver;
            std::snprintf(stats_.last_error, sizeof(stats_.last_error), "%s",
                          userspace_.LastError());
            UDP_LOGW("userspace capture open failed: %s", userspace_.LastError());
            return 0;
        }
        userspace_mode_ = true;
        active_pid_ = game_pid;
        samples_.clear();
        harvest_tried_ = false;
        bad_checksum_streak_ = 0;
        key_ready_ = keys_.HasKey();
        UDP_LOGI("UDP pipeline started (userspace AF_PACKET): pid=%d port=%u key=%s",
                 game_pid,
                 static_cast<unsigned>(userspace_.GetStats().game_port),
                 key_ready_ ? KeySourceName(keys_.Source()) : "none");
    }

    // v30: AfPacketCapture::Read 会清空并 push_back，此处仅 reserve，避免预填零元素。
    read_buffer_.clear();
    read_buffer_.reserve(kUserspaceBatch);
    const std::size_t got = userspace_.Read(read_buffer_, kUserspaceBatch);

    const AfPacketStats af = userspace_.GetStats();
    stats_.capture_userspace = true;
    stats_.capture_twt = false;
    stats_.capture_bound = af.bound_port;
    stats_.capture_fd = -1;
    stats_.key_source = keys_.Source();

    // v44: 用户态 AF_PACKET 后端每 ~5 s（600 tick @120fps）打一行状态，便于真机
    // 无 UI 时定位 UDP 管线卡在哪一步（抓不到包 / 抓到非魔数包 / 缺 key / 解码失败）。
    if (stats_.ticks % 600 == 0)
    {
        UDP_LOGI("UDP stats tick=%llu state=%s got=%zu port=%u bound=%d ifaces=%d read=%llu udp=%llu matched=%llu dropped=%llu mismatch=%llu seen=%llu magic=%llu decoded=%llu key=%s key_attempts=%llu key_cand=%llu strict=%llu relaxed=%llu errno=%d errmsg=%s",
                 static_cast<unsigned long long>(stats_.ticks),
                 StateName(stats_.state),
                 got,
                 static_cast<unsigned>(af.game_port),
                 af.bound_port ? 1 : 0,
                 af.interfaces,
                 static_cast<unsigned long long>(af.read_packets),
                 static_cast<unsigned long long>(af.udp_packets),
                 static_cast<unsigned long long>(af.matched),
                 static_cast<unsigned long long>(af.dropped),
                 static_cast<unsigned long long>(af.port_mismatch),
                 static_cast<unsigned long long>(stats_.packets_seen),
                 static_cast<unsigned long long>(stats_.packets_magic),
                 static_cast<unsigned long long>(stats_.decoded),
                 KeySourceName(keys_.Source()),
                 static_cast<unsigned long long>(stats_.key_attempts),
                 static_cast<unsigned long long>(stats_.key_candidates),
                 static_cast<unsigned long long>(stats_.chain_strict),
                 static_cast<unsigned long long>(stats_.chain_relaxed),
                 af.last_errno,
                 stats_.last_error);
    }

    if (got == 0)
    {
        if (!key_ready_)
            stats_.state = stats_.packets_magic > 0 ? PipelineState::NeedKey
                                                    : PipelineState::WaitingData;
        else if (stats_.decoded > 0)
            stats_.state = PipelineState::Decoding;
        else
            stats_.state = PipelineState::WaitingData;
        if (stats_.packets_magic == 0 && af.udp_packets > 0)
        {
            std::snprintf(stats_.last_error, sizeof(stats_.last_error),
                          "已抓到 %llu 个 UDP 包，但都不是 0x00000B00 头（端口过滤 %u）",
                          static_cast<unsigned long long>(af.udp_packets),
                          static_cast<unsigned>(af.game_port));
        }
        return 0;
    }

    ProcessBatch(static_cast<std::uint32_t>(got), game_pid);

    if (!key_ready_)
        stats_.state = PipelineState::NeedKey;
    else if (stats_.decoded > 0)
        stats_.state = PipelineState::Decoding;
    else
        stats_.state = PipelineState::WaitingData;
    return got;
}

Outcome Pipeline::Feed(const std::uint8_t *data, std::size_t size)
{
    std::lock_guard<std::mutex> lock(mutex_);
    return FeedLocked(data, size);
}

Outcome Pipeline::FeedLocked(const std::uint8_t *data, std::size_t size)
{
    Decoder &decoder = Shared();
    if (key_ready_ && !decoder.HasKey())
        decoder.SetKey(keys_.Get());

    Outcome outcome = decoder.Decode(data, size);
    if (!outcome.ok)
    {
        // v30: 仅当密钥来自自动收割的 ApolloChain 且连续校验失败达到阈值时，
        // 作废旧会话密钥并重新采样收割（换局/重连后会话 key 会变）。
        if (outcome.status == Status::BadChecksum &&
            keys_.Source() == KeySource::ApolloChain)
        {
            if (++bad_checksum_streak_ >= 16)
            {
                UDP_LOGW("UDP ApolloChain key 连续 %u 次校验失败，作废并重新收割",
                         bad_checksum_streak_);
                InvalidateApolloKeyLocked();
                if (data && size >= kPacketHeaderSize && samples_.size() < kMaxSamples)
                    samples_.emplace_back(data, data + size);
            }
        }
        return outcome;
    }

    bad_checksum_streak_ = 0;

    ++stats_.decoded;
    stats_.decoded_bytes += outcome.plain.size();
    if (outcome.type == kTypeA)
        ++stats_.decoded_a;
    else if (outcome.type == kTypeC)
        ++stats_.decoded_c;
    else
        ++stats_.decoded_b;
    if (outcome.compressed)
        ++stats_.inflate_hits;
    stats_.last_type = outcome.type;
    stats_.last_stream = outcome.stream_id;
    stats_.last_records = outcome.record_count;

    Message message{};
    message.type = outcome.type;
    message.stream_id = outcome.stream_id;
    message.record_count = outcome.record_count;
    message.compressed = outcome.compressed;
    message.ts_ns = NowNs();
    const std::size_t head = std::min(outcome.plain.size(), kMessageHeadBytes);
    message.head.assign(outcome.plain.begin(), outcome.plain.begin() + head);
    // 完整明文：0x40B 的坐标在记录体里，截断到 64 字节等于丢掉坐标。
    message.body = outcome.plain;
    messages_.push_back(std::move(message));
    while (messages_.size() > kMaxMessages)
        messages_.pop_front();

    // 诊断：只打首包明文前 48 字节，用于对照子记录表定位坐标偏移。
    if (stats_.decoded == 1)
    {
        char hex[3 * 48 + 1]{};
        const std::size_t n = std::min<std::size_t>(outcome.plain.size(), 48);
        for (std::size_t i = 0; i < n; ++i)
            std::snprintf(hex + i * 3, 4, "%02X ", outcome.plain[i]);
        UDP_LOGI("first plain type=0x%X len=%zu head=%s",
                 static_cast<unsigned int>(outcome.type),
                 outcome.plain.size(), hex);
    }
    return outcome;
}

void Pipeline::InvalidateApolloKeyLocked()
{
    bad_checksum_streak_ = 0;
    if (keys_.Source() == KeySource::ApolloChain)
    {
        keys_.Clear();
        Shared().ClearKey();
        key_ready_ = false;
        harvest_tried_ = false;
        last_harvest_tick_ = 0;
        samples_.clear();
        stats_.key_source = KeySource::None;
    }
}

void Pipeline::Stop()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (running_ && driver)
        driver->udp_capture_release();
    userspace_.Close();
    userspace_mode_ = false;
    running_ = false;
    active_pid_ = 0;
    bad_checksum_streak_ = 0;
    init_failures_ = 0;
    init_disabled_ = false;
    next_init_tick_ = 0;
    stats_.capture_userspace = false;
    stats_.last_error[0] = '\0';
    stats_.state = PipelineState::Idle;
}

bool Pipeline::Running() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    // v30: 用户态 AF_PACKET 模式下 running_ 为 false，必须同时检查 userspace_mode_，
    // 否则关闭 config.udp_decrypt 时 Stop() 永不被调用，导致原始套接字泄露。
    return running_ || userspace_mode_;
}

PipelineStats Pipeline::GetStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    PipelineStats copy = stats_;
    if (driver)
        copy.capture = driver->udp_capture_stats();
    return copy;
}

std::vector<Message> Pipeline::SnapshotMessages(std::size_t max_count) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Message> out;
    const std::size_t count = std::min(max_count, messages_.size());
    out.reserve(count);
    for (std::size_t i = messages_.size() - count; i < messages_.size(); ++i)
        out.push_back(messages_[i]);
    return out;
}

std::size_t Pipeline::DrainNew(
    std::uint64_t &since_ts_ns,
    const std::function<void(const Message &)> &fn) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t delivered = 0;
    std::uint64_t newest = since_ts_ns;
    for (const Message &message : messages_)
    {
        if (message.ts_ns <= since_ts_ns)
            continue;
        if (fn)
            fn(message);
        ++delivered;
        if (message.ts_ns > newest)
            newest = message.ts_ns;
    }
    since_ts_ns = newest;
    return delivered;
}

void Pipeline::ResetCounters()
{
    std::lock_guard<std::mutex> lock(mutex_);
    const PipelineState state = stats_.state;
    stats_ = {};
    stats_.state = state;
    messages_.clear();
    samples_.clear();
    last_harvest_tick_ = 0;
    init_failures_ = 0;
    init_disabled_ = false;
    next_init_tick_ = 0;
    Shared().ResetStats();
}

bool Pipeline::SetKeyHex(const char *hex32)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!keys_.SetHex(hex32))
        return false;
    key_ready_ = true;
    stats_.key_source = keys_.Source();
    Shared().SetKey(keys_.Get());
    return true;
}

bool Pipeline::HasKey() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return key_ready_ || keys_.HasKey();
}

Pipeline &SharedPipeline()
{
    static Pipeline instance;
    return instance;
}

} // namespace qingqingliyuan::udp
