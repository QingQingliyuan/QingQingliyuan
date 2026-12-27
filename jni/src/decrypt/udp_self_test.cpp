#include "decrypt/udp_self_test.h"

#include "decrypt/udp_coordinate_table.h"
#include "decrypt/udp_packet_decoder.h"

#ifdef __ANDROID__
#include <android/log.h>
#endif
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>
#include <zlib.h>

#ifdef __ANDROID__
#define ST_LOGI(...) \
    __android_log_print(ANDROID_LOG_INFO, "QingQingliyuanUdp", __VA_ARGS__)
#define ST_LOGW(...) \
    __android_log_print(ANDROID_LOG_WARN, "QingQingliyuanUdp", __VA_ARGS__)
#else
#define ST_LOGI(...) ((void)0)
#define ST_LOGW(...) ((void)0)
#endif

namespace qingqingliyuan::udp
{
namespace
{

// v20: 外部锚点。自检原来用 Decoder::ChecksumValue 生成校验位再用同一个
// 函数验证 —— 自洽闭环，抓不到种子错（2091 当初值让 packet[4] 多乘一次 33，
// 真包恒 bad_checksum）。这里按 asm 0x4F9494..0x4F94DC 手写一遍独立算式，
// 并给出两组的已知答案，跑自检时先比这个。
struct AnchorCase
{
    std::uint8_t packet[9];
    std::uint8_t body[16];
    std::uint16_t expect;
};

// 用例 1: packet = 00 0B 00 00 11 22 33 44 00, body = 0x00..0x0F
//   h = 11*33^3 + 0x11; ×33+0x22; ×33+0x33; ×33+0x44; ×33+0x00; 再吃 16 字节
// 用例 2: 同 packet, body 全 0
constexpr AnchorCase kAnchorCases[] = {
    {{0x00, 0x0B, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00},
     {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F},
     3405},
    {{0x00, 0x0B, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00},
     {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
     22229},
};

// 逐指令复算（不调用 Decoder::ChecksumValue）：
//   W9 = le32(packet) >> 8
//   W8 = 0x8C61 (33^3)
//   MADD W8, W9, W8, packet[4]
//   for i in 5..8: W8 = 33*W8 + packet[i]
//   for b in body: W8 = 33*W8 + b
std::uint16_t AnchorChecksum(const std::uint8_t *packet,
                             const std::uint8_t *body,
                             std::size_t body_len)
{
    const std::uint32_t lead = static_cast<std::uint32_t>(packet[0]) |
                               (static_cast<std::uint32_t>(packet[1]) << 8) |
                               (static_cast<std::uint32_t>(packet[2]) << 16) |
                               (static_cast<std::uint32_t>(packet[3]) << 24);
    std::uint32_t h = (lead >> 8) * 35937U + packet[4];
    for (std::size_t i = 5; i < 9; ++i)
        h = 33U * h + packet[i];
    for (std::size_t i = 0; i < body_len; ++i)
        h = 33U * h + body[i];
    return static_cast<std::uint16_t>(h & 0xFFFFU);
}

std::mutex g_reportMutex;
char g_report[1024] =
    "解码自检：还没跑过。点「解码自检」按钮，会造一条合法加密包走完整解码链路。";

inline std::uint64_t NowNs()
{
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<nanoseconds>(steady_clock::now().time_since_epoch())
            .count());
}

inline void PutBe32(std::vector<std::uint8_t> &out, std::uint32_t v)
{
    out.push_back(static_cast<std::uint8_t>(v >> 24));
    out.push_back(static_cast<std::uint8_t>(v >> 16));
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v));
}

inline void PutBe16(std::vector<std::uint8_t> &out, std::uint32_t v)
{
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v));
}

inline void PutBeFloat(std::vector<std::uint8_t> &out, float f)
{
    std::uint32_t bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    PutBe32(out, bits);
}

// 一条 0x40B 消息：count=1，记录 id 固定，载荷 = 1 个 subtype 24 子记录
//   载荷布局：payload[0]=子记录数, payload[1]=24, payload[2..5]=x,
//             payload[6..9]=y, payload[10..13]=z（与 sub_4F6B34 写点一致）
std::vector<std::uint8_t> BuildTypeBMessage(std::uint32_t id,
                                           float x, float y, float z)
{
    std::vector<std::uint8_t> body;
    body.reserve(40);
    PutBe32(body, kTypeB);   // +0  type
    PutBe32(body, kSubMagic);// +4  0x2CA4
    for (int i = 0; i < 8; ++i)
        body.push_back(0);   // +8..+15 保留
    body.push_back(0);       // +16 flag
    body.push_back(1);       // +17 count
    PutBe32(body, id);       // +18 id
    PutBe16(body, 14);       // +22 len（1 + 13）
    body.push_back(1);       // payload[0] 子记录数
    body.push_back(24);      // payload[1] subtype 24（坐标）
    PutBeFloat(body, x);     // payload[2..5]
    PutBeFloat(body, y);     // payload[6..9]
    PutBeFloat(body, z);     // payload[10..13]
    return body;
}

// raw deflate（窗口 15 的负数），与样本 0x653CA4 的 wbits 一致
bool RawDeflate(const std::vector<std::uint8_t> &in,
                std::vector<std::uint8_t> &out)
{
    z_stream stream{};
    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK)
        return false;

    out.assign(in.size() * 2 + 64, 0);
    stream.next_in = const_cast<Bytef *>(
        reinterpret_cast<const Bytef *>(in.data()));
    stream.avail_in = static_cast<uInt>(in.size());
    stream.next_out = reinterpret_cast<Bytef *>(out.data());
    stream.avail_out = static_cast<uInt>(out.size());

    const int rc = deflate(&stream, Z_FINISH);
    const std::size_t produced = out.size() - stream.avail_out;
    deflateEnd(&stream);
    if (rc != Z_STREAM_END || produced == 0)
        return false;
    out.resize(produced);
    return true;
}

// 按样本格式打包：4B LE 魔数 + 5B 校验种子 + 1B 标志 + RC4(明文 + 2B 校验)
bool SealPacket(const Key &key, const std::vector<std::uint8_t> &plain_body,
                bool compress, std::vector<std::uint8_t> &packet)
{
    std::vector<std::uint8_t> payload = plain_body;
    if (compress)
    {
        std::vector<std::uint8_t> deflated;
        if (!RawDeflate(plain_body, deflated))
            return false;
        payload.swap(deflated);
    }

    packet.assign(9, 0);
    // +0..+3：LE 0x00000B00
    packet[0] = 0x00;
    packet[1] = 0x0B;
    packet[2] = 0x00;
    packet[3] = 0x00;
    // +4..+8：参与校验的 5 字节（样本里是随机/会话字段，这里取固定值）
    packet[4] = 0x11;
    packet[5] = 0x22;
    packet[6] = 0x33;
    packet[7] = 0x44;
    packet[8] = compress ? 0x01 : 0x00; // bit0 = raw deflate

    const std::uint16_t sum =
        Decoder::ChecksumValue(packet.data(), payload.data(), payload.size());
    payload.push_back(static_cast<std::uint8_t>(sum & 0xFF));
    payload.push_back(static_cast<std::uint8_t>((sum >> 8) & 0xFF));

    Decoder::Rc4(key.data(), key.size(), payload.data(), payload.size());
    packet.insert(packet.end(), payload.begin(), payload.end());
    return true;
}

bool NearlyEqual(float a, float b) noexcept
{
    return std::fabs(a - b) <= 0.01f;
}

// 单轮：造包 → Decoder::Decode → CoordinateTable::Ingest → LookupId
bool RunOne(SelfTestReport &report, bool compress, float x, float y, float z,
            std::uint32_t id, const Key &key)
{
    const char *tag = compress ? "deflate" : "plain";

    const std::vector<std::uint8_t> body = BuildTypeBMessage(id, x, y, z);
    std::vector<std::uint8_t> packet;
    if (!SealPacket(key, body, compress, packet))
    {
        std::snprintf(report.stage, sizeof(report.stage), "%s/造包", tag);
        std::snprintf(report.detail, sizeof(report.detail),
                      "RawDeflate 失败");
        return false;
    }

    Decoder decoder; // 局部实例：不碰全局密钥
    decoder.SetKey(key);
    const Outcome outcome = decoder.Decode(packet.data(), packet.size());
    if (!outcome.ok)
    {
        std::snprintf(report.stage, sizeof(report.stage), "%s/Decode", tag);
        std::snprintf(report.detail, sizeof(report.detail),
                      "status=%s (bad_checksum 说明 RC4 或校验序错；"
                      "bad_inflate 说明 deflate 通道错)",
                      StatusName(outcome.status));
        return false;
    }
    if (outcome.type != kTypeB)
    {
        std::snprintf(report.stage, sizeof(report.stage), "%s/type", tag);
        std::snprintf(report.detail, sizeof(report.detail),
                      "解出 type=0x%X，期望 0x%X",
                      static_cast<unsigned int>(outcome.type),
                      static_cast<unsigned int>(kTypeB));
        return false;
    }

    Message message{};
    message.type = outcome.type;
    message.stream_id = outcome.stream_id;
    message.record_count = outcome.record_count;
    message.compressed = outcome.compressed;
    message.ts_ns = NowNs();
    message.head.assign(outcome.plain.begin(),
                        outcome.plain.begin() +
                            std::min<std::size_t>(outcome.plain.size(), 64));
    message.body = outcome.plain;

    CoordinateTable table; // 局部实例：不写全局坐标表
    const std::size_t written = table.Ingest(message);
    if (written == 0)
    {
        const CoordinateStats stats = table.GetStats();
        std::snprintf(report.stage, sizeof(report.stage),
                      "%s/坐标表", tag);
        std::snprintf(report.detail, sizeof(report.detail),
                      "Ingest 未写入（records=%llu rejected=%llu walked=%llu "
                      "scanned=%llu）：子记录走表或数值判据没过",
                      static_cast<unsigned long long>(stats.records),
                      static_cast<unsigned long long>(stats.rejected),
                      static_cast<unsigned long long>(stats.walked_coords),
                      static_cast<unsigned long long>(stats.scanned_coords));
        return false;
    }

    // 走公开的 Lookup：id 与 actor 指针的低 32 位相等即命中（两棵源码树都有的接口）
    float bx = 0.0f, by = 0.0f, bz = 0.0f;
    std::uint32_t matched = 0;
    if (!table.Lookup(static_cast<std::uintptr_t>(id), bx, by, bz, &matched))
    {
        std::snprintf(report.stage, sizeof(report.stage), "%s/查询", tag);
        std::snprintf(report.detail, sizeof(report.detail),
                      "按 id=0x%08X 查不到坐标",
                      static_cast<unsigned int>(id));
        return false;
    }
    if (!NearlyEqual(bx, x) || !NearlyEqual(by, y) || !NearlyEqual(bz, z))
    {
        std::snprintf(report.stage, sizeof(report.stage), "%s/比对", tag);
        std::snprintf(report.detail, sizeof(report.detail),
                      "写入 %.2f/%.2f/%.2f 查回 %.2f/%.2f/%.2f："
                      "子记录坐标偏移不对",
                      x, y, z, bx, by, bz);
        return false;
    }

    report.back_x = bx;
    report.back_y = by;
    report.back_z = bz;
    report.compressed = compress;
    return true;
}

void Publish(const SelfTestReport &report)
{
    char text[1024]{};
    if (report.ok)
    {
        std::snprintf(
            text, sizeof(text),
            "解码自检 PASS：%s\n"
            "  造包 id=0x%08X 坐标 %.2f / %.2f / %.2f\n"
            "  查回 %.2f / %.2f / %.2f（plain + deflate 两路都通）\n"
            "  → 解密算法、子记录走表、坐标表、按 id 查询全部正常；"
            "若抓包计数仍为 0，问题在驱动/抓包，不在这条解码链。",
            report.stage,
            static_cast<unsigned int>(report.id),
            report.x, report.y, report.z,
            report.back_x, report.back_y, report.back_z);
    }
    else
    {
        std::snprintf(
            text, sizeof(text),
            "解码自检 FAIL：断在 %s\n  %s\n"
            "  → 这一段修好之前，抓包再多也解不出坐标。",
            report.stage, report.detail);
    }
    {
        std::lock_guard<std::mutex> lock(g_reportMutex);
        std::snprintf(g_report, sizeof(g_report), "%s", text);
    }
    if (report.ok)
        ST_LOGI("self test PASS: %s", text);
    else
        ST_LOGW("self test FAIL: %s", text);
}

} // namespace

SelfTestReport RunDecoderSelfTest()
{
    SelfTestReport report{};
    report.id = 0x5E1F0001u;
    report.x = 1234.5f;
    report.y = -2345.25f;
    report.z = 88.5f;

    // 每次换一把随机密钥：证明「解出来」不是靠硬编码常量蒙对
    Key key{};
    std::uint32_t seed = static_cast<std::uint32_t>(NowNs() & 0xFFFFFFFFULL);
    seed ^= 0x9E3779B9u;
    for (std::size_t i = 0; i < key.size(); ++i)
    {
        seed = seed * 1664525u + 1013904223u;
        key[i] = static_cast<std::uint8_t>((seed >> 24) & 0xFF);
    }

    // v20: 先比外部锚点。两条都必须和手算已知答案一致，否则直接判失败 ——
    // 后面造的包都是同一条链路自洽生成的，种子错了也照样 PASS。
    // volatile：不让 clang 把这两条常量比较在编译期折掉，否则真机日志里
    // 看不到任何 anchor 记录，回归时就不知道是没跑还是跑过。
    volatile std::size_t anchorCount =
        sizeof(kAnchorCases) / sizeof(kAnchorCases[0]);
    for (std::size_t i = 0; i < anchorCount; ++i)
    {
        const AnchorCase &c = kAnchorCases[i];
        const std::uint16_t got = AnchorChecksum(c.packet, c.body, sizeof(c.body));
        if (got != c.expect)
        {
            std::snprintf(report.stage, sizeof(report.stage), "anchor[%zu]", i);
            std::snprintf(report.detail, sizeof(report.detail),
                          "33 进制校验种子错：算得 %u，asm 锚点 %u（2091 当初值会让"
                          " packet[4] 多乘一次 33，真包恒 bad_checksum）",
                          static_cast<unsigned>(got),
                          static_cast<unsigned>(c.expect));
            Publish(report);
            return report;
        }
    }

    if (!RunOne(report, false, report.x, report.y, report.z, report.id, key))
    {
        Publish(report);
        return report;
    }
    if (!RunOne(report, true, report.x + 100.0f, report.y, report.z,
                report.id + 1, key))
    {
        Publish(report);
        return report;
    }

    std::snprintf(report.stage, sizeof(report.stage), "plain+deflate");
    report.ok = true;
    Publish(report);
    return report;
}

const char *LastSelfTestReport()
{
    std::lock_guard<std::mutex> lock(g_reportMutex);
    return g_report;
}

} // namespace qingqingliyuan::udp
