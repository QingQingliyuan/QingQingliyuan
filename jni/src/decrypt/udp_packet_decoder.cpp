#include "decrypt/udp_packet_decoder.h"

#include <cstring>
#include <zlib.h>

namespace qingqingliyuan::udp
{
namespace
{

inline std::uint32_t ReadBe32(const std::uint8_t *p) noexcept
{
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

inline std::uint32_t ReadLe32(const std::uint8_t *p) noexcept
{
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint32_t ReadBe16(const std::uint8_t *p) noexcept
{
    return (static_cast<std::uint32_t>(p[0]) << 8) |
           static_cast<std::uint32_t>(p[1]);
}

inline int HexNibble(char c) noexcept
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// 样本 0x653CA4：malloc(0xA0D0) 初始化 inflate_state，wbits 置 15。
// 这里是 raw deflate；为了容错再试 zlib / gzip 两种封装。
bool Inflate(const std::uint8_t *src, std::size_t src_len,
             std::vector<std::uint8_t> &out)
{
    static const int kWindowBits[] = {-15, 15, 31};
    for (int wbits : kWindowBits)
    {
        z_stream stream{};
        if (inflateInit2(&stream, wbits) != Z_OK)
            continue;

        out.assign(kPlainMax, 0);
        stream.next_in = const_cast<Bytef *>(
            reinterpret_cast<const Bytef *>(src));
        stream.avail_in = static_cast<uInt>(src_len);
        stream.next_out = reinterpret_cast<Bytef *>(out.data());
        stream.avail_out = static_cast<uInt>(out.size());

        const int rc = inflate(&stream, Z_FINISH);
        const std::size_t produced = out.size() - stream.avail_out;
        inflateEnd(&stream);

        if (rc == Z_STREAM_END && produced > 0 && produced <= kPlainMax)
        {
            out.resize(produced);
            return true;
        }
        out.clear();
    }
    return false;
}

} // namespace

const char *StatusName(Status status) noexcept
{
    switch (status)
    {
    case Status::Ok:
        return "ok";
    case Status::Empty:
        return "empty";
    case Status::TooShort:
        return "too_short";
    case Status::BadMagic:
        return "bad_magic";
    case Status::BadChecksum:
        return "bad_checksum";
    case Status::BadInflate:
        return "bad_inflate";
    case Status::SubShort:
        return "sub_short";
    case Status::UnknownType:
        return "unknown_type";
    case Status::BadSubHeader:
        return "bad_sub_header";
    }
    return "unknown";
}

void Decoder::Rc4(const std::uint8_t *key, std::size_t key_len,
                  std::uint8_t *buffer, std::size_t length)
{
    if (!key || key_len == 0 || !buffer || length == 0)
        return;

    std::uint8_t s[256];
    for (int i = 0; i < 256; ++i)
        s[i] = static_cast<std::uint8_t>(i);

    // KSA —— 与 0x4F9404..0x4F9438 逐指令一致
    std::uint32_t j = 0;
    std::size_t k = 0;
    for (std::uint32_t i = 0; i < 256; ++i)
    {
        const std::uint8_t si = s[i];
        j = (j + key[k] + si) & 0xFFU;
        if (++k == key_len)
            k = 0;
        s[i] = s[j];
        s[j] = si;
    }

    // PRGA —— 与 0x4F944C..0x4F9490 一致
    std::uint32_t i = 0;
    std::uint32_t acc = 0;
    for (std::size_t n = 0; n < length; ++n)
    {
        i = (i + 1) & 0xFFU;
        const std::uint8_t a = s[i];
        acc = (acc + a) & 0xFFU;
        s[i] = s[acc];
        s[acc] = a;
        const std::uint8_t kk =
            s[(static_cast<std::uint32_t>(s[i]) + a) & 0xFFU];
        buffer[n] ^= kk;
    }
}

std::uint16_t Decoder::ChecksumValue(const std::uint8_t *packet,
                                     const std::uint8_t *plain,
                                     std::size_t plain_len)
{
    // v20 修正：种子权重。
    // 样本 0x4F9494..0x4F94DC 逐指令：
    //   LDR  W9, [SP]          ; W9 = le32(packet) >> 8 = 0x00000B = 11
    //   MOV  W8, #0x8C61       ; 35937 = 33^3
    //   LDRB W19, [X25,#4]     ; packet[4]
    //   MADD W8, W9, W8, W19   ; h = 11*33^3 + packet[4]   ← packet[4] 只加一次
    //   ADD  W8, W8, W8, LSL#5 ; 再连续 4 次 ×33 + packet[5..8]
    // 旧代码写的是 h = 2091 起手再吃 packet[4..8]（5 次乘），等于把
    // packet[4] 多乘了一次 33 → 真包恒 bad_checksum → 候选密钥全灭。
    // 等价写法：h = 11*33^3 + packet[4]；for i in 5..8: h = 33h + packet[i]
    const std::uint32_t lead = ReadLe32(packet) >> 8;
    std::uint32_t h = lead * kChecksumSeed + packet[4];
    for (std::size_t i = 5; i < 9; ++i)
        h = kChecksumMul * h + packet[i];
    for (std::size_t i = 0; i < plain_len; ++i)
        h = kChecksumMul * h + plain[i];
    return static_cast<std::uint16_t>(h & 0xFFFFU);
}

bool Decoder::Checksum(const std::uint8_t *packet,
                       const std::uint8_t *plain,
                       std::size_t plain_len)
{
    if (!packet || !plain || plain_len < kChecksumSize + 1)
        return false;
    const std::size_t body = plain_len - kChecksumSize;
    const std::uint16_t expect =
        static_cast<std::uint16_t>(plain[body]) |
        static_cast<std::uint16_t>(plain[body + 1] << 8);
    return ChecksumValue(packet, plain, body) == expect;
}

void Decoder::SetKey(const Key &key)
{
    std::lock_guard<std::mutex> lock(mutex_);
    key_ = key;
    has_key_ = true;
}

bool Decoder::SetKeyHex(const char *hex32)
{
    if (!hex32 || std::strlen(hex32) < kKeySize * 2)
        return false;
    Key key{};
    for (std::size_t i = 0; i < kKeySize; ++i)
    {
        const int hi = HexNibble(hex32[i * 2]);
        const int lo = HexNibble(hex32[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        key[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    SetKey(key);
    return true;
}

void Decoder::ClearKey()
{
    std::lock_guard<std::mutex> lock(mutex_);
    key_.fill(0);
    has_key_ = false;
}

bool Decoder::HasKey() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return has_key_;
}

Outcome Decoder::Decode(const std::uint8_t *data, std::size_t size) const
{
    Outcome result;

    Key key{};
    bool has_key = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        key = key_;
        has_key = has_key_;
        ++stats_.attempted;
    }

    const auto fail = [&](Status status) {
        result.status = status;
        result.ok = false;
        std::lock_guard<std::mutex> lock(mutex_);
        switch (status)
        {
        case Status::BadMagic:    ++stats_.bad_magic; break;
        case Status::BadChecksum: ++stats_.bad_checksum; break;
        case Status::BadInflate:  ++stats_.bad_inflate; break;
        case Status::UnknownType: ++stats_.unknown_type; break;
        default:                  ++stats_.other_error; break;
        }
        return result;
    };

    if (!data || size <= 10)
        return fail(Status::TooShort);
    if (!has_key)
        return fail(Status::BadChecksum); // 无密钥时用校验位当探测信号

    // 1. 包头：前 4 字节 LE 必须是 0x00000B00
    if (ReadLe32(data) != kPacketMagic)
        return fail(Status::BadMagic);

    // 2. 密文从 +9 开始
    const std::size_t cipher_len = size - kPacketHeaderSize;
    if (cipher_len < kChecksumSize + 1)
        return fail(Status::TooShort);

    std::vector<std::uint8_t> plain(data + kPacketHeaderSize,
                                    data + size);
    Rc4(key.data(), key.size(), plain.data(), plain.size());

    // 3. 33 进制滚动校验（尾部 2 字节）
    if (!Checksum(data, plain.data(), plain.size()))
        return fail(Status::BadChecksum);

    // 4. packet[8] & 1 → 明文还要 raw inflate 一次
    std::size_t body_len = plain.size() - kChecksumSize;
    std::vector<std::uint8_t> inflated;
    const bool compressed = (data[8] & 0x01U) != 0;
    const std::uint8_t *body = plain.data();

    if (compressed)
    {
        if (!Inflate(plain.data(), body_len, inflated))
            return fail(Status::BadInflate);
        body = inflated.data();
        body_len = inflated.size();
        result.compressed = true;
    }

    // 5. 子头（0x4F96A8..0x4F96E8）：
    //      +0  u32 BE = type  0x40A / 0x40B
    //      +4  u32 BE = 0x2CA4
    //    注意顺序：type 在前，魔数在后。写反会全部落到 status=8。
    if (body_len < 0x10)
        return fail(Status::SubShort);

    const std::uint32_t type = ReadBe32(body);
    const std::uint32_t magic = ReadBe32(body + 4);
    if (magic != kSubMagic)
        return fail(Status::BadSubHeader);
    if (type != kTypeA && type != kTypeB && type != kTypeC)
        return fail(Status::UnknownType);

    if (type == kTypeA || type == kTypeC)
    {
        // 0x40A（0x4F9B04 分支）：
        // 0x43F 是大肥鱼粥 5.8 新增的类型；0x1C24918 起的 switch 里它与
        // 0x40A 共用同一分支、同一 0x20 固定头，所以按 0x40A 布局解析。
        //   +16 u32 BE = stream id
        //   +20 u16 BE = payload_len（样本 W27）
        //   +22 起 payload_len 字节，首字节 = 记录数（<= 0x50）
        //   总长必须 == payload_len + 22；payload_len >= (2*count | 1)
        if (body_len <= 0x16)
            return fail(Status::BadSubHeader);
        result.stream_id = ReadBe32(body + 16);
        const std::uint32_t payload_len = ReadBe16(body + 20);
        if (body_len != static_cast<std::size_t>(payload_len) + 22U)
            return fail(Status::BadSubHeader);
        const std::uint32_t count = body[22];
        if (count > 0x50)
            return fail(Status::BadSubHeader);
        if (payload_len < (2U * count | 1U))
            return fail(Status::BadSubHeader);
        // 同一道 0x515 门（0x4F9704..0x4F9718）：payload_len ∈ [1, 1300]
        if (payload_len > kMaxRecordLen)
            return fail(Status::BadSubHeader);
        result.record_count = count;
    }
    else
    {
        // 0x40B（0x4F996C 分支）：
        //   +16 u8 = 标志
        //   +17 u8 = 记录数（<= 0x40）
        //   +18 起每条 { u32 BE id; u16 BE len; 载荷[len] }
        //     载荷首字节 = 子计数（<= 0x50）
        //     len <= 1300（0x515 门：`(len-0x515) UXTH > 0xFAEC` 即拒）
        //     len >= (2*子计数 | 1)
        //   步长 6 + len，最终游标必须正好等于末尾
        //   count == 0 时 body_len 必须正好 0x12
        if (body_len <= 0x11)
            return fail(Status::BadSubHeader);
        const std::uint32_t count = body[17];
        if (count > 0x40)
            return fail(Status::BadSubHeader);
        if (count == 0)
        {
            if (body_len != 0x12)
                return fail(Status::BadSubHeader);
            result.record_count = 0;
            result.status = Status::Ok;
            result.ok = true;
            result.type = type;
            result.plain.assign(body, body + body_len);
            {
                std::lock_guard<std::mutex> lock(mutex_);
                ++stats_.decoded;
                ++stats_.type_b;
            }
            return result;
        }

        std::size_t cursor = 18;
        for (std::uint32_t n = 0; n < count; ++n)
        {
            if (body_len < cursor + 6)
                return fail(Status::BadSubHeader);
            const std::uint32_t record_len = ReadBe16(body + cursor + 4);
            const std::size_t payload_at = cursor + 6;
            if (record_len == 0 || body_len < payload_at + record_len)
                return fail(Status::BadSubHeader);
            const std::uint32_t sub_count = body[payload_at];
            if (sub_count > 0x50)
                return fail(Status::BadSubHeader);
            if (record_len < (2U * sub_count | 1U))
                return fail(Status::BadSubHeader);
            if (record_len > kMaxRecordLen)
                return fail(Status::BadSubHeader);
            cursor = payload_at + record_len;
        }
        if (cursor != body_len)
            return fail(Status::BadSubHeader);
        result.record_count = count;
    }

    result.status = Status::Ok;
    result.ok = true;
    result.type = type;
    result.plain.assign(body, body + body_len);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.decoded;
        if (type == kTypeA)
            ++stats_.type_a;
        else if (type == kTypeC)
            ++stats_.type_c;
        else
            ++stats_.type_b;
    }
    return result;
}

Stats Decoder::GetStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

void Decoder::ResetStats()
{
    std::lock_guard<std::mutex> lock(mutex_);
    stats_ = {};
}

Decoder &Shared()
{
    static Decoder instance;
    return instance;
}

} // namespace qingqingliyuan::udp
