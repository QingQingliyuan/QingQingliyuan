// ============================================================================
//  udp_packet_decoder.h —— 大肥鱼粥（4.9）UDP 解密方式，移植为 QingQingliyuan 的一种
//  「解密方式」。与已有的坐标解密（内存直读 + 候选校验）并列，互不干扰。
//
//  来源：静态还原自 大肥鱼粥4.9.sh（ELF64 aarch64，38,250,760 B）中的
//        sub_4F9174 @0x4F9174，调用链 0x4B866C worker → 0x4BBAC0/0x4BBB64
//        → 0x4CBFC8 → 0x4F9174。
//
//  算法（已确证，逐指令复算）：
//    1. 包头 4 字节 LE 必须是 0x00000B00（2816），否则 status=4
//    2. 密文 = packet[9 .. len)，长度 n = len - 9
//    3. RC4：S 初始为恒等置换 0..255，key 16 字节，标准 KSA/PRGA
//       —— 样本里 16 个 16 字节常量拼起来正好是 0x00..0xFF
//    4. 明文尾部 2 字节 = 33 进制滚动校验（初值 2091 + packet[4..8]）
//    5. packet[8] & 1 → 明文经 raw deflate 解压（0x653CA4，上限 8000）
//    6. 解压/解密后 plain[0..3] = 0x2CA4（BE），plain[4..7] = 0x40A/0x40B（BE）
//
//  密钥：运行时从 libapollo.so 的对象链取（见 udp_key_provider.h），
//        没有固定常量；本模块只负责算法，不猜密钥。
// ============================================================================
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace qingqingliyuan::udp
{

// 样本里的状态码（sub_4F9174 写 a6+5 的那一字节），语义逐条对齐
enum class Status : std::uint8_t
{
    Ok = 0,           // 解出可解析的 0x40A/0x40B 消息
    Empty = 1,        // 入参长度落在 < 0x21 的边界，直接空返回
    TooShort = 2,     // len <= 0xA
    BadMagic = 4,     // 包头 != 0x00000B00
    BadChecksum = 5,  // 33 进制校验不符
    BadInflate = 6,   // 解压失败或超过 8000
    SubShort = 7,     // 解密后 payload < 0x10
    UnknownType = 8,  // plain[4..7] 不是 0x40A/0x40B
    BadSubHeader = 9, // 0x2CA4 魔数不符 / 记录字段越界
};

const char *StatusName(Status status) noexcept;

// 包格式常量（全部来自指令立即数）
constexpr std::uint32_t kPacketMagic = 0x00000B00U; // 2816
constexpr std::size_t   kPacketHeaderSize = 9U;     // 密文从 +9 开始
constexpr std::size_t   kChecksumSize = 2U;         // 明文尾部 2 字节
// v20: 35937 = 33^3。asm 是 h = (le32(packet)>>8) * 33^3 + packet[4]，
// 再 4 次 33*h + packet[5..8]。旧值 2091 是 (packet[4]+2091) 里的加数，
// 被当成初值后 packet[4] 多乘一次 33，真包全部 bad_checksum。
constexpr std::uint32_t kChecksumSeed = 35937U;
constexpr std::uint32_t kChecksumMul = 33U;
constexpr std::size_t   kPlainMax = 8000U;          // 0x1F40
constexpr std::uint32_t kSubMagic = 0x2CA4U;        // 11428
constexpr std::uint32_t kTypeA = 0x40AU;            // 1034
constexpr std::uint32_t kTypeB = 0x40BU;            // 1035
constexpr std::size_t   kKeySize = 16U;
// 0x4F9714 / 0x4F99D0 的门：`CMP #0xFAEC, (v-0x515) UXTH` + `B.HI reject`
//   ⟺ 接受 (v - 1301) mod 2^16 ∈ [0xFAEC, 0xFFFF]
//   ⟺ v ∈ [1, 1300]
constexpr std::size_t   kMaxRecordLen = 1300U;

using Key = std::array<std::uint8_t, kKeySize>;

struct Outcome
{
    Status status = Status::Empty;
    bool   ok = false;
    bool   compressed = false;
    std::uint32_t type = 0;       // 0x40A / 0x40B
    std::uint32_t stream_id = 0;  // plain[16..19] BE（样本 v108）
    std::uint32_t record_count = 0;
    std::vector<std::uint8_t> plain; // 解压后的完整 payload（含 0x2CA4 头）
};

struct Stats
{
    std::uint64_t decoded = 0;      // status == Ok
    std::uint64_t attempted = 0;
    std::uint64_t bad_magic = 0;
    std::uint64_t bad_checksum = 0;
    std::uint64_t bad_inflate = 0;
    std::uint64_t unknown_type = 0;
    std::uint64_t other_error = 0;
    std::uint64_t type_a = 0;
    std::uint64_t type_b = 0;
};

// 纯算法，无状态（除统计外）。key 未设置时 Decode 一律返回 BadChecksum。
class Decoder
{
public:
    Decoder() = default;
    Decoder(const Decoder &) = delete;
    Decoder &operator=(const Decoder &) = delete;

    void SetKey(const Key &key);
    bool SetKeyHex(const char *hex32);
    void ClearKey();
    bool HasKey() const;

    // 单包解码。data 指向完整 UDP payload，size 为其长度。
    Outcome Decode(const std::uint8_t *data, std::size_t size) const;

    Stats GetStats() const;
    void ResetStats();

    // 公开给密钥扫描器/离线复算用：校验 + RC4 单步
    static void Rc4(const std::uint8_t *key, std::size_t key_len,
                    std::uint8_t *buffer, std::size_t length);
    static bool Checksum(const std::uint8_t *packet,
                         const std::uint8_t *plain, std::size_t plain_len);
    static std::uint16_t ChecksumValue(const std::uint8_t *packet,
                                       const std::uint8_t *plain,
                                       std::size_t plain_len);

private:
    mutable std::mutex mutex_;
    Key key_{};
    bool has_key_ = false;
    mutable Stats stats_{};
};

// 进程内单例：UI / 抓包管线 / 离线复算共用同一份密钥与统计
Decoder &Shared();

} // namespace qingqingliyuan::udp
