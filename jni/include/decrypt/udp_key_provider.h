// ============================================================================
//  udp_key_provider.h —— UDP 解密密钥的运行时获取
//
//  样本事实（sub_4F9ED0 @0x4F9ED0 + sub_4CBFC8 的候选循环）：
//    - 密钥不是常量，来自 libapollo.so 里的对象链
//    - 入口：read8(apollo_base + 0x77C460) → 40 位 VA 门 → +0x18 / +0x30
//    - 候选对象：+0x1C 状态 ∈ {3,4}，+0x20 ≤ 3，
//                读 33 字节 @+0x1EA6（7846），首字节 == 16，其后 16 字节 = key
//    - 最多 16 个候选；逐个用真实包做「33 进制校验」当判据，第一个过的胜出
//
//  本模块不猜密钥，只做两件事：
//    1. 按上述链把候选 16 字节收集出来（每个候选带 ID = 对象指针）
//    2. 用调用方给的样本包逐个验证，校验位通过即为命中
//
//  另外保留两条人工通道：环境变量 DFM_SGAME_PAYLOAD_KEY、手动 hex 覆盖。
// ============================================================================
#pragma once

#include "decrypt/udp_packet_decoder.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace qingqingliyuan::udp
{

struct KeyCandidate
{
    std::uint64_t object = 0;     // read8(node + 0x20)：样本 4cbfc8 用来匹配 ctx+48
    std::uint64_t object_ptr = 0; // 密钥对象 C（记录 +8，去重键）
    std::uint64_t link = 0;       // read8(C + 8)：记录 +16 的来源
    Key key{};
};

enum class KeySource
{
    None = 0,
    Environment,
    Manual,
    ApolloChain,
};

const char *KeySourceName(KeySource source) noexcept;

class KeyProvider
{
public:
    // 目标进程内存读：成功返回 true
    using Reader = std::function<bool(std::uintptr_t addr, void *buffer,
                                      std::size_t size)>;

    // libapollo.so 对象链的固定偏移（全部来自 sub_4F9ED0 的立即数）
    //
    //   container = read8(apollo + 0x77C460)
    //   first     = read8(container + 0x18)      // 首个节点
    //   count     = read8(container + 0x30) + 1  // 节点上限
    //   遍历：worklist 栈，节点 +0x10 覆盖当前槽，+0x18 入栈（样本 0x4F9ED0 的 DFS）
    //
    //   每个节点往下四跳才到带密钥的对象：
    //     A = read8(node + 0x28)   ; read8(A)      == apollo + 0x738270
    //     X = read8(A    + 0x18)   ; read8(X)      == apollo + 0x757C28
    //     Y = read8(X    + 0x98)   ; read8(Y)      == apollo + 0x7382D0
    //     C = read8(Y    + 0x150)
    //   密钥对象 C：+0x1C ∈ {3,4}、+0x20 ≤ 3、+0x1EA6 起 33 字节且首字节 == 16
    //   候选 id（4cbfc8 用来匹配 ctx+48 的那个值）= read8(node + 0x20)
    static constexpr std::uintptr_t kChainRoot = 0x77C460U;  // 7849056
    static constexpr std::uintptr_t kRootFirst = 0x18U;      // 首节点
    static constexpr std::uintptr_t kRootCount = 0x30U;      // count-1
    static constexpr std::uintptr_t kNodeId    = 0x20U;      // 候选 id
    static constexpr std::uintptr_t kNodeObj   = 0x28U;      // → A
    static constexpr std::uintptr_t kNodeSibling = 0x10U;    // 覆盖当前槽
    static constexpr std::uintptr_t kNodeChild   = 0x18U;    // 入栈
    static constexpr std::uintptr_t kLinkNext  = 0x18U;      // A+0x18
    static constexpr std::uintptr_t kLinkDeep  = 0x98U;      // X+0x98
    static constexpr std::uintptr_t kLinkKey   = 0x150U;     // Y+0x150
    static constexpr std::uintptr_t kVtableA   = 0x738270U;  // 7570032
    static constexpr std::uintptr_t kVtableX   = 0x757C28U;  // 7699496
    static constexpr std::uintptr_t kVtableY   = 0x7382D0U;  // 7570128
    static constexpr std::uintptr_t kObjStatus = 0x1CU;      // 28
    static constexpr std::uintptr_t kObjState  = 0x20U;      // 32
    static constexpr std::uintptr_t kObjLink   = 0x08U;      // C+8 → v63
    static constexpr std::uintptr_t kObjBlob   = 0x1EA6U;    // 7846
    static constexpr std::size_t    kBlobSize = 33U;
    static constexpr std::size_t    kMaxCandidates = 16U;
    static constexpr std::size_t    kMaxNodes = 256U;

    // 环境变量 DFM_SGAME_PAYLOAD_KEY=32 hex
    bool SetFromEnvironment();
    bool SetHex(const char *hex32);
    void Clear();

    bool HasKey() const { return source_ != KeySource::None; }
    KeySource Source() const { return source_; }
    const Key &Get() const { return key_; }

    // 按对象链收集候选（不做验证）。reader 必须能读目标进程内存。
    std::vector<KeyCandidate> CollectCandidates(std::uintptr_t apollo_base,
                                                const Reader &reader) const;

    // 只读一遍容器头（container / first / count），用于 UI 与排错。
    bool ProbeChain(std::uintptr_t apollo_base, const Reader &reader,
                    std::uint64_t &container, std::uint64_t &first,
                    std::uint64_t &count) const;

    // 用样本包逐个验证候选；命中则写入内部 key_ 并返回 true。
    bool Harvest(std::uintptr_t apollo_base, const Reader &reader,
                 const std::vector<std::vector<std::uint8_t>> &samples);

    // 统计
    std::uint64_t harvest_rounds = 0;
    std::uint64_t candidates_seen = 0;
    std::uint64_t validate_hits = 0;
    // 以下由 const 方法（CollectCandidates）写入，故为 mutable
    mutable std::uint64_t nodes_visited = 0;
    mutable std::uint64_t chain_strict_ok = 0;
    mutable std::uint64_t chain_relaxed_ok = 0;
    mutable std::uint64_t last_container = 0;
    mutable std::uint64_t last_first_node = 0;
    mutable std::uint64_t last_node_count = 0;

private:
    bool Validate(const Key &key,
                  const std::vector<std::vector<std::uint8_t>> &samples,
                  std::uint32_t *hits_out) const;

    Key key_{};
    KeySource source_ = KeySource::None;
};

} // namespace qingqingliyuan::udp

