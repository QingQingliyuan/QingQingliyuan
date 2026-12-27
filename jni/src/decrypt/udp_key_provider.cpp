#include "decrypt/udp_key_provider.h"

#include <cstdlib>
#include <cstring>
#include <mutex>

namespace qingqingliyuan::udp
{
namespace
{

// 40 位用户态窗口门（样本 0x4F9ED0 里那两段 0x4000000001 / 0xB4... 比较）
inline bool IsUserVa(std::uint64_t value) noexcept
{
    const std::uint64_t masked = value & 0x00FFFFFFFFFFFFFFULL;
    return masked >= 0x4000000001ULL && masked <= 0xFFFFFFFFFFULL;
}

inline std::uint64_t Untag(std::uint64_t value) noexcept
{
    return value & 0x00FFFFFFFFFFFFFFULL;
}

inline std::uint32_t ReadU32(const std::uint8_t *p) noexcept
{
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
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

} // namespace

const char *KeySourceName(KeySource source) noexcept
{
    switch (source)
    {
    case KeySource::Environment:
        return "env:DFM_SGAME_PAYLOAD_KEY";
    case KeySource::Manual:
        return "manual";
    case KeySource::ApolloChain:
        return "libapollo chain";
    case KeySource::None:
        break;
    }
    return "none";
}

bool KeyProvider::SetFromEnvironment()
{
    const char *value = std::getenv("DFM_SGAME_PAYLOAD_KEY");
    if (!value)
        return false;
    if (!SetHex(value))
        return false;
    source_ = KeySource::Environment;
    return true;
}

bool KeyProvider::SetHex(const char *hex32)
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
    key_ = key;
    source_ = KeySource::Manual;
    return true;
}

void KeyProvider::Clear()
{
    key_.fill(0);
    source_ = KeySource::None;
}

std::vector<KeyCandidate> KeyProvider::CollectCandidates(
    std::uintptr_t apollo_base, const Reader &reader) const
{
    std::vector<KeyCandidate> out;
    if (apollo_base == 0 || !reader)
        return out;

    // ---- 第一跳：容器 ----
    std::uint64_t container = 0;
    if (!reader(apollo_base + kChainRoot, &container, sizeof(container)))
        return out;
    container = Untag(container);
    if (!IsUserVa(container))
        return out;

    std::uint64_t first = 0;
    std::uint64_t count_minus1 = 0;
    if (!reader(container + kRootFirst, &first, sizeof(first)))
        return out;
    if (!reader(container + kRootCount, &count_minus1, sizeof(count_minus1)))
        return out;
    first = Untag(first);
    if (!IsUserVa(first))
        return out;
    if (count_minus1 >= kMaxNodes)
        count_minus1 = kMaxNodes - 1;

    last_container = container;
    last_first_node = first;
    last_node_count = count_minus1 + 1;

    // ---- 节点遍历：worklist 栈（样本 0x4F9ED0 的 DFS），上限 256 ----
    std::vector<std::uint64_t> worklist;
    worklist.reserve(32);
    worklist.push_back(first);

    std::uint64_t visited = 0;
    std::uint64_t seen_ids[256]{};
    std::size_t seen_count = 0;

    while (!worklist.empty() && visited < kMaxNodes)
    {
        std::uint64_t node = Untag(worklist.back());
        worklist.pop_back();
        if (!IsUserVa(node))
            continue;

        // 去重（样本用向量化比较：同一节点只处理一次）
        bool duplicate = false;
        for (std::size_t i = 0; i < seen_count; ++i)
        {
            if (seen_ids[i] == node)
            {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
            continue;
        if (seen_count < sizeof(seen_ids) / sizeof(seen_ids[0]))
            seen_ids[seen_count++] = node;
        ++visited;
        ++nodes_visited;

        // 兄弟/子节点：+0x10 覆盖当前槽，+0x18 入栈
        std::uint64_t sibling = 0;
        std::uint64_t child = 0;
        if (reader(node + kNodeSibling, &sibling, sizeof(sibling)))
        {
            sibling = Untag(sibling);
            if (IsUserVa(sibling) && sibling != node)
                worklist.push_back(sibling);
        }
        if (reader(node + kNodeChild, &child, sizeof(child)))
        {
            child = Untag(child);
            if (IsUserVa(child) && child != node)
                worklist.push_back(child);
        }

        // 四跳：node → A → X → Y → C
        std::uint64_t a = 0, x = 0, y = 0, c = 0;
        std::uint64_t a_vt = 0, x_vt = 0, y_vt = 0;
        bool strict = true;

        if (!reader(node + kNodeObj, &a, sizeof(a)))
            continue;
        a = Untag(a);
        if (!IsUserVa(a))
            continue;

        if (reader(a, &a_vt, sizeof(a_vt)))
            a_vt = Untag(a_vt);
        if (a_vt != Untag(apollo_base + kVtableA))
            strict = false;

        if (!reader(a + kLinkNext, &x, sizeof(x)))
            continue;
        x = Untag(x);
        if (!IsUserVa(x))
            continue;

        if (reader(x, &x_vt, sizeof(x_vt)))
            x_vt = Untag(x_vt);
        if (x_vt != Untag(apollo_base + kVtableX))
            strict = false;

        if (!reader(x + kLinkDeep, &y, sizeof(y)))
            continue;
        y = Untag(y);
        if (!IsUserVa(y))
            continue;

        if (reader(y, &y_vt, sizeof(y_vt)))
            y_vt = Untag(y_vt);
        if (y_vt != Untag(apollo_base + kVtableY))
            strict = false;

        if (!reader(y + kLinkKey, &c, sizeof(c)))
            continue;
        c = Untag(c);
        if (!IsUserVa(c))
            continue;

        // 密钥对象判据：+0x1C ∈ {3,4}、+0x20 ≤ 3、+0x1EA6 33 字节首字节 == 16
        std::uint32_t status = 0;
        std::uint32_t state = 0;
        if (!reader(c + kObjStatus, &status, sizeof(status)))
            continue;
        if (!reader(c + kObjState, &state, sizeof(state)))
            continue;
        if (status != 3 && status != 4)
            continue;
        if (state > 3)
            continue;

        std::uint8_t blob[kBlobSize]{};
        if (!reader(c + kObjBlob, blob, sizeof(blob)))
            continue;
        if (blob[0] != kKeySize)
            continue;

        // 候选 id：样本 4cbfc8 用 read8(node+0x20) 与 ctx+48 比对；
        // sub_4F9ED0 里 v60 != 0 是硬条件，读不到就直接跳过这个节点。
        std::uint64_t id = 0;
        if (!reader(node + kNodeId, &id, sizeof(id)) || id == 0)
            continue;
        id = Untag(id);

        // 去重键是密钥对象 C（记录 +8 = v55），不是 id：
        // 样本 0x4F9ED0 的重复检测 `v38 = *v36; v36 += 5`（步长 40 字节，
        // 从 a3+8 起）比的是 C，同一个密钥对象被多个节点指到时只留一份。
        bool dup = false;
        for (const KeyCandidate &existing : out)
        {
            if (existing.object_ptr == c)
            {
                dup = true;
                break;
            }
        }
        if (dup)
            continue;

        // 记录 +16 是 read8(C+8) 再经 sub_4FA920 校验得到的 v63（4cbfc8 用它
        // 匹配 ctx+48）。拿不到不影响密钥本身，只影响 id 语义。
        std::uint64_t link = 0;
        if (reader(c + kObjLink, &link, sizeof(link)))
            link = Untag(link);

        KeyCandidate candidate{};
        candidate.object = id;
        candidate.object_ptr = c;
        candidate.link = link;
        std::memcpy(candidate.key.data(), blob + 1, kKeySize);
        out.push_back(candidate);
        if (strict)
            ++chain_strict_ok;
        else
            ++chain_relaxed_ok;
        if (out.size() >= kMaxCandidates)
            break;
    }

    return out;
}

bool KeyProvider::ProbeChain(std::uintptr_t apollo_base, const Reader &reader,
                             std::uint64_t &container, std::uint64_t &first,
                             std::uint64_t &count) const
{
    container = first = count = 0;
    if (apollo_base == 0 || !reader)
        return false;

    std::uint64_t root = 0;
    if (!reader(apollo_base + kChainRoot, &root, sizeof(root)))
        return false;
    root = Untag(root);
    if (!IsUserVa(root))
        return false;

    std::uint64_t head = 0;
    std::uint64_t minus1 = 0;
    if (!reader(root + kRootFirst, &head, sizeof(head)))
        return false;
    if (!reader(root + kRootCount, &minus1, sizeof(minus1)))
        return false;

    container = root;
    first = Untag(head);
    count = minus1 + 1;
    return IsUserVa(first);
}

bool KeyProvider::Validate(const Key &key,
                           const std::vector<std::vector<std::uint8_t>> &samples,
                           std::uint32_t *hits_out) const
{
    if (hits_out)
        *hits_out = 0;
    if (samples.empty())
        return false;

    std::uint32_t hits = 0;
    for (const std::vector<std::uint8_t> &packet : samples)
    {
        if (packet.size() <= kPacketHeaderSize + kChecksumSize)
            continue;
        if (ReadU32(packet.data()) != kPacketMagic)
            continue;

        std::vector<std::uint8_t> plain(packet.begin() + kPacketHeaderSize,
                                       packet.end());
        Decoder::Rc4(key.data(), key.size(), plain.data(), plain.size());
        if (Decoder::Checksum(packet.data(), plain.data(), plain.size()))
            ++hits;
    }

    if (hits_out)
        *hits_out = hits;
    return hits > 0;
}

bool KeyProvider::Harvest(
    std::uintptr_t apollo_base, const Reader &reader,
    const std::vector<std::vector<std::uint8_t>> &samples)
{
    ++harvest_rounds;

    // 1. 环境变量优先
    if (SetFromEnvironment())
        return true;
    // 2. 已有手动/上次成功的密钥，先用样本复核；仍成立就不动
    if (source_ == KeySource::Manual || source_ == KeySource::ApolloChain)
    {
        std::uint32_t hits = 0;
        if (Validate(key_, samples, &hits))
        {
            ++validate_hits;
            return true;
        }
    }

    // 3. 走 libapollo 对象链
    const std::vector<KeyCandidate> candidates =
        CollectCandidates(apollo_base, reader);
    candidates_seen += candidates.size();

    for (const KeyCandidate &candidate : candidates)
    {
        std::uint32_t hits = 0;
        if (!Validate(candidate.key, samples, &hits))
            continue;
        key_ = candidate.key;
        source_ = KeySource::ApolloChain;
        ++validate_hits;
        return true;
    }
    return false;
}

} // namespace qingqingliyuan::udp

