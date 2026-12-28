#include "decrypt/coordinate_decrypt_lab.h"

#include "decrypt/arm64_bridge_pattern.h"
#include "decrypt/udp_self_test.h"

#ifdef __ANDROID__
#include "emu/emu_log.h"
#endif

#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <unordered_map>
#include <zlib.h>

namespace qingqingliyuan::decrypt::lab
{
namespace
{

std::mutex g_report_mu;
LabReport g_last_report{};

class ScopedTimer
{
public:
    ScopedTimer() : start_(std::chrono::steady_clock::now()) {}
    double ElapsedMs() const noexcept
    {
        const auto end = std::chrono::steady_clock::now();
        return std::chrono::duration<double, std::milli>(end - start_).count();
    }

private:
    std::chrono::steady_clock::time_point start_;
};

bool Near(float a, float b, float eps = 0.05f) noexcept
{
    return std::fabs(a - b) <= eps;
}

void PutBe32(std::vector<std::uint8_t> &out, std::uint32_t v)
{
    out.push_back(static_cast<std::uint8_t>(v >> 24));
    out.push_back(static_cast<std::uint8_t>(v >> 16));
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v));
}

void PutBe16(std::vector<std::uint8_t> &out, std::uint32_t v)
{
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v));
}

void PutBeFloat(std::vector<std::uint8_t> &out, float f)
{
    std::uint32_t bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    PutBe32(out, bits);
}

bool RawDeflate(const std::vector<std::uint8_t> &in,
                std::vector<std::uint8_t> &out)
{
    z_stream stream{};
    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK)
    {
        return false;
    }
    out.assign(in.size() * 2 + 64, 0);
    stream.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(in.data()));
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

std::vector<std::uint8_t> BuildUdpTypeAMessage(std::uint32_t type,
                                               std::uint32_t stream_id,
                                               std::uint8_t subtype,
                                               float x, float y, float z)
{
    std::vector<std::uint8_t> payload;
    payload.push_back(1);       // sub_count
    payload.push_back(subtype); // 24 or 25
    PutBeFloat(payload, x);
    PutBeFloat(payload, y);
    PutBeFloat(payload, z);

    std::vector<std::uint8_t> body;
    PutBe32(body, type);
    PutBe32(body, qingqingliyuan::udp::kSubMagic);
    for (int i = 0; i < 8; ++i)
        body.push_back(0);
    PutBe32(body, stream_id);
    PutBe16(body, static_cast<std::uint32_t>(payload.size()));
    body.insert(body.end(), payload.begin(), payload.end());
    return body;
}

std::vector<std::uint8_t> BuildUdpTypeBMultiMessage(std::uint32_t id1, float x1, float y1, float z1,
                                                    std::uint32_t id2, float x2, float y2, float z2)
{
    std::vector<std::uint8_t> body;
    PutBe32(body, qingqingliyuan::udp::kTypeB);
    PutBe32(body, qingqingliyuan::udp::kSubMagic);
    for (int i = 0; i < 8; ++i)
        body.push_back(0);
    body.push_back(0); // +16 flag
    body.push_back(2); // +17 count

    // Record 1: subtype 25 (len = 1 + 13 = 14)
    PutBe32(body, id1);
    PutBe16(body, 14);
    body.push_back(1);
    body.push_back(25);
    PutBeFloat(body, x1);
    PutBeFloat(body, y1);
    PutBeFloat(body, z1);

    // Record 2: subtype 26 (len = 1 + 30 = 31; p[22..25]=0, p[25]=0)
    PutBe32(body, id2);
    PutBe16(body, 31);
    body.push_back(1);
    std::vector<std::uint8_t> sub26(30, 0);
    sub26[0] = 26;
    std::uint32_t bx = 0, by = 0, bz = 0;
    std::memcpy(&bx, &x2, 4);
    std::memcpy(&by, &y2, 4);
    std::memcpy(&bz, &z2, 4);
    auto putAt = [&](std::size_t off, std::uint32_t v) {
        sub26[off + 0] = static_cast<std::uint8_t>(v >> 24);
        sub26[off + 1] = static_cast<std::uint8_t>(v >> 16);
        sub26[off + 2] = static_cast<std::uint8_t>(v >> 8);
        sub26[off + 3] = static_cast<std::uint8_t>(v);
    };
    putAt(1, bx);
    putAt(5, by);
    putAt(17, bz);
    body.insert(body.end(), sub26.begin(), sub26.end());
    return body;
}

bool SealUdpPacket(const qingqingliyuan::udp::Key &key,
                   const std::vector<std::uint8_t> &plain_body,
                   bool compress,
                   std::vector<std::uint8_t> &out_packet)
{
    std::vector<std::uint8_t> payload = plain_body;
    if (compress)
    {
        std::vector<std::uint8_t> deflated;
        if (!RawDeflate(plain_body, deflated))
            return false;
        payload.swap(deflated);
    }

    out_packet.assign(9, 0);
    out_packet[0] = 0x00;
    out_packet[1] = 0x0B;
    out_packet[2] = 0x00;
    out_packet[3] = 0x00;
    out_packet[4] = 0x11;
    out_packet[5] = 0x22;
    out_packet[6] = 0x33;
    out_packet[7] = 0x44;
    out_packet[8] = compress ? 0x01 : 0x00;

    const std::uint16_t sum = qingqingliyuan::udp::Decoder::ChecksumValue(
        out_packet.data(), payload.data(), payload.size());
    payload.push_back(static_cast<std::uint8_t>(sum & 0xFF));
    payload.push_back(static_cast<std::uint8_t>((sum >> 8) & 0xFF));

    qingqingliyuan::udp::Decoder::Rc4(
        key.data(), key.size(), payload.data(), payload.size());
    out_packet.insert(out_packet.end(), payload.begin(), payload.end());
    return true;
}

// 合成虚拟内存空间：用于 KeyProvider / Breakpoint ReadMemFn 离线测试
struct SyntheticMemory
{
    struct Region
    {
        std::uint64_t base = 0;
        std::vector<std::uint8_t> bytes;
    };
    std::vector<Region> regions;

    void AddRegion(std::uint64_t base, std::size_t size)
    {
        regions.push_back({base, std::vector<std::uint8_t>(size, 0)});
    }

    template <typename T>
    bool Write(std::uint64_t addr, const T &val)
    {
        return WriteBytes(addr, &val, sizeof(T));
    }

    bool WriteBytes(std::uint64_t addr, const void *data, std::size_t len)
    {
        for (Region &r : regions)
        {
            if (addr >= r.base && addr + len <= r.base + r.bytes.size())
            {
                std::memcpy(r.bytes.data() + (addr - r.base), data, len);
                return true;
            }
        }
        return false;
    }

    bool Read(std::uint64_t addr, void *out, std::size_t len) const
    {
        if (!out || len == 0)
            return false;
        for (const Region &r : regions)
        {
            if (addr >= r.base && addr + len <= r.base + r.bytes.size())
            {
                std::memcpy(out, r.bytes.data() + (addr - r.base), len);
                return true;
            }
        }
        return false;
    }

    static bool ReadCallback(std::uint64_t addr, void *buf, std::size_t len, void *ctx)
    {
        const auto *self = static_cast<const SyntheticMemory *>(ctx);
        return self != nullptr && self->Read(addr, buf, len);
    }
};

void FinalizeTrack(TrackReport &tr, const ScopedTimer &timer)
{
    tr.elapsed_ms = timer.ElapsedMs();
    tr.is_synthetic = true;
    tr.cases_total = static_cast<int>(tr.cases.size());
    tr.cases_passed = 0;
    tr.cases_failed = 0;
    tr.failure_reason.clear();
    for (const CaseResult &c : tr.cases)
    {
        if (c.passed)
        {
            ++tr.cases_passed;
        }
        else
        {
            ++tr.cases_failed;
            if (tr.failure_reason.empty())
                tr.failure_reason = c.name + ": " + c.detail;
        }
    }
    tr.passed = (tr.cases_total > 0 && tr.cases_failed == 0);

    char buf[256]{};
    std::snprintf(buf, sizeof(buf), "%s %d/%d (%.2f ms)",
                  tr.passed ? "PASS" : "FAIL",
                  tr.cases_passed, tr.cases_total, tr.elapsed_ms);
    tr.summary = buf;
}

void RecordCase(TrackReport &tr, const char *name, bool ok, const std::string &detail)
{
    tr.cases.push_back(CaseResult{name, ok, detail});
}

void WriteHandlerBytes(std::uint8_t *dst, std::uint16_t index, std::int8_t bEnc, std::uint8_t flags)
{
    const std::uint32_t raw =
        static_cast<std::uint32_t>(index) |
        (static_cast<std::uint32_t>(static_cast<std::uint8_t>(bEnc)) << 16) |
        (static_cast<std::uint32_t>(flags) << 24);
    std::memcpy(dst, &raw, sizeof(raw));
}

void WriteEncVectorBytes(std::uint8_t *dst, float x, float y, float z,
                         std::uint16_t index, std::int8_t bEnc, std::uint8_t flags)
{
    const float xyz[3] = {x, y, z};
    std::memcpy(dst, xyz, sizeof(xyz));
    WriteHandlerBytes(dst + 12, index, bEnc, flags);
}

void WriteEncTransformBytes(std::uint8_t *dst, float x, float y, float z,
                            std::uint16_t index, std::int8_t bEnc, std::uint8_t flags,
                            bool validBasis = true)
{
    const float rot[4] = {0.0f, 0.0f, 0.0f, validBasis ? 1.0f : 0.0f};
    const float tr[3] = {x, y, z};
    const float scVal = validBasis ? 1.0f : 0.0f;
    const float sc[3] = {scVal, scVal, scVal};
    std::memcpy(dst + 0x00, rot, 16);
    std::memcpy(dst + 0x10, tr, 12);
    std::memcpy(dst + 0x1C, sc, 12);
    WriteHandlerBytes(dst + 0x28, index, bEnc, flags);
}

} // namespace

const char *TrackName(TrackId id) noexcept
{
    switch (id)
    {
    case TrackId::Udp: return "1. UDP 解密";
    case TrackId::Breakpoint: return "2. 断点解密";
    case TrackId::ExternalSim: return "3. 外部模拟";
    case TrackId::PureAlgorithm: return "4. 纯算法解码";
    }
    return "未知";
}

TrackReport CoordinateDecryptLab::RunUdpTrack()
{
    ScopedTimer timer;
    TrackReport tr{};
    tr.id = TrackId::Udp;
    tr.name = TrackName(TrackId::Udp);

    // Case 1: 现有自检（33^3 锚点 + 0x40B plain & raw-deflate）
    {
        const qingqingliyuan::udp::SelfTestReport st =
            qingqingliyuan::udp::RunDecoderSelfTest();
        RecordCase(tr, "UDP_AnchorAnd0x40B_SelfTest", st.ok,
                   st.ok ? "33^3 anchor + plain/deflate 0x40B roundtrip ok"
                         : std::string(st.stage) + ": " + st.detail);
    }

    // Case 2: KeyProvider 4 跳对象链（含 C 去重、strict vtable 校验与 33 进制验证收割）
    {
        using namespace qingqingliyuan::udp;
        SyntheticMemory mem;
        const std::uint64_t apolloBase = 0x5000000000ULL;
        const std::uint64_t container  = 0x5100000000ULL;
        const std::uint64_t node1      = 0x5200000000ULL;
        const std::uint64_t node2      = 0x5200001000ULL;
        const std::uint64_t nodeDup    = 0x5200002000ULL;
        const std::uint64_t A1 = 0x5300000000ULL, X1 = 0x5300001000ULL, Y1 = 0x5300002000ULL, C1 = 0x5300003000ULL;
        const std::uint64_t A2 = 0x5400000000ULL, X2 = 0x5400001000ULL, Y2 = 0x5400002000ULL, C2 = 0x5400003000ULL;
        mem.AddRegion(apolloBase, 0x800000);
        mem.AddRegion(container, 0x100);
        mem.AddRegion(node1, 0x3000);
        mem.AddRegion(A1, 0x4000);
        mem.AddRegion(C1, 0x2000);
        mem.AddRegion(A2, 0x4000);
        mem.AddRegion(C2, 0x2000);

        mem.Write<std::uint64_t>(apolloBase + KeyProvider::kChainRoot, container);
        mem.Write<std::uint64_t>(container + KeyProvider::kRootFirst, node1);
        mem.Write<std::uint64_t>(container + KeyProvider::kRootCount, 2);

        // node1 -> wrong key C1; sibling -> node2 (right key C2); child -> nodeDup (points to C2, must dedup)
        mem.Write<std::uint64_t>(node1 + KeyProvider::kNodeSibling, node2);
        mem.Write<std::uint64_t>(node1 + KeyProvider::kNodeChild, nodeDup);
        mem.Write<std::uint64_t>(node1 + KeyProvider::kNodeId, 0x1001ULL);
        mem.Write<std::uint64_t>(node1 + KeyProvider::kNodeObj, A1);
        mem.Write<std::uint64_t>(A1, apolloBase + KeyProvider::kVtableA);
        mem.Write<std::uint64_t>(A1 + KeyProvider::kLinkNext, X1);
        mem.Write<std::uint64_t>(X1, apolloBase + KeyProvider::kVtableX);
        mem.Write<std::uint64_t>(X1 + KeyProvider::kLinkDeep, Y1);
        mem.Write<std::uint64_t>(Y1, apolloBase + KeyProvider::kVtableY);
        mem.Write<std::uint64_t>(Y1 + KeyProvider::kLinkKey, C1);
        mem.Write<std::uint32_t>(C1 + KeyProvider::kObjStatus, 3);
        mem.Write<std::uint32_t>(C1 + KeyProvider::kObjState, 1);
        std::uint8_t blob1[KeyProvider::kBlobSize]{};
        blob1[0] = 16;
        for (int i = 0; i < 16; ++i) blob1[1 + i] = static_cast<std::uint8_t>(0x10 + i);
        mem.WriteBytes(C1 + KeyProvider::kObjBlob, blob1, sizeof(blob1));

        // node2 -> right key C2
        mem.Write<std::uint64_t>(node2 + KeyProvider::kNodeId, 0x1002ULL);
        mem.Write<std::uint64_t>(node2 + KeyProvider::kNodeObj, A2);
        mem.Write<std::uint64_t>(A2, apolloBase + KeyProvider::kVtableA);
        mem.Write<std::uint64_t>(A2 + KeyProvider::kLinkNext, X2);
        mem.Write<std::uint64_t>(X2, apolloBase + KeyProvider::kVtableX);
        mem.Write<std::uint64_t>(X2 + KeyProvider::kLinkDeep, Y2);
        mem.Write<std::uint64_t>(Y2, apolloBase + KeyProvider::kVtableY);
        mem.Write<std::uint64_t>(Y2 + KeyProvider::kLinkKey, C2);
        mem.Write<std::uint32_t>(C2 + KeyProvider::kObjStatus, 4);
        mem.Write<std::uint32_t>(C2 + KeyProvider::kObjState, 2);
        mem.Write<std::uint64_t>(C2 + KeyProvider::kObjLink, 0x55AA0001ULL);
        const Key expectKey = {0x9F, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE,
                               0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
        std::uint8_t blob2[KeyProvider::kBlobSize]{};
        blob2[0] = 16;
        std::memcpy(blob2 + 1, expectKey.data(), 16);
        mem.WriteBytes(C2 + KeyProvider::kObjBlob, blob2, sizeof(blob2));

        // nodeDup -> same C2 via A2 (verifies dedup on object_ptr)
        mem.Write<std::uint64_t>(nodeDup + KeyProvider::kNodeId, 0x1003ULL);
        mem.Write<std::uint64_t>(nodeDup + KeyProvider::kNodeObj, A2);

        std::vector<std::uint8_t> samplePkt;
        const auto msgBody = BuildUdpTypeAMessage(kTypeA, 0xCAFE0001u, 24, 1520.5f, -3420.25f, 410.0f);
        const bool sealed = SealUdpPacket(expectKey, msgBody, false, samplePkt);

        const auto reader = [&mem](std::uintptr_t addr, void *buf, std::size_t sz) {
            return mem.Read(static_cast<std::uint64_t>(addr), buf, sz);
        };
        KeyProvider kp;
        std::uint64_t pCont = 0, pFirst = 0, pCount = 0;
        const bool probeOk = kp.ProbeChain(static_cast<std::uintptr_t>(apolloBase), reader, pCont, pFirst, pCount);
        const auto cands = kp.CollectCandidates(static_cast<std::uintptr_t>(apolloBase), reader);
        const std::uint64_t strictAfterCollect = kp.chain_strict_ok;
        const bool harvested = sealed && kp.Harvest(static_cast<std::uintptr_t>(apolloBase), reader, {samplePkt});
        const bool keyMatch = harvested && kp.Get() == expectKey && kp.Source() == KeySource::ApolloChain;
        const bool ok = probeOk && pCount == 3 && cands.size() == 2 && strictAfterCollect == 2 && keyMatch;
        char detail[160]{};
        std::snprintf(detail, sizeof(detail),
                      "probe=%d count=%llu cands=%zu strict=%llu harvest=%d",
                      probeOk ? 1 : 0, static_cast<unsigned long long>(pCount),
                      cands.size(), static_cast<unsigned long long>(strictAfterCollect),
                      keyMatch ? 1 : 0);
        RecordCase(tr, "KeyProvider_Apollo4HopDFS_Harvest", ok, detail);
    }

    // Case 3: 0x40A / 0x43F / 0x40B (subtype 25 + 26) 解码与错误门禁
    {
        using namespace qingqingliyuan::udp;
        const Key key = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                         0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};
        Decoder dec;
        dec.SetKey(key);

        std::vector<std::uint8_t> pktA, pktC, pktB;
        SealUdpPacket(key, BuildUdpTypeAMessage(kTypeA, 0x10101010u, 24, 2100.0f, 3200.0f, 150.0f), true, pktA);
        SealUdpPacket(key, BuildUdpTypeAMessage(kTypeC, 0x20202020u, 25, -4500.0f, 8900.0f, 220.0f), false, pktC);
        SealUdpPacket(key, BuildUdpTypeBMultiMessage(0x30300001u, 1110.0f, 2220.0f, 330.0f,
                                                   0x30300002u, -7770.0f, 6660.0f, 440.0f), true, pktB);

        const Outcome outA = dec.Decode(pktA.data(), pktA.size());
        const Outcome outC = dec.Decode(pktC.data(), pktC.size());
        const Outcome outB = dec.Decode(pktB.data(), pktB.size());

        // 错误状态测试：BadMagic / BadChecksum / BadInflate
        std::vector<std::uint8_t> badMagic = pktA;
        badMagic[0] = 0xFF;
        std::vector<std::uint8_t> badCsum = pktC;
        badCsum.back() ^= 0x01;
        // 替换为损坏 deflate 载荷（保留有效头但密文内为坏 deflate 流）
        std::vector<std::uint8_t> corruptPlain = {0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00};
        std::vector<std::uint8_t> badInflate;
        SealUdpPacket(key, corruptPlain, false, badInflate);
        badInflate[8] = 0x01;
        // 重封坏 deflate 的校验和与 RC4
        std::vector<std::uint8_t> tmpPlain = corruptPlain;
        const std::uint16_t s2 = Decoder::ChecksumValue(badInflate.data(), tmpPlain.data(), tmpPlain.size());
        tmpPlain.push_back(static_cast<std::uint8_t>(s2 & 0xFF));
        tmpPlain.push_back(static_cast<std::uint8_t>((s2 >> 8) & 0xFF));
        Decoder::Rc4(key.data(), key.size(), tmpPlain.data(), tmpPlain.size());
        badInflate.resize(9);
        badInflate.insert(badInflate.end(), tmpPlain.begin(), tmpPlain.end());

        const Outcome eMagic = dec.Decode(badMagic.data(), badMagic.size());
        const Outcome eCsum = dec.Decode(badCsum.data(), badCsum.size());
        const Outcome eInfl = dec.Decode(badInflate.data(), badInflate.size());

        const bool ok = outA.ok && outA.type == kTypeA &&
                        outC.ok && outC.type == kTypeC &&
                        outB.ok && outB.type == kTypeB && outB.record_count == 2 &&
                        eMagic.status == Status::BadMagic &&
                        eCsum.status == Status::BadChecksum &&
                        eInfl.status == Status::BadInflate;
        char detail[160]{};
        std::snprintf(detail, sizeof(detail),
                      "0x40A=%d 0x43F=%d 0x40B=%d(rec=%u) errs=(%s/%s/%s)",
                      outA.ok ? 1 : 0, outC.ok ? 1 : 0, outB.ok ? 1 : 0,
                      static_cast<unsigned>(outB.record_count),
                      StatusName(eMagic.status), StatusName(eCsum.status), StatusName(eInfl.status));
        RecordCase(tr, "Decoder_0x40A_0x43F_0x40B_AndErrors", ok, detail);
    }

    // Case 4: CoordinateTable Ingest (0x43F + 0x40B subtype 25/26) + Lookup (low/high32) + Associate 绑定
    {
        using namespace qingqingliyuan::udp;
        const Key key = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02,
                         0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A};
        Decoder dec;
        dec.SetKey(key);
        std::vector<std::uint8_t> pkt;
        SealUdpPacket(key, BuildUdpTypeBMultiMessage(0x44556677u, 4000.0f, 5000.0f, 120.0f,
                                                   0x8899AABBu, -9000.0f, 12000.0f, 340.0f),
                      true, pkt);
        const Outcome out = dec.Decode(pkt.data(), pkt.size());

        Message msg{};
        msg.type = out.type;
        msg.stream_id = out.stream_id;
        msg.record_count = out.record_count;
        msg.compressed = out.compressed;
        const auto nowNs = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
        msg.ts_ns = nowNs;
        msg.body = out.plain;

        CoordinateTable table;
        const std::size_t written = table.Ingest(msg);

        float lx = 0, ly = 0, lz = 0;
        const bool hitLow = table.Lookup(0x0000007244556677ULL, lx, ly, lz);
        float hx = 0, hy = 0, hz = 0;
        const bool hitHigh = table.Lookup(0x8899AABB00000010ULL, hx, hy, hz);

        // 与 actor 地址无位关系的 id 靠 Associate 就近绑定
        const std::uintptr_t unrelatedActor = 0x0000007312345678ULL;
        const bool assocOk = table.Associate(unrelatedActor, 4050.0f, 4980.0f, 120.0f, 400.0f);
        float ax = 0, ay = 0, az = 0;
        std::uint32_t matchedId = 0;
        const bool hitAlias = table.Lookup(unrelatedActor, ax, ay, az, &matchedId);

        const bool ok = written == 2 &&
                        hitLow && Near(lx, 4000.0f) && Near(ly, 5000.0f) &&
                        hitHigh && Near(hx, -9000.0f) && Near(hy, 12000.0f) &&
                        assocOk && hitAlias && matchedId == 0x44556677u && Near(ax, 4000.0f);
        char detail[160]{};
        std::snprintf(detail, sizeof(detail),
                      "written=%zu low=%d high=%d assoc=%d alias=%d(id=0x%X)",
                      written, hitLow ? 1 : 0, hitHigh ? 1 : 0,
                      assocOk ? 1 : 0, hitAlias ? 1 : 0,
                      static_cast<unsigned>(matchedId));
        RecordCase(tr, "CoordinateTable_Sub25_26_Lookup_Associate", ok, detail);
    }

    FinalizeTrack(tr, timer);
    return tr;
}

TrackReport CoordinateDecryptLab::RunBreakpointTrack()
{
    ScopedTimer timer;
    TrackReport tr{};
    tr.id = TrackId::Breakpoint;
    tr.name = TrackName(TrackId::Breakpoint);

    using namespace QingQingliyuanBreakpointDecrypt;

    // Case 1: FEnc 编解码、四元数基校验 & 共线广播密文门禁
    {
        const FEncHandler plainH = DecodeFEncHandler(0x0000FFFFu);
        const FEncHandler encH = DecodeFEncHandler(0x03010007u);
        const FEncHandler zeroH = DecodeFEncHandler(0x00000000u);

        std::uint8_t tfBuf[48]{};
        WriteEncTransformBytes(tfBuf, 12500.0f, -8400.0f, 320.0f, 0xFFFFu, 0, 0, true);
        FEncTransformData tf{};
        const bool tfOk = DecodeFEncTransform(tfBuf, tf);

        const float validPt[3] = {12500.0f, -8400.0f, 320.0f};
        const float collinearCipher[3] = {12345.0f, -12345.0f, 500.0f};
        const float sentinel100[3] = {100.0f, 100.0f, 50.0f};

        const bool ok = plainH.IsPlain() && !plainH.IsEncrypted() &&
                        encH.IsEncrypted() && encH.IsDynamic() && encH.IsShareKey() &&
                        zeroH.IsUnmarkedZero() && !zeroH.IsEncrypted() &&
                        tfOk && tf.basis_ok && tf.handler.IsPlain() &&
                        Near(tf.translation[0], 12500.0f) &&
                        IsValidWorldCoord(validPt) &&
                        !IsValidWorldCoord(collinearCipher) &&
                        !IsValidWorldCoord(sentinel100);
        RecordCase(tr, "FEnc_Codec_Basis_AntiCollinear", ok,
                   ok ? "FEncHandler/Transform/basis/collinear gate verified"
                      : "FEnc codec or world coordinate gate failed");
    }

    // Case 2: DecodeStackHit + 隔离 SampleContext 哈希表存取
    {
        SampleContext ctx;
        const std::uint64_t root = 0x5500002000ULL;
        const std::uint64_t handlerAddr = root + kCompTransformHandlerOff;
        std::uint8_t stackBuf[kMaxStackRead]{};
        std::memcpy(stackBuf + kOffA, &handlerAddr, sizeof(handlerAddr));
        const float stackVec[3] = {6100.0f, 7200.0f, 150.0f};
        std::memcpy(stackBuf + kOffB, stackVec, sizeof(stackVec));

        std::uint8_t q0[16]{};
        const float q0Vec[3] = {6110.0f, 7210.0f, 155.0f};
        std::memcpy(q0, q0Vec, sizeof(q0Vec));

        HitDecoded decoded{};
        const bool decOk = DecodeStackHit(stackBuf, sizeof(stackBuf), q0, &decoded);
        decoded.tag = 0x00010002u;
        const bool stored = decOk && StoreHitRecordIn(ctx, decoded, 1000ULL);

        CoordTableMatch match{};
        const bool queried = stored && QueryCoordinateTableIn(ctx, 0x5500001000ULL, root, 0, 2500ULL, match, 1200ULL);
        const bool ok = queried && !match.stale && !match.from_stack_fallback &&
                        match.key_kind == KeyKind::RootTransformHandler &&
                        Near(match.x, 6110.0f) && Near(match.y, 7210.0f);
        RecordCase(tr, "DecodeStackHit_And_IsolatedHashTable", ok,
                   ok ? "stack-slice + Q0 stored and matched via RootTransformHandler"
                      : "stack slice or isolated hash lookup failed");
    }

    // Case 3: Q0 非法时回退 stack vec3_a (BreakpointStack)
    {
        SampleContext ctx;
        const std::uint64_t actor = 0x5600001000ULL;
        const std::uint64_t root  = 0x5600002000ULL;
        const std::uint64_t keyAddr = root + kCompEncVectorHandlerOff;

        HitDecoded decoded{};
        decoded.valid = true;
        decoded.ptr = keyAddr;
        decoded.vec3_a[0] = 3300.0f;
        decoded.vec3_a[1] = -4400.0f;
        decoded.vec3_a[2] = 210.0f;
        // 故意写入共线密文哨兵到 Q0，迫使表查询走 stack vec3_a
        decoded.vec3_b[0] = 9999.0f;
        decoded.vec3_b[1] = -9999.0f;
        decoded.vec3_b[2] = 0.0f;
        StoreHitRecordIn(ctx, decoded, 2000ULL);

        SampleRequest req{};
        req.actor = actor;
        req.root = root;
        req.frame_index = 1;
        req.now_ms = 2100ULL;
        req.allow_plain_fallback = false;
        SampleResult res{};
        const bool sampled = SampleCoordinateIn(ctx, req, res);
        const bool ok = sampled && res.source == SampleSource::BreakpointStack &&
                        res.from_breakpoint_table && Near(res.x, 3300.0f) && Near(res.y, -4400.0f);
        RecordCase(tr, "SampleCoord_Q0Invalid_StackFallback", ok,
                   ok ? "invalid Q0 fell back cleanly to stack vec3_a"
                      : "expected BreakpointStack fallback");
    }

    // Case 4: 合成内存 ReadMemFn：RepMovement/RootTransform 加密拦截 -> PlainRootEncVector 回退
    {
        SampleContext ctx;
        SyntheticMemory mem;
        const std::uint64_t actor = 0x5700001000ULL;
        const std::uint64_t root  = 0x5700002000ULL;
        const std::uint64_t mesh  = 0x5700003000ULL;
        mem.AddRegion(actor, 0x400);
        mem.AddRegion(root, 0x400);
        mem.AddRegion(mesh, 0x400);

        // RepMovement (+0xB4) 标记加密 (Index=0x0005, bEnc=1)
        std::uint8_t repBytes[16]{};
        WriteEncVectorBytes(repBytes, 111.0f, 222.0f, 333.0f, 0x0005u, 1, 0x01u);
        mem.WriteBytes(actor + kRepLocationAbs, repBytes, sizeof(repBytes));

        // RootTransform (+0x210) 也标记加密 (Index=0x0009, bEnc=1)
        std::uint8_t rootTfBytes[48]{};
        WriteEncTransformBytes(rootTfBytes, 444.0f, 555.0f, 666.0f, 0x0009u, 1, 0x00u, true);
        mem.WriteBytes(root + kCompTransformOff, rootTfBytes, sizeof(rootTfBytes));

        // RootEncVector (+0x148) 为明文 (Index=0xFFFF, bEnc=0)
        std::uint8_t rootVecBytes[16]{};
        WriteEncVectorBytes(rootVecBytes, 18500.0f, -9200.0f, 450.0f, 0xFFFFu, 0, 0x00u);
        mem.WriteBytes(root + kCompEncVectorOff, rootVecBytes, sizeof(rootVecBytes));

        SampleRequest req{};
        req.actor = actor;
        req.root = root;
        req.mesh = mesh;
        req.frame_index = 10;
        req.session_id = 1;
        req.now_ms = 5000ULL;
        req.read_mem = &SyntheticMemory::ReadCallback;
        req.read_ctx = &mem;
        SampleResult res{};
        const bool okSample = SampleCoordinateIn(ctx, req, res);
        const SampleStats st = ctx.GetStats();

        const bool ok = okSample &&
                        res.source == SampleSource::PlainRootEncVector &&
                        res.encrypted_detected &&
                        res.rep_handler.IsEncrypted() &&
                        res.root_handler.IsEncrypted() &&
                        res.root_vec_handler.IsPlain() &&
                        st.encrypted_skips == 2 &&
                        st.fallback_hits == 1 &&
                        Near(res.x, 18500.0f) && Near(res.y, -9200.0f);
        char detail[160]{};
        std::snprintf(detail, sizeof(detail),
                      "src=%s enc_skips=%llu fb=%llu pos=(%.1f,%.1f,%.1f)",
                      SampleSourceName(res.source),
                      static_cast<unsigned long long>(st.encrypted_skips),
                      static_cast<unsigned long long>(st.fallback_hits),
                      res.x, res.y, res.z);
        RecordCase(tr, "SampleCoord_SyntheticMem_FEncGate", ok, detail);
    }

    // Case 5: 100cm 跳变抑制 -> Last-Good Hold -> 陈旧 BP 降级 & 窗口过期恢复
    {
        SampleContext ctx;
        const std::uint64_t actor = 0x5800001000ULL;
        const std::uint64_t root  = 0x5800002000ULL;
        const std::uint64_t keyAddr = root + kCompTransformHandlerOff;

        auto pushBp = [&](float x, float y, float z, std::uint64_t tsMs) {
            HitDecoded d{};
            d.valid = true;
            d.ptr = keyAddr;
            d.vec3_b[0] = x;
            d.vec3_b[1] = y;
            d.vec3_b[2] = z;
            std::memcpy(d.vec3_a, d.vec3_b, 12);
            StoreHitRecordIn(ctx, d, tsMs);
        };

        // 帧 1: 正常建立锚点 (10000, 20000, 100)
        pushBp(10000.0f, 20000.0f, 100.0f, 10000ULL);
        SampleRequest req{};
        req.actor = actor;
        req.root = root;
        req.session_id = 77;
        req.frame_index = 1;
        req.now_ms = 10050ULL;
        req.jump_threshold_cm = 100.0f;
        req.hold_max_frames = 3;
        req.max_bp_age_ms = 2500;
        req.allow_plain_fallback = false;
        SampleResult r1{};
        const bool ok1 = SampleCoordinateIn(ctx, req, r1);

        // 帧 2: 突然跳变 +500cm -> 必须抑制并保持 LastGoodHold
        pushBp(10500.0f, 20000.0f, 100.0f, 10100ULL);
        req.frame_index = 2;
        req.now_ms = 10120ULL;
        SampleResult r2{};
        const bool ok2 = SampleCoordinateIn(ctx, req, r2);

        // 帧 6 (> hold_max_frames=3): 窗口过期清掉锚点后，新位置可重新恢复
        req.frame_index = 6;
        req.now_ms = 10200ULL;
        SampleResult r3{};
        const bool ok3 = SampleCoordinateIn(ctx, req, r3);

        // 帧 7: 陈旧断点记录降级 (age = 4000ms ∈ (2500, 10000])
        pushBp(10520.0f, 20000.0f, 100.0f, 11000ULL);
        req.frame_index = 7;
        req.now_ms = 15000ULL;
        SampleResult r4{};
        const bool ok4 = SampleCoordinateIn(ctx, req, r4);

        const bool ok = ok1 && r1.source == SampleSource::BreakpointQ0 &&
                        ok2 && r2.jump_suppressed && r2.held_last_good &&
                        r2.source == SampleSource::LastGoodHold && Near(r2.x, 10000.0f) &&
                        ok3 && !r3.held_last_good && Near(r3.x, 10500.0f) &&
                        ok4 && r4.fallback_used && r4.source == SampleSource::BreakpointQ0 && Near(r4.x, 10520.0f);
        RecordCase(tr, "SampleCoord_Jump100cm_Hold_Expiry_Stale", ok,
                   ok ? "jump suppress -> LastGoodHold -> expiry unlock -> stale BP fallback"
                      : "jump suppression / hold expiry / stale fallback mismatch");
    }

    FinalizeTrack(tr, timer);
    return tr;
}

TrackReport CoordinateDecryptLab::RunExternalSimTrack()
{
    ScopedTimer timer;
    TrackReport tr{};
    tr.id = TrackId::ExternalSim;
    tr.name = TrackName(TrackId::ExternalSim);

    using namespace dfm::coord;

    // Case 1: SimulationCoordinateRuntime 生命周期状态机（API30 / Alloc / Busy / UdpUnavailable / Ready）
    {
        MappingEngine engine;
        SimulationCoordinateRuntime rt;
        MappingInput base{};
        base.actor = 0x6000001000ULL;
        base.root = 0x6000002000ULL;
        base.mesh = 0x6000003000ULL;
        base.observer = {100.0f, 200.0f, 50.0f};
        base.frameIndex = 1;
        base.sessionId = 100;
        base.udpEnabled = true;
        base.coordInterpEnabled = true;
        base.enableCoordLog = false;

        SimulationSnapshot snap{};
        snap.active = true;
        snap.actor = base.actor;
        snap.sessionId = base.sessionId;
        snap.position = {4500.0f, 6500.0f, 180.0f};
        snap.basisValid = true;

        SimulationConfig cfg{};
        cfg.simulatedApiLevel = 29;
        rt.Configure(cfg);
        (void)rt.Evaluate(engine, base, snap);
        const bool api29Blocked = rt.GetCoordInterpreterState() == InterpreterState::Api30Required;

        cfg.simulatedApiLevel = 33;
        cfg.simulateAllocFailure = true;
        rt.Configure(cfg);
        ++base.frameIndex;
        const MappingResult allocRes = rt.Evaluate(engine, base, snap);
        const bool allocBlocked = rt.GetCoordInterpreterState() == InterpreterState::AllocFailed &&
                                  allocRes.status == CoordinateStatus::AllocationFailed;

        cfg.simulateAllocFailure = false;
        cfg.simulateBusy = true;
        rt.Configure(cfg);
        ++base.frameIndex;
        const MappingResult busyRes = rt.Evaluate(engine, base, snap);
        const bool busyBlocked = rt.GetCoordInterpreterState() == InterpreterState::Busy &&
                                 busyRes.status == CoordinateStatus::ContextMismatch;

        cfg.simulateBusy = false;
        cfg.simulateUdpAvailable = false;
        rt.Configure(cfg);
        ++base.frameIndex;
        const MappingResult readyRes = rt.Evaluate(engine, base, snap);
        const bool readyOk = rt.GetCoordInterpreterState() == InterpreterState::Ready &&
                             rt.GetUdpInterpreterState() == InterpreterState::UdpUnavailable &&
                             readyRes.valid &&
                             readyRes.source == CoordinateSource::CoordinateDfmInterpreter &&
                             Near(readyRes.position.x, 4500.0f);

        const bool ok = api29Blocked && allocBlocked && busyBlocked && readyOk;
        RecordCase(tr, "SimRuntime_LifecycleStates", ok,
                   ok ? "API<30 -> AllocFailed -> Busy -> UdpUnavailable+CoordReady verified"
                      : "SimulationCoordinateRuntime lifecycle state mismatch");
    }

    // Case 2: 连续 InstructionFailed 自动熔断 Quarantined 及恢复
    {
        MappingEngine engine;
        SimulationCoordinateRuntime rt;
        SimulationConfig cfg{};
        cfg.simulatedApiLevel = 33;
        cfg.quarantineThreshold = 3;
        rt.Configure(cfg);

        MappingInput base{};
        base.actor = 0x6100001000ULL;
        base.observer = {0.0f, 0.0f, 0.0f};
        base.sessionId = 200;
        base.coordInterpEnabled = true;
        base.enableCoordLog = false;

        SimulationSnapshot snap{};
        snap.active = true;
        snap.actor = base.actor;
        snap.position = {8200.0f, -3100.0f, 90.0f};
        snap.faultStatus = CoordinateStatus::ExecutionFailed;

        for (int i = 1; i <= 3; ++i)
        {
            base.frameIndex = static_cast<std::uint64_t>(i);
            (void)rt.Evaluate(engine, base, snap);
        }
        const bool quarantined = rt.IsQuarantined() && rt.ConsecutiveFailures() == 3;

        // 即使故障清零，隔离态期间仍拒出 CoordinateDfmInterpreter
        snap.faultStatus = CoordinateStatus::Ok;
        base.frameIndex = 4;
        const MappingResult blocked = rt.Evaluate(engine, base, snap);

        rt.ClearQuarantine();
        base.frameIndex = 5;
        const MappingResult recovered = rt.Evaluate(engine, base, snap);

        const bool ok = quarantined && !blocked.valid &&
                        recovered.valid && recovered.source == CoordinateSource::CoordinateDfmInterpreter &&
                        Near(recovered.position.x, 8200.0f);
        RecordCase(tr, "SimRuntime_Quarantine_And_Recovery", ok,
                   ok ? "3x ExecutionFailed -> Quarantined -> ClearQuarantine -> Ready"
                      : "Quarantine threshold or recovery failed");
    }

    // Case 3: 四档优先级仲裁（Mode 0/1/2/3）
    {
        MappingEngine engine;
        SimulationCoordinateRuntime rt;
        SimulationConfig cfg{};
        cfg.simulatedApiLevel = 33;
        cfg.simulateUdpAvailable = true;
        rt.Configure(cfg);

        MappingInput base{};
        base.actor = 0x6200001000ULL;
        base.root = 0x6200002000ULL;
        base.mesh = 0x6200003000ULL;
        base.sessionId = 300;
        base.udpEnabled = true;
        base.coordInterpEnabled = true;
        base.enableCoordLog = false;
        base.replicatedMovement = {true, {1100.0f, 2100.0f, 100.0f}, false};
        base.rootComponent = {true, {1110.0f, 2110.0f, 100.0f}, true};
        base.meshComponent = {true, {1120.0f, 2120.0f, 100.0f}, true};

        SimulationSnapshot snap{};
        snap.active = true;
        snap.actor = base.actor;
        snap.udpPacketFresh = true;
        snap.udpPosition = {1130.0f, 2130.0f, 100.0f};
        snap.position = {1140.0f, 2140.0f, 100.0f};

        base.frameIndex = 1; base.sourcePriorityMode = 0;
        const MappingResult m0 = rt.Evaluate(engine, base, snap);
        base.frameIndex = 2; base.sourcePriorityMode = 1;
        const MappingResult m1 = rt.Evaluate(engine, base, snap);
        base.frameIndex = 3; base.sourcePriorityMode = 2;
        const MappingResult m2 = rt.Evaluate(engine, base, snap);
        base.frameIndex = 4; base.sourcePriorityMode = 3; snap.udpPacketFresh = false;
        const MappingResult m3 = rt.Evaluate(engine, base, snap);

        const bool ok = m0.valid && m0.source == CoordinateSource::DfmUdpInterpreter &&
                        m1.valid && m1.source == CoordinateSource::MeshComponentToWorld &&
                        m2.valid && m2.source == CoordinateSource::ReplicatedMovement &&
                        m3.valid && m3.source == CoordinateSource::CoordinateDfmInterpreter;
        RecordCase(tr, "SimRuntime_PriorityModes_0_to_3", ok,
                   ok ? "Mode0=UDP Mode1=Mesh Mode2=RepMovement Mode3=CoordInterp"
                      : "Priority mode arbitration mismatch");
    }

    // Case 4: 100cm 抗跳变 + WindowUnchanged Hold + SessionReplaced 重置历史
    {
        MappingEngine engine;
        SimulationCoordinateRuntime rt;
        SimulationConfig cfg{};
        rt.Configure(cfg);

        MappingInput base{};
        base.actor = 0x6300001000ULL;
        base.sessionId = 400;
        base.coordInterpEnabled = true;
        base.jumpThresholdCm = 100.0f;
        base.holdMaxFrames = 5;
        base.enableCoordLog = false;

        SimulationSnapshot snap{};
        snap.active = true;
        snap.actor = base.actor;
        snap.position = {5000.0f, 5000.0f, 100.0f};

        base.frameIndex = 1;
        const MappingResult r1 = rt.Evaluate(engine, base, snap);

        // 跳变 250cm -> LastGoodHold + WindowUnchanged
        base.frameIndex = 2;
        snap.position = {5250.0f, 5000.0f, 100.0f};
        const MappingResult r2 = rt.Evaluate(engine, base, snap);

        // 切换 sessionId=401 -> 清除旧历史，新位置立刻 accept
        base.frameIndex = 3;
        base.sessionId = 401;
        snap.sessionId = 401;
        const MappingResult r3 = rt.Evaluate(engine, base, snap);
        const MappingDiagnostics diag = engine.GetDiagnostics();

        const bool ok = r1.valid && r1.source == CoordinateSource::CoordinateDfmInterpreter &&
                        r2.valid && r2.jumpSuppressed && r2.heldLastGood &&
                        r2.status == CoordinateStatus::WindowUnchanged && Near(r2.position.x, 5000.0f) &&
                        r3.valid && !r3.heldLastGood && Near(r3.position.x, 5250.0f) &&
                        diag.totalJumpSuppressed >= 1 && diag.totalLastGoodHold >= 1;
        RecordCase(tr, "SimRuntime_JumpSuppress_Hold_SessionReset", ok,
                   ok ? "100cm jump suppressed -> WindowUnchanged hold -> session reset accept"
                      : "Jump suppress / hold / session reset failed");
    }

    // 5. BridgeLocator/FindDec 指令指纹回归：排除 MUL/SMULL(Ra=31) 与 LDP/无关栈槽，匹配 MADD+STR[sp]
    {
        using namespace coord_dec::pattern;
        const uint32_t mulOnly[] = {
            0x9B0A7D28U, // MUL X8, X9, X10 (MADD XZR)
            0x9B2A7D28U, // SMULL X8, W9, W10 (SMADDL XZR)
            0xF9000BE8U, // STR X8, [SP, #0x10]
            0xD65F03C0U, // RET
        };
        const uint32_t fuobjectNoSpill[] = {
            0x9B2A2D28U, // SMADDL X8, W9, W10, X11
            0x9B2A2D28U, // SMADDL X8, W9, W10, X11
            0xA94127E8U, // LDP X8, X9, [SP, #0x10] (load, not store)
            0xF9000BECU, // STR X12, [SP, #0x10] (unrelated reg)
            0xD65F03C0U, // RET
        };
        const uint32_t validHashSpill[] = {
            0x9B0A2D28U, // MADD X8, X9, X10, X11
            0xF9000BE8U, // STR X8, [SP, #0x10]
            0xD65F03C0U, // RET
        };

        const EntryFingerprint fpMul = FingerprintCodeBuffer(
            reinterpret_cast<const uint8_t *>(mulOnly), sizeof(mulOnly));
        const EntryFingerprint fpObj = FingerprintCodeBuffer(
            reinterpret_cast<const uint8_t *>(fuobjectNoSpill), sizeof(fuobjectNoSpill));
        const EntryFingerprint fpValid = FingerprintCodeBuffer(
            reinterpret_cast<const uint8_t *>(validHashSpill), sizeof(validHashSpill));

        const bool ok = (fpMul.madd == 0 && !HasAlgorithmShape(fpMul)) &&
                        (fpObj.madd == 2 && fpObj.secondMadd && !fpObj.stackStore && !HasAlgorithmShape(fpObj)) &&
                        (fpValid.madd == 1 && fpValid.stackStore && HasAlgorithmShape(fpValid));
        RecordCase(tr, "BridgePattern_MulRejection_And_SpillChain", ok,
                   ok ? "MUL/SMULL(Ra=31) + FUObjectArray/LDP rejected; MADD+STR[sp] matched"
                      : "Bridge pattern fingerprint mismatch");
    }

    FinalizeTrack(tr, timer);
    return tr;
}

TrackReport CoordinateDecryptLab::RunPureAlgorithmTrack()
{
    ScopedTimer timer;
    TrackReport tr{};
    tr.id = TrackId::PureAlgorithm;
    tr.name = TrackName(TrackId::PureAlgorithm);

    using namespace dfm::coord::pure;

    // Case 1: 纯字节缓冲区解析（FEncTransform 明文基校验 + 密文槽门禁拦截）
    {
        std::uint8_t compBuf[0x250]{};
        WriteEncTransformBytes(compBuf + 0x210, 9100.0f, -4200.0f, 260.0f, 0x000Au, 1, 0x02u, true);
        WriteEncVectorBytes(compBuf + 0x148, 9150.0f, -4210.0f, 265.0f, 0xFFFFu, 0, 0x00u);

        PureComponentDecodeResult res{};
        const bool okComp = DecodeComponentBuffer(compBuf, sizeof(compBuf), false, false, res);

        // 若全部槽位均加密，纯算法解码器必须拒绝并标记 EncryptedGated
        std::uint8_t allEncBuf[0x250]{};
        WriteEncTransformBytes(allEncBuf + 0x210, 1200.0f, 2200.0f, 300.0f, 0x0001u, 1, 0, true);
        WriteEncVectorBytes(allEncBuf + 0x148, 1200.0f, 2200.0f, 300.0f, 0x0002u, 1, 0);
        WriteEncVectorBytes(allEncBuf + 0x160, 1200.0f, 2200.0f, 300.0f, 0x0003u, 1, 0);
        PureComponentDecodeResult gated{};
        const bool blocked = !DecodeComponentBuffer(allEncBuf, sizeof(allEncBuf), false, false, gated);

        const bool ok = okComp && res.site == PureSite::RootEncVector &&
                        res.encrypted_gated && Near(res.x, 9150.0f) &&
                        blocked && gated.reject_reason == PureRejectReason::EncryptedGated;
        RecordCase(tr, "Pure_ComponentBuffer_FEncGate", ok,
                   ok ? "Transform encrypted gated -> RootEncVector plain; all-encrypted rejected"
                      : "Component buffer pure decode or cipher gate failed");
    }

    // Case 2: RingPool RPN 表达式求值 + 48B 环形池解码 + index 撕裂双读拒绝
    {
        // RPN: slot = ((index ^ mask) >> 2) & 0x0F
        const std::vector<RingExprNode> rpn = {
            {RingOp::VarIndex, 0},
            {RingOp::VarMask, 0},
            {RingOp::Xor, 0},
            {RingOp::Const, 2},
            {RingOp::Lsr, 0},
            {RingOp::Const, 0x0FULL},
            {RingOp::And, 0},
        };
        const std::uint64_t index = 0x1234561Cu;
        const std::uint64_t mask = 0x00000020u; // (0x1C ^ 0x20) = 0x3C, >>2 = 15, &0x0F = 15
        std::uint64_t slot = 0;
        const bool exprOk = EvaluateRingExpr(rpn, index, mask, slot);

        constexpr std::uint32_t kRingOff = 0x40;
        std::vector<std::uint8_t> ringBuf(kRingOff + 16 + 16 * 48, 0);
        const std::size_t writeAt = kRingOff + 16 + static_cast<std::size_t>(slot) * 48;
        const float expectXyz[3] = {-15320.5f, 24180.25f, 512.0f};
        std::memcpy(ringBuf.data() + writeAt, expectXyz, sizeof(expectXyz));

        PureRingDecodeResult ringOk{};
        const bool decOk = DecodeRingPoolBuffer(
            ringBuf.data(), ringBuf.size(), kRingOff, index, index, rpn, mask, ringOk);

        PureRingDecodeResult ringTorn{};
        const bool tornBlocked = !DecodeRingPoolBuffer(
            ringBuf.data(), ringBuf.size(), kRingOff, index, index + 1, rpn, mask, ringTorn);

        const bool ok = exprOk && slot == 15 && decOk &&
                        Near(ringOk.x, expectXyz[0]) && Near(ringOk.y, expectXyz[1]) &&
                        tornBlocked && ringTorn.reject_reason == PureRejectReason::IndexUnstable;
        RecordCase(tr, "Pure_RingPoolExpr_StableRead", ok,
                   ok ? "RPN slot=15 decoded 48B pool entry; torn index rejected"
                      : "RingPool RPN or double-read check failed");
    }

    // Case 3: 纯函数 StepAlgorithm2 状态步进（多源仲裁 / 100cm 抗跳变 / Hold 过期）
    {
        PureAlgorithmState state{};
        PureAlgorithmInput in{};
        in.frame_index = 1;
        in.jump_threshold_cm = 100.0f;
        in.hold_max_frames = 2;
        in.rep_movement = {true, 2000.0f, 3000.0f, 100.0f, false};
        in.root_component = {true, 2010.0f, 3010.0f, 100.0f, true};
        const PureAlgorithmOutput o1 = StepAlgorithm2(in, state);

        // 帧 2: RepMovement 跳变 +400cm，但 Root 正常在 2015 -> 拒绝 Rep 后选中 Root！
        in.frame_index = 2;
        in.rep_movement = {true, 2400.0f, 3000.0f, 100.0f, false};
        in.root_component = {true, 2015.0f, 3012.0f, 100.0f, true};
        const PureAlgorithmOutput o2 = StepAlgorithm2(in, state);

        // 帧 3: 所有源都跳变 >=100cm -> LastGoodHold
        in.frame_index = 3;
        in.rep_movement = {true, 2500.0f, 3000.0f, 100.0f, false};
        in.root_component = {true, 2510.0f, 3000.0f, 100.0f, true};
        const PureAlgorithmOutput o3 = StepAlgorithm2(in, state);

        const bool ok = o1.valid && o1.source == PureSite::RepMovement &&
                        o2.valid && o2.source == PureSite::RootTransform && Near(o2.x, 2015.0f) &&
                        o3.valid && o3.held_last_good && o3.source == PureSite::LastGoodHold && Near(o3.x, 2015.0f);
        RecordCase(tr, "Pure_Algorithm2_StateTransition", ok,
                   ok ? "Rep -> jump-skip->Root -> all-jump->LastGoodHold verified"
                      : "Pure StepAlgorithm2 arbitration mismatch");
    }

    // Case 4: 边界声明自审（确认清晰区分已知算法与实时动态依赖边界）
    {
        const AlgorithmBoundaryInfo &b = GetAlgorithmBoundaryInfo();
        bool allPresent = true;
        for (const char *s : b.matched_components)
        {
            if (!s || s[0] == '\0')
                allPresent = false;
        }
        for (const char *s : b.unrecoverable_live_only)
        {
            if (!s || s[0] == '\0')
                allPresent = false;
        }
        RecordCase(tr, "Pure_RealGameBoundaryAudit", allPresent,
                   allPresent ? "5 matched models + 4 live-only boundaries documented"
                              : "Boundary metadata incomplete");
    }

    FinalizeTrack(tr, timer);
    return tr;
}

LabReport CoordinateDecryptLab::RunSelfTests()
{
    ScopedTimer totalTimer;
    LabReport report{};
    report.has_run = true;
    report.tracks[0] = RunUdpTrack();
    report.tracks[1] = RunBreakpointTrack();
    report.tracks[2] = RunExternalSimTrack();
    report.tracks[3] = RunPureAlgorithmTrack();

    report.all_passed = true;
    for (const TrackReport &t : report.tracks)
    {
        report.total_cases += t.cases_total;
        report.passed_cases += t.cases_passed;
        report.failed_cases += t.cases_failed;
        if (!t.passed)
            report.all_passed = false;
    }
    report.total_elapsed_ms = totalTimer.ElapsedMs();

    {
        std::lock_guard<std::mutex> lock(g_report_mu);
        g_last_report = report;
    }

#ifdef __ANDROID__
    EMU_LOGI("decrypt-lab: %s (%d/%d cases, %.2f ms) | UDP=%s BP=%s EMU=%s PURE=%s [synthetic]",
             report.all_passed ? "PASS" : "FAIL",
             report.passed_cases, report.total_cases, report.total_elapsed_ms,
             report.tracks[0].summary.c_str(),
             report.tracks[1].summary.c_str(),
             report.tracks[2].summary.c_str(),
             report.tracks[3].summary.c_str());
#endif
    return report;
}

LabReport CoordinateDecryptLab::LastReport()
{
    std::lock_guard<std::mutex> lock(g_report_mu);
    return g_last_report;
}

bool CoordinateDecryptLab::HasRun()
{
    std::lock_guard<std::mutex> lock(g_report_mu);
    return g_last_report.has_run;
}

} // namespace qingqingliyuan::decrypt::lab
