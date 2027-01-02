// v104: 断点解密3 · 坐标表单元。
// 65536 槽哈希表（开放寻址 + 局部最旧淘汰）、多键查询（新鲜优先，其次最旧可用）
// 与槽写入接口。不依赖 Android 驱动层，可 host 编译。

#include "decrypt/bp_internal.h"

#include <mutex>
#include <cstring>
#include <memory>

namespace QingQingliyuanBreakpointDecrypt
{
SampleContext::SampleContext() : impl_(std::make_unique<Impl>()) {}
SampleContext::~SampleContext() = default;

void SampleContext::Reset()
{
    if (impl_)
        impl_->Reset();
}

SampleStats SampleContext::GetStats() const
{
    SampleStats s{};
    if (!impl_)
        return s;
    s.stored = impl_->stored.load(std::memory_order_relaxed);
    s.dropped = impl_->dropped.load(std::memory_order_relaxed);
    s.table_hits = impl_->table_hits.load(std::memory_order_relaxed);
    s.table_misses = impl_->table_misses.load(std::memory_order_relaxed);
    s.fallback_hits = impl_->fallback_hits.load(std::memory_order_relaxed);
    s.hold_hits = impl_->hold_hits.load(std::memory_order_relaxed);
    s.encrypted_skips = impl_->encrypted_skips.load(std::memory_order_relaxed);
    s.jump_rejects = impl_->jump_rejects.load(std::memory_order_relaxed);
    s.idle_hold_hits = impl_->idle_hold_hits.load(std::memory_order_relaxed);
    s.plain_mismatch = impl_->plain_mismatch.load(std::memory_order_relaxed);
    return s;
}

namespace
{
using namespace bp_detail;

bool LookupSlotLocked(const SampleContext::Impl &ctx, uint64_t key, uint64_t nowMs, uint64_t maxAgeMs,
                      KeyKind kind, CoordTableMatch &out) noexcept
{
    const uint64_t normKey = ClearPointerTag(key);
    if (!IsValidUserPtr(normKey))
        return false;

    const uint32_t idx = HashSlot(normKey);
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        const Slot &s = ctx.slots[(idx + probe) & (kHashSlots - 1)];
        if (!s.used)
            break;
        if (s.key != normKey)
            continue;

        const bool q0Ok = IsValidWorldCoord(s.b);
        const bool stackOk = !q0Ok && IsValidWorldCoord(s.a);
        if (!q0Ok && !stackOk)
            continue;

        const float *v = q0Ok ? s.b : s.a;
        const uint64_t age = (s.ts_ms > 0 && nowMs >= s.ts_ms) ? (nowMs - s.ts_ms) : 0;
        out.hit = true;
        out.matched_key = normKey;
        out.key_kind = kind;
        out.tag = s.tag;
        out.x = v[0];
        out.y = v[1];
        out.z = v[2];
        out.from_stack_fallback = stackOk;
        out.stale = (maxAgeMs > 0 && s.ts_ms > 0 && age > maxAgeMs);
        out.seq = s.seq;
        out.age_ms = age;
        out.src_base = s.src_base;
        out.store_off = s.store_off;
        return true;
    }
    return false;
}

} // namespace

// v104: 坐标表槽写入（调用方必须已持有 impl.table_mu）。
// 写入 4 份键（handler / translation / transform base / 组件基址）时全部复用这里，
// 并刷新 last_store_ms，供采样层判断采集是否整体停摆。
bool bp_detail::StoreSlotLocked(SampleContext::Impl &impl, uint64_t normKey, uint32_t tag, const float vec[3],
                     uint64_t ts, uint64_t srcBase, uint32_t storeOff) noexcept
{
    if (!IsValidUserPtr(normKey) || vec == nullptr)
    {
        impl.dropped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    const uint32_t idx = HashSlot(normKey);
    uint32_t chosen = 0;
    bool found = false;
    uint32_t victimSlot = 0;
    uint64_t victimSeq = UINT64_MAX;
    for (uint32_t probe = 0; probe < 64; ++probe)
    {
        const uint32_t slotIndex = (idx + probe) & (kHashSlots - 1);
        const Slot &candidate = impl.slots[slotIndex];
        if (!candidate.used || candidate.key == normKey)
        {
            chosen = slotIndex;
            found = true;
            break;
        }
        // v91: 表满时淘汰局部探测窗口里最久未更新的槽，不再静默丢弃新玩家。
        if (candidate.seq < victimSeq)
        {
            victimSeq = candidate.seq;
            victimSlot = slotIndex;
        }
    }
    if (!found)
        chosen = victimSlot;

    Slot &s = impl.slots[chosen];
    s.used = true;
    s.key = normKey;
    s.tag = tag;
    s.a[0] = 0.0f;
    s.a[1] = 0.0f;
    s.a[2] = 0.0f;
    s.b[0] = vec[0];
    s.b[1] = vec[1];
    s.b[2] = vec[2];
    s.seq = ++impl.seq;
    s.ts_ms = ts;
    s.src_base = srcBase;
    s.store_off = storeOff;
    impl.stored.fetch_add(1, std::memory_order_relaxed);
    impl.last_store_ms.store(ts, std::memory_order_relaxed);
    return true;
}



size_t BuildCoordinateKeys(uint64_t actor,
                           uint64_t root,
                           uint64_t mesh,
                           KeyCandidate *out_keys,
                           size_t max_keys) noexcept
{
    if (out_keys == nullptr || max_keys == 0)
        return 0;

    size_t count = 0;
    const auto pushKey = [&](uint64_t key, KeyKind kind) {
        const uint64_t clean = ClearPointerTag(key);
        if (!IsValidUserPtr(clean) || count >= max_keys)
            return;
        for (size_t i = 0; i < count; ++i)
        {
            if (out_keys[i].key == clean)
                return;
        }
        out_keys[count++] = KeyCandidate{clean, kind};
    };

    const uint64_t cleanRoot = ClearPointerTag(root);
    const uint64_t cleanActor = ClearPointerTag(actor);
    const uint64_t cleanMesh = ClearPointerTag(mesh);

    // 1. RootComponent FEncHandler* 键（blr x8 调用点 x0=handler）
    if (IsValidUserPtr(cleanRoot))
    {
        pushKey(cleanRoot + kCompTransformHandlerOff, KeyKind::RootTransformHandler);
        pushKey(cleanRoot + kCompEncVectorHandlerOff, KeyKind::RootEncVectorHandler);
        pushKey(cleanRoot + kCompCopyHandlerOff, KeyKind::RootCopyHandler);
        pushKey(cleanRoot + kCompCopyAltHandlerOff, KeyKind::RootCopyHandler);
    }

    // 2. Actor ReplicatedMovement 键
    if (IsValidUserPtr(cleanActor))
    {
        pushKey(cleanActor + kRepHandlerAbs, KeyKind::RepMovementHandler);
        pushKey(cleanActor + kRepLocationAbs, KeyKind::RepMovementLocation);
        pushKey(cleanActor, KeyKind::ActorDirect);
    }

    // 3. MeshComponent FEncHandler* 键
    if (IsValidUserPtr(cleanMesh))
    {
        pushKey(cleanMesh + kCompTransformHandlerOff, KeyKind::MeshTransformHandler);
        pushKey(cleanMesh + kCompEncVectorHandlerOff, KeyKind::MeshEncVectorHandler);
        pushKey(cleanMesh + kCompCopyHandlerOff, KeyKind::MeshCopyHandler);
        pushKey(cleanMesh + kCompCopyAltHandlerOff, KeyKind::MeshCopyHandler);
    }

    // 4. 组件结构基址及相邻兜底偏移
    if (IsValidUserPtr(cleanRoot))
    {
        pushKey(cleanRoot, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompTransformOff, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompTranslationOff, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompEncVectorOff, KeyKind::RootDirect);
        pushKey(cleanRoot + kCompCopyOff, KeyKind::RootDirect);
        pushKey(cleanRoot + 0x140ULL, KeyKind::RootDirect);
        pushKey(cleanRoot + 0x150ULL, KeyKind::RootDirect);
        pushKey(cleanRoot + 0x158ULL, KeyKind::RootDirect);
    }
    if (IsValidUserPtr(cleanMesh))
    {
        pushKey(cleanMesh, KeyKind::MeshDirect);
        pushKey(cleanMesh + kCompTransformOff, KeyKind::MeshDirect);
        pushKey(cleanMesh + kCompTranslationOff, KeyKind::MeshDirect);
        pushKey(cleanMesh + kCompEncVectorOff, KeyKind::MeshDirect);
    }
    return count;
}


bool StoreHitRecordIn(SampleContext &ctx, const HitDecoded &decoded, uint64_t timestamp_ms)
{
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    const uint64_t normKey = ClearPointerTag(decoded.ptr);
    if (!decoded.valid || !IsValidUserPtr(normKey))
    {
        impl->dropped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    const bool bOk = IsValidWorldCoord(decoded.vec3_b);
    const bool aOk = IsValidWorldCoord(decoded.vec3_a);
    if (!bOk && !aOk)
    {
        impl->dropped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    const uint64_t ts = timestamp_ms != 0 ? timestamp_ms : NowMs();
    std::lock_guard<std::mutex> lock(impl->table_mu);
    return StoreSlotLocked(*impl, normKey, decoded.tag,
                            (bOk ? decoded.vec3_b : decoded.vec3_a),
                            ts, decoded.src_base, decoded.src_store_off);
}

bool StoreHitRecord(const HitDecoded &decoded, uint64_t timestamp_ms)
{
    return StoreHitRecordIn(GlobalSampleContext(), decoded, timestamp_ms);
}

bool QueryCoordinateKeyIn(SampleContext &ctx, uint64_t key, uint64_t max_age_ms,
                          CoordTableMatch &out, uint64_t now_ms)
{
    out = {};
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    const uint64_t clean = ClearPointerTag(key);
    if (!IsValidUserPtr(clean))
        return false;

    const uint64_t nowMs = now_ms != 0 ? now_ms : NowMs();
    std::lock_guard<std::mutex> lock(impl->table_mu);

    // 既支持直接传入 handler/table 键，也兼容直接传入 actor/component 指针
    const KeyCandidate candidates[] = {
        {clean, KeyKind::Unknown},
        {clean + kCompTransformHandlerOff, KeyKind::RootTransformHandler},
        {clean + kCompEncVectorHandlerOff, KeyKind::RootEncVectorHandler},
        {clean + kCompCopyAltHandlerOff, KeyKind::RootCopyHandler},
        {clean + kCompCopyHandlerOff, KeyKind::RootCopyHandler},
        {clean + kRepHandlerAbs, KeyKind::RepMovementHandler},
        {clean + 0x140ULL, KeyKind::RootDirect},
        {clean + kCompEncVectorOff, KeyKind::RootDirect},
        {clean + 0x150ULL, KeyKind::RootDirect},
        {clean + 0x158ULL, KeyKind::RootDirect},
        {clean + kCompCopyOff, KeyKind::RootDirect},
        {clean + 0x168ULL, KeyKind::RootDirect},
        {clean + kCompTransformOff, KeyKind::RootDirect},
        {clean + kCompTranslationOff, KeyKind::RootDirect},
        {clean + kRepLocationAbs, KeyKind::RepMovementLocation},
    };

    CoordTableMatch bestStale{};
    for (const KeyCandidate &cand : candidates)
    {
        CoordTableMatch m{};
        if (!LookupSlotLocked(*impl, cand.key, nowMs, max_age_ms, cand.kind, m))
            continue;
        if (!m.stale)
        {
            out = m;
            impl->table_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (!bestStale.hit || m.age_ms < bestStale.age_ms)
            bestStale = m;
    }

    if (bestStale.hit)
    {
        out = bestStale;
        impl->table_hits.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    impl->table_misses.fetch_add(1, std::memory_order_relaxed);
    return false;
}

bool QueryCoordinateKey(uint64_t key, uint64_t max_age_ms, CoordTableMatch &out)
{
    return QueryCoordinateKeyIn(GlobalSampleContext(), key, max_age_ms, out, 0);
}

bool QueryCoordinateTableIn(SampleContext &ctx,
                            uint64_t actor,
                            uint64_t root,
                            uint64_t mesh,
                            uint64_t max_age_ms,
                            CoordTableMatch &out,
                            uint64_t now_ms)
{
    out = {};
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    KeyCandidate keys[kMaxCoordinateKeys]{};
    const size_t n = BuildCoordinateKeys(actor, root, mesh, keys, kMaxCoordinateKeys);
    if (n == 0)
        return false;

    const uint64_t nowMs = now_ms != 0 ? now_ms : NowMs();
    std::lock_guard<std::mutex> lock(impl->table_mu);
    CoordTableMatch bestStale{};
    for (size_t i = 0; i < n; ++i)
    {
        CoordTableMatch m{};
        if (!LookupSlotLocked(*impl, keys[i].key, nowMs, max_age_ms, keys[i].kind, m))
            continue;
        if (!m.stale)
        {
            out = m;
            impl->table_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (!bestStale.hit || m.age_ms < bestStale.age_ms)
            bestStale = m;
    }

    if (bestStale.hit)
    {
        out = bestStale;
        impl->table_hits.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    impl->table_misses.fetch_add(1, std::memory_order_relaxed);
    return false;
}

bool QueryCoordinateTable(uint64_t actor,
                          uint64_t root,
                          uint64_t mesh,
                          uint64_t max_age_ms,
                          CoordTableMatch &out)
{
    return QueryCoordinateTableIn(GlobalSampleContext(), actor, root, mesh, max_age_ms, out, 0);
}

const char *KeyKindName(KeyKind kind) noexcept
{
    switch (kind)
    {
    case KeyKind::Unknown: return "unknown";
    case KeyKind::RepMovementHandler: return "rep_handler";
    case KeyKind::RepMovementLocation: return "rep_loc";
    case KeyKind::RootTransformHandler: return "root_tf_handler";
    case KeyKind::RootEncVectorHandler: return "root_vec_handler";
    case KeyKind::RootCopyHandler: return "root_copy_handler";
    case KeyKind::RootDirect: return "root_direct";
    case KeyKind::MeshTransformHandler: return "mesh_tf_handler";
    case KeyKind::MeshEncVectorHandler: return "mesh_vec_handler";
    case KeyKind::MeshCopyHandler: return "mesh_copy_handler";
    case KeyKind::MeshDirect: return "mesh_direct";
    case KeyKind::ActorDirect: return "actor_direct";
    }
    return "unknown";
}

// ---------------------------------------------------------------- v106: 动态取钥（无断点外部模拟）接口
namespace
{
constexpr size_t kEncQueueSlots = 256;
std::mutex g_encQueueMu;
uint64_t g_encQueue[kEncQueueSlots] = {};
} // namespace

void EnqueueEncryptedComponent(uint64_t component) noexcept
{
    const uint64_t clean = ClearPointerTag(component);
    if (!IsValidUserPtr(clean))
        return;
    // 固定槽：同一组件反复登记只占一槽；哈希冲突时后到者覆盖，前者下一帧会被再次登记。
    const uint32_t idx = HashSlot(clean) & static_cast<uint32_t>(kEncQueueSlots - 1);
    std::lock_guard<std::mutex> lock(g_encQueueMu);
    g_encQueue[idx] = clean;
}

size_t DrainEncryptedComponents(uint64_t *out, size_t cap) noexcept
{
    size_t n = 0;
    if (out == nullptr || cap == 0)
        return 0;
    std::lock_guard<std::mutex> lock(g_encQueueMu);
    for (size_t i = 0; i < kEncQueueSlots && n < cap; ++i)
    {
        if (g_encQueue[i] != 0)
        {
            out[n++] = g_encQueue[i];
            g_encQueue[i] = 0;
        }
    }
    return n;
}

void ClearEncryptedComponents() noexcept
{
    std::lock_guard<std::mutex> lock(g_encQueueMu);
    for (size_t i = 0; i < kEncQueueSlots; ++i)
        g_encQueue[i] = 0;
}

bool StoreEmulatedCoordinate(uint64_t component, uint32_t tag, const float vec[3], uint64_t timestamp_ms)
{
    SampleContext::Impl *impl = GlobalSampleContext().RawImpl();
    if (impl == nullptr || vec == nullptr)
        return false;
    const uint64_t comp = ClearPointerTag(component);
    if (!IsValidUserPtr(comp))
        return false;
    // 与 ProcessVecHit 完全相同的四份键，保证 BuildCoordinateKeys / QueryCoordinateKey 的所有查询路径都能命中。
    const uint64_t storeOffsets[] = {kCompTransformHandlerOff, kCompTranslationOff, kCompTransformOff, 0ULL};
    const uint64_t ts = timestamp_ms != 0 ? timestamp_ms : NowMs();
    bool any = false;
    std::lock_guard<std::mutex> lock(impl->table_mu);
    for (const uint64_t off : storeOffsets)
    {
        const uint64_t key = ClearPointerTag(comp + off);
        if (!IsValidUserPtr(key))
            continue;
        if (StoreSlotLocked(*impl, key, tag, vec, ts, comp, static_cast<uint32_t>(off)))
            any = true;
    }
    return any;
}

} // namespace QingQingliyuanBreakpointDecrypt
