// v104: 断点解密3 · 采样单元。
// FEncHandler / FEncVector / FEncTransform 解码与读取、明密文判定、坐标采样主流程
// （坐标表优先 -> 明文回退 -> 跳变抑制 -> Last-Good Hold，含 v104 停摆期时间窗 Hold）。
/* v99: 内存里已是明文的实体每帧都能读到新鲜的 Mesh/Root 平移，不能被断点表记录覆盖；
   只有 Root/Mesh 变换加密或不可读时才允许使用表值（prefer_plain_source）。 */

#include "decrypt/bp_internal.h"

#include <algorithm>
#include <cstring>

namespace QingQingliyuanBreakpointDecrypt
{
namespace
{
using namespace bp_detail;

bool CandidateAcceptedByHandler(const FEncHandler &h) noexcept
{
    if (!h.read_ok)
        return true; // 无法读取 handler 时交给坐标范围/跳变门禁判定
    if (h.IsEncrypted())
        return false;
    return h.IsPlain() || h.IsUnmarkedZero();
}

} // namespace

bool IsValidWorldCoord(const float v[3]) noexcept
{
    if (v == nullptr || !AllFiniteNonZero(v))
        return false;
    if (std::fabs(v[0]) <= 1.0f &&
        std::fabs(v[1]) <= 1.0f &&
        std::fabs(v[2]) <= 1.0f)
    {
        return false;
    }
    if (std::fabs(v[0] - 100.0f) < 2.0f &&
        std::fabs(v[1] - 100.0f) < 2.0f)
    {
        return false;
    }
    // NOTES_v24 §4：被标量密文广播的假坐标特征 y == -x
    if (std::fabs(v[0]) > 10.0f &&
        std::fabs(v[0] + v[1]) < 0.05f)
    {
        return false;
    }
    return std::fabs(v[0]) <= kMaxWorldCoordCm &&
           std::fabs(v[1]) <= kMaxWorldCoordCm &&
           std::fabs(v[2]) <= kMaxWorldCoordCm;
}

FEncHandler DecodeFEncHandler(uint32_t raw) noexcept
{
    FEncHandler h{};
    h.read_ok = true;
    h.raw_u32 = raw;
    h.index = static_cast<uint16_t>(raw & 0xFFFFU);
    h.b_encrypted = static_cast<int8_t>((raw >> 16) & 0xFFU);
    h.flags = static_cast<uint8_t>((raw >> 24) & 0xFFU);
    return h;
}

bool DecodeFEncVector(const uint8_t buf[16], FEncVectorData &out) noexcept
{
    out = {};
    if (buf == nullptr)
        return false;
    std::memcpy(out.xyz, buf, sizeof(out.xyz));
    uint32_t rawHandler = 0;
    std::memcpy(&rawHandler, buf + 0x0C, sizeof(rawHandler));
    out.handler = DecodeFEncHandler(rawHandler);
    out.read_ok = true;
    return true;
}

bool DecodeFEncTransform(const uint8_t buf[48], FEncTransformData &out) noexcept
{
    out = {};
    if (buf == nullptr)
        return false;
    std::memcpy(out.rotation, buf + 0x00, sizeof(out.rotation));
    std::memcpy(out.translation, buf + 0x10, sizeof(out.translation));
    std::memcpy(out.scale, buf + 0x1C, sizeof(out.scale));
    uint32_t rawHandler = 0;
    std::memcpy(&rawHandler, buf + 0x28, sizeof(rawHandler));
    out.handler = DecodeFEncHandler(rawHandler);
    out.read_ok = true;

    const float qLen2 =
        out.rotation[0] * out.rotation[0] +
        out.rotation[1] * out.rotation[1] +
        out.rotation[2] * out.rotation[2] +
        out.rotation[3] * out.rotation[3];
    const bool rotFinite =
        std::isfinite(out.rotation[0]) && std::isfinite(out.rotation[1]) &&
        std::isfinite(out.rotation[2]) && std::isfinite(out.rotation[3]) &&
        std::isfinite(qLen2) && qLen2 >= 0.25f && qLen2 <= 4.0f;
    const bool scaleFinite =
        std::isfinite(out.scale[0]) && std::isfinite(out.scale[1]) &&
        std::isfinite(out.scale[2]) &&
        std::fabs(out.scale[0]) >= 0.01f && std::fabs(out.scale[0]) <= 10.0f &&
        std::fabs(out.scale[1]) >= 0.01f && std::fabs(out.scale[1]) <= 10.0f &&
        std::fabs(out.scale[2]) >= 0.01f && std::fabs(out.scale[2]) <= 10.0f;
    out.basis_ok = rotFinite && scaleFinite;
    return true;
}

bool ReadFEncHandler(uint64_t handler_addr,
                     FEncHandler &out,
                     ReadMemFn read_fn,
                     void *read_ctx) noexcept
{
    out = {};
    uint32_t raw = 0;
    if (!ReadWithFn(handler_addr, &raw, sizeof(raw), read_fn, read_ctx))
        return false;
    out = DecodeFEncHandler(raw);
    return true;
}

bool ReadFEncVector(uint64_t vec_addr,
                    FEncVectorData &out,
                    ReadMemFn read_fn,
                    void *read_ctx) noexcept
{
    out = {};
    uint8_t buf[16]{};
    if (!ReadWithFn(vec_addr, buf, sizeof(buf), read_fn, read_ctx))
        return false;
    return DecodeFEncVector(buf, out);
}

bool ReadFEncTransform(uint64_t tf_addr,
                       FEncTransformData &out,
                       ReadMemFn read_fn,
                       void *read_ctx) noexcept
{
    out = {};
    uint8_t buf[48]{};
    if (!ReadWithFn(tf_addr, buf, sizeof(buf), read_fn, read_ctx))
        return false;
    return DecodeFEncTransform(buf, out);
}

bool DecodeStackHit(const uint8_t *stack_buf, size_t stack_len,
                    const uint8_t *q0_16, HitDecoded *out) noexcept
{
    if (stack_buf == nullptr || q0_16 == nullptr || out == nullptr)
        return false;

    const size_t need = std::max<size_t>(
        static_cast<size_t>(kOffA) + 8, static_cast<size_t>(kOffB) + 12);
    if (need > kMaxStackRead || stack_len < need)
        return false;

    uint64_t raw = 0;
    std::memcpy(&raw, stack_buf + kOffA, sizeof(raw));
    const uint64_t ptr = raw & kPtrMask;
    if (!IsValidUserPtr(ptr))
        return false;

    out->ptr = ptr;
    std::memcpy(out->vec3_a, stack_buf + kOffB, 12);
    std::memcpy(out->vec3_b, q0_16, 12);
    out->valid = true;
    return true;
}

bool SampleCoordinateIn(SampleContext &ctx, const SampleRequest &req, SampleResult &out)
{
    out = {};
    SampleContext::Impl *impl = ctx.RawImpl();
    if (!impl)
        return false;
    const uint64_t cleanActor = ClearPointerTag(req.actor);
    const uint64_t cleanRoot = ClearPointerTag(req.root);
    const uint64_t cleanMesh = ClearPointerTag(req.mesh);
    const uint64_t entityKey = IsValidUserPtr(cleanActor)
        ? cleanActor
        : (IsValidUserPtr(cleanRoot) ? cleanRoot : cleanMesh);
    if (!IsValidUserPtr(entityKey))
        return false;

    const uint64_t nowMs = req.now_ms != 0 ? req.now_ms : NowMs();

    // 1. 优先查询断点解密坐标表
    CoordTableMatch bpMatch{};
    const bool bpAny = QueryCoordinateTableIn(
        ctx, cleanActor, cleanRoot, cleanMesh, req.max_bp_age_ms, bpMatch, nowMs);

    // v106: 动态取钥（无断点外部模拟）——坐标表没有本实体的记录，或记录已超过 kDynkeyRefreshMs，
    // 就把 Root/Mesh 组件登记给模拟线程；线程自己读 handler，只对密文组件运行 decryptFn。
    if (req.request_dynkey && (!bpAny || bpMatch.age_ms > kDynkeyRefreshMs))
    {
        if (IsValidUserPtr(cleanRoot))
            EnqueueEncryptedComponent(cleanRoot);
        if (IsValidUserPtr(cleanMesh))
            EnqueueEncryptedComponent(cleanMesh);
    }

    // v99: 内存里已是明文的实体（人机 / 未加密目标）每帧都能读到新鲜的 Mesh/Root 平移，
    // 不能再被断点表记录覆盖。真机日志证明表记录存在键错配：多个 actor 的 root 键上出现
    // 同一个定值（如 (0,0,21034.3)），覆盖后人机框被钉在 85~130 米外，即“框不跟人”。
    // 只有 Root/Mesh 变换加密或不可读时才允许使用表值。
    // v104: 30m 交叉校验——Mesh 与 Root 的明文平移都可用时二者只应相差胶囊体到网格原点
    // 的高度差（米级以内）；相差超过 kPlainCrossCheckCm 说明其中一份不是世界平移，计数
    // plain_mismatch。此时若存在本实体的新鲜表记录（v99 采集点只对加密组件触发，新鲜记录
    // 即解密结果），不再信任明文路径，改用表值；没有新鲜记录则维持 Mesh 优先（旧行为）。
    // 明文与表值不一致但两份明文自相一致时不改判（v99 结论：那种情况是表记录键错配）。
    bool cachedMeshTfRead = false;
    bool cachedMeshTfOk = false;
    FEncTransformData cachedMeshTf{};
    bool cachedRootTfRead = false;
    bool cachedRootTfOk = false;
    FEncTransformData cachedRootTf{};
    if (bpAny && req.prefer_plain_source)
    {
        bool meshPlain = false;
        if (IsValidUserPtr(cleanMesh))
        {
            cachedMeshTfRead = true;
            cachedMeshTfOk = ReadFEncTransform(
                cleanMesh + kCompTransformOff, cachedMeshTf, req.read_mem, req.read_ctx);
            meshPlain = cachedMeshTfOk && !cachedMeshTf.handler.IsEncrypted() &&
                        IsValidWorldCoord(cachedMeshTf.translation);
        }
        bool rootPlain = false;
        if (IsValidUserPtr(cleanRoot))
        {
            cachedRootTfRead = true;
            cachedRootTfOk = ReadFEncTransform(
                cleanRoot + kCompTransformOff, cachedRootTf, req.read_mem, req.read_ctx);
            rootPlain = cachedRootTfOk && !cachedRootTf.handler.IsEncrypted() &&
                        IsValidWorldCoord(cachedRootTf.translation);
        }
        if (meshPlain && rootPlain &&
            DistanceCm(cachedMeshTf.translation, cachedRootTf.translation) > kPlainCrossCheckCm)
        {
            impl->plain_mismatch.fetch_add(1, std::memory_order_relaxed);
            if (!bpMatch.stale)
            {
                // 两份明文自相矛盾、而表里又有本实体的新鲜记录（v99 采集点只对加密组件
                // 触发，新鲜记录即解密结果）：明文路径不可信，不在此处提前返回，
                // 交给下方候选流程使用表值，避免“框在地上 / 框不跟人”。
                meshPlain = false;
                rootPlain = false;
            }
            // 没有新鲜表记录时无法裁决，维持 Mesh 优先（旧行为）。
        }
        if (meshPlain || rootPlain)
        {
            out.table_skipped_plain = true;
            // 直接返回“无外部采样”：既不取表值，也不进入 Last-Good Hold，
            // 否则上一帧的表值会以 hold 形式继续覆盖调用方读到的每帧新鲜 Mesh 坐标。
            return false;
        }
    }

    bool haveCandidate = false;
    SampleSource candSource = SampleSource::None;
    KeyKind candKeyKind = KeyKind::Unknown;
    uint64_t candKey = 0;
    float candPos[3] = {0.0f, 0.0f, 0.0f};
    bool fromBpTable = false;
    bool fallbackUsed = false;

    if (bpAny && !bpMatch.stale)
    {
        haveCandidate = true;
        candSource = bpMatch.from_stack_fallback
            ? SampleSource::BreakpointStack
            : SampleSource::BreakpointQ0;
        candKeyKind = bpMatch.key_kind;
        candKey = bpMatch.matched_key;
        candPos[0] = bpMatch.x;
        candPos[1] = bpMatch.y;
        candPos[2] = bpMatch.z;
        fromBpTable = true;
    }

    // 2. 非驱动明密文探测与结构化回退（RepMovement -> Root -> Mesh）
    bool anyEncrypted = false;
    if (!haveCandidate && req.allow_plain_fallback)
    {
        // 2a. AActor::ReplicatedMovement.Location (FEncVector @ actor + 0xB4)
        if (IsValidUserPtr(cleanActor))
        {
            FEncVectorData repVec{};
            if (ReadFEncVector(cleanActor + kRepLocationAbs, repVec, req.read_mem, req.read_ctx))
            {
                out.rep_handler = repVec.handler;
                if (repVec.handler.IsEncrypted())
                {
                    anyEncrypted = true;
                    impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                }
                else if (CandidateAcceptedByHandler(repVec.handler) &&
                         IsValidWorldCoord(repVec.xyz))
                {
                    haveCandidate = true;
                    candSource = SampleSource::PlainRepMovement;
                    candKeyKind = KeyKind::RepMovementHandler;
                    candKey = cleanActor + kRepHandlerAbs;
                    std::memcpy(candPos, repVec.xyz, sizeof(candPos));
                    fallbackUsed = true;
                }
            }
        }

        // 2b. RootComponent (FEncTransform @ +0x210, FEncVector @ +0x148, Copy @ +0x160)
        if (!haveCandidate && IsValidUserPtr(cleanRoot))
        {
            FEncTransformData rootTf = cachedRootTf;
            const bool rootTfOk = cachedRootTfRead
                ? cachedRootTfOk
                : ReadFEncTransform(
                      cleanRoot + kCompTransformOff, rootTf, req.read_mem, req.read_ctx);
            if (rootTfOk)
            {
                out.root_handler = rootTf.handler;
                if (rootTf.handler.IsEncrypted())
                {
                    anyEncrypted = true;
                    impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                }
                else if (CandidateAcceptedByHandler(rootTf.handler) &&
                         IsValidWorldCoord(rootTf.translation))
                {
                    haveCandidate = true;
                    candSource = SampleSource::PlainRootTransform;
                    candKeyKind = KeyKind::RootTransformHandler;
                    candKey = cleanRoot + kCompTransformHandlerOff;
                    std::memcpy(candPos, rootTf.translation, sizeof(candPos));
                    fallbackUsed = true;
                }
            }

            if (!haveCandidate)
            {
                FEncVectorData rootVec{};
                if (ReadFEncVector(cleanRoot + kCompEncVectorOff, rootVec, req.read_mem, req.read_ctx))
                {
                    out.root_vec_handler = rootVec.handler;
                    if (rootVec.handler.IsEncrypted())
                    {
                        anyEncrypted = true;
                        impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                    }
                    else if (CandidateAcceptedByHandler(rootVec.handler) &&
                             IsValidWorldCoord(rootVec.xyz))
                    {
                        haveCandidate = true;
                        candSource = SampleSource::PlainRootEncVector;
                        candKeyKind = KeyKind::RootEncVectorHandler;
                        candKey = cleanRoot + kCompEncVectorHandlerOff;
                        std::memcpy(candPos, rootVec.xyz, sizeof(candPos));
                        fallbackUsed = true;
                    }
                }
            }

            if (!haveCandidate)
            {
                FEncVectorData copyVec{};
                if (ReadFEncVector(cleanRoot + kCompCopyOff, copyVec, req.read_mem, req.read_ctx))
                {
                    if (copyVec.handler.IsEncrypted())
                    {
                        anyEncrypted = true;
                        impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                    }
                    else if (CandidateAcceptedByHandler(copyVec.handler) &&
                             IsValidWorldCoord(copyVec.xyz))
                    {
                        haveCandidate = true;
                        candSource = SampleSource::PlainRootCopy;
                        candKeyKind = KeyKind::RootCopyHandler;
                        candKey = cleanRoot + kCompCopyHandlerOff;
                        std::memcpy(candPos, copyVec.xyz, sizeof(candPos));
                        fallbackUsed = true;
                    }
                }
            }
        }

        // 2c. MeshComponent (FEncTransform @ +0x210)
        if (!haveCandidate && IsValidUserPtr(cleanMesh))
        {
            FEncTransformData meshTf = cachedMeshTf;
            const bool meshTfOk = cachedMeshTfRead
                ? cachedMeshTfOk
                : ReadFEncTransform(
                      cleanMesh + kCompTransformOff, meshTf, req.read_mem, req.read_ctx);
            if (meshTfOk)
            {
                out.mesh_handler = meshTf.handler;
                if (meshTf.handler.IsEncrypted())
                {
                    anyEncrypted = true;
                    impl->encrypted_skips.fetch_add(1, std::memory_order_relaxed);
                }
                else if (CandidateAcceptedByHandler(meshTf.handler) &&
                         IsValidWorldCoord(meshTf.translation))
                {
                    haveCandidate = true;
                    candSource = SampleSource::PlainMeshTransform;
                    candKeyKind = KeyKind::MeshTransformHandler;
                    candKey = cleanMesh + kCompTransformHandlerOff;
                    std::memcpy(candPos, meshTf.translation, sizeof(candPos));
                    fallbackUsed = true;
                }
            }
        }
    }

    // 2d. 若内存源全部加密或不可用，且存在不太陈旧的断点表记录，降级复用之
    if (!haveCandidate && bpAny && bpMatch.stale &&
        bpMatch.age_ms <= req.max_bp_age_ms * 4ULL)
    {
        haveCandidate = true;
        candSource = bpMatch.from_stack_fallback
            ? SampleSource::BreakpointStack
            : SampleSource::BreakpointQ0;
        candKeyKind = bpMatch.key_kind;
        candKey = bpMatch.matched_key;
        candPos[0] = bpMatch.x;
        candPos[1] = bpMatch.y;
        candPos[2] = bpMatch.z;
        fromBpTable = true;
        fallbackUsed = true;
    }

    out.encrypted_detected = anyEncrypted;

    // 3. 100cm 跳变抑制 + Last-Good Hold
    std::lock_guard<std::mutex> hlock(impl->sample_mu);
    if (req.session_id != 0 && impl->sample_session_id != req.session_id)
    {
        impl->sample_session_id = req.session_id;
        impl->sample_history.clear();
    }
    if (impl->sample_history.size() > 512)
    {
        for (auto it = impl->sample_history.begin(); it != impl->sample_history.end();)
        {
            if (req.frame_index > it->second.last_seen_frame &&
                req.frame_index - it->second.last_seen_frame > 120)
                it = impl->sample_history.erase(it);
            else
                ++it;
        }
    }

    EntitySampleHistory &hist = impl->sample_history[entityKey];
    hist.last_seen_frame = req.frame_index;

    // v90: 人物快照约 900ms 才准备一次（120fps 下 frame_index 间隔约 108）。
    // 跳变阈值按帧数线性放宽：正常奔跑 900ms 位移约 450~600cm，旧逻辑仍按
    // 单帧 100cm 比较，会把正在跑动的角色误判为瞬移并在快照刷新时整段漏掉。
    // 采样间隔越大允许位移越大；逐帧采样时仍保持原阈值。
    const uint32_t sampleFrameGap =
        (hist.has_last_good && req.frame_index >= hist.last_good_frame)
            ? (req.frame_index - hist.last_good_frame)
            : 0;
    const float jumpFrameScale =
        static_cast<float>(std::max<uint32_t>(1, sampleFrameGap));
    const float thresholdCm =
        std::max(10.0f, req.jump_threshold_cm * std::min(8.0f, jumpFrameScale * 0.25f));
    const uint32_t maxHold = std::max<uint32_t>(1, req.hold_max_frames);
    // v104: 采集整体停摆（坐标表 kCaptureIdleMs 内没有任何新写入：槽位不足、线程停顿、
    // 安装冷却）时，帧数窗口不再作为过期依据，改用时间窗口 kIdleHoldMs 维持 Last-Good，
    // 避免加密实体在断点短暂停摆期间 12 帧后整段消失（“解密不完全”）。采集一恢复
    // （表有新写入）就自动回到帧数窗口，不会把过期位置长期钉在屏幕上。
    const bool captureIdle = IsCaptureIdle(*impl, nowMs);
    const bool frameWindowOk =
        hist.has_last_good &&
        req.frame_index >= hist.last_good_frame &&
        (req.frame_index - hist.last_good_frame) <= maxHold;
    const bool idleWindowOk =
        captureIdle && hist.has_last_good && hist.last_good_ms != 0 &&
        nowMs >= hist.last_good_ms && (nowMs - hist.last_good_ms) <= kIdleHoldMs;
    const bool holdWindowOk = frameWindowOk || idleWindowOk;

    if (haveCandidate)
    {
        out.raw_x = candPos[0];
        out.raw_y = candPos[1];
        out.raw_z = candPos[2];
        const float adj[3] = {candPos[0], candPos[1], candPos[2] + req.compensation_z};

        if (IsValidWorldCoord(adj))
        {
            const float prevPos[3] = {hist.x, hist.y, hist.z};
            const float jumpCm = hist.has_last_good ? DistanceCm(adj, prevPos) : 0.0f;
            out.raw_jump_cm = jumpCm;

            if (req.allow_jump_suppression && holdWindowOk && jumpCm >= thresholdCm)
            {
                out.jump_suppressed = true;
                impl->jump_rejects.fetch_add(1, std::memory_order_relaxed);
                haveCandidate = false;
            }
            else
            {
                hist.has_last_good = true;
                hist.x = adj[0];
                hist.y = adj[1];
                hist.z = adj[2];
                hist.last_good_frame = req.frame_index;
                hist.last_good_ms = nowMs;
                hist.last_source = candSource;

                out.valid = true;
                out.source = candSource;
                out.matched_key_kind = candKeyKind;
                out.matched_key = candKey;
                out.matched_base = bpMatch.src_base;
                out.matched_store_off = bpMatch.store_off;
                out.matched_tag = bpMatch.tag;
                out.matched_age_ms = bpMatch.age_ms;
                out.x = adj[0];
                out.y = adj[1];
                out.z = adj[2];
                out.from_breakpoint_table = fromBpTable;
                out.fallback_used = fallbackUsed;
                out.output_jump_cm = jumpCm;
                out.reference_error_cm = jumpCm;
                out.reference_age_ms = fromBpTable ? bpMatch.age_ms : 0;
                if (fallbackUsed)
                    std::memcpy(out.decision, "fallback", 9);
                else
                    std::memcpy(out.decision, "accept", 7);
                if (fallbackUsed)
                    impl->fallback_hits.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
    }

    if (req.allow_last_good_hold && holdWindowOk)
    {
        const float lastPos[3] = {hist.x, hist.y, hist.z};
        if (IsValidWorldCoord(lastPos))
        {
            out.valid = true;
            out.source = SampleSource::LastGoodHold;
            out.x = hist.x;
            out.y = hist.y;
            out.z = hist.z;
            out.held_last_good = true;
            out.hold_frames_used = static_cast<uint32_t>(req.frame_index - hist.last_good_frame);
            out.reference_age_ms = (hist.last_good_ms > 0 && nowMs >= hist.last_good_ms)
                ? (nowMs - hist.last_good_ms)
                : 0;
            out.reference_error_cm = out.jump_suppressed ? out.raw_jump_cm : 0.0f;
            std::memcpy(out.decision, "hold_last_good", 15);
            impl->hold_hits.fetch_add(1, std::memory_order_relaxed);
            if (!frameWindowOk)
                impl->idle_hold_hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }

    // hold 窗口过期时清理旧锚点，防止实体在新位置被永久卡死
    if (hist.has_last_good && !idleWindowOk && req.frame_index >= hist.last_good_frame &&
        (req.frame_index - hist.last_good_frame) > maxHold)
    {
        hist.has_last_good = false;
    }

    std::memcpy(out.decision, "reject", 7);
    return false;
}

bool SampleCoordinate(const SampleRequest &req, SampleResult &out)
{
    return SampleCoordinateIn(GlobalSampleContext(), req, out);
}

const char *SampleSourceName(SampleSource src) noexcept
{
    switch (src)
    {
    case SampleSource::None: return "none";
    case SampleSource::BreakpointQ0: return "bp_q0";
    case SampleSource::BreakpointStack: return "bp_stack";
    case SampleSource::PlainRepMovement: return "plain_rep";
    case SampleSource::PlainRootTransform: return "plain_root_tf";
    case SampleSource::PlainRootEncVector: return "plain_root_vec";
    case SampleSource::PlainRootCopy: return "plain_root_copy";
    case SampleSource::PlainMeshTransform: return "plain_mesh_tf";
    case SampleSource::LastGoodHold: return "last_good_hold";
    }
    return "unknown";
}

} // namespace QingQingliyuanBreakpointDecrypt
