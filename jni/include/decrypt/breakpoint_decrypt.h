#pragma once

// v40+: 断点解密（decrypt_method=4）—— 坐标采样/还原/校验/坐标表/回退逻辑 + TwT 硬件断点调度。
// 依据 BlackSnow 结构分析资料（12_dfm_hok.md / 05_coordinate_mapping.md / 08_coordinate_algorithm_model.md）
// 与 NOTES_v24.md / NOTES_v40_breakpoint_decrypt.md：
//   1) 布局常量与 DecodeStackHit()（来自 0xc220f8 的 stack-slice 解析）
//   2) FEncHandler / FEncVector / FEncTransform 结构体解析与明密文门禁
//   3) 角色/组件坐标表键生成（BuildCoordinateKeys）、哈希表查询与年龄/跳跃门控
//   4) 非驱动采样入口 SampleCoordinate（BP 表命中 -> FEnc 校验回退 -> 100cm 跳变抑制 -> Last-Good Hold）
//   5) Tick()/GetStatus()/TryReadCoordinate() 运行时与 TwT BP_* ABI 对接（driver->twt_bp_* 保持不变）

#include <cstddef>
#include <cstdint>
#include <memory>

namespace QingQingliyuanBreakpointDecrypt
{
// STATE = 0x13969d8（.data，0x80158 B）—— 原 0xc220f8 状态体的静态布局常量。
// 说明：这些是原样本 so 的偏移，仅用于文档/对照；本仓库的运行时状态在下方 Status。
inline constexpr uint64_t kStateBase = 0x13969d8ULL;
inline constexpr uint64_t kStateTargetPc = 0x28;      // 0x1396a00
inline constexpr uint64_t kStateEnabled = 0x32;
inline constexpr uint64_t kStateInflight = 0x34;
inline constexpr uint64_t kStateDropped = 0x38;
inline constexpr uint64_t kStateHitCount = 0xb8;
inline constexpr uint64_t kStateStored = 0xc0;
inline constexpr uint64_t kStateTableBase = 0xc8;     // 8192 * 0x40
inline constexpr uint64_t kStateOffA = 0x800e4;      // uint16_t, init 0x28
inline constexpr uint64_t kStateOffB = 0x800e6;      // uint16_t, init 0x30
inline constexpr uint64_t kStatePid = 0x80110;       // int32_t
inline constexpr uint64_t kStateReq = 0x80128;
inline constexpr uint64_t kStateHit = 0x80130;

inline constexpr uint32_t kOffA = 0x28;
inline constexpr uint32_t kOffB = 0x30;
inline constexpr uint32_t kMaxStackRead = 0x40;
inline constexpr uint32_t kStackBack = 0x500;
inline constexpr uint64_t kPtrMask = 0x00ffffffffffffffULL;
inline constexpr uint64_t kMinComponentPtr = 0x10000001ULL;
inline constexpr uint64_t kMaxComponentPtr = 0xFFFFFFFFFFULL;
// v91: 8192 槽在两分钟内被约 2000 个组件的 4 份别名键填满（stored 卡在 8056），
// 新出现玩家的组件再也写不进坐标表 -> 解密漏人。扩容到 65536，并配合满表淘汰。
inline constexpr uint32_t kHashSlots = 65536;
inline constexpr uint16_t kPlainHandlerIndex = 0xFFFFU;
inline constexpr float kMaxWorldCoordCm = 100000.0f;
// v106: 动态取钥（无断点外部模拟）——坐标表记录超过该时长就重新登记组件给模拟线程（约 8~10Hz 刷新）。
inline constexpr uint64_t kDynkeyRefreshMs = 120;

// DFM 组件加密偏移常量（与 Offsets.h / NOTES_v24.md 一致）
inline constexpr uint64_t kRepLocationAbs = 0xB4ULL;
inline constexpr uint64_t kRepHandlerAbs = 0xC0ULL;
inline constexpr uint64_t kCompEncVectorOff = 0x148ULL;
inline constexpr uint64_t kCompEncVectorHandlerOff = 0x154ULL;
inline constexpr uint64_t kCompCopyOff = 0x160ULL;
inline constexpr uint64_t kCompCopyHandlerOff = 0x16CULL;
inline constexpr uint64_t kCompCopyAltHandlerOff = 0x174ULL;
inline constexpr uint64_t kCompTransformOff = 0x210ULL;
inline constexpr uint64_t kCompTranslationOff = 0x220ULL;
inline constexpr uint64_t kCompTransformHandlerOff = 0x238ULL;

// 指针规范化与组件合法性校验
inline uint64_t ClearPointerTag(uint64_t raw) noexcept
{
    return raw & kPtrMask;
}

inline bool IsValidComponentPtr(uint64_t ptr) noexcept
{
    return ptr >= kMinComponentPtr &&
           ptr <= kMaxComponentPtr &&
           (ptr & 0x7ULL) == 0ULL;
}

// 坐标合法性校验（有限值 / 非零 / 反原点哨兵 / 反 100 哨兵 / 世界范围 / 反共线密文）
bool IsValidWorldCoord(const float v[3]) noexcept;

// FEncHandler（4B）：+0x0 uint16 Index(0xFFFF=明文), +0x2 int8 bEncrypted, +0x3 uint8 flags
struct FEncHandler
{
    bool read_ok = false;
    uint16_t index = kPlainHandlerIndex;
    int8_t b_encrypted = 0;
    uint8_t flags = 0;
    uint32_t raw_u32 = 0;

    bool IsPlain() const noexcept
    {
        return read_ok && index == kPlainHandlerIndex && b_encrypted == 0;
    }
    bool IsEncrypted() const noexcept
    {
        return read_ok &&
               (b_encrypted != 0 ||
                (index != kPlainHandlerIndex && (index != 0 || flags != 0)));
    }
    bool IsUnmarkedZero() const noexcept
    {
        return read_ok && raw_u32 == 0;
    }
    bool IsDynamic() const noexcept { return (flags & 0x01u) != 0; }
    bool IsShareKey() const noexcept { return (flags & 0x02u) != 0; }
};

struct FEncVectorData
{
    bool read_ok = false;
    float xyz[3] = {0.0f, 0.0f, 0.0f};
    FEncHandler handler{};
};

struct FEncTransformData
{
    bool read_ok = false;
    bool basis_ok = false;
    float rotation[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    float translation[3] = {0.0f, 0.0f, 0.0f};
    float scale[3] = {1.0f, 1.0f, 1.0f};
    FEncHandler handler{};
};

using ReadMemFn = bool (*)(uint64_t addr, void *buf, size_t len, void *ctx);

FEncHandler DecodeFEncHandler(uint32_t raw) noexcept;
bool DecodeFEncVector(const uint8_t buf[16], FEncVectorData &out) noexcept;
bool DecodeFEncTransform(const uint8_t buf[48], FEncTransformData &out) noexcept;

bool ReadFEncHandler(uint64_t handler_addr,
                     FEncHandler &out,
                     ReadMemFn read_fn = nullptr,
                     void *read_ctx = nullptr) noexcept;
bool ReadFEncVector(uint64_t vec_addr,
                    FEncVectorData &out,
                    ReadMemFn read_fn = nullptr,
                    void *read_ctx = nullptr) noexcept;
bool ReadFEncTransform(uint64_t tf_addr,
                       FEncTransformData &out,
                       ReadMemFn read_fn = nullptr,
                       void *read_ctx = nullptr) noexcept;

// 0xc220f8 的栈切片解析结果（vec3_a = 栈 +0x30，vec3_b = Q0 低 12B）。
struct HitDecoded
{
    bool valid = false;
    uint64_t ptr = 0;
    uint32_t tag = 0;
    float vec3_a[3] = {0.0f, 0.0f, 0.0f};
    float vec3_b[3] = {0.0f, 0.0f, 0.0f};
    // v49 诊断：该记录在断点表里的来源对象（命中瞬间 x0）与写入时使用的键偏移。
    uint64_t src_base = 0;
    uint32_t src_store_off = 0;
};

// 0xc2c1d4 的哈希槽公式
inline uint32_t HashSlot(uint64_t k) noexcept
{
    const uint64_t h = (k ^ (k >> 17)) * 0x9e3779b97f4a7c15ULL;
    return static_cast<uint32_t>((h ^ (h >> 32)) & 0x1fffULL);
}

// 0xc220f8 在 stack_src=(sp-0x500)&~0x3f 处的 0x40B 栈切片解析。
// q0_16 是命中现场 vregs[0]（Q0）的 16 字节小端内容；需要调用方另行读 ptr 的前 4 字节到 tag。
bool DecodeStackHit(const uint8_t *stack_buf, size_t stack_len,
                    const uint8_t *q0_16, HitDecoded *out) noexcept;

enum class KeyKind : uint8_t
{
    Unknown = 0,
    RepMovementHandler,
    RepMovementLocation,
    RootTransformHandler,
    RootEncVectorHandler,
    RootCopyHandler,
    RootDirect,
    MeshTransformHandler,
    MeshEncVectorHandler,
    MeshCopyHandler,
    MeshDirect,
    ActorDirect,
};

struct KeyCandidate
{
    uint64_t key = 0;
    KeyKind kind = KeyKind::Unknown;
};

constexpr size_t kMaxCoordinateKeys = 24;

// 按 (actor, root, mesh) 生成去重且带优先级的坐标表键序列（优先 FEncHandler* 键）。
size_t BuildCoordinateKeys(uint64_t actor,
                           uint64_t root,
                           uint64_t mesh,
                           KeyCandidate *out_keys,
                           size_t max_keys) noexcept;

struct CoordTableMatch
{
    bool hit = false;
    uint64_t matched_key = 0;
    KeyKind key_kind = KeyKind::Unknown;
    uint32_t tag = 0;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    bool from_stack_fallback = false;
    bool stale = false;
    uint64_t seq = 0;
    uint64_t age_ms = 0;
    uint64_t src_base = 0;
    uint32_t store_off = 0;
};

// 将解码后的命中写入坐标哈希表（供驱动断点回调及离线/非驱动路径复用）。
bool StoreHitRecord(const HitDecoded &decoded, uint64_t timestamp_ms = 0);

// 坐标表查询：支持单键查询与多键优先级查询（区分新鲜命中与陈旧回退）。
bool QueryCoordinateKey(uint64_t key, uint64_t max_age_ms, CoordTableMatch &out);
bool QueryCoordinateTable(uint64_t actor,
                          uint64_t root,
                          uint64_t mesh,
                          uint64_t max_age_ms,
                          CoordTableMatch &out);

enum class SampleSource : uint8_t
{
    None = 0,
    BreakpointQ0,
    BreakpointStack,
    PlainRepMovement,
    PlainRootTransform,
    PlainRootEncVector,
    PlainRootCopy,
    PlainMeshTransform,
    LastGoodHold,
};

struct SampleRequest
{
    uint64_t actor = 0;
    uint64_t root = 0;
    uint64_t mesh = 0;
    float observer[3] = {0.0f, 0.0f, 0.0f};
    uint64_t frame_index = 0;
    uint64_t session_id = 0;
    float jump_threshold_cm = 100.0f;
    uint32_t hold_max_frames = 12;
    uint64_t max_bp_age_ms = 2500;
    float compensation_z = 0.0f;
    bool allow_plain_fallback = true;
    // v99: 为 true 时，若该实体自身的 Root/Mesh FEncTransform 已是明文且量级合法，
      // 则忽略断点坐标表记录（由调用方的 Mesh/Root 映射提供每帧新鲜坐标）。
    bool prefer_plain_source = false;
    bool allow_jump_suppression = true;
    bool allow_last_good_hold = true;
    uint64_t now_ms = 0; // 0 = 自动取系统单调时钟；非 0 用于确定性离线测试
    ReadMemFn read_mem = nullptr;
    void *read_ctx = nullptr;
    // v106: 为 true 时，把坐标表无记录 / 记录已老（> kDynkeyRefreshMs）的 Root/Mesh 组件登记给
    // 动态取钥模拟线程（EnqueueEncryptedComponent），由它离线解密后写回同一张坐标表。
    bool request_dynkey = false;
};

struct SampleResult
{
    bool valid = false;
    SampleSource source = SampleSource::None;
    KeyKind matched_key_kind = KeyKind::Unknown;
    uint64_t matched_key = 0;
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float raw_x = 0.0f;
    float raw_y = 0.0f;
    float raw_z = 0.0f;
    bool from_breakpoint_table = false;
    bool table_skipped_plain = false; // v99: 表中有记录但因内存明文可用而主动忽略
    bool fallback_used = false;
    bool held_last_good = false;
    bool jump_suppressed = false;
    bool encrypted_detected = false;
    float raw_jump_cm = 0.0f;
    float output_jump_cm = 0.0f;
    float reference_error_cm = 0.0f;
    uint64_t reference_age_ms = 0;
    uint32_t hold_frames_used = 0;
    FEncHandler rep_handler{};
    FEncHandler root_handler{};
    FEncHandler root_vec_handler{};
    FEncHandler mesh_handler{};
    char decision[32] = "reject";
    // v49 诊断：断点表命中槽的来源（命中瞬间 x0 与写入偏移）
    uint64_t matched_base = 0;
    uint32_t matched_store_off = 0;
    uint32_t matched_tag = 0;
    uint64_t matched_age_ms = 0;
};

struct SampleStats
{
    uint64_t stored = 0;
    uint64_t dropped = 0;
    uint64_t table_hits = 0;
    uint64_t table_misses = 0;
    uint64_t fallback_hits = 0;
    uint64_t hold_hits = 0;
    uint64_t encrypted_skips = 0;
    uint64_t jump_rejects = 0;
    uint64_t idle_hold_hits = 0; // v104: 采集停摆（坐标表 500ms 无新写入）期间靠 Last-Good Hold 维持的次数
    uint64_t plain_mismatch = 0;  // v104: 实体自身 Mesh/Root 明文平移相差 >30m 的次数（有新鲜表记录时改用表值）
};

// 可隔离的采样上下文（内含 8192 槽哈希表 + 实体 Last-Good 历史 + 统计）。
// 离线自检使用局部实例，不污染全局运行时坐标表与 UI 计数。
class SampleContext
{
public:
    SampleContext();
    ~SampleContext();
    SampleContext(const SampleContext &) = delete;
    SampleContext &operator=(const SampleContext &) = delete;

    void Reset();
    SampleStats GetStats() const;

    struct Impl;
    Impl *RawImpl() noexcept { return impl_.get(); }
    const Impl *RawImpl() const noexcept { return impl_.get(); }

private:
    std::unique_ptr<Impl> impl_;
};

// 隔离上下文版本（供离线测试 / 多会话复用）
bool StoreHitRecordIn(SampleContext &ctx, const HitDecoded &decoded, uint64_t timestamp_ms = 0);
bool QueryCoordinateKeyIn(SampleContext &ctx, uint64_t key, uint64_t max_age_ms,
                          CoordTableMatch &out, uint64_t now_ms = 0);
bool QueryCoordinateTableIn(SampleContext &ctx,
                            uint64_t actor,
                            uint64_t root,
                            uint64_t mesh,
                            uint64_t max_age_ms,
                            CoordTableMatch &out,
                            uint64_t now_ms = 0);
bool SampleCoordinateIn(SampleContext &ctx, const SampleRequest &req, SampleResult &out);

// 统一的非驱动坐标采样入口：
//   1) 查断点坐标表（优先新鲜 Q0 -> stack vec3_a）
//   2) 未命中/过期时按 FEncHandler 校验回退 RepMovement -> Root -> Mesh
//   3) 100cm 跳变抑制与 Last-Good Hold 断帧保持
bool SampleCoordinate(const SampleRequest &req, SampleResult &out);

// ---- v106: 动态取钥（无断点外部模拟，emu/dynkey_decrypt.cpp）与采样层之间的接口 ----
// 固定槽登记队列（按组件指针哈希落槽，重复登记自动合并）。
void EnqueueEncryptedComponent(uint64_t component) noexcept;
size_t DrainEncryptedComponents(uint64_t *out, size_t cap) noexcept;
void ClearEncryptedComponents() noexcept;
// 把离线解出的明文按断点解密3 同一套键（+0x238/+0x220/+0x210/组件基址）写入坐标表。
bool StoreEmulatedCoordinate(uint64_t component, uint32_t tag, const float vec[3], uint64_t timestamp_ms);

const char *SampleSourceName(SampleSource src) noexcept;
const char *KeyKindName(KeyKind kind) noexcept;

// 解密页状态快照（UI 卡用）
struct Status
{
    bool wanted = false;       // config.breakpoint_vec（断点解密3）
    int mode = 0;              // 0=关闭, 3=断点解密3（TwT 硬件断点 · 明文向量）
    bool inited = false;       // twt_bp_init() 成功
    bool installed = false;    // 硬件断点已安装
    bool scanned = false;      // 旧版签名扫描标志；断点解密3 不做签名扫描，恒为 false
    uint64_t handle = 0;
    uint64_t entry_pc = 0;     // 断点解密3：明文向量采集点 pc（libUE4+0x10451E40）
    uint64_t target_pc = 0;    // 以下三项仅旧版断点解密1/2 使用，恒为 0（保留字段以维持布局）
    uint64_t probe_pc = 0;
    int32_t bp_tid = 0;
    int num_brps = -1;
    uint64_t total_hits = 0;   // 驱动总命中次数
    uint64_t entry_hits = 0;   // 断点解密3：所有句柄的累计命中数
    uint64_t ret_hits = 0;     // 以下三项仅旧版断点解密1/2 使用，恒为 0
    uint64_t probe_hits = 0;
    uint64_t probe_ret_hits = 0;
    uint64_t pending = 0;      // 上次查询时 ring buffer 可读条数
    uint64_t stored = 0;       // 成功入库的记录数
    uint64_t dropped = 0;      // 校验失败丢弃数
    uint64_t queued = 0;       // 仅旧版断点解密1/2 的配对队列使用，恒为 0
    uint64_t table_hits = 0;   // 坐标表命中次数
    uint64_t table_misses = 0; // 坐标表未命中次数
    uint64_t fallback_hits = 0;// FEnc 校验回退命中次数
    uint64_t hold_hits = 0;    // Last-Good Hold 次数
    uint64_t encrypted_skips = 0; // FEncHandler 密文拦截次数
    uint64_t jump_rejects = 0; // 100cm 跳变抑制次数
    uint64_t elapsed_ms = 0;   // 本轮启动至今毫秒数
    int thread_idx = 0;        // 当前线程轮换序号
    int thread_count = 0;      // 候选线程总数
    char phase[48] = {};       // 实时阶段
    char bp_tid_name[32] = {};
    char last_error[160] = {};
};

// 由 main loop 每帧调用（内部限速）；在 config.breakpoint_vec（断点解密3）为真时工作。
void Tick(int32_t pid, uint64_t libUE4);
void Reset();
Status GetStatus();

// 玩家坐标查询：key 是 0xc220f8 表键（原模块的 ptr；先试 RootComponent，再试 actor/mesh）。
// 返回 vec3_b（Q0 返回值）；如果 vec3_b 非法则退回 vec3_a。未命中返回 false。
bool TryReadCoordinate(uint64_t key, float &x, float &y, float &z);

} // namespace QingQingliyuanBreakpointDecrypt
