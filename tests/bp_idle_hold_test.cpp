// v104 host selftest: capture-idle hold window + 30m Mesh/Root plaintext cross-check.
// Build (host): g++ -std=c++17 -Ijni/include -Ijni/src tests/bp_idle_hold_test.cpp
//               jni/src/decrypt/bp_coord_table.cpp jni/src/decrypt/bp_sample.cpp -o bp_idle_hold_test
#include "decrypt/breakpoint_decrypt.h"
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

struct Mem { std::map<uint64_t, std::vector<uint8_t>> pages; };
static bool ReadMem(uint64_t addr, void *buf, size_t len, void *ctx) {
    Mem *m = static_cast<Mem *>(ctx);
    for (size_t i = 0; i < len; ++i) {
        auto it = m->pages.find(addr + i);
        if (it == m->pages.end()) return false;
        static_cast<uint8_t *>(buf)[i] = it->second[0];
    }
    return true;
}
static void Put(Mem &m, uint64_t addr, const void *src, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < len; ++i) m.pages[addr + i] = std::vector<uint8_t>{p[i]};
}

using namespace QingQingliyuanBreakpointDecrypt;
static int fails = 0;
#define CHECK(cond, name) do { if (!(cond)) { std::printf("FAIL %s\n", name); ++fails; } else { std::printf("ok   %s\n", name); } } while (0)

static void MakePlainTransform(uint8_t tf[48], const float translation[3]) {
    const float quat[4] = {0, 0, 0, 1};
    const float scale[3] = {1, 1, 1};
    const uint32_t plain = 0x0000FFFFu;
    std::memset(tf, 0, 48);
    std::memcpy(tf + 0x00, quat, 16);
    std::memcpy(tf + 0x10, translation, 12);
    std::memcpy(tf + 0x1C, scale, 12);
    std::memcpy(tf + 0x28, &plain, 4);
}

int main() {
    const uint64_t actor = 0x100000ULL, root = 0x200000ULL, mesh = 0x300000ULL;

    // ---- Part A: capture-idle hold window -------------------------------
    HitDecoded d{};
    d.valid = true; d.ptr = root + 0x238; d.tag = 1;
    const float pos[3] = {1000.0f, 2000.0f, 3000.0f};
    std::memcpy(d.vec3_a, pos, 12); std::memcpy(d.vec3_b, pos, 12);
    SampleContext ctx;
    CHECK(StoreHitRecordIn(ctx, d, 1000), "A0 store@1000ms");
    SampleRequest req{};
    req.actor = actor; req.root = root; req.mesh = mesh;
    req.prefer_plain_source = false; req.allow_plain_fallback = false;
    req.hold_max_frames = 12; req.max_bp_age_ms = 10;   // short table age: stale fallback never applies
    SampleResult r{};
    req.now_ms = 1000; req.frame_index = 10; r = {};
    bool ok = SampleCoordinateIn(ctx, req, r);
    CHECK(ok && !r.held_last_good && r.from_breakpoint_table, "A1 fresh table hit at t=1000");

    req.now_ms = 2000; req.frame_index = 200; r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    CHECK(ok && r.held_last_good && r.hold_frames_used == 190, "A2 capture idle (1s no writes): time-window hold keeps actor");
    CHECK(ctx.GetStats().idle_hold_hits == 1, "A2 idle_hold_hits == 1");

    req.now_ms = 2600; req.frame_index = 300; r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    CHECK(!ok, "A3 idle hold expires after 1.5s");

    CHECK(StoreHitRecordIn(ctx, d, 3000), "A4 store@3000ms (capture resumed)");
    req.now_ms = 3005; req.frame_index = 400; r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    CHECK(ok && !r.held_last_good && r.from_breakpoint_table, "A4 capture resumed: table hit, not a hold");

    CHECK(StoreHitRecordIn(ctx, d, 4000), "A5 store@4000ms");
    req.now_ms = 4005; req.frame_index = 500; r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    CHECK(ok && !r.held_last_good, "A5a fresh record accepted");
    req.now_ms = 4100; req.frame_index = 520; r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    CHECK(!ok, "A5b capture active: 12-frame hold window still expires (old behaviour kept)");

    // ---- Part B: 30m Mesh/Root plaintext cross-check ----------------------
    const float tablePos[3] = {10000.0f, -20000.0f, 50.0f};
    HitDecoded d2{};
    d2.valid = true; d2.ptr = root + 0x238; d2.tag = 1;
    std::memcpy(d2.vec3_a, tablePos, 12); std::memcpy(d2.vec3_b, tablePos, 12);
    Mem mem;
    uint8_t tfMesh[48], tfRoot[48], tfRootOk[48];
    const float meshPos[3] = {12000.0f, -18000.0f, 60.0f};
    const float rootGarbage[3] = {0.0f, 0.0f, 21034.3f};
    const float rootOk[3] = {12000.0f, -18000.0f, 61.5f};
    MakePlainTransform(tfMesh, meshPos);
    MakePlainTransform(tfRoot, rootGarbage);
    MakePlainTransform(tfRootOk, rootOk);
    Put(mem, mesh + 0x210, tfMesh, 48);
    Put(mem, root + 0x210, tfRoot, 48);

    SampleRequest q{};
    q.actor = actor; q.root = root; q.mesh = mesh;
    q.read_mem = ReadMem; q.read_ctx = &mem;
    q.prefer_plain_source = true; q.allow_plain_fallback = false;
    q.hold_max_frames = 12; q.max_bp_age_ms = 2500;

    SampleContext ctx2;
    CHECK(StoreHitRecordIn(ctx2, d2, 1000), "B0 store@1000ms");
    q.now_ms = 1000; q.frame_index = 1; r = {};
    ok = SampleCoordinateIn(ctx2, q, r);
    CHECK(ok && r.from_breakpoint_table && r.x == tablePos[0] && !r.table_skipped_plain,
          "B1 Mesh/Root plaintext disagree >30m + fresh table record -> table value");
    CHECK(ctx2.GetStats().plain_mismatch == 1, "B1 plain_mismatch == 1");

    q.now_ms = 5000; q.frame_index = 2; r = {};
    ok = SampleCoordinateIn(ctx2, q, r);
    CHECK(!ok && r.table_skipped_plain, "B2 same disagreement, only a stale record -> legacy plain-first");

    SampleContext ctx3;
    CHECK(StoreHitRecordIn(ctx3, d2, 1000), "B3 store@1000ms");
    Put(mem, root + 0x210, tfRootOk, 48);
    q.now_ms = 1000; q.frame_index = 1; r = {};
    ok = SampleCoordinateIn(ctx3, q, r);
    CHECK(!ok && r.table_skipped_plain, "B3 consistent Mesh/Root plaintext -> v99 plain-first kept");
    CHECK(ctx3.GetStats().plain_mismatch == 0, "B3 plain_mismatch == 0");

    std::printf("%s\n", fails ? "SELFTEST FAILED" : "SELFTEST PASS");
    return fails ? 1 : 0;
}
