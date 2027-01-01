// v99 host selftest: breakpoint table must not override a plaintext Mesh/Root transform.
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
int main() {
    using namespace QingQingliyuanBreakpointDecrypt;
    const uint64_t actor = 0x100000ULL, root = 0x200000ULL, mesh = 0x300000ULL;
    const float tablePos[3] = {10000.0f, -20000.0f, 50.0f};
    const float meshPos[3] = {12000.0f, -18000.0f, 60.0f};
    // table record under root+0x238 (transform handler key)
    HitDecoded d{}; d.valid = true; d.ptr = root + 0x238; d.tag = 1;
    std::memcpy(d.vec3_a, tablePos, 12); std::memcpy(d.vec3_b, tablePos, 12);
    SampleContext ctx; if (!StoreHitRecordIn(ctx, d, 1)) { std::puts("FAIL store"); return 1; }
    // mesh transform at mesh+0x210: handler idx (uint16 at +0x28) plaintext 0xFFFF, translation at +0x10
    Mem mem; const uint32_t plain = 0x0000FFFFu; const uint32_t enc = 0x00000005u;
    uint8_t tf[48] = {}; const float quat[4] = {0,0,0,1}; const float scale[3] = {1,1,1};
    std::memcpy(tf + 0x00, quat, 16); std::memcpy(tf + 0x10, meshPos, 12); std::memcpy(tf + 0x1C, scale, 12);
    std::memcpy(tf + 0x28, &plain, 4); Put(mem, mesh + 0x210, tf, 48);
    SampleRequest req{}; req.actor = actor; req.root = root; req.mesh = mesh;
    req.now_ms = 10; req.read_mem = ReadMem; req.read_ctx = &mem; req.allow_plain_fallback = false;
    SampleResult r{};
    int fails = 0;
    req.prefer_plain_source = false; r = {};
    bool ok = SampleCoordinateIn(ctx, req, r);
    std::printf("case1 legacy table-first: ok=%d src=%d xyz=(%.1f,%.1f,%.1f)\n", ok, (int)r.source, r.x, r.y, r.z);
    if (!ok || r.x != tablePos[0]) { std::puts("FAIL case1"); ++fails; }
    req.prefer_plain_source = true; r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    std::printf("case2 plain mesh + table record: ok=%d skipped=%d fromTable=%d\n", ok, r.table_skipped_plain, r.from_breakpoint_table);
    if (ok || !r.table_skipped_plain) { std::puts("FAIL case2"); ++fails; }
    std::memcpy(tf + 0x28, &enc, 4); Put(mem, mesh + 0x210, tf, 48); r = {};
    ok = SampleCoordinateIn(ctx, req, r);
    std::printf("case3 encrypted mesh + table record: ok=%d fromTable=%d xyz=(%.1f,%.1f,%.1f)\n", ok, r.from_breakpoint_table, r.x, r.y, r.z);
    if (!ok || !r.from_breakpoint_table || r.x != tablePos[0]) { std::puts("FAIL case3"); ++fails; }
    std::printf("%s\n", fails ? "SELFTEST FAILED" : "SELFTEST PASS");
    return fails ? 1 : 0;
}