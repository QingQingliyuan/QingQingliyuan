# QingQingliyuan v29（2026-12-19）— 覆盖层渲染线程残留阻塞与扫描争用修复

## 一、背景与修复清单

接续最新交接包（`E:\dsh\_re\dfm_new_20261219\neutral_context_build\HANDOFF.md` 及 `NOTES_v28.md` 未纳入项），本轮修复 4 个明确的流畅度/阻塞 bug，并补充新版样本 `.text2` 静态证据与 UDP 解码自检向量：

1. **相机 POV 扫描渲染线程高 ioctl 阻塞（`jni/src/Android_draw/dfm_esp_runtime.cpp`）**
   - 原实现：`ReadPovAt` 读取 32 字节连续数据需要 3 次独立 `driver->read`；`ScanCameraPov` 每帧扫描 128 个偏移，导致渲染线程每帧高达 **384 次**内核驱动读。
   - 修复：新增 `ParsePovFromBuffer`，`ReadPovAt` 合并为 1 次 32 字节读；`ScanCameraPov` 改为 1 次最多 1056 字节批量读后在本地内存扫描，将扫描期渲染线程驱动读从 **384 次/帧降至 1 次/帧**。

2. **`game_world()` 每秒在渲染线程同步 `ValidateWorld`（`jni/src/Android_draw/game_runtime.cpp`）**
   - 原实现：每 1000 ms 在渲染线程直接调用 `ValidateWorld`（含多次驱动读），驱动抖动时会周期性卡帧。
   - 修复：引入 `std::atomic<bool> g_worldValidating`，到期后提交 detached 后台线程校验；通过 `compare_exchange_strong` 防止旧校验覆盖新发布的 `g_worldDirect`，渲染线程始终 O(1) 非阻塞返回。

3. **`init_game()` 并发拉起 `world-scan` 与 `objects-scan` 争用驱动/CPU（`jni/src/Android_draw/game_runtime.cpp`）**
   - 原实现：`g_objectsScanRunning` 为 true 时落入 `else if` 分支，立刻并行启动 `StartWorldScan`，与正在运行的 `StartObjectsScan` 争用驱动和 CPU。
   - 修复：`else if` 增加 `!g_objectsScanRunning.load()` 门禁，避免两者同时抢占驱动。

4. **`FindGWorldSlots` 逐页 4 KB 紧循环无节流、无提前终止（`jni/src/Android_draw/world_locator.h` / `world_locator.cpp`）**
   - 原实现：约 25,962 页逐页 4 KB 读、无分块、无让出、外部已定位 World 时仍跑完。
   - 修复：新增可选 `const std::atomic<uintptr_t> *abortWhenNonZero = nullptr` 参数（`StartWorldScan` 传入 `&g_worldDirect`）；连续页按 64 KB（16 页）批量读，失败回退单页读；每 64 页 `sleep_for(1ms)` 让出 CPU；`g_worldDirect` 非零时立即终止。

## 二、改前备份与回滚

- `jni/src/Android_draw/dfm_esp_runtime.cpp.bak-v29-20261219`
- `jni/src/Android_draw/game_runtime.cpp.bak-v29-20261219`
- `jni/src/Android_draw/world_locator.h.bak-v29-20261219`
- `jni/src/Android_draw/world_locator.cpp.bak-v29-20261219`

## 三、新版样本（`NEW_SAMPLE`）新增静态证据（只读，未改算法偏移）

- `.text2` 解密体（`0x22b3000..0x235b000`）关键入口：`0x22b53c4`（`Decrypt hook registration failed`）、`0x22b59f4`（`Decrypt MRS hook registration failed`）、`0x22bdd44`（`pacga`）、`0x2356a74..0x2356ab8`（通过 `[0x2451010]` 混淆分发表调用 Unicorn `uc_mem_map(0x10003000, 0x4000, 7)`）。
- 全二进制唯一 `process_vm_readv@plt` 调用点：`0x14373b0`。
- `0x2356180`/`0x2356a58`（`0x8c61`）与 `0x15c5830`/`0x15c5d78`（`0x2ca4`）经反汇编核实为 64 位控制流平坦化状态常量，非 UDP 校验/魔数；未在无真机/授权证据前改动现有格式还原算法，UDP 仍默认关闭且不走内核 ioctl。
- 现有 UDP 解码自检向量（`E:\dsh\_re\dfm_new_20261219\selftest_udp_vectors.py`）：3/3 PASS。

## 四、验证边界

- 以上为 NDK 交叉编译、静态核验与主机端自检向量验证，**尚未在真机/目标进程上进行实测帧率采样**。
