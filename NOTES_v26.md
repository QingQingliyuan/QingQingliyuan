# QingQingliyuan v26 (2026-12-13) — 删除 A/B 坐标候选 + 驱动门禁 + UDP 零阻塞读

## 一、删除 A(+0x168) / B(+0x220) 坐标候选整条链路

上一版仍在每个 actor 每帧读 `+0x168`（RelativeLocation）与 `+0x220`，
但真机日志每帧都是 `[A0 B0 M0 R24]`：这两个字段在远端 actor 上恒为 0，
纯粹是每个实体每帧多两次 `process_vm_readv`。v26 直接整条删除，不是禁用。

| 位置 | 改动 |
|---|---|
| `include/Android_draw/coordinate_diagnostics.h` | `Mode` 只剩 `Automatic=0 / Original=1 / Mesh=2`；`Source` 删 `CandidateA/B`；`Diagnostics` 删 `candidateA/candidateB` |
| `include/decrypt/babao_coordinate_decoder.h` | 删 `CoordinateA` / `EntitySnapshot` / `SourceType` / `Failure` / `Result` / `Decode()` / `FailureName()`；保留 `Vector3` / `ClearPointerTag` / `IsValidComponent` / `IsValidCoordinate` |
| `src/decrypt/babao_coordinate_decoder.cpp` | 只留 3 个保留函数的实现（-90 行） |
| `include/decrypt/coordinate_selection.h` | `SelectionInput` 删 `snapshot` 字段 |
| `src/decrypt/coordinate_selection.cpp` | 重写：`Automatic` = RepMovement → Root → Mesh；`Original` = Root → Mesh；`Mesh` = 仅 Mesh |
| `src/Android_draw/dfm_player_esp.cpp` | `PickDecryptedCandidate` 去掉 `snapshot` 形参和 A/B 两段 `addCandidate`；删 A/B 两次 `driver->read`、`candidateAValid/BValid`、`coordAbMismatch` 统计块；suspect 判定只留 `!rootPointerValid` |
| `include/Android_draw/dfm_player_esp.h` | `Stats` 删 `coordA/coordB/coordAbMismatch/coordAbMaxCm` |
| `src/Android_draw/draw_runtime.cpp` | clamp `0..4` → `0..2`；界面与叠加层删 `A %d B %d` 与 `A/B 偏差` |
| `src/main.cpp` | 心跳格式串 `[A%d B%d M%d R%d U%d E%d]` → `[M%d R%d U%d E%d]` |
| `include/Android_draw/config.h` | `coordinate_mode` 合法范围 `0..2`，越界归 0 |

净效果：每帧每实体少 2 次内核读，坐标候选从 5 个降到 3 个，`PickDecryptedCandidate`
的打分循环少 40% 迭代。这是本轮「卡」的直接来源之一。

## 二、驱动门禁（用户新要求）

启动即判定，失败打印提示并以非 0 退出，不再静默回落到 `proc-mem`。

**ELF 侧（`src/main.cpp`）**：`driver = new paradise_driver()` 之后立刻判定：

```cpp
const char *const skipGate = std::getenv("QQLY_SKIP_DRIVER_GATE");
const bool gateSkipped = skipGate != nullptr && std::strcmp(skipGate, "1") == 0;
const bool driverPresent = gateSkipped ||
    (driver != nullptr && driver->is_any_kernel_driver_present());
if (!driverPresent) {
    QQLY_LOGE("driver gate FAIL: 没检测到已刷入的内核驱动 ...");
    std::fprintf(stderr, "\n[QingQingliyuan] 没刷入驱动，退出。\n ...");
    delete driver; driver = nullptr;
    return 2;
}
```

**判定实现（`src/driver/driver.cpp::is_any_kernel_driver_present`）**，三级只读探测：

1. `/proc/self/fd` 里 `readlink` 出 `anon_inode:*dfm*`（dfm61.ko）或
   `anon_inode:TwT_driver`（TwT）→ 通过，且 `fd` 直接可用；
2. `/sys/module/dfm`、`/sys/module/twt`、`/sys/module/TwT_driver` 存在 → 模块已加载，通过；
3. `/proc/modules` 首列匹配 `dfm` / `twt` / `TwT_driver` → 通过。

**全程不发 `syscall(142, ...)`**，不会触发游戏自保护重启。第 2/3 级命中时
`is_kernel_driver_connected()` 仍为 false，日志会打 `dfm=module-only`，
表示「驱动已刷入但本进程还没拿到 fd」，此时走 `proc-mem` 读。

**`.sh` 侧（`build.ps1` 生成）**：`exec` 之前先做同一套检查（`/proc/self/fd` →
`/sys/module/dfm` → `/proc/modules`），失败 `exit 3` 并提示
`QingQingliyuan.sh: 没刷入驱动，退出。`

调试跳过：`QQLY_SKIP_DRIVER_GATE=1 sh QingQingliyuan.sh`。

## 三、UDP 抓包不再阻塞渲染线程

`src/decrypt/udp_afpacket.cpp`：`SO_RCVTIMEO` 由 20000 µs 改 0（非阻塞），
`Read()` 改 `poll` 零超时 + `MSG_DONTWAIT`，单轮每 fd 最多 16 包。
上一版每次 `recv` 最多阻塞 20 ms × 多个 socket，是掉帧主因。

## 四、构建与产物

```powershell
.\build.ps1 -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"
```

`build.ps1` 现在每次构建都重新生成两个 `.sha256`（此前需手工补）。

- `QingQingliyuan` — 12,768,088 字节
- `QingQingliyuan.sh` — 3,676 字节（通用 ELF 执行器 + 驱动门禁）
- `QingQingliyuan.sha256` / `QingQingliyuan.sh.sha256`

## 五、只读审计

- 全工程 `process_vm_writev`：0 命中。
- `jni/src/emu/` 内 `uc_mem_write` 全部是 Unicorn 模拟器内部内存，不是目标进程。
- `pwrite64` 仅 `driver.cpp::raw_write`（通用写通道），解密链路无调用。
- UDP 不走内核 ioctl，默认关；`udp_afpacket` 只 `socket(AF_PACKET)/recv`。

## 六、未变

- 三种解密（内存直读 / UDP / 外部模拟）仍只读游戏内存。
- 坐标解密默认关（`decrypt_method=0`），用户在解密页手动选。
- `RepMovement(0x9C)->Location(0x18)` 仍是真人玩家的权威坐标来源，`EncHandler != 0xFFFF` 判密文。