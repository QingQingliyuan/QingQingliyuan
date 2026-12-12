# QingQingliyuan v17 (2026-12-13) — 候选验证收紧 + 方法内 madd 计数 + 代码段兜底

## 根因（v16 结论，本轮落地）
12 个桥候选全是假候选：ctx 里出现 0x200000001E / 0x7500000065 / 未对齐的 0x754D07D35E；
每个候选方法体只有 0x08~0x150 字节，`find_binary_search_end` 在方法体内找不到
MADD/SMADDL → `found hash_func all madd failed`；Unicorn 与参数两段根本没执行。
日志里的 `madd=890` 是 256KB+1280KB 分析窗口的全局计数，不是方法内计数。

## 改了什么

### P0 候选验证（BridgeLocator.cpp）
- `self == pointer`（Untag 后比较）才接受 —— 桥对象自引用特征；
- `ctx` 必须 8 字节对齐，且 `ctx-8` 起 0x200 字节可读；
- `entry` 必须落在 `/proc/<pid>/maps` 的可执行区间；
- `[entry, entry+0x800)` 内至少一条 MADD/SMADDL（`(insn & 0x7FE08000) == 0x1B000000 / 0x1B200000`）；
- 每个被拒候选打印 `[bridge] reject slot=… reason=self|align|read|exec|no-madd`；
- `[scan]` 行追加 `reject=N[self=.. align=.. read=.. exec=.. madd=..]` 分布。

### P1 方法内 madd 计数（FindDec.h / FindDec.cpp / coord_decrypt.cpp）
- `analyzed_madd_count()` 上界改成 `entry->end_i()`；
- 失败行变成 `find_dec entry=… end=… size=0x… insns=… madd=…`，
  `madd=0 size=0x14` 一眼看出是方法太小。

### P2 代码段兜底（BridgeLocator.cpp: ScanCodeFallback）
- 桥形状候选全被拒时，扫可执行段找 SMADDL + 紧随其后的 STP/STR [sp]；
- 从命中点回溯函数头（`stp x?,x?,[sp,#-imm]!` / `sub sp,sp,#imm`，且头前一条必须是边界、中间不许跨 ret）；
- 用 `ctx-8` 指针表反查 `*(p+0xA0) == head`；
- 结果仍交给 `find_dec` 裁判，不看分数。

### P3 参数段（coord_decrypt.cpp）
- `kKeyOffsetCandidates` 改成按 component 实际内容动态生成（8 字节对齐、值是指针、
  目标可读，指针表槽位优先），旧的 0x210 系列只做兜底；
- `PrepareParameters` 失败打印 `stage=environment|execute|resolve` + 返回码 +
  第一个失败 param 的 name/size/disp/chain；
- `ResolveMemoryParam` 失败打印断在第几级（`root-not-pointer` / `hop-read` /
  `hop-not-pointer` / `leaf-read` / `size` / `chain-end`）+ 地址 + 根指针。

### 只读约束
- `emu/` 下 `process_vm_writev` / `pwrite64` / `driver->write` / `PTRACE_POKE` 全部为 0；
- 删掉了 `ExecuteDec.cpp` 里从未被注册的死代码 `handle_ioctl` / `hook_intr`
  （Unicorn 侧 ioctl 处理，未挂 `UC_HOOK_INTR`），ELF 里已无 `ioctl(` / `__NR_ioctl`；
- UDP 解密默认关不变。

## 产物
- `QingQingliyuan-v17-20261213-arm64-v8a-release` — 12742416 字节
- `QingQingliyuan-v17-20261213-arm64-v8a-release.sh` — 2,560 字节（通用 ELF 执行器）

SHA256:
- ELF: `250D354A8BBCD5213FBB082C4CF29097D446A1198361CA51AD4787F01A273D34`
- .sh: `EA5961A8D3671414279F7B42A10C57AAE77FA495338DB9C690A4712DCE0039DE`

## 验收（真机）
1. 日志出现 `[bridge] accepted slot=…` 且 `init OK: … ringOff != 0`；
2. 面板 `坐标成功 > 0`、`Probe 成功`；
3. 换一局重新探测仍能通过；
4. 无 `process_vm_writev` / 内核 ioctl。