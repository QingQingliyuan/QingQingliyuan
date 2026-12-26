# QingQingliyuan v40（2026-12-27）— 断点解密（0xc220f8 SIGTRAP 回调）静态研究笔记

## 一、数据来源与样本指纹

- **目标样本**：`libJiaoYe.so`（`E:\dsh\_work\df_decrypt_20261226\elf_analysis\libJiaoYe.so`）
  - 大小：`22,130,496 B`（ELF64 AArch64）
  - SHA-256：`944074a4ea023efd2aa66fc72fcf2e49e499bdb8aff3ab2a016934838672ef22`（简写 `944074a4…72ef22`）
  - 约定：本笔记中所有函数、数据与 `.rodata` 地址均为该 so 的链接偏移。
- **输入资料**：
  - `E:\dsh\_work\df_decrypt_20261226\elf_analysis\antigravity_report4.md`（`0xc220f8` 静态数据流报告，简称 report4）
  - `E:\dsh\_work\df_decrypt_20261226\elf_analysis\antigravity_report5.md`（`kernel_utf8.h` 硬件断点 ABI 与 `0xc220f8` 对照报告，简称 report5）
  - `E:\dsh\_work\df_decrypt_20261226\elf_analysis\twtloader\kernel_utf8.h`（1601 行，原文 `kernel.h`）
  - 风格参照：`E:\dsh\_work\df_decrypt_20261226\repo_qing\NOTES_v31.md`

## 二、`0xc220f8` 数据流要点

函数边界 `0xc220f8..0xc233fc`（含正常返回 `0xc23170`、尾调转发 `0xc22344` 与 `__stack_chk_fail` `0xc233b8`），全局状态基址 `STATE = 0x13969d8`（`.data`，总大小 `0x80158` B）。

### 1. `STATE = 0x13969d8` 关键偏移

| 偏移 | 链接地址 | 类型 / 初值 | 静态用途 |
|---|---|---|---|
| `+0x28` | `0x1396a00` | `atomic<uint64_t>` | `target_pc`（目标断点 PC，由 `0xc1bde0` 写入） |
| `+0x32` | `0x1396a0a` | `atomic<uint8_t>` | 模式 / 旁路标志；非零时转调替代回调 `0xc3dd2c(uctx)` |
| `+0x34` | `0x1396a0c` | `atomic<uint32_t>` | 在途回调计数（入口 `0xc05624` +1，退出 `0xc2acb8` -1） |
| `+0x38` | `0x1396a10` | `atomic<uint64_t>` | 丢弃计数（任一采集/校验失败时累加） |
| `+0x68` | `0x1396a40` | `struct sigaction` | 原 `SIGTRAP` 处理函数备份（`oldact`） |
| `+0x90` | `0x1396a68` | 哈希表头 | 传入 `0xc2b740 -> 0xc2c2fc` 的表状态基址 |
| `+0xb0` | `0x1396a88` | 表维护字段 | 位于 `(STATE+0x90)+0x20`，于 `0xc2e728` 读取/维护 |
| `+0xb8` | `0x1396a90` | `atomic<uint64_t>` | 总命中计数（入口 `0x9b6c90` relaxed +1） |
| `+0xc0` | `0x1396a98` | `atomic<uint64_t>` | `stored` 新增条目计数（`0xc2e6f8` 对 `(STATE+0x90)+0x30` 原子 +1） |
| `+0xc8` | `0x1396aa0` | 槽位数组基址 | 8192 槽 × `0x40` B = `0x80000` B（覆盖 `0x1396aa0..0x1416aa0`） |
| `+0x800e4` | `0x1416abc` | `uint16_t`（初值 `0x28`） | `off_a`：栈切片内对象指针 `raw_ptr` 偏移（默认 40） |
| `+0x800e6` | `0x1416abe` | `uint16_t`（初值 `0x30`） | `off_b`：栈切片内 `vec3_a` 偏移（默认 48） |
| `+0x80110` | `0x1416ae8` | `int32_t` | `pid`：传给 `0xc2b244`（`syscall(270 = SYS_process_vm_readv)`） |
| `+0x80128` | `0x1416b00` | 待核实 | `antigravity_report4.md` 未展开该偏移，暂不预设语义 |
| `+0x80130` | `0x1416b08` | 待核实 | `antigravity_report4.md` 未展开该偏移，暂不预设语义 |

### 2. 入口校验与 `ucontext_t` 读取/改写

入口遵循 `sa_sigaction(int sig [w0], siginfo_t *info [x1], void *uctx [x2])`，依次执行 5 项校验；任一不满足即经 `0xc222f0` 尾调 `0xc2aa54`（恢复 `STATE+0x68` 并 `getpid`/`gettid(178)`/`tgkill(131)` 转发原信号）：

1. `sig == 5`（`SIGTRAP`）
2. `info != NULL`
3. `uctx != NULL`
4. `info->si_code`（`info + 0x08`）`== 1`（`TRAP_BRKPT`）
5. `uctx->uc_mcontext.pc`（`uctx + 0x1b8`）`== atomic_load_acquire(STATE + 0x28)`

关键 `ucontext_t` 偏移（Linux AArch64 ABI）：

- `uctx + 0x1b8`（`uc_mcontext.pc`）：读出比对 `STATE+0x28`；所有命中退出路径覆写为 `regs[30]`（模拟 `RET`）。
- `uctx + 0x1a8`（`uc_mcontext.regs[30]` / LR）：校验 `>= 0x10000`，并作为退出时的目标 `pc`。
- `uctx + 0x1b0`（`uc_mcontext.sp`）：用于推导被中断函数的旧栈帧基址。
- `uctx + 0x1d0`（`uc_mcontext.__reserved`，4096 B）：交由 `0xc2ad0c` 遍历 `_aarch64_ctx` 链表定位 `fpsimd_context`，再从 `fp + 0x10`（`vregs[0]` / `Q0`）读取低 12 字节。

### 3. 栈帧采集、掩码、结果字段与哈希槽

- **栈帧基址**：`stack_src = (sp_val - 0x500) & 0xffffffffffffffc0ULL`（回退 `0x500` B，与序言栈帧 `0x60 + 0x4a0` 一致，64 字节向下对齐），要求 `stack_src >= 0x10000` 且 `lr >= 0x10000`。
- **切片长度与读取**：`off_a = 0x28`、`off_b = 0x30`，`read_len = max(off_a + 8, off_b + 12)`（初值下为 `60` B），上限 `0x40` B；经 `0xc2b244`（`SYS_process_vm_readv`）拷入 `sp + 0x48`。
- **指针规范化与校验掩码**：`raw_ptr` 取自 `stack_buf + off_a`（8 B），经 `0xc1de90` 执行 `ptr = raw_ptr & 0x00ffffffffffffffULL`（清零高 8 位 TBI 标签），随后校验 `0x10000 <= ptr < 0x0001000000000000ULL` 并调用 `0xc2b598(ptr)`（含 `clock_gettime` 与 `0xc2bae4`）。
- **三组载荷字段**（无浮点/加解密逆运算指令，属尾声 `RET` 处直接捕获明文结果）：
  - `vec3_a`（12 B）：`stack_buf + off_b`（默认 `stack_src + 0x30`）。
  - `vec3_b`（12 B）：`fpsimd_context + 0x10`（`Q0` 低 12 B）。
  - `u32_tag`（4 B）：再次调用 `0xc2b244(ptr, &u32_tag, 4)` 读取 `*ptr` 首 4 字节。
- **哈希槽公式**（`0xc2c1d4`，写入入口 `0xc2b740 -> 0xc2c2fc`）：
  ```text
  k   = ptr & 0x00ffffffffffffffULL
  h   = (k ^ (k >> 17)) * 0x9e3779b97f4a7c15ULL
  idx = (h ^ (h >> 32)) & 0x1fffULL
  ```
  - 开放寻址步进 `(idx + step) & 0x1fff`，槽地址 `0x1396aa0 + idx * 0x40`（`+0x00` 并发控制字、`+0x08` 版本/序列号、`+0x10` 规范化 `ptr`、`+0x18` 时间戳 `ts`、`+0x20..0x3f` 存 `u32_tag`/`vec3_a`/`vec3_b`）。
  - 新增条目时于 `0xc2e6f8` 原子累加 `STATE + 0xc0`（`0x1396a98`，即 UI 中的 `stored`）。

### 4. `target_pc` 特征扫描与安装/还原链路

安装函数 `0xc18a54(module_base)` 不硬编码目标偏移，而是动态扫描并完成断点挂接：

- `0xc1e454()`：OLLVM 解码后返回扫描窗口 `0x8000`（32,768 B）。
- `0xc1f670(...)`：搜索 `.rodata` 中的两段 AArch64 指令特征，合成 `target_pc = module_base + matched_offset`（落在尾声 `ldp x29, x30, [sp], #0x60` 之后的 `RET`）：
  - 序言特征 `0x490f1a` / `0x490f50`：`stp x29, x30, [sp, #-0x60]!` / `sub x9, sp, #0x4a0` / `stp x28, x27, [sp, #0x10]` / `mov x29, sp`（`0x490f50` 含后续 `stp x26, x25`、`stp x24, x23`）。
  - 尾声特征 `0x490f2c`：`ldr q0, [sp, #0xd0]` / `mov sp, x29` / 连续恢复 `x19..x30` 至 `ldp x29, x30, [sp], #0x60`。
- `0xc2104c(ptr)`：校验目标状态字是否匹配 `0x00000000`。
- `0xc217d0(target_pc, &orig_insn)`：读取原指令。
- `0xc233fc(...)`：探测/初始化 `SYS_process_vm_readv` 通道与 `mprotect`。
- `0xc1bde0`：经 `0x9ed068` 执行 `atomic_store(STATE + 0x28 [0x1396a00], target_pc, release)`。
- `0xc23b34(...)`：写入断点指令（卸载路径 `0xc249b0` 亦调用它还原指令）并刷新 icache（`0x1203508` / `0x1203e20`）。
- `0xc1c2c0`：安装 `sigaction(5, {sa_sigaction = 0xc220f8}, STATE + 0x68)`。

## 三、TwT 硬件断点 ABI 字段对照

依据 `kernel_utf8.h`（`#pragma pack(1)`，L333..L392）：
- `bp_user_pt_regs` 总长 **`0x320`**（800 B）。
- `bp_hit_item` 头部含 `task_id`（`+0x000`）、`hit_addr`（`+0x008`）、`hit_time`（`+0x010`）共 **`0x18`** B，其后嵌 `regs_info`（`bp_user_pt_regs`），总长 **`0x338`**（824 B）。

### 1. `ucontext_t` → `bp_user_pt_regs` / `bp_hit_item` 偏移对照

| report4 `ucontext_t` 字段 | `bp_user_pt_regs` 偏移（L334-343） | `bp_hit_item` 路径及偏移（`+0x18` 起） | 备注 / `c_driver` getter |
|---|---|---|---|
| `uctx + 0x1b8`（`pc`） | `pc`：`+0x100` | `regs_info.pc`：`+0x118`（另 `hit_addr` `+0x008`） | `get_pc` (L1375) |
| `uctx + 0x1a8`（`regs[30]` / LR） | `regs[30]`：`+0x0f0` | `regs_info.regs[30]`：`+0x108` | `get_xregs(hit, 30)` (L1348) |
| `uctx + 0x1b0`（`sp`） | `sp`：`+0x0f8` | `regs_info.sp`：`+0x110` | 无独立 getter，直接读字段 |
| `uctx + 0x1d0` → `fpsimd + 0x10`（`Q0` 低 12 B） | `vregs[0]`：`+0x120`（低 12 B 为 `+0x120..+0x12b`） | `regs_info.vregs[0]`：`+0x138`（低 12 B 为 `+0x138..+0x143`） | 仅提供 4 B float / 8 B double getter，12 B 需直接读 `vregs[0]` |
| `info + 0x08`（`si_code == 1`） | 无对应字段 | 无对应字段（按 `handle` 关联安装时 `bp_type`） | — |

### 2. `BP_*` ioctl 编号表（`TWT_MARK = 'T'`）

| 命令宏 | 定义 / 编号 | 行号 | 注释说明 |
|---|---|---|---|
| `BP_INIT_CMD` | `_IO('T', 19)` | L284 | 初始化断点子系统（重复调用返回 `-EALREADY`） |
| `BP_GET_NUM_BRPS` | `_IO('T', 20)` | L288 | 查询 CPU 硬件执行断点寄存器数（`DBGBCR`） |
| `BP_GET_NUM_WRPS` | `_IO('T', 21)` | L290 | 查询 CPU 硬件观察点寄存器数（`DBGWCR`） |
| `BP_INST` | `_IOWR('T', 22, char *)` | L292 | 安装断点/观察点，传入 `bp_inst_args`，`args.addr` 回写 `handle` |
| `BP_UNINST` | `_IOW('T', 23, char *)` | L294 | 卸载断点/观察点，传入 `handle` |
| `BP_SUSPEND` | `_IOW('T', 24, char *)` | L296 | 暂停断点（不卸载但停止触发） |
| `BP_RESUME` | `_IOW('T', 25, char *)` | L298 | 恢复已暂停的断点 |
| `BP_GET_HIT_COUNT` | `_IOWR('T', 26, char *)` | L300 | 返回总命中次数与 ring buffer 可读记录数 |
| `BP_MODIFY` | `_IOW('T', 27, char *)` | L302 | 修改命中时的静态寄存器覆写规则 |
| `BP_GET_HIT_ITEMS` | `_IOWR('T', 28, char *)` | L304 | 批量读取 `bp_hit_item` 快照数组 |
| `BP_CHECK_INITED` | `_IO('T', 30)` | L286 | 检查是否已初始化（已初始化返回 0，否则 `-EAGAIN`） |

> 注：L292-304 的 `_IOW`/`_IOWR` 第三参数均写为 `char *`，与实际结构体或 `uint64_t handle` 尺寸不同，依赖内核侧分发方式。

### 3. `bp_inst_args` 字段与关联宏（L306-330, L372-382）

| 字段 | 类型 | 注释与关联宏 |
|---|---|---|
| `pid` | `int32_t` | 目标进程 pid |
| `addr` | `uint64_t` | `[输入]` 断点地址 / `[输出]` 安装成功后回写 `handle` |
| `bp_len` | `uint32_t` | `HW_BREAKPOINT_LEN_1..8`；执行断点固定为 `4` |
| `bp_type` | `uint32_t` | `HW_BREAKPOINT_EMPTY (0)` / `R (1)` / `W (2)` / `RW (3)` / `X (4)` |
| `reg_modify_mask` | `uint64_t` | `REG_MODIFY_X(N)` (`1ULL<<N`)、`SP` (`<<31`)、`PC` (`<<32`)、`PSTATE` (`<<33`) |
| `fp_reg_modify_mask` | `uint64_t` | NEON 覆写掩码（bit N = `vN`） |
| `regs_to_set_ptr` | `uint64_t` | 指向 `bp_user_pt_regs` 的预设覆写值指针 |
| `flags` | `uint32_t` | `BP_FLAG_RECORD (0x1)`：启用命中记录写入 ring buffer |

### 4. `READ_MEM` 的 48-bit 掩码差异

- `0xc2b244`（report4）：底层为 `syscall(270 = SYS_process_vm_readv)`，从 `STATE + 0x80110` 取 `pid`；对象指针 `0xc1de90` 使用 **56-bit 掩码 `0x00ffffffffffffff`**（仅清零最高字节），再于上层额外校验 `< 0x0001000000000000ULL`。
- `READ_MEM` (`_IOW('T', 4, _request)`) / `READ_MEM_V2` (`_IOW('T', 11, _request)`)（`kernel_utf8.h` L69/L71/L526-532/L685/L714）：`_request{pid, addr, buffer, size}`（不在 `#pragma pack(1)` 内）；`c_driver::read`/`read_v2` 在调用 `ioctl` 前固定执行 **`addr &= 0xFFFFFFFFFFFF`**（截断高 16 位，保留低 48 位），内核侧如何处理 TBI 高字节未在头文件中注明。

## 四、待确定项（摘自 report5 第 4 节核心 7 条）

1. **hit 后 `pc` 推进语义**：头文件仅提及「注册硬件断点 step handler」（L1151），未说明命中执行断点且未设置 `REG_MODIFY_PC` 时，内核是否自动单步原 `RET` 再恢复断点，或采取其它推进策略。
2. **静态覆写限制与快照时序**：`BP_INST`/`BP_MODIFY` 仅接受预设常量快照 `regs_to_set_ptr`，不支持「按当次命中动态取值（如 `pc = lr`）」；也未说明同时启用 `BP_FLAG_RECORD` 与 `reg_modify_mask` 时，`regs_info` 记录的是覆写前还是覆写后的值。
3. **ring buffer 容量与消费语义**：未注明 ring buffer 最大容量、`BP_GET_HIT_ITEMS` 读取后是否出队/清零 `hit_item_arr_count`，以及 `max_bytes` 不足时返回最旧还是最新记录。
4. **命中时是否停线程（同步/异步模型）**：未说明断点命中后目标线程是否挂起等待用户态处理，还是记录后立即继续执行；若为异步，用户态事后用 `READ_MEM` 读 `stack_src` 可能遇到栈帧已被覆写或退栈。
5. **`pid` 覆盖范围与动态线程**：顶部注释称「进程级断点」，但 `bp_inst_args` 仅传 `pid`，未说明是否自动附加到所有已有线程，以及后续新建线程是否自动继承硬件断点。
6. **`hit_addr` 与 `regs_info.pc` 差异及 `hit_time` 时钟源**：未说明执行断点/观察点下两字段的精确区分；`hit_time` 仅标注纳秒时间戳，未明确是 `ktime_get_ns`（`CLOCK_MONOTONIC`）还是其它时钟源。
7. **`READ_MEM` v1/v2 差异与句柄回收规则**：未注明 `READ_MEM` 与 `READ_MEM_V2` 在跨页/非对齐/部分读/错误码上的差异，也未说明进程退出或驱动 `fd` 关闭时已安装硬件断点是否自动释放。

## 五、v40 接线（2026-12-27 续作，decrypt_method=4）

初版 v40（PR #1）只加了本笔记和 `DecodeStackHit()` helper，**未接线**。本分支补齐真正接线：

- **UI 入口**：解密页 → 「解密方式」下拉 → 「断点解密」（`kMethods` 第 5 项，`decrypt_method == 4`）。`draw_runtime.cpp` 的 Combo 回调设 `config.breakpoint_decrypt = (decrypt_method == 4)`，不是自动开启；默认仍是「解密关」，需要在解密页手动选。
- **config**：`Config::breakpoint_decrypt`（`BIND_BOOL`）随 ini 持久化；加载时 `decrypt_method == 4` → true。UI 卡片显示状态/断点地址/命中/入库/丢弃/最近错误。
- **main.cpp**：每帧 `QingQingliyuanBreakpointDecrypt::Tick(pid, libUE4)`；`Tick` 只在 `config.breakpoint_decrypt` 为真时工作：
  1. `driver->twt_bp_init()`（`BP_INIT_CMD` = ioctl 19）；
  2. 读 libUE4 ELF program header，在 `PF_X` 的 `PT_LOAD` 中找 `kTargetFunction`（原 so `.rodata` 0x490f1a 的 54 字节特征）；`target_pc = 匹配地址 + 0x32`（`ret` 指令地址）；
  3. `driver->twt_bp_inst(pid, target_pc, LEN_4, HW_BREAKPOINT_X, BP_FLAG_RECORD)`；
  4. 轮询 `twt_bp_get_hit_count` / `twt_bp_get_hit_items`；每条 hit 用 `regs_info.sp` 算 `stack_src`、读 0x40B、取 `vregs[0]` 低 12B，`DecodeStackHit` 后读 `ptr` 前 4B 作 tag，写入 8192 槽哈希表。
- **坐标消费**：`dfm_player_esp.cpp` 的 `ReadPlayerTransform` 在 `config.breakpoint_decrypt` 时依次按 root / actor / mesh 查 `TryReadCoordinate`，命中即作为位置坐标（与外部模拟相同的「仅位置」路径），`Source::Breakpoint`，统计 `coordBp`。
- **driver.h/cpp**：新增 TwT BP ABI 结构（`twt_bp_user_pt_regs` 0x320 / `twt_bp_hit_item` 0x338 / `twt_bp_inst_args` 0x30）与 `twt_bp_init / twt_bp_inst / twt_bp_uninst / twt_bp_get_hit_count / twt_bp_get_hit_items` 封装，走现有 `twt_fd` + `twt_ioctl_locked`。

**仍未在真机验证**；上面「待确定项」仍是运行时风险，尤其是 ring buffer 读取后是否消费、命中后 `pc` 是否自动推进 `RET`，以及原 `ptr` 键与本仓库 RootComponent/actor 指针是否同值。
