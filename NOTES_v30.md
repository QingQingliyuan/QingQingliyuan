# QingQingliyuan v30（2026-12-19）— 5.3 样本自解密实证与核心 Bug 修复

## 一、大肥鱼粥 5.3 样本（`NEW_SAMPLE`）离线实证结论

样本路径：`C:\Users\a'd'mie\Downloads\大肥鱼粥5.3.sh`（38,063,056 B，SHA256 `60368126c0c0cd7f61e3c215fe5b448b1c685e7a75d7a4397f94ac0364dca9a2`）。

1. **ELF 元数据与 `.text2` 自解密重派生**
   - 格式：ELF64 little-endian ET_DYN (PIE) AArch64，stripped，NDK r27c (`12479018`)。
   - GNU Build-ID：`a70265eb62919f56448e918552f98b4a0873aa88`；Entry (`_start`) `0x13bc480`；`main` (GOT `[0x23c9250]`) `0x13bc580`。
   - `.text` `0x13bc480` (size `0xe9a030`)；`.rodata` `0x286000` (size `0xf5cb14`)；`.init_array` `0x23c8f38`（41 ctors）。
   - `.text2` `0x2257000` (size `0xa9000`)：原始熵 `7.9997`，原始 SHA256 `8d425c9b4dda25cdd223243654c3f07ff3bf8e2c1eda9ee70bef5000f757e841`。
   - 自解密入口 `0x16c0b1c`（SplitMix64 流解密循环 `0x16c1714..0x16c1780`，`mprotect` RW `@ 0x16c168c`、RX `@ 0x16c17d8`）。
   - Unicorn 离线执行 41 个构造器 + `0x16c0b1c` 后，`.text2` 全部 692,224 字节恢复明文，熵降至 `6.9724`，明文 SHA256 `4013ce2edb19f52ded2d648a0f3ffbbb5f275c64d211d1aef864cf640ee290de`。

2. **两种解密方案核验结果**
   - **UDP 解密**：5.3 的 `.text`、明文 `.text2`、`.rodata` 与构造后 `.bss` 中均未发现 4.9 式 `libapollo.so` 密钥链、`0x0B00` / `0x8C61` (35937) / `0x40A` / `0x40B` / AF_PACKET 业务解码逻辑；现存 `socket`/`sendto`/`recvfrom` 调用属于授权通讯与 libcurl MASQUE/CONNECT-UDP。本仓库保留已有 4.9 UDP 解码实现（默认关闭、零 ioctl），并修复下述管线致命 bug。
   - **外模拟坐标解密**：5.3 完整保留 Unicorn + Capstone + Triton (`AArch64Cpu`) 外模拟架构：
     - RTTI/vtable：`DecryptMemorySnapshot::Page @ 0x2302a50`、`DecryptFastPrefix @ 0x2302aa0`、`DecryptCpuContextDeleter @ 0x2302b90`、`CpuGameFrame @ 0x2302c30`。
     - `.text2` 核心锚点：`0x225982c`（`Decrypt MRS hook registration failed`）、`0x22599b0`（`Decrypt hook registration failed`）、`0x226181c`（`pacga` 捕获并调用内核预言机 `0x1c54d28`）、`0x22fa658..0x22fb894`（Unicorn `0x10003000` 映射与 `uc_emu_start @ 0x1c84e70`）、`0x22673d8`（`GameThread` TLS）、`0x2295f18`/`0x22962bc`（`com.tencent.tmgp.dfm`/`libUE4.so`）、`.text2` 内 5 处 `ioctl` (`0x2262d18, 0x2262e04, 0x2262e20, 0x22c9590, 0x22f5074`) 与唯一 `process_vm_readv` (`0x14132c4`)。

## 二、本轮修复的仓库 Bug 清单（v30）

1. **【P0】用户态 AF_PACKET 抓包数据全部被丢弃（`jni/src/decrypt/udp_afpacket.cpp` + `udp_pipeline.cpp`）**
   - 原 bug：`Pipeline::TickUserspace` 先 `read_buffer_.resize(32)` 填入 32 个全 0 元素，随后 `AfPacketCapture::Read` 未 `clear()` 直接 `push_back` 追加到索引 `32..`，导致 `ProcessBatch(got)` 只读取 `read_buffer_[0..got-1]` 全 0 空包，所有真实 UDP 包全部丢弃。
   - 修复：`AfPacketCapture::Read` 入口 `out.clear()`；`TickUserspace` 改为 `read_buffer_.clear(); read_buffer_.reserve(kUserspaceBatch);`；`ProcessBatch` 对 `got` 按 `read_buffer_.size()` 夹紧。

2. **【P0】关闭 UDP 开关时 AF_PACKET 套接字泄露不释放 & 换进程/换局旧会话密钥永不失效（`jni/include/decrypt/udp_pipeline.h` + `udp_pipeline.cpp`）**
   - 原 bug：`Pipeline::Running()` 仅返回 `running_`（内核模式），漏掉 `userspace_mode_`，导致关闭 `config.udp_decrypt` 时 `DrawPlayer` 永不调用 `Stop()`，原始套接字持续泄露；且换进程/换局后自动收割的 `ApolloChain` 会话密钥永不作废，导致后续包持续 `BadChecksum` 且永不重收割。
   - 修复：`Running()` 返回 `running_ || userspace_mode_`；新增 `InvalidateApolloKeyLocked()`，换进程或 `ApolloChain` 密钥连续 16 次 `BadChecksum` 时自动作废并重新采样收割（保留手动/环境变量密钥）。

3. **【P0】冷启动 `RecoverWorldViaObjects` 100% 死代码失效 & 后台校验线程进程切换竞态（`jni/include/Android_draw/dfm_esp_runtime.h` + `dfm_esp_runtime.cpp` + `game_runtime.cpp`）**
   - 原 bug：`init_game()` 在 `world == 0` 提前返回时全局 `game_pid/libUE4/GName` 全为 0，此时 `StartObjectsScan` 后台回退调用 `RecoverWorldViaObjects()` 读全局变量必然直接返回 `"world-recover 未就绪"`；同时 `game_world()` v29 后台校验线程未校验会话代数，进程切换后可能用旧 `pid/ue4` 触发重扫或误作废指针。
   - 修复：新增 `RecoverWorldViaObjects(pid, ue4, namePool, ...)` 显式重载，并通过 `FindWorldViaActorOuter` 的 `ctx` 将 `pid/namePool` 透传给 `IsPlayerLikeObject`（直接走 `read_process` + `NameByIndexForPool`）；在 `game_runtime.cpp` 引入 `g_gameSessionGen` 原子代数保护后台校验与扫描提交。

4. **【P0】Unicorn 外模拟 `PACGA` 寄存器枚举越界 & `uc_emu_start` 无超时死锁（`jni/src/emu/Assist/Dec/ExecuteDec.cpp`）**
   - 原 bug：Unicorn 中 `UC_ARM64_REG_X29(43)`/`X30(44)` 与 `X0..X28(241..269)` 不连续，原 `UC_ARM64_REG_X0 + rn/rm/rd` 对 `X29/X30` 和 `31(SP/XZR)` 读写错误寄存器；软件回退 `pauth_computepac` 未按 ARMv8.3-A `PACGA` 规范清零低 32 位；`convert_reg` 遗漏 `W0..W28/FP/LR/SP/XZR`；`execute_all_params` 第二次 `uc_emu_start(..., 0, 0)` 无超时上限且未清空静态 `params_hook`。
   - 修复：补全 `convert_reg`、`read_gp_reg`/`write_gp_reg`（`rm=31 -> SP`, `rn=31 -> XZR`, `rd=31` 丢弃）；软件回退掩码 `& 0xFFFFFFFF00000000ULL`；第二次 `uc_emu_start` 增加 10s 超时并统一清空 `params_hook = nullptr`。

5. **【P1】`ScanCameraPov` 批量读跨页无回退/游标空转一帧 & 「未知类名也画」开关失效（`jni/src/Android_draw/dfm_esp_runtime.cpp`）**
   - 修复：批量读失败时回退逐个 `ReadPovAt` 避免漏扫；回绕条件改为 `cursor + 0x20 > kEndLimit`；勾选 `config.class_filter_unknown` 时对非噪声未知类置 `player = true`，使 UI 开关真正生效。

6. **【P1】`FindGWorldSlots` 回退单页循环未检查早退/超时 & 4096 页进度日志被全零页跳过（`jni/src/Android_draw/world_locator.cpp`）**
   - 修复：单页回退循环补充 `abortWhenNonZero` 与 180s 超时检查，并将 4096 页日志挪到 `if (!anyNonZero) continue;` 之前。

## 三、改前备份与回滚

本次修改的所有 8 个文件均已生成同目录 `.bak-v30-20261219` 备份，回滚命令：

```powershell
$repo = "E:\dsh\artifacts\tasks\delta-so-20261205\src_jojo\qingqingliyuan"
foreach ($f in @(
  "jni\src\decrypt\udp_afpacket.cpp",
  "jni\include\decrypt\udp_pipeline.h",
  "jni\src\decrypt\udp_pipeline.cpp",
  "jni\include\Android_draw\dfm_esp_runtime.h",
  "jni\src\Android_draw\dfm_esp_runtime.cpp",
  "jni\src\Android_draw\game_runtime.cpp",
  "jni\src\Android_draw\world_locator.cpp",
  "jni\src\emu\Assist\Dec\ExecuteDec.cpp"
)) {
  Copy-Item (Join-Path $repo "$f.bak-v30-20261219") (Join-Path $repo $f) -Force
}
```

## 四、验证边界

- 已完成：5.3 样本离线 Unicorn 自解密与静态反汇编、NDK r27d arm64-v8a 交叉编译、ELF/启动器哈希校验、UDP 3/3 自检向量与 `git diff --check`。
- 尚未验证：真机目标进程实测帧率、真机内核驱动 PACGA 预言机与真实对局抓包解密。
