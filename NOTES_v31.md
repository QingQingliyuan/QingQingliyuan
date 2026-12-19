# QingQingliyuan v31（2026-12-20）— TwT 内核驱动全链路接入与 4B/8B 握手修复

## 一、实机日志与样本核对结论

1. **真机日志（`QingQingliyuan_emu.log`）根因**
   - 报错：`driver gate FAIL: 没刷入驱动`。
   - 根因：v30 及更早版本 `paradise_driver` 仅将 DFM `fd` 接入内存读写与门禁，且 `probe_kernel_driver()` / `FindAdoptedDfmFd()` 对 `/proc/self/fd` 里找到的 `anon_inode:TwT_driver` 错误地用 DFM 专属 `DFM_IOCTL_DFM_CAPABILITIES` 验活，导致刷入 TwT 驱动后 100% 校验失败。
2. **大肥鱼粥 5.3 样本核验**
   - `C:\Users\a'd'mie\Downloads\Telegram Desktop\大肥鱼粥5.3.sh`（38,063,056 B，SHA256 `60368126c0c0cd7f61e3c215fe5b448b1c685e7a75d7a4397f94ac0364dca9a2`）与 v30 已完成 Unicorn 离线自解密的 5.3 样本逐字节一致。
   - 5.3 外模拟关键细节（Unicorn + Capstone + PACGA 预言机 + `GameThread` TLS 优先查找）与核心 Bug 修复均已同步到位（详见 `NOTES_v30.md`）。

## 二、TwT 驱动全链路对接（严格对齐 `kernel.h`）

依据 `kernel.h`（`TWT_MARK = 'T'`）将 TwT 驱动完整接入 `paradise_driver`：

1. **三层安全建连 + 4B/8B 回写兼容修复**（`driver.cpp` + `twt_udp_capture.cpp`）
   - 顺序：`/proc/self/fd` 复用 `anon_inode:TwT_driver` → `/dev/TwT_driver` & `/dev/TWT` → aarch64 `svc #0`（`__NR_reboot=142`, `x0=0x114514`, `x1=0x1919810`, `x2=0x2778`, `x3=&fd_buf[0]`）。
   - 修复了传 `long fd = -1` 在内核仅回写 4 字节 `int` 时高 32 位保留 `0xFFFFFFFF` 导致 fd 变成负数的隐患，统一改为 `int fd_buf[2] = {-1, 0}` 并用 `fcntl(out_fd, F_GETFD) != -1` 验活。
   - 拆分 `DfmModuleLoaded()` 与 `TwtModuleLoaded()`，仅刷 TwT 时不触发 DFM 魔术扫描；拿到 `twt_fd` 后通过 `twt_udp_.AttachBorrowedFd(twt_fd)` 共享句柄且避免析构误关。
   - 支持 `QQLY_DRIVER_MODE=twt | dfm | proc | auto`。

2. **全接口对接 TwT ioctl**（`driver.h` + `driver.cpp`）
   - 进程 / 模块：`GET_PID` (`'T', 0`)、`MODULE_BASE` (`'T', 1`)，均采用 256B 本地栈 buffer 并保留 `/proc` 回退。
   - 内存读写：`READ_MEM` (`'T', 4`)、`READ_MEM_V2` (`'T', 11`，不支持时自动降级 v1)、`WRITE_MEM` (`'T', 5`)，严格 48-bit 地址掩码 `0xFFFFFFFFFFFF` + 4 MB 分片 + `twt_io_mutex_` 串行化；使用 TwT 时 `initialize()` 不再预打开 `/proc/<pid>/mem`。
   - 外模拟依赖：`GET_THREAD_TLS` (`'T', 12`) 自动解析 `Tgid` 并带 `tid` 兜底；`EXEC_PACGA` (`'T', 13`) 完整接入 `PacgaOracle`。
   - 触摸 / 陀螺仪 / UDP 抓包：接入 `TOUCH_INIT/DOWN/UP` (`'T', 6/7/8`)、`GYRO_INIT/CONFIG` (`'T', 9/10` 懒初始化)、以及共享 `twt_fd` 的 UDP 抓包通道。
   - 线程查找（`emu_runtime.cpp`）：`FindMainThread` 优先命中 `GameThread`，与 5.3 一致。

3. **CI 同步构建**（`.github/workflows/android-native.yml`）
   - 更新 CI 产物版本号逻辑：标签构建取 `${GITHUB_REF_NAME}`，分支构建默认 `v31-<YYYYMMDD>`。

## 三、改前备份与回滚

本次修改涉及的所有 7 个文件已备份同目录 `.bak-v31-20261220`，回滚命令：

```powershell
$repo = "E:\dsh\artifacts\tasks\delta-so-20261205\src_jojo\qingqingliyuan"
foreach ($f in @(
  "jni\include\driver\driver.h",
  "jni\src\driver\driver.cpp",
  "jni\include\driver\twt_udp_capture.h",
  "jni\src\driver\twt_udp_capture.cpp",
  "jni\src\main.cpp",
  "jni\src\emu\emu_runtime.cpp",
  ".github\workflows\android-native.yml"
)) {
  Copy-Item (Join-Path $repo "$f.bak-v31-20261220") (Join-Path $repo $f) -Force
}
```
