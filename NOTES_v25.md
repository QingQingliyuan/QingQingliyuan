# QingQingliyuan v25 (2026-12-13) — 全项目改名 + 构建验证

## 改动

项目从 `JoJo` 整体改名为 `QingQingliyuan`，覆盖构建、产物、运行时标识与文档。

| 类别 | 旧 | 新 |
|---|---|---|
| NDK 模块 | `LOCAL_MODULE := JoJo` | `QingQingliyuan` |
| 产物 | `libs/arm64-v8a/JoJo` | `libs/arm64-v8a/QingQingliyuan` |
| 启动脚本 | `JoJo.sh` | `QingQingliyuan.sh` |
| 环境变量 | `JOJO_ELF` / `JOJO_DRIVER_MODE` | `QQLY_ELF` / `QQLY_DRIVER_MODE` |
| logcat tag | `JoJoEmu` | `QingQingliyuanEmu` |
| 日志文件 | `/sdcard/JoJo_emu.log` | `/sdcard/QingQingliyuan_emu.log` |
| GWorld 缓存 | `/sdcard/JoJo_gworld.txt` | `/sdcard/QingQingliyuan_gworld.txt` |
| C++ 命名空间 | `JoJoCoordinates` / `jojo::` | `QingQingliyuanCoordinates` / `qingqingliyuan::` |
| Make 递归函数 | `jojo_cpp_files` | `qqly_cpp_files` |
| GitHub 仓库 | `jojo-enen-20261212-2121` | `QingQingliyuan` |

内核 logcat 主 tag 自 v22 起已是 `QingQingliyuan`，v25 把剩下所有残留（产物名、脚本名、
环境变量、命名空间、日志文件名、gworld 缓存名）全部对齐。

## 兼容性

- `QQLY_DRIVER_MODE` 与旧的 `JOJO_DRIVER_MODE` 不互通：旧环境变量不再读取。
  默认值仍是 `dfm`，即纯 proc-mem 后端，内核路径需显式 `QQLY_DRIVER_MODE=kernel`。
- GWorld 缓存文件名变了，旧 `/sdcard/JoJo_gworld.txt` 不再被读取；
  首次运行会重新定位并写入 `/sdcard/QingQingliyuan_gworld.txt`。
- 旧日志 `/sdcard/JoJo_emu.log` 不再写入，新日志为 `/sdcard/QingQingliyuan_emu.log`。

## 未改动

- 三路解密（内存直读 / UDP / 外部模拟）的行为与 v24 一致：只读游戏内存，不写。
- UDP 内核抓包仍默认关闭，不主动发任何 ioctl；用户态 `AF_PACKET` 兜底。
- `RepMovement` 坐标链路（v24 新增）原样保留。

## 只读审计（每次发版必做）

- `jni/src/{driver,decrypt,emu}` 内无 `process_vm_writev` / `ptrace(` 调用者。
- `pwrite64` 仅出现在 `jni/src/driver/driver.cpp::raw_write`（写目标进程内存的通用通道），
  解密链路与 UDP 链路无调用。
- `jni/src/decrypt`、`jni/src/emu` 内无 `ioctl` 调用；`ioctl` 只在 `driver.cpp` 的
  DFM 驱动后端与 `twt_udp_capture.cpp` 的 TwT 后端，且需要显式开启。

## 产物

- `QingQingliyuan` — 12,764,176 字节
- `QingQingliyuan.sh` — 2,660 字节（通用 ELF 执行器，每次构建重新生成）
- 两个 `.sha256`

## 构建

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 `
  -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"
```
