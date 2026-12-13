# QingQingliyuan v27 (2026-12-13) — 驱动门禁三态 + fd 魔术安装探针

## 一、v26 门禁的实质缺陷

v26 的 `is_any_kernel_driver_present()` 只要 `/sys/module/dfm` 存在就返回 true。
但同一进程里 `install_dfm_fd()` 只在 `/proc/self/fd` 找 `anon_inode:*dfm*`，
新进程必然没有；`ensure_connected()` 默认 `choice = 1`（纯 proc-mem）。

净效果：门禁打印 `driver gate OK`，实际全程 proc-mem，解密链从未真正跑过内核后端。

## 二、v27 三态

| 状态 | 判定 | 行为 |
|---|---|---|
| `FdReady` | `fd >= 0`，或 `/proc/self/fd` 里有通过 capabilities 探针的 fd | `driver gate OK: fd-ready`，继续 |
| `ModuleOnly` | 模块在（`/sys/module/{dfm,twt,TwT_driver}` 或 `/proc/modules`），但拿不到 fd | 警告「已回退 proc-mem，解密可能无效」，**继续运行** |
| `NotLoaded` | 模块不在，也没有现成 fd | `没刷入驱动，退出。` + `return 2`（`.sh` 侧 `exit 3`） |

`QQLY_SKIP_DRIVER_GATE=1` 仍然跳过判定，日志会打 `probe=` 的实际状态。

## 三、fd 获取顺序（`install_dfm_fd`）

1. 复用 `/proc/self/fd` 里已有的 fd —— 纯只读，零 syscall。
2. `ModuleLoaded()` 为假 → 直接放弃，**一个 syscall 都不发**。
3. `syscall(142, 0, 0, 0, NULL)` 安全探针：返回 0 才说明 142 已被 KO 接管。
   - 未挂钩时原生 reboot 因 `magic1 != 0xfee1dead` 返回 `-EINVAL`，不会重启。
   - 上一轮整机重启的根因就是跳过这一步、直接发魔术参数。
4. 探针通过后才对 142 发 `0x44464D50 / 0x504D4644` 魔术参数。
5. 142 不可用时，遍历 payload `_sensor_3d5fb0.asm` 实测的替换槽：
   `18, 38, 42, 163, 164, 244..259`。
6. 每个 fd 都要过 `0xC020442A` capabilities 探针（`+0x00 == 1`，返回 0）才算数。

被拒的每一步都打印原因：`magic install nr=<n> rejected: rc=<r> errno=<e>`、
`DFM fd candidate <n> (<link>) failed capabilities probe`。

关闭魔术安装：`QQLY_NO_MAGIC_INSTALL=1`。

## 四、`.sh` 启动器门禁（build.ps1 生成）

同一套三态，全部走只读文件判断：

```sh
if [ "${QQLY_SKIP_DRIVER_GATE:-0}" = "1" ]; then
  echo "QingQingliyuan.sh: 驱动检查已跳过 (QQLY_SKIP_DRIVER_GATE=1)"
else
  drv=$(ls -l /proc/self/fd 2>/dev/null | grep -Ei "anon_inode:.*(dfm|TwT_driver)" | head -n 1)
  if [ -n "$drv" ]; then
    echo "QingQingliyuan.sh: 驱动 OK (fd-ready) -> $drv"
  else
    # 模块探测：/sys/module/dfm -> /sys/module/twt -> /proc/modules
    # 都没有 -> "没刷入驱动，退出。" + exit 3
  fi
fi
exec "$BIN" "$@"
```

## 五、验证

- `ndk-build` 0 error，产物 12,784,056 B，`.sh` 4,092 B。
- ELF 字符串核对：`驱动获取成功（fd-ready`、`driver gate FAIL: 没刷入驱动`、
  `driver gate WARN: module-only`、`reboot syscall 142 hooked by KO`、
  `magic install nr=`、`DFM install skipped` 全部命中。
- 只读审计：ELF 与全工程 `process_vm_writev` = 0 命中。
- `sh -n QingQingliyuan.sh` 语法检查通过。

## 六、不变项

- 三种解密只读游戏内存。
- UDP 不走内核 ioctl，默认关。
- 每次构建产出 `.sh`。
