# QingQingliyuan v18 (2026-12-13) — 回滚掉 v17 的掉帧，桥定位放宽

v17 把 12 个候选全判死后，P2 兜底每轮扫 512MB 代码段，实测一轮烧 4.6s CPU，
fps 从 ~100 掉到 12。v18 只修这个，不扩大改动面。

## 掉帧修复
1. `ScanCodeFallback` 扫描上限 512MB -> 64MB，数据段反查 96MB -> 32MB，命中/函数头上限同步减半。
2. 兜底**只在手动「重新探测」时跑一次**（`g_manualProbe`），自动轮次一律不跑。
3. 连续 3 轮（≈30s）无候选就闩死（`g_scanGivenUp`），后台线程停止空转；点「重新探测」解锁。
4. `ULevel 数组链命中` 从全局单模式缓存改为**按 level 缓存**（`g_levelActorModeByLevel`），
   每个 level 只打印一次 —— 之前 6 个 level 每 0.9s 互相顶掉，每轮刷 6 行日志 + 6 次三选一探测。
5. `ActorClassDump` 候选类名拼接截到 16 个（原来会拼上千个类名成一条超长日志）。

## 桥定位（本轮真机证据驱动）
真机日志：`reject=156228[self=156215 align=13 read=0 exec=0 madd=0]`，
156215 个候选的 self 全是同一个值、entry 也全是同一个地址 —— **这版桥对象不是严格自回指**。

- `self` 从硬条件降级为加分项（+6），硬条件改为 ctx 可读 + entry 在 exec + 方法体内有 MADD；
- 同一 entry 的 MADD 预检只读一次（`maddByEntry` 缓存），避免几十万次重复读 0x800；
- `ScanCodeFallback` 不再写死 `+0xA0`：在桥对象 0x100 字节内逐槽找“哪个槽等于某个
  SMADDL 函数头”，实测偏移打到日志 `[bridge] fallback entry offset +0x..`；
- `BridgeCandidate` 新增 `entryOffset` 字段。

## 参数段诊断
- `DumpComponentOnce` 扩到 0x600，并追加 `u64 slots` 解读（ptr / float / small / raw），
  key 候选不再靠猜；
- `PrepareParameters` 成功链路也打日志：`params ok keyOff=.. param=.. root=0x.. -> 0x..`。

## 产物
- `QingQingliyuan-v18-20261213-arm64-v8a-release` — 12746216 字节
- `QingQingliyuan-v18-20261213-arm64-v8a-release.sh` — 2,560 字节

SHA256:
- ELF: `4CF099388C02CC05715C07E15F95192F88B7DBC6E4CB2EB71C4E25BF8C1FB6A8`
- .sh: `EA5961A8D3671414279F7B42A10C57AAE77FA495338DB9C690A4712DCE0039DE`

## 只读约束
`emu/` 下无 `process_vm_writev` / `pwrite64` / `driver->write` / `PTRACE_POKE`；
ELF 内无 `ioctl(`。UDP 解密默认关。