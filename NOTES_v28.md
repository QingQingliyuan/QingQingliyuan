# QingQingliyuan v28（2026-12-19）— 角色快照后台化与渲染线程去同步扫描

## 一、目标与范围

本轮先把最容易卡住覆盖层的同步工作移出渲染线程，并删掉每轮无消费者的驱动读取。v27 的功能和约束保持不变：三种解密只读游戏内存，UDP 默认关闭且不走内核 ioctl，每次构建生成 `QingQingliyuan.sh` 通用启动器和同目录 ELF。

## 二、修改内容

### 1. RefreshActors → 后台角色快照

- 入口仍在 `jni/src/Android_draw/dfm_esp_runtime.cpp`。原同步 `RefreshActors(world)` 改为局部构建函数 `BuildActorSnapshot(world, namePool, pid, filterUnknown, classLogDump, generation, out)`。ULevel 枚举、类名解析、筛选和缓存构建全部在 detached worker 中执行，只写自己的 `out.actors`、`out.classStats` 和日志。
- `GetActors(world)` 保留原 `const std::vector<ActorRecord>&` 接口；调用点无需修改。渲染线程只做锁内的快照换入、过期检查、worker 提交，以及锁外启动/定时释放 worker；它不再在正常角色刷新路径中同步枚举 Actor。
- 发布与取消：`g_actorGeneration` 为构建代数，`g_pendingActorSnapshot` 由 worker 完成后写入；`GetActors` 只在 generation、world、namePool、pid 全匹配时将其移入前台。Reset、世界/名称池/进程切换会使旧代数失效，旧 worker 不再发布结果。
- 新鲜度：完成后 900 ms 到期待刷新；worker 在途保留上一版，快照超过 5000 ms 则清空前台 Actor 指针，避免继续绘制过旧数据。首轮快照尚未返回时列表为空，属于预期的异步首帧延迟。
- 锁约定：只有渲染线程调用 `GetActors`/`Reset` 并读写前台 `g_actorCache`、发布状态；worker 仅构建局部对象，完成时短暂锁 `g_actorSnapshotMutex`。名称缓存 `g_nameCache` 由 `g_nameCacheMutex` 保护，`GetName` 的驱动读取在名称缓存锁之外。`g_levelActorModeByLevel` 保留原互斥锁。
- 驱动读取卡死时，同 key 的 in-flight 标记不会反复拉起新 worker，因此不会每 900 ms 叠一个卡死线程；但旧 worker 可能一直停留在驱动读内。5 秒后前台列表为空、渲染线程继续运行。Reset 不 join worker，避免重置被慢驱动读阻塞。

### 2. 删除冗余诊断读取

- 每轮原先固定读取 `World::GameState`、`PureActorArray`、`PureActorCount`，三个结果均未被消费，现删除。
- 每个唯一 Actor 原先为统计读取 `Actor::Mesh`、`PlayerState`、`HealthMgrComponent` 三次，现删除；类名统计只保留 `count`。`DumpActorClasses` 使用 worker 局部统计，时间戳用原子 CAS 节流，只输出类名/次数前 20。
- 状态行 `Actors=… scan=… chain=… n=…` 不再带 `mesh/state/hp`；绘制用 `ActorRecord` 字段未变。原诊断只用于统计/候选类日志，不参与玩家或掉落分类。

### 3. BuildFrame 的正常路径去掉重复读取，失败回退不再同步扫 GObjects

- `BuildFrame` 已由 `TryResolveGameInstance` 或 `TryResolveFromActors` 写入 pawn/cameraManager，删除了之后无条件再调用 `ReadPawnCandidate`/`ReadCameraCandidate` 的三次驱动读取。
- 原失败路径每 10 秒可在渲染线程同步调用 `FindWorldViaObjects`，该函数可能遍历大量对象并阻塞界面。现改为调用 `request_objects_rescan()`：仅检查 PID、libUE4、GUObject 偏移与 10 秒冷却，然后启动既有后台 `StartObjectsScan`；成功后的世界仍由原 `g_worldDirect`/`g_worldValidateMs` 原子发布，下一帧正常解析。
- `StartObjectsScan` 返回 `bool`（`exchange` 已占用时返回 false），失败后的后台回收逻辑不变。`request_objects_rescan` 声明位于 `jni/include/Android_draw/draw.h`，实现在 `jni/src/Android_draw/game_runtime.cpp`。

### 4. UDP 解密注释校正（无算法改动）

- `jni/include/decrypt/udp_packet_decoder.h` 仅修正过期注释：顺序头 type(0x40A/0x40B)@+0、magic(0x2CA4)@+4；滚动校验初始段为 `(le32(packet)>>8)*35937 + packet[4]`，再依次混入 packet[5..8] 和明文 body；旧注释误写初值 2091；显式标明历史来源为旧 4.9 样本，新版大肥鱼静态未证实同算法。可执行代码与默认配置未改。

## 三、改前备份与回滚

改前备份均在本轮首次编辑前生成，未提交：

- `jni/src/Android_draw/dfm_esp_runtime.cpp.bak-lcs-20261219`
- `jni/src/Android_draw/game_runtime.cpp.bak-lcs-20261219`
- `jni/include/Android_draw/draw.h.bak-lcs-20261219`
- `jni/include/decrypt/udp_packet_decoder.h.bak-lcs-20261219`
- `build.ps1.bak-lcs-20261219`（仅用于 Linux CI 兼容性修正；Windows 原始构建脚本在首轮已成功使用）

在仓库根执行（先确认工作树无其他人的改动）：

```powershell
Copy-Item .\jni\src\Android_draw\dfm_esp_runtime.cpp.bak-lcs-20261219 .\jni\src\Android_draw\dfm_esp_runtime.cpp -Force
Copy-Item .\jni\src\Android_draw\game_runtime.cpp.bak-lcs-20261219 .\jni\src\Android_draw\game_runtime.cpp -Force
Copy-Item .\jni\include\Android_draw\draw.h.bak-lcs-20261219 .\jni\include\Android_draw\draw.h -Force
Copy-Item .\jni\include\decrypt\udp_packet_decoder.h.bak-lcs-20261219 .\jni\include\decrypt\udp_packet_decoder.h -Force
Copy-Item .\build.ps1.bak-lcs-20261219 .\build.ps1 -Force
```

## 四、构建与静态核验（2026-12-19）

NDK 根：`E:\dsh\tools\android-ndk\android-ndk-r27d`。使用 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot "…"` 调起仓库自带构建脚本；首次直接 `pwsh -File` 被执行策略拦截，未改脚本或系统策略，改用独立 powershell 进程执行策略参数后通过。

- 结果：NDK `ndk-build` 退出 0；全部列出的 C++ 单元（含 `dfm_esp_runtime.cpp`、`game_runtime.cpp`、`udp_packet_decoder.cpp`）编译/链接并 Install，无报错。
- ELF：`libs/arm64-v8a/QingQingliyuan`，12,787,896 字节，SHA256 `469ab0c8ecbffcc9b0b1c2183d5d3d2796edbf928f2dea3bb912c0f5f9f64ffd`；readelf：ELF64 little-endian、DYN、AArch64、解释器 `/system/bin/linker64`。
- 通用启动器：`libs/arm64-v8a/QingQingliyuan.sh`，4,092 字节，SHA256 `7871bc69d1ff87ce4dda53ddcf599d3ef65e9ae38ccfb1a0623f29551eb58cc3`，与 v27 启动器哈希一致；是通用同名 ELF 启动器，不是另一份 ELF，因此不与 ELF 同哈希。
- `libs/arm64-v8a/QingQingliyuan.sha256` 由构建更新并匹配上述 ELF；`.sh.sha256` 保持匹配。ELF 与 `.sh` 本体按工程既有 `.gitignore` 不纳入 Git，发版时作为 Release 资产。
- `git diff --check` 无空白错误；逐段复查并发生命周期、名称缓存、状态消费点。状态文本仅被 `draw_runtime.cpp`/`main.cpp` 日志显示，没有依赖已删字段的解析器。

### CI 跨平台兼容修正

- 新增 `.github/workflows/android-native.yml`：`push`（main 或 v* 标签）和 `workflow_dispatch` 在 Ubuntu 上安装 NDK r27d、调用项目 `build.ps1`、上传 CI artifact；版本标签构建才发布 Release，手动发布仅允许新标签，避免覆盖既有已发布资产。
- 首次远端运行在构建脚本的 NDK 查找阶段失败：Linux 没有 `LOCALAPPDATA`，直接 `Join-Path` 触发 `Cannot bind argument to parameter 'Path' because it is null`。`build.ps1` 现将该探测置于存在性判断内，并把输出/启动器路径改为跨平台的正斜杠；未改编译参数或 C++ 代码。
- 修正后用 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot "…"` 本地重建退出 0。脚本必须保留 UTF-8 BOM，否则 Windows PowerShell 5.1 会按 ANSI 解析中文导致启动器乱码；恢复 BOM 后生成器输出仍为 `7871bc69…`，与发布启动器一致。
- 该次全量重建的 ELF SHA256 为 `5f523dc886339e7db5ae9fa77856c4d8a2f60c60a885f2e295a737c5481b5cfc`，与首次发布的 `469ab0c8…` 同为 12,787,896 字节，逐字节比较仅偏移 `0x368..0x37c` 的 20 字节 GNU build-id note 不同，其余字节完全一致。链接器 build-id 使不同次构建哈希可变化；仓库 `libs` 与 Release 保留首次发布原件（`469ab0c8…`），对应 `.sha256` 也一致。

### 验证边界

以上是编译、ELF/哈希与静态代码复核，**没有真机、游戏进程或 v27/v28 对照采样**，不能宣称实测帧率提升数值。预期收益仅是正常渲染线程不再同步承担角色扫描/名称读取和回退 GObjects 枚举；驱动本身的耗时、CPU 占用、锁竞争仍要靠真机 `fps=`/`RefreshActors(后台)…ms`/`objects-scan` 日志对比。

### 未纳入本轮 / 后续测量点

- `world-scan` 本体（`world_locator.cpp` 的 `FindGWorldSlots`）本来就是后台线程，本轮未改它的扫描算法、页缓冲或 I/O 节流；它与对象扫描并发时对驱动/CPU 的影响未实测。
- `game_world()` 每秒仍会在绘制调用路径同步 `ValidateWorld`；相机 POV 扫描（最多 128 候选×3 读）、大地图枚举、玩家变换/骨骼及驱动读超时行为未改。
- 若真机日志仍显示卡顿，优先在 v27/v28 同场景对照中量化：后台 actor 轮耗时、`game_world` 校验耗时、相机扫描耗时、驱动 read 延迟；再决定 world-scan 分块/降频或相机缓存方案，而不是继续盲改偏移。

## 五、大肥鱼最新版对比结论（详见 DECRYPT_DIFF_v28.md）

新版 `测试.sh` 与历史 `大肥鱼粥4.9.sh` 是不同 ELF：尺寸、入口、build-id、哈希、`.text`/`.text2` 尺寸和动态导入均变化；本轮只读静态未定位新版坐标/UDP 解密业务入口，不能确认算法或密钥链不变。因此不把旧偏移套到新版，也不改 v27 解密实现；只修正源码过期注释并给出后续可复核路线。
