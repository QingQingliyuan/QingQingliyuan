# v107（2027-01-02）— 解密页清理 + 各解密方式互不借数据

## 解密页现状（4 项）

| 下拉项 | decrypt_method | 取数来源 | 状态 |
|---|---|---|---|
| 解密关 | 0 | — | — |
| UDP解密 | 2 | AF_PACKET 抓包 → udp_packet_decoder（自带 key_provider / 坐标表） | 独立；本版包头待适配（路径二） |
| 外部模拟解密（动态取钥 · 无断点） | 3 | 驱动只读 libUE4+0x200beb60 decryptFn → Unicorn 离线跑 decryptFn → **自己的结果表** | 独立；无断点、不写内存；真机待验 |
| 断点解密3（TwT 硬件断点 · 明文向量） | 6 | TwT 硬件断点命中 → x20/Q0 → **自己的坐标表** | 独立；可用 |

旧 ini 迁移：`1 → 0`（坐标解密已删）、`7 → 6`、`8 → 3`（v106 的动态取钥并入「外部模拟解密」）、其余非法值 → 0。

## 删除的内容

- 「坐标解密」(1)：只会读明文（真人全加密），解不出任何坐标；下拉项与 `coordinate_decrypt` 开关语义移除（字段保留仅为旧 ini 兼容，加载后恒为 false）。
- 旧「外部模拟解密」(BridgeLocator / FindDec / ExecuteDec / coord_decrypt.cpp 66KB / emu_runtime 的 1100 行探测逻辑)：本版定位不到入口，已证明死路。
  一并删除只给它用的 capstone（`third_party/capstone` 约 80 个文件、Android.mk 的 `dfm_capstone` 模块与两条 include 路径）。
- 「测试解密」实验室里的「外部模拟」指纹轨（`arm64_bridge_pattern.h`），实验室只剩 UDP / 断点 / 纯算法解码三轨。

## 独立性规则（本版落实）

- 各方式之间**没有数据依赖**：`dynkey_decrypt.cpp` 不再调用断点解密的采样器/坐标表（v106 曾借用），改为自带 256 槽登记队列 + 256 槽结果表；
  ESP 的 Actor 循环直接 `emu::dynkey::EnqueueComponent(root/mesh)` / `Lookup()`，只有选了 method 3 才会走这条路；断点解密只在 method 6 时 `SampleCoordinate`；UDP 只在 method 2 时查表。
- 允许的交叉点只有两类：① `fenc_fields.h` 里的纯格式定义（字段偏移 / FEncHandler / IsValidWorldCoord），不含任何数据；② 坐标层面的校验——速度门禁 / 跳变抑制 / Last-Good Hold / Mesh-Root 30m 明文交叉校验 / UDP 表按位置就近绑定 actor。
- 审计：dynkey→bp/udp/断点 0 处，bp→dynkey/udp 0 处，udp→bp/dynkey 0 处；两条新路径无写内存调用。

## 验证

NDK clang `-fsyntax-only` 13 个单元 exit=0；主机自测 `bp_idle_hold_test` / `bp_prefer_plain_test` 均 `SELFTEST PASS`。真机未验证（未启动游戏）。

---

# v108（2027-01-02）— 解密页 UI 精简（保留日志）

解密页现在只有 5 张卡（按当前方式变化）：

| 卡片 | 内容 | 显示条件 |
|---|---|---|
| 解密方式 | 下拉（关 / UDP / 外部模拟·动态取钥 / 断点3）+ 一句说明；「UDP 优先」只在 UDP 方式下出现 | 始终 |
| 当前方式状态卡 | UDP 抓包（后端 / 内核抓包开关）；外部模拟解密（管线 / 引擎 / 解出入表 / 最近错误）；断点解密3（进度 / 线程命中 / 坐标表 / 重置） | 随方式 |
| 坐标映射与校验 | 映射开关、来源优先级（3 档）、跳变抑制、Last-Good Hold、当前来源 / 状态 / 质量计数 / 源命中分布 | 始终 |
| 微调 | 坐标补偿、解密调试开关 | 始终 |
| 解密日志 | 环形日志缓冲里的解密相关行（bpdecrypt / dynkey / udp / 驱动桥），自动滚动、清空、日志文件路径 | 始终 |
| 调试帧 + UDP 抓包统计 / 密钥 / 坐标表 | 帧诊断（Mesh/Root 尝试、最后来源、读命令）、UDP 的三张诊断卡（默认折叠） | 仅「解密调试」开 |

删除：「测试解密」离线自检卡（代码保留给主机测试 `tests/decrypt_selftest_main.cpp`）、「coordinate DFM interpreter」开关（4.9 时代的纯算法解码器，本版不出坐标；ini 字段保留）、「UDP 解释器 / 坐标解释器 / ref_err」三行、「仅解释器」优先级档（ini 值 3 → 0）、断点卡里的 bp2 死分支和长段说明、常态可见的 UDP 抓包统计 / 密钥链 / 坐标表（改为调试开关下且仅 UDP 方式）。
日志过滤「解密与断点」新增匹配 `dynkey` / `decrypt` / `bridge`，外部模拟解密的日志也能在「解密日志」卡和总览页看到。
