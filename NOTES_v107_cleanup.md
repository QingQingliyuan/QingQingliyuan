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
