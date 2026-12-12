# v24 — 真人坐标走 RepMovement + EncHandler 门禁

## 逆向结论（对 libUE4.so，561,598,448 B）

### 1. AActor::ReplicatedMovement = actor + 0x9C
- `OnRep_ReplicatedMovement` @ `0x1043f744`
- 访问器 `0x1043f71c`: `add x0, x0, #0x9c ; ret`
- `0x1043f7d4`: `ldr w9,[x0,#8]` / `str w9,[x8,#0x114]`
- `0x1043f7dc`: `add x11,x8,#0x10c`
- SDK `FRepMovement` (0x38): `+0x00 LinearVelocity / +0x0C AngularVelocity /
  +0x18 Location(FEncVector) / +0x28 Rotation / +0x34 flags`
- 绝对偏移：`Location = actor+0xB4`，`Location.EncHandler = actor+0xC0`

### 2. ComponentToWorld 只对本地模拟 actor 成立
远端真人玩家的权威位置由服务器下发，经 `OnRep_ReplicatedMovement`
落到 `FRepMovement::Location`。`ComponentToWorld` 对远端是陈旧值。
旧代码只读 `RootComponent+0x220` / `+0x148`，从没读过 `RepMovement`。

### 3. FEncHandler 是必须检查的门
`+0x238`（FEncTransform）/ `+0x154`（FEncVector）/ `+0xC0`（RepMovement）
的 `uint16 Index == 0xFFFF` 才是明文。旧 `ReadPlainPosition` 完全不看它，
把密文当世界坐标喂给 W2S。

### 4. 假坐标的几何特征
真机日志三条：
```
(-299.47,  299.47, -1105.47)   y == -x, z - x == -806
(-437.13,  437.13, -1243.13)
(-313.96,  313.96, -1119.96)
```
三个不同 actor 共线 —— 单一标量被当三元组解引用。已加几何门禁拒绝。

## 代码改动

| 文件 | 改动 |
|---|---|
| `Offsets.h` | 新增 `namespace RepMovement`（0x9C / Location 0xB4 / Handler 0xC0） |
| `coordinate_diagnostics.h` | `Source` 增加 `RepMovement = 7` |
| `coordinate_selection.h/.cpp` | `SelectionInput` 增加 `repMovement` / `repMovementValid`；Automatic 模式 RepMovement 优先 |
| `dfm_player_esp.cpp` | 读 `actor+0xC0` 的 Index 与 `actor+0xB4` 的坐标；密文不进候选；`PickDecryptedCandidate` 增加 rep 候选（penalty -1000）；`IsPlausibleDecryptedPosition` 拒绝 `y == -x` |
| `coord_decrypt.h/.cpp` | `PlainSite` 三元组（pos+handler 成对）；`ReadPlainPosition` 先验 Index；新增 `ReadEncInfo` / `ReadPipelineInfo` 只读探针 |
| `emu_runtime.cpp` | 每 10s 打 `[enc]` 行（Index / bEnc / flags / pipeline MODE / decryptFn / auxFn）；密文 component 不锁明文模式 |

## 审计
- `jni/src/{driver,decrypt,emu}` 无 `process_vm_writev` / `ptrace`
- `pwrite64` 只在 `driver.cpp::raw_write`，解密链路无调用者
- `gyro_update` 空实现；`gyro.Write` 走 `/dev/uinput`（触摸，不碰游戏内存）

## 产物
- `QingQingliyuan` 12,759,968 B
- `QingQingliyuan.sh` 2,560 B
- sha256 见 `libs/arm64-v8a/*.sha256`
