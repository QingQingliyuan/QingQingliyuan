# 大肥鱼最新版 ELF 与 QingQingliyuan v27 解密链静态对比（v28 调研）

日期：2026-12-19。性质：离线只读静态核验；没有执行任何样本，没有连接真机，也没有动态验证新版的坐标、密钥或 UDP 算法。

## 1. 样本身份

| 项 | 最新版 | 历史版（v27 移植依据） |
|---|---|---|
| 路径 | `C:\Users\a'd'mie\Downloads\测试.sh` | `C:\Users\a'd'mie\Downloads\Telegram Desktop\大肥鱼粥4.9.sh` |
| 大小 | 38,468,672 字节 | 38,250,760 字节 |
| SHA256 | `310fe6d5e22b9e79a38de1e5494643b71ce6bf64fe0df26c34583655bacdac45` | `294578ed62fbed685440151f7cb02b147239eb30e7c1b2cbb8de8ea570d6b1ac` |
| 格式 | ELF64、小端、ET_DYN（PIE）、AArch64，stripped | ELF64、小端、ET_DYN（PIE）、AArch64，stripped |
| ELF 入口 | `0x13d8e00` | `0x13d4c80` |
| GNU build-id | `560697b04fe399645d8acb7aae444e9d4c046452` | `8f55164e95ef88da6919cd8d50e2c6ce048fde53` |
| `.text` 大小 | `0xed97e0` | `0xeaee70` |
| `.text2` 大小 / 观察 | `0xa8000`，块熵约 7.9997 | `0xa2000` |
| `.rodata` 大小 / 文件偏移 | `0x29e000` / `0xf5fb14` | — |
| 动态符号/导入 | 27 节，301 个 dynsym，均为导入、stripped | 数量不同，详见工具输出 |

两份文件均为 ELF，不因 `.sh` 后缀就当作脚本；本轮没有运行它们。两侧哈希和大小已再次用 `Get-FileHash`/文件清单核对。新版比历史版大 217,912 字节，build-id、入口、节尺寸与导入集均不同，**不能视为同一二进制**。

## 2. 新版可复核的静态差异

- 新版动态导入相对历史版新增 `nextafterf`、`process_vm_readv`；历史版独有 `inet_ntop`。两版均有 `SFOverlay`、`AArch64Cpu`、Unicorn 相关符号/字符串线索，只能说明含相似组件/功能线索，不能据此把它们当作同一实现。
- 新版可读到 `memfd:`、`mprotect-rx/rw` 相关线索，以及 `Decrypt hook registration failed`、`Decrypt MRS hook`、`DecryptMemorySnapshot` 等诊断文本。它们是字符串存在证据，不足以证明具体 hook 是否启用、目标函数或算法。
- 新版 `.text2` 熵接近 8 且尺寸变化；高熵不能单独区分压缩、加密或打包，也不能证明新版某个解密函数位置。
- 静态对比期间没有定位到新版实际 UDP/坐标/外部模拟业务入口，也没有取得可核验的新版密钥布局、调用链或等价偏移。

## 3. 与当前 v27 源码的关系

| 组件 | v27 源码现状（已只读核对） | 对新版的结论 |
|---|---|---|
| UDP 包解码 | `jni/src/decrypt/udp_packet_decoder.cpp`：LE 头 `0xB00`、密文 `+9`、标准 RC4、尾 2 字节滚动校验、`packet[8]&1` raw inflate、body `+0` BE type ∈ `{0x40A,0x40B}`、`+4` BE magic `0x2CA4` | 只证明 v27 当前实现；来源是历史 4.9 样本，**未证明新版仍使用该算法** |
| UDP 密钥 | `udp_key_provider` 默认经 `libapollo_base+0x77C460` 容器链取运行时 key，并支持 `DFM_SGAME_PAYLOAD_KEY` 显式覆盖 | 未确认新版 libapollo 容器结构或取 key 链未变，禁止直接套用 |
| 坐标解密 | `coord_decrypt.cpp` / `BridgeLocator.h` / `ExecuteDec.h` 中 MODE/函数指针/锚点与候选验证、Unicorn 模拟属于 v27 工程链 | 新版仅有相似组件字样/导入线索，未证实业务调用点或偏移；不改坐标代码 |
| 来源备注 | 头注释说明移植自历史大肥鱼 4.9；更早工程历史还出现过 payload.so 的来源歧义，未解决的不当作确证 | 不把历史结论外推新版，不伪造新版结论 |

## 4. 本轮实际落地

- 仅修改 `jni/include/decrypt/udp_packet_decoder.h` 的过期注释：把 2091 更正为旧错误实现的中间量，写出实际校验公式，纠正 type/magic 顺序说明，并标注 v28 未证实新版。
- 未改 `udp_packet_decoder.cpp`、`udp_key_provider.cpp`、`coord_decrypt.cpp`、`BridgeLocator.h`、`ExecuteDec.h` 的任何算法/偏移；UDP 仍默认关闭、不走内核 ioctl，坐标/UDP/外部模拟解密仍只读游戏内存。
- 未把新版样本复制进仓库、嵌入产物或提交日志；只记录公开可复核的哈希与结构事实。

## 5. 下一步（需要新证据，不在本轮声称完成）

1. 静态：从新增 `process_vm_readv` 的 GOT/PLT 或导入调用者反向追溯；对齐新旧入口 `init` 的调用图，查 `.text2` 引用者，寻找新版解密注册/快照函数实际调用链。
2. 静态：对候选函数做控制流/常量比对，先证实包头常量、校验多项式、表结构或密钥节点链，再谈偏移迁移。
3. 动态：在单独授权的真机环境下验证新版密钥链、抓取合法控制样本、比对包解密结果；不得在未核实前将旧样本偏移/密钥布局直接套到新版。

## 6. 复核入口

本轮离线使用 NDK 自带 ELF 读取工具（只读 header/notes/dynsym，不启动样本），并辅以静态反汇编/熵/字符串检查。基本复核命令示例：

```powershell
$ndkBin = "E:\dsh\tools\android-ndk\android-ndk-r27d\toolchains\llvm\prebuilt\windows-x86_64\bin"
& "$ndkBin\llvm-readelf.exe" -h -n "C:\Users\a'd'mie\Downloads\测试.sh"
& "$ndkBin\llvm-readelf.exe" --dyn-syms "C:\Users\a'd'mie\Downloads\测试.sh"
```

最终以实际文件哈希、字节与工具原始输出为准；本文不包含任何“新版算法已破解/已兼容”的结论。
