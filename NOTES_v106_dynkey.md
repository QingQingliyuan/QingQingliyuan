# v106（2027-01-02）— 外部模拟解密·动态取钥（无断点，decrypt_method=8）+ UDP 路线只读取证

## 一、路径一：动态取钥（`jni/src/emu/dynkey_decrypt.*`）

**不装任何硬件断点**（全程不调用 `twt_bp_*`），**不写游戏内存**（只读驱动读 + Unicorn 内部内存）：

1. 读 `libUE4+0x200beb60` 取 `decryptFn`（每进程动态，位于 ACE 匿名 RWX 区），`+0x200beb68` 读 `mode`（==2 才解密）。
   这两个槽来自断点解密3 的静态分析（v52）：`0x10451CFC ldur q0,[x0,#-0x18]` → `0x10451E3C blr x8` → `0x10451E40 b`，`x0 = component+0x238`。
2. 采样层（`bp_sample.cpp`）在坐标表「无记录 / 记录 >120ms」时，把 Root/Mesh 组件登记到固定槽队列（`EnqueueEncryptedComponent`）。
3. 工作线程（40ms 节拍）读 `component+0x220` 16B 密文与 `+0x238` handler；handler 非密文态直接跳过。
4. Unicorn 按真实调用约定运行 `decryptFn`：`X0=component+0x238`、`Q0=密文`、`LR=蹦床`、`SP=0x7FF00000`、`TPIDR_EL0=GameThread TLS`；
   返回后取 Q0 低 12B = 明文平移，经 `IsValidWorldCoord` 校验，再按断点解密3 **同一套四键**写入同一张坐标表（`StoreEmulatedCoordinate`），
   下游跳变抑制 / Last-Good Hold / 30m 明文交叉校验 / 队伍粘滞 / 绘制全部复用。
5. Unicorn 侧复用 method=3 已验证原语：懒映射（数据页每轮失效、代码页保留）、MRS 钩子（CTR/CNTFRQ/CNTVCT 用宿主值）、
   PACGA 逐地址钩子（代码页映射时扫描 `0x9AC03000` 形态；TwT EXEC_PACGA 预言机，否则 `pauth_computepac`）、SVC 只模拟 getpid/gettid。
6. 密文未变时 400ms 内复用上次结果（不重跑）；连续 3 次失败进入 2s 退避；单次模拟上限 20ms / 4M 指令。

接线：`config.h`（`decrypt_method` 上限 8，`emu_dynkey` 派生开关）、`draw_runtime.cpp`（下拉第 6 项 + 状态卡）、
`main.cpp`（`emu::dynkey::Tick` + 心跳 `method=8 dynkey:...`）、`dfm_player_esp.cpp`（进入坐标表路径；来源按「外部模拟解密」统计）、
`emu_runtime.{h,cpp}`（导出 `ConfigureDriverBridge` / `FindGameThreadTid`）。

验证：NDK clang `-fsyntax-only` 8 个单元 exit=0；主机自测 `bp_idle_hold_test` / `bp_prefer_plain_test` 均 `SELFTEST PASS`。
**真机未验证**（进局后看 `dynkey: OK#n comp=… -> plain=(…)`、心跳 `e=` 解出 / `r=` 失败 / `s=` 入表）。

## 二、路径二（UDP 取钥）只读取证结论

1. **libtersafe（TP2）在本版确实加载**（`/data/app/…/lib/arm64/libtersafe.so`，5,731,816 B，sha256 `A84CEEEF…7AF53`），且**导出**：
   `tss_sdk_encryptpacket@@TERSAFE @0x1CE100`、`tss_sdk_decryptpacket @0x1CE480`、`tss_sdk_gen_session_data @0x1D8C58`、
   `tss_sdk_set_token @0x1D8760`、`tss_sdk_wait_verify @0x1D920C`。互联网资料里的 `0x001d0254` 等偏移是别的版本，**必须按 dynsym 名字解析**。
2. 两个导出函数都是 OLLVM 扁平化的薄包装，只收一个结构体指针 `x0=info`：
   - encrypt：`info+0x4` 数据指针、`+0xC` 长度、`+0x10` 上下文/密钥指针、`+0x18` 输出长度 → 调 `0x4A3E7C(data, len, ctx, &outLen)`；
   - decrypt：`info+0x0` 数据指针、`+0x8` 长度、`+0xC` 上下文指针、`+0x14` 输出长度 → 调 `0x4A4178(data, len, ctx, &outLen)`。
   `0x4A4178` 解析的包格式：**20B 头（BE32@+8、+0xC、+0x10=payload 长度）+ payload + 4B BE 尾**，payload ≤ 0x7FFE；密码层在 `0x4A42F4`，256 项表流式，密钥来自 `ctx`。
3. **但第 13 把真机原始流（`qql_udp_raw2_m13a/b.bin`，12,820 + 28,300 条）里这种格式命中率 0%**（主数据流 43447↔39401、辅助流 48314↔10096 均为 0）。
   旧 `udp_packet_decoder` 的 `0x00000B00` 头 + libapollo RC4 密钥链在本版同样为 0（`magic=0 key=none`）。→ **libtersafe / libapollo 取钥路线在本版不成立。**
4. **方向判定（纠正，按 meta[1]=sll_pkttype：0=PACKET_HOST 收，4=PACKET_OUTGOING 发）**：`43447→39401`（pkttype=0）是**服务器→客户端**，
   `39401→43447`（pkttype=4）是客户端→服务器。此前把两者标反，得出过「s2c 明文、无需密钥」的错误结论，已作废。
5. **服务器→客户端坐标复制流是高熵密文**：按大小分类，200B 以上 7149 条包体 [16:] 熵 8.00、0x00 占比 0.5%，最大 3876B；
   首字节 ∈ {00,20,40,…,E0}（低 5 位恒 0，3 位标志字段），尾 5 字节形如 `0a 00 00 00 0c`。客户端→服务器（11538 条，≤865B）是低熵明文（ack/移动）。
   → 本版 UDP 坐标流确实加密、**需要 key**；旧 `0x00000B00`+RC4 头与 libtersafe tss 20B 头均 0 命中，是另一套封装。
6. 只读取钥路线（不写内存）：(a) 硬件断点挂 libc `recvfrom`（dynsym 解析），记录 `lr` 得到 libUE4 的 `FSocketBSD::RecvFrom`/`UIpConnection::LowLevelRecv` 调用点；
   (b) 在 `UNetConnection::ReceivedRawPacket` 入口挂断点，对比 recv 时与该入口时的缓冲区内容，确定解密发生在哪一层；
   (c) 对解密函数入口挂断点，记录 `x0..x7/sp` 并只读读取指针参数 → key 指针/长度 + 「密文→明文」对照样本；
   (d) 先复用路径一的 Unicorn 框架直接运行该函数，再用对照样本做纯算法复刻；明文按 UE4 复制流解析（PacketNotify → bunch → ActorChannel → RepMovement），
   真人 RepMovement 在内存仍是 ACE 密文（`(-a,+a,-(a+816))`），该层继续复用路径一 dynkey（`x0=actor+0xC0`、Q0=`[actor+0xB4]`）。
7. 可选的只读加速点（允许断点时）：`AActor::OnRep_ReplicatedMovement` 位于 `libUE4+0x1043F744`（v24 静态），硬件执行断点命中时 `x0=actor`，
   读 `actor+0xB4/+0xC0` 即得「密文 + handler」，再交 dynkey 解密；全程不写内存。

## 三、只读约束审计

两条新路径均无 `process_vm_writev` / `pwrite` / `driver->write` / `PTRACE_POKE` / `twt_write`（grep 0 命中）；
路径一不安装断点；路径二若用断点，只用 CPU 调试寄存器（`twt_bp_*`），不改目标进程内存。
