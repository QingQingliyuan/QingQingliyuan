# REPO.md

- 仓库：https://github.com/QingQingliyuan/QingQingliyuan
- 默认分支：main
- 最近集成分支：feat/breakpoint-decrypt-run（v106 新支路 @ 4e2d821）；main 仍为主之路 v86（断点解密3，8cf38e6）
- 最近更新：2027-01-02（v106；Release v106-20270102 含 main-v86(bp3) 与 v106 新支路(bp4) 双版本）
- 当前版本要点：
  - v106 外部模拟解密·动态取钥（decrypt_method=8，无断点、不写游戏内存）：读 libUE4+0x200beb60 decryptFn / +0x200beb68 mode，工作线程每 40ms 对采样层登记的密文组件用 Unicorn 按真实调用约定（X0=组件+0x238，Q0=密文）跑 decryptFn，Q0 低 12B 经 IsValidWorldCoord 后写入断点解密3 同一张坐标表；UI 下拉第 6 项 + 状态卡；心跳 `method=8 dynkey:...`。真机未验证。
  - UDP 路线取证（NOTES_v106_dynkey.md §二）：libtersafe 本版导出 tss_sdk_encryptpacket@0x1CE100/decryptpacket@0x1CE480，但其 20B 头格式与旧 0x00000B00/RC4 头在真机第 13 把原始流均 0 命中。按 sll_pkttype 纠正方向后：服务器→客户端坐标流（43447→39401）是高熵密文（熵 8.00、首字节低 5 位恒 0、尾 `…0000000c`），客户端上行是明文——本版 UDP 需要 key。只读取钥路线：断点挂 libc recvfrom → libUE4 接收链 → 解密函数入口读 x0..x7 取 key → Unicorn/纯算法解密 → UE4 复制流解析；真人 RepMovement 仍是 ACE 密文，复用 dynkey。
- v105 自适应额外断点：主断点固定 GameThread，主线程连续 2s 零命中才挂 RenderThread/TaskGraphNP 额外断点，主线程恢复命中或额外线程 5s 零命中即卸载（15s 冷却）；每句柄每帧命中处理上限 QQLY_BP_MAX_HITS_PER_FRAME（默认 1024）；去掉 /sdcard 明文品牌文件路径；qql_boot.sh 优先 ksud/magiskpolicy sepolicy 规则再回退 setenforce 切换（QQLY_NO_SETENFORCE_FALLBACK=1 关闭回退）；twt_kpm.c 内核日志默认静默。
  - v104 删除断点解密1/2 不可达代码并拆分单元（bp_internal.h / bp_coord_table.cpp / bp_sample.cpp / breakpoint_decrypt.cpp）；采集停摆时 Last-Good Hold 改为 1.5s 时间窗（idle_hold 计数 + capture idle 告警）；每句柄命中计数修正并统计丢失（lost=）；Mesh/Root 明文 30m 交叉校验；主机自测 tests/bp_prefer_plain_test.cpp、tests/bp_idle_hold_test.cpp。
  - v99 要点仍有效：采集点 libUE4+0x10451E40（x20/Q0）；Mesh/Root 明文可用时不走断点表；65536 槽坐标表；死亡过滤；队伍粘滞。
- 可观测足迹审计（反重力 Hydrogen Medium 产出）：E:\dsh\_work\df_decrypt_20261226\ag_stealth\report.md（adb_enabled/开发者选项、/dev/uinput 虚拟输入设备、SurfaceFlinger 图层名、进程名等为剩余高/中风险项）。
- 本地工程目录：E:\dsh\_work\df_decrypt_20261226\repo_sigtrap（新支路）；repo_qing（main）
- 成品二进制：C:\Users\a'd'mie\Downloads\QingQingliyuan.tf.v106（动态取钥 method=8 新支路，13,115,520 B，sha256 029a18c0b003c5bce1746480c97f5f99d81d940121a0f575ac54bd41dc449551）、QingQingliyuan.tf.v105、QingQingliyuan.tf.main-v86（不入库，Release 可下载）
- 构建：powershell -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot E:\dsh\tools\android-ndk\android-ndk-r27d
- 主机自测：g++ -std=c++17 -Ijni/include -Ijni/src tests/bp_idle_hold_test.cpp jni/src/decrypt/bp_coord_table.cpp jni/src/decrypt/bp_sample.cpp（mingw：E:\dsh\tools\mingw64\bin）
- CI 发布：gh workflow run android-native.yml --ref feat/breakpoint-decrypt-run -f release_tag=v<N>-<yyyyMMdd>
- 内核模块源码：kpm/twt_kpm.c、kpm/kpm_build.ps1（kpm/*.kpm 与 *.o 是构建产物，不入库）
- 无 adb 平板控制通道（不入库）：平板 /data/adb/service.d/qql_agent.sh 开机启动 /data/adb/AXIOM/qql/qql_agent（TCP 8022，token 文件 qql_agent.token）；PC 端 E:\dsh\tools\qqlctl\qqlctl.py（ping / sh / run <脚本> / shot / tap / swipe / pull / push），host.txt 为平板 Wi-Fi 地址。
