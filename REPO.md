# REPO.md

- 仓库：https://github.com/QingQingliyuan/QingQingliyuan
- 默认分支：main
- 最近集成分支：feat/breakpoint-decrypt-run（v105 新支路 @ 71c453f）；main 仍为主之路 v86（断点解密3，8cf38e6）
- 最近更新：2027-01-02（v105；Release v105-20270102 含 断点解密3 main-v86 与 断点解密3 v105 新支路双版本）
- 当前版本要点：
  - v105 自适应额外断点：主断点固定 GameThread，主线程连续 2s 零命中才挂 RenderThread/TaskGraphNP 额外断点，主线程恢复命中或额外线程 5s 零命中即卸载（15s 冷却）；每句柄每帧命中处理上限 QQLY_BP_MAX_HITS_PER_FRAME（默认 1024）；去掉 /sdcard 明文品牌文件路径；qql_boot.sh 优先 ksud/magiskpolicy sepolicy 规则再回退 setenforce 切换（QQLY_NO_SETENFORCE_FALLBACK=1 关闭回退）；twt_kpm.c 内核日志默认静默。
  - v104 删除断点解密1/2 不可达代码并拆分单元（bp_internal.h / bp_coord_table.cpp / bp_sample.cpp / breakpoint_decrypt.cpp）；采集停摆时 Last-Good Hold 改为 1.5s 时间窗（idle_hold 计数 + capture idle 告警）；每句柄命中计数修正并统计丢失（lost=）；Mesh/Root 明文 30m 交叉校验；主机自测 tests/bp_prefer_plain_test.cpp、tests/bp_idle_hold_test.cpp。
  - v99 要点仍有效：采集点 libUE4+0x10451E40（x20/Q0）；Mesh/Root 明文可用时不走断点表；65536 槽坐标表；死亡过滤；队伍粘滞。
- 可观测足迹审计（反重力 Hydrogen Medium 产出）：E:\dsh\_work\df_decrypt_20261226\ag_stealth\report.md（adb_enabled/开发者选项、/dev/uinput 虚拟输入设备、SurfaceFlinger 图层名、进程名等为剩余高/中风险项）。
- 本地工程目录：E:\dsh\_work\df_decrypt_20261226\repo_sigtrap（新支路）；repo_qing（main）
- 成品二进制：C:\Users\a'd'mie\Downloads\QingQingliyuan.tf.v105（断点解密3 新支路，CI 产物）、QingQingliyuan.tf.main-v86（主之路）（不入库，Release 可下载）
- 构建：powershell -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot E:\dsh\tools\android-ndk\android-ndk-r27d
- 主机自测：g++ -std=c++17 -Ijni/include -Ijni/src tests/bp_idle_hold_test.cpp jni/src/decrypt/bp_coord_table.cpp jni/src/decrypt/bp_sample.cpp（mingw：E:\dsh\tools\mingw64\bin）
- CI 发布：gh workflow run android-native.yml --ref feat/breakpoint-decrypt-run -f release_tag=v<N>-<yyyyMMdd>
- 内核模块源码：kpm/twt_kpm.c、kpm/kpm_build.ps1（kpm/*.kpm 与 *.o 是构建产物，不入库）
- 无 adb 平板控制通道（不入库）：平板 /data/adb/service.d/qql_agent.sh 开机启动 /data/adb/AXIOM/qql/qql_agent（TCP 8022，token 文件 qql_agent.token）；PC 端 E:\dsh\tools\qqlctl\qqlctl.py（ping / sh / run <脚本> / shot / tap / swipe / pull / push），host.txt 为平板 Wi-Fi 地址。
