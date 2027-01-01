# REPO.md

- 仓库：https://github.com/QingQingliyuan/QingQingliyuan
- 默认分支：main
- 最近集成分支：feat/breakpoint-decrypt-run（v104 新支路 @ 5429448）；main 仍为主之路 v86（断点解密3，8cf38e6）
- 最近更新：2027-01-01（v104；Release v104-20270101 含 断点解密3 main-v86 与 断点解密3 v104 新支路双版本）
- 当前版本要点：v104 删除断点解密1/2 不可达代码并拆分单元（bp_internal.h / bp_coord_table.cpp / bp_sample.cpp / breakpoint_decrypt.cpp）；
  采集停摆时 Last-Good Hold 改为 1.5s 时间窗（idle_hold 计数 + capture idle 告警）；每句柄命中计数修正并统计丢失（lost=）；
  Mesh/Root 明文 30m 交叉校验（不一致且有新鲜表记录时改用表值）；主机自测 tests/bp_prefer_plain_test.cpp、tests/bp_idle_hold_test.cpp。
  v99 要点仍有效：采集点 libUE4+0x10451E40（x20/Q0）；Mesh/Root 明文可用时不走断点表；65536 槽坐标表；死亡过滤；队伍粘滞。
- 本地工程目录：E:\dsh\_work\df_decrypt_20261226\repo_sigtrap（新支路）；repo_qing（main）
- 成品二进制：C:\Users\a'd'mie\Downloads\QingQingliyuan.tf.v104（断点解密3 新支路，CI 产物 SHA256 8fab08f5…bac0ce）、QingQingliyuan.tf.main-v86（主之路）（不入库，Release 可下载）
- 构建：powershell -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot E:\dsh\tools\android-ndk\android-ndk-r27d
- 主机自测：g++ -std=c++17 -Ijni/include -Ijni/src tests/bp_idle_hold_test.cpp jni/src/decrypt/bp_coord_table.cpp jni/src/decrypt/bp_sample.cpp（mingw：E:\dsh\tools\mingw64\bin）
- CI 发布：gh workflow run android-native.yml --ref feat/breakpoint-decrypt-run -f release_tag=v<N>-<yyyyMMdd>
- 内核模块源码：kpm/twt_kpm.c、kpm/kpm_build.ps1（kpm/*.kpm 与 *.o 是构建产物，不入库）
