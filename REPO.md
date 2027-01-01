# REPO.md

- 仓库：https://github.com/QingQingliyuan/QingQingliyuan
- 默认分支：main
- 最近集成分支：feat/breakpoint-decrypt-run（v99 新支路 @ 61925c8）；main 仍为主之路 v86（断点解密3，8cf38e6）
- 最近更新：2027-01-01（v99；Release v99-20270101 含 断点解密3 main-v86 与 断点解密4 v99 双版本）
- 当前版本要点：v99 断点采集回到 libUE4+0x10451E40（x20/Q0）；Mesh/Root 明文可用时不走断点表；65536 槽坐标表；死亡过滤；队伍粘滞；下拉只保留断点解密3/4。
- 本地工程目录：E:\dsh\_work\df_decrypt_20261226\repo_sigtrap（新支路）；repo_qing（main）
- 成品二进制：C:\Users\a'd'mie\Downloads\QingQingliyuan.tf.v99（断点解密4）、QingQingliyuan.tf.main-v86（断点解密3）（不入库，Release 可下载）
- 构建：powershell -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot E:\dsh\tools\android-ndk\android-ndk-r27d
- 内核模块源码：kpm/twt_kpm.c、kpm/kpm_build.ps1（kpm/*.kpm 与 *.o 是构建产物，不入库）
