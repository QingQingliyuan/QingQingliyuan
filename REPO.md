# REPO.md

- 仓库：https://github.com/QingQingliyuan/QingQingliyuan
- 默认分支：main
- 最近集成分支：main（合入 feat/kpm-hwbp 的当前真机修复版本）
- 最近更新：2027-01-01（v86）
- 当前版本要点：GameThread 断点解密固定线程；真机坐标门控、骨骼朝向、防漏绘与防闪烁；顶部人数显示避开罗盘；屏蔽队友开关与过滤重写；v86 实机验证 120 FPS。
- 本地工程目录：E:\dsh\_work\df_decrypt_20261226\repo_qing
- 成品二进制：C:\Users\a'd'mie\Downloads\QingQingliyuan.tf.v86（不入库，按需由 build.ps1 重建）
- 构建：powershell -ExecutionPolicy Bypass -File .\build.ps1 -NdkRoot E:\dsh\tools\android-ndk\android-ndk-r27d
- 内核模块源码：kpm/twt_kpm.c、kpm/kpm_build.ps1（kpm/*.kpm 与 *.o 是构建产物，不入库）
