# REPO.md

- 仓库：https://github.com/QingQingliyuan/QingQingliyuan
- 默认分支：main
- 最近发布：2026-12-25 (v37)
- 发布 commit：66b4690c0f99e47dac5c0734b34aa1a7917f1c5f
- 最近 tag：v37-20261225
- 最近 Release：https://github.com/QingQingliyuan/QingQingliyuan/releases/tag/v37-20261225
- v37 入口：从参考构建「大肥鱼粥 5.8」移植 UDP 解密参数 —— 新增消息类型 0x43F（与 0x40A 共用分支与 0x20 固定头），解码器 / 坐标表 / 面板统计全链路接入；其余参数（0x00000B00 包魔数、0x2CA4 子魔数、1300 记录上限、8000 明文上限、raw deflate wbits=-15、recvfrom(fd,buf,0x400) 抓包方式）逐条核对与 5.8 一致，无需改动。
- v36 入口：UDP 内核抓包重启修复（142 号 reboot syscall 握手三重门禁）、外部模拟解密失败原因落日志、普通坐标解密按完整 FEncHandler 拦密文。
- v33：面板最小化悬浮球、FOV 分轴投影与「视野校准」滑条、解密阶段诊断与组件地址注入、水印行距修复。v32 为 UI 全面重构；v31 见 NOTES_v31.md。
- 历史仓库名：jojo-enen-20261212-2121 → 已重命名为 QingQingliyuan（GitHub 自动 301 跳转）
- 本地工程目录：E:\dsh\QingQingliyuan
