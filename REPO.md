# REPO

- Remote: https://github.com/QingQingliyuan/jojo-enen-20261212-2121
- Default branch: main
- Visibility: private
- Last backup: 2026-12-13 06:22 (v22: 改名 QingQingliyuan + 投影塌缩修复 + 零 syscall 抓包)
- v22 source commit: cf2d4e4
- Releases: v13 / v14 / v15 / v16 / v17 / v18 / v19 / v20 / v21 / v22-20261213

Update流程: 直接 `git add -A && git commit && git push origin main`。
构建: `.\build.ps1 -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"` → `libs\arm64-v8a\JoJo`。
构建产物（obj/、libs/arm64-v8a/JoJo）与 *.bak-* 已在 .gitignore 排除。

## v22 产物

| 文件 | 大小 | sha256 |
|---|---|---|
| `libs\arm64-v8a\JoJo` | 12760968 | `BBFBAA2A2DD2266E38CFFDB0144B323F7FC0A8F2B0FC20E68DD8502187D175BA` |
| `libs\arm64-v8a\JoJo.sh` | 2560 | `EA5961A8D3671414279F7B42A10C57AAE77FA495338DB9C690A4712DCE0039DE` |

## v22 关键改动

1. 内核改名：UI 窗口标题 / 左下角水印 / 日志 tag 全部 `QingQingliyuan`（`JoJo内核` 已零残留）。
2. 投影塌缩修复：`Project()` 相机后方点推到屏幕外；POV 真伪硬门（距离 + ControlRotation 一致性 + 帧间抖动）。
3. 零 syscall 抓包：移除 `syscall(142, 魔数...)`；无内核 fd 直接用户态 AF_PACKET。
4. AF_PACKET 多网卡 socket + 端口过滤自动放开。
