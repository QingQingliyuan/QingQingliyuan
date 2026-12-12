# REPO

- Remote: https://github.com/QingQingliyuan/jojo-enen-20261212-2121
- Default branch: main
- Visibility: private
- Last backup: 2026-12-13 03:30 (v18: 修 v17 掉帧 + 桥定位放宽)
- v16b source commit: e0328c8
- v17 source commit: c9d98d8
- Releases: v13-20261213 / v14-20261213 / v15-20261213 / v16-20261213 / v17-20261213 / v18-20261213

Update流程: 直接 `git add -A && git commit && git push origin main`。
构建: `.\build.ps1 -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"` → `libs\arm64-v8a\JoJo`。
构建产物（obj/、libs/arm64-v8a/JoJo）与 *.bak-* 已在 .gitignore 排除。

## v18 产物

| 文件 | 大小 | sha256 |
|---|---|---|
| `libs\arm64-v8a\JoJo` | 12746216 | `4CF099388C02CC05715C07E15F95192F88B7DBC6E4CB2EB71C4E25BF8C1FB6A8` |
| `libs\arm64-v8a\JoJo.sh` | 2,560 | `EA5961A8D3671414279F7B42A10C57AAE77FA495338DB9C690A4712DCE0039DE` |