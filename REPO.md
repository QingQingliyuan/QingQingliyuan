# REPO

- Remote: https://github.com/QingQingliyuan/jojo-enen-20261212-2121
- Default branch: main
- Visibility: private
- Last backup: 2026-12-13 03:05 (v17: 候选验证收紧 + 方法内 madd + 代码段兜底)
- v10 source commit: 16eb61a
- v14 source commit: 38fbe5d
- v15 source commit: 3e4e269
- v16 source commit: 5139024
- v16b source commit: e0328c8
- Releases: v9-20261212 / v10-20261212 / v12-20261212 / v13-20261213 / v14-20261213 / v15-20261213 / v16-20261213 / v17-20261213

Update流程: 直接 `git add -A && git commit && git push origin main`。
构建: `.\build.ps1 -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"` → `libs\arm64-v8a\JoJo`。
构建产物（obj/、libs/arm64-v8a/JoJo）与 *.bak-* 已在 .gitignore 排除。

## v17 产物

| 文件 | 大小 | sha256 |
|---|---|---|
| `libs\arm64-v8a\JoJo` | 12742416 | `250D354A8BBCD5213FBB082C4CF29097D446A1198361CA51AD4787F01A273D34` |
| `libs\arm64-v8a\JoJo.sh` | 2,560 | `EA5961A8D3671414279F7B42A10C57AAE77FA495338DB9C690A4712DCE0039DE` |