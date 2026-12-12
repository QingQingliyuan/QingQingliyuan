# REPO

- Remote: https://github.com/QingQingliyuan/jojo-enen-20261212-2121
- Default branch: main
- Visibility: private
- Last backup: 2026-12-13 02:20 (v16b: JoJo.sh = 通用 ELF 执行器)
- v10 source commit: 16eb61a
- v14 source commit: 38fbe5d
- v15 source commit: 3e4e269
- v16 source commit: 5139024
- Releases: v9-20261212 / v10-20261212 / v12-20261212 / v13-20261213 / v14-20261213 / v15-20261213 / v16-20261213

Update流程: 直接 `git add -A && git commit && git push origin main`。
构建: `.\build.ps1 -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"` → `libs\arm64-v8a\JoJo`。
构建产物（obj/、libs/arm64-v8a/JoJo）与 *.bak-* 已在 .gitignore 排除。
