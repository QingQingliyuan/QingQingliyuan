# QingQingliyuan Android Kernel (DFM ESP)

Android arm64 user-mode overlay kernel for `com.tencent.tmgp.dfm`, built with the
Android NDK. UI: ImGui (SurfaceFlinger overlay). Data path: external driver
(kernel module) `read_process` / `execute_pacga`.

## Version and verification scope

[REPO.md](REPO.md) records the v86 integration. The v40 notes and the older
runtime descriptions below describe those releases. The experiment introduced
in PR #5 was reverted in PR #6. The Git trees at `8cf38e6` and `0650b39` are
identical. Historical device results do not establish the behavior of a new build.

## Common component tests

Run these checks from the repository root on Linux with GNU Make and a C++17
compiler. The second command requires AddressSanitizer and UndefinedBehaviorSanitizer.

```sh
make -C tests/common -j4 check
make -C tests/common -j4 SANITIZE=1 check
```

The tests cover file, string and vector helpers, ImGui widgets, texture loading
and resource cleanup. They use the bundled ImGui and stb_image sources with a
test window and renderer. They do not run the Android application, hardware
graphics backends, kernel modules or breakpoint code.

## Layout

```
jni/
  include/Android_draw/   offsets, UE helpers, ESP headers
  src/Android_draw/       game runtime, ESP/aimbot/loot, world locator
  src/emu/                emulator runtime, Unicorn-backed external decrypt
  src/decrypt/            coordinate/UDP decrypt pipelines
  libs/arm64-v8a/*.a      vendored static deps (unicorn, embree4, freetype)
  vendor/, third_party/   vendored sources
build.ps1 / build.bat     NDK build wrapper
```

## Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 `
  -NdkRoot "E:\dsh\tools\android-ndk\android-ndk-r27d"
```

Output: `libs/arm64-v8a/QingQingliyuan` (arm64-v8a executable).

## Season 2026-12 SDK calibration (v4)

Offsets were replaced wholesale with the current-season SDK dump
(`com.tencent.tmgp.dfm`), no dual-profile switching:

| Item | Offset |
|---|---|
| GNames (FNamePool) | `0x200f7d00` (Stride=2, BlocksBit=18) |
| UObjectArray (FUObjectArray) | `0x2011eb58` |
| ObjObjects | `+0x10` |
| NativeAndroidApp | `0x1f627b80` |
| GWorld / GEngine | none in SDK (`Couldn't find refrence to GWorld`) |

Runtime behavior:

- **Actors (v28)**: `GetActors` keeps its snapshot API but enumeration runs in a
  background worker; the render thread adopts a matching snapshot or keeps the
  previous one while a refresh is in flight. Snapshots older than 5 s are not
  exposed. The GObjects fallback only requests the existing background rescan.
- **World**: cached global slot -> `FUObjectArray` enumeration (find a `UWorld`
  whose `+0xF8` is a readable `PersistentLevel` and `Level+0xA8` points back to
  it) -> legacy libUE4 RW slot scan as the last resort. The resolved pointer is
  re-validated once per second.
- **Level actors**: `ULevel::ActorCluster(0xC8)` -> `Actors(0x28/0x30)` first,
  with `0x98` and `0x1F0` chains as automatic fallbacks; the working chain is
  cached and logged.
- **Names**: `BlocksBit=18` by default, auto-switch to 15 when the decoded name
  is not printable; the choice is cached.

## Version notes

- v29 (2026-12-19): [NOTES_v29.md](NOTES_v29.md) — batch camera POV scan (384 -> 1 ioctl/frame), async `ValidateWorld`, `init_game` scan contention guard, 64 KB chunked + throttled `FindGWorldSlots` with early abort.
- v28 (2026-12-19): [NOTES_v28.md](NOTES_v28.md) — async actor snapshots, less render-thread I/O, no sync GObjects fallback.
- v28 decrypt research: [DECRYPT_DIFF_v28.md](DECRYPT_DIFF_v28.md) — static comparison with the newer external ELF; no new algorithm claimed.
- v40 breakpoint-decrypt (**wired**, `decrypt_method=4`): [NOTES_v40_breakpoint_decrypt.md](NOTES_v40_breakpoint_decrypt.md) — TwT hardware exec breakpoint on the libUE4 target-function signature → hit record → stack-slice decode → coordinate table; UI 解密页 → 解密方式 → 断点解密 (manual, default off).

## Logs

`/sdcard/QingQingliyuan_emu.log`, logcat tag `QingQingliyuanEmu`.

Key lines: `objects-scan HIT/MISS`, `ULevel 数组链命中`,
`GWorld 槽命中`, `init_game OK`, `globals: GNames(...) OK/BAD`.

## Decrypt (v40 historical notes)

Default off. The decrypt page offers: off / coordinate decrypt / UDP decrypt /
external emulation decrypt (Unicorn + PACGA oracle) / breakpoint decrypt (v40, TwT HW BP).

v40 breakpoint-decrypt: [NOTES_v40_breakpoint_decrypt.md](NOTES_v40_breakpoint_decrypt.md)
— select 解密页 → 解密方式 → 断点解密. It is not auto-enabled; it needs the TwT driver
BP_* ABI. See the notes for unresolved runtime questions; not device-validated yet.
