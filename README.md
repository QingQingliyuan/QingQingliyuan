# QingQingliyuan Android Kernel (DFM ESP)

Android arm64 user-mode overlay kernel for `com.tencent.tmgp.dfm`, built with the
Android NDK. UI: ImGui (SurfaceFlinger overlay). Data path: external driver
(kernel module) `read_process` / `execute_pacga`.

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
- v40 breakpoint-decrypt research (branch only, **not wired**): [NOTES_v40_breakpoint_decrypt.md](NOTES_v40_breakpoint_decrypt.md) — static notes on the `0xc220f8` SIGTRAP breakpoint-decrypt callback (STATE offsets, stack-slice decode, hash-table store) and the TwT hardware-breakpoint ABI field map (`bp_user_pt_regs`/`bp_hit_item`).

## Logs

`/sdcard/QingQingliyuan_emu.log`, logcat tag `QingQingliyuanEmu`.

Key lines: `objects-scan HIT/MISS`, `ULevel 数组链命中`,
`GWorld 槽命中`, `init_game OK`, `globals: GNames(...) OK/BAD`.

## Decrypt

Default off. The decrypt page offers: off / coordinate decrypt / UDP decrypt /
external emulation decrypt (Unicorn + PACGA oracle).

v40 (branch only, not wired): [NOTES_v40_breakpoint_decrypt.md](NOTES_v40_breakpoint_decrypt.md)
— static notes on the `0xc220f8` SIGTRAP breakpoint-decrypt callback and its
TwT hardware-breakpoint ABI field map. No decrypt_method value or UI entry is added.