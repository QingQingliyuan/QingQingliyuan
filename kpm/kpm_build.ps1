param(
    [string]$KP = "E:\dsh\tools\kpatch-sdk",
    [string]$NDK = "E:\dsh\tools\android-ndk\android-ndk-r27d",
    [string]$SourceFile = "twt_kpm.c",
    [string]$OutFile = "twt_hwbp.kpm"
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$bin = Join-Path $NDK "toolchains\llvm\prebuilt\windows-x86_64\bin"
$clangExe = Join-Path $bin "clang.exe"
$ldExe = Join-Path $bin "ld.lld.exe"
if (-not (Test-Path $clangExe)) { throw "clang not found: $clangExe" }
if (-not (Test-Path (Join-Path $KP "kernel\include\kpmodule.h"))) { throw "KernelPatch SDK not found: $KP" }

$inc = @(
    "-I$KP\kernel",
    "-I$KP\kernel\include",
    "-I$KP\kernel\patch\include",
    "-I$KP\kernel\linux\include",
    "-I$KP\kernel\linux\arch\arm64\include",
    "-I$KP\kernel\linux\tools\arch\arm64\include"
)
$cflags = @(
    "--target=aarch64-none-elf", "-Os", "-ffreestanding", "-nostdinc", "-fno-PIC",
    "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables", "-fno-jump-tables", "-mno-outline-atomics",
    "-mcmodel=large", "-fno-common"
) + $inc

$srcPath = Join-Path $here $SourceFile
$objPath = Join-Path $here (($SourceFile -replace "\.c$", "") + ".o")
$kpmPath = Join-Path $here $OutFile

& $clangExe @cflags -c -o $objPath $srcPath
if ($LASTEXITCODE -ne 0) { throw "compile failed" }
& $ldExe -r -o $kpmPath $objPath
if ($LASTEXITCODE -ne 0) { throw "link failed" }

$size = (Get-Item $kpmPath).Length
$sha = (Get-FileHash $kpmPath -Algorithm SHA256).Hash.ToLower()
Write-Host ("OK: {0} ({1} bytes) sha256={2}" -f $kpmPath, $size, $sha)
