[CmdletBinding()]
param(
    [string]$NdkRoot,
    [int]$Jobs = 0,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

function Find-NdkRoot {
    param([string]$RequestedRoot)

    $candidates = [System.Collections.Generic.List[string]]::new()
    if ($RequestedRoot) {
        $candidates.Add($RequestedRoot)
    }

    @($env:ANDROID_NDK_ROOT, $env:ANDROID_NDK_HOME, $env:ANDROID_NDK) |
        Where-Object { $_ } |
        ForEach-Object { $candidates.Add($_) }

    foreach ($sdkRoot in @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME)) {
        if (-not $sdkRoot) {
            continue
        }
        $ndkDirectory = Join-Path $sdkRoot "ndk"
        if (Test-Path -LiteralPath $ndkDirectory) {
            Get-ChildItem -LiteralPath $ndkDirectory -Directory |
                Sort-Object Name -Descending |
                ForEach-Object { $candidates.Add($_.FullName) }
        }
    }

    if ($env:LOCALAPPDATA) {
        $localSdk = Join-Path $env:LOCALAPPDATA "Android/Sdk/ndk"
        if (Test-Path -LiteralPath $localSdk) {
            Get-ChildItem -LiteralPath $localSdk -Directory |
                Sort-Object Name -Descending |
                ForEach-Object { $candidates.Add($_.FullName) }
        }
    }

    $bundledNdk = Join-Path $projectRoot "ndk"
    if (Test-Path -LiteralPath $bundledNdk) {
        Get-ChildItem -LiteralPath $bundledNdk -Directory -Filter "android-ndk-*" |
            Sort-Object Name -Descending |
            ForEach-Object { $candidates.Add($_.FullName) }
    }

    $desktop = [Environment]::GetFolderPath("Desktop")
    if ($desktop -and (Test-Path -LiteralPath $desktop)) {
        Get-ChildItem -LiteralPath $desktop -Directory -Recurse -Filter "android-ndk-*" `
            -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending |
            ForEach-Object { $candidates.Add($_.FullName) }
    }

    foreach ($candidate in $candidates) {
        $resolved = [System.IO.Path]::GetFullPath($candidate)
        $windowsBuilder = Join-Path $resolved "ndk-build.cmd"
        $unixBuilder = Join-Path $resolved "ndk-build"
        if (Test-Path -LiteralPath $windowsBuilder) {
            return @{
                Root = $resolved
                Builder = $windowsBuilder
            }
        }
        if (Test-Path -LiteralPath $unixBuilder) {
            return @{
                Root = $resolved
                Builder = $unixBuilder
            }
        }
    }

    throw "Android NDK not found. Set ANDROID_NDK_ROOT or run: .\build.ps1 -NdkRoot <ndk-directory>"
}

$ndk = Find-NdkRoot -RequestedRoot $NdkRoot
if ($Jobs -le 0) {
    $Jobs = [Environment]::ProcessorCount
}

Write-Host "NDK:     $($ndk.Root)"
Write-Host "Project: $projectRoot"

$buildArguments = @("-C", $projectRoot, "-j$Jobs")
if ($Clean) {
    & $ndk.Builder -C $projectRoot clean | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "ndk-build clean failed with exit code $LASTEXITCODE"
    }
}
$buildArguments += "all"

& $ndk.Builder @buildArguments | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "ndk-build failed with exit code $LASTEXITCODE"
}

$output = Join-Path $projectRoot "libs/arm64-v8a/QingQingliyuan"
if (-not (Test-Path -LiteralPath $output)) {
    throw "Build completed without producing $output"
}

# 每次构建都产出安卓可执行的 .sh 入口：通用 ELF 执行器。
# 它不内嵌任何版本，只负责在同目录里找可用的 ELF 并 exec：
#   1) 环境变量 QQLY_ELF / --elf 指定的路径
#   2) 与本脚本同名的文件（去掉 .sh）
#   3) 同目录最新修改的 ELF（魔数 7f 45 4c 46）
# 所以把任意版本的 ELF 换进同目录，sh 这个脚本就能跑对应版本。
$launcher = Join-Path $projectRoot "libs/arm64-v8a/QingQingliyuan.sh"
# v34: launcher content is version-independent, so every rebuild produced identical
# bytes and an unchanged hash, making it impossible to tell if it regenerated.
# Stamp build time + git short hash so each rebuild is verifiable from the header.
$buildStamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
$gitStamp = ""
try {
    $gitStamp = (& git -C $projectRoot rev-parse --short HEAD 2>$null | Select-Object -First 1)
} catch {
    $gitStamp = ""
}
if ([string]::IsNullOrWhiteSpace($gitStamp)) {
    $gitStamp = "unknown"
}
$launcherLines = @(
    '#!/system/bin/sh',
    '# QingQingliyuan launcher: starts the ELF that sits next to this script.',
    "# build: $buildStamp  git: $gitStamp",
    '# v39: ASCII only. Non-ASCII text here was mangled by the generator and left',
    '# unbalanced quotes, which made the shell abort before exec.',
    '# Optional override: QQLY_ELF=/path/to/elf sh QingQingliyuan.sh',
    'SELF=$0',
    'case "$SELF" in',
    '  */*) BASE=${SELF%/*} ;;',
    '  *)   BASE=. ;;',
    'esac',
    'BIN="${QQLY_ELF:-}"',
    'if [ -z "$BIN" ]; then',
    '  BIN="$BASE/QingQingliyuan"',
    'fi',
    'if [ ! -f "$BIN" ]; then',
    '  echo "QingQingliyuan.sh: ELF not found: $BIN"',
    '  echo "Put QingQingliyuan next to this script, or set QQLY_ELF=/path/to/elf"',
    '  exit 1',
    'fi',
    'chmod 755 "$BIN" 2>/dev/null',
    'export QQLY_DRIVER_MODE=${QQLY_DRIVER_MODE:-auto}',
    'echo "QingQingliyuan.sh: exec $BIN"',
    'exec "$BIN" "$@"'
)
[System.IO.File]::WriteAllText(
    $launcher,
    (($launcherLines -join "`n") + "`n"),
    [System.Text.UTF8Encoding]::new($false))


# v26: 每次构建重算 .sha256（与 release 资产同名同格式）。
$hashTargets = @(
    @{ File = $output;  Side = "$output.sha256" },
    @{ File = $launcher; Side = "$launcher.sha256" }
)
foreach ($target in $hashTargets) {
    $hash = (Get-FileHash -LiteralPath $target.File -Algorithm SHA256).Hash.ToLowerInvariant()
    $line = "$hash  $(Split-Path -Leaf $target.File)"
    [System.IO.File]::WriteAllText(
        $target.Side,
        ($line + "`n"),
        [System.Text.UTF8Encoding]::new($false))
    Write-Host "SHA256:  $($target.Side)"
}
$artifact = Get-Item -LiteralPath $output
Write-Host ""
Write-Host "Built:   $($artifact.FullName)"
Write-Host "Size:    $($artifact.Length) bytes"
Write-Host "Launcher: $launcher"
