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

    $localSdk = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"
    if (Test-Path -LiteralPath $localSdk) {
        Get-ChildItem -LiteralPath $localSdk -Directory |
            Sort-Object Name -Descending |
            ForEach-Object { $candidates.Add($_.FullName) }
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

$output = Join-Path $projectRoot "libs\arm64-v8a\QingQingliyuan"
if (-not (Test-Path -LiteralPath $output)) {
    throw "Build completed without producing $output"
}

$artifact = Get-Item -LiteralPath $output
Write-Host ""
Write-Host "Built:   $($artifact.FullName)"
Write-Host "Size:    $($artifact.Length) bytes"

