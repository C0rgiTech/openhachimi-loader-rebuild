<#
.SYNOPSIS
    Clean-room C++20 build and verification script for reconstructed HachimiLoader native suite.
.DESCRIPTION
    Configures and builds all 6 targets (pack_rcdata101.exe, upd.exe, libloader.dll,
    HachimiLoader.exe, hachimi.dll, test_loader_core.exe) using MinGW-w64 GCC + CMake + Ninja,
    then runs automated C++20 differential tests and CLI smoke tests.
#>
[CmdletBinding()]
param(
    [string]$MinGWBin = $env:MINGW_BIN,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir = Join-Path $ProjectRoot "build"

if ($MinGWBin -and (Test-Path $MinGWBin)) {
    $env:PATH = "$MinGWBin;$env:PATH"
}

if ($Clean -and (Test-Path $BuildDir)) {
    Write-Host "[loader-rebuild] Cleaning $BuildDir ..."
    Remove-Item -Recurse -Force $BuildDir
}

Push-Location $ProjectRoot
try {
    Write-Host "[loader-rebuild] Configuring CMake (Ninja, Release)..."
    & cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[loader-rebuild] Building all 6 native targets..."
    & cmake --build build -j 8
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[loader-rebuild] Running test_loader_core.exe..."
    & (Join-Path $BuildDir "test_loader_core.exe")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[loader-rebuild] Running HachimiLoader.exe --list smoke test..."
    & (Join-Path $BuildDir "HachimiLoader.exe") --list
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host ""
    Write-Host "[loader-rebuild] Built artifacts:"
    Get-ChildItem $BuildDir -File | Where-Object { $_.Extension -in ".exe", ".dll" } | ForEach-Object {
        $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
        Write-Host ("  {0,-24} {1,10} B  SHA256={2}" -f $_.Name, $_.Length, $hash)
    }
    Write-Host "[loader-rebuild] ALL NATIVE CHECKS PASSED."
} finally {
    Pop-Location
}
