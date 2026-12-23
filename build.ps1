param([string]$OutName = 'xyaw00-poc-trace3')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$ndk = ''
$ndkFile = Join-Path $root 'ndk_path.txt'
if (Test-Path -LiteralPath $ndkFile) { $ndk = (Get-Content -LiteralPath $ndkFile -TotalCount 1).Trim() }
if (-not $ndk) { $ndk = $env:ANDROID_NDK_ROOT }
if (-not $ndk) { throw 'NDK path not found: set ANDROID_NDK_ROOT or put the path in ndk_path.txt' }
$clang = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin\clang++.exe'
$sysroot = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\sysroot'
if (-not (Test-Path -LiteralPath $clang)) { throw "clang++ not found: $clang" }
$names = @('main.cpp','tools.cpp','init_addrs.cpp','signal/setup_sig.cpp','signal/sig_handler.cpp','prim/prim.cpp','prim/misc.cpp','prim2/prim2.cpp','selinux/selinux.cpp','selinux/misc.cpp','selinux/shell.cpp','kaslr/leak_slide.cpp','kaslr/strategy.cpp','kaslr/parse_samples.cpp','kaslr/slide_from_samples.cpp')
$names += 'poc/pocmodes.cpp'
$names += 'mgr/rootmgr.cpp'
$sources = $names | ForEach-Object { Join-Path $root ('src\' + $_) }
$outDir = Join-Path $root 'bin'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outFile = Join-Path $outDir $OutName
Push-Location (Join-Path $root 'src')
try {
    & $clang --target=aarch64-linux-android31 --sysroot=$sysroot -std=c++20 -O2 -static -I. @sources -o $outFile
    if ($LASTEXITCODE -ne 0) { throw "clang++ failed: $LASTEXITCODE" }
} finally { Pop-Location }
Get-Item -LiteralPath $outFile | Select-Object Length, FullName, LastWriteTime
Get-FileHash -LiteralPath $outFile -Algorithm SHA256 | Select-Object Hash
