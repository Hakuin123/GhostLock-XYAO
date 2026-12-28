#!/usr/bin/env pwsh
# XYAO-W00 BakaSU late-load 非破坏性复核
# 用法: pwsh -File .\scripts\verify-root-mgr.ps1 [-Serial 序列号] [-KeepLeak] [-WaitSeconds 30] [-NoSuOverlay]
param([string]$Serial = '', [switch]$KeepLeak, [int]$WaitSeconds = 0, [switch]$SkipManagerCheck, [switch]$NoSuOverlay)
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Serial) { $Serial = $env:ANDROID_SERIAL }
$adbArgs = @(); if ($Serial) { $adbArgs = @('-s', $Serial) }
$pkg = 'com.resukisu.resukisu'
# BakaSU 资产哈希的唯一来源（与 verify_assets.py / root-mgr.ps1 共用）。
$manifest = Get-Content -LiteralPath (Join-Path $root 'assets\bakasu\manifest.json') -Raw | ConvertFrom-Json
$suSha = $manifest.files.su
$apkSha = $manifest.files.'BakaSU.apk'
# /system/bin/sh 是设备原有文件，不属于 BakaSU 资产，单独固定基线。
$shSha = '59ae32e2434e9fe5bc056f333f6e010ceef20156356acf8ab951cd3a854f5da1'
$pass = 0; $fail = 0

function Result([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Write-Host "[+] $name $detail" }
    else { $script:fail++; Write-Host "[-] $name $detail" }
}
function Sh([string]$c) { return (& adb @adbArgs shell $c 2>&1 | Out-String) }
function RootSh([string]$c) {
    $full = "/data/local/tmp/xyaw00-root-mgr --client -c '" + $c + "'"
    return (& adb @adbArgs shell $full 2>&1 | Out-String)
}

$st = (& adb devices | Out-String)
if ($Serial) { $online = $st -match ([regex]::Escape($Serial) + '\s+device') } else { $online = $st -match '\sdevice\s' }
if (-not $online) { Write-Host '[-] 设备不在线'; Write-Host 'XYAO_ROOT_MGR_VERIFY: FAIL'; exit 1 }

$idOut = (Sh 'id').Trim()
Result '普通 adb shell 仍是 uid=2000' ($idOut -match 'uid=2000\(shell\)') $idOut

$modOut = (Sh 'grep "^kernelsu " /proc/modules').Trim()
Result 'kernelsu 模块 Live' ($modOut -match '^kernelsu\s+\d+\s+\d+.*\sLive') $modOut

if ($NoSuOverlay) {
    $privSu = '/data/local/tmp/xyao-su'
    $suHash = (Sh "sha256sum $privSu").Trim()
    Result '受控 su shim 哈希' ($suHash -match ('^' + $suSha)) (($suHash -split '\s+')[0])

    $suPerm = (Sh "stat -c '%a %u %g' $privSu").Trim()
    Result '受控 su 权限为 750 0:2000' ($suPerm -eq '750 0 2000') $suPerm

    $sysSuAbsent = (Sh 'test ! -e /system/bin/su && echo ABSENT || echo PRESENT').Trim()
    Result '/system/bin/su 不存在（无全局 overlay）' ($sysSuAbsent -eq 'ABSENT') $sysSuAbsent

    $ovAbsent = (Sh 'test ! -e /mnt/xyaw00-su-overlay && test ! -e /mnt/xyao-su-overlay && echo ABSENT || echo PRESENT').Trim()
    $ovMountCnt = (Sh 'grep -Ec "xyaw00-su-overlay|xyao-su-overlay" /proc/self/mountinfo || true').Trim()
    Result '无临时 su overlay 目录与挂载' (($ovAbsent -eq 'ABSENT') -and ($ovMountCnt -eq '0')) "dir=$ovAbsent mounts=$ovMountCnt"

    $shHash = (Sh 'sha256sum /system/bin/sh').Trim()
    Result '/system/bin/sh 基线未变' ($shHash -match ('^' + $shSha)) (($shHash -split '\s+')[0])

    $suOut = (Sh "$privSu -c id").Trim()
    Result '普通 adb shell 经受控 su 得 uid=0' ($suOut -match 'uid=0\(root\)') $suOut
} else {
    $suHash = (Sh 'sha256sum /system/bin/su').Trim()
    Result 'su shim 哈希' ($suHash -match ('^' + $suSha)) (($suHash -split '\s+')[0])

    $shHash = (Sh 'sha256sum /system/bin/sh').Trim()
    Result '/system/bin/sh 基线未变' ($shHash -match ('^' + $shSha)) (($shHash -split '\s+')[0])

    $suOut = (Sh '/system/bin/su -c id').Trim()
    Result '普通 adb shell 经 /system/bin/su 得 uid=0' ($suOut -match 'uid=0\(root\)') $suOut
}

$rootId = (RootSh 'id').Trim()
Result 'PoC root daemon 仍可用' ($rootId -match 'uid=0\(root\)') (($rootId -split '\r?\n' | Select-Object -Last 1))

$info = RootSh '/data/adb/ksud debug info'
$infoOk = ($info -match 'version:\s*35341') -and ($info -match 'uapi_version:\s*7') -and ($info -match 'lkm:\s*true') -and ($info -match 'late_load:\s*true') -and ($info -match 'runtime_mode:\s*late-load')
Result 'ksud debug info: version=35341/uapi=7/lkm/late_load/runtime_mode' $infoOk (($info -split '\r?\n' | Where-Object { $_ -match 'version|lkm|late_load|runtime_mode' }) -join '; ')

$dump = (Sh "dumpsys package $pkg").Trim()
Result 'BakaSU Manager versionCode=35341' ($dump -match 'versionCode=35341') ''
$pkgPath = (Sh "pm path $pkg").Trim()
$pkgPathOk = $pkgPath -match 'package:(\S+base\.apk)'
$pkgHash = ''
if ($pkgPathOk) { $pkgBase = $Matches[1]; $pkgHash = (Sh ("sha256sum " + $pkgBase)).Trim() }
Result 'Manager base.apk 路径/哈希有效' ($pkgPathOk -and ($pkgHash -match ('^' + $apkSha))) (($pkgHash -split '\s+')[0])

if ($SkipManagerCheck) {
    Write-Host '[*] -SkipManagerCheck：跳过 Manager 运行与 [ksu_driver] FD 检查（解锁后可重跑 verify-root-mgr.ps1）'
} else {
# Manager 的 [ksu_driver] FD：zygote FD 注入只在启动路径生效，overlay 后已重启 Manager。
$mgrPid = ''
$fdOut = ''
$deadline = (Get-Date).AddSeconds($WaitSeconds)
do {
    $pidOut = (Sh "pidof $pkg").Trim()
    $mgrPid = (@($pidOut -split '\s+' | Where-Object { $_ -match '^\d+$' }) | Select-Object -First 1)
    if ($mgrPid) {
        $fdOut = RootSh "ls -l /proc/$mgrPid/fd"
        if ($fdOut -match 'ksu_driver') { break }
    }
    if ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
} while ((Get-Date) -lt $deadline)
Result 'Manager 运行' ([bool]$mgrPid) "pid=$mgrPid"
Result 'Manager 持有 [ksu_driver] FD' ($fdOut -match 'ksu_driver') $(if ($fdOut -match 'ksu_driver') { 'anon_inode:[ksu_driver]' } else { '' })
}

if ($NoSuOverlay) {
    $initView = RootSh 'test ! -e /proc/1/root/system/bin/su && sha256sum /proc/1/root/system/bin/sh'
    $initOk = $initView -match $shSha
    Result 'init 挂载视图无 /system/bin/su 且原 sh 未变' $initOk ''
} else {
    $initView = RootSh 'sha256sum /proc/1/root/system/bin/su /proc/1/root/system/bin/sh'
    $initOk = ($initView -match $suSha) -and ($initView -match $shSha)
    Result 'init 挂载视图也看到 su shim 与原 sh' $initOk ''
}

$enforce = (Sh 'getenforce').Trim()
Write-Host "[*] getenforce = $enforce（内存 permissive policy 下仍可能显示 Enforcing）"

if ($KeepLeak) {
    Write-Host '[*] -KeepLeak：跳过 cleanup 后 sysctl 检查'
} else {
    foreach ($p in '/proc/sys/vm/user_reserve_kbytes', '/proc/sys/vm/admin_reserve_kbytes', '/proc/sys/net/ipv4/tcp_mem') {
        $m = (Sh "stat -c '%a' $p").Trim()
        Result "cleanup mode $p = 644" ($m -eq '644') $m
    }
    $u = (Sh 'cat /proc/sys/vm/user_reserve_kbytes').Trim()
    $a = (Sh 'cat /proc/sys/vm/admin_reserve_kbytes').Trim()
    $t = (Sh 'cat /proc/sys/net/ipv4/tcp_mem').Trim()
    Result 'cleanup user_reserve_kbytes = 131072' ($u -eq '131072') $u
    Result 'cleanup admin_reserve_kbytes = 8192' ($a -eq '8192') $a
    Result 'tcp_mem 仍可读（只读残留）' ($t -match '^\d+') ($t -replace '\s+', ' ')
}

Write-Host ''
if ($fail -eq 0) {
    Write-Host "XYAO_ROOT_MGR_VERIFY: PASS ($pass checks)"
    exit 0
}
Write-Host "XYAO_ROOT_MGR_VERIFY: FAIL ($fail failed, $pass passed)"
exit 1
