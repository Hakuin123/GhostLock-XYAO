#!/usr/bin/env pwsh
# XYAO-W00 root manager 无人值守循环：失败后等待设备自动重启（新的 boot_id）再试，直到成功。
# 同 boot 绝不再触发 exploit；只会在 boot_id 改变后进入下一轮。
param([string]$Serial = '', [switch]$SkipSoftReboot, [switch]$NoSuOverlay, [string]$ExtraEnv = '', [string]$BinPath = '')
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$script = Join-Path $PSScriptRoot 'root-mgr.ps1'
$logdir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logdir | Out-Null
$stateFile = Join-Path $logdir 'root-mgr-last-boot.txt'
if (-not $Serial) { $Serial = $env:ANDROID_SERIAL }
$adbArgs = @(); if ($Serial) { $adbArgs = @('-s', $Serial) }

function Test-DeviceOnline {
    $t = (& adb @adbArgs devices 2>$null | Out-String)
    if ($Serial) { return $t -match ([regex]::Escape($Serial) + '\s+device') }
    return $t -match '\sdevice\s'
}
function Get-BootId {
    if (-not (Test-DeviceOnline)) { return '' }
    $id = (& adb @adbArgs shell 'cat /proc/sys/kernel/random/boot_id' 2>$null | Out-String).Trim()
    if ($id -match '^[0-9a-fA-F-]{36}$') { return $id }
    return ''
}
function Wait-NewBoot([string]$oldBoot) {
    Write-Host "[auto] 等待设备自动重启出现新 boot_id（旧=$oldBoot）..."
    $offlineSaid = $false
    while ($true) {
        if (Test-DeviceOnline) {
            $id = Get-BootId
            if ($id -and ($id -ne $oldBoot)) {
                Write-Host "[auto] 新 boot_id=$id"
                return
            }
        } elseif (-not $offlineSaid) {
            Write-Host '[auto] 设备离线，等待重连'
            $offlineSaid = $true
        }
        Start-Sleep -Seconds 3
    }
}

$attempt = 0
while ($true) {
    while (-not (Test-DeviceOnline)) { Start-Sleep -Seconds 3 }
    $boot = Get-BootId
    if (-not $boot) { Start-Sleep -Seconds 3; continue }
    $lastBoot = ''
    if (Test-Path -LiteralPath $stateFile) { $lastBoot = (Get-Content -LiteralPath $stateFile -TotalCount 1).Trim() }
    if ($lastBoot -eq $boot) {
        Write-Host "[auto] boot $boot 已经尝试过；等待自动重启出现新 boot_id"
        Wait-NewBoot $boot
        continue
    }
    $attempt++
    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $log = Join-Path $logdir "auto-$ts-attempt$attempt.log"
    Write-Host ''
    Write-Host "[auto] ===== attempt $attempt  boot=$boot  extra=[$ExtraEnv]  $(Get-Date -Format o) ====="
    $rmArgs = @('-NoProfile', '-File', $script, '-Serial', $Serial, '-ExtraEnv', $ExtraEnv)
    if ($SkipSoftReboot) { $rmArgs += '-SkipSoftReboot' }
    if ($NoSuOverlay) { $rmArgs += '-NoSuOverlay' }
    if ($BinPath) { $rmArgs += @('-BinPath', $BinPath) }
    $attemptLines = [System.Collections.Generic.List[string]]::new()
    $sw = [System.IO.StreamWriter]::new($log, $false, [System.Text.UTF8Encoding]::new($false))
    $sw.AutoFlush = $true
    try {
        & pwsh @rmArgs 2>&1 | ForEach-Object {
            $line = "$_".TrimEnd()
            $sw.WriteLine($line)
            $attemptLines.Add($line)
            Write-Host $line
        }
    } finally {
        $sw.Dispose()
    }
    $code = $LASTEXITCODE
    $attemptOutput = $attemptLines -join "`n"
    Write-Host "[auto] attempt $attempt 结束 exit=$code  log=$log"
    if ($code -eq 0) {
        Write-Host "[auto] SUCCESS after $attempt attempt(s), boot=$boot"
        exit 0
    }
    $stateNow = ''
    if (Test-Path -LiteralPath $stateFile) { $stateNow = (Get-Content -LiteralPath $stateFile -TotalCount 1).Trim() }
    $exploitConsumed = ($stateNow -eq $boot)
    if (($attemptOutput -match 'XYAO_ROOT_MGR: READY \(module=Live') -and $code -ne 0) {
        Write-Host '[auto] exploit/manager READY 但 verify 未通过；本 boot 已消费，停止自动循环以便检查。'
        exit 4
    }
    if ($exploitConsumed) {
        Write-Host '[auto] 本 boot 的 exploit 已失败消耗；等待设备自动重启出现新 boot_id...'
        Wait-NewBoot $boot
    } else {
        Write-Host '[auto] exploit 尚未消耗（前置检查失败）；5 秒后重试当前 boot'
        Start-Sleep -Seconds 5
    }
}
