#!/usr/bin/env pwsh
# 连接 PoC #2 的 root shell daemon（抽象 unix socket @xyao-rootshell）
# 用法:  pwsh -File .\scripts\poc-shell-client.ps1            # 交互式 root shell
#        pwsh -File .\scripts\poc-shell-client.ps1 -Cmd 'id'  # 单条命令
param([string]$Serial = '', [string]$Cmd = '')
if (-not $Serial) { $Serial = $env:ANDROID_SERIAL }
$adbArgs = @(); if ($Serial) { $adbArgs = @('-s', $Serial) }
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
if ($Cmd -ne '') {
    $esc = $Cmd.Replace("'", "'\''")
    & adb @adbArgs shell "/data/local/tmp/xyaw00-poc-shell --client -c '$esc'"
} else {
    & adb @adbArgs shell -t '/data/local/tmp/xyaw00-poc-shell --client'
}
