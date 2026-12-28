#!/usr/bin/env pwsh
# XYAO-W00 root 权限管理器（BakaSU late-load）一次性运行脚本
# 用法: pwsh -File .\scripts\root-mgr.ps1 [-Serial 序列号] [-KeepLeak] [-SkipSoftReboot] [-NoSuOverlay]
# 同 boot 只允许触发一次 exploit；失败/成功后都不要在同一 boot 重试。
param([string]$Serial = '', [switch]$KeepLeak, [switch]$SkipSoftReboot, [switch]$NoSuOverlay, [string]$ExtraEnv = '', [string]$BinPath = '')
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$script:stageWatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:stageLast = 0.0
function Mark-Stage([string]$Name) {
    $elapsed = $script:stageWatch.Elapsed.TotalSeconds
    # 类似 dmesg：方括号里是脚本开始以来的绝对秒数，+ 是距上一阶段的增量。
    Write-Host ('[timing] [{0,9:F3}s] {1}: +{2:F3}s' -f $elapsed, $Name, ($elapsed - $script:stageLast))
    $script:stageLast = $elapsed
}
Mark-Stage 'begin'
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($BinPath) {
    $bin = (Resolve-Path -LiteralPath $BinPath -ErrorAction Stop).Path
} else {
    $bin = Join-Path $root 'bin\xyaw00-root-mgr'
}
$assetDir = Join-Path $root 'assets\bakasu'
$logdir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logdir | Out-Null

if (-not $Serial) { $Serial = $env:ANDROID_SERIAL }
$adbArgs = @(); if ($Serial) { $adbArgs = @('-s', $Serial) }

function Fail([string]$msg, [int]$code = 1) { Write-Host "[-] $msg"; exit $code }

# 模式类开关由脚本参数统一控制，禁止经 -ExtraEnv 注入 XYAO_NO_SU_OVERLAY 造成宿主机与设备端模式不一致。
if ($ExtraEnv -match '(^|\s)XYAO_NO_SU_OVERLAY=') {
    Fail '请使用 -NoSuOverlay 开关，不要在 -ExtraEnv 中传入 XYAO_NO_SU_OVERLAY（避免宿主机与设备端模式不一致）'
}

# 本地 BakaSU 资产校验统一走 verify_assets.py；哈希唯一来源是 assets/bakasu/manifest.json。
$verifyAssets = Join-Path $PSScriptRoot 'verify_assets.py'
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { Fail '找不到 python，无法校验 assets/bakasu 资产（需要 Python 3）' }
$assetCheck = (& $py.Source $verifyAssets --assets-only --fetch 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) {
    Write-Host $assetCheck.TrimEnd()
    Fail '本地 BakaSU 资产校验失败（见上）'
}
if (-not (Test-Path -LiteralPath $bin)) { Fail "缺少 $bin（先 build.ps1 -OutName xyaw00-root-mgr）" }
Mark-Stage 'local_assets'

$st = (& adb devices | Out-String)
if ($Serial) { $online = $st -match ([regex]::Escape($Serial) + '\s+device') }
else { $online = $st -match '\sdevice\s' }
if (-not $online) { Fail '设备不在线 (adb devices)' }

$model = (& adb @adbArgs shell 'getprop ro.product.model' | Out-String).Trim()
$inc = (& adb @adbArgs shell 'getprop ro.build.version.incremental' | Out-String).Trim()
if ($model -ne 'XYAO-W00' -or $inc -notmatch '^104\.2\.0\.251') {
    Fail "仅支持 XYAO-W00 / 104.2.0.251，当前: $model / $inc"
}
Mark-Stage 'device_probe'

# 刚开机时 adbd 可能早于 PackageManager 可用；先等系统 boot_completed。
$bootDeadline = (Get-Date).AddSeconds(120)
while ((& adb @adbArgs shell 'getprop sys.boot_completed' | Out-String).Trim() -ne '1') {
    if ((Get-Date) -gt $bootDeadline) { Fail 'sys.boot_completed 未在 120 秒内变为 1' }
    Start-Sleep -Seconds 2
}
Mark-Stage 'boot_completed'

$bootId = (& adb @adbArgs shell 'cat /proc/sys/kernel/random/boot_id' | Out-String).Trim()
if ($bootId -notmatch '^[0-9a-fA-F-]{36}$') { Fail "读不到 boot_id: $bootId" }
$binSha = (Get-FileHash -LiteralPath $bin -Algorithm SHA256).Hash.ToLower()
Write-Host "[meta] binary_sha256=$binSha"
# 这些字段不在设备侧临界窗口内采集，用来区分开机时长、负载和可用 CPU 的混杂。
$metaOut = (& adb @adbArgs shell 'cat /proc/uptime; cat /proc/loadavg; grep "^Cpus_allowed_list:" /proc/self/status; grep "^Cpus_allowed:" /proc/self/status' 2>&1 | Out-String).Trim()
Write-Host "[meta] uptime/loadavg/affinity:`n$metaOut"
# 分核已写死为 consumer CPU 4 / waiter CPU 8（src/prim/prim.cpp）；不允许的 CPU 会导致 sched_setaffinity 失败。
$cpuLine = ($metaOut -split "`n" | Where-Object { $_ -match '^Cpus_allowed_list:' } | Select-Object -First 1)
if (-not $cpuLine) { Fail '读不到 Cpus_allowed_list，无法确认分核所需的 CPU 4/8' }
$cpuSpec = ($cpuLine -replace '^Cpus_allowed_list:\s*', '').Trim()
$allowedCpus = @()
foreach ($part in ($cpuSpec -split ',')) {
    if ($part -match '^(\d+)-(\d+)$') { $allowedCpus += [int]$Matches[1]..[int]$Matches[2] }
    elseif ($part -match '^\d+$') { $allowedCpus += [int]$part }
}
if (($allowedCpus -notcontains 4) -or ($allowedCpus -notcontains 8)) { Fail "Cpus_allowed_list 不包含分核所需的 CPU 4/8: $cpuSpec" }
$stateFile = Join-Path $logdir 'root-mgr-last-boot.txt'
if (Test-Path -LiteralPath $stateFile) {
    $lastBoot = (Get-Content -LiteralPath $stateFile -TotalCount 1).Trim()
    if ($lastBoot -eq $bootId) {
        Fail "本 boot 已经尝试过 exploit（boot_id=$bootId），请手动重启设备后再试" 3
    }
}

# 同 boot 的模块/overlay 只应存在一次；存在就 fail-closed。
$modLine = (& adb @adbArgs shell 'grep "^kernelsu " /proc/modules' 2>&1 | Out-String).Trim()
if ($modLine -match '^kernelsu ') { Fail "kernelsu 模块已经加载（同 boot 已用过）；请手动重启" }
& adb @adbArgs shell 'test -e /system/bin/su' | Out-Null
if ($LASTEXITCODE -eq 0) { Fail '/system/bin/su 已存在；同 boot 不重复挂载' }
& adb @adbArgs shell 'test -e /mnt/xyaw00-su-overlay' | Out-Null
if ($LASTEXITCODE -eq 0) { Fail 'overlay 目录已存在；同 boot 不重复挂载' }
Mark-Stage 'safety_checks'

# /data/local/tmp 跨重启保留；用 boot_id 前缀避免上轮 root 0700 目录挡住本轮 shell push。
$mgrDir = "/data/local/tmp/xyaw00-mgr-$($bootId.Substring(0,8))"
& adb @adbArgs shell "rm -rf $mgrDir; mkdir -p $mgrDir; chmod 700 $mgrDir" | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "无法创建设备端目录 $mgrDir" }
# 上一 boot 的 mgrDir 会被 rootmgr 收紧为 0700/root，不能复用；另设 shell 持有的跨 boot 缓存。
$assetCache = '/data/local/tmp/xyaw00-asset-cache'
& adb @adbArgs shell "mkdir -p $assetCache; chmod 700 $assetCache" | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "无法创建设备端缓存目录 $assetCache" }
Mark-Stage 'stage_dir'

function Push-Md5([string]$local, [string]$remote) {
    $md5 = (Get-FileHash -LiteralPath $local -Algorithm MD5).Hash.ToLower()
    $remoteMd5 = (& adb @adbArgs shell "md5sum $remote" 2>$null | Out-String)
    # 目标路径跨 boot 保留且内容未变时，上传/md5 校验都是纯开销；只有远端哈希不一致才推送。
    if ($LASTEXITCODE -eq 0 -and $remoteMd5 -match $md5) { return $false }
    & adb @adbArgs push $local $remote | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "adb push 失败: $remote" }
    $o = (& adb @adbArgs shell "md5sum $remote" | Out-String)
    if ($o -notmatch $md5) { throw "md5 不一致: $remote -> $($o.Trim())" }
    return $true
}

$uploaded = 0
if (Push-Md5 $bin '/data/local/tmp/xyaw00-root-mgr') { $uploaded++ }
& adb @adbArgs shell 'chmod 755 /data/local/tmp/xyaw00-root-mgr' | Out-Null
foreach ($asset in 'libksud.so','bakasu-custom.ko','su','BakaSU.apk') {
    if (Push-Md5 (Join-Path $assetDir $asset) "$assetCache/$asset") { $uploaded++ }
}
# 缓存不被 rootmgr.cpp 的 chown 影响；每 boot 只在本机复制到该 boot 的 mgrDir。
& adb @adbArgs shell "cp $assetCache/libksud.so $mgrDir/libksud.so && cp $assetCache/bakasu-custom.ko $mgrDir/bakasu-custom.ko && cp $assetCache/su $mgrDir/su && cp $assetCache/BakaSU.apk $mgrDir/BakaSU.apk" | Out-Null
if ($LASTEXITCODE -ne 0) { throw '复制设备端资产缓存失败' }
Write-Host "[+] push OK (md5) -> $mgrDir (uploaded=$uploaded reused=$(5-$uploaded))"
Mark-Stage 'push_assets'

# Manager 必须在 exploit 之前装好；此时仍是普通 shell 权限。
$pkg = 'com.resukisu.resukisu'
$apkSha = (Get-Content -LiteralPath (Join-Path $assetDir 'manifest.json') -Raw | ConvertFrom-Json).files.'BakaSU.apk'
$needInstall = $true
$pmPath = (& adb @adbArgs shell "pm path $pkg" 2>$null | Out-String).Trim()
$installedApk = ''
$dump = ''
$ih = ''
if ($pmPath -match 'package:(\S+base\.apk)') {
    $installedApk = $Matches[1]
    $dump = (& adb @adbArgs shell "dumpsys package $pkg" | Out-String)
    $ih = (& adb @adbArgs shell "sha256sum $installedApk" 2>$null | Out-String)
    if (($dump -match 'versionCode=35341') -and ($ih -match $apkSha)) { $needInstall = $false }
}
if ($needInstall) {
    Write-Host '[*] 用 adb install -r 安装 BakaSU Manager（exploit 之前）...'
    # 设备端 pm install 曾留下过“PM 记录在、但 /data/app 目录消失”的失效安装；
    # host 端 adb install 先 stream 到系统再落盘，安装后必须校验路径/哈希/入口。
    $inst = (& adb @adbArgs install -r (Join-Path $assetDir 'BakaSU.apk') 2>&1 | Out-String)
    if ($inst -notmatch 'Success') { Fail "BakaSU Manager 安装失败: $inst" }
    $pmPath = (& adb @adbArgs shell "pm path $pkg" 2>$null | Out-String).Trim()
    if ($pmPath -notmatch 'package:(\S+base\.apk)') { Fail "pm path 未返回真实 base.apk: $pmPath" }
    $installedApk = $Matches[1]
    $dump = (& adb @adbArgs shell "dumpsys package $pkg" | Out-String)
    $ih = (& adb @adbArgs shell "sha256sum $installedApk" 2>$null | Out-String)
}
if ($dump -notmatch 'versionCode=35341') { Fail 'BakaSU Manager versionCode 不是 35341' }
if ($ih -notmatch $apkSha) { Fail "已安装 BakaSU Manager 的 APK 哈希不符: $ih" }
Mark-Stage 'manager_validate'
# Activity 解析不是 exploit 的前置条件；锁屏时不再等 20 秒，只查一次就继续。
$actOut = (& adb @adbArgs shell "cmd package resolve-activity --brief --user 0 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER $pkg" 2>&1 | Out-String).Trim()
$actResolved = $actOut -match 'com\.resukisu\.resukisu/org\.bakasu\.bakasu\.ui\.MainActivity'
if (-not $actResolved) {
    Write-Host '[!] MainActivity 暂不可解析（可能屏幕未解锁）；pm path + APK 哈希已确认安装有效，继续 exploit；Manager 验收可解锁后再做。'
}
Mark-Stage 'activity_resolve'
Write-Host "[+] BakaSU Manager OK: $pkg ($installedApk)"
# 触发 exploit 前停掉可能随系统启动的 Manager，减少无关后台活动。
& adb @adbArgs shell "am force-stop $pkg" | Out-Null
Mark-Stage 'manager_stop_before'

$o = (& adb @adbArgs shell 'LEAK_ONLY=1 /data/local/tmp/xyaw00-root-mgr' 2>&1 | Out-String)
if ($o -notmatch '\(0x([0-9a-fA-F]+) B\)') { Fail "LEAK 失败: $o" }
$slide = $Matches[1]
Write-Host "[*] slide = 0x$slide"
Mark-Stage 'kaslr_leak'
$prepSecs = $script:stageWatch.Elapsed.TotalSeconds

# 从这一刻起本 boot 已消费 exploit 机会；先落盘标记，避免意外重试。
Set-Content -LiteralPath $stateFile -Value $bootId -Encoding ascii
$ts = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $logdir "root-mgr-$ts.log"
$kl = if ($KeepLeak) { 'XYAO_KEEP_LEAK=1 ' } else { '' }
$noOv = if ($NoSuOverlay) { 'XYAO_NO_SU_OVERLAY=1 ' } else { '' }
$extra = if ($ExtraEnv) { $ExtraEnv.Trim() + ' ' } else { '' }
if ($extra) { Write-Host "[*] extra device env: $($ExtraEnv.Trim())" }
if ($NoSuOverlay) { Write-Host '[*] -NoSuOverlay：跳过 /system/bin overlay，仅部署受控路径 /data/local/tmp/xyao-su' }
$cmd = $kl + $extra + $noOv + "XYAO_ROOT_MGR=1 XYAO_MGR_DIR=$mgrDir SLIDE=0x$slide /data/local/tmp/xyaw00-root-mgr"
Write-Host '[*] 跑 XYAO_ROOT_MGR=1（一次 exploit）...'
$out = (& adb @adbArgs shell $cmd 2>&1 | Out-String)
$out | Set-Content -LiteralPath $log -Encoding utf8
$out -split '\r?\n' | Where-Object { $_ -match 'XYAO-PROGRESS|XYAO_ROOT_MGR|\[mgr\]|XYAO_POC_CHECK|\[check\]|\[persist\]|Root By GhostLock' } | ForEach-Object { $_.TrimEnd() }
if ($out -notmatch 'XYAO_ROOT_MGR: READY') {
    Write-Host "[-] 没看到 XYAO_ROOT_MGR: READY（随机失败/设备离线时请手动重启）-- log: $log"
    exit 2
}
Write-Host "[+] root manager setup READY -- log: $log"
Mark-Stage 'exploit_and_manager'
$exploitSecs = $script:stageWatch.Elapsed.TotalSeconds - $prepSecs

# late-load 不会执行模块的 post-fs-data.sh 也不会重启 zygote，Zygisk Next / LSPosed 需经一次 soft-reboot 生效。
$softRebootSecs = 0.0
if ($SkipSoftReboot) {
    Write-Host '[*] -SkipSoftReboot：跳过 ksud soft-reboot（Zygisk Next / LSPosed 模块需手动软重启后生效）'
} else {
    $srStartSecs = $script:stageWatch.Elapsed.TotalSeconds
    $oldZygoteRaw = (& adb @adbArgs shell 'pidof zygote64' 2>$null | Out-String).Trim()
    $oldZygote = (@($oldZygoteRaw -split '\s+' | Where-Object { $_ -match '^\d+$' }) | Select-Object -First 1)
    $suBin = if ($NoSuOverlay) { '/data/local/tmp/xyao-su' } else { '/system/bin/su' }
    Write-Host "[*] 执行 ksud soft-reboot 以激活 Zygisk/模块（old zygote64=$oldZygote）..."
    $srOut = (& adb @adbArgs shell "$suBin -c '/data/adb/ksud soft-reboot'" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { Fail "ksud soft-reboot 触发失败 (exit=$LASTEXITCODE): $srOut" }
    $srDeadline = (Get-Date).AddSeconds(120)
    $seenZero = $false
    $newZygote = ''
    $bc = ''
    while ($true) {
        $bc = (& adb @adbArgs shell 'getprop sys.boot_completed' 2>$null | Out-String).Trim()
        $zRaw = (& adb @adbArgs shell 'pidof zygote64' 2>$null | Out-String).Trim()
        $z = (@($zRaw -split '\s+' | Where-Object { $_ -match '^\d+$' }) | Select-Object -First 1)
        if ($bc -eq '0') { $seenZero = $true }
        # 以新 zygote64 PID 且 sys.boot_completed 回到 1 为准；若触发前未读到旧 PID，则要求先观察到 0 再回到 1。
        $zygoteChanged = if ($oldZygote) { $z -and ($z -ne $oldZygote) } else { $seenZero -and [bool]$z }
        if ($zygoteChanged -and ($bc -eq '1')) {
            $newZygote = $z
            break
        }
        if ((Get-Date) -gt $srDeadline) {
            Fail "ksud soft-reboot 未在 120 秒内完成（oldZygote=$oldZygote, curZygote=$z, boot_completed=$bc, seenZero=$seenZero）"
        }
        Start-Sleep -Seconds 1
    }
    $softRebootSecs = $script:stageWatch.Elapsed.TotalSeconds - $srStartSecs
    Write-Host ("[+] soft-reboot 完成: zygote64 {0} -> {1}, waited {2:F2}s" -f $oldZygote, $newZygote, $softRebootSecs)
    Mark-Stage 'soft_reboot'
}

# overlay/soft-reboot 后重启 Manager，让它重新走 zygote 的 FD 注入路径。
& adb @adbArgs shell "am force-stop $pkg" | Out-Null
$startOut = (& adb @adbArgs shell ("am start -n " + $pkg + "/org.bakasu.bakasu.ui.MainActivity") 2>&1 | Out-String).Trim()
Write-Host "[*] Manager start: $startOut"
Mark-Stage 'manager_restart_requested'
# 固定等待既会拖慢已就绪的 Manager，也可能在启动较慢时提前误判。以 pid 和 ksu_driver FD 同时就绪为准，成功即继续。
$managerWait = [System.Diagnostics.Stopwatch]::StartNew()
$managerReady = $false
$mgrPidAfter = ''
while ($managerWait.Elapsed.TotalSeconds -lt 30) {
    if ($startOut -match 'Error') { break }
    $mgrPidAfter = (& adb @adbArgs shell "pidof $pkg" | Out-String).Trim()
    if ($mgrPidAfter -match '^\d+') {
        $mgrPidAfter = (@($mgrPidAfter -split '\s+' | Where-Object { $_ -match '^\d+$' }) | Select-Object -First 1)
        $fdCheck = (& adb @adbArgs shell "/data/local/tmp/xyaw00-root-mgr --client -c 'ls -l /proc/$mgrPidAfter/fd'" 2>&1 | Out-String)
        if ($fdCheck -match 'ksu_driver') { $managerReady = $true; break }
    }
    Start-Sleep -Milliseconds 200
}
Mark-Stage 'manager_ready'
if ($managerReady) { Write-Host "[+] Manager ready: pid=$mgrPidAfter, ksu_driver FD present, waited $([math]::Round($managerWait.Elapsed.TotalSeconds,2))s" }

$verifyArgs = @('-NoProfile', '-File', (Join-Path $PSScriptRoot 'verify-root-mgr.ps1'), '-Serial', $Serial, '-WaitSeconds', '0')
if ($KeepLeak) { $verifyArgs += '-KeepLeak' }
if ($NoSuOverlay) { $verifyArgs += '-NoSuOverlay' }
if (-not $managerReady -and ($startOut -match 'Error' -or $mgrPidAfter -notmatch '^\d+')) {
    # 锁屏时 Manager 的 Activity/zygote 进程可能还起不来；核心 /system/bin/su 不依赖 Manager 进程。
    Write-Host '[!] Manager 未能启动（可能尚未解锁）。先验收核心链路；解锁后请重新 am start 并重跑 verify-root-mgr.ps1。'
    $verifyArgs += '-SkipManagerCheck'
}
$verifyStartSecs = $script:stageWatch.Elapsed.TotalSeconds
& pwsh @verifyArgs
$verifyCode = $LASTEXITCODE
Mark-Stage 'verify'
$totalSecs = $script:stageWatch.Elapsed.TotalSeconds
Write-Host ('[summary] 准备 {0:F2}s | 提权 {1:F2}s | 软重启 {2:F2}s | 验证 {3:F2}s | 总计 {4:F2}s' -f $prepSecs, $exploitSecs, $softRebootSecs, ($totalSecs - $verifyStartSecs), $totalSecs)
exit $verifyCode
