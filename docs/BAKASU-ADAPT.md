# XYAO-W00 BakaSU late-load 接入与 HKIP 适配

适用环境：**XYAO-W00 / HarmonyOS 4.2.0.251 / Linux 5.10.43**。  
前置：先完成 [docs/XYAO-W00-ROOT-FLOW.md](XYAO-W00-ROOT-FLOW.md) 的 8 步提权；本文回答三个问题：为什么选 BakaSU late-load、它怎么跑起来、XYAO 适配做了什么。

---

## 1. 为什么选 BakaSU late-load

| 方案                 | 结论     | 理由                                                                                                                                                                                                                                                          |
| -------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| KernelSU 原版        | 不选     | 面向 GKI，无 XYAO 5.10.43 现成 LKM；目标内核启用 `CONFIG_MODULE_SIG_FORCE=y`、Full LTO/CFI 与 HKIP，无实机先例。                                                                                                                                              |
| KernelSU-Next        | 不选     | 同样依赖匹配的内核模块，无 XYAO/HarmonyOS 4.2 可用产物。                                                                                                                                                                                                      |
| **BakaSU late-load** | **选用** | 同 SoC（Kirin 9000S）的 ALN v7 已有跑通链路：LKM + `libksud.so` + Manager APK + `su` shim；借用 exploit 的内存策略副本（仅白名单域 permissive，默认 `shell`/`init`/`zygote`/`system_server`/`installd`），不复制 policydb、不改 syscall table、不写系统分区。 |
| 自研用户态 su daemon | 备选     | 不加载 ko、风险最低，但缺少成熟的 Manager 与授权模型。                                                                                                                                                                                                        |

### 运行时资产与静态核对

当前主流程使用 `assets/bakasu/` 下 4 个运行时资产：

- `bakasu-custom.ko`（429248 B）：基于官方 `v1.0.0`（`5a0e8dd6`）源码级适配并重编的 LKM（内嵌版本 `v1.0.0-549c15df-dirty@BakaSU`，相对上游完整补丁归档于 `assets/bakasu/patches/xyao-bakasu-v1.0.0.patch`），加载参数 `allow_shell=1 borrowed_policy=1 borrowed_policy_addr=... borrowed_avc_addr=...`。
- `libksud.so`（6007496 B）：从官方 v1.0.0 APK 解出，执行 `insmod` 与 `late-load --allow-shell --package-name com.resukisu.resukisu`。
- `BakaSU.apk`：官方 Manager（`com.resukisu.resukisu`，versionCode `35341`，入口 `org.bakasu.bakasu.ui.MainActivity`），在流程前置阶段用普通 adb 装好。
- `su`（2648 B）：以 UAPI 7 重编的 su shim，经本 boot 临时 overlay 暴露到 `/system/bin/su`，调用 `KSU_IOCTL_GRANT_ROOT` 后 `exec /system/bin/sh`。

静态核对（`python scripts/verify_assets.py`）：

- KO `vermagic` 为 `5.10.43 SMP preempt mod_unload modversions aarch64`，含 `borrowed_policy` 三个模块参数，`__versions` 大小为 0。
- 231 个未定义导入符号在 XYAO `symbols.kallsyms` 中全部命中（缺失 0）；其中 61 个不在标准 ksymtab，走 `libksud.so` 运行时重定位路径。
- 关键内核符号：`sig_enforce = 0xffffffc01333f0e8`、`selinux_state = 0xffffffc013731c68`、`init_thread_union = 0xffffffc012f64000`。
- `task_struct` 偏移沿用 exploit 实测值（`tasks` `0x6c0`、`real_cred` `0x9b8`、`cred` `0x9c0`、`comm` `0x9d0`）；模块构建时的其余结构体偏移，以及编译器差异（XYAO 内核 BiSheng 15.0.4 与 XYAO 自编模块 clang 15.0.7）带来的 CFI/LTO 兼容性**未做静态证明（未验证）**，以实机结果为准。
- 权威 SHA-256 与官方下载/解压来源统一记录在 [assets/bakasu/manifest.json](../assets/bakasu/manifest.json)，由 `scripts/verify_assets.py`、`scripts/root-mgr.ps1` 与 `scripts/verify-root-mgr.ps1` 共用；其中未修改的官方 `BakaSU.apk` 与 `libksud.so` 不进入 Git，运行 `root-mgr.ps1` 或 `verify_assets.py --assets-only --fetch` 时自动拉取/解压并校验。

---

## 2. 它怎么跑起来

### 2.1 一键构建、运行与复核

```powershell
pwsh -NoProfile -File .\build.ps1 -OutName xyao-root-mgr
python .\scripts\verify_assets.py
pwsh -NoProfile -File .\scripts\root-mgr.ps1                  # 默认挂载 /system/bin overlay，就绪后自动软重启
pwsh -NoProfile -File .\scripts\root-mgr.ps1 -NoSuOverlay     # 可选：跳过 /system/bin overlay，仅放 /data/local/tmp/xyao-su
pwsh -NoProfile -File .\scripts\root-mgr.ps1 -SkipSoftReboot  # 可选：跳过自动 ksud soft-reboot
```

`root-mgr.ps1` 默认启用分核与消费窗口静默（consumer CPU 4、waiter CPU 8，源码中的默认值），运行前会检查 `Cpus_allowed_list` 含 4/8。

循环重试可用 `scripts/root-mgr-auto.ps1`；独立复核：

```powershell
pwsh -NoProfile -File .\scripts\verify-root-mgr.ps1
adb shell "/system/bin/su -c id"
```

### 2.2 宿主机脚本阶段（`scripts/root-mgr.ps1`）

1. 调用 `python scripts/verify_assets.py --assets-only --fetch` 自动补齐并校验本地 4 个资产，检查设备在线、型号 `XYAO-W00` 与版本 `104.2.0.251`，等待 `sys.boot_completed=1`。
2. 门禁：读取 `boot_id` 与 `Cpus_allowed_list`（必须含默认分核用的 CPU 4、8），若 `boot_id` 与 `logs/root-mgr-last-boot.txt` 相同则拒绝（每 boot 仅允许一次 exploit）；若 `kernelsu` 已加载、`/system/bin/su` 或 `/mnt/xyao-su-overlay` 已存在则拒绝。
3. 推送与缓存：按 MD5 将二进制与 4 个资产增量推送到跨 boot 缓存 `/data/local/tmp/xyao-asset-cache`，再在设备内复制到本次 boot 专属目录 `/data/local/tmp/xyao-mgr-<boot_id前8位>`。
4. 预装 Manager：用普通 shell 权限检查 `pm path`、`versionCode=35341` 与已安装 `base.apk` 校验值；不满足时用 `adb install -r` 重装并复核（规避曾出现过的 PM 记录在但 `/data/app` 缺失的失效安装）。对 MainActivity 可解析性只查一次，锁屏下解析失败仅告警不阻塞；触发前 `am force-stop` Manager。
5. 运行 `LEAK_ONLY=1` 获取 KASLR slide，写入 `logs/root-mgr-last-boot.txt`，触发一次 `XYAO_ROOT_MGR=1 XYAO_MGR_DIR=... SLIDE=0x...`。
6. 看到 `XYAO_ROOT_MGR: READY` 后默认执行 `ksud soft-reboot` 激活模块，等待新 `zygote64` PID 与 `sys.boot_completed=1`（上限 120s，传 `-SkipSoftReboot` 可跳过），随后重启 Manager，轮询进程 pid 与 `[ksu_driver]` FD 就绪（上限 30s），最后调用 `scripts/verify-root-mgr.ps1 -WaitSeconds 0`；锁屏下若 `am start` 失败则自动加 `-SkipManagerCheck` 先验收核心 `su`，解锁后手动启动 Manager 再重新运行复核即可。

日志位置：宿主机 `logs/root-mgr-<时间>.log`、同 boot 门禁 `logs/root-mgr-last-boot.txt`、设备端 `$XYAO_MGR_DIR/late-load.log`。

### 2.3 设备端内核与用户态接入（`src/selinux/selinux.cpp`、`src/mgr/rootmgr.cpp`）

`XYAO_ROOT_MGR=1` 自动沿用 PoC 的 5 个默认参数。由于 `Prim2::cleanup_leak()` 会还原 sysctl 表并令内核写原语失效，**所有依赖 kRW 的步骤必须在 cleanup 之前、同一进程内完成**，且所有子进程 `exec` 前均关闭继承的 sysctl fd：

1. **step 6 权限补满**：清 securebits 后用 kRW 将当前 cred 的 `cap_permitted(+0x30)` 与 `cap_effective(+0x38)` 写为 `0x1ffffffffff`（避免 `SECBIT_NO_SETUID_FIXUP` 导致 `setuid(0)` 跳过 capability 重算，影响 `chown`/`mount`）。
2. **step 8 管理器安装（cleanup 之前）**：
   - 核对 `$XYAO_MGR_DIR` 内 3 个文件大小并 `chown 0:0` / 收紧权限（目录 `0700`）。
   - Preflight：确认 `modules_disabled==0`、`kernelsu` 未加载、`/system/bin/su` 与 `/mnt/xyao-su-overlay` 不存在、`sig_enforce==1`；`/data/adb/modules` 非空时默认仅打印提示并继续（设置 `XYAO_STRICT_MODULES=1` 才拒绝）。
   - 读取并校验 `selinux_state->policy`（需等于白名单 permissive 副本 `init_thread_union + 0x100 + slide`）与 `selinux_state->avc`（内核指针）。
   - 签名窗口加载 KO：8 字节读改写将 `sig_enforce` 最低字节置 0，同时 fork guardian 子进程监听管道（父进程异常退出时兜底恢复为 1）；fork + exec `libksud.so insmod`，轮询 `/proc/modules` 直到 `kernelsu` 进入 `Live`，立刻恢复 `sig_enforce=1` 并回读验证，通知 guardian 退出。
   - late-load：以 root 运行 `libksud.so late-load --allow-shell --package-name com.resukisu.resukisu`，轮询 `/data/adb/ksud debug info` 返回 0，并等待后台 `late-load` daemon 退出（上限 15s）以避免末尾 `am force-stop` 与后续 Manager 启动竞态。
   - 临时 `su` overlay（默认）/ 受控路径 `su`（`XYAO_NO_SU_OVERLAY=1`）：
     - 默认模式：在 `/mnt/xyao-su-overlay/{upper,work,merged}` 复制 `/system/bin` 属主与权限、放入 `upper/su`（`0:0 0755`），并用 `setxattr` 把 `upper` 目录与 `upper/su` 均标为 `u:object_r:system_file:s0`（避免 `netd` 等 Enforcing 进程访问 `/system/bin` 撞到 `tmpfs` 标签，以及普通 App 执行 `su` 撞到 `appdomain_tmpfs`）；挂载 overlay 到 `merged`，用 `uid=2000` 子进程试跑 `merged/sh -c id` 验证普通 shell 可遍历性，再 `mount --bind merged /system/bin`，随后按内核 `mount_list` LIFO 顺序依次调用 `ksud kernel umount add /mnt/xyao-su-overlay/merged --flags=2`、`ksud kernel umount add /system/bin --flags=2` 与 `ksud kernel notify-module-mounted`，由内核 `kernel_umount` 在未授权 App 启动时自动卸除这两处挂载；同时主动 `unlink("/data/local/tmp/xyao-su")` 清理历史 `-NoSuOverlay` 残留（`root-mgr.ps1` 也会拒绝经 `-ExtraEnv` 覆写 `XYAO_NO_SU_OVERLAY`）。
     - 无全局 overlay 模式（`-NoSuOverlay` / `XYAO_NO_SU_OVERLAY=1`）：完全跳过 `/mnt/xyao-su-overlay` 与 `/system/bin` bind 挂载，仅将 `su` shim 部署至 `/data/local/tmp/xyao-su`（`0:2000 0750`），供 `root` 与 `adb shell` 调用，普通 App 同时受 SELinux（`shell_data_file`）与 Unix DAC 隔离而不可见；如需在设备端脱离电脑按需临时开关全局 `/system/bin/su`，可运行 `python scripts/build-su-toggle-module.py` 生成标准 KernelSU 模块 `bin/xyao-su-toggle.zip` 并刷入管理器，在模块卡片点击「操作（Action）」一键挂载/懒卸载。
3. **收尾与常驻**：默认执行 `Prim2::cleanup_leak()`（无需 `XYAO_KEEP_LEAK=1`），`exec --verify` 完成权限自检后拉起 `@xyao-rootshell` daemon。

### 2.4 复核项与持久化边界

`verify-root-mgr.ps1` 核验（默认模式完整通过共 18 项）：普通 adb shell 仍为 `uid=2000`、`kernelsu` Live、`/system/bin/su` 与 `/system/bin/sh` 校验值、普通 shell `/system/bin/su -c id` 返回 `uid=0`、PoC root daemon 可连、`/data/adb/ksud debug info` 为 `version=35341 / uapi_version=7 / lkm=true / late_load=true / runtime_mode=late-load`、Manager 安装路径与版本有效、Manager 进程持有 `[ksu_driver]` FD、init 挂载视图（`/proc/1/root/system/bin/`）可见 `su` 与原 `sh`，以及默认 cleanup 后三个 sysctl 权限 `644`、`user_reserve_kbytes=131072`、`admin_reserve_kbytes=8192`、`tcp_mem` 仍可读（只读残留）。`-NoSuOverlay` 模式完整通过共 21 项：改为校验 `/data/local/tmp/xyao-su` 哈希与 `750 0:2000` 权限、确认 `/system/bin/su` 与 `/mnt/xyao-su-overlay` 不存在且 init 挂载视图无 `su`。

**持久化边界**：BakaSU late-load 仅在本次开机周期有效。重启后 LKM、ksud、Manager `[ksu_driver]` FD、overlay、白名单 permissive policy 与 root daemon 全部复位，需重新 exploit；`/data/adb` 残留文件不代表重启后仍有 root。

### 2.5 可选：临时 su 开关模块

`xyao_su_toggle` 是一个标准 KernelSU 模块，用于在设备端按需挂载或懒卸载全局 `/system/bin/su`。模块本身不负责获取 root，只有 BakaSU Manager 正常运行在当前 boot 时，「操作（Action）」按钮才可用。

#### 2.5.1 准备 ZIP

在工作区根目录执行：

```powershell
python .\scripts\verify_assets.py
python .\scripts\build-su-toggle-module.py
Get-Item .\bin\xyao-su-toggle.zip | Select-Object Length, FullName
```

`verify_assets.py` 会确保 `assets/bakasu/su` 存在并与 `manifest.json` 匹配；打包脚本会再次校验 `su` 的 SHA-256，并把模块脚本统一转为 UNIX LF 换行、写入可执行权限。制品默认输出到 `bin\xyao-su-toggle.zip`，也可通过 `python .\scripts\build-su-toggle-module.py -o <路径>` 指定位置。

#### 2.5.2 刷入设备

先推送到设备临时目录：

```powershell
adb push .\bin\xyao-su-toggle.zip /data/local/tmp/xyao-su-toggle.zip
```

推荐在 BakaSU Manager 中刷入：打开「模块 → 安装」，选择 `/data/local/tmp/xyao-su-toggle.zip` 并按提示完成安装。

也可在当前 boot 已 root 时使用 `ksud` 命令行刷入：

```powershell
# 默认 overlay 模式
adb shell "/system/bin/su -c '/data/adb/ksud module install /data/local/tmp/xyao-su-toggle.zip'"

# -NoSuOverlay 模式
adb shell "/data/local/tmp/xyao-su -c '/data/adb/ksud module install /data/local/tmp/xyao-su-toggle.zip'"
```

首次安装后，若管理器提示需要重启，执行一次完整重启使模块落盘；随后重新运行 `root-mgr.ps1` 加载 BakaSU late-load。若模块此前已安装并完成重启落盘，后续每个 late-load boot 只需重新运行 `root-mgr.ps1`，无需重复刷 ZIP。

#### 2.5.3 使用与复核

进入 BakaSU Manager 的模块页，点击 `Ghostlock-XYAO 临时 su 开关` 卡片上的「操作（Action）」：

- 当前无 `/system/bin/su` 时：模块创建 `/mnt/xyao-su-overlay/{upper,work,merged}`，挂载 overlay 并绑定到 `/system/bin`，并更新 `module.prop` 状态描述。
- 当前已有 `/system/bin/su` 时：模块识别到 `xyao-su-overlay`，通过 `nsenter -t 1 -m --` 依次执行 `umount -l /system/bin` 与 `umount -l /mnt/xyao-su-overlay/merged`，清理临时目录并更新 `module.prop` 状态描述；若该 overlay 由默认 `root-mgr.ps1` 创建，也会一并关闭，再次点击即由模块重新挂载。

挂载后可复核：

```powershell
adb shell '/system/bin/su -c id'
adb shell 'test -x /system/bin/su && test -d /mnt/xyao-su-overlay && echo ON'
```

关闭后可复核：

```powershell
adb shell 'test ! -e /system/bin/su && test ! -e /mnt/xyao-su-overlay && echo OFF'
```

---

## 3. 适配做了什么

### 3.1 实机崩溃现象与根因

2026-12-20 使用未适配的 ALN v7 KO 首次实机成功（boot `efa26bca…`，16 项 verify 通过，当时锁屏跳过 Manager 检查），但该 boot 在 uptime **256.463s** 发生内核 panic 自动重启（`ro.boot.bootreason=kernel_panic,bug`）。

直接崩溃栈（进程为系统 `PackageManager`，pid `1902`）：

```text
GID root escalation!
kernel BUG at platform_source/see/drivers/hhee/hkip/critdata.c:187!
hkip_check_gid_root+0xc4/0xdc
  <- inode_permission+0x128/0x3dc
  <- ... <- filp_open+0x38/0x60
  <- do_track_throne+0x74/0x360 [kernelsu]
  <- ksu_track_throne_tw_func+0x40/0x50 [kernelsu]
  <- task_work_run <- do_notify_resume
```

（同份 pstore 中另有 13 条 `KernelSU: transive domain failed.`，属 SELinux 域切换失败，与此次 HKIP panic 无关。排查同类重启可用 `adb exec-out cat /sys/fs/pstore/console-ramoops-0` 搜索 `GID root escalation` / `hkip_check_gid_root`。）

**根因链（源码与反汇编互相印证）**：

1. BakaSU 的 `pkg_observer` 监听 `/data/system`，在 `packages.list` 被改写时调用 `ksu_defer_track_throne()`，将 `ksu_track_throne_tw_func` 作为**当前进程**（`PackageManager`）的 `task_work` 延迟执行（失败时还会内联回退到同步 `track_throne`）。
2. `do_track_throne()` 先 `override_creds(ksu_cred)`（uid/gid 全 0）再 `filp_open("/data/system/packages.list")`；但 `override_creds` **不经过 `commit_creds`**。
3. XYAO 内核仅在 `commit_creds`（1 处调用点）经 `hkip_update_xid_root` 维护每 PID 的 HKIP root 位图（`hkip_gid_root_bits[pid>>3]`）。`PackageManager` 线程不在位图中，`inode_permission` 遇到 `i_gid==0` 调用 `hkip_check_gid_root`（校验 PAC pid-state 与位图后）判定为提权并触发 `brk #0x800` panic。
4. 相比之下，`late-load` 初始化时已 `commit_creds` 的 `ksud`、经 `escape_with_root_profile()` 走 `commit_creds` 的 `su`、以及 PID 1 `init`（同份 pstore 在 `76.887s` 已实证其 `load_allow_list` 执行 `filp_open` 未 panic）均在允许位图中，因此不会触发该检查。

### 3.2 源码级适配（v1.0.0）与原二进制补丁演进

当前 v1.0.0（源码 commit `549c15df`，显式固定 `KSU_VERSION=35341`，相对上游 `5a0e8dd6` 完整补丁见 `assets/bakasu/patches/xyao-bakasu-v1.0.0.patch`）已从早期 ALN v7 的二进制指令补丁升级为基于官方 `v1.0.0`（`5a0e8dd6`）的源码级适配（共 18 个内核文件）：

- **借用策略与 `sys_enter` 路径**：保留 `borrowed_policy*` 预检、跳过 policydb 复制与 syscall 表修改；借用模式仅注册 `sys_enter` tracepoint，在 `__NR_setresuid` 分支为授权 App 开启 reboot seccomp 缓存、为 Manager 安装 FD 并调用 `ksu_mark_manager(ruid)`，在 `__NR_reboot` 分支走 reboot magic。
- **`kernel_umount` 接回与 HKIP 安全切凭据**：借用模式单独注册 `ksu_kernel_umount_init()`；`sys_enter(__NR_setresuid)` 对非授权普通 App / `WEBVIEW_ZYGOTE_UID` / `is_isolated_process` 通过 `kzalloc(GFP_ATOMIC)` + `task_work_add(..., TWA_RESUME)` 延迟到返回用户态前的可睡眠上下文卸载（避免原子上下文睡眠）；`ksu_handle_umount()` 在借用模式以 `prepare_creds()` ×2 + `setup_selinux(ksu_active_context(), root_cred)` + `commit_creds(root_cred)` → `try_umount` → `commit_creds(restore_cred)` 替代 `override_creds(ksu_cred)`，经合法 HVC 对称更新华为 HKIP 位图，避免 `kern_path`/`path_umount` 触达 `hkip_check_uid_root`/`hkip_check_gid_root` 触发 panic。
- **HKIP 防护**：`pkg_observer.c` 在借用模式收到 `packages.list` 后记录检测日志直接返回，不再排 `task_work` 或执行 `track_throne`；`dynamic_manager.c` 拒绝非 GET 写操作；`selinux_hide.c` 拒绝启用。
- **SELinux 域映射**：`app_profile.c` 的 `escape_with_root_profile()` 在借用模式将默认域 `u:r:ksu:s0` 映射为活动上下文 `u:r:shell:s0`，消除 `transive domain failed (-22)`；`is_task_ksu_domain()` 额外要求 `euid=0`。
- **构建对齐**：基于华为 5.10.43 参考树 + XYAO 配置（Clang 15.0.7，开启 `CONFIG_STACKPROTECTOR_PER_TASK=y`，`KCFLAGS` 恢复三个调度配置），实测 `task_struct`（`pid=0x7e0`、`cred=0x9c0`、`comm=0x9d0`）与 `selinux_state`（`avc=96`、`policy=104`）偏移一致。

### 3.3 实机回归证据

- **v1.0.0（35341 / UAPI 7，2026-12-27）**：
  - 候选 `7614ea03`（boot `652dfe6d…`）：加载 Live、`ksud debug info` 为 `version=35341 / uapi_version=7`；解锁后完整 `verify-root-mgr.ps1` **18/18 PASS**（Manager 持有 `[ksu_driver]` FD）；`adb install -r BakaSU.apk` 触发 `packages.list detected: 128`，无 HKIP panic，同 boot 存活。
  - 修复版 `549c15df`（boot `623a15b3…`）：核心 16/16 PASS、`wait_late_load_daemon_exit` 实测等待 `200ms` 确认后台 `late-load` 退出、`dmesg` 彻底消除 `transive domain failed` 报错，`adb install -r` 触发 `packages.list detected: 128` 仍零 HKIP panic、`su` 仍为 `uid=0`。
- **SELinux 白名单域收敛与 Zygisk/LSPosed 回归（2026-12-28）**：
  - 借用策略模式无法给原厂 `policydb` 打模块 `sepolicy.rule` 补丁：早期仅放行 `shell`（`1386`）时，Zygisk Next 1.5.3 注入 PID 1 `init` 报 `remote recv fd failed` 并自动写入 `disable` 禁用；对照模块 `sepolicy.rule` 后，白名单收敛为 5 个最小必需系统域：`shell`（`1386`，BakaSU 守护进程与 `su` 提权域）、`init`（`821`，Zygisk Next 注入 PID 1 必需）、`zygote`（`1459`）与 `system_server`（`1399`，Zygisk Next / LSPosed 注入依赖）、`installd`（`826`，LSPosed `dex2oat` 依赖），共占 2 个 `ebitmap_node`，所有普通 App 域（`untrusted_app*` 等）与 `netd`（`869`）保持原厂 Enforcing。
  - 实机复测（boot `51fd1dd6…`，二进制 `8014c9c1…`）：`root-mgr.ps1` + soft-reboot 一次通过；`/system/bin`、`upper`、`merged`、`/system/bin/su` 均标为 `u:object_r:system_file:s0`；`zn-daemon`、`zn-nsdaemon-zygote*`、`zn-companion64`、`zn-zygisk-companion64`、`lspd` 全部正常在线且无 `disable`/`.abort_msg`；`untrusted_app`（UID 10242）与 Termux `untrusted_app_27`（UID 10290）对 `/proc/modules`、`/proc/kallsyms`、`/proc/net/unix`、`/sys/fs/selinux/policy` 全部返回 `EACCES`，未授权 UID 调用 `/system/bin/su` 返回 `KernelSU GRANT_ROOT rejected`（exit 126），已授权 Termux UID 成功提权。
- **`kernel_umount` 接回实机回归（2026-12-28，boot `aad7d221…`）**：
  - `bakasu-custom.ko`（`429248 B`，`64f1ffd0…`）加载 Live 并完成 `ksud soft-reboot`，解锁后 `verify-root-mgr.ps1` **18/18 PASS**（Manager `PID 16079` 持有 `anon_inode:[ksu_driver]` FD）；
  - `ksud feature list` 显示 `kernel_umount = ENABLED (1)`，`ksud kernel umount list` 包含 `/system/bin` 与 `/mnt/xyao-su-overlay/merged`（`flags=2`），Zygisk Next / LSPosed 全量在线；
  - 抽检 4 个未授权 App 进程 `/proc/<pid>/mountinfo` 含 `xyao-su-overlay` 均为 0、`/proc/<pid>/root/system/bin/su` 不存在且保持原厂 Enforcing；`init` 挂载视图与普通 shell `/system/bin/su -c id` 正常；`dmesg` 累计 22+ 次 `handle umount`（覆盖 `main` 与 `usap64`），零 HKIP panic、零 atomic sleep、零 `umount failed`。
- **历史基线（旧 ALN v7 二进制补丁，2026-12-20，boot `dbbe96ae…`）**：18 项 PASS，uptime 354s 重装 APK 两次触发 `packages.list detected: 128` 无 HKIP panic。

### 3.4 已知风险与未验证项

- **长期稳定性（未验证）**：目前仅完成单次完整 boot 的核心链路与 `packages.list` 回归，未做长时间/多场景压测。
- **其他 HKIP 路径（保守提示）**：全内核扫描 `hkip_check_uid_root` 有 21 处、`hkip_check_gid_root` 有 4 处调用；BakaSU 全仓 17 处 `override_creds(ksu_cred)` 中，`sucompat` 在 borrowed-policy 下未启用，`init`/`ksud`/`su` 路径已有位图或走 `commit_creds`，`dynamic_manager` 已拒绝非 GET 写操作（返回 `-EOPNOTSUPP`），`kernel_umount` 已改用双 `prepare_creds()` + `commit_creds()` 并经实机 22+ 次 `handle umount` 零 HKIP panic 回归验证；其余尚未在实机触发过的边界路径仍保持保守风险提示。
- **普通第三方 App 授权（修复后）**：`permissive_map` 仅放行最小系统域白名单（`shell` / `init` / `zygote` / `system_server` / `installd`），各 App 域与 `netd` 保持 Enforcing；`/system/bin/su` 与 `upper` 目录在 overlay 中均标为 `system_file`，使 `untrusted_app` / `untrusted_app_25/_27/_29` 均可执行 shim，是否授予 root 完全由 KernelSU 的 UID 白名单决定（未授权 App 实测得到 `KernelSU GRANT_ROOT rejected`）。当前解锁态实机验收已通过完整 18/18 检查（含 Manager `[ksu_driver]` FD）。
- **运行约束**：不要写 `/sys/fs/selinux/load` 或重载 policy；内存白名单 permissive 副本下 `getenforce` 仍可能显示 `Enforcing`；签名窗口内 `sig_enforce=0`，异常时由 guardian 尝试恢复或随 panic 重启复位。

### 3.5 审查与复现入口

- 源码级内核适配补丁与构建配置（已入库）：
  - [assets/bakasu/patches/xyao-bakasu-v1.0.0.patch](../assets/bakasu/patches/xyao-bakasu-v1.0.0.patch)：相对 BakaSU 上游 `v1.0.0`（`5a0e8dd6`）的 18 个内核文件完整补丁；
  - [assets/bakasu/patches/xyao-104.2.0.251.config](../assets/bakasu/patches/xyao-104.2.0.251.config)：对齐 XYAO 104.2.0.251 的内核编译配置；
  - [assets/bakasu/manifest.json](../assets/bakasu/manifest.json) 与 [assets/bakasu/README.md](../assets/bakasu/README.md)：权威资产哈希、来源与编译说明；
  - [scripts/verify_assets.py](../scripts/verify_assets.py)：一键静态核对 4 项运行时资产 SHA-256、KO `vermagic` / `borrowed_policy*` 参数 / 231 个未定义符号命中与关键 XYAO 内核符号。
