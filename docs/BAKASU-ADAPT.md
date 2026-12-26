# XYAO-W00 BakaSU late-load 接入与 HKIP 适配

适用环境：**XYAO-W00 / HarmonyOS 4.2.0.251 / Linux 5.10.43**。  
前置：先完成 [docs/XYAO-W00-ROOT-FLOW.md](XYAO-W00-ROOT-FLOW.md) 的 8 步提权；本文回答三个问题：为什么选 BakaSU late-load、它怎么跑起来、XYAO 适配做了什么。

---

## 1. 为什么选 BakaSU late-load

| 方案 | 结论 | 理由 |
|---|---|---|
| KernelSU 原版 | 不选 | 面向 GKI，无 XYAO 5.10.43 现成 LKM；目标内核启用 `CONFIG_MODULE_SIG_FORCE=y`、Full LTO/CFI 与 HKIP，无实机先例。 |
| KernelSU-Next | 不选 | 同样依赖匹配的内核模块，无 XYAO/HarmonyOS 4.2 可用产物。 |
| **BakaSU late-load** | **选用** | 同 SoC（Kirin 9000S）的 ALN v7 已有跑通链路：LKM + `libksud.so` + Manager APK + `su` shim；借用 exploit 的 permissive policy，不复制 policydb、不改 syscall table、不写系统分区。 |
| 自研用户态 su daemon | 备选 | 不加载 ko、风险最低，但缺少成熟的 Manager 与授权模型。 |

### 运行时资产与静态核对

当前主流程使用 `assets/bakasu/` 下 4 个运行时资产：

- `bakasu-custom.ko`（420240 B）：XYAO 适配后的 BakaSU LKM（`kernelsu`），加载参数 `allow_shell=1 borrowed_policy=1 borrowed_policy_addr=... borrowed_avc_addr=...`。
- `libksud.so`：执行 `insmod` 与 `late-load --allow-shell --package-name com.resukisu.resukisu`。
- `BakaSU.apk`：Manager（`com.resukisu.resukisu`，versionCode `35261`），必须在 exploit **之前**用普通 adb 装好。
- `su`：经本 boot 临时 overlay 暴露到 `/system/bin/su` 的 shim，调用 BakaSU `KSU_IOCTL_GRANT_ROOT` 获取 root 后 `exec /system/bin/sh`。

静态核对（`python scripts/verify_assets.py`）：
- KO `vermagic` 为 `5.10.43 SMP preempt mod_unload modversions aarch64`，含 `borrowed_policy` 三个模块参数，`__versions` 大小为 0。
- 226 个未定义导入符号在 XYAO `symbols.kallsyms` 中全部命中（缺失 0）；其中 60 个不在标准 ksymtab，走 `libksud.so` 运行时重定位路径（由实机加载成功验证，具体机制据 ALN 文档推断）。
- 关键内核符号：`sig_enforce = 0xffffffc01333f0e8`、`selinux_state = 0xffffffc013731c68`、`init_thread_union = 0xffffffc012f64000`。
- `task_struct` 偏移沿用 exploit 实测值（`tasks` `0x6c0`、`real_cred` `0x9b8`、`cred` `0x9c0`、`comm` `0x9d0`）；模块构建时的其余结构体偏移，以及编译器差异（XYAO 内核 BiSheng 15.0.4 与 ALN 模块 clang 15.0.7）带来的 CFI/LTO 兼容性**未做静态证明（未验证）**，以实机结果为准。
- 权威 SHA-256 统一记录在 [assets/bakasu/manifest.json](../assets/bakasu/manifest.json)，由 `scripts/verify_assets.py`、`scripts/root-mgr.ps1` 与 `scripts/verify-root-mgr.ps1` 共用

---

## 2. 它怎么跑起来

### 2.1 一键构建、运行与复核

```powershell
pwsh -NoProfile -File .\build.ps1 -OutName xyaw00-root-mgr
python .\scripts\verify_assets.py
pwsh -NoProfile -File .\scripts\root-mgr.ps1
```

`root-mgr.ps1` 默认启用分核与消费窗口静默（consumer CPU 4、waiter CPU 8，源码中的默认值），运行前会检查 `Cpus_allowed_list` 含 4/8。

循环重试可用 `scripts/root-mgr-auto.ps1`；独立复核：

```powershell
pwsh -NoProfile -File .\scripts\verify-root-mgr.ps1
adb shell "/system/bin/su -c id"
```

### 2.2 宿主机脚本阶段（`scripts/root-mgr.ps1`）

1. 调用 `python scripts/verify_assets.py --assets-only` 校验本地 4 个资产，检查设备在线、型号 `XYAO-W00` 与版本 `104.2.0.251`，等待 `sys.boot_completed=1`。
2. 门禁：读取 `boot_id` 与 `Cpus_allowed_list`（必须含默认分核用的 CPU 4、8），若 `boot_id` 与 `logs/root-mgr-last-boot.txt` 相同则拒绝（每 boot 仅允许一次 exploit）；若 `kernelsu` 已加载、`/system/bin/su` 或 `/mnt/xyaw00-su-overlay` 已存在则拒绝。
3. 推送与缓存：按 MD5 将二进制与 4 个资产增量推送到跨 boot 缓存 `/data/local/tmp/xyaw00-asset-cache`，再在设备内复制到本次 boot 专属目录 `/data/local/tmp/xyaw00-mgr-<boot_id前8位>`。
4. 预装 Manager：用普通 shell 权限检查 `pm path`、`versionCode=35261` 与已安装 `base.apk` 校验值；不满足时用 `adb install -r` 重装并复核（规避曾出现过的 PM 记录在但 `/data/app` 缺失的失效安装）。对 MainActivity 可解析性只查一次，锁屏下解析失败仅告警不阻塞；触发前 `am force-stop` Manager。
5. 运行 `LEAK_ONLY=1` 获取 KASLR slide，写入 `logs/root-mgr-last-boot.txt`，触发一次 `XYAO_ROOT_MGR=1 XYAO_MGR_DIR=... SLIDE=0x...`。
6. 看到 `XYAO_ROOT_MGR: READY` 后重启 Manager，轮询进程 pid 与 `[ksu_driver]` FD 就绪（上限 30s），随后调用 `scripts/verify-root-mgr.ps1 -WaitSeconds 0`；锁屏下若 `am start` 失败则自动加 `-SkipManagerCheck` 先验收核心 `su`，解锁后手动启动 Manager 再重跑复核即可。

日志位置：宿主机 `logs/root-mgr-<时间>.log`、同 boot 门禁 `logs/root-mgr-last-boot.txt`、设备端 `$XYAO_MGR_DIR/late-load.log`。

### 2.3 设备端内核与用户态接入（`src/selinux/selinux.cpp`、`src/mgr/rootmgr.cpp`）

`XYAO_ROOT_MGR=1` 自动沿用 PoC 的 5 个默认参数。由于 `Prim2::cleanup_leak()` 会还原 sysctl 表并令内核写原语失效，**所有依赖 kRW 的步骤必须在 cleanup 之前、同一进程内完成**，且所有子进程 `exec` 前均关闭继承的 sysctl fd：

1. **step 6 权限补满**：清 securebits 后用 kRW 将当前 cred 的 `cap_permitted(+0x30)` 与 `cap_effective(+0x38)` 写为 `0x1ffffffffff`（避免 `SECBIT_NO_SETUID_FIXUP` 导致 `setuid(0)` 跳过 capability 重算，影响 `chown`/`mount`）。
2. **step 8 管理器安装（cleanup 之前）**：
   - 核对 `$XYAO_MGR_DIR` 内 3 个文件大小并 `chown 0:0` / 收紧权限（目录 `0700`）。
   - Preflight：确认 `modules_disabled==0`、`kernelsu` 未加载、`/system/bin/su` 与 `/mnt/xyaw00-su-overlay` 不存在、`sig_enforce==1`；`/data/adb/modules` 非空时默认仅打印提示并继续（设置 `XYAO_STRICT_MODULES=1` 才拒绝）。
   - 读取并校验 `selinux_state->policy`（需等于 permissive 副本 `init_thread_union + 0x100 + slide`）与 `selinux_state->avc`（内核指针）。
   - 签名窗口加载 KO：8 字节读改写将 `sig_enforce` 最低字节置 0，同时 fork guardian 子进程监听管道（父进程异常退出时兜底恢复为 1）；fork + exec `libksud.so insmod`，轮询 `/proc/modules` 直到 `kernelsu` 进入 `Live`，立刻恢复 `sig_enforce=1` 并回读验证，通知 guardian 退出。
   - late-load：以 root 运行 `libksud.so late-load --allow-shell --package-name com.resukisu.resukisu`，轮询 `/data/adb/ksud debug info` 返回 0。
   - 临时 `su` overlay：在 `/mnt/xyaw00-su-overlay/{upper,work,merged}` 复制 `/system/bin` 属主与权限、放入 `upper/su`（`0:0 0755`），挂载 overlay 到 `merged`；用 `uid=2000` 子进程试跑 `merged/sh -c id` 验证普通 shell 可遍历性，再 `mount --bind merged /system/bin`。
3. **收尾与常驻**：默认执行 `Prim2::cleanup_leak()`（无需 `XYAO_KEEP_LEAK=1`），`exec --verify` 完成权限自检后拉起 `@xyao-rootshell` daemon。

### 2.4 复核项与持久化边界

`verify-root-mgr.ps1` 核验（完整通过共 18 项）：普通 adb shell 仍为 `uid=2000`、`kernelsu` Live、`/system/bin/su` 与 `/system/bin/sh` 校验值、普通 shell `/system/bin/su -c id` 返回 `uid=0`、PoC root daemon 可连、`/data/adb/ksud debug info` 为 `lkm=true / late_load=true / runtime_mode=late-load`、Manager 安装路径与版本有效、Manager 进程持有 `[ksu_driver]` FD、init 挂载视图（`/proc/1/root/system/bin/`）可见 `su` 与原 `sh`，以及默认 cleanup 后三个 sysctl 权限 `644`、`user_reserve_kbytes=131072`、`admin_reserve_kbytes=8192`、`tcp_mem` 仍可读（只读残留）。

**持久化边界**：BakaSU late-load 仅在本次开机周期有效。重启后 LKM、ksud、Manager `[ksu_driver]` FD、overlay、permissive policy 与 root daemon 全部复位，需重新 exploit；`/data/adb` 残留文件不代表重启后仍有 root。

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

### 3.2 最小二进制补丁

在 `assets/bakasu/bakasu-custom.ko`（原 ALN v7 KO 基础上）仅修改 `.text` 中 2 条 4 字节指令（共 7 字节差异），将两函数在 prologue 之后直接跳转到各自的 epilogue：

| 位置 | `.text` VA | 文件偏移 | 原指令字 → 新指令字 | 作用 |
|---|---|---|---|---|
| `ksu_defer_track_throne+0x14` | `0x15bc0` | `0x1dbc0` | `0xd5384113` → `0x14000013` | `b 0x15c0c`：直接返回，不再 `kzalloc`/`task_work_add` 或内联 fallback |
| `ksu_track_throne_tw_func+0x14` | `0x15c68` | `0x1dc68` | `0xd5384108` → `0x1400000b` | `b 0x15c94`：保留 `kfree(cb)` 后直接返回，不调用 `do_track_throne` |

不变量、方案取舍与保留项：
- **为什么只短路这两处**：不整体禁用 `do_track_throne`（会连带废掉 `init.c` 同步扫描）；不去掉 `override_creds(ksu_cred)`（在 uid 1000 下可能无法读 `/data/app` 且需配对处理 `revert_creds`）；不把 `ksu_handle_inode_event` 的 `BL` 改 NOP（该指令带 `R_AARCH64_CALL26` 重定位，加载时会被改写）；不改内核 HKIP 检查（避免全局影响）。
- 仅 `.text` 内 7 字节变化；全部 39 个 ELF 节头、RELA 重定位节、1021 行符号表、CFI 跳表（`__cfi_check` 等）、函数入口 BTI（`hint #25`）与 226 个未定义导入均不变。
- `ksu_handle_inode_event` 仍会打印 `packages.list detected`，便于实机确认事件发生；`init` 阶段的同步 `track_throne` 与 allowlist 读取、`allow_shell=1`、`su` overlay、cleanup 均未改动。
- 代价：本 boot 内 `/data/system/packages.list` 变化后不再自动重新验签加冕 Manager，也不再按包列表裁剪 allowlist（重启后复位）。

### 3.3 实机回归证据

2026-12-20 23:10–23:17，boot `dbbe96ae-2a5b-4f4e-b76b-4632c9c7fcb1`：
- 自动循环第 12 次尝试（当时的实验参数 `SILENT_CONSUME=1 LAT_TRACE=1`，现已并入默认/移除）走完 8/8 → `XYAO_ROOT_MGR: READY` → `XYAO_POC_CHECK: PASS` → `[persist] daemon pid 5801` → cleanup。
- 解锁后启动 Manager（pid `12523`），`verify-root-mgr.ps1` 输出 **`XYAO_ROOT_MGR_VERIFY: PASS (18 checks)`**，确认 Manager 持有 `anon_inode:[ksu_driver]` FD。
- HKIP 回归：uptime 达 **354s**（超过旧崩溃点 `256.463s`）仍存活；执行 `adb install -r BakaSU.apk` 改写 `/data/system/packages.list`（mtime `1797779765` → `1797779767`），`dmesg` 在 `397.510s`、`399.398s` 两次出现 `KernelSU: packages.list detected: 128`，而 `GID root escalation`、`hkip_check_gid_root`、`do_track_throne`、`Searching for manager` 均命中 **0**，同 boot 存活且 `/system/bin/su -c id` 仍为 `uid=0`。

### 3.4 已知风险与未验证项

- **长期稳定性（未验证）**：目前仅完成单次完整 boot 的核心链路与 `packages.list` 回归，未做长时间/多场景压测。
- **其他 HKIP 路径（推断/未验证）**：全内核扫描 `hkip_check_uid_root` 有 21 处、`hkip_check_gid_root` 有 4 处调用；BakaSU 全仓 17 处 `override_creds(ksu_cred)` 中，`sucompat` 在 borrowed-policy 下未启用，`init`/`ksud`/`su` 路径已有位图或走 `commit_creds`，但 `dynamic_manager` 的同步 `track_throne`（本流程未调用）及挂模块时的 `kernel_umount` 仍存在同类风险（推断，未实机验证）。
- **普通第三方 App 授权（未验证）**：授权与 seccomp 缓存路径未在 XYAO 上单独验收，当前以普通 adb shell 的 `/system/bin/su -c id` 与 Manager FD 验收为准。
- **解锁态 Manager 就绪轮询（未验证）**：2026-12-23 `root-mgr.ps1` 的 pid + FD 轮询优化在锁屏测试中退回 `-SkipManagerCheck`，解锁态正向命中尚未实测。
- **运行约束**：不要写 `/sys/fs/selinux/load` 或重载 policy；内存 permissive 副本下 `getenforce` 仍可能显示 `Enforcing`；签名窗口内 `sig_enforce=0`，异常时由 guardian 尝试恢复或随 panic 重启复位。

### 3.5 审查与复现入口

- `research/bakasu-adapt/` 离线产物与脚本：
  - `AUDIT.txt`、`DISASM-PATCH-DIFF.txt`、`candidate-meta.json`：审计输出、反汇编 diff 与元数据；
  - `tools/build_candidate.py`、`tools/audit_candidate.py`：补丁生成与审计脚本；
  - `source-proposal/xyaw00-disable-pkg-observer-throne.patch`：源码级补丁建议（**未编译/未验证**，供未来自编 KO 参考）；
  - `disasm/`、`upstream-full/`：XYAO HKIP/KO 反汇编与 BakaSU 上游源码归档（GPL-3.0）。
