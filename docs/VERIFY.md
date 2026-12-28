# 复核清单（VERIFY）

每条主文档的结论 → 怎么自己核验。能自动的都在 `scripts/verify_assets.py`。
（在工作区根目录，PowerShell 7）

## A. 一键自动复核（资产/符号/对比）

    python .\scripts\verify_assets.py
    # 可选参数：--assets-only（跳过 boot251，仅校验 BakaSU 资产） / --fetch（缺失官方 APK/libksud.so 时自动下载解压）

预期最后一行 `RESULT: ALL OK`。它检查：

1. `assets/boot251/` 4 个文件（boot.img/Image.raw/vmlinux.elf/symbols.kallsyms）的 SHA256 是否等于脚本里的期望值（全部 OK）。
2. boot.img header：magic `ANDROID!`，page_size 0x800，header_version 2，kernel_size 26027201。
3. `symbols.kallsyms` 220291 条 / 220114 个不同名字（脚本输出：`symbol lines: 220291 unique names: 220114`）；关键符号地址（\_text/\_etext/init_task/init_cred/
   rt_mutex_adjust_prio_chain/rt_mutex_adjust_pi/init_thread_union/selinux_state）与 §4.4 表一致。
   （注：与旧工作区 104.2.0.248 `Image.raw` 的 67B/18 段逐字节差异对比已从脚本移除，作为历史证据记录在 [docs/XYAO-W00-ROOT-FLOW.md](XYAO-W00-ROOT-FLOW.md) §4.4。）
4. `assets/bakasu/` 中 `BakaSU.apk`、`libksud.so`、`bakasu-custom.ko`、`su` 的 SHA-256 与 `assets/bakasu/manifest.json` 一致；KO vermagic=`5.10.43 SMP preempt mod_unload modversions aarch64`，含 `borrowed_policy` 三个 module_param；231 个未定义导入符号全部能在 XYAO `symbols.kallsyms` 找到（其中 61 个不在标准 ksymtab，属 libksud 运行时重定位路径）；`__versions` 大小 0；关键符号 `sig_enforce=ffffffc01333f0e8`、`selinux_state=ffffffc013731c68`、`init_thread_union=ffffffc012f64000`。
   输出要点：`KO undefined symbols=231 in XYAO kallsyms missing=0`、`KO __versions size=0; imports except ksymtab=61 (expected 61; libksud runtime-relocation path)` → `RESULT: ALL OK`。

**本次实际输出（要点摘要）**（2026-12-28）：

    == 1) sha256 ==  OK x4
    == 2) boot header == OK
    == 3) 关键符号 (assets/boot251/symbols.kallsyms) == symbol lines: 220291 unique names: 220114, 8 个全 OK
    == 4) BakaSU late-load artifacts == OK x4, KO undefined symbols=231 missing=0, imports except ksymtab=61, key XYAO symbols OK
    RESULT: ALL OK

## B. 成功判据（怎么知道成功了）

- PoC #1：输出里 8 条 `[XYAO-PROGRESS] (1/8)…(8/8)`，然后 `XYAO_POC_CHECK: PASS (uid=0 euid=0)`；
  `[check]` 行应含 `getuid=0`、特权位掩码 `Prm=000001ffffffffff | Eff=000001ffffffffff | Bnd=000001ffffffffff`、proof 文件 `uid=0 gid=0 mode=0600 size=28B`。
- PoC #2：先 PASS，再 `[persist] daemon pid N`；`--client -c 'id'` 得 `uid=0(root) … context=u:r:shell:s0`。
- 日常运行日志保留在本地 `logs/`（不入库），关键里程碑成功样本另归档于 `assets/evidence/`。

## C. 手工可验的点

### C1. boot header 与 Image 解压（§4.2/4.3）

    python -c "import struct; b=open('assets/boot251/boot.img','rb').read(); print(b[:8], struct.unpack_from('<10I',b,8))"

（`Image` 是中间产物、未保留；可由 boot.img 的 0x800 偏移起再 lz4 解出。）
`Image`（26027201 B）是 lz4 legacy 分块（magic 0x184c2102；7 块 = 6×8388608 + 1×5791752，末尾 u32 56123400）→ `Image.raw` 56123400 B。
`Image.raw` 头部（arm64 Image）：`text_offset=0, image_size=0x3af0000, flags=0xa, magic 'ARMd'@0x38`。
Image.raw 里 Linux version 串在 file offset `0x2bdb569` 附近（date 串就是这个字节：见 §4.4）。

### C2. KASLR 的 0x80000（§4.5）

静态：`assets/upstream/` 的 v5.10.43 源码

    Select-String -Path .\assets\upstream\arm64_head_5.10.43.S -Pattern 'MIN_KIMG_ALIGN'
    # → "and x23, x23, MIN_KIMG_ALIGN - 1"  (line 109) ; 还有 orr x23,x23,x0 (L460)

    Select-String -Path .\assets\upstream\arm64_boot_5.10.43.h -Pattern 'MIN_KIMG_ALIGN'
    # → #define MIN_KIMG_ALIGN  SZ_2M

    Select-String -Path .\assets\upstream\arm64_kaslr_5.10.43.c -Pattern 'offset = BIT|mask ='
    # → mask 是 2MiB 对齐；offset = BIT(VA_BITS_MIN - 3) + (seed & mask)

动态：旧工作区 `xyaw00-port/HANDOFF.md` 里记录了多次实机现象——
早期 `READ_LINK=...134f3838`（未加 0x80000）读到非 swapper 的垃圾；加了 +0x80000 才读到
`swapper/`（data[99]）、init_cred（data[96]/[97]）。这些是被实验证明过的。

**诚实标注**：`x23 的物理 misalignment 恒为 0x80000` 这一点，是从「每次成功都要 +0x80000」+
head.S 公式推出来的（自洽，且每次 boot 都一致）；不是在真实内核里直接打印过 x23。

### C3. 残留通道 与 cleanup（§10）

POC 第 8 步默认调用 `Prim2::cleanup_leak()`（`XYAO_KEEP_LEAK=1` / 脚本 `-KeepLeak` 跳过）。
默认清理之后，成功状态下用 adb shell 应该看到：

    adb shell 'ls -l /proc/sys/vm/user_reserve_kbytes /proc/sys/vm/admin_reserve_kbytes /proc/sys/net/ipv4/tcp_mem'
    # → 三个都是 -rw-r--r--（0644）
    adb shell 'cat /proc/sys/vm/user_reserve_kbytes; cat /proc/sys/vm/admin_reserve_kbytes'
    # → 131072 / 8192（原值）
    adb shell 'cat /proc/sys/net/ipv4/tcp_mem'
    # → 仍显示几个数（含一个内核指针）—— tcp_mem.data 没还原完，是唯一残留的只读泄漏

带 `XYAO_KEEP_LEAK=1`（或 `-KeepLeak`）跳过 cleanup 时是旧状态：user/admin 仍 0666 → 任意本地进程可写内核。
（那种状态下实测过：`ls -l` 为 -rw-rw-rw-；`cat tcp_mem` 吐出很长一串数字；`cat user_reserve_kbytes` 是一个内核指针样的值。）

**cleanup 已在实机成功 boot 上验证**（2026-12-20，boot `efa26bca…`）：三个 sysctl mode=644，user/admin 恢复 131072/8192，tcp_mem 只读残留仍存在。

### C4. 实机验证（PoC #1 ✅ / PoC #2 ✅）

- **PoC #1**：8/8 → `uid=0`、`Prm/Eff/Bnd = 000001ffffffffff`、proof file `uid=0 gid=0 mode=0600 size=28B` → PASS。
- **PoC #2**：`poc-shell.ps1` → PASS → `[persist] daemon pid 5757` → `--client -c 'id'` → `uid=0(root) ... context=u:r:shell:s0`；
  `ps` 见 `5757 root xyao-poc-shell`。sh -i 的 `can't find tty fd` 警告无害。

### C5. SELinux 白名单收敛与普通 App Enforcing 复核

从设备 `/vendor/etc/selinux/precompiled_sepolicy`（SHA-256 `4737e4149b061cae9d787580729fc54e01b3a431b60a8de2c604e8f6c5e2cf75`，policyvers 30，`type_nprim=3816`，原厂 `permissive_map` 为空）核对并重生成 [src/selinux/permissive_types.h](../src/selinux/permissive_types.h)：

    python .\scripts\extract_sepolicy_types.py .\research\precompiled_sepolicy                                             # 只读核对
    python .\scripts\extract_sepolicy_types.py .\research\precompiled_sepolicy --emit-header .\src\selinux\permissive_types.h  # 重生成头文件

- 预期输出：`shell=1386`、`init=821`、`zygote=1459`、`system_server=1399`、`installd=826`、`untrusted_app=1420`、`netd=869`。
- 交叉佐证：用设备 `/system/bin/secilc -c 32` 以平台 31.0 CIL 重编的 v32 策略对比原厂 v30，`type < 2094` 的 2093 个编号完全一致，上述全部目标域均落在稳定前缀内。
- 注意 `/sys/fs/selinux/policyvers` 返回 `33` 是内核 `POLICYDB_VERSION_MAX` 上限而非加载策略文件版本；运行期仅能挡住不同代际内核，换固件必须重新提取编号表并实机核对。
- 实机核对（`root-mgr.ps1` 含 soft-reboot 后）：
  - `ls -ldZ /system/bin /mnt/xyao-su-overlay/upper /mnt/xyao-su-overlay/merged /system/bin/su` 均应为 `u:object_r:system_file:s0`；
  - `ps -AZ` 可见 `zn-daemon`、`zn-nsdaemon-zygote*`、`zn-companion64`、`lspd` 在线，且 `/data/adb/modules/zygisksu/disable` 与 `/data/adb/zygisksu/.abort_msg` 不存在；
  - 使用 `research/app_scope_probe.c` 编译探针以 `untrusted_app`（如 UID 10242）直接切换 `/proc/self/attr/current` 探测：`/proc/modules`、`/proc/kallsyms`、`/proc/net/unix`、`/sys/fs/selinux/policy` 均应返回 `errno=13 (Permission denied)`，未授权 UID 执行 `/system/bin/su` 返回 `KernelSU GRANT_ROOT rejected`（exit 126）。

## D. 哪些是推断/假设

- **H1（do_notify_resume 踩 waiter）**：是子代理根据反汇编提出的机制，符合现象但**没有**直接抓到。
  主文档已标 "H1 假设"。
- 分核 + 窗口静默的 9/10 vs 4/13（Fisher 双侧 p≈0.0097）为锁屏低负载下的探索性小样本统计，解锁/高负载尚未验证。
- 只来自旧 HANDOFF / 现场叙述、工作区内没有可复算日志的：残留 sysctl 0666 的观察（C3 文字）、两次早期成功的 slide。
- 「.251 未修 CVE」= 由「.251 == .248，且 .248 的 remove_waiter 反汇编是 current 版」推得（§3）。
- `bakasu-custom.ko` 已改为基于 BakaSU 官方 `v1.0.0`（`5a0e8dd6`）源码级适配（`assets/bakasu/patches/xyao-bakasu-v1.0.0.patch`），并在对齐 XYAO `104.2.0.251` 配置（`assets/bakasu/patches/xyao-104.2.0.251.config` + 华为调度宏）的 5.10.43 构建树上以 Clang 15.0.7 自编。符号名、`vermagic`、`__cfi_check` 与关键 `struct module` / `task_struct` 偏移虽已静态核对，仍不能穷尽与实机 BiSheng 内核的全部 CFI/LTO 类型哈希及剩余字段偏移；「XYAO 实机已验证」仍以 `verify-root-mgr.ps1` 与 HKIP / `kernel_umount` 实机回归结果为准。
- 「libksud 对 61 个非 ksymtab 导入做运行时重定位」来自 BakaSU/ALN 机制说明（实机 `insmod` 进入 `Live` 间接印证）；`borrowed_policy` 预检只看两个指针相等，来自适配补丁源码。

## E. 怎么重新运行

    重启设备（每个 boot 只能一次）
    pwsh -File .\scripts\poc-check.ps1

脚本会 push / 取 slide / 跑 XYAO_POC_CHECK=1 → 打印 `PASS` 并把日志存到 `logs/`。

## F. BakaSU late-load root 管理器

在干净 boot 上（每个 boot 只能试一次）：

    python .\scripts\verify_assets.py
    pwsh -NoProfile -File .\scripts\root-mgr.ps1
    pwsh -NoProfile -File .\scripts\verify-root-mgr.ps1
    adb shell '/system/bin/su -c id'

若使用无全局 overlay 模式（`-NoSuOverlay`），则对应执行：

    pwsh -NoProfile -File .\scripts\root-mgr.ps1 -NoSuOverlay
    pwsh -NoProfile -File .\scripts\verify-root-mgr.ps1 -NoSuOverlay
    adb shell '/data/local/tmp/xyao-su -c id'

`root-mgr.ps1` 负责本地资产校验（依据 `assets/bakasu/manifest.json`，支持 `--fetch` 自动补齐官方资产）、预装 Manager、增量推送与一次性 exploit，并在 `cleanup_leak()` 之前完成 LKM 加载、late-load 与临时 `su` overlay（或 `-NoSuOverlay` 下的受控 `/data/local/tmp/xyao-su`），随后默认执行 `ksud soft-reboot`（可用 `-SkipSoftReboot` 跳过）并在末尾自动调用 `verify-root-mgr.ps1`；单独运行 `verify-root-mgr.ps1` 可在解锁后或事后独立复核普通 shell `uid=2000`、`kernelsu` Live、`su` shim 与 `/system/bin/sh` 校验值、普通 shell 提权、`ksud debug info`、Manager `[ksu_driver]` FD、init 挂载视图及 cleanup 后 sysctl（默认模式完整通过共 18 项，`-NoSuOverlay` 模式额外校验受控 `su` 权限 `750 0:2000`、无 `/system/bin/su` 与零 overlay 挂载，完整通过共 21 项，末尾输出 `XYAO_ROOT_MGR_VERIFY: PASS (...)`）。完整流程、HKIP 适配与实机回归证据见 [docs/BAKASU-ADAPT.md](BAKASU-ADAPT.md)。
