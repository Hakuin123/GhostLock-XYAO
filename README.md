# GhostLock-XYAO

本项目是针对 **HUAWEI MatePad Pro 11 英寸 2024（XYAO-W00）** 的 GhostLock（CVE-2026-43499）移植工程，用于在 Windows 上通过 USB 调试给自己的平板获取临时 root（`uid=0`）权限与临时 root 命令行，以及可选的 root 权限管理器。

> **⚠ 适用边界**
> - **仅限已验证环境**：只对 **XYAO-W00 / HarmonyOS 4.2.0.251 / 内核 5.10.43** 验证过；其他机型或系统版本地址完全不同，**不能使用**。
> - **非永久 / 非一键**：不是「一键永久 root」，存在随机失败概率，且重启后所有效果全部清空。
> - **合法授权**：仅限用于你本人合法拥有的设备测试，操作与系统风险由使用者自行承担。

## 准备条件

- **电脑端**：Windows 系统 + **PowerShell 7**（`pwsh`）+ **Python 3**（`python`）+ `adb` 工具（均已加入系统 `PATH` 环境变量）。
- **设备端**：USB 数据线连接电脑；平板已开启「开发者选项 → USB 调试」并在弹窗中点击「始终允许」。

## 你能拿到什么

- **PoC #1（权限自检）**：运行 `pwsh -File .\scripts\poc-check.ps1`，走完 8 步后输出 `XYAO_POC_CHECK: PASS (uid=0 euid=0)`（表示拿到 `uid=0`、完整 `capabilities`（Linux 细分特权）且能写入 root 专属文件），然后自动退出。
- **PoC #2（临时 root 命令行）**：运行 `pwsh -File .\scripts\poc-shell.ps1`，成功后会启动一个 `daemon`（后台常驻服务进程）并输出 `[persist] daemon pid N`，接着用 `.\scripts\poc-shell-client.ps1` 连接即可拿到 root shell。
- **（可选）root 权限管理器（BakaSU late-load）**：运行 `pwsh -File .\scripts\root-mgr.ps1`，预装 Manager、在本次 boot 内加载 BakaSU LKM、启动 ksud 并默认执行一次软重启以激活模块，让普通 adb shell 可直接调用 `/system/bin/su`。

## 逐步操作指南

在工作区根目录打开 PowerShell 7，按下面步骤直接复制命令执行（设备默认用 `$env:ANDROID_SERIAL` 环境变量或脚本的 `-Serial` 参数指定；都不设时 adb 自动选唯一的设备）：

### 第 1 步：确认设备连接与本地文件（可选校验）

```powershell
adb devices -l
python .\scripts\verify_assets.py
```

- **预期输出**：`adb devices -l` 中出现你的设备序列号及 `device` 字样；`verify_assets.py` 末尾输出 `RESULT: ALL OK`。
- `bin\xyao-poc-check`、`bin\xyao-poc-shell`、`bin\xyao-root-mgr` 为同一编译产物，模式由 `XYAO_POC_CHECK` / `XYAO_POC_SHELL` / `XYAO_ROOT_MGR` 环境变量切换。

### 第 2 步：运行提权

**选项 A：只验证能否成功提权（PoC #1）**
```powershell
pwsh -File .\scripts\poc-check.ps1
```
- **成功表现**：依次打印 `[XYAO-PROGRESS] (1/8)` 到 `(8/8)`，最后出现 `XYAO_POC_CHECK: PASS (uid=0 euid=0)` 与 `[+] PASS: 提权与权限查验通过 -- 完整日志: ...`。

**选项 B：验证后直接获取可交互 root shell（PoC #2）**
```powershell
pwsh -File .\scripts\poc-shell.ps1
```
- **成功表现**：先看到 `XYAO_POC_CHECK: PASS (uid=0 euid=0)`，紧接着出现 `[persist] daemon pid <数字>`（例如 `5757`）。

**选项 C（可选）：接入 BakaSU late-load root 权限管理器**
```powershell
pwsh -NoProfile -File .\scripts\root-mgr.ps1                  # 默认：挂载临时 /system/bin overlay，就绪后自动软重启
pwsh -NoProfile -File .\scripts\root-mgr.ps1 -NoSuOverlay     # 无全局 overlay：不改 /system/bin，仅放受控 /data/local/tmp/xyao-su
pwsh -NoProfile -File .\scripts\root-mgr.ps1 -SkipSoftReboot  # 跳过自动 ksud soft-reboot
```
> 命令行用法参见：[docs/XYAO-W00-ROOT-FLOW.md#9.4](docs/XYAO-W00-ROOT-FLOW.md#94-可选bakasu-late-load-root-管理器)
- **成功表现**：`XYAO_ROOT_MGR: READY` → `XYAO_POC_CHECK: PASS` → `[persist] daemon pid N` → 自动执行 `ksud soft-reboot`（屏幕短暂软重启，可用 `-SkipSoftReboot` 跳过）→ `XYAO_ROOT_MGR_VERIFY: PASS (...)`；成功后可用 `pwsh -NoProfile -File .\scripts\verify-root-mgr.ps1` 与 `adb shell '/system/bin/su -c id'` 复核（若使用了 `-NoSuOverlay`，复核命令加 `-NoSuOverlay`，ADB 侧改用 `adb shell '/data/local/tmp/xyao-su -c id'`）。
- 该模式在第 8 步（默认 cleanup 之前）加载经 XYAO HKIP 适配的 BakaSU v1.0.0（35341 / UAPI 7）LKM、运行 `late-load` 并经本 boot 临时 overlay 提供 `/system/bin/su`（仅本 boot 有效、非开机自启）；选型、完整流程、HKIP 适配与实机回归详见 [docs/BAKASU-ADAPT.md](docs/BAKASU-ADAPT.md)。
- **可选：临时 su 开关模块**：准备并刷入后可在 BakaSU Manager 中按需挂载或懒卸载 `/system/bin/su`：
  ```powershell
  python .\scripts\verify_assets.py
  python .\scripts\build-su-toggle-module.py
  adb push .\bin\xyao-su-toggle.zip /data/local/tmp/xyao-su-toggle.zip
  ```
  打开 BakaSU Manager 的「模块 → 安装」，选择 `/data/local/tmp/xyao-su-toggle.zip`。首次安装若管理器提示需要重启，完整重启后重新运行 `root-mgr.ps1`，在模块卡片点击「操作（Action）」即可切换。完整步骤见 [docs/BAKASU-ADAPT.md#25-可选临时-su-开关模块](docs/BAKASU-ADAPT.md#25-可选临时-su-开关模块)。

### 第 3 步：连入 root shell（仅选项 B 需要）

```powershell
pwsh -File .\scripts\poc-shell-client.ps1 -Cmd 'id'   # 执行单条命令验证身份
pwsh -File .\scripts\poc-shell-client.ps1             # 进入交互式 root shell
```
- **成功表现**：`-Cmd 'id'` 返回 `uid=0(root) gid=0(root) ...`；交互模式进入后直接拥有 root 命令行。

## 失败了怎么办？

由于内核竞态存在随机性，并非每次都能一次成功。如果脚本未输出成功标志：
1. 在电脑运行 `adb devices -l` 检查设备是否还在线。
2. **如果还有设备**：
   - 运行 `poc-check.ps1` / `poc-shell.ps1` 且未破坏内核状态时，可在**同一次开机内**直接再跑一遍。
   - 运行 `root-mgr.ps1` 时，一旦进入提权阶段就会记录当前 `boot_id` 到 `logs/root-mgr-last-boot.txt`，即使设备未自动重启，同 boot 再次运行也会被防重入门禁拦截（exit 3），需手动重启后再试（循环重试可用 `scripts/root-mgr-auto.ps1`）。
3. **如果设备掉线**：失败后设备通常会自动重启，等待开机后再重新运行即可。若卡死可长按「音量下 + 电源键」强制重启。

## 成功之后要注意什么

- **同一开机周期内严禁再跑**：一旦成功拿到过权限，在**这一次开机内不要再次运行** `poc-check.ps1` 或 `poc-shell.ps1`，否则必定死机。
- `root-mgr.ps1` 已把最近消费过 exploit 的 boot_id 写到 `logs/root-mgr-last-boot.txt`，同一 boot 再跑会在触发前被拒绝。
- **重启即恢复原状**：后台 `daemon` 仅存活到关机或重启；平板重启后所有权限与系统文件改动全部失效，下次需要时请重新执行流程。

## 安全风险说明

- **内核写通道默认会收尾**：流程中途 `/proc/sys/vm/user_reserve_kbytes` 等会短暂变成 `0666`（任何本地进程可写）→ PoC 第 8 步默认 `cleanup_leak()` 把 mode 等还原（0644），user/admin 两个表恢复原值；只剩 tcp_mem 的 data 指针没还原完（0644 可读，只读泄漏）。`-KeepLeak` / `XYAO_KEEP_LEAK=1` 可跳过清理（调试用，会把旧状态保留到重启）。
- **SELinux 仅内存白名单绕过**：`SELinux`（Android 系统级强制访问控制机制）只是在内存中被替换为**仅白名单域 permissive** 的策略副本（默认仅放行 `shell`、`init`、`zygote`、`system_server`、`installd`，见 `src/selinux/permissive_types.h`），普通 App（`untrusted_app`）与 `netd` 等域仍按原厂策略 Enforcing；用 `getenforce` 查看仍会显示 `Enforcing`。该编号表绑定本机固件策略；运行期只校验 `policyvers=33`，不校验 type 编号，换固件或同版本不同构建必须重新生成并实机核对；完成调试后建议重启设备以消除暴露面，所有风险自担。

## 深入了解与工作区目录

| 路径 | 说明 |
|---|---|
| [docs/XYAO-W00-ROOT-FLOW.md](docs/XYAO-W00-ROOT-FLOW.md) | **技术主文档**：完整讲解漏洞原理、偏移推导、8 步流程、可靠性与默认优化、命令行用法与残留风险。 |
| [docs/VERIFY.md](docs/VERIFY.md) | **复核清单**：每条技术结论与二进制数据的独立验证命令和证据对照。 |
| [docs/BAKASU-ADAPT.md](docs/BAKASU-ADAPT.md) | **root 管理器与 HKIP 适配**：BakaSU late-load 的选型、运行流程、HKIP 补丁与持久化边界。 |
| `scripts/`、`bin/`、`src/`、`build.ps1` | PowerShell 7 运行脚本（含自动循环重试 `root-mgr-auto.ps1`）、PoC 与 root 管理器二进制、适配源码及 NDK 构建脚本。 |
| `modules/xyao_su_toggle/` | 可选临时 `su` 开关 KernelSU 模块源码（由 `scripts/build-su-toggle-module.py` 打包为 `bin/xyao-su-toggle.zip`）。 |
| `assets/boot251/`、`assets/upstream/` | 实机导出的 4.2.0.251 内核镜像/符号，以及 Linux 5.10.43 上游参考源码。 |
| `assets/bakasu/` | BakaSU Manager APK、`libksud.so`、XYAO 适配 ko、`su` shim、许可证与 `manifest.json`。 |

## 致谢

- @natsuu233 — [GhostLock / GhostLock-BRE](https://github.com/natsuu233/GhostLock-BRE)（上游原始工程）
- [Misaka-Zhao/CVE-2026-43499-ALN](https://github.com/Misaka-Zhao/CVE-2026-43499-ALN)（同 SoC 参考）
- [tiann/KernelSU](https://github.com/tiann/KernelSU)（KernelSU 内核模块与管理框架）
- [Baka-SU/BakaSU](https://github.com/Baka-SU/BakaSU)（BakaSU 管理器、libksud 与适配源码）
