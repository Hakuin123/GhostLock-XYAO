# BakaSU 资产说明

本目录是 XYAO-W00（MatePad Pro 11 英寸 2024，HarmonyOS 4.2.0.251，内核 5.10.43）GhostLock + BakaSU late-load 流程使用的设备端资产。`scripts/root-mgr.ps1` 会在 exploit 前校验这些文件并把它们推到设备；只有下面 4 个文件参与当前主流程。

| 文件 | 用途 |
| --- | --- |
| `BakaSU.apk` | BakaSU Manager（`com.resukisu.resukisu`，v1.0.0 / versionCode 35341）；由 `root-mgr.ps1` 在前置阶段用 `adb install -r` 安装 |
| `libksud.so` | ksud / late-load 用户态组件 |
| `bakasu-custom.ko` | XYAO 适配后的 BakaSU 内核模块（KO），在 exploit 的签名窗口内加载 |
| `su` | 挂到 `/system/bin/su` 的 su shim（临时 overlay，仅本 boot 有效） |

这些改动都只在本次开机周期内有效；重启后 LKM、ksud、overlay 和 Manager 的 `[ksu_driver]` FD 都会消失，需要重新运行 exploit。

## 来源与改动

- `BakaSU.apk`、`libksud.so` 来自 BakaSU 官方正式版 `v1.0.0`（commit `5a0e8dd6cbfe62690d8060a3c3e98d35fe686eac`，versionCode 35341，UAPI 7）。
- `su` 为对应 BakaSU UAPI 7 的 su shim 构建产物。
- `bakasu-custom.ko` 基于官方 `v1.0.0` 做源码级借用策略与 XYAO HKIP 适配编译（`v1.0.0-549c15df@BakaSU`，`KSU_VERSION=35341`）：在 `pkg_observer.c` 禁用 `packages.list` 延迟 `track_throne`、拒绝动态管理器写操作与 `selinux_hide`、并在借用模式下将默认根域映射为 `u:r:shell:s0`。详见 `docs/BAKASU-ADAPT.md`。
- `BakaSU.apk`、`libksud.so` 为未经修改的官方 v1.0.0 原版产物，已移出 Git 跟踪（加入 `.gitignore`）；首次运行 `scripts/root-mgr.ps1` 或 `python scripts/verify_assets.py --assets-only --fetch` 时会自动按 `manifest.json` 下载 APK、校验 SHA-256 并解压出 `libksud.so`。

## 哈希

预期 SHA-256 统一记录在 [manifest.json](manifest.json)（键为文件名，值为 SHA-256）。`scripts/verify_assets.py` 与 `scripts/root-mgr.ps1` 共用这一份清单，后者通过 `verify_assets.py --assets-only` 调用同一校验实现；`scripts/verify-root-mgr.ps1` 也从中读取 su/APK 的期望哈希。

更新任一资产时只改 `manifest.json`，然后运行 `python scripts/verify_assets.py --assets-only` 复核。

## 许可证

BakaSU 以 GPL-3.0 授权，完整文本见同目录的 `BakaSU-GPL-3.0.txt`。二进制与补丁的使用和再分发需遵守该许可证及上游声明。
