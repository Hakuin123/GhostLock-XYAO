# BakaSU 资产说明

本目录是 XYAO-W00（MatePad Pro 11 英寸 2024，HarmonyOS 4.2.0.251，内核 5.10.43）GhostLock + BakaSU late-load 流程使用的设备端资产。`scripts/root-mgr.ps1` 会在 exploit 前校验这些文件并把它们推到设备；只有下面 4 个文件参与当前主流程。

| 文件 | 用途 |
| --- | --- |
| `BakaSU.apk` | BakaSU Manager（`com.resukisu.resukisu`，versionCode 35261）；由 `root-mgr.ps1` 在 exploit 前用 `adb install -r` 安装 |
| `libksud.so` | ksud / late-load 用户态组件 |
| `bakasu-custom.ko` | XYAO 适配后的 BakaSU 内核模块（KO），在 exploit 的签名窗口内加载 |
| `su` | 挂到 `/system/bin/su` 的 su shim（临时 overlay，仅本 boot 有效） |

这些改动都只在本次开机周期内有效；重启后 LKM、ksud、overlay 和 Manager 的 `[ksu_driver]` FD 都会消失，需要重新运行 exploit。

## 来源与改动

- `BakaSU.apk`、`libksud.so` 来自 BakaSU 上游 commit `5d6d1843c8937f5ff2a145dc89a0cf46030ae6f8` 的构建（[CI run 43722184020](https://github.com/Baka-SU/BakaSU/actions/runs/43722184020)）；上游源码见 [Baka-SU/BakaSU](https://github.com/Baka-SU/BakaSU/tree/5d6d1843c8937f5ff2a145dc89a0cf46030ae6f8)。
- `su` 为对应 BakaSU UAPI 的 su shim 构建产物。
- `bakasu-custom.ko` 基于 ALN v7 补丁后的 BakaSU，并做 XYAO HKIP 适配：在 `ksu_defer_track_throne` 与 `ksu_track_throne_tw_func` 的 prologue 后直接跳转到 epilogue，禁用 `/data/system/packages.list` 变化触发的延迟 `track_throne`，避免 `hkip_check_gid_root` 触发内核 panic。详见 `docs/BAKASU-ADAPT.md`。
- 本目录只保留适配后的 `bakasu-custom.ko`，不再包含原 ALN v7 KO 备份和上游的 `SHA256SUMS.txt`。

## 哈希

预期 SHA-256 统一记录在 [manifest.json](manifest.json)（键为文件名，值为 SHA-256）。`scripts/verify_assets.py` 与 `scripts/root-mgr.ps1` 共用这一份清单，后者通过 `verify_assets.py --assets-only` 调用同一校验实现；`scripts/verify-root-mgr.ps1` 也从中读取 su/APK 的期望哈希。

更新任一资产时只改 `manifest.json`，然后运行 `python scripts/verify_assets.py --assets-only` 复核。

## 许可证

BakaSU 以 GPL-3.0 授权，完整文本见同目录的 `BakaSU-GPL-3.0.txt`。二进制与补丁的使用和再分发需遵守该许可证及上游声明。
