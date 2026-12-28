#!/usr/bin/env python3
"""将 modules/xyao_su_toggle 与 assets/bakasu/su 打包为标准 KernelSU 可刷入模块 ZIP。

特点：
- 严格遵循 KernelSU 原版模块格式（所有脚本与 module.prop 强制使用 UNIX LF 换行）；
- 打包前对照 assets/bakasu/manifest.json 校验 su shim 的 SHA-256，不把重复二进制塞进 Git；
- 输出至 bin/xyao-su-toggle.zip（兼容 KernelSU / KernelSU-Next / SukiSU / BakaSU / APatch）。
"""

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE_SRC = ROOT / "modules" / "xyao_su_toggle"
SU_ASSET = ROOT / "assets" / "bakasu" / "su"
MANIFEST = ROOT / "assets" / "bakasu" / "manifest.json"
DEFAULT_OUT = ROOT / "bin" / "xyao-su-toggle.zip"

EXEC_RELPATHS = {
    "action.sh",
    "service.sh",
    "customize.sh",
    "META-INF/com/google/android/update-binary",
    "bin/su",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def add_entry(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int) -> None:
    # 固定时间戳保证重复构建产物可复现，同时写入 POSIX 权限位供安装器识别。
    info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix
    info.external_attr = (0o100000 | mode) << 16
    zf.writestr(info, data)


def build_zip(out_path: Path) -> None:
    if not MODULE_SRC.is_dir():
        raise FileNotFoundError(f"模块源码目录不存在: {MODULE_SRC}")
    if not SU_ASSET.is_file():
        raise FileNotFoundError(f"缺少 su shim 资产: {SU_ASSET}")

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected_su_sha = manifest["files"]["su"].lower()
    su_bytes = SU_ASSET.read_bytes()
    actual_su_sha = sha256_bytes(su_bytes)
    if actual_su_sha != expected_su_sha:
        raise ValueError(f"su shim SHA-256 不匹配: actual={actual_su_sha} expected={expected_su_sha}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in MODULE_SRC.rglob("*") if p.is_file())
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in files:
            rel = p.relative_to(MODULE_SRC).as_posix()
            raw = p.read_bytes()
            # 强制转为 UNIX LF，符合 KernelSU 文档对 module.prop 与脚本的换行要求。
            raw = raw.replace(b"\r\n", b"\n")
            mode = 0o755 if rel in EXEC_RELPATHS else 0o644
            add_entry(zf, rel, raw, mode)
        add_entry(zf, "bin/su", su_bytes, 0o755)

    out_sha = sha256_bytes(out_path.read_bytes())
    print(f"[+] built {out_path} ({out_path.stat().st_size} B, sha256={out_sha})")
    print(f"[+] bundled bin/su (sha256={actual_su_sha})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-o", "--out", type=Path, default=DEFAULT_OUT, help="输出 ZIP 路径")
    args = parser.parse_args()
    build_zip(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
