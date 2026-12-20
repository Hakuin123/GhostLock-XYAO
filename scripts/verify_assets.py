#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""复核 assets/boot251 的哈希 / boot header / 关键符号。
用法: python scripts/verify_assets.py   (在 xyao-root-flow 任意目录跑均可)
"""
import hashlib, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
B = ROOT / "assets" / "boot251"

EXPECT = {
    "boot.img": "865e8013822e2669eed5a009ff35804319a37b95db917a03cbd50d5e454b813c",
    "Image.raw": "27969ebe9120a6ffbfef703f5c6ddfee6ffd61cd72f63b950c975c16d1a253a8",
    "vmlinux.elf": "7e3f545aee95dde8767dfdb2bbce39d378a7b957fc765e9da0c42ec42b38c3e9",
    "symbols.kallsyms": "3dc2161b91bea176ebd97dd0f7743fffdece24b8da593a5628e193666d412e62",
}
SYMS = {
    "_text": "ffffffc010000000", "_etext": "ffffffc012220000",
    "init_task": "ffffffc0134f3180", "init_cred": "ffffffc0133a7c18",
    "rt_mutex_adjust_prio_chain": "ffffffc0105f4c4c",
    "rt_mutex_adjust_pi": "ffffffc0101d264c",
    "init_thread_union": "ffffffc012f64000", "selinux_state": "ffffffc013731c68",
}

def main():
    fails = 0
    print("== 1) sha256 ==")
    for name, exp in EXPECT.items():
        got = hashlib.sha256((B / name).read_bytes()).hexdigest()
        ok = got == exp
        fails += (not ok)
        print(("OK  " if ok else "FAIL") + f" {name} {got[:24]}...")

    print("== 2) boot header ==")
    b = (B / "boot.img").read_bytes()
    ks, ka, rs, ra, ss, sa, ta, ps, hv, ov = struct.unpack_from("<10I", b, 8)
    print("magic", b[:8], "kernel_size", ks, "page_size", hex(ps), "header_version", hv,
          "kernel_addr", hex(ka), "ramdisk_size", rs)
    ok = b[:8] == b"ANDROID!" and ps == 0x800 and hv == 2 and ks == 26027201
    fails += (not ok); print("OK" if ok else "FAIL")

    print("== 3) 关键符号 (assets/boot251/symbols.kallsyms) ==")
    syms = {}
    for line in (B / "symbols.kallsyms").read_text(encoding="utf-8", errors="replace").splitlines():
        p = line.split()
        if len(p) == 3:
            syms[p[2]] = p[0]
    nlines = sum(1 for l in (B / "symbols.kallsyms").read_text(encoding="utf-8", errors="replace").splitlines() if len(l.split()) == 3)
    print("symbol lines:", nlines, "unique names:", len(syms))
    ok = (nlines == 220291 and len(syms) == 220114)
    fails += (not ok); print("OK" if ok else "FAIL")
    for name, exp in SYMS.items():
        got = syms.get(name)
        ok = got == exp
        fails += (not ok)
        print(("OK  " if ok else "FAIL") + f" {name} {got}")

    print("\nRESULT:", "ALL OK" if fails == 0 else f"{fails} FAIL(s)")
    return 0 if fails == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())