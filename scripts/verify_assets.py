#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""复核 assets/boot251 的哈希 / boot header / 关键符号及 BakaSU 资产。
用法: python scripts/verify_assets.py [--assets-only] [--fetch]   (在工作目录跑即可)
"""
import hashlib, json, struct, sys, urllib.request, zipfile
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

BAKASU_DIR = ROOT / "assets" / "bakasu"
BAKASU_MANIFEST = BAKASU_DIR / "manifest.json"


def load_bakasu_manifest():
    """读取 assets/bakasu/manifest.json：BakaSU 运行时资产的唯一哈希与来源清单。"""
    data = json.loads(BAKASU_MANIFEST.read_text(encoding="utf-8"))
    files = data.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("manifest 缺少非空 files 映射")
    upstream = data.get("upstream") or {}
    return files, upstream


def _sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_upstream_assets(expected, upstream):
    """按 manifest.upstream 自动补齐缺失或哈希不符的官方文件（下载 APK / 解压 libksud.so）。"""
    # 先处理直接下载项（如 BakaSU.apk），再处理从 APK 解压项（如 libksud.so），确保依赖顺序正确。
    ordered = sorted(upstream.items(), key=lambda kv: 0 if "url" in kv[1] else 1)
    for name, spec in ordered:
        exp = expected.get(name, "").lower()
        dst = BAKASU_DIR / name
        if dst.is_file() and exp and _sha256_file(dst) == exp:
            continue
        tmp = BAKASU_DIR / (name + ".tmp")
        try:
            if "url" in spec:
                url = spec["url"]
                print(f"FETCH {name} <- {url}")
                req = urllib.request.Request(url, headers={"User-Agent": "xyao-root-flow/verify_assets"})
                with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
                    while True:
                        buf = resp.read(256 * 1024)
                        if not buf:
                            break
                        out.write(buf)
            elif "extract_from" in spec and "entry" in spec:
                src = BAKASU_DIR / spec["extract_from"]
                if not src.is_file():
                    print(f"FAIL extract {name}: 缺少源包 {src.name}")
                    continue
                print(f"EXTRACT {name} <- {src.name}:{spec['entry']}")
                with zipfile.ZipFile(src, "r") as zf:
                    tmp.write_bytes(zf.read(spec["entry"]))
            else:
                continue
            got = _sha256_file(tmp)
            if exp and got != exp:
                print(f"FAIL {name} 哈希校验不通过: got={got} expected={exp}")
                tmp.unlink(missing_ok=True)
                continue
            tmp.replace(dst)
        except Exception as e:
            print(f"FAIL 获取 {name}: {e}")
            tmp.unlink(missing_ok=True)


def check_bakasu_hashes(fetch=False):
    """按 manifest 校验 BakaSU 运行时资产，返回失败数。"""
    try:
        expected, upstream = load_bakasu_manifest()
    except Exception as e:
        print(f"FAIL 读取 BakaSU manifest: {e}")
        return 1
    if fetch and upstream:
        ensure_upstream_assets(expected, upstream)
    fails = 0
    for name, exp in expected.items():
        p = BAKASU_DIR / name
        if not p.is_file():
            fails += 1; print(f"FAIL missing {name} (可加 --fetch 自动获取)"); continue
        got = _sha256_file(p)
        ok = got == exp.lower()
        fails += (not ok)
        print(("OK  " if ok else "FAIL") + f" {name} {got[:24]}...")
    return fails


def elf_sections(data):
    """最小 ELF64 小端 section 解析，仅用于核对 BakaSU KO 的 symtab/__versions。"""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not ELF64 little-endian")
    import struct as _st
    shoff = _st.unpack_from("<Q", data, 0x28)[0]
    shentsize = _st.unpack_from("<H", data, 0x3A)[0]
    shnum = _st.unpack_from("<H", data, 0x3C)[0]
    shstrndx = _st.unpack_from("<H", data, 0x3E)[0]
    secs = []
    for i in range(shnum):
        off = shoff + i * shentsize
        (name, typ, flags, addr, offset, size, link, info, align, entsize) = _st.unpack_from("<IIQQQQIIQQ", data, off)
        secs.append(dict(name=name, sh_type=typ, sh_offset=offset, sh_size=size, sh_link=link, sh_entsize=entsize))
    st = secs[shstrndx]
    for s in secs:
        raw = data[st["sh_offset"] + s["name"]:]
        s["name_str"] = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return secs

def elf_undefined_symbols(data):
    import struct as _st
    secs = elf_sections(data)
    byname = {s["name_str"]: s for s in secs}
    symtab = byname[".symtab"]
    strtab = secs[symtab["sh_link"]]
    out = []
    n = symtab["sh_size"] // (symtab["sh_entsize"] or 24)
    for i in range(n):
        off = symtab["sh_offset"] + i * (symtab["sh_entsize"] or 24)
        st_name, st_info, st_other, st_shndx, st_value, st_size = _st.unpack_from("<IBBHQQ", data, off)
        if st_shndx != 0 or st_name == 0:
            continue
        nm = data[strtab["sh_offset"] + st_name:].split(b"\x00", 1)[0].decode("utf-8", "replace")
        if nm:
            out.append(nm)
    return out

def main():
    fetch = "--fetch" in sys.argv[1:]
    if "--assets-only" in sys.argv[1:]:
        print("== BakaSU late-load artifacts ==")
        fails = check_bakasu_hashes(fetch=fetch)
        print("\nRESULT:", "ALL OK" if fails == 0 else f"{fails} FAIL(s)")
        return 0 if fails == 0 else 1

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

    print("== 4) BakaSU late-load artifacts ==")
    bk = ROOT / "assets" / "bakasu"
    fails += check_bakasu_hashes(fetch=fetch)
    ko = (bk / "bakasu-custom.ko").read_bytes()
    ok_vm = b"vermagic=5.10.43 SMP preempt mod_unload modversions aarch64\x00" in ko
    ok_param = all(x in ko for x in (b"borrowed_policy\x00", b"borrowed_policy_addr\x00", b"borrowed_avc_addr\x00"))
    print("KO vermagic / borrowed_policy module params:", "OK" if ok_vm and ok_param else "FAIL")
    fails += (not (ok_vm and ok_param))
    try:
        secs = elf_sections(ko)
        byname = {s["name_str"]: s for s in secs}
        undef = elf_undefined_symbols(ko)
        miss = sorted(set(undef) - set(syms))
        noexp = [n for n in set(undef) if ("__ksymtab_" + n) not in syms and ("__ksymtab_gpl_" + n) not in syms]
        print(f"KO undefined symbols={len(set(undef))} in XYAO kallsyms missing={len(miss)}")
        print(f"KO __versions size={byname.get('__versions', {}).get('sh_size', -1)}; imports except ksymtab={len(noexp)} (expected 61; libksud runtime-relocation path)")
        if miss: print("missing:", ", ".join(miss[:20]))
        ok_elf = len(set(undef)) == 231 and not miss
        fails += (not ok_elf); print("OK" if ok_elf else "FAIL")
        print("key XYAO symbols: sig_enforce=", syms.get("sig_enforce"), "selinux_state=", syms.get("selinux_state"), "init_thread_union=", syms.get("init_thread_union"))
        ok_addr = syms.get("sig_enforce") == "ffffffc01333f0e8" and syms.get("selinux_state") == "ffffffc013731c68"
        fails += (not ok_addr); print("OK" if ok_addr else "FAIL")
    except Exception as e:
        fails += 1; print("FAIL ELF audit:", e)

    print("\nRESULT:", "ALL OK" if fails == 0 else f"{fails} FAIL(s)")
    return 0 if fails == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())