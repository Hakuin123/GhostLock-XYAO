#!/usr/bin/env python3
"""从 SELinux 二进制策略中提取 type 名称到编号的对应关系，并可生成 C++ 头文件。

字段格式按 Linux 5.10 security/selinux/ss/policydb.c 的 policydb_read 实现，
仅需跳过前三个符号表即可到达 SYM_TYPES。目标设备 /sys/fs/selinux/policyvers 固定为 33：
该值是内核支持的策略版本上限（POLICYDB_VERSION_MAX），不是加载策略文件的版本。
"""

import argparse
import hashlib
import struct
from pathlib import Path

MAGIC = 0xF97CFF8C
POLICYDB_STRING = b"SE Linux"
SUPPORTED_VERSIONS = (30, 31, 32, 33)
LOADED_POLICYVERS = 33  # /sys/fs/selinux/policyvers 的期望值＝内核 POLICYDB_VERSION_MAX，非加载策略版本
CEXPR_NAMES = 5
TYPEDATUM_PROPERTY_ATTRIBUTE = 0x0002
EXPECTED_NAMES = ("shell", "zygote", "system_server", "installd", "init", "untrusted_app", "netd")


class PolicyReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError(f"策略数据截断，pos={self.pos} 需要 {n} 字节")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def string(self) -> str:
        length = self.u32()
        if length == 0:
            return ""
        # 策略文件里的字符串长度不含结尾 NUL，内核读出后会自行补上。
        return self.take(length).decode("utf-8", errors="strict")

    def skip_string(self, length: int) -> None:
        if length:
            self.take(length)

    def ebitmap(self) -> None:
        mapunit, _highbit, count = self.u32(), self.u32(), self.u32()
        if mapunit != 64:
            raise ValueError(f"不支持的 ebitmap mapunit={mapunit}")
        for _ in range(count):
            self.u32()
            self.u64()

    def perm(self) -> None:
        _len, _value = self.u32(), self.u32()
        self.skip_string(_len)

    def type_set(self) -> None:
        self.ebitmap()
        self.ebitmap()
        self.u32()

    def constraints(self, count: int) -> None:
        for _ in range(count):
            _perms, nexpr = self.u32(), self.u32()
            for _ in range(nexpr):
                expr_type, _attr, _op = self.u32(), self.u32(), self.u32()
                if expr_type == CEXPR_NAMES:
                    self.ebitmap()
                    self.type_set()

    def common(self) -> None:
        length, _value, _nprim, nel = self.u32(), self.u32(), self.u32(), self.u32()
        self.skip_string(length)
        for _ in range(nel):
            self.perm()

    def class_datum(self) -> None:
        length, length2, _value, _nprim, nel, ncons = (
            self.u32(), self.u32(), self.u32(), self.u32(), self.u32(), self.u32()
        )
        self.skip_string(length)
        self.skip_string(length2)
        for _ in range(nel):
            self.perm()
        self.constraints(ncons)
        validatetrans = self.u32()
        self.constraints(validatetrans)
        self.take(4 * 3)  # default_user/role/range
        self.take(4)      # default_type

    def role(self) -> None:
        length = self.u32()
        self.take(8)      # value + bounds
        self.skip_string(length)
        self.ebitmap()    # dominates
        self.ebitmap()    # types


def parse_types(data: bytes):
    r = PolicyReader(data)
    if r.u32() != MAGIC:
        raise ValueError("policydb magic 不匹配")
    string_len = r.u32()
    if r.take(string_len) != POLICYDB_STRING:
        raise ValueError("policydb identifier 不匹配")
    version, _config, sym_num, _ocon_num = r.u32(), r.u32(), r.u32(), r.u32()
    if version not in SUPPORTED_VERSIONS or sym_num < 4:
        raise ValueError(f"策略版本/符号表数量不符: version={version} sym_num={sym_num}")
    r.ebitmap()  # policycaps
    r.ebitmap()  # permissive_map
    types = []
    nprim = 0
    for index in range(sym_num):
        nprim, nel = r.u32(), r.u32()
        if index == 0:
            for _ in range(nel):
                r.common()
        elif index == 1:
            for _ in range(nel):
                r.class_datum()
        elif index == 2:
            for _ in range(nel):
                r.role()
        elif index == 3:
            for _ in range(nel):
                length, value, prop, _bounds = r.u32(), r.u32(), r.u32(), r.u32()
                raw = r.take(length)
                name = raw.decode("utf-8")
                if not (1 <= value <= nprim):
                    raise ValueError(f"type {name} 的 value={value} 超出 nprim={nprim}")
                types.append((name, value, bool(prop & TYPEDATUM_PROPERTY_ATTRIBUTE)))
            break
        else:
            break
    by_name = {}
    by_value = {}
    for name, value, attribute in types:
        if name in by_name:
            raise ValueError(f"type 名称重复: {name}")
        by_name[name] = (value, attribute)
        by_value[value] = name
    missing = [name for name in EXPECTED_NAMES if name not in by_name]
    if missing:
        raise ValueError(f"策略中缺少必要类型: {missing}")
    return version, nprim, types, by_name


def render_header(policy_path: Path, data: bytes, version: int, nprim: int, by_name, header_version: int) -> str:
    sha = hashlib.sha256(data).hexdigest()
    def entry(name: str) -> str:
        return f"constexpr unsigned int SELINUX_TYPE_{name.upper()} = {by_name[name][0]}UL;"
    lines = [
        "#pragma once",
        "// 本文件由 scripts/extract_sepolicy_types.py 从设备策略生成，请勿手动修改。",
        "// 加载策略的 type 编号随固件编译结果固定；换固件必须重新生成，不能沿用。",
        f"// 来源: /vendor/etc/selinux/precompiled_sepolicy (SHA-256 {sha})",
        "// SELINUX_POLICYVERS 是运行期 /sys/fs/selinux/policyvers 的期望值：内核恒返回其支持的",
        f"// 策略版本上限 POLICYDB_VERSION_MAX（本机内核 5.10.43 为 {header_version}），并非已加载策略文件的版本。",
        f"constexpr unsigned int SELINUX_POLICYVERS = {header_version}UL;",
        f"constexpr unsigned int SELINUX_POLICY_TYPE_NPRIM = {nprim}UL;",
        entry("shell"),
        entry("zygote"),
        entry("system_server"),
        entry("installd"),
        entry("init"),
        entry("untrusted_app"),
        entry("netd"),
        "",
        f"// 输入策略文件版本 {version}；{header_version} 是内核支持的版本上限，不是加载策略的版本（见上）。",
        "// 脚本不校验输入策略与设备实际加载策略的 type 编号是否一致；换固件须重新生成并实机核对。",
        "// 借用策略模式无法给原厂 policydb 打 sepolicy.rule 补丁，因此白名单放行最小必需系统域：",
        "// - shell：BakaSU 守护进程、su 提权后上下文与 root 命令；",
        "// - init：Zygisk Next 1.5.3 注入 PID 1 init（跨 socket 接收 payload FD）必需；",
        "// - zygote / system_server：Zygisk Next 注入与 LSPosed 系统侧依赖；",
        "// - installd：LSPosed 对 dex2oat 的 nosuid_transition 依赖。",
        "// 所有普通 App 域（untrusted_app* 等）与 netd 等其余域保持原厂 Enforcing。",
        "constexpr unsigned int SELINUX_PERMISSIVE_TYPES[] = {",
        "    SELINUX_TYPE_SHELL,",
        "    SELINUX_TYPE_INIT,",
        "    SELINUX_TYPE_ZYGOTE,",
        "    SELINUX_TYPE_SYSTEM_SERVER,",
        "    SELINUX_TYPE_INSTALLD,",
        "};",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path, help="precompiled_sepolicy 文件路径")
    parser.add_argument("--emit-header", type=Path, help="输出生成头文件的路径")
    parser.add_argument("--header-policyvers", type=int, default=LOADED_POLICYVERS, help="写入头文件的 policyvers 期望值（内核支持的版本上限）")
    parser.add_argument("--show", nargs="*", default=EXPECTED_NAMES, help="打印这些类型的编号")
    args = parser.parse_args()
    data = args.policy.read_bytes()
    version, nprim, types, by_name = parse_types(data)
    print(f"policy={args.policy} size={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
    print(f"version={version} type_nprim={nprim} type_entries={len(types)}")
    for name in args.show:
        if name in by_name:
            value, attribute = by_name[name]
            print(f"{name:16s} value={value:5d} attribute={int(attribute)}")
        else:
            print(f"{name:16s} <absent>")
    if args.emit_header:
        args.emit_header.write_text(render_header(args.policy, data, version, nprim, by_name, args.header_policyvers), encoding="utf-8", newline="\n")
        print(f"wrote {args.emit_header}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
