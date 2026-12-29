#!/usr/bin/env python3
"""从 vendor_boot.img 里取出设备自带的已编译 SELinux 策略，并核对若干已知值。

用法：
    python3 tools/verify_vendor_sepolicy.py <vendor_boot.img 路径>

只读、无第三方依赖（除 python-lz4）。默认不断言"通过"，只把实测值印出来；
带 --expect 时才与报告值比对（比对结果会明确印 PASS/FAIL）。
"""
import argparse
import hashlib
import pathlib
import struct
import sys

# 2026-12-29 从 uploads/images.7z 得到的参照值（NDL-W00）
EXPECT = {
    "ramdisk_bytes": 84524032,
    "cpio_entries": 788,
    "sepolicy_size": 1588617,
    "sepolicy_off": 0x2983404,
    "sepolicy_sha256":
        "004850a8328a0d8f036702520abad04eec50381d7335ec107d18de326b1e32ef",
}
SELINUX_MAGIC = 0xF97CFF8C


def unpack_vendor_ramdisk(blob: bytes):
    """vendor_boot 头 v4：页大小 4096，ramdisk 从 0x1000 起，LZ4 legacy 格式。

    legacy 流：magic(4B) 之后是若干块，每块 [4B 压缩长度小端][压缩数据]，
    没有原文长度字段，所以要靠试探 uncompressed_size 来解（lz4.block 要求精确值）。
    """
    if struct.unpack_from("<I", blob, 0x1000)[0] != 0x184C2102:
        raise SystemExit("0x1000 处不是 LZ4 legacy magic 0x184c2102，这份镜像布局不同")
    try:
        import lz4.block
    except ImportError:
        raise SystemExit("需要 python-lz4：pip install lz4")

    p, out, nblk = 0x1004, bytearray(), 0
    while p + 4 <= len(blob):
        csize = struct.unpack_from("<I", blob, p)[0]
        if not 0 < csize <= 8 << 20:
            break
        data = blob[p + 4:p + 4 + csize]
        chunk = None
        for probe in (8 << 20, 4 << 20, 16 << 20, 1 << 20, 64 << 20):
            try:
                chunk = lz4.block.decompress(data, uncompressed_size=probe)
                break
            except Exception:
                continue
        if chunk is None:
            break
        out += chunk
        nblk += 1
        p += 4 + csize
    return bytes(out), nblk


def walk_cpio(ramdisk: bytes):
    """返回 (_entry_count, {name: (size, data_offset)})。newc 格式，字段均为 8 位十六进制。"""
    pos, count, found = 0, 0, {}
    while pos + 110 <= len(ramdisk) and ramdisk[pos:pos + 6] == b"070701":
        f = [int(ramdisk[pos + i:pos + i + 8], 16) for i in range(6, 110, 8)]
        namesize, filesize = f[11], f[6]
        name = ramdisk[pos + 110:pos + 110 + namesize - 1].decode("utf8", "replace")
        data_off = (pos + 110 + namesize + 3) & ~3
        count += 1
        found[name] = (filesize, data_off)
        pos = data_off + ((filesize + 3) & ~3)
        if name == "TRAILER!!!":
            break
    return count, found


def read_policy_header(b: bytes):
    """实测布局（本文件曾被我自己解错过，故按字节打印，不做花哨推断）：

        0x00 u32  magic = 0xf97cff8c
        0x04 u32  8                 随后 8 字节是定长串 "SE Linux"
        0x08 8B   "SE Linux"
        0x10 u32  policy version
        0x14 u32  policydb caps
        0x18 u32  symtab 表数
        0x1c u32  ocontext 类数
    """
    magic, hlen = struct.unpack_from("<2I", b, 0)
    tag = b[8:16].split(b"\x00")[0].decode("latin1", "replace")
    version, caps, nsym, nocon = struct.unpack_from("<4I", b, 16)
    return magic, hlen, tag, version, caps, nsym, nocon


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image", help="vendor_boot.img")
    ap.add_argument("--expect", action="store_true",
                    help="与 2026-12-29 记录的 NDL-W00 参照值比对并印 PASS/FAIL")
    a = ap.parse_args()

    path = pathlib.Path(a.image)
    if not path.is_file():
        raise SystemExit("找不到 %s（先自行从 images.7z 解出 vendor_boot.img）" % path)
    blob = path.read_bytes()
    print("file            :", path, path.stat().st_size, "bytes")
    print("sha256          :", hashlib.sha256(blob).hexdigest())

    ramdisk, nblk = unpack_vendor_ramdisk(blob)
    print("lz4 legacy      : %d 块 -> %d bytes" % (nblk, len(ramdisk)))
    print("ramdisk sha256  :", hashlib.sha256(ramdisk).hexdigest())

    count, entries = walk_cpio(ramdisk)
    print("cpio entries    :", count)
    if count < 10:
        raise SystemExit("cpio 遍历疑似失败（只解出 %d 条）：ramdisk 可能不是 newc 格式" % count)
    if "sepolicy" not in entries:
        raise SystemExit("cpio 里没有 sepolicy；实际名字样例: %s" % list(entries)[:8])
    size, off = entries["sepolicy"]
    pol = ramdisk[off:off + size]
    print("sepolicy        : size=%d data_off=0x%x" % (size, off))
    print("sepolicy sha256 :", hashlib.sha256(pol).hexdigest())

    magic, hlen, tag, ver, caps, nsym, nocon = read_policy_header(pol)
    print("policy header   : magic=0x%08x hdr_len=%d tag=%r version=%d caps=0x%08x "
          "symtab=%d ocons=%d" % (magic, hlen, tag, ver, caps, nsym, nocon))
    if magic != SELINUX_MAGIC:
        print("                !! SELINUX_MAGIC 不符")

    for w in ("permissive", "dumpstate_exec", "installd_exec", "app_data_file",
              "netdomain", "load_policy", "setenforce"):
        print("  string %-16s count=%d" % (w, pol.count(w.encode())))
    print("  计数怎么读（两条都容易被误用，写在这里）：")
    print("   * load_policy / setenforce 是 security 类的**权限名**，出现在名称表里是")
    print("     必然的（内核自己定义了这组权限），计数 >=1 **不能**说明有条款授予它们。")
    print("   * permissive 计数为 0 也**不能**证明没有宽容域：二进制策略里 permissive 域")
    print("     是 type 的 flags 位（TYPE_ATTRIBUTE 相关），编译期常不保留 'permissive' 字面名。")
    print("     要判定必须读 type 表的 flags 或跑 sesearch/`sedispol` 之类。")

    if a.expect:
        got = {"ramdisk_bytes": len(ramdisk), "cpio_entries": count,
               "sepolicy_size": size, "sepolicy_off": off,
               "sepolicy_sha256": hashlib.sha256(pol).hexdigest()}
        bad = 0
        for k, v in EXPECT.items():
            ok = got[k] == v
            bad += 0 if ok else 1
            print("  EXPECT %-16s %s (%s)" % (k, "PASS" if ok else "FAIL", got[k]))
        print("== %s ==" % ("PASS" if not bad else "%d 项与参照值不符" % bad))
        return 1 if bad else 0
    return 0


sys.exit(main())
