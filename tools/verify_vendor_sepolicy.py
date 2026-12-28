"""复核 vendor_boot.img 内 LZ4-legacy vendor ramdisk 的 sepolicy（不依赖外部产物）。"""
import pathlib, struct, hashlib, lz4.block

VENDOR_SHA = "6716168e33634013375653a37d2126d48c8daf99abca0f1b30fad1f78313b775"
CLAIM_SHA = "004850a8328a0d8f036702520abad04eec50381d7335ec107d18de326b1e32ef"

b = pathlib.Path("/tmp/vb/vendor_boot.img").read_bytes()
print("vendor_boot.img sha256 =", hashlib.sha256(b).hexdigest(),
      "✔" if hashlib.sha256(b).hexdigest() == VENDOR_SHA else "✘")
OFF = 0x1000
magic = struct.unpack_from("<I", b, OFF)[0]
print("0x1000 magic = 0x%08x -> %s" % (magic, "LZ4 legacy ✔" if magic == 0x184C2102 else "✘ 不是 legacy"))

p, out, nblk = OFF + 4, bytearray(), 0
while p + 4 <= len(b):
    csize = struct.unpack_from("<I", b, p)[0]
    if not (0 < csize <= 8 << 20):
        break
    data = b[p + 4:p + 4 + csize]
    d = None
    for us in (8 << 20, 4 << 20, 16 << 20, 1 << 20, 64 << 20):
        try:
            d = lz4.block.decompress(data, uncompressed_size=us)
            break
        except Exception:
            continue
    if d is None:
        break
    out += d
    nblk += 1
    p += 4 + csize
print("LZ4 legacy 解压: %d 块 -> %d 字节  (报告 84524032) %s"
      % (nblk, len(out), "✔" if len(out) == 84524032 else "✘"))

d = bytes(out)
pos, sep, n = 0, None, 0
while pos + 110 <= len(d) and d[pos:pos + 6] == b"070701":
    v = [int(d[pos + i:pos + i + 8], 16) for i in range(6, 110, 8)]
    name = d[pos + 110:pos + 110 + v[11] - 1].decode("utf8", "replace")
    doff = (pos + 110 + v[11] + 3) & ~3
    n += 1
    if name == "sepolicy":
        sep = (v[6], doff)
    pos = doff + ((v[6] + 3) & ~3)
    if name == "TRAILER!!!":
        break
print("cpio 条目数 =", n, "(报告 788)")
size, doff = sep
blob = d[doff:doff + size]
h = hashlib.sha256(blob).hexdigest()
print("sepolicy: size=%d ✔  data_off=0x%x %s" % (size, doff, "✔" if doff == 0x2983404 else "✘"))
print("          sha256=%s" % h)
print("          %s (报告 %s)" % ("✔ 逐字节一致" if h == CLAIM_SHA else "✘ 不一致", CLAIM_SHA[:24]))
print("          SELINUX_MAGIC=%s" % ("✔ 0xf97cff8c" if blob[:4] == bytes.fromhex("8cff7cf9") else "✘ " + blob[:4].hex()))
magic_, hlen = struct.unpack_from("<2I", blob, 0)
desc = blob[8:16].split(b"\x00")[0]
ver, config, sym, ocon = struct.unpack_from("<4I", blob, 16)
print("          hdr_len=%d desc=%r version=%d config=0x%08x sym=%d ocon=%d"
      % (hlen, desc, ver, config, sym, ocon))
for w in (b"permissive", b"dumpstate_exec", b"installd_exec", b"netdomain", b"app_data_file", b"load_policy"):
    print("   字符串 %-16s 出现 %d 次" % (w.decode(), blob.count(w)))
