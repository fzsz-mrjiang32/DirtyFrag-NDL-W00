import pathlib, gzip, struct, hashlib, lz4.block, sys

W = pathlib.Path(__file__).parent
FW = pathlib.Path("/workspace/b30039b0-04b6-4806-8def-c14b5178cc98/work/uploads/images.7z")


def extract(names):
    import py7zr
    py7zr.SevenZipFile(FW).extract(targets=names, path=str(W))


for need in ("boot.img", "vendor_boot.img"):
    if not (W / need).exists():
        extract(["boot.img", "vendor_boot.img"])
        break

bi = (W / "boot.img").read_bytes()
ks = struct.unpack_from("<I", bi, 8)[0]
img = bi[0x1000:0x1000 + ks]
(W / "Image").write_bytes(img)
print("Image", len(img), hashlib.sha256(img).hexdigest()[:16])

vb = (W / "vendor_boot.img").read_bytes()
assert struct.unpack_from("<I", vb, 0x1000)[0] == 0x184C2102, "非 LZ4 legacy"
p, out = 0x1004, bytearray()
while p + 4 <= len(vb):
    cs = struct.unpack_from("<I", vb, p)[0]
    if not 0 < cs <= 8 << 20:
        break
    d = None
    for probe in (8 << 20, 4 << 20, 16 << 20, 1 << 20, 64 << 20):
        try:
            d = lz4.block.decompress(vb[p + 4:p + 4 + cs], uncompressed_size=probe)
            break
        except Exception:
            pass
    if d is None:
        break
    out += d
    p += 4 + cs
rd = bytes(out)
pos, sep = 0, None
while pos + 110 <= len(rd) and rd[pos:pos + 6] == b"070701":
    f = [int(rd[pos + i:pos + i + 8], 16) for i in range(6, 110, 8)]
    nm = rd[pos + 110:pos + 110 + f[11] - 1].decode("utf8", "replace")
    do = (pos + 110 + f[11] + 3) & ~3
    if nm == "sepolicy":
        sep = rd[do:do + f[6]]
    pos = do + ((f[6] + 3) & ~3)
    if nm == "TRAILER!!!":
        break
assert sep and sep[:4] == bytes.fromhex("8cff7cf9")
print("sepolicy", len(sep), hashlib.sha256(sep).hexdigest()[:16])
(W / "sepolicy").write_bytes(sep)

# ---- newc cpio（填充：name+NUL 之后整段对齐 4；这是我上次算错的地方）----
items = [("init", (W / "init").read_bytes(), 0o100755),
         ("q12", (W / "q12").read_bytes(), 0o100755),
         ("sepolicy", sep, 0o100644),
         ("proc", b"", 0o40755), ("sys", b"", 0o40755), ("dev", b"", 0o40755),
         ("tmp", b"", 0o41777), ("dev/console", b"", 0o20600), ("dev/null", b"", 0o20666)]


def newc(name, data, mode, ino):
    nb = name.encode() + b"\x00"
    hdr = b"070701" + b"".join(b"%08X" % v for v in
                               (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0))
    assert len(hdr) == 110
    pad = (4 - ((110 + len(nb)) % 4)) % 4
    return hdr + nb + b"\x00" * pad + data + b"\x00" * ((4 - len(data) % 4) % 4)


buf = bytearray()
for i, (n, d, m) in enumerate(items, 1):
    buf += newc(n, d, m, i)
buf += newc("TRAILER!!!", b"", 0o100644, 0xFFFFFFF)
raw = bytes(buf)

# 自校验：解回来比对内容
pos = 0
chk = {}
while pos + 110 <= len(raw):
    assert raw[pos:pos + 6] == b"070701", pos
    f = [int(raw[pos + i:pos + i + 8], 16) for i in range(6, 110, 8)]
    ns, fs = f[11], f[6]
    nm = raw[pos + 110:pos + 110 + ns - 1].decode()
    do = (pos + 110 + ns + 3) & ~3
    chk[nm] = raw[do:do + fs]
    pos = do + ((fs + 3) & ~3)
    if nm == "TRAILER!!!":
        break
for n, d, m in items:
    assert chk.get(n) == d, ("填充仍错", n, len(chk.get(n) or b""), len(d))
assert chk["sepolicy"][:4] == bytes.fromhex("8cff7cf9")
print("cpio 自校验通过：", sorted(chk))
(W / "it.cpio").write_bytes(raw)
