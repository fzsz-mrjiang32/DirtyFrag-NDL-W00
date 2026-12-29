"""newc cpio 构造 + 自解校验（上一次的填充算错了：应该是 name+NUL 之后整段对齐 4，
   我算成了 hdr 对齐 4，而 110 恰好 %4==0 ⇒ 一个填充字节都没写）。"""
import pathlib, struct, gzip

W = pathlib.Path("/home/user/qemu11")
INIT = (W / "init").read_bytes()
Q11 = (W / "q11").read_bytes()
POL = (W / "sepolicy").read_bytes()

items = [
    ("init", INIT, 0o100000 | 0o755),
    ("sbin", b"", 0o40000 | 0o755),
    ("sbin/q11", Q11, 0o100000 | 0o755),
    ("sbin/q11_child", Q11, 0o100000 | 0o755),
    ("sepolicy", POL, 0o100000 | 0o644),
    ("proc", b"", 0o40000 | 0o755),
    ("sys", b"", 0o40000 | 0o755),
    ("dev", b"", 0o40000 | 0o755),
    ("dev/console", b"", 0o20600),
    ("dev/null", b"", 0o20666),
    ("system", b"", 0o40000 | 0o755),
    ("system/bin", b"", 0o40000 | 0o755),
    ("data", b"", 0o40000 | 0o755),
    ("tmp", b"", 0o40000 | 0o1777),
]


def newc(name, data, mode, ino, dev=0, rdev=0):
    nb = name.encode() + b"\x00"
    hdr = b"070701" + b"".join(
        b"%08X" % v for v in
        (0o70701 if False else ino, mode, 0, 0, 1, 0, len(data), dev >> 32, dev & 0xffffffff,
         rdev >> 32, rdev & 0xffffffff, len(nb), 0))
    assert len(hdr) == 6 + 13 * 8 == 110, len(hdr)
    pad = (4 - ((110 + len(nb)) % 4)) % 4          # ← 关键修正
    body = data
    tail = b"\x00" * ((4 - len(body) % 4) % 4)
    return hdr + nb + b"\x00" * pad + body + tail


out = bytearray()
for i, (name, data, mode) in enumerate(items, 1):
    out += newc(name, data, mode, i)
out += newc("TRAILER!!!", b"", 0o100000, 0xfffffff)
raw = bytes(out)
(W / "it2.cpio").write_bytes(raw)


def parse(buf):
    pos, n, names = 0, 0, []
    while pos + 110 <= len(buf):
        assert buf[pos:pos + 6] == b"070701", (pos, buf[pos:pos + 6])
        f = [int(buf[pos + j:pos + j + 8], 16) for j in range(6, 110, 8)]
        namesize, filesize = f[11], f[6]
        name = buf[pos + 110:pos + 110 + namesize - 1].decode()
        do = (pos + 110 + namesize + 3) & ~3      # 与 mkbootfs 一致的读法
        assert do + filesize <= len(buf), (name, do, filesize, len(buf))
        blob = buf[do:do + filesize]
        if name == "init":
            assert blob == INIT, "init 内容不匹配 → 填充仍错"
        if name == "sepolicy":
            assert blob == POL, "sepolicy 不匹配"
            assert blob[:4] == bytes.fromhex("8cff7cf9")
        names.append((name, filesize))
        pos = do + ((filesize + 3) & ~3)
        n += 1
        if name == "TRAILER!!!":
            break
    return names


print("构建 %d 字节，自解验证：" % len(raw))
for nm, sz in parse(raw):
    print("   %-18s %d" % (nm, sz))
(W / "it2.cpio.gz").write_bytes(gzip.compress(raw, 9))
print("gzip:", (W / "it2.cpio.gz").stat().st_size)
