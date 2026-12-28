#!/usr/bin/env python3
"""校验 APK 里的 payload 区域（v8）：boot/ loader/ v6 代码三段各自的不变量。

与 exploit/mkloader.py 的自检同源，但作用于**最终 APK**（防止打包/签名环节改动libdfroot.so，
或者装错变体）。用法: ./tools/check_payload.py app/dist/xxx.apk [expect=v8|v6]
"""
import sys, zipfile, pathlib
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

R0, R1, ENTRY, CODE_END = 0x1df10, 0x1e0e0, 0x90, 0xb4
HEAD_LIMIT, TAIL = 0x88, 8        # +0x88..0x90 宿主 u64；尾部 8B host 维护
BASELINE = "app/lib/arm64-v8a/libdfroot.so"   # 未改动的 v6 blob
V6_STRINGS = [b"/dev/df", b"/data/local/tmp/d", b"/proc/self/attr/exec", b"u:r:shell:s0",
              b"/system/bin/sh", b"-c"]
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

apk = pathlib.Path(sys.argv[1])
want = sys.argv[2] if len(sys.argv) > 2 else "v8"
lib = zipfile.ZipFile(apk).read("lib/arm64-v8a/libdfroot.so")
reg = lib[R0:R1]
head, blk = reg[:ENTRY], reg[ENTRY:].rstrip(b"\x00")
fail = []
print("%s  libdfroot.so=%d  region=%d" % (apk.name, len(lib), len(reg)))
print("  head 串:", [x.decode() for x in __import__("re").findall(rb"[ -~]{6,}", head)][:4])
print("  交付串:", [x.decode(errors="replace") for x in __import__("re").findall(rb"[ -~]{6,}", blk[CODE_END:])])

# 1) v6 代码块：45 条指令。v8 在入口块最前面插了 12B boot，所以基准要挪。
BL = 12 if want == "v8" else 0
ins = list(md.disasm(blk[BL:BL + CODE_END], BL))
ops = [i.mnemonic for i in ins]
print("  v6 代码 %d 条，首/尾: %s … %s" % (len(ins), ops[0], ops[-1]))
if len(ins) != 45 or ops[-1] != "ret":
    fail.append("v6 代码块解码异常")
adr = [i for i in ins if i.mnemonic == "adr"]
for i in adr:
    t = int(i.op_str.split("#")[-1], 0)
    if t < BL + CODE_END or t >= len(blk) + BL:
        fail.append("adr 落点异常 +%x" % t)
print("  v6 代码偏移 +%d，adr %d 个全部落在数据段: %s" % (
      BL, len(adr), all(int(i.op_str.split("#")[-1], 0) >= BL + CODE_END for i in adr)))

if want == "v8":
    # 2) loader：区头必须是我们的 9 条指令 + enforce 路径
    li = list(md.disasm(head[:36], 0))
    lm = [i.mnemonic for i in li]
    if lm != ["mov", "mov", "mov", "adr", "svc", "adr", "mov", "svc", "ret"]:
        fail.append("loader 指令序列不符: %s" % lm)
    hits = []
    for i in li:
        if i.mnemonic == "adr":
            t = int(i.op_str.split("#")[-1], 0)
            hits.append(head[t:head.index(b"\x00", t)])
    print("  loader %s" % lm[:3], "…", "adr 落点:", hits)
    if b"/sys/fs/selinux/enforce" not in head:
        fail.append("loader 缺少 enforce 路径（这不是 v8 变体）")
    if not any(h.startswith(b"/sys/fs/selinux/enforce") for h in hits):
        fail.append("loader 的 adr 没落到 enforce 路径上")
    # 3) boot：三条指令必须是 adr x8,. / sub x8,x8,#0x90 / blr x8
    bi = list(md.disasm(blk[:12], ENTRY))
    bm = [i.mnemonic for i in bi]
    print("  boot:", " | ".join("%s %s" % (i.mnemonic, i.op_str) for i in bi))
    if bm != ["adr", "sub", "blr"]:
        fail.append("boot 指令不符: %s" % bm)
    if bi and (not bi[0].op_str.startswith("x8, #0x90")):
        fail.append("boot 的 adr 目标不是 region+0x90")
    if bi and "#0x90" not in bi[1].op_str:
        fail.append("boot 的 sub 立即数不是 0x90")
    if bi and bi[2].op_str != "x8":
        fail.append("boot 的 blr 寄存器不是 x8")

if want != "v8":
    if b"/sys/fs/selinux/enforce" in head:
        fail.append("v6 变体的区域头部不该有 loader 路径")
    if "u:r:init:s0" in blk.decode("latin1"):
        fail.append("v6 变体不该出现 u:r:init:s0（那是失败的 1.3 做法）")

# 5) issue #5 要求：宿主字段必须与基线逐字节相同（1.4 panic 的直接成因）
try:
    bl = pathlib.Path(BASELINE).read_bytes()[R0:R1]
    for name, lo, hi in (("宿主 u64 +0x88..0x90", HEAD_LIMIT, ENTRY),
                         ("host 维护的尾部 8B", len(bl) - TAIL, len(bl)),
                         ("blob 起点标签 +0x00..0x08", 0, 8)):
        same = reg[lo:hi] == bl[lo:hi]
        print("   %-26s %s  base=%s now=%s" % (name, "✔ 未改动" if same else "✗ **被改了**",
              bl[lo:hi].hex()[:24], reg[lo:hi].hex()[:24]))
        if not same:
            fail.append("%s 与基线不一致（会改变 host 行为 → panic 风险）" % name)
except OSError as e:
    fail.append("读不到基线 %s：无法校验宿主字段" % BASELINE)

print("== %s ==" % ("PASS" if not fail else "FAIL: " + " | ".join(fail)))
sys.exit(0 if not fail else 1)
