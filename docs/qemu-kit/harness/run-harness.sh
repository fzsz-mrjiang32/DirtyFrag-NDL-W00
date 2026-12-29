#!/bin/sh
# 一次性把 Q11/Q12 实验台跑起来（目标机：任何有 qemu-system-aarch64 的 Linux 主机；
# 有 /dev/kvm 更好，纯 TCG 也能出行为判定结论）。
#
# 为什么要有这个脚本：我的沙箱每次工具调用之间会清空 $HOME 和 apt 安装的东西，
# 反复重装 qemu + 交叉编译器（约 300MB）+ 解出的镜像（约 250MB）既慢又制造"卡在编译"的假象。
# 在 Pi 4B（真 /dev/kvm、原生 aarch64）上这个脚本一次跑完。
set -eu
W=${WORK:-$PWD/qemu-harness}
FW=${FW_IMG_DIR:?先 export FW_IMG_DIR=<含 boot.img / vendor_boot.img 的目录>}
mkdir -p "$W"; cd "$W"

echo "[1/6] 依赖"
command -v qemu-system-aarch64 >/dev/null || {
  echo "  需要 qemu-system-arm：sudo apt-get install -y qemu-system-arm" >&2; exit 1; }
CC=${CC:-aarch64-linux-gnu-gcc}
command -v "$CC" >/dev/null || {
  echo "  需要交叉编译器：sudo apt-get install -y gcc-aarch64-linux-gnu" >&2; exit 1; }
python3 -c "import lz4.block" 2>/dev/null || pip install -q lz4

echo "[2/6] 从固件抽 Image / 真策略 / initramfs"
python3 - "$FW" "$W" <<'PY'
import pathlib, struct, sys, hashlib, lz4.block
fw, w = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
b = (fw / "boot.img").read_bytes()
ks = struct.unpack_from("<I", b, 8)[0]          # 注意：kernel_size 在 +0x08，不是 +0x2c
img = b[0x1000:0x1000 + ks]
(w / "Image").write_bytes(img)
print(f"   Image {len(img)} sha256={hashlib.sha256(img).hexdigest()[:16]}")

vb = (fw / "vendor_boot.img").read_bytes()
assert struct.unpack_from("<I", vb, 0x1000)[0] == 0x184C2102, "vendor_boot@0x1000 不是 LZ4 legacy magic"
p, out = 0x1004, bytearray()
while p + 4 <= len(vb):
    cs = struct.unpack_from("<I", vb, p)[0]
    if not 0 < cs <= 8 << 20:
        break
    d = None
    for probe in (8 << 20, 4 << 20, 16 << 20, 1 << 20, 64 << 20):   # legacy 无原文长度字段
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
(w / "vendor_ramdisk.cpio").write_bytes(rd)
print(f"   vendor ramdisk {len(rd)}")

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
assert sep and sep[:4] == bytes.fromhex("8cff7cf9"), "没抽到 sepolicy"
(w / "sepolicy").write_bytes(sep)
print(f"   sepolicy {len(sep)} sha256={hashlib.sha256(sep).hexdigest()}")
PY

echo "[3/6] 编探针"
"$CC" -static -O1 -o q11 "$OLDPWD/q11_shell_borrow.c"
"$CC" -static -O1 -o q12 "$OLDPWD/q12_cve_probe.c"
"$CC" -static -O1 -o init "$OLDPWD/init.c"

echo "[4/6] 构造 initramfs（含自校验，别信不校验的 cpio）"
python3 "$OLDPWD/mkits.py" "$W"

echo "[5/6] 跑（guest 无法自行关机：真策略下 kernel 域没有 CAP_SYS_BOOT，reboot/poweroff 被拒）"
: > "$W/out.log"
qemu-system-aarch64 -machine virt -cpu cortex-a72 -smp 1 -m 1024 -nodefaults -display none \
  -kernel "$W/Image" -initrd "$W/it2.cpio" -serial file:"$W/out.log" \
  -append "console=ttyAMA0" >"$W/qemu.err" 2>&1 &
QP=$!
for i in $(seq 1 "${WAIT:-40}"); do
  sleep 10
  grep -q "=== done ===" "$W/out.log" && break
done
kill "$QP" 2>/dev/null || true
wait "$QP" 2>/dev/null || true

echo "[6/6] 结论行（要贴进报告的就是这些）"
grep -nE "=== Q1[12]|\[baseline\]|\[Q1\]|after write|\[policy\] write|current ctx|\[SE\]|\[EXEC|判定|bpf\(|userfaultfd|kptr_restrict|unprivileged|CONFIG|denied " "$W/out.log" | sed -n '1,80p'
echo
echo "注意（都是我自己踩过的）："
echo "  - 不读基线的 enforce 实验没有意义：开机是 permissive，write(\"0\") 得到成功只是 0->0 提前返回"
echo "  - syscall 编号必须是 aarch64：userfaultfd=282、bpf=288；用 x86_64 的 323/439 会得到假的 ENOSYS"
echo "  - guest 里 tmpfs 不支持 security.selinux xattr（该内核 TMPFS_XATTR is not set），"
echo "    要打标签就挂 ext4 镜像（EXT4_FS=y），别照抄 ramfs 打标那套"
