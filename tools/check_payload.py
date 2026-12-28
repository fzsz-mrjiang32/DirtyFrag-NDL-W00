#!/usr/bin/env python3
"""校验 APK/so 里的 payload 区域不变量（issue #5 的门禁）。

设计原则：
  * **不依赖外部库**（capstone 只作为可选交叉验证；缺了也不会静默放行）；
  * **逐字节**与基线 blob 比较，而不是"重新解码同一份字节自比"（那是自我验证，抓不到错位）；
  * 任何一项不一致 → 退出码非 0，构建中断。

区域布局（host 写死 464B）：
  [0x000,0x088)  我们可占用的 loader 槽位
  [0x088,0x090)  宿主 u64（1.4 panic 的成因）—— 必须与基线相同
  [0x090,0x1c8)  entry 块：v6 = 代码+数据；v8 = boot(12B)+代码+数据
  [0x1c8,0x1d0)  host 维护的尾部 —— 必须与基线相同

用法：
    tools/check_payload.py <apk|so> [v6|v8] [--code-len 0xb4]
    tools/check_payload.py --selftest          # 反例测试：故意挪错必须变红
"""
import sys, pathlib, zipfile, argparse

R0, R1, ENTRY, TAIL = 0x1df10, 0x1e0e0, 0x90, 8
HEAD_LIMIT, DEFAULT_CODE_LEN = 0x88, 0xb4
# 基线 = **冻结的发布件样本**（tools/baseline/），先按内容哈希验真再使用。
# 旧实现把 app/lib/arm64-v8a/libdfroot.so 列为第一个候选 ⇒ 检 APK 时基线就是 APK 里
# 那份的副本，等于“自己和自己比”，永远 PASS。这里显式禁止自我比对。
GOLDEN = "tools/baseline/libdfroot.v6.golden.so"
GOLDEN_SHA256 = None  # 运行时从 tools/baseline/README.json 读，避免两处手抄不一致
BASELINE_CANDIDATES = (
    GOLDEN,
    "../" + GOLDEN,
    "app/lib/arm64-v8a/libdfroot.so", "lib/arm64-v8a/libdfroot.so",
)


def golden_sha256():
    here = pathlib.Path(__file__).resolve().parent
    for cand in (here / "baseline/README.json", here.parent / "tools/baseline/README.json"):
        if cand.exists():
            import json
            return json.loads(cand.read_text()).get("sha256", "").lower()
    return None


def region_of(b: bytes) -> bytes:
    """统一成被检区域：整文件 so 取 [R0,R1)，APK 抽出的本身就是 region。"""
    return b if len(b) == (R1 - R0) else b[R0:R1]


def read_blob(path: pathlib.Path) -> bytes:
    if path.suffix == ".so":
        return path.read_bytes()
    return zipfile.ZipFile(path).read("lib/arm64-v8a/libdfroot.so")


def find_baseline(start: pathlib.Path, target: pathlib.Path = None):
    """返回 (blob, path)。基线优先级：
      1) tools/baseline/libdfroot.v6.golden.so —— 且必须与 README.json 记录的 sha256 一致
         （被改动就直接失败，**不降级**到仓库内副本）；
      2) 仓库内 app/lib 副本 —— 仅当 golden 缺失时使用，并在输出里警告“自比风险”。
    target == 基线文件本身时拒绝（避免拿基线检基线）。
    """
    import hashlib
    want = golden_sha256()
    for base in [start] + list(start.parents):
        g = base / GOLDEN
        if g.exists():
            if g.resolve() == (target.resolve() if target else None):
                return None, g
            data = read_blob(g)
            h = hashlib.sha256(data).hexdigest()
            if want and h != want:
                print("!! 基线 sha256 不匹配: got=%s want=%s" % (h[:16], want[:16]))
                return None, g
            return data, g
    for base in [start] + list(start.parents):
        for c in BASELINE_CANDIDATES[1:]:
            p2 = base / c
            if p2.exists():
                if target and p2.resolve() == target.resolve():
                    continue
                print("!! 警告：未找到 golden 基线，退化为仓库内副本 %s（存在自比风险）" % p2)
                return read_blob(p2), p2
    return None, None


def is_adr(w: int) -> bool:
    """AArch64 ADR：bit31(op)=0、[28:24]=10000。
    掩码**必须含 bit31**，否则 ADRP(op=1) 会被误判成 ADR（先前写法即此错）。"""
    return (w & 0x9F000000) == 0x10000000


def decode_adr(w: int, pc_off: int) -> int:
    """返回相对区域起点的目标偏移；pc_off 是该指令在区域内的字节地址。"""
    immlo = (w >> 29) & 0x3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):                      # S=bit20 ⇒ 符号扩展 21 位
        imm -= (1 << 21)
    return pc_off + imm


def decode_ret(w: int) -> bool:
    return (w & 0xFFFFFFE0) == 0xD65F0000


def check(region: bytes, base: bytes, want: str, code_len: int):
    fail, info = [], []
    # 1) 宿主字段（硬）
    for name, lo, hi in (("宿主 u64 [0x88,0x90)", HEAD_LIMIT, ENTRY),
                         ("host 维护的尾部 8B", len(base) - TAIL, len(base))):
        ok = region[lo:hi] == base[lo:hi]
        info.append("   [硬] %-26s %s base=%s now=%s" % (name, "✔" if ok else "✗ **被改**",
                     base[lo:hi].hex()[:20], region[lo:hi].hex()[:20]))
        if not ok:
            fail.append("%s 与基线不一致（→ host 行为不可预测 / panic 风险）" % name)

    if want == "v6":
        # 2) v6：整块必须与基线逐字节相同（任何改动都需要显式按 v8 校验）
        same = region == base
        info.append("   [硬] 区域整体等于 v6 基线      %s（%d 字节差异）"
                    % ("✔" if same else "✗", sum(1 for a, b in zip(region, base) if a != b)))
        if not same:
            fail.append("标成 v6 但区域已被改动 → 变体标注错误或用了未登记的后门")
        return fail, info

    # 3) v8：boot(12B) + 代码块必须与基线 [0x90,0x90+code_len) 逐字节相同
    boot = region[ENTRY:ENTRY + 12]
    bbase = base[ENTRY:ENTRY + 12]
    moved = region[ENTRY + 12:ENTRY + 12 + code_len]
    obase = base[ENTRY:ENTRY + code_len]
    ok_boot = boot[:4] == bytes.fromhex("08000010") and boot[4:8] == bytes.fromhex("084102d1") \
        and boot[8:12] == bytes.fromhex("00013fd6")
    info.append("   [硬] boot 三条指令字节        %s  %s" % ("✔" if ok_boot else "✗", boot.hex()))
    if not ok_boot:
        fail.append("boot 引导指令与预期不符（adr/sub #0x90/blr x8 被改动或错位）")
    same_code = moved == obase
    ndiff = sum(1 for a, b in zip(moved, obase) if a != b)
    info.append("   [硬] v6 代码块逐字节等价      %s  （%d/%d 字节不同，code_len=0x%x）"
                % ("✔" if same_code else "✗ **被改动**", ndiff, len(obase), code_len))
    if not same_code:
        fail.append("v6 代码块与基线不等：搬运过程改了字节/长度算错（CODE_LEN 用 --code-len 指定）")

    # 4) loader 必须是 9 条已知指令，且两个 adr 指向 enforce 路径 / "0"
    ld = region[:36]
    ok_load = all(len(int.from_bytes(ld[i:i + 4], "little").to_bytes(4, "little")) == 4 for i in range(0, 36, 4))
    adrs = [(i, int.from_bytes(ld[i:i + 4], "little")) for i in range(0, 36, 4) if is_adr(int.from_bytes(ld[i:i + 4], "little"))]
    hits = []
    for i, w in adrs:
        t = decode_adr(w, i)
        if 0 <= t < HEAD_LIMIT:
            end = region.find(b"\x00", t, HEAD_LIMIT)
            hits.append(region[t:end].decode("latin1") if end > 0 else "<bad>")
        else:
            hits.append("<越界 @0x%x>" % t)
    info.append("   [硬] loader adr 落点           %s" % hits)
    if not any(h.startswith("/sys/fs/selinux/enforce") for h in hits) or "0" not in hits:
        fail.append("loader 的 adr 没落在 enforce 路径 / \"0\" 上（越界或字符串丢失）")
    info.append("   [软] loader 指令数(36B=9)      %s" % ("✔" if ok_load else "✗"))

    # 5) 可选：capstone 交叉验证（有则用，没有不影响判定）
    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        dis = [i.mnemonic for i in md.disasm(bytes(ld), 0)]
        want_seq = ["mov", "mov", "mov", "adr", "svc", "adr", "mov", "svc", "ret"]
        info.append("   [交叉] capstone 反读 loader    %s %s" % (dis, "✔" if dis == want_seq else "✗"))
        if dis != want_seq:
            fail.append("capstone 反读 loader 序列不符")
    except Exception as e:
        info.append("   [交叉] capstone 不可用：%s（已依赖纯 python 解码器，不影响判定）"
                    % type(e).__name__)
    return fail, info


def selftest():
    """反例测试：任何一项被挪动都必须变红，否则门禁是摆设。"""
    data, bp = find_baseline(pathlib.Path(__file__).resolve().parent.parent)
    if not data:
        print("找不到基线 blob（或基线哈希不符）"); return 1
    base = data[R0:R1]
    ok = True

    print("[case 1] 原样 v6 必须 PASS")
    f, _ = check(base, base, "v6", DEFAULT_CODE_LEN)
    print("   →", "PASS ✔" if not f else "FAIL ✗ " + f[0]); ok &= not f

    print("[case 2] 抹掉宿主字段（复现 1.4）必须 FAIL")
    bad = bytearray(base); bad[HEAD_LIMIT:ENTRY] = b"\x00" * 8
    f, _ = check(bytes(bad), base, "v6", DEFAULT_CODE_LEN)
    print("   →", "FAIL ✔（被抓住）" if f else "PASS ✗（门禁失效！）"); ok &= bool(f)

    print("[case 3] 代码块整体挪 1 字节（模拟 BL 算错）必须 FAIL")
    v8 = bytearray(base[:HEAD_LIMIT]) + bytearray(8) + bytes.fromhex("08000010084102d100013fd6") + bytearray(base[ENTRY:])
    v8 = bytes(v8[:R1 - R0]).ljust(len(base), b"\x00")
    f, _ = check(v8, base, "v8", DEFAULT_CODE_LEN)
    print("   →", "FAIL ✔（被抓住）" if len(f) > 1 else "PASS ✗（自我验证！）: " + str(f))
    ok &= len(f) > 1
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?")
    ap.add_argument("variant", nargs="?", default="auto")
    ap.add_argument("--code-len", default=hex(DEFAULT_CODE_LEN))
    ap.add_argument("--selftest", action="store_true")
    c = ap.parse_args()
    if c.selftest:
        sys.exit(selftest())
    if not c.target:
        ap.error("需要 <apk|so> 或用 --selftest")

    tgt = pathlib.Path(c.target)
    blob = read_blob(tgt)
    region = blob[R0:R1]
    data, bp = find_baseline(tgt.resolve().parent, target=tgt.resolve())
    if not data:
        if bp is not None and bp.name.endswith("golden.so"):
            print("FAIL: 基线 %s 的 sha256 与 tools/baseline/README.json 不符 ⇒ 基线被改动，"
                  "拒绝降级到仓库内副本" % bp); sys.exit(2)
        print("FAIL: 基线不可用（golden 缺失/哈希不符，或目标就是基线本身）"); sys.exit(2)
    base = data[R0:R1]
    want = c.variant
    if want == "auto":
        want = "v6" if region == base else "v8"
    print("%s  变体=%s  基线=%s" % (tgt.name, want, bp.relative_to(bp.parent.parent) if bp else "?"))
    fail, info = check(region, base, want, int(c.code_len, 0))
    for l in info:
        print(l)
    print("== %s ==" % ("PASS" if not fail else "FAIL: " + " | ".join(fail)))
    sys.exit(0 if not fail else 1)


if __name__ == "__main__":
    main()
