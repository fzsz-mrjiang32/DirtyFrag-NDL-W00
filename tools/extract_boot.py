#!/usr/bin/env python3
"""从 Android boot.img 里抠出 kernel Image、内核 config，并做"修复指纹"扫描。

为什么需要它：MagicOS 的 `uname -r` 与上游 5.15.x 语义不对齐，vendor 又可能静默回补，
所以"这个 CVE 修没修"不能看版本号。本脚本给出两类可自动化证据：
  * IKCONFIG —— 真实的编译门（USER_NS / MODULE_SIG_FORCE / SELINUX_DEVELOP / CFI ...）
  * markers  —— 修复 commit 引入的**新结构体成员名**在不在（成员名会随 BTF/rodata 留在镜像里）

用法：
    ./tools/extract_boot.py boot.img --image Image --config config.txt
    ./tools/extract_boot.py boot.img --markers              # 只打判定表
"""
import argparse, pathlib, struct, sys, zlib

# 修复指纹：commit → 该 commit 引入的、可在镜像里检索的新标识
MARKERS = {
    "CVE-2026-143204 (tcp ehash/lhash2, 8cc3aef0cb19)": {
        "present_if_fixed": ["unhashed_state"],
        "anchor": ["icsk_pmtu_cookie", "inet_connection_sock"],   # 对照组：证明名字表里有该结构的成员
    },
    "CVE-2026-46300 (Fragnesia, 927866d4a549)": {
        "present_if_fixed": [],                                   # 无新符号：只能行为判定
        "anchor": ["sk_common", "sock_rfree"],
    },
    "CVE-2026-98260 (exec/posix cpu timers, acb03d388181)": {
        "present_if_fixed": [],                                   # 仅移动调用点：需反汇编
        "anchor": ["posix_cpu_timers_exit", "exit_itimers", "begin_new_exec", "cleanup_timerqueue"],
    },
    "CVE-2026-143466 (IPV6_ADDRFORM removal, 31c5ea8a3296)": {
        "present_if_fixed": [],                                   # 删代码型：行为判定
        "anchor": ["do_ipv6_setsockopt"],
    },
}
# 与"能不能关 SELinux/能不能装模块"直接相关的编译门
GATES = [
    "CONFIG_USER_NS", "CONFIG_MODULES", "CONFIG_MODULE_SIG_FORCE", "CONFIG_MODVERSIONS",
    "CONFIG_STATIC_USERMODEHELPER", "CONFIG_SECURITY_SELINUX", "CONFIG_SECURITY_SELINUX_DEVELOP",
    "CONFIG_SECURITY_SELINUX_BOOTPARAM", "CONFIG_SECURITY_SELINUX_DISABLE",
    "CONFIG_CFI_CLANG", "CONFIG_SHADOW_CALL_STACK", "CONFIG_VMAP_STACK", "CONFIG_ARM64_PAN",
    "CONFIG_HARDENED_USERCOPY", "CONFIG_SLAB_FREELIST_HARDENED", "CONFIG_SLAB_FREELIST_RANDOM",
    "CONFIG_DEBUG_INFO_BTF", "CONFIG_KALLSYMS", "CONFIG_KALLSYMS_ALL", "CONFIG_GCC_PLUGIN_RANDSTRUCT",
    "CONFIG_IO_URING", "CONFIG_BPF_SYSCALL", "CONFIG_KPROBES", "CONFIG_UPROBES", "CONFIG_FTRACE",
    "CONFIG_USERFAULTFD", "CONFIG_POSIX_TIMERS", "CONFIG_HIGH_RES_TIMERS", "CONFIG_PSTORE",
    "CONFIG_PSTORE_RAM", "CONFIG_ARM64_4K_PAGES", "CONFIG_ARM64_16K_PAGES", "CONFIG_LSM",
]


def carve(data: bytes):
    """返回 Image 在 boot.img 中的起始偏移（找 ARM64 header magic）。"""
    i = data.find(b"ARM\x64")
    if i < 0x38:
        sys.exit("找不到 ARM64 Image header（boot.img 是否加密/非常规布局？）")
    base = i - 0x38
    # v4 头里 image_size 字段位置与 v3 不同，历史镜像还常被二次覆写，
    # 所以这里只报"从 base 到文件尾的数据量"，让调用方按 IKCFG_ED 自己收口。
    return base, i


def ikconfig(img: bytes):
    a = img.find(b"IKCFG_ST")
    b = img.find(b"IKCFG_ED")
    if a < 0 or b < 0 or b <= a:
        sys.exit("镜像里没有 IKCONFIG（CONFIG_IKCONFIG 未开？）")
    raw = img[a + 8:b]
    for wbits in (16 + zlib.MAX_WBITS, -15, zlib.MAX_WBITS):
        try:
            return zlib.decompress(raw, wbits)
        except zlib.error:
            continue
    sys.exit("IKCONFIG 解压失败")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("boot")
    ap.add_argument("--image")
    ap.add_argument("--config")
    ap.add_argument("--markers", action="store_true")
    ap.add_argument("--gates", action="store_true")
    c = ap.parse_args()
    data = pathlib.Path(c.boot).read_bytes()
    base, magic = carve(data)
    img = data[base:]
    print("boot.img=%d bytes，Image 起点=0x%x（ARM64 magic@0x%x），尾部数据=%d MiB"
          % (len(data), base, magic, len(img) >> 20))
    if c.image:
        pathlib.Path(c.image).write_bytes(img)
        print("  -> 已写出 %s（含 headroom，够反汇编/找字符串）" % c.image)

    cfg = ikconfig(img).decode("latin1")
    kv = dict(l.split("=", 1) for l in cfg.splitlines() if "=" in l)
    on = {k for k, v in kv.items() if v.strip() == "y"}
    if c.config:
        pathlib.Path(c.config).write_text(cfg)
        print("  -> 已写出 %s（%d 行）" % (c.config, cfg.count("\n")))
    if c.gates or not (c.markers):
        print("\n== 编译门 ==")
        for g in GATES:
            k = g
            st = "y" if k in on else ("=m" if kv.get(k, "").strip() == "m" else
                                      ("=" + kv[k].strip('"') if k in kv else "未设置"))
            print("   %-42s %s" % (k, st))
    if c.markers:
        print("\n== 修复指纹（present_if_fixed 命中 → 已回补；空 → 该 CVE 需行为判定）==")
        for cve, spec in MARKERS.items():
            print("  %s" % cve)
            for m in spec["anchor"]:
                print("     锚点 %-26s %s" % (m, "在 @0x%x" % img.find(m.encode()) if m.encode() in img else "不在"))
            if not spec["present_if_fixed"]:
                print("     ⚠ 此修复不引入新符号 → **不能用字符串判定**，去 policy_replay/行为探针")
                continue
            for m in spec["present_if_fixed"]:
                hit = m.encode() + b"\0" in img
                print("     ★ 修复标识 %-26s %s → %s" % (m, "在" if hit else "不在",
                      "**已回补（不适用）**" if hit else "强烈指向未回补（适用）"))


if __name__ == "__main__":
    main()
