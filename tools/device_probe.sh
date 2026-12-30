#!/bin/sh
# 设备侧一次性取证。全部在真机实际上下文（shell-root 通道，uid 0, u:r:shell:s0）里判定，
# 不做任何 QEMU 专属假设。请把整段粘贴进 App 命令框，回传输出。
#
# 目的：确定"内核写"链在真机上还缺哪一块。每一项都对应一条已被我在策略上预测的结论，
# 输出用来证伪或确认那个预测 —— 不是探索性抓数据。
E=echo
P() { E "=== $1 ==="; }

P "0 context（预期 u:r:shell:s0 / uid 0）"
id 2>&1; E "ctx=$(id -Z 2>&1)"; E "kver=$(uname -r 2>&1)"
E "enforce=$(cat /sys/fs/selinux/enforce 2>&1)"

P "1 策略预测：shell 域读 kallsyms 应被拒（init 有 proc:file read，shell 未知）"
head -c 48 /proc/kallsyms 2>&1 | od -An -c | head -2
E "kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict 2>&1)"
grep -m3 -E " (selinux_state|_text|get_selinux_enforcing_from_kernel)$" /proc/kallsyms 2>&1 | head -3

P "2 策略预测：shell 无 proc:file write ⇒ 下述写应全失败"
E "panic_oops=$(cat /proc/sys/kernel/panic_oops 2>&1)"     # 预期 ENOENT（未编 BOOTPARAM_PANIC_ON_OOPS）
for kv in vm.unprivileged_userfaultfd kernel.kptr_restrict kernel.modules_disabled; do
  pat="/proc/$(echo "$kv" | sed 's/^kernel\./sys\/kernel\./; s/^vm\./sys\/vm\./')"
  r=$(printf '1' > "$pat" 2>&1); printf '  %-34s path=%s write=%s now=%s\n' "$kv" "$pat" "${r:-OK}" "$(cat "$pat" 2>&1)"
done

P "3 uffd 是否在 shell 域可用（预期 EPERM：sysctl=0 且无 CAP_SYS_PTRACE）"
# 设备上没有编译器可用时，这一步只能靠 App 内置探针；这里改为无依赖的存在性探测
E "userfaultfd 接口: $(ls -l /dev/userfaultfd 2>&1 | head -1)"
E "sysctl uffd: $(cat /proc/sys/vm/unprivileged_userfaultfd 2>&1)"
E "bpf 可用性: $(ls /sys/fs/bpf 2>&1 | head -1) / bpffs=$(grep -c bpf /proc/mounts 2>/dev/null)"
E "compiler=$cc  → 若无编译器，本步跳过（改由 App 内置探针）"

P "4 借域所需的最后一步：/system/bin/sh 是否 shell_exec 标签（决定 init→dumpstate 的 entrypoint 是否满足）"
for f in /system/bin/sh /system/bin/dumpstate /system/bin/adbd /system/bin/installd /system/bin/toolbox; do
  E "$f ls-Z: $(toybox ls -Zd $f 2>&1 | head -1)"
done

P "5 块设备写（预期 SELinux 挡：init/shell 对 userdata/boot_block_device 只有 read 类）"
ls -Z /dev/block/platform/*/by-name/* 2>&1 | head -3
E "try read boot_a: $(dd if=/dev/disk/by-partlabel/boot_a bs=1 count=1 2>&1 >/dev/null | tail -1)"

P "6 页缓存写可达性复核（v6 的立足点，不该失败）"
E "devdf=$(ls -l /dev/df 2>&1)"
E "maps of init: $(head -c 1 /proc/1/maps 2>&1 >/dev/null && echo readable || echo denied)"

P "7 是否留有 vendor 调试通道（HONOR 特有，比 CVE 更便宜）"
E "persist.service.adb=$(getprop persist.service.adb.enable 2>&1)"
E "selinux.avc=$(getprop ro.boot.selinux 2>&1) / enforce_prop=$(getprop sys.kernel.selinux 2>&1)"
E "vendor debug props: $(getprop | grep -iE 'panic|selinux|bootloader|vbmeta|verity' | head -8)"
E "verifiedbootstate=$(getprop ro.boot.verifiedbootstate 2>&1) flashlock=$(getprop ro.boot.flash.locked 2>&1)"
E "=== done ==="
