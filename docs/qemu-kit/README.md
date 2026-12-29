# qemu 套件：把"这台机器能不能打"变成可复现实验

目的只有一个：**不在平板上试错**。这个沙箱没有 `/dev/kvm`、没有 qemu、没有交叉编译器、
`/tmp` 每轮被清空，所以下面每一步都要在**有 KVM 的 aarch64 机器**（推荐那台 Pi 4B：
Cortex-A72 + 64 位系统 + `/dev/kvm` + 可在板上原生编译）上跑。

## 0. 先做这两个"零成本、可能直接解决偏移问题"的检查（在平板上做，只读）

```sh
# (1) BTF：这台内核 CONFIG_DEBUG_INFO_BTF=y，/sys/kernel/btf/vmlinux 是 0444
adb shell 'ls -l /sys/kernel/btf/vmlinux; dd if=/sys/kernel/btf/vmlinux of=/data/local/tmp/d/v.btf bs=256k'
adb pull /data/local/tmp/d/v.btf
# PC 上（bpftool 或 pahole）：
bpftool btf dump file v.btf format c > types.h      # 结构体成员按声明顺序 → 再配 DWARF/重建成品算偏移

# (2) lockdown：决定"能不能改 .text"
adb shell 'cat /sys/kernel/security/lockdown'
```

* 若 `v.btf` 能读到：**143204/98260 需要的 `sock`/`sk_buff`/`cred`/`selinux_state` 偏移不再靠抄**，
  这台机器的布局可以自己算（`CONFIG_GCC_PLUGIN_RANDSTRUCT` 未开 → 布局稳定可复现）。
* 若 lockdown 是 `[integrity]`/`[confidentiality]`：**放弃 patch `avc_has_perm` 文本**这条路，
  目标改成数据（`policydb.permissive_map` 位置位 / `cred`）。

## 1. 取镜像

```sh
7z x images.7z
python3 ../extract_boot.py boot.img --image Image --config config.gz   # 见 tools/extract_boot.py
mkdir -p mnt && mount -o loop,ro vendor_boot.img mnt 2>/dev/null || \
  lz4c -d <(dd if=vendor_boot.img bs=1 skip=OFFSET count=SIZE) vr.bin   # vendor_boot=VNDRBOOT v4，页4096，dtb 3.6MiB，ramdisk lz4 26MiB
```

## 2. 造 initramfs

```sh
mkdir -p it/{bin,dev,proc,sys,selinux,etc}
cp /path/to/busybox it/bin/busybox && (cd it/bin && ./busybox --install -s)
cp /tmp/policy_replay it/bin/policy_replay
cp precompiled_sepolicy it/etc/sepolicy          # 从平板 dump 的**真**合并策略
printf '#!/bin/sh\nmount -t devtmpfs dev /dev; mount -t proc proc /proc; mount -t sysfs sys /sys\nmount -t securityfs security /sys/kernel/security\nmkdir -p /selinux; mount -t selinuxfs selinuxfs /selinux\n/bin/policy_replay /etc/sepolicy\nexec /bin/sh\n' > it/init
chmod +x it/init && (cd it && find . | cpio -o -H newc | gzip > ../it.cpio.gz)
```

## 3. 跑

```sh
qemu-system-aarch64 -machine virt -cpu cortex-a72 -smp 2 -m 1024 -nodefaults \
  -kernel ./Image -initrd ./it.cpio.gz -no-reboot \          # ★ -no-reboot：panic 才能留下日志
  -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
  -append "console=ttyAMA0 panic=-1 kptr_restrict=0 nokaslr" \ # ★ 先 nokaslr 剥掉随机化变量
  -serial file:qemu.log
```

### 读结果

| 输出 | 含义 |
|---|---|
| `B) connect→AF_UNSPEC→listen → 允许` | **143204 行为层面未修**（修复版返回 `EINVAL`）|
| `EINVAL` | 已回补 → 不复判 |
| `A) ... ECONNREFUSED` | **只作参考**：`shutdown` 后监听者被摘表是正常现象，`ECONNREFUSED ≠ 已修`；主判据是 B |
| `setsockopt(IPV6_ADDRFORM) → ENOPROTOOPT` | **143466 已修**，不必再看 |
| `→ ENOTCONN` | 选项还在 → 未修（需要建连后再验证一次） |
| `setexeccon("u:r:init:s0") → OK/失败` | 借域路线在**真策略**下是否可行（比在平板上赌划算） |
| `open /selinux/enforce + write("0") → 错误码` | **这就是 1.4 该拿到但没拿到的数据**：到底是 `EACCES` 还是 `EINVAL`，在 VM 里一次定案，不烧机 |

## 4. 已知坑（都踩过，别再踩）

1. **页大小/结构是另一台机器的**：Pi 上跑出来的偏移只对 Pi 内核有效，必须跑**从平板抠出来的这个 Image**。
2. **别信 `uname -r`**：MagicOS 后缀 `5.15.107-perf-g09920d02ae56` 与上游 5.15.x 语义不对齐，判"修没修"只能用行为探针或反汇编。
3. **静态符号名"不存在" ≠ 代码被删**：`cleanup_timerqueue`、`io_poll_get_ownership` 这类 static/内联符号本来就可能不在名字表里；只有**修复新增的字段名**缺失（如 `unhashed_state`）才算强证据。
4. **`.write` 报错码要自己打印**：libselinux 的 `security_setenforce()` 会把多种失败折叠成难读的字符串（真机上的 `Invalid argument` 就是这么来的）；`policy_replay.c` 里做的是裸 `open+write`，请以此为唯一信源。
5. **不要在这个阶段动 `payload.S`**：区域头部有宿主字段（`+0x00/+0x88/+0x90/+0x1c8/+0x1d0` 都在 `.rela.dyn` 里被引用过），任何占用都要先过 `tools/check_payload.py`，且**默认保留 `+0x88..0x90`**。

## §-2 静态核对内核指令时的一个坑（我在 2026-12-29 踩过）

想验证"`atomic_sub(n, &sk->sk_wmem_alloc)` 编译成了对 `sk+0x1ac` 的原子操作"时，
**不要**按 `ldadd <r>, [x?, #0x1ac]` 去搜 —— AArch64 的 Atomic memory ops（`LDADD`/`STADD` 家族）
**没有 offset/pre/post 寻址形式**，只有 `[Xn]`。编译器会先 `add x8, x?, #0x1ac` 再
`ldaddl w9, w9, [x8]`。实测：`Image` 前 `0x2200000` 内 10497 条 `ldadd*/stadd*`，带偏移 **0** 条 ——
这个 0 是"搜法无效"，不是"指令不存在"。正确做法：定位函数边界后做有界回溯切片。
另注：Image 已 strip，本沙箱既无 `/proc/kallsyms` 也无 System.map，函数边界只能来自 VM 内
`/proc/kallsyms`（需运行时）或反编译器（不可用）。
