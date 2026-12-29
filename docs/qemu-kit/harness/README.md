# harness

## 2026-12-29 实跑补充（见 docs/qemu-results/Q12-RESULTS-20261229.md）

`build_initramfs.py` + `init.c` + `q12_cve_probe.c` 是我这次真跑通用过的版本，三处必要做法：

1. 探针文件放 **initramfs 根目录**（`/q12`）。我把同一个文件放 `/sbin/q12` 时，
   cpio 自校验通过、guest 里却没有 `sbin`（`readdir /` 只有
   `. .. tmp sys proc sepolicy init root dev`）。原因未查，绕过即可，别再照 sbin 写。
2. `init` 必须自己挂 `proc/sysfs/selinuxfs` 再写 `/sys/fs/selinux/load`，
   顺序是 mount → load policy → 再跑探针（不加载策略时的 socket 行为不能当结论）。
3. **还缺一步**：配 `lo`（`ioctl(SIOCSIFADDR)` + `SIOCSIFFLAGS(IFF_UP|IFF_LOOPBACK)`，v4 与 v6）。
   没做这步的话，143204 的 `connect` 会得 `ENETUNREACH(101)`、
   143466 的 v6 `bind` 会得 `EADDRNOTAVAIL(99)` —— 那是 harness 缺陷，不是内核结论。
