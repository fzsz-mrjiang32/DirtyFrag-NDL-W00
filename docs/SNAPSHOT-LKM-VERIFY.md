# Snapshot / LKM 可行性核实（2026-12-30，全部离线：只用用户自己的固件）

注：Pi 4B 因 SD 卡损坏 + 根只读暂不可用，所以本文不含任何需要 QEMU 实跑的假设，
也没有把未验证的东西写成已验证。

| 路线 | 判定 | 依据 |
|---|---|---|
| `/dev/snapshot` 改写内核内存 | ✘ 不可行 | 驱动已编译，但**没有任何域拿到 `device:chr_file`**，且该节点无 SELinux 类型 |
| init 侧 `finit_module`（MAC 层） | ✔ 不拦 | `allow init kernel:system module_load` 存在 |
| `MODULE_SIG_FORCE` 是否真生效 | ? 未知，一步可判 | 见 §3 |
| ramdump/dumptool/rawdump 节点 | ✘ 借不到 | 单厂商域独占，且无 `open`/`write` |

## 1. snapshot：驱动在，门不在

内核侧存在（`CONFIG_HIBERNATION_SNAPSHOT_DEV=y`）：
`hibernation_snapshot`、`snapshot_open`、`snapshot_ioctl`、`snapshot_read`、`snapshot_write`
均在 Image 内 —— 这是 Android common kernel 那个**扩展版** swsusp 节点，不是纯主线。

策略侧不存在：

```text
333 个 *_device 类型中，无任何与 /dev/snapshot 对应的类型
plat_file_contexts 里 "snapshot" 只出现 4 处，全是 HONOR 的服务：
   /system/bin/snapshotctl      u:object_r:snapshotctl_exec:s0
   /data/misc/snapshotctl_log   u:object_r:snapshotctl_log_data_file:s0
shell / init / adbd / dumpstate 对 device:chr_file 均无授权
```

`snapshotctl` 是 OTA 快照**控制二进制**（service 域），不是设备节点。
未在 file_contexts 列出的 `/dev` 回落到 `u:object_r:device:s0`，而没人有 `device:chr_file`。
⇒ **那次 `cat /dev/snapshot` 的失败原因几乎必然是 `EACCES`，而不是"命令没返回"**
（两件事现在无法区分，正是因为 App 吞 stderr —— 见 §5）。

## 2. 内存转储类节点也都被单域独占，且没有读写

```text
vendor_ramdump_device        <- logserver_33_0  read
dumptool_device              <- logserver_33_0  append/getattr/ioctl（无 open/write）
vendor_rawdump_block_device  <- xmntn           append/getattr/ioctl
vendor_ramdump_block_device  = 无人可访问
dump_block_device            = 无人可访问
```
是高通/HONOR 下载模式与日志通道，既进不去也不是内存读写接口。

## 3. 真正的机会：init 有 module_load，签名那一格只差一条命令

```text
[init]  system:kernel module_load；且 system_file/vendor_file system module_load
[shell] kernel:system = module_request   ← 只有 request，没有 load
```
⇒ `finit_module` 在 SELinux 上不拦（前提：执行上下文是 **init**，即 v6 落点）。
唯一障碍是 `CONFIG_MODULE_SIG_FORCE=y`，而离线数据自相矛盾：

```text
vendor ramdisk 414 个 .ko，尾部 "Signature appended" 块数量 = 0
```

`MODULE_SIG_FORCE=y` 却全部无签名，只有两种解释：

- (a) 这批 ramdisk 的 .ko 不是实际加载的那批，真身在 `vendor.img:/vendor/lib/modules`
  —— 而给的镜像只有 boot/init_boot/vendor_boot/dtbo/vbmeta，所以**无法从镜像判定**；
- (b) 签名强制实际未生效（构建时未内置 signing key）。⇒ 自签 .ko 可直接加载。

**判据只需一次尝试**（`/data/local/tmp/d/` 里已有 `seloff`，说明手上就有 LKM）：

```sh
insmod /data/local/tmp/d/seloff      # 必须从 init 上下文（见下）跑
dmesg | tail -3
```

| 现象 | 含义 | 下一步 |
|---|---|---|
| `Key was rejected by service` | 签名强制生效 | 只能走 boot 补丁（需解锁）或内核写 CVE |
| 加载成功 | 强制未生效 ⇒ 直接 ring0，permissive 立刻可取 | 上 ksu.ko |
| `EPERM` 且 dmesg 无拒绝 | 是别的门（`modules_disabled`/MAC） | 按 MAC 分支查 |

**必须分开测的两件事**：`shell` 只有 `module_request` 没有 `module_load`。
如果 `seloff` 一直是从 shell-root 执行的，那它的失败原因可能**始终是我早就知道的 MAC 缺失**，
而不是签名。之前这两件事混在一起测了，结论不可用。

## 4. 若 (b) 成立，意义很大

不需要 DirtyFrag、不需要内核 UAF、不需要在 `CFI+SCS+HARDENED_FREELIST+KASLR` 上做竞争：
一个自签 .ko 就拿到 ring0，permissive 就是几行代码。所以这条判据的优先级高于所有 QEMU 工作。

## 5. 本轮仍然欠着的 App 修复（写在这里，不用文档代替修复）

1. **不存在/权限失败的命令不回显 stderr**。截图已证实：`$ c`、`$ x`、`$ s` 只回一行提示语，
   没有 `sh: c: not found`。
2. **sshd 解压的权限前置**：需要先用 shizuku 把运行时复制过去，否则解压必失败 —— 这条我没改。
3. **不能像 Termux 那样发中断**（无 SIGINT/pty）。
4. 你问"为什么不通过更可靠的终端而不是 nc" —— 我同意：`nc -L` 无 pty、无转义、不可中断。
   正道是把 sshd 常驻化（已有）并让命令框走 ssh/pty，而不是走 nc 裸管道。
