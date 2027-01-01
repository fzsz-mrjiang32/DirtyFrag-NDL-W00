# CVE-2026-99491 QEMU 复验结论（2026-12-30，Honor 真固件）

## 结论（明确）

**未能在本沙箱 QEMU 上完成 99491 的正向复验。**
失败点位于 QEMU 测试台（init/设备模型），不是漏洞本身；但在补齐测试台前，
**也无法证明该链可用**。设备侧判定必须换到真机（唯一具备 adbd 正确设备节点与
ueventd 的上下文）。

同时得到一条更强的策略结论：**SELinux 模式在运行时不可改变**（见 §2.4）。

## 1. 已证实的部分（真设备内核 `5.15.149-android13-8`，`Image` sha256 前缀 `1ac5de3eb5de80b7`）

| 判据 | 实测 | 对 99491 的意义 |
|---|---|---|
| `wacom` 符号数 | **326** | `CONFIG_HID_WACOM` 编进内核，驱动在场 |
| uhid 函数 | `uhid_char_open/read/write/poll/release`、`uhid_device_add_worker` 均在 | `CONFIG_UHID` 编进内核 |
| `avc_node` objsize | **72** | 与上游「72 字节 `struct avc_node`」一致，`cred`/`avc_node` 补丁偏移可直接按此核对 |
| `kmalloc-2k` | 存在（`2048 × 16`，`slabdata 12`） | 上游所述被释放的 sibling `input_dev` 分配在 kmalloc-2k，回收面存在 |
| `kmalloc-1k` | 存在 | 次要 slab |
| `slabinfo` | 可读 | 上游用 tracefs 定位，本机需改走 slabinfo（已具备读权限） |

## 2. 阻断点（三个，按重要性）

**2.1 securityfs 不存在 `load` 端点（策略性结论，非 QEMU 限制）**

```text
sepolicy read=1588617
open load errno=2      /* /sys/fs/selinux/load -> ENOENT */
enforce(before) 不可读，置 1 亦失败
```

设备自带策略**没有任何可写的写入口**，且内核 `CONFIG_SECURITY_SELINUX_DISABLE` 未编译。
⇒ **SELinux 的运行模式既不能通过 `load` 换策略、也不能通过 `setenforce` 翻转**；
这与我此前对 `enforce` 写路径反汇编得到的 `cbz → mov x19,#-22`（硬拒 `0`）一致，
并解释了本会话所有「QEMU 里策略加载后行为」为何不可信。

**2.2 uhid 字符设备无法使用（测试台问题）**

`/proc/misc` 显示 `239 uhid`、`223 uinput`，`mknod(c,10,239)` 后 `open()` **成功**（`errno=0`），
但所有 UHID ioctl 均 `ENOTTY(25)`：

| ioctl | 编号 | 结果 |
|---|---|---|
| `UHID_CREATE2` | `0x40085502` = `_IOW('U',2,296)`（`sizeof` 由交叉编译器实测 `296`） | `ENOTTY` |
| `UHID_CREATE2` | 曾用 `0x40284502`/`0x40285502`（type/size 皆错） | `ENOTTY` |
| `UHID_START` | `_IO('U',7)` | `ENOTTY` |

即 `10:239` 上的 fops 不是 `uhid_char_fops`（`uhid_char_open` 在 `kallsyms` 中确实存在）。
本内核为 HONOR vendor 构建，misc 注册表与主线存在差异，需要按 vendor 实现重推 minor/ops。

**2.3 devtmpfs 不可用（测试台问题）**

```text
request_module fs-devtmpfs succeeded, but still no fs?
mount devtmpfs->/dev errno=19   /* ENODEV */
/dev nodes: console (计数=1)
已加载模块数=0
```

`/dev` 只有 `console`，无 `input`/`uhid` 节点；`/proc/devices` 中 `uhid/uinput` 行为 0。

## 3. 我在本轮自己犯的错（如实，避免复现浪费）

1. 把 UHID 的 `ioctl` 幻数按猜测写了两版（`'E'`=0x45 当 type、`struct` 尺寸按 192/264 而非实测 296）。
   正确做法是先 `sizeof` 实测再算 `_IOW` — 已在日志中留下 `sizeof(create2)=296` 作为基准。
2. 手工拼装 cpio（未压缩）导致内核 `No working init found`；本内核只接受 `gzip` 过的 newc。
3. `#!/bin/sh` 指向 busybox 符号链接会失效（busybox 依赖 `argv[0]` 选 applet）。
4. 误把 `/proc/devices` 当成查 uhid 的正确位置（uhid 是 **misc**，应查 `/proc/misc`）。
5. 误用 tmpfs 覆盖 `/dev`，把已有节点遮掉。

## 4. 因此的下一步（不含糊）

1. **99491 的可行/不可行只能由真机决定**：先跑 `docs/99491/preflight-99491.sh`
   （`/dev/uhid` 是否为 ueventd 创建的真实节点、`ioctl(UHID_CREATE2)` 是否返回 0）。
   静态依据已具备：`shell → uhid_device:chr_file` 有 `open/read/write/ioctl/map`。
2. 若 preflight 中 `UHID_CREATE2` 返回 `ENOTTY`/`EACCES` → 99491 关闭，
   与 143204（`bpf` 不可用，PR #8 已据此关闭）同样出局。
3. **不要在 QEMU 上继续投入**：§2.1 表明本内核无策略写入口，即便跑通 uhid，
   也无法在 QEMU 中构造"与真机一致的 SELinux 受限上下文"，正向结果没有说服力。
4. 若要继续离线路线：需要 `vendor.img`/`system.img`（当前缺失）以核对
   `file_contexts` 中 `uhid_device` 对应的真实设备节点与 `ueventd.rc` 权限。

## 附：日志

- `qemu-run1-99491.log`：首轮（devtmpfs EBUSY、`open load errno=2`、avc_node/kmalloc slab 现状）
- `qemu-run7-99491.log`：`/proc/misc` 发现 `239 uhid`、`mknod` 后 `open` 成功、`CREATE2 ENOTTY`
- `qemu-run10-99491.log`：`sizeof=296` 正确 `_IOW` 仍 `ENOTTY`
- `qemu-run11-99491.log`：`uhid_char_*` 符号在场 + misc 全量清单（最终判定依据）
