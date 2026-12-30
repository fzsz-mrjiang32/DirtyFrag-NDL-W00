# HONOR 内核写公开仓库调研（2026-12-31）

目标机型：HONOR NDL-W00（MagicOS 8.0 / Android 14 / `5.15.149-android13-8`）。
调研方式：联网检索公开仓库 + 用**本机重新解出的 5 个 CIL（5,358,099 字节）**逐条核对前置条件。
注意：本会话沙箱会清空临时目录，下面所有策略结论都是在**重新解包后的 CIL** 上重跑得到的，
不是引用被清空前的旧结果。

## 1. 最重要的发现：同家族机型已有可用的内核写方案

`fynks/awesome-temporary-root` → `docs/devices/honor.md` 里有一条与我们同前缀的条目：

```text
HONOR Pad X8a <kbd>Tested</kbd> | NDL-W09 | MagicOS 10.0.0.155 (Android 16),
5.15.194-android13-8-gd599c0bde165
Loader: https://github.com/RXHrxh520/honor-pad-ndlw09-root
```

该 loader 的 README（我们自己的策略核对见 §2）说明其链路：

- 用 **`CVE-2026-99491`**（wacom HID 兄弟设备 UAF）拿**受控有限内核写原语**
  —— 明确写的是「可定向写入固定 8 字节模式，**不是任意地址任意值写**」；
- **不关 SELinux**：把 `selinux_capable` / `selinux_kernel_read_file` 拒绝时生成的
  **AVC 决策节点标成 `AVD_FLAGS_PERMISSIVE`**，只放行本次 `finit_module`（SELinux 全程 Enforcing）；
- 同时清 **`sig_enforce`** 与 **`modules_disabled`**；
- `ko_patch` 按运行时 **KASLR slide** 重写重定位；
- 通过 **Shizuku**（无线调试起的 shell 通道）在设备本机执行，不需要电脑/公网 adb；
  随包带 `kernel-syms.txt`、`ksud`、`ksu-grant`、`ksu-setlabel`、`ksu-restore.sh`。

⇒ **内核写在这台机型的同家族上是被公开验证过的**，而且手法与我此前推的「先写 `sig_enforce`
再 `finit_module`」一致，也印证了我另一条结论：**不要去动全局 permissive，去改 AVC 决策节点**。

## 2. 我们这一侧的前置核对（重新解包 CIL 后实测）

| 前置 | 结果 | 含义 |
|---|---|---|
| `shell` → `uhid_device:chr_file` | **有** | 99491 的触发面（uhid 造 wacom 兄弟设备）在我们位置可用 |
| `shell` → `input_device:chr_file` | **有** | 同上，input 侧可读 |
| `shell` → `proc_slabinfo:file` | **有**（open/read/map…） | 堆布局观测可用（对喷布局关键） |
| `shell` → `tracefs:*` | **无**（该策略里**不存在 `tracefs` 类型**，落到 `debugfs`） | 98260 用 tracefs 读 slab 事件来定 KASLR 的做法**在我们要另找泄漏源** |
| `shell` → `debugfs:*`、`init` → `debugfs:dir` | 各 0 / 仅 getattr+search | tracefs 这条路是关的 |
| `shell` → `device:chr_file` / `unlabeled:chr_file` / `rootfs:chr_file` | **全部无持有者** | 见 §3，`/dev/snapshot` 判定成立 |
| `shell` → `gpu_device:chr_file` | **无**（更正：我一度写成 `getattr`，重测为 0 条） | GPU 借域仍需 `adbd`/`dumpstate`（两者确有 `open/read/write/ioctl/map`） |
| `init` → `device/file`、`unlabeled/file`、`rootfs/file` | **有 file（非 chr_file）** | 值得单独看：v6 落在 init，`unlabeled:file` 可能给出新的读面 |

## 3. `/dev/snapshot` 重新核验后仍然判死

- 驱动在：`CONFIG_HIBERNATION_SNAPSHOT_DEV=y`，`snapshot_open/ioctl/read/write`、`hibernation_snapshot` 均在 Image；
- 策略无对应类型：333 个 `*_device` 类型里没有 snapshot；`file_contexts` 的 `snapshotctl` 是 HONOR **服务**（OTA 快照控制），不是节点；
- 未标注节点回落 `u:object_r:device:s0`，而 `device:chr_file` **无任何持有者**（本轮重测）。

⇒ 那次 `cat /dev/snapshot` 的失败原因是 `EACCES`。

## 4. 同族/同内核其它可参考仓库

| 仓库 | 机型 / 内核 | 手法 |
|---|---|---|
| `cookedkids/honor-temp-root`（WysseTemp） | HONOR Pad 10 HEY3-W09/`5.15.194-android13-8-…-ab15936612` | `CVE-2026-98260`，**锁定的 bootloader、不写分区**，内核模块内含 `sel_netport_hash` bucket-255 修复 |
| `GetLogBy/HNMTN-Q-Jailbreak` | HONOR（honor.md 记录） | `CVE-2026-98260` + **zero-write `sig_enforce`** + Shizuku + KernelSU late-load |
| `vexpaer/honor-pad9-ghostlock` | HONOR Pad 9 HEY2-W09 / `5.10.252-android12-9` | GhostLock；作者自记「验证后 SELinux 留在 permissive」 |
| `woshigenm/CVE-2026-53361` | YLP-W00 g142（**我们自己的报告 Q12 就是在这台机上实测的 OOB 前置**） | AF_UNIX `oob_skb` UAF |
| `CrackerCat/CVE-2026-99491`、`woshigenm/CVE-2026-99491` | 5.15 | wacom HID，`uhid → KernelSU temp root`，标注 **5.15 EXP** |
| `woshigenm/CVE-2026-143204`（honor.md 记录） | HONOR | 我们 Q3/自测也判未修；记录为「提权有效，但内核模块侧未完成」 |
| `sangsheng2026/honor-90gt-mag-an00-root-research` | 荣耀 90 GT | `CVE-2026-64560` 移植 + 堆喷原语穷举记录（负面清单也有价值） |

`honor.md` 中出现的 CVE 全集：
`CVE-2026-143204 / 143466 / 43499 / 64560 / 97935 / 98260 / 98937 / 99163 / 99490 / 99491`。

## 5. 对我们的路线调整

1. **首选移植对象改为 `CVE-2026-99491`**（而非我们排第一的 53361）：同家族 NDL‑W09 / 同 5.15 线
   已验证，且触发面（`uhid_device`、`input_device`）**我已实测在 `shell` 域可用**。
   写能力只有「固定 8 字节定向写」，但**够用**：写 `sig_enforce=0` + 改 `selinux_state.enforcing`
   或改 AVC 节点，都是几字节级别。
2. **`CVE-2026-98260` 需要重新审视**：它依赖 tracefs 观测，而我们 `shell` 没有 tracefs 授权、
   策略里也没有 `tracefs` 类型 ⇒ 除非用 `slabinfo`（可用）替代观测面，否则不要照抄。
3. **KASLR slide** 是共同必需件（`ko_patch` 靠它重定位）。我们的 tracefs 是关的，
   可用面是 `proc_slabinfo`（read）、`proc:file`（init 可读）；仍需确认设备是否有
   `kptr_restrict`（`dmesg` 在 enforcing 下大概率不可读）。
4. 落地形态沿用 Shizuku 预置（**这正好和我欠着的 sshd 解压权限修复是同一个机制**，
   应该合并实现，而不是两套）。

## 6. 仍未完成 / 不假装完成

- 上述仓库我只读了 README/文档，**没有跑过任何 PoC**（本会话无设备、Pi 4B SD 卡损坏 + 根只读）。
  对它们"已验证"的描述是**转述作者**，不是我的独立复现。
- 我欠的 4 项 App 修复仍未做（stderr 透传、shizuku 预置、SIGINT、ssh-pty 化）。
- 本文只到「路线选型 + 前置核对」，**没有**内核写成品。
