# 真机上下文下的内核写可行性（2026-12-30）

只讨论真机实际存在的执行上下文：v6 落地的 `u:r:init:s0`、通道里的 `u:r:shell:s0`。
不引用 QEMU 里 `u:r:kernel:s0` 的任何结论 —— 那是未定义域（无 AVD ⇒ 未声明即放行），
真机没有这个条件。这点我上一轮搞错过，已在 `README.md` §4 更正。

## 1. 策略侧事实（我从 5 个 CIL、31703 条 file/dir 规则查的）

```text
init -> proc:file          = getattr ioctl lock map open read watch watch_reads   ← 无 write
init -> proc_sys_kernel    = 无规则
init -> block_device       = getattr ioctl lock map open read                     ← 无 write
init -> userdata/boot/recovery_block_device = 同上（只读）
init -> system_file        (file) = execute getattr ioctl lock map open read      ← 有 execute，无 write
init -> shell_exec:file    = execute getattr map open read                        ← 无 entrypoint
dumpstate -> shell_exec    = execute execute_no_trans …                           ← 能在 dumpstate 域执行 /system/bin/sh
dumpstate -> shell_data_file = create write open read getattr map                 ← 无 execute
adbd     -> shell_exec     = execute（无 execute_no_trans）
adbd     -> shell_data_file= create write open read（无 execute）
shell    -> shell_data_file= create write open read execute execute_no_trans ★
```

## 2. 由此得到的三条判定

**a) sysctl 全线不可用（真机）** —— `init` 对 proc 只有 read。
所以 `panic_on_oops`（该内核压根没有这个文件）、`kptr_restrict`、
`unprivileged_userfaultfd` 一律改不了。
⇒ **`panic_on_oops` 编译期钉死为 1，且 `panic_timeout=-1`（不自动重启）**
⇒ 失败 = 设备死住、需要长按电源人工复位。这条把"批量试 CVE"的成本抬到很高，
也否掉了"先用 uffd 把竞争做成确定"这条路在 init/shell 上下文里的可行性
（uffd 需要 sysctl=1 或 `CAP_SYS_PTRACE`；`shell` 的 `CapBnd=0x8000c0` 里没有它）。

**b) 借域路线闭合失败。** 需要"某可借域 X 能 exec 我们能写的标签"。逐个域查完：
`X ∈ {dumpstate, adbd, init, shell}` 的"可写 ∧ 可执行"标签集合 = **空集**；
唯一能 `exec shell_data_file` 的域就是 `shell` 本身。
⇒ 不存在 `(init --exec shell_exec--> X --exec /data/local/tmp 里的东西--> X 域执行我们的代码)` 这种链。

**c) 剩下只有"内核写"，且它自己也是两步**：先内核读（泄漏基址；偏移已双源确认
`selinux_state = _text + 0x3343370`），再内核写（翻转 `+0x00`）。
两者都得来自同一个内存破坏漏洞，**没有任何配置层捷径**。

## 3. 待设备上确认的（`tools/device_probe.sh`，粘贴即可）

脚本按 §1 的预测逐项证伪/确认，而不是撒网抓数据：

| # | 预测 | 若不符说明 |
|---|---|---|
| 1 | `/proc/kallsyms` 在 shell 域不可读或全 0 | 若可读非零 → 基址泄漏直接有解，可省一半工作量 |
| 2 | 三个 sysctl 写入全部 `EACCES/EPERM` | 若 `kptr_restrict` 已是 0，第 2 节 a 的前提要重估 |
| 3 | `/dev/userfaultfd` 不存在、sysctl=0 | 若存在且可 open → uffd 路线复活 |
| 4 | `/system/bin/sh` 标签 = `shell_exec`、`dumpstate` = `dumpstate_exec` | 若不成立说明厂商改过 file_contexts，借域要重算 |
| 5 | 块设备读被拒 | 若能读 `boot_a` ⇒ 可以走**重刷 boot 镜像**（需 bootloader 解锁，看 #7） |
| 6 | `/dev/df` 与 `/proc/1/maps` 仍可读 | v6 立足点复核，防止环境变化 |
| 7 | `verifiedbootstate` / `flash.locked` | **决定性**：若 `orange`/`unlocked`，则不需要任何 CVE —— 直接打 patch 过的 boot.img 改 `selinux=0`（配合 `SECURITY_SELINUX_BOOTPARAM`… 未开，所以实际是 patch `sel_write_enforce` 或换 permissive 的 policy），这是比内核 UAF 高一个数量级的可靠路径 |

## 4. 我的判断

优先级其实由 #7 决定：**如果 bootloader 已解锁，正道是改 boot image 而不是做内核 UAF**
（一次性重刷，不需要竞争、不需要 CFI/SCS 绕过、失败还能刷回来）。
如果锁定，那只剩内核写，而且必须先解决"同一原语要同时给读写"，
在有 `SLAB_FREELIST_HARDENED + CFI + SCS + PANIC_ON_OOPS + KASLR` 的 5.15 GKI 上，
这是按机型逐个适配的工作量 —— 我不会在这上面交一个没跑通的链。

## 5. 更正本节 §2b：借域不是"空集"，我漏查了字符设备

上面我写"借域是死路、可写∧可执行标签集合为空"，那次查询只覆盖了 `file`/`dir` 类别。
按 GPU 这条路重新查 `chr_file` 后：

```text
gpu_device:chr_file
  shell      = [getattr]                                     ← 开不了 /dev/kgsl-3d0
  adbd       = [append getattr ioctl lock map open read write ...]
  dumpstate  = [append getattr ioctl lock map open read write ...]
```

⇒ 借域在**设备访问**这一维确实打开了新面（我原结论过强，撤回）。
但**执行侧仍然封死**：能 exec `shell_data_file`（我们唯一可写的位置）的域只有 `shell` 自己；
`adbd`/`dumpstate` 对 `system_file` 是 `execute_no_trans`，只能运行厂商自带的二进制。
⇒ 组合起来：**"我们的代码" ∧ "在 GPU 域里" 无法同时满足**，除非有别的可写且被这些域
标记为可执行的路径 —— 这必须靠设备上的 `ls -Z` 实证，不能靠 CIL 推。

## 6. GPU 攻击面在本套 dump 里无法判定（缺 vendor.img）

- `Image`：`kgsl`/`adreno` 大小写不敏感搜均 **0 次**（内核未编 GPU 驱动）
- `vendor_boot` ramdisk 414 个 .ko：无独立 `kgsl.ko`；`msm_drm.ko`(5.19MB) 内也无
  `kgsl-3d0` / `adreno_init` / `vidmem` 等硬字符串
- **但这不等于设备没有 kgsl**：用户提供的包只有
  `boot / init_boot / vendor_boot / dtbo / vbmeta`，**缺 `vendor.img` 与 `system.img`**，
  而 Android 13+ 高通设备的 KGSL 常住在 `/vendor/lib/modules`。
- ⚠ 我两次差点把"我搜不到"写成"设备上不存在"，已作为纪律写进 HANDOFF §7。

附带发现（值得单独跟）：`msm_drm.ko` 的 `vermagic = 5.15.137-ge4bafd8122a5-dirty`，
而运行内核是 `5.15.149-android13-8`。vermagic 不匹配时 `finit_module` 会拒（未关 MODVERSIONS 时），
说明厂商模块集与 boot 内核版本不同步 —— 要么有别的模块目录，要么加载路径特殊。

## 7. 设备侧一条命令判生死（无需重编，粘贴即可）

```sh
ls -Z /dev/kgsl-3d0 /dev/mali0 /dev/kgsl-3d1 2>&1
for d in /sys/class/kgsl/*; do echo "$d $(cat $d/device/gpu_model 2>/dev/null) ver=$(cat $d/device/gpu_version 2>/dev/null)"; done
ls -Zd /dev/*gpu* /dev/*kgsl* 2>&1
getenforce 2>&1; id; id -Z 2>&1
```
若 `/dev/kgsl-3d0` 标签真是 `u:object_r:gpu_device:s0`，则再确认一件事就能定路线：
**从我们唯一可达的 GPU 上下文（若能进 adbd 域）到底能不能 exec 我们自己写的文件** ——
这条要在设备上直接试，不能推：
```sh
toybox cp /system/bin/toybox /data/local/tmp/tb; chmod 755 /data/local/tmp/tb
ls -Z /data/local/tmp/tb; /data/local/tmp/tb id          # 看 ctx 与是否 EACCES
