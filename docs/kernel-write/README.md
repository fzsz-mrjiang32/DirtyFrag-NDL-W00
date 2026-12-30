# 内核写链：已确定的靶点 + 已排除的三条捷径（2026-12-30，QEMU 实测）

## 1. 靶点地址已确定并交叉验证

```text
[ks] 行数=192064 地址为0的行=0                 ← nokaslr 启动，未被 kptr_restrict 遮蔽
[ks] _text=0xffffffc008000000
[ks] get_selinux_enforcing_from_kernel=0xffffffc008957508
[ks] selinux_state=0xffffffc00b343370          ← ★ 与报告 Q5 给的地址逐位相同
[ks] selinux_state 的 Image 文件偏移 = 0x3343370 = 0xb343370 - 0x8000000（.bss 不落盘，符合预期）
```

⇒ 翻转目标 = `selinux_state + 0x00`（`enforcing` 是第一个字段；由我方对
`sel_write_enforce` 的 `ldarb w9,[x21]` 与 `get_selinux_enforcing_from_kernel` 的
`ldrb w0,[x0]` 反汇编佐证，也与 `# CONFIG_SECURITY_SELINUX_DISABLE is not set`（无 disabled 字段）自洽）。

**真机换算**：`target = leaked_text + 0x3343370`，只需一个内核基址泄漏。
`nokaslr` 在真机不可用（`RANDOMIZE_BASE=y` 且 cmdline 由 bootloader 控制），
所以**基址泄漏是内核写链的第一个真问题**（不是偏移）。

## 2. 三条"看起来能绕过内核写"的捷径，全部实测排除

| 路线 | 结果 | 判读 |
|---|---|---|
| `/proc/1/mem` 写内核 | 以 **fd=3 成功打开**（permissive 阶段，切 enforcing 后 fd 仍有效），但 `pwrite(selinux_state,1)` → **`EINVAL(22)`** | **不是权限问题**：procfs 的 `access_remote_vm` 对无用户地址空间的内核任务返回 EINVAL。即 `kcns` 那套 patched 逻辑帮不上——它只管 ptrace 门，不管地址空间 |
| 切 enforcing 后再写 | 仍 `EINVAL(22)`，`enforce` 保持 1 | 同上，与 enforcing 无关 |
| `selinuxfs write("0")` | `EINVAL(22)`（前一轮已证，且 `enforce=1` 后仍为 1） | vendor 在函数体内硬拒 |
| 写 `reboot`/关 MAC 的能力位 | 未测（`kernel` 域无 `setexec`，见 Q15） | 借域路线已判死 |

⇒ **`/dev/mem`、`/proc/kcore`、`/proc/1/mem`、selinuxfs 四条全部关闭。**
剩下的只有"通过漏洞获得任意内核写"，没有配置层的捷径。

## 2b. 一个必须记下的方法论陷阱（我自己踩的）

上面的 `selinux_state` 地址是在 guest 里**先加载真策略、再读 `/proc/kallsyms`** 拿到的，
所以它是**完整的内核符号**。**真机上不存在这个条件**：加载设备自带策略后，内核会打印

```text
SELinux:  Class mctp_socket not defined in policy.
SELinux:  Permission bpf in class cap2_userns not defined in policy.
SELinux:  the above unknown classes and permissions will be denied
```

即策略把 100+ 内核类型标记为未定义（对**新内核算出的策略**是正常现象），
但更要紧的是：**`/proc/kallsyms` 的读取本身需要 `kernel:security { compute_av read_policy }`
一类授权，而真策略里对这些是 0 条授予**（报告 sesearch 结论）。
⇒ 真机上"读 kallsyms 拿基址"这条路**大概率直接被 MAC 挡**，
所以基址泄漏也只能靠漏洞（例如 53361 先取得内核读，再定位 `selinux_state`）。
这条把缺口从"一个"变成"两个"：**先读、再写**，或者一个原语同时给读写。

## 3. 唯一还在桌面的漏洞前置（已实测成立）

```text
CVE-2026-53361 前置：send(MSG_OOB) -> 1 errno=0 / recv(MSG_OOB) -> 1 errno=0
Image 内 unix_stream_recv_urg 存在；补丁指纹 ("Attempted MSG_OOB"/gc_in_progress) 各 0 次
uffd 可用：userfaultfd -> fd=3 errno=0（init 位置有 CAP_SYS_PTRACE，豁免 sysctl）
```

⇒ 链条形状是清楚的：`AF_UNIX GC UAF → 占位后拿到 skb 上的写 → 写 selinux_state`。
缺的是**占位与写原语的具体实现**：Q10 失败在 `skbuff_fclone_cache ≠ kmalloc-512`，
而 53361 的先例用 `kmalloc-N` 载体回收（本机 `CONFIG_UHID=y` 提供载体、
`INIT_ON_ALLOC_DEFAULT_ON` 未开 ⇒ 占位不被清零）。
这需要按该内核（5.15.149 + CFI + SCS + SLAB_HARDENED + PAC）逐个确定 slab 归属与 freelist 混淆，
不是同一轮里能"试"出来的东西 —— 我不会交一个没跑通的利用链冒充可行。


## 4. ⚠ 本节前面几条"放宽成功"的结论对真机无效（我自己纠正）

Q18/Q19 是在 guest 的 **`u:r:kernel:s0`** 下测的，于是拿到

```text
write /proc/sys/vm/unprivileged_userfaultfd -> 1 errno=0
write /proc/sys/kernel/kptr_restrict       -> 0 errno=0
```

看起来像"我拿到了内核基址泄漏开关和确定性竞争工具"。**这是实验台假象**：
设备策略里没有 `kernel` 这个类型（加载时内核打印
`SELinux: Class mctp_socket not defined in policy` 之类，且 `u:r:kernel:s0` 是
未初始化阶段的上下文）。对**未定义的类型没有任何 AVD**，SELinux 的判定是
"策略未声明 ⇒ 放行"，而不是"策略允许"。真机上：

* init 从一开始就是 `u:r:init:s0`（一个**被完整定义**的域）；
* shell-root 通道是 `u:r:shell:s0`；
* **两者都没有 kernel 域那种"未定义即放行"的运气**。

⇒ 因此这两条放宽**在真机上大概率拿不到**（`proc_dointfs`/`sysctl` 类需要
`allow init sysctl_type:file write`，CIL 里 init 对 proc 的 sysctl 授权我没查到）。
更关键的是：**`panic_oops` 这个文件在这台内核上根本不存在**（Q18 实测 `open errno=2`，
因为 `CONFIG_BOOTPARAM_PANIC_ON_OOPS` 未开 ⇒ `panic_on_oops=1` 是编译期钉死）。
你说的 `-1` 是 `CONFIG_PANIC_TIMEOUT=-1`：panic 之后**不会自动重启**，
所以要复位只能手动长按电源——**失败成本比我之前估的更高**（不是重启一次，是设备僵住等人工介入）。

## 5. 有效的判定必须只在真机上下文里做

后续所有实验必须限定在 `init` / `shell` 域（即 v6 实际落地的位置），
否则测的是 QEMU 的实验台而不是设备。见 `docs/kernel-write/DEVICE-FEASIBILITY.md`。
