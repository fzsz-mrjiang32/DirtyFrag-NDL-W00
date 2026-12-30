# 内核写链：已确定的靶点 + 已排除的三条捷径（2026-12-30，QEMU 实测）

## 1. 靶点地址已确定并交叉验证

```text
[ks] 行数=192064 地址为0的行=0                 ← nokaslr 启动，未被 kptr_restrict 遮蔽
[ks] _text=0xffffffc008000000
[ks] get_selinux_enforcing_from_kernel=0xffffffc008957508
[ks] selinux_state=0xffffffc00b343370          ← ★ 与报告 Q5 给的地址逐位相同
[ks] selinux_state 的 Image 文件偏移 = 0x334370? → 0x3343370（.bss 不落盘，符合预期）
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
