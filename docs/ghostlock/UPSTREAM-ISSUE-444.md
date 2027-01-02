# LSPrivilege issue #444 —— 与我们真机现象逐字对应的上游报告

来源 <https://github.com/LSPosed/LSPrivilege/issues/444>（作者 UmiSlat，2026-10-15 开，
2026-12-29 追评给出可用触发）。目标内核 `5.15.137-android14-11-maybe-dirty`，
**`CONFIG_LTO_CLANG_FULL=y CONFIG_CFI_CLANG=y`** —— 与我们同为 full-LTO GKI 5.15 家族。

## 我们的真机日志与它的硬件日志**完全同形**

我们（用户提供，2027-01-01）：
```text
[route] CMP_REQUEUE_PI ... errno=-35
waiting route_done
→ kernel panic
```
它 §6.1 "确认于真机"：
```text
[route] waiter parked; owner started
[route] CMP_REQUEUE_PI ret=-1 errno=35; waiting route_done
rt delivery: off=176 size=512 ...
multicast route status=0 clean=1/1 step=0 errno=0
[route] route_done status=0 clean=1/1 step=0 errno=0 calls=1 success=1
[-] Write 1 failed
```
> "Repeated cold runs give either this clean no-write outcome **or a kernel panic**,
> never a landed write. With `consumer max_calls/burst_calls = 32` the panic becomes
> the common outcome."

⇒ **我们的 panic 是上游已知的、修复前的正常表现**，不是我们独有的偏移错。

## errno=35 的真实含义（我第一版读错了两次）

1. Linux 里 `EAGAIN=11`，`35` 是 **`EDEADLK`**。
2. 更重要：`-EDEADLK` **不是失败信号**。issue 的追评更正了自己最初的判断：

> "`errno=35` is **EDEADLK**. The requeue does run: `rt_mutex_start_proxy_lock` →
> `task_blocks_on_rt_mutex` enqueues A's waiter → `remove_waiter(current=C)` leaves
> `A->pi_blocked_on` pointing at A's stack waiter. **The ghost is created.**"

⇒ **GhostLock 的构造阶段在我们设备上是成功的**；缺的是后面的写落地。

## 已经验证可落地的那套触发（追评，2026-12-29）

传输用 **`rt_sigreturn`**（不是 multicast）：

- 几何：`waiter_off = 0xb0 (176)`，`buffer_size = 0x200 (512)`，`task_offset=48`，`lock_offset=56`
- 内核 `ucontext`/`sigcontext` 偏移（该镜像，BTF）：`uc_mcontext=0xB0`、`sigcontext.pc=0x1B8`、
  `__reserved=0x1D0`、**FPSIMD 载荷起点 `0x1E0`**；假 waiter 放 `uctx + 0x1E0 + 0xB0`
- 陷阱 1：**glibc 的 `ucontext_t` ≠ 内核 `struct ucontext`** —— 内核在 `uc_sigmask` 与
  `uc_mcontext` 之间插了 120 字节 pad（内核 `uc_mcontext` 在 `0xA8`、glibc 在 `0x30`），
  按 glibc 偏移写会**低 0x78 字节**，症状是 `waiter->lock` 读回 0、
  崩在 `rt_mutex_adjust_prio_chain+0x178`
- 陷阱 2：handler 里**不能清 `__reserved[0..8]` 的 FPSIMD 记录头**，否则
  `restore_sigframe()` 失败 → SIGSEGV

**关键的两条新状态条件**（他们靠这两条把 `rb_erase` 的写跑出来）：

1. **提前发信号**：在 `FUTEX_WAIT_REQUEUE_PI` **之前**装 handler；
   `CMP_REQUEUE_PI` 一返回 `-EDEADLK` 就立刻 `tgkill(A)`，**不要等 futex 超时**。
2. **绕开 MIN-chainwalk 早退**：早退条件是
   `rt_mutex_waiter_equal(waiter, task_to_waiter(task))` 且 task prio 被夹到 120 ——
   即假 waiter 的 `prio == min(task->prio, 120)` 会**立即退出**（他们的注入值 140 ≠ 120 才能过）。
   写只发生在 **FULL chainwalk**（`task_blocks_on_rt_mutex`），而
   `sched_setattr → rt_mutex_adjust_pi` 走的是 **MIN chainwalk** —— 这是他们 §6 失败的根因。

结果：**"the same write lands on real hardware (`enforce=0`)"** —— 上游已在真机把
`selinux_state.enforcing` 从 1 写成 0。

## 对我们 profile 的直接影响

| 我们提取器给的 | issue 对同族内核的结论 |
|---|---|
| `route = multicast_waiter`，`waiter_off = 104` | full-LTO GKI 5.15 上 multicast **几何不可能**（`waiter_off=392 > buffer_size=264`），应改用 **`rt_sigreturn`, `waiter_off=176`** |
| `compact_waiter = 1` | 上游该分支注释写明是 **6.1** 载荷几何（`src/61/fops.c`） |
| 提取器 `pi_lock = 2104` | 该镜像 `pi_lock = 2284 (0x8ec)`（不同 KMI，需各自实测） |

⚠️ **一个我要如实标注的未决矛盾**：我对 `Image` 做字节级扫描，
`add x*,x*,#2104` 命中 **711 处**（其中 198 处前方 40 条内有 `mrs …, SP_EL0`），
而 issue 那个内核的 `#2284` 只有 **21 处** —— 说明 2104 在本内核是**常见立即数**，
我的扫描**无法据此指认 `remove_waiter`**。所以我**不能**宣称已从镜像确认该函数位置；
需要真机 `/proc/kallsyms` 才能定（见"需要你提供"）。

另外 issue 的 Finding A/B 是**两个真 bug**，与我们风险直接相关：

- **A**：`ghostlock-extract` 的 embedded-kallsyms 恢复**整体偏移错位**（例：`init_task` 差
  `0xab6e80`），并且会因此打印假的 **"kernel already fixed"** 并 exit 6。
  ⇒ 我之前那次"几何判死"的否定结论，以及这次的正向结论，都必须用**真 kallsyms** 复核。
- **B**：`execution.consumer.max_calls/burst_calls` **在 native 侧没有默认值**，
  手写 profile 漏掉 → consumer 静默不跑（`calls=0`）→ 所有路由"干净失败"。
  ⇒ **我们的 conf 里没有 `execution{}` 段**（我核对了 `docs/ghostlock/lsprivilege-profile-*.conf`），
  这正好对应"没有任何写发生却报告 clean"的假象。这极可能是你我踩的同一个坑。

## 需要你提供（能一次解开上面所有未决项）

你用 DirtyFrag 已经有 uid=0，所以这些都能直接取（**只读命令**）：

```sh
# 1) 真符号表（解开 A 的偏移错位与 remove_waiter 定位）
adb shell su 0 cat /proc/kallsyms > kallsyms.txt      # 若被 kptr_restrict 遮蔽见 §3
# 2) KMI 与结构常数
adb shell 'uname -r; cat /proc/config.gz | gzip -dc | grep -E "LTO|CFI|MODVERSIONS|USER_NS|PID_NS|FUTEX|KPROBES|DEBUG_INFO_BTF"'
# 3) kptr_restrict 与 paranoid 现值（你说 paranoid=-1，请一并确认前者）
adb shell 'cat /proc/sys/kernel/kptr_restrict /proc/sys/kernel/perf_event_paranoid /proc/sys/kernel/panic /proc/sys/kernel/panic_on_oops'
# 4) 是否已加载厂商 futex 钩子（解释我 QEMU 的 ENOSYS 假象）
adb shell 'grep -c . /proc/kallsyms; grep -E "android_vh_do_futex|vh_futex" /proc/kallsyms | head'
```

拿到 1 与 4，我就能：把 `remove_waiter` 定到真实地址、核对 `pi_lock`、
按 issue 的方法算出**本内核**的 `waiter_off`，并给出带 `execution{}` 段与
`rt_sigreturn` 传输的完整 profile。

## 与本设备 sepolicy 的交叉结论（本轮实测，`tools/cil_query.py` 展开 `typeattributeset`）

这些数字解释了"为什么我们走到今天这步"，也框定了接下来能走的路：

| 事实 | 测量值 | 后果 |
|---|---|---|
| `shell` 的 `capability` / `capability2` | **完全为空（0 条规则）** | 公开 DirtyFrag/xfrm PoC **无法在 `shell` 直接跑**：`NETLINK_XFRM` 要 `CAP_NET_ADMIN` |
| `shell` → `netlink_xfrm_socket` | 缺 `create/bind/connect/read/write/nlmsg_read/nlmsg_write` | 同上；这与你当年必须改走 **Android `IpSecManager`**（由 `netd` 装 SA）完全吻合（`docs/kernel-images-analysis.md:97`） |
| 同时具备 `xfrm:create` + `cap2:net_admin` 的域 | `dumpstate`,`netd`,`netutils_wrapper`,`network_stack`,`system_server`,`vendor_netmgrd` | 页缓存写若要"就地重放"，落点只能是这些域；但借域需要 `entrypoint`，见下行 |
| `kernel:security { setenforce, load_policy, setstat }` | **0 条** | 借域去写 `/sys/fs/selinux/enforce` 或重载策略：**策略层死路**（与 `LOADPOLICY.md` 一致） |
| `dumpstate` → `capability` | `net_admin, net_raw, sys_ptrace, dac_override, dac_read_search, fowner, fsetid, kill, chown, setuid/setgid/setpcap, sys_resource` | 若能落到 `dumpstate`，`xfrm` 只差 `nlmsg_write` 一项 |
| `bpf` / `bpffs` 授权 | **0 个域** | 上游 143204 的 bpf 喷法变体出局（PR #8 关闭依据，与本结论同向） |
| `shell` → `debugfs_tracing:file` | `open/read/write/append/ioctl/map/watch` | tracefs 侧有可观测面（perf `-1` 之外另一条读头寸） |
| `shell` → `kernel` | 无任何授权（`0` 域命中 `kernel:security setenforce` 等） | 拿不到 `setsecurity` 类能力 |
| `shell` → `debugfs_kprobes` / `debugfs_kcov` / `proc_mem` | **0 个域** | kcov 反射读、`/proc/self/mem` 直读内核这类"零竞态观察"在本策略不可用 |

⇒ 直接推论：**我们的观察头寸只能来自"页缓存写之后"或"tracefs/perf"**，
不能来自 kcov / kprobe 节点 / bpf。这也说明 #444 的传输选择
（`rt_sigreturn`，纯用户态信号路径）对本设备格外有价值——它不需要任何被禁的能力。

## 与 `select_stack` 的关系（#444 表格里的 panic 行）

#444 的路由结果表：`select_stack` 在 `waiter_shift = 0/1/2/5` 时 **kernel panic**，
`3/4/6` 时"无写"。我们的提取器**没有**输出 `pselect` 路由（`fallback.to = "none"`），
而 `waiter_off=104` 这个值落在他们"不可能"的那类里。

需要本机数据才能定：真 `pselect(n>0, ...)` 的 nfds 位图拷贝深度是否也能给出
`0xb0` 量级的偏移 —— 这是我在 guest 里能做但**当前缺交叉工具链**（沙箱反复清 `/usr`）的一项。
