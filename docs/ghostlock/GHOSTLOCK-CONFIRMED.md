# GhostLock 在本内核已被我"自己"确认存在（附撤回项）

内核：`5.15.149-android13-8-gc3acd08bd6a7`，镜像 `h/Image`（sha `1ac5de3eb5de…`），
guest `nokaslr` + 裸启动（无 SELinux 策略、无任何 vendor ko）。

## 0. 先撤回我自己的两个错

| 我之前的断言 | 实情 |
|---|---|
| “本内核在 syscall 层裁掉了 requeue-PI（17/18/19 全 `ENOSYS`）” | **错**。`linux/futex.h` 里是 `LOCK_PI=6 / UNLOCK_PI=7 / WAIT_REQUEUE_PI=11 / CMP_REQUEUE_PI=12`。我把常量记成 1/3/17/18/19，而 `do_futex` 开头就是 `and …,#0xfffffe7f ; cmp w25,#0xd ; b.hi → mov x0,#-38`，越界 op 必然 `ENOSYS`。**换成正确编号后，同一 guest 同一内核：`CMP_REQUEUE_PI -> 1 (成功)`，`T2` 醒来后真的持有了 B。** |
| “BTF 不在 Image 里” | **错**。`__start_BTF=0xffffffc00a41fc64`，carve 出 `24+3508524+2472397 = 5,980,945 B`，与 guest `/sys/kernel/btf/vmlinux` 报出的 size **逐字节相等**。我当时用错了 magic 字节序，且按 upstream 的 kind 编号去解（这份 BTF 是 `STRUCT=4/UNION=5/ENUM=6/FWD=7/TYPEDEF=8`）。 |

教训（已写进 `docs/ghostlock/OFFSETS-5.15.149.md`）：断言“内核不支持”之前，必须先把常量
用 `_Static_assert`/头文件钉死 —— 我在 `policy_replay.c` 里对 `IPV6_ADDRFORM` 做过，
却没在 futex 上做。

## 1. 漏洞指纹：`remove_waiter` 用了 `current` 而不是 waiter 的 task

镜像内 `remove_waiter`（`0xffffffc0097c7ae8` → 文件偏移 `0x17c7ae8`）反汇编：

```text
+0x24  ldr  x24, [x0, #32]      ; x24 = waiters->next  节点
+0x30  ldr  x8,  [x24, #56]     ; 用到了 task 字段（rt_mutex_waiter.task = 0x30 ✓）
+0x40  mrs  x20, sp_el0         ; ★ x20 = current
+0x50  add  x22, x20, #0x838    ; ★ x22 = &current->pi_lock（task_struct.pi_lock = 0x838 ✓）
+0x4c  ldar w9, [x25]           ; 此后才对 x22 加锁
```

`0x30 / 0x38 / 0x838` 全部由**本机 BTF** 独立给出，不是抄上游的 `0x8ec`。⇒ 与
issue #444 报告的未修补形态同构，且偏移解释自洽 ⇒ **CVE-2026-43499 在本内核存在**。

## 2. 复现出设备那条日志（`errno=35`）

`docs/qemu-kit/harness/gobs.c` 用三个 futex/最小线程搭出死锁环：

```text
[A] LOCK_PI(Xf) -> 0  (Xf 归 A, tid=72)
[C] LOCK_PI(Bf) -> 0  (Bf 归 C, tid=73)
[C] 阻塞到 A 持有的 Xf：LOCK_PI(Xf) ...      ← 于是形成 A→Bf←C→Xf←A 的环
[main] CMP_REQUEUE_PI(Af→Bf) -> -1 errno=35 (Resource deadlock avoided)
```

与你真机 `[route] CMP_REQUEUE_PI ... errno=-35` **同值同因**
（按 #444：`EDEADLK` 表示 `rt_mutex_start_proxy_lock → task_blocks_on_rt_mutex`
已经把 A 的 waiter 挂上树，是 ghost 的**生成标志**，不是失败）。

## 3. 拿到了“带悬挂节点返回”的形态

`WAIT_REQUEUE_PI` 带绝对超时（250ms）后：

```text
[A] WAIT_REQUEUE_PI 返回 -1 errno=110 (ETIMEDOUT)   ← A 离开 futex
[main] CMP_REQUEUE_PI -> 0 (Success)
```

注意 5.15 的 rtmutex 等待是**不可中断**的，所以 `tgkill` 唤不醒 A
（`early tgkill(A,10) -> 0` 但 A 不动）；只有 **A 自己的 abs_time** 能让它在
节点仍挂在树上时返回 —— 这正是需要“提前发信号”的上游手法在本内核的具体变体。

## 4. 观察头寸已建立（不用盲跑）

`CONFIG_KPROBE_EVENTS=y` + guest root ⇒ 我挂上了事件并看到真实内核事件：

```text
g_rem: (remove_waiter+0x0/0x420)  t=0xffffff803db92010 w=0xffffffc00b84bb20
g_adj: (rt_mutex_adjust_prio_chain+0x0/0xd54) task=0xffffff8024c6b540 pb=0xffffffc00b853b10
g_tb : (task_blocks_on_rt_mutex+0x0/0x624) task=0xffffff8004660990 pb=0xffffff800465fe00
```

⇒ 能直接读出 `waiter` 与 `task->pi_blocked_on` 的**真实内核地址**，
于是“假 walker 该落在哪”是可测量的，而不是靠静态推 frame 或盲扫。
（顺带：事件在组 `kprobes` 下，不是 `probes`；`+0x878(%x0)` 这种十六进制 fetcharg 会被拒，
要用十进制 `+2168(%x0)`。）

## 5. 一处对上游“D 传输”的否证

#444 提议的 `rt_sigreturn` 传输依赖一次 `copy_from_user(…, 0x200)` 落到可预测的内核栈槽。
本机不是这样：

```text
restore_sigframe 反汇编里只有 mov w2,#8 + get_user 式的逐字段读；
g_cp(__arch_copy_from_user, filter n==512) 在整个 sigreturn 过程中一条都没命中
（只见 n=0x29 / n=0x9）。
```

⇒ **`android13-5.15.149` 上没有那次大块回填**，所以 #444 的 `waiter_off=0xb0` 传输
不适用于本内核；这也和 LSPrivilege 自己走 `pselect`/`multicast` 栈拷贝一致。
GhostLock 在本内核可用的落点必须是 `pselect`（其 fd_set 拷贝，实测 `pselect` 本身可用）。

## 6. UAR 的另一条路为什么在 guest 里没走出去

`docs/qemu-results/EXP-UAR-143204-guest.log`：他们的二进制接受了我为本机算出的 profile
（`release` 校验通过），进到 Stage A，然后 `leak aux pair: Network is unavailable`
（我随后补上了 `lo` 拉起），并且内核侧线程进入 D 状态：

```text
task:slub-alloc state:D  /  task:slub-free state:D   ← kslubtrackd+0xac/0x120
```

Image 里确实有 `kslubtrackd`（1 处）——HONOR 的 SLUB 跟踪线程。
这条**不否定** 143204 适用于本内核（触发面已被作者探针确认为“未修”，
`docs/qemu-results/UAR-TRANSITION-PROBE-NDL-W00.log` 全是 `rc=0`），
但说明 UAR 的堆整形在本内核上还要额外绕开 vendor 的 slub 记录器。

## 7. 现状与下一步（按优先级）

已确认：漏洞在（§1）、原语通（§0/§2）、悬挂可造（§3、§4）、落点可测（§4）。
要做真触发：

1. 用 `pselect` 的 fd_set 拷贝作为回填（§5 的结论），
   以 `g_rem` 打印出的 `w=` 为基准算偏移，把假 `rt_mutex_waiter` 摆进去；
2. 驱动 `rb_erase`（compact 编码 `pc=page/2+0x0, right=0, left=target`），
   靶先设成 `kptr_restrict`（`0xffffffc00ac85f6c`，值可读回）做非破坏性验证；
3. 成功后再换 `selinux_state.enforcing`。


## 8. 追加：几何实测（决定"能不能覆盖"），以及我仍然没证明的部分

三次 run 的归因（`<RAW>` 保留了 `comm-PID`，否则无法归到具体线程）：

| run | 事实 |
|---|---|
| `gobs3.log` | `g_rem: (remove_waiter) t=0xffffff803db92010 w=0xffffffc00b84bb20`；`g_adj: pb=0xffffffc00b853b10` |
| `gobs7.log` | 主线程 `CMP_REQUEUE_PI -> -1 EDEADLK`（与设备同值），A 之后 `ETIMEDOUT` 返回 |
| `gobs8.log` | A 的超时写法被内核拒（`EINVAL`）⇒ 该 run 无效，见下 |

**地址是确定性的**：`w=0xffffffc00b84bb20` 在两次独立 run 里完全相同（`nokaslr` + 线程栈固定），
所以这是一个稳定的靶。

A 线程（tid 72）返回后，各类系统调用把用户数据拷进它内核栈的落点，全部落在
`0xffffffc00b84bc00 ~ 0xffffffc00b84bdc8`，长度最大只看到 `n=0x9f`：

```text
d=0xffffffc00b84bc00 n=0x8 / 0x10      ← pselect / socket 选项类
d=0xffffffc00b84bd98 n=0x10
（同一栈里最深的落点是 0xbc00）
```

而陈旧的 waiter 在 `0xbb20` —— 比这些落点更低（更深）`0xe0 = 224 B`。
⇒ **到目前为止，我观察到的任何"浅层回填"都覆盖不到它**（`d > w`，而窗口只往高走）。

⚠️ 但我必须诚实：**这两件事我还没证明**，所以不能说 GhostLock 已判死：

1. **ghost 是否真的产生**。`gobs7` 的 `EDEADLK` 可能来自 `task_blocks_on_rt_mutex`
   顶部的 `if (tbs->pi_blocked_on) return -EDEADLK`，也可能来自
   `lookup_pi_state` 的"自持锁"分支，而那一轮 **`g_tb` 一次都没触发**
   ⇒ 没有证据表明 A 的 waiter 曾被挂上树。要确认必须由 `g_tb` 打出
   `wt=` 指向 A 的栈，且 `CMP_REQUEUE_PI` 返回 `≥1`。
2. **有没有更深的拷贝路径可用**。上游用的是 `setsockopt` 链路（`ip_setsockopt` 帧深，
   实测可达深度比 futex 链更深），我这一轮 `setsockopt(IP_OPTIONS/PKTOPTIONS)` 因为
   前面 `WAIT_REQUEUE_PI` 返回 `EINVAL` 导致流程没走完 —— 那条 `EINVAL` 值得注意：
   本内核的 arm64 `do_futex` 在 `w1` 第 8 位（`FUTEX_CLOCK_REALTIME`）上有
   `tbnz w1,#8` 的独立分支，而我传的是 `CLOCK_MONOTONIC` 绝对时间。

要闭环只需一轮：A 用 `FUTEX_WAIT_REQUEUE_PI | FUTEX_PRIVATE` **不带超时**挂住，
main 先等到确实挂上（`g_tb wt=` 出现且 `CMP_REQUEUE_PI >= 1`），再让 A 被信号中断返回，
然后单独测 `setsockopt` 链的最深落点。若那次落点仍然 `> w`，则**在本内核上
GhostLock 的回填不可行**，我就把结论写成判死并转 143204。
