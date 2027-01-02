# 真机运行记录与自我更正（2027-01-01）

## 1. 真机结果（用户提供，一手）

| 项 | 结果 |
|---|---|
| LSPrivilege（GhostLock/CVE-2026-43499）**真机运行** | **kernel panic** |
| 失败点 | 日志停在 `[route] CMP_REQUEUE_PI ... errno=-35`，即 `waiting route_done` |
| `perf_event_paranoid` | **-1**，且确认可读 |

`-35` = **`EDEADLK`**（Linux 里 `EAGAIN` 是 11，`EDEADLK` 才是 35 —— 我初稿写成 EAGAIN，是错的，已在下文明确更正）。
并且按 LSPrivilege issue #444 的 2026-12-29 追评，`CMP_REQUEUE_PI` 返回 `-EDEADLK` **不是失败，而是该原语的正常成功标志**：
`rt_mutex_start_proxy_lock()` → `task_blocks_on_rt_mutex()` 把 waiter 挂上，随后 requeue 内部那次
`remove_waiter()`（此时 `current` 是 C 而非 A）把链拆掉，于是 **A->pi_blocked_on 指向 A 栈上的陈旧 waiter —— 即 ghost 已生成**。

对应源码（本地 sparse checkout `userspace/core/race/threads.cpp:187-192`）：

```c
long rq = futex_op(&wait_futex, FUTEX_CMP_REQUEUE_PI, 1,
                   reinterpret_cast<void *>(1), &target_futex, 0);
pr_info("[route] CMP_REQUEUE_PI ret=%ld errno=%d; waiting route_done\n", rq, errno);
```

⇒ **那一行打印的 errno 就是 `FUTEX_CMP_REQUEUE_PI` 自身的返回errno**。
**含义完全相反于我初稿的判断**：这说明调用确实进到了内核 PI-requeue 逻辑并走到了"目标 PI 锁已属于他人"的分支 ⇒ **竞态的构造阶段是成功的**。
`panic` 则发生在后续 `route_done` 等待/清理阶段（PI 链未解除即继续操作）。

## 2. 必须撤回的我方结论

> ❌ 撤回：`docs/qemu-results/Q20-RESULT.md`、`docs/ghostlock/POC-CARD.md` 与提交 `7e03191` 里
> "本内核在 syscall 层裁掉了 requeue-PI（17/18/19 全部 ENOSYS）"。

**真机证据直接否证**：真机上 `CMP_REQUEUE_PI` 返回 `-EDEADLK(35)` 而非 `-ENOSYS(38)` ⇒
17/18/19 在这些内核上**并未被裁**。我 QEMU 里测到的 ENOSYS 另有原因（见下），据此得出的
"内核不支持"结论作废。

**真正错因（2027-01-02 查明，此前两条解释都错了）**：我在自测代码里把 futex op 号写错了 ——
用了 `LOCK_PI=1 / UNLOCK_PI=3 / REQUEUE_PI=17/18/19`，而 `linux/futex.h` 实际是
`LOCK_PI=6 / UNLOCK_PI=7 / WAIT_REQUEUE_PI=11 / CMP_REQUEUE_PI=12`。
`do_futex` 开头就是 `and w25,w1,#0xfffffe7f ; cmp w25,#0xd ; b.hi → mov x0,#-38`，
所以 18/19 是**越界 op，必然 ENOSYS**。改成正确编号后，在**同一 guest、同一内核**：

```text
[main] CMP_REQUEUE_PI(...) -> 1                       ← requeue 成功
[T2]   WAIT_REQUEUE_PI     -> 0；醒来后 B=0x8000003d  ★ 取得了目标锁
对照   futex(op=255)       -> ENOSYS
```

⇒ **本内核的 PI-requeue 状态机完全可用**，与我上一版"vendor hook 拦的"猜测无关。
教训：断言"内核不支持"之前，必须先用 `_Static_assert` 之类把常量钉死
（这一点我在 `policy_replay.c` 里对 `IPV6_ADDRFORM` 已经做过，却没在 futex 上做）。
`CONFIG_ANDROID_VENDOR_HOOKS=y`（config:6044）——`android_vh_do_futex` 这类钩子在无策略、
无 ko 的精简环境里行为与真机不同**。我把"沙箱里测到的 ENOSYS"当成了设备的内核属性，
这是环境假象。真机给出 EAGAIN 而非 ENOSYS，直接证伪。

同理，我之前说"与 SELinux 和 vendor hook 均无关（guest 未加载任何 ko）"——那句推理本身
（无 ko ⇒ 无钩子）逻辑没错，但结论不该外推到设备。

**仍然成立的部分**（独立于上述错误）：

- profile 的 `selinux_enforcing / init_task / init_cred` 三个偏移与 guest 运行期
  `(_stext - TEXT_OFFSET)` 差值均为 **0** —— 已由运行时 kallsyms 独立证实。
- `task_struct` 偏移自洽（`pi_blocked_on-pi_lock=64`、`cred-real_cred=8`）。
- SELinux 侧：`shell` 对 `tcp_socket`/`unix_stream_socket` 权限齐全（不受此错误影响）。

## 3. panic 的直接嫌疑：载荷几何是 6.1 的

提取器对本固件给出 **`compact_waiter = 1`**，而 `route/select_stack_route.cpp:341` 写着：

```c
if (compact) {
    /* 6.1 compact write route (Root-My-Pixel-Payloads src/61/fops.c): tree/pi parents carry
     * the write value, children the write target; waiter->task is the payload fake_task ... */
```

设备却是 **5.15.149-android13-8**。若 `compact_waiter`/`waiter_off=104` 这套是按 6.1
布局推导出来的，把它用在 5.15.149 上，就会出现：`CMP_REQUEUE_PI` 找不到预期 waiter（EAGAIN），
而 PI walk 又按错误偏移解引用 → **panic**。上游自己也把这份 profile 标为
`an unverified candidate`，与本次现象一致。

下一步要分清的两种可能（我需要真机日志才能判）：

- (a) 竞态本身没赢（纯 timing）→ 需要调整 `race_setup_settle_us` / 延迟阶梯；
- (b) 结构偏移错（`plist`/`futex_q`/`pi_state` 一族在 5.15.149 上与 6.1 不同）→ 必须重算 profile，
  继续硬跑只会反复 panic。

区分方法：看 `route_done status=... clean=?/? step=? errno=? calls=? success=?` 一行
（`threads.cpp:215`）是否打出来。打出 `calls=0` ⇒ 消费者线程从没执行 ⇒ 偏向 (b)；
打出 `calls>0, success=0` ⇒ 竞态在跑但没赢 ⇒ (a)。
