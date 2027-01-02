# Q20：在设备真策略 + enforcing=1 下实测 GhostLock 所需原语（2027-01-01）

guest：`h/Image`（真固件抽出，启动日志版本串 `Linux version 5.15.149-android13-8-gc3acd08bd6a7`，
与设备 `uname -r` 完全相同）+ `-m 1024 virt -cpu max`（QEMU 10.0.13，沙箱内绕过 apt 手工解包运行）。
策略：设备自带 `sepolicy`（1588617 B，magic `8cff7cf9`）。原始日志 `Q20-ghostlock-primitives.log`。

## 1. 测试台可信度（先把"能不能算证据"钉死）

```text
[m20] mount(selinuxfs,/sys/fs/selinux,selinuxfs) -> OK errno=0
[m20] [开机] PID1 ctx=kernel        enforce=0
[m20] open(/sys/fs/selinux/load) fd=3 errno=0
[m20] security_load_policy(1588617) -> 1588617 errno=0     ← 与 Q14–Q19 完全一致
[m20] write(enforce,"1") -> 1 errno=0
[m20] [置1后] enforce=1 (n=1)
```

guest 内共 7 条真 AVC（`permissive=0`），证明 MAC 确实在拦，不是 capability：

```text
avc: denied { write } for pid=1 comm="init" name="/" dev="rootfs" tcontext=u:object_r:rootfs:s0 tclass=dir permissive=0
avc: denied { setcurrent } for pid=1 comm="init" scontext=u:r:kernel:s0 tcontext=u:r:kernel:s0 tclass=process permissive=0
avc: denied { execute_no_trans } for pid=61 path="/q20" scontext=u:r:kernel:s0 tcontext=u:object_r:rootfs:s0 tclass=file permissive=0
```

策略加载时内核还报告：`extended_socket_class=1`、`network_peer_controls=1`、`open_perms=1`，
以及 `Permission bpf in class capability2/cap2_userns not defined in policy`、
`Class mctp_socket not defined in policy` → 这些一律按"未定义即拒绝"处理。

## 2. GhostLock 的 SELinux 面（按源码逐项实测）

当前上下文是 `u:r:kernel:s0`（本 guest 里 PID1 没有 init 的 domain_trans，停在 kernel 域）：

| 上游源码位置 | 原语 | 实测 |
|---|---|---|
| `route/multicast_waiter_route.cpp:75` | `socket(AF_INET,SOCK_DGRAM)` | **EACCES(13)** — kernel 域无 `udp_socket` |
| 同上 :90 | `setsockopt(IPPROTO_IP,MCAST_BLOCK_SOURCE)` | 未达（socket 已被拒） |
| `route/tcp_zerocopy_route.cpp:145,168` | `socket(AF_INET,SOCK_STREAM)` | **EACCES(13)** — kernel 域无 `tcp_socket` |
| `route/select_stack_route.cpp:495` | `pselect(...)` | **OK(0)** — 无任何 MAC 检查 |
| `race/thread_ops.cpp:19` + `threads.cpp:30` | `futex(FUTEX_LOCK_PI)` | **OK(0)** |
| `threads.cpp:188` | `futex(FUTEX_CMP_REQUEUE_PI)` | **ENOSYS(38)** |
| `threads.cpp:54` | `futex(FUTEX_WAIT_REQUEUE_PI)` | **ENOSYS(38)** |
| — | `futex(FUTEX_WAKE)` / `op=1\|PRIVATE(129)` | **OK(0)** ⇒ PI 代码确实在内核里 |
| — | `futex(op=255)` 无效 | **ENOSYS(38)** ⇒ 我的测试能分辨"未实现" |
| `kernelsnitch` | `userfaultfd` | EPERM(1)，非 MAC |
| — | `socket(AF_UNIX,SOCK_STREAM)` | **OK**（fd=3） |
| — | `open("/proc/1/mem",O_RDWR)` | EINVAL(22) |
| 落域 | `write(attr/current, "u:r:shell\|init\|adbd\|dumpstate:s0")` | 全部 **EACCES**（`setcurrent` 被拒） |

> ⚠️ **本节已被 2027-01-01 真机运行推翻，仅作推导留档**：设备实际给出
> `[route] CMP_REQUEUE_PI ... errno=-35 (EAGAIN)`，说明 requeue-PI **未被内核 stub**；
> QEMU 里的 ENOSYS 是我裸启动环境（无 vendor ko、`CONFIG_ANDROID_VENDOR_HOOKS=y`）的假象。
> 详见 `docs/ghostlock/DEVICE-RUN-2027-01-01.md`。

## 3. 判定

**已证实（对你的问题的正面回答）**：GhostLock 的**竞态本体不依赖 SELinux 接口** ——
`futex` 没有对应 object class，`LOCK_PI` 在真策略 + enforcing=1 下直接成功；
也不需要 `bpf`/`tracefs`/`/sys/fs/selinux/load`/设备节点。这一点 99491 不如它。

**但发现了新的、比 99491 的 bpf 问题更硬的阻断**：本内核里两个 PI-requeue op 返回 `ENOSYS`，
而它们正是 CVE-2026-43499 的触发/受害者路径（`futex_wait_requeue_pi` → requeue 竞争）。
`CONFIG_FUTEX_PI=y`（`docs/qemu-results/NDL-W00-config.txt:246`）与 `Image` 内存在
`futex_wait_requeue_pi` 符号，都与之矛盾 ⇒ **成因我尚未定位**，我不给它编一个解释。

**必须修正我自己的静态结论**（这是本轮的第二个诚实项）：我手上的 5 个 `.cil` 里
`type_transition` **出现 0 次**，即这批 dump **不含域转换规则**。因此
"`shell` 有完整 `udp_socket`/`tcp_socket`（经 `netdomain`）所以 socket 层无阻断"
只是 allow 规则层的结论，**没有考虑 kernel→shell 的 `setcurrent`/exec 路径**，
本 guest 里恰恰实测 `setcurrent` 被拒。⇒ `BYPASS-STATIC-PROOF.md` 与
`GPU-KGSL-CHECK.md` 里凡依据 `type_transition` 的"借域"论断一律降级为待复核。

## 4. 还差什么

- 只有 `u:r:kernel:s0` 一格的数据。`shell` 域那一格需要**真机**（adb shell 直接跑
  `t20.c` 的等价二进制）或在 guest 里先获得一个 `shell` 上下文（我的 dump 无
  `type_transition`，无法在静态上确定合法路径）。
- `ENOSYS` 的内核侧成因（分派表 / 该 op 是否被裁）需反汇编 `sys_futex` 附近确认。
