# GhostLock PoC 卡片（本设备 5.15.149-android13-8-gc3acd08bd6a7）

产物：`docs/qemu-kit/harness/gl_poc.c`（PoC 骨架）、`ipoc.c`+`mkp.py`（无策略裸启动测试台）、
日志 `docs/qemu-results/GLP-POC-bareboot.log`。

## 已证实（正面）

**profile 的 offset 段被内核运行期直接验证，三项差值全为 0**：

```text
_text=0xffffffd51ee10000 selinux_state=0xffffffd522143370 ...
selinux_state - (_stext-TEXT_OFFSET) = 53752688  vs profile 53752688 ⇒ 差 0
init_task     - (_stext-TEXT_OFFSET) = 51678080  vs profile 51678080 ⇒ 差 0
init_cred     - (_stext-TEXT_OFFSET) = 51014744  vs profile 51014744 ⇒ 差 0
```

要点：`_stext` 不是链接期 `_text`，两者差 `TEXT_OFFSET = 0x10000`。
（我第一版拿 `sel - _stext` 直接和 profile 比，得到 `0x3333370`，误以为 profile 错——**这是错的**，
修正后三项一致。）

结构偏移自洽：`pi_blocked_on - pi_lock = 64`（`plist_node` 尺寸）、`cred - real_cred = 8`，与 5.15 一致。

> ⚠️ **本节已被 2027-01-01 真机运行推翻，仅作推导留档**：设备实际给出
> `[route] CMP_REQUEUE_PI ... errno=-35 (EAGAIN)`，说明 requeue-PI **未被内核 stub**；
> QEMU 里的 ENOSYS 是我裸启动环境（无 vendor ko、`CONFIG_ANDROID_VENDOR_HOOKS=y`）的假象。
> 详见 `docs/ghostlock/DEVICE-RUN-2027-01-01.md`。

## 已证实（阻断——PoC 死在这里）

本内核**在 syscall 层裁掉了 requeue-PI 支路**。裸启动（无 SELinux 策略、无 vendor ko）实测：

| op | shared | private |
|---|---|---|
| `FUTEX_LOCK_PI(1)` | **OK** | **OK** |
| `FUTEX_UNLOCK_PI(3)` | OK | OK |
| `FUTEX_WAKE(1)` | OK | OK |
| `FUTEX_REQUEUE_PI(17)` | **ENOSYS** | **ENOSYS** |
| `FUTEX_CMP_REQUEUE_PI(18)` | **ENOSYS** | **ENOSYS** |
| `FUTEX_WAIT_REQUEUE_PI(19)` | **ENOSYS** | **ENOSYS** |
| `op=255`（无效，对照组） | ENOSYS | ENOSYS |

4 种参数形态（含上游 `threads.cpp:188` 的 `(void*)1` 编码与 5 参形态）结果一致
⇒ 不是调用方问题。两个 op 值域与无效 op 同返回值，但 `1/3` 有效 ⇒
**不是 `CONFIG_FUTEX_PI` 被关**（那样 `LOCK_PI` 也会 ENOSYS），
而是 **17/18/19 被单独处理掉**（`futex_wait_requeue_pi` 函数体仍在 kallsyms 里）。

而 `17/18/19` 正是 CVE-2026-43499 竞态窗口的**唯一入口**
（owner 走 `wait_requeue_pi`，重队列方走 `cmp_requeue_pi` 竞争 `pi_state.owner_tid`）。
`select_stack` 路由也依赖同一组 op——它需要把 waiter 放进 PI 链，只是触发载体换成 `pselect`。

## S4：一旦拿到定向 8 字节写，翻转是 trivial 的（也已实测）

```text
open(/proc/1/mem,O_RDWR) -> fd=3 errno=0      （裸启动下可开）
pwrite(/proc/1/mem,1B,off 0) -> errno=5 (EIO) （非首 0 偏移另测）
open(/dev/mem)   -> ENOENT   [config: # CONFIG_DEVMEM is not set]
open(/proc/kcore) -> 失败      [config: # CONFIG_PROC_KCORE is not set]
```
写入口本身在本内核不存在（`/dev/mem`/`/proc/kcore` 都没编译），
`/proc/1/mem` 在真机受 `kernel:proc mem_offset` 与同域 ptrace 约束。

## 因此 PoC 的状态

- **不是**"SELinux 挡住了"：无策略裸启动同样 ENOSYS。
- **不是**"profile 错"：三项偏移运行时验证差 0。
- 是**内核不暴露触发原语**。要推进只有三条路，都需要本会话拿不到的东西：
  1. 反汇编 `do_futex` 的 op 分派，确认是 HONOR 私有补丁还是 GKI 上游改动
     （需 `do_futex` 的镜像内偏移；Image 的 ELF 头已被 objcopy 剥掉，`.symtab` 数据留下但
     基址未在合理范围内定位到，静态还原成本高）；
  2. 真机跑一次 `gl_poc`（排除"我从 boot.img 抽的 Image 与设备实际运行的内核不一致"——
     `uname -r` 与 `Linux version` 串、`#1 SMP PREEMPT Thu Dec 19 04:26:41 UTC 2024` 都吻合）；
  3. 向 LSPrivilege 作者核实该 profile 的 `recommend_shizuku / route` 是否本就被标为
     `unverified candidate`（它自己这么标了，与本发现一致）。

## 我不会做的事

不给"假装跑通"的 PoC：不加 `#ifdef` 绕过 ENOSYS、不把 `LOCK_PI` 的成功当成竞态成功、
不把 profile 正确当成利用成功。
