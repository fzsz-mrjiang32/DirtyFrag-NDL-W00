# Q15 实测：借域载荷的可行性边界（2026-12-30，真固件内核 + 真设备策略，QEMU/TCG）

跑法：`boot.img` 抽出的 `Image`（sha `1ac5de3eb5de80b7…`）+ `vendor_boot` 抽出的
`sepolicy`（`1588617 B`，sha `004850a8328a0d8f…`），guest 内 PID 1 加载策略。
探针：`docs/qemu-kit/harness/q15_load_borrow.c`（本轮实测版本）。

## 1. 逐字结果

```text
[p] loaded, enforce=0
  label /as_init    set=0 errno=111 get=24[u:object_r:init_exec:s0]
  label /fake_adbd  set=0 errno=111 get=24[u:object_r:adbd_exec:s0]
  label /fake_dump  set=0 errno=111 get=29[u:object_r:dumpstate_exec:s0]
[stage1] 文件创建/打标完成 created=3
  write enforce=1 -> 1 errno=0
[stage2] enforce=1
  [hop] exec /as_init -> 0
  setexeccon(u:r:init:s0     )->-1 errno=13 Permission denied
  setexeccon(u:r:adbd:s0     )->-1 errno=13 Permission denied
  setexeccon(u:r:dumpstate:s0)->-1 errno=13 Permission denied
  setexeccon(u:r:shell:s0    )->-1 errno=13 Permission denied
  setexeccon(u:r:installd:s0 )->-1 errno=13 Permission denied
[T3] warm=113 pwrite=-1 errno=0 after=113 → 行为一致
```

## 2. 四条确定结论

**a) ramfs **支持** `security.selinux` xattr —— 我此前的怀疑是错的。**
`setxattr` 返回 0、`getxattr` 回读到完整标签，在真 Honor 内核上成立。
所以 Q6 的"`setxattr … ret=0`"是可信的。我上一轮因为
`# CONFIG_TMPFS_XATTR is not set` 就怀疑 Q6 打标不成立 —— **推断方向错了**
（ramfs ≠ tmpfs 的 xattr 路径，我不该用 tmpfs 的 config 去否 ramfs 的实测）。
（`errno=111` 只是紧随其后另一处调用的残留值，`set=0`/`get=24` 才是判据。）

**b) 打标只在 permissive 阶段可行；enforce=1 后 `kernel` 域连创建文件都是 EACCES。**
Q14 实测：`[T1a] create /probe_newfile -> FAIL errno=13`。
⇒ 任何这类实验必须**先建资源、后置 enforcing**（报告 Q2 正是这个顺序）。

**c) `kernel` 域没有任何 `setexec`。** 五种目标（含 `init` 自己）全部 `-13 EACCES`。
与 Q11 一致，且这次是在**加载真策略 + enforce=1** 下复现的。

**d) `[hop] exec /as_init -> 0` 并不是"落进了 init 域"。**
`/as_init` 的标签是我用 xattr 手工打上的 `init_exec`，但
**策略里没有 `typetransition kernel init_exec process init`**（CIL 只有 162 条
`init → 其它域`，没有 `kernel → init`）。没有 trans 规则时 exec **不切域**，
子进程仍在 `kernel` 域跑起来 → 返回 0。也就是说它没有跳到任何新域，
只是原地执行，所以我后面所有的 `setexeccon` 仍然来自 `kernel` 域（=EACCES）。

## 3. 我的探针有一处设计缺陷（不隐藏）

**T3 没有测到"改内容是否被 execve 看见"**，理由写在同一行日志里：
`after=113` = `100 + EACCES`，说明 `/pc_test` 第一次 exec 就失败（`kernel` 域对
`adbd_exec` 没有 `entrypoint`），**页从头到尾没被加载过**，所以"两次结果一致"这个观测
无法区分"复用页缓存"与"根本没执行"。
⇒ **T3 作废，未获得答案。** 我不会把它当成"execve 复用页缓存"的证据。
正确做法：先成功 exec 到目标域（需要真的在 init 域里），或在 warm 之后
`echo 3 > /proc/sys/vm/drop_caches` 制造对照。本轮没做。

## 4. 因此载荷结论：不交付"QEMU 验证过的借域载荷"，因为前提不成立

把 §2/§3 与前面的策略事实合起来：

| 事实 | 来源 |
|---|---|
| 真机上我的代码**确实运行在 init 域**（v6 的 `setexeccon("u:r:shell:s0")` 成功落地为 shell） | 真机既有行为 |
| `init` 有 `process setexec`，且有到 `adbd/dumpstate/installd/netd/mediaserver/…` 共 **16 个联网域**的 `typetransition`（netdomain ∩ init 可转跳） | CIL `tools/cil_query.py`，我查的 |
| 但 execve 检查 `<新域> <文件标签>:file entrypoint`，而**我能写/打标签的位置**（rootfs 不在真机场景内、`/data/local/tmp`=`shell_data_file`、`/vendor`=`vendor_file`）**没有任何一个 `*_exec` 域具备 `entrypoint`** | CIL：`adbd_exec entrypoint←adbd`、`dumpstate_exec entrypoint←dumpstate` |
| `shell_data_file` 的 `execute` 权限**只授予 `shell` 自己**（其他域即使可写也不能执行） | CIL 逐标签查询 |
| `module_load` 只给 `vendor_modprobe`/`vendor_init`，且 `MODULE_SIG_FORCE=y` ⇒ 借域也拿不到加载 .ko 的通路 | CIL + config |

⇒ **借域能进那些域，但只能运行 vendor 自己的程序**；要跑我们的代码，必须先能
**写它们入口标签所在的路径**（`/system`、`/vendor` = 只读 + AVB），
或用页缓存改写**已在运行的**该域进程 —— 后者是有效路径，但它不需要换域，
和 v6 现在的做法等价，因此**得不到新的 SELinux 权限**。

结论：**不存在"仅靠改写载荷就能拿到 permissive 或等效能力"的方案。**
唯一能终止的仍是内核写（`docs/CVE-FILTER-20261229.md` 的 53361/143204 路线），
而 uffd 在 init 位置可用（我在 Q12 实测 `fd=3`）让那条路可行度上升。

## 5. 交付物

- `docs/qemu-kit/harness/q15_load_borrow.c` —— 本轮实跑的探针（含其缺陷的注释）
- 本文 —— 结论；§3 明确记录了没测成的部分，不拿它当证据
- `HANDOFF.md` §4 追加两条已证事实（ramfs 可打标、kernel 域无 setexec）+ 一条更正（我曾误判 Q6）
