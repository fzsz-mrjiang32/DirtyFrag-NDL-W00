# 把 GhostLock 从"全局 permissive"改成"只给 shell 宽容"——本内核的移植规格

来源：本仓库 PR #4 已在 BZH-W30 上实测成功（`docs/BZH-W30_root_移植报告.md` §3，
`w0/w1/w2` 落地、`/sys/fs/selinux/policy` 可读、`getenforce` 仍是 `Enforcing`）。
本文件是**把它移植到 NDL-W00（5.15.149-android13-8）**所需的本机实测差异。

## 1. 原理不变

`security_compute_av()`：
```c
if (ebitmap_get_bit(&policydb->permissive_map, skey->value))
        avd->flags |= AVD_FLAGS_PERMISSIVE;      /* = 1 */
```
`avc_denied()` 见到该 flag 直接放行 ⇒ 只让 **shell type** 命中的一个 ebitmap 节点生效，
全局 `enforcing` 位不碰。

## 2. 本机结构偏移（全部来自镜像自带 BTF，`uar/btf_layout.py`）

```text
struct selinux_state       size=0xb8   policy : struct selinux_policy __rcu * @ +0x68
struct selinux_policy      size=0x278  policydb : struct policydb            @ +0x08
struct policydb            size=0x258  permissive_map : struct ebitmap       @ +0x230
struct ebitmap             size=0x10   node @ +0x00 , highbit(u32) @ +0x08
struct ebitmap_node        size=0x40   next @ +0x00 , maps[6](u64) @ +0x08 , startbit(u32) @ +0x38
```

⇒ 写目标（相对运行期 `PD = *(&selinux_state+0x68) + 0x8`）：

| 步 | 目标 | 写什么 | 作用 |
|---|---|---|---|
| w_node | `PD+0x230` | `F`（一个静态 64B 区） | `permissive_map.node = F` |
| w_high | `PD+0x238` | 任一运行期内核指针 | `highbit` = 巨大值 ≥ T（只需 ≥ T） |
| w_map | `F+0x08 + 8*(T-startbit)/64` | 一个二进制里第 `(T-startbit)%64` 位为 1 的内核指针 | 该位被 `test_bit` 读到 |
| 可选 primer | `panic_on_oops`、`hung_task_panic` | leaf-zero | 失手变成 oops 而不是整机重启 |

与 BZH 的差异：**`permissive_map` 在 +0x230/+0x238（他们是 +0x1c0/+0x1c8）**；
`ebitmap_node` 是 `maps[6]@+0x8 / startbit@+0x38`（与他们同构，所以扫描思路和取值技巧可复用）。
且 `PD` 在本机是 **`selinux_state.policy` 指向的堆对象**，不像 BZH 那样是 LINK 期静态地址 —— 见 §4。

## 3. 我还缺的两个常数

1. **`T` = shell 的 type value**：只在二进制策略里有。我从 `h/sepolicy`（1588617 B）
   读到的头是 `magic=0xf97cff8c version=8`，这个 `version` 与主线 v30 不符，
   说明它可能是 **precompiled/变体格式**，解析器要先确认格式再取索引 —— 未决，不猜。
2. 一个满足 `next=0 / startbit ≤ T / startbit+384 > T` 的静态 64B 窗口 `F`（BZH 用
   `pptp_sk_proto+0xe8`），需要对我们镜像的 `.data/.bss` 做同类扫描。

## 4. 读原语（这轮的新发现，比 perf 更直接）

设备侧我已验证过：`shell` 对 `debugfs_tracing:file` 有
`{open,read,write,append,ioctl,map}`，且 `CONFIG_KPROBE_EVENTS=y`、`CONFIG_DEBUG_FS_ALLOW_ALL=y`。
⇒ **kprobe fetch-args 就是内核读**：

```sh
echo 'p s avc_has_perm st=+0x68(%x0) pc=%pc' > /sys/kernel/debug/tracing/kprobe_events
cat /sys/kernel/debug/tracing/trace_pipe   # st = selinux_state.policy → PD = st+8 ; pc 直接给 slide
```
`avc_has_perm` 的第一个实参就是 `struct selinux_state *`（5.15），所以：
- **`st` 一次拿到运行期 `selinux_policy` 指针 ⇒ 不需要 KASLR slide 也能算 PD**；
- **`pc` 给运行期文本地址 ⇒ slide = pc − link(`avc_has_perm`)**，比 `perf` 泄漏更省事
  （BZH 那边 `/proc/kallsyms` 被 SELinux 拒才退而求其次用 perf）。

## 5. 本轮的实测阻碍（必须记录，别当成已通）

在 guest（nokaslr、裸启动、kprobe 全程可观测）实测：

```text
task_blocks_on_rt_mutex   t=0xffffff8004644e90  wt=0xffffffc00b843b20     ← 真挂上（CMP_REQUEUE_PI 返回 1）
remove_waiter             t=同 wt 同值
A 线程返回后各回填落点：   d=0xffffffc00b843dc8 n=0x10 / 0x8   （IP_OPTIONS / MCAST / pselect / cmsg）
```

⇒ **A 自己后续能驱动的拷贝，最深只到 `0xb843dc8`，比陈旧 waiter `0xb843b20` 高 `0x2a8`（680 B）**，
`[d, d+n)` 覆盖不到 `[W, W+0x58)`。也就是本内核上：

- 我上一轮证伪了 `rt_sigreturn` 大块回填（无 `copy_from_user(…,0x200)`）；
- 这一轮 `pselect / IP_OPTIONS / MCAST_* / sendmsg-cmsg` 也都太浅；
- 而 LSPrivilege 提取器给我们的 profile 写的是 `waiter_off=104, buffer_size=264`
  ⇒ **与我的直接测量矛盾**，我倾向于 profile 的那个数字不可信（上游 #444 也报过同一族
  提取器把几何算错）。

因此 GhostLock 在本内核的**回填深度**这一关还没过。下一步要么找更深的拷贝链
（`execve → copy_strings` 一类，深度上千字节，最可能跨过 680 B），要么转 143204
（触发面已确认未修，代价是绕 HONOR `kslubtrackd`）。

## 6. 顺带更正：我 PR #4 报告里那句话是错的

`docs/BZH-W30_root_移植报告.md` §3.1 写"NDL-W00 的 **init 域**有
`kernel:security { setenforce setstat load_policy }`，那是另一条路"。
本轮我按 `typeattributeset` 展开重扫了全部 5 个 CIL：

```text
kernel:security 的全部授权：adbd=read_policy, init={compute_av,compute_create},
shell={check_context,compute_av}, zygote/app_zygote/servicemanager/…=compute_av/check_context
load_policy / setenforce / setstat：**任何域都没有，0 条**
(typepermissive X)：0 ；permissive attribute 成员：0
```
⇒ **“改载入一份带 permissive 的策略”这条路在 NDL-W00 上不存在**，BZH 报告里那句要作废；
这也是为什么必须走内核写。
