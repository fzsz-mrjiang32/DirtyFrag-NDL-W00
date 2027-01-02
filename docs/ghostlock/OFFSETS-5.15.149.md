# NDL-W00 5.15.149 权威偏移（从镜像自带 BTF + 反汇编实测，非推导）

抽取路径：`h/Image` 内 `__start_BTF=0xffffffc00a41fc64`（guest `nokaslr` kallsyms 给出），
carve `hdr24 + type 3508524 + str 2472397 = 5,980,945 B`，与 guest
`/sys/kernel/btf/vmlinux` 报出的 size **逐字节相等** ⇒ blob 正确。
用上游 `tools/btf_layout.py`（kpgc10kai）解析 —— 完整表见
`docs/ghostlock/btf-layout-5.15.149.txt`（643 个成员）。

⚠️ 两个我踩过的坑，写死在此以免重犯：
1. **不要用 `b"\xeb\x9f"` 找 magic**：`0xEB9F` 小端落盘是 `9f eb`。
2. **这份 BTF 的 kind 编号是 STRUCT=4 / UNION=5 / ENUM=6 / FWD=7 / TYPEDEF=8**
   （不是 upstream 现代的 8/9/10/11…）。证据：第一条记录 `kind=6,vlen=11`
   正是 `enum fault_flag`，其后紧跟 11 个 `FAULT_FLAG_*`；
   `task_struct` 为 `kind=4,vlen=210,size=4544`。按现代编号解析必然得到 0 个结构体。

## 与既有 profile 的对照（全部 ✓）

| 字段 | BTF | 我方 profile |
|---|---|---|
| task_struct.pi_lock | 0x838 = 2104 | 2104 ✓ |
| task_struct.pi_waiters | 0x860 = 2144 | 2144 ✓ |
| task_struct.pi_top_task | 0x870 = 2160 | 2160 ✓ |
| task_struct.pi_blocked_on | 0x878 = 2168 | 2168 ✓ |
| task_struct.cred / real_cred | 0x738 / 0x730 | 1848 / 1840 ✓ |
| task_struct.comm | 0x748 = 1864 | 1864 ✓ |
| cred.uid / euid / securebits | 4 / 20 / 36 | — |
| cred.cap_effective / cap_bset | 0x38 / 0x40 | caps_offset=48 ✗ 见下 |

⚠️ LSPrivilege profile 里 `caps_offset=48`，BTF 说 `cap_effective=0x38=56`。
`cap_permitted=0x30=48` —— 所以 **48 是 `cap_permitted`，不是 `cap_effective`**。
（若上游 GhostLock 的 W1 写的是 `+48`，它改的是 permitted 而非 effective：
`id` 能过但 `capable()` 检查用 effective ⇒ 会表现为"看起来提权了但权限无效"，
也可能是它后续不稳定的原因之一。此判断需比对上游写常量的实际用法再定，暂记为待核。）

## SELinux / skb / sock（UAR 与 GhostLock 都用得上）

```text
selinux_state            size=0xb8  enforcing@+0x000  checkreqprot@+0x001  initialized@+0x002
                                              avc@+0x60  policy@+0x68   status_page@+0x10
sk_buff                  size=0xe8  sk@0x00  len@0x70  data_len@0x74  fclone字节@0x7e
                                       data@0xd0  truesize@0xd8  users@0xdc   destructor@0xc8
sock                     sk_receive_queue@0x110  sk_forward_alloc@0x158  sk_rcvbuf@0x164
                                       sk_omem_alloc@0x1a0  sk_wmem_queued@0x1a8  sk_wmem_alloc@0x1ac
                                       sk_write_space@0x360
tcp_sock                 out_of_order_queue@0x870        (size=0x958)
rt_mutex_waiter          size=0x58  tree_entry@0  pi_tree_entry@0x18   (+ issue#444: task@0x30 lock@0x38)
futex_q                  lock_ptr@0x30  pi_state@0x50
futex_pi_state           pi_mutex@0x10  owner@0x40  refcount@0x48  key@0x50
pipe_buffer              size=0x28  ops@0x10
ipv6_txoptions           size=0x40  → txopt_size=64（与上游 6.12 profile 同值）
blocking_notifier_head   head@0x58 = 88
tracepoint               funcs@0x40 = 64
binder_proc              pid@0x40  tsk@0x48  cred@0x50
binder_node              proc@0x70  ptr@0x90  cookie@0x98
```

## skb_fclone 几何：从 `kfree_skbmem` 反汇编实测（不靠猜）

```text
ldrb w8,[x0,#126] ; ubfx w8,w8,#2,#2 ; cmp w8,#1     ; skb->fclone 位域 @0x7e ✓
add  x8,x1,#0x1d0                                    ; &fclone_ref = base + 464
sub  x1,x1,#0xe8                                     ; CLONE 分支 fclones = skb - 232
```
⇒ `sizeof(sk_buff)=232`、`skbs[1]@232`、`fclone_ref@464`。
上游 6.12 profile 的 `248 / 496` 就是同一公式（其 `sizeof(sk_buff)=248`）
⇒ `fclones_skb2_off = sizeof(sk_buff)`，`fclones_ref_off = 2*sizeof(sk_buff)`。**本机取 232 / 464。**

## 符号（`nokaslr` guest kallsyms ⇒ 即链接期 VA）

```text
selinux_state 0xffffffc00b343370    anon_pipe_buf_ops 0xffffffc00a095d90
sock_ofree    0xffffffc0092bc738    sock_rmem_free    0xffffffc0092bcf4c
sock_wfree    0xffffffc0092b1eb4    sock_def_wakeup   0xffffffc0092b6064
module_notify_list 0xffffffc00b03c790   __tracepoint_sys_exit 0xffffffc00b18f948
tcp_disconnect 0xffffffc00947ad58   tcp_data_queue_ofo 0xffffffc009483454
remove_waiter 0xffffffc0097c7ae8    rt_mutex_adjust_prio_chain 0xffffffc0097c7f08
kptr_restrict 0xffffffc00ac85f6c    (用作"无 LSM 也能读回"的写靶)
```
