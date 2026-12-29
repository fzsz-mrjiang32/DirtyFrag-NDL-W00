# Q10 复核：内核写路径与它的三道静态闸门（2026-12-29）

只记录**仓库侧（无 KVM、无 aarch64 objdump）能自己复现**的部分。材料：`uploads/images.7z`
解出的 `boot.img` → `Image`（`sha256 1ac5de3eb5de80b7…`，与前两轮一致）。

## 1. config 依据逐条复现（从 Image 的 `IKCFG_ST` 解出 7113 行）

```text
# CONFIG_SYSVIPC is not set                  ← msg_msg 堆喷不可用（msgget 恒 ENOSYS）
# CONFIG_POSIX_MQUEUE is not set             ← 另一条备选喷路也废（mq_open 不可用）
# CONFIG_DEVMEM is not set                   ← /dev/mem 读不了
# CONFIG_PROC_KCORE is not set               ← /proc/kcore 读不了
# CONFIG_SECURITY_SELINUX_DISABLE is not set ← SELINUX_DISABLED=n：无 disabled 字段，enforcing 在 +0x0
# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set
# CONFIG_KGDB is not set
# CONFIG_BPF_KPROBE_OVERRIDE is not set
CONFIG_SECURITY_SELINUX_DEVELOP=y            ← sel_write_enforce 存在，但报告方反汇编显示函数体内硬拒 0
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_SLAB_FREELIST_HARDENED=y              ← 悬垂槽读到 3e7ef3f7…/7f511a59… 正是 fakenext 混淆指针
CONFIG_CFI_CLANG=y                           ← destructor 必须落在合法 jump-table 里
CONFIG_SHADOW_CALL_STACK=y
CONFIG_ARM64_PAN=y  CONFIG_ARM64_MTE=y  CONFIG_VMAP_STACK=y
CONFIG_RANDOMIZE_BASE=y                      ← 竞争/地址相关步骤在此环境不可信
CONFIG_KALLSYMS_ALL=y  CONFIG_DEBUG_INFO_BTF=y
CONFIG_STATIC_USERMODEHELPER=y  CONFIG_MODULE_SIG_FORCE=y  CONFIG_USER_NS is not set
```

⇒ Q10 的三条否定项我都独立确认了，堆喷路线的地基确实塌了。另外多确认一条：
`POSIX_MQUEUE` 也未开，所以"换 mqueue 喷"同样不存在。

## 2. 我复核 `ldaddl [x?, #0x1ac]` 的全过程（结论：**我的搜法是错的**）

```text
按 [x?, #0x1ac] 搜 img[0, 0x2200000)：ldadd*/stadd* 共 10497 条，带偏移 0 条
收窄到 net 区 0x12bd000–0x12c8000  ：原子指令   42 条，带偏移 0 条
```

**AArch64 的 `LDADD/STADD`（Atomic memory op）不支持 offset/pre/post 寻址**，只有 `[Xn]` 形式。
所以 `atomic_sub(truesize, &sk->sk_wmem_alloc)` 必然编成
`add x8, x?, #0x1ac` → `ldaddl w9, w9, [x8]`。按"同一条指令里同时出现 `0x1ac` 与 `ldadd`"去找，
**永远 0 命中 —— 这是工具用法错误，不是反证**。我差点把方法缺陷写成"Q10 的偏移不存在"。

同区域里找到的形状与 Q10 描述自洽：

```text
img+0x12bd250  ldadd    w9, w9, [x8]
img+0x12be134  ldaddl   w9, w9, [x8]     ← 距报告给的 __sock_wfree@0x12bc5d0 约 0x1b64
img+0x12be478  ldaddl   w9, w9, [x8]
```

`ldaddl w9, w9, [x8]`（w9 同时是 in/out）正是"对 `[x8]` 自加/自减 w9"的形状。
但**我不能据此判定 `[x8] == sk + 0x1ac`**：那需要 `__sock_wfree` 的函数边界（x8 如何得来），
而 Image 已 strip，本沙箱没有 System.map/kallsyms。

→ Q10 的写原语机制与我在真 Image 上看到的指令形状**相容**；"该偏移即 `sk_wmem_alloc`、
该函数即 `__sock_wfree`"仍属**报告方实测**，须见 §4 材料才能升为共同确认。

## 3. 与真机的不对称（结论里必须保留这一条）

"enforcing=1 之后继续用 permissive 阶段预建的 fd"这条前提，在 QEMU 成立是因为 initramfs
**由我们自己控制**：策略在 `u:r:kernel:s0` 下加载、`enforce` 由我们写 `1`（`audit type=1404`
只是把已关闭的状态又写一遍）。真机 Android **开机即 enforcing=1**，且 `security:setenforce`
全策略 0 条授予、`sel_write_enforce` 对 `0` 硬拒 ⇒ **真机不存在这个预建窗口**。
这条"权限解除"不可迁移到 NDL-W00（报告方自己也没这样声称）。

## 4. 需要报告方补的最小材料

1. `__sock_wfree` 反汇编原文（含 `--start-address/--stop-address` 与命令行），要能看到
   `add x8, x?, #0x1ac` + `ldaddl …, [x8]` 配对 —— 静态搜是搜不到的（原因见 §2）。
2. CFI jump-table 的 37/37 原始输出（`target = off + 4 + imm26<<2`），否则"destructor 换成
   `__sock_wfree` 能过 CFI"仍是推论。
3. `/proc/slabinfo` 两行原文 + 两次 panic 的寄存器现场。

## 5. 剩下的两条路（与报告方一致，我加一条判据）

- **在 `skbuff_fclone_cache` 内找可控占位原语**。判据两步：先看该 cache 的对象数是否随我们的动作
  变化（确认归属），再写可识别 pattern 验证内容可控（看 panic 的 `x22` 是否读到它）。
  注意：即使同 cache 命中，`SLAB_FREELIST_HARDENED=y` 仍要求我们能构造
  `ptr ^ ((free_ptr >> 3) + ((sizeof(free_ptr) * 8) << 56))` 形式的 next ⇒
  **本链还需要一个独立的堆指针泄漏**，解决 cache 归属不等于打通。
- 换用已适配 `5.15.149` aarch64/CFI/SLUB 布局的完整 PoC，并配 `/dev/kvm` 4 vCPU 时序。

全程未修改内核、未向真机发送 payload、未把 QEMU 结果写成真机绕过成功。

## 6. 深究：能否"不依赖 BTF"拿到符号？—— 两条都是死路（本轮实测）

动机：报告 Q5 的偏移我只能验到头部数值，`btf_type` 顺序解析中断（magic 是 `0xEB9F` = split/BTFEXT）。
所以试着自己从 `Image` 抽 kallsyms，用来定 `__sock_wfree` 的函数边界。

**(a) 静态抽 kallsyms 失败，且失败原因是可解释的。**
逐一试过 v5.15 header（`size/num/markers_off/names_off`）、`[1B len][name]` 严格 LEB 流、
`\x05_text`、`\x00\x05_text\x00`（v3 变体）——全部不成立。关键反证：

```text
b"_text\x00"   在 Image 内只以 **子串** 形式出现：fru_text / _loc_fru_text / skb_find_text
无长度前缀、无 NUL 分隔的规整符号流 ⇒ Image 里根本没有可静态解析的 kallsyms 名字表
（最可能是 vmlinux 的 kallsyms 数据在 headroom / 随内核自身压缩，未落进这份 Image）
```
⇒ 之前 `ks2.py` 报的"命中 commit_creds/kallsyms_lookup_name"是**从字符串块里捞到的假成功**，
我当时差点据此宣布"符号表抽出来了"。**已撤回该结论**。

**(b) 但捡到一条真信息：厂商自研的符号解析 getter（capstone 直反汇编确认）**

```text
img+0x957508  get_selinux_enforcing_from_kernel:
  paciasp                       ← PAC (CONFIG_ARM64_PTR_AUTH=y)
  str  x30, [x18], #8           ← SHADOW_CALL_STACK=y，x18 为 SCSP 基址
  adrp x0, #0x1f64000
  add  x0, x0, #0x7f7           ← 0x1f647f7，该处字节正是 "selinux_state\0"（我已独立定位到同一地址）
  bl   #0x2bcbf4                ← kallsyms_lookup_name
  cbz  x0, +0xc
  ldrb w0, [x0]                 ← 读 enforcing（+0x0，与 SELINUX_DISABLED=n 的布局一致）
  b    返回
  mov  w0, #1                   ← **查不到 ⇒ 返回 1 = enforcing（fail-safe）**
  ldp  x29,x30,[sp],#0x10 ; ldr x30,[x18,#-8]! ; autiasp ; ret
```

三点推论：
1. 报告 Q5 的 `adrp/add` 与 `ldrb w0,[x0]` 我**复核为真**（这条属于"我能验的 Q5 部分"）。
2. **不是一条可借的关 MAC 路径**：它 fail-safe 到 `1`。藏符号、让它查不到，只会更严格。
3. 真机上这个 getter 存在，说明厂商某些执行路径**依赖 kallsyms 运行时解析**；如果它有系统调用/ioctl
   入口暴露给用户态，那就是一个**可读的 enforcing 真值来源**——正好是 issue #6 想要的
   （不要信 `getenforce`/errno，要用真动作判定）。需要在真机上找它的调用者。

## 7. 卡点收敛成一个：运行时符号/偏移泄漏

静态这四条都断了：`DEVMEM` 未开、`PROC_KCORE` 未开、Image 里没有可解析的 kallsyms 名字表（§6）、
我自己写的 BTF 解析器不通（含拿本机已知正确 BTF 做基准那次）。

**这里撤回一条我自己给过的建议**：前面（以及 `docs/qemu-results/NDL-W00-2026-12-29.md` 附录 C
之外）我说过"把真机 `/sys/kernel/btf/vmlinux` dd 回来，我就能自己复核 Q5"。
实践结论是**别这么做**：我连本机一份已知正确的 BTF 都没解开（头是 `0xEB9F` = split/BTF_EXT，
字段布局跟 `btf.h` 的常规推断不一致），回传二进制只会让两边一起卡住。
另外我当时写的"该文件通常 uid 2000 也可读"也**没有验证过**——它恰恰是被 `dd` 打成 0 字节的那个文件。

正确的取法，二选一，都要**文本**：

```sh
# A. 直接给地址，比偏移更贴近我们要做的事（KALLSYMS_ALL=y 已确认）
cat /proc/kallsyms | grep -E 'selinux_state|__sock_wfree|sock_wfree|tcp_wfree|kallsyms_lookup_name$'

# B. 要结构偏移就用 btf 工具吐文本，不要 blob
bpftool btf dump file /sys/kernel/btf/vmlinux format raw | grep -A 40 \
  -E '^(struct|union) (selinux_state|ebitmap_node|policydb|selinux_policy) '
```

A 只需要一个能读 `/proc/kallsyms` 的上下文（我们的 root 通道即可）。
注意 `kptr_restrict` 的实际取值要在设备上读一下（`cat /proc/sys/kernel/kptr_restrict`）——
非 root 时地址大概率被打成 0，这个我没在 NDL-W00 上验过，不写死。

B 需要设备或任意一台装了 bpftool 的机器来解那个 blob。

顺带：这次回传失败并不等于"BTF 不存在"。那个 tar 里的 `vmlinux.btf` 是 **0 字节**，
而 0 字节可能是 ENOENT、EACCES、或 read()==0 三种不同成因，**光凭空文件分不出来**；
我此前在附录 A 里把它当作已经排除的选项来叙述，这一步跳得太快。诊断命令见
`docs/qemu-results/NDL-W00-2026-12-29.md` 附录 C。
