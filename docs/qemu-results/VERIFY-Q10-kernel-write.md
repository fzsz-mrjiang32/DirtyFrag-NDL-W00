# Q10 复核：内核写路径与它的三道静态闸门（2026-12-29）

只记录**仓库侧（无 KVM、无 aarch64 objdump）能自己复现**的部分。材料：`uploads/images.7z`
解出的 `boot.img` → `Image`（`sha256 1ac5de3eb5de80b7…`，与前两轮一致）。

## 1. config 依据逐条复现 ✔（从 Image 的 `IKCFG_ST` 解出 7113 行）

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

⇒ **Q10 的三条否定项我全部独立确认**，堆喷路线的地基确实塌了；另外我多确认了一条：
`POSIX_MQUEUE` 同样未开，所以连"换 mqueue 喷"这条路也不存在。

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
