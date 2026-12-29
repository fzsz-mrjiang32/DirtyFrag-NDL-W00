# 离线（只有 dump，设备不在手）能做到与做不到的一切（2026-12-29）

前提：手上有 `boot.img / init_boot.img / vendor_boot.img / dtbo.img / vbmeta.img` 与 5 个 `.cil`，
**设备不在**。以下是我在这条约束下真跑过的东西，以及各自的边界。

## 1. `/proc/kcore` 写这条路是物理断的，不是被策略挡的

```text
# CONFIG_PROC_KCORE is not set      →  /proc/kcore 这个文件在内核里根本不存在
# CONFIG_DEVMEM is not set          →  /dev/mem 不存在（且 STRICT_DEVMEM 也未开，因为父项就没开）
CONFIG_DEVCOREDUMP 不存在            →  没有 devcoredump 这个旁门口子
# CONFIG_STATIC_USERMODEHELPER=y    →  用户态 helper 全封
# CONFIG_SECURITY_LOCKDOWN_LSM is not set →  好消息：没有 lockdown 额外挡一层（但也没东西可写）
```

⇒ 不存在"绕过 kcore 限制"的变体（`/dev/kmem` 早就没了，`kcore` 依赖 `ELF_CORE`+`PROC_KCORE`）。
唯一可行的"内核内存写"是**通过漏洞**，不是通过某个被权限挡着的接口。

## 2. 一个我本来抱希望的口子，被策略自己堵了

内核侧其实开得很松：

```text
CONFIG_BPF_SYSCALL=y     # CONFIG_BPF_UNPRIV_DEFAULT_OFF is not set   → 非特权 BPF 默认**开着**
CONFIG_USERFAULTFD=y                                                  → userfaultfd 编译进来了
CONFIG_KPROBES=y  CONFIG_KPROBE_EVENTS=y  CONFIG_BPF_EVENTS=y  CONFIG_PERF_EVENTS=y
CONFIG_MODULES=y（但 MODULE_SIG_FORCE=y、MODULE_FORCE_LOAD 未开）
```

`userfaultfd` 本来是修 Q10 那个"竞争不可靠"的最好的东西（把竞态 UAF 变成确定性利用）。
但 CIL 普查结果：

```text
grep 5 个 .cil：  (allow <domain> bpf ...)          → 0 条
                  userfaultfd / anon_inode 类授予    → 0 条
```

⇒ **策略层面 0 授权**，这条路和 `security:load_policy` 一样是死的。
教训：`CONFIG` 允许 ≠ 可用，SELinux 这一层先挡。

## 3. 域级 permissive：**确定不存在**（这次是硬证据，不是字符串巧合）

```text
grep -c "(attribute permissive"      *.cil  → 0        ← 属性本身都没声明
grep -cE "typeattribute .* permissive\b"    → 0        ← 没有任何域被授予
grep -cE "\(permissive "                    → 0        ← secilc (permissive X) 语法也没用
唯一的 permissive_*  是 HONOR 的 property 类型 permissive_mte_prop
   配套：(allow domain permissive_mte_prop (file (read getattr map open)))  ← 与 MAC 宽容无关
```

顺带一个自我更正：我中途说过"二进制策略里 permissive 域是 flags 位、字面名一般不保留，
所以 `count=0` 说明不了任何事"——**那句是错的**，secilc 会把被引用的 attribute 名保留进二进制策略。
所以真策略二进制的 `permissive` 计数 0 本来就是有效信号；我当时用它推翻自己是双重错误，
现在结论重新成立：**没有现成的宽容域可借**。

## 4. 改 cmdline 刷机能不能拿到 permissive？——不能（只改 cmdline 的话）

```text
vendor_boot.img+0x1c3d07c: androidboot.selinux=enforcing
Image 内 "androidboot.selinux" count = 0        ← 厂商内核里没这个串
Image 内 "selinux="           count = 0        ← 也不解析标准内核参数
CONFIG_SECURITY_SELINUX_BOOTPARAM               ← 未开，与上面两条自洽
```

⇒ 把 vendor_boot 的 cmdline 改成 `permissive` **不会**让内核置宽容。init 确实会读
`androidboot.*`（它写在 vendor_boot 里就是给 init 看的），但 `CONFIG_SECURITY_SELINUX_BOOTPARAM=n`
时内核没有 `selinux_enabled` 这个 boot param 载体。要真靠 cmdline 生效，得改**内核镜像本身**，
那会破坏 AVB（`vbmeta.img` flags=0x0000 即校验开启，描述符区 512..23456；我这次解析描述符
数组时字节序读错了，没拿到分区清单，**不敢断言 boot/vendor_boot 是否被 chain**）。

## 5. 独立复核成功的一条：`sel_write_enforce` 硬拒 0

之前我标"报告方的反汇编，我未能复核（沙箱没有 aarch64 objdump）"。
其实**有 capstone 就够**。用报告给的入口 `img+0x935354`（= VM `/proc/kallsyms` 的
`ffffffc008000000 + 0x935354`）反汇编，关键片段（编号是线性指令序）：

```text
  #12–#16  ldr x8,[x0,#0x20]; ldr x8,[x8,#0x28]; ldr x8,[x8,#0x468]; ldr x21,[x8,#0x48]
            → file_inode(f->f_inode)->i_state：这是 IS_PRIVATE(inode) 检查，不是 MAC
  #17      b.ls  → 长度不合法那条
  #22      mov x19, #-0x16 ; b out      ← **-22 = EINVAL，出现在状态变更分支之前**
  #27      bl #0x470b70                 ← copy_from_user（从用户缓冲取值）
  #33–#37  adrp/add 得 "%d" ; bl #0xadbcd0   ← kstrtoint("%d")
  #39      cmp w8,#0 / b.ne → 归一化成 0/1
  #44      ldarb w9,[x21] ; and w22,w9,#1     ← 读 selinux_state.enforcing 当前值
  #47      cmp w8,w22 ; b.eq 完成              ← 值没变就直接返回（解释 write("1")→1）
  #48      cbz w8, #0x935460                   ← **新值为 0（要关 MAC）→ 跳 EINVAL**
  #0x935460  mov x19, #-0x16                    ← -EINVAL
  #0x93542c  adrp/add x0 = 0x3343370            ← 正是报告 kallsyms 里的 selinux_state，双向吻合
  #0x935450  bl #0x922f34                       ← 在"要开启"这条分支上才有的调用（疑似审计相关）
```

⇒ 报告 Q1 的核心事实**成立且我现在自己证了**：这个内核的 `sel_write_enforce` 在
把 `enforcing` 改成 0 之前就被 `cbz w8 → mov x19,#-22` 拦掉，写 `0` 恒 `EINVAL`。
两处我不外推：`#0x935450` 那个调用我**没能**确证是 `avc_has_perm`（读 seq counter 的形态更像 audit 路径），
所以"硬拒**仅在** avc_has_perm 之前"这句我只写到"在任何状态变更前"；
整条链我也没在真机上跑过。

## 6. BTF：我拿到的是**边界**，不是偏移（别再拿 name_off 冒充偏移）

好消息：Image 内嵌 BTF 是**完整的**，所以一旦有可用的解析器，纯离线就能出偏移。

```text
BTF @Image+0x241FC64   magic 0xEB9F(split)  hdr_len 24  type_len 3508524  str_len 2472397
需要 5,980,945 字节，镜像内自该处起有 14,564,764 字节 → 完整
string 区起点 = base+24+type_len = 0x27785A8（实测首串 "fault_flag"，100% 可打印 → 判定可靠）
```

在那个 string 区里，我量到了这些 `name_off`（**相对 string 区起点**）：

```text
selinux_state 0x600f4   enforcing 0x60102   selinux_policy 0x601c8
ebitmap       0x63205   highbit   0x6320d   ebitmap_node   0x63215   startbit 0x63222
sidtab        0x632f2   policydb  0x63430   permissive_map 0x63570   latest_granting 0x6381e
```

坏消息：这个 BTF 的**头部字段序不是 `btf.h` 写的那样**（`+0x08=0`、两个 `3508524` 相邻、
且按 `hdr_len` 起解析时"type id 1 不是 void"），而本机 `/sys/kernel/btf/vmlinux`
**呈现同一种异常**。我连着试了 4 种布局、修掉自己 3 个解析器 bug 之后仍不通。
所以：`name_off` 只证明"这个名字在表里"，**不能当偏移用**。
我需要的不是 blob，是 `libbpf`/`pahole` 的输出，或者对 `bpf_func` 之外
`kernel/bpf/btf.c` 里 `btf_parse` 对 header 的处理说明为什么这个 blob 与文档不一致。

## 7. 设备回来之后，优先级就一条

前面几轮已经把"关 MAC"的所有非内核写路径都判死了（1/2/3/4 节），
但**"借域"这件事我们其实从没在真实域上测过**：

* Q2 测的是 `kernel`(permissive) 和 `init`(enforcing)；Q7 测的是 PR#1 的两条路径 + CVE 探针。
* **没有人在 `shell` 域 enforcing 下测过 `setexeccon`** —— 而 `shell` 才是我们交付进程的真实域。
* 反过来，payload 的 `setexeccon("u:r:shell:s0")` 是在 **init 域内**执行的，
  而 Q2 已实测 `init` 有 `setexec` + `type_transition init dumpstate_exec:process dumpstate`。

⇒ 第一件事：跑「BTF 只读取证」旁边应该加的那条 shell 域 `setexeccon` 探针，
以及（若 shell 不行）在 payload 里换目标域 + 借现成 `*_exec` 标签二进制。
前者不需要内核写，后者需要重出包但走的是已经跑通的那条 payload 通道。
