> **⚠ 本文已作废（2026-12-30，见 `docs/PAYLOAD-BORROW-VERIFY.md`）**
> 承重假设错了：SELinux 的 entrypoint 检查看的是**文件路径的标签**，不是文件内容。
> 想进 adbd/dumpstate 域，被执行的文件必须是设备自带的 `*_exec` 标签文件 ——
> 也就是运行它自己的代码，我们的载荷进不去。
> 而我原本打算靠"页缓存改写让它内容变、标签不变"绕过去，那条**对 execve 无效**：
> execve 会重新从块设备读程序页，DirtyFrag 给的是已常驻页的改写
> （v6 之所以有效，是它改的是**正在运行的进程**的映射，不是等它被 exec）。
> 另外我把 `shell_data_file` 等所有可写标签的 `execute` 归属逐个查过：
> **只有 `shell` 自己能执行**（含 execute_no_trans），而 shell 就是当前域 ⇒ 换域无增益。
> 保留本文仅为记录我查对的部分（16 个 init 可转跳的联网域、字符串宽度预算、
> typetransition 关键字与 attribute 两侧展开这两个坑）。

# 载荷改造方案：从 shell 域改为借域（2026-12-30）

目标：不再指望关 SELinux，而是让交付进程**落在一个权限更大的域**里。
本文所有策略结论都是我从 `0.zip` 的 5 个 CIL（5,358,103 字节、31,703 条 allow 规则）
当场查出来的，不是转述；标了「未验」的除外。

## 1. 为什么是 adbd / dumpstate，而不是 installd

按对象侧展开 attribute 后的实测（`shell_data_file` = `/data/local/tmp`，我们的部署目录）：

| 域 | self:tcp_socket | shell_data_file:file | 备注 |
|---|---|---|---|
| `shell`（现状） | **有** bind/listen/accept | create/getattr/map/open/read/rename/unlink/write | 已够用，但没有更多权限 |
| `adbd` | **有**（含 bind/listen/accept） | create/getattr/map/open/read/rename/unlink/write | 属性含 `netdomain`、`coredomain` |
| `dumpstate` | **有**（含 bind/listen/accept） | 同上 | 41 个属性，含 `netdomain` |
| `installd` | **无** | 有 | 跨应用数据最强，但**开不了监听** → 只能当第二跳 |
| `toolbox`/`cust`/`modprobe` | **无** | 无 | `toolbox_exec` 虽是 3 个域的 entrypoint，但没网络，无用 |
| `vendor_shell` | **无** | 无 | 看着像入口，实际什么都没有 |

顺带纠正一条我早前的说法（"`dumpstate` 能写 `shell_data_file`"当时被我查成"无"）：
那是因为**对象侧没展开 attribute**，修对之后是能写的。教训：规则两侧都可能是 attribute。

**结论：`adbd` 与 `dumpstate` 是仅有的两个"既有网络、又能读写 `/data/local/tmp`"的可借域。**
它们的权限集合与 `shell` 高度重叠，但额外有：`dumpstate` 有 `sys_ptrace`/`dac_override`/`net_admin`
等 capability（见 Q2 记录），`adbd` 有 `append` 到 tcp_socket 等。
⇒ 单靠换域**不会**给你"关 MAC"，但会把危险动作从"被策略拒绝"变成"策略允许"。

## 2. 三条必要规则（都已在真策略中确认）

```
(allow init adbd_exec     (file (read getattr map execute open)))   + entrypoint←adbd
(allow init dumpstate_exec (file (read getattr map execute open)))  + entrypoint←dumpstate
(typetransition init adbd_exec      process adbd)
(typetransition init dumpstate_exec process dumpstate)
(allow init init:process (… setexec …))     ← Q2 实测落地成功，非推断
```

⚠ 我自己的假阴性记录：我第一次搜的是 `type_transition`（带下划线，那是 **checkpolicy/te** 的写法），
**在 CIL 里关键字是 `typetransition`**（无下划线），所以当时得到"无任何转跳规则"的错误结论。
凡是拿 grep 判"策略里没有 X"，**必须先验证关键字拼写**——这条我写进工具注释了。

## 3. 载荷改动：只改一个字符串 + 一条前置条件

v6 现在是（`docs/LOADPOLICY.md`、`exploit/payload.S`）：

```
setexeccon("u:r:shell:s0") ; execve("/system/bin/sh", {"sh","-c","nc -L -p 12345 sh -i"}, {})
```

改法 A（**推荐，改动量 = 一个字符串**）：

```
setexeccon("u:r:dumpstate:s0") ; execve("/system/bin/dumpstate", …)
```

字节预算（region = `libdfroot.so[0x1df10:0x1e0e0]` = 464B，`[0x88,0x90)` 与 `[0x1c8,0x1d0)` 必须逐字节保留）：

```
上下文串 @+0x173，14B 填充槽，可用 14 字符
  "u:r:shell:s0\0"     = 13B   现在
  "u:r:dumpstate:s0\0" = 17B   ✗ 超 3B → 需要挪槽或缩短布局
cmd 串   @+0x192，60B 槽："/system/bin/dumpstate\0" = 21B ✓（替换 "/system/bin/sh" + 命令行，有余量）
代码块   现有 45 条指令 = 180B，窗口上限 312B ✓（不动代码长度即无风险）
```

⇒ **改 A 需要重排数据段**（把上下文串槽从 14B 扩到 ≥17B），不是纯改常量。
这是可控的，但必须走门禁。**我不打算"顺手改改"**：动 +0x88 以上就是 1.4 的 panic 成因。

改法 B（`adbd`，`"u:r:adbd:s0\0"` = 13B，**不超槽**，与 shell 同宽）：

```
setexeccon("u:r:adbd:s0") ; execve("/system/bin/adbd", …)
```

代价：`adbd` 是常驻守护，exec 进去后**不会返回**，也不接受我们的命令行参数
（`/system/bin/adbd` 忽略 argv），所以它只能"占据那个域"，不能顺手起我们的 nc。
要用 B 就必须让**我们自己的可执行文件**带上 `adbd_exec` 标签——见下。

## 4. 前置条件里最硬的一块：标签从哪来

execve 的目标文件必须带对应 `*_exec` 标签。三条路，可靠性递减：

1. **用设备现成的文件**：`/system/bin/dumpstate`、`/system/bin/adbd` 天然带标签 →
   改法 A 直接可行；但被执行的是**它自己的代码**（我们写不进 nc）。
2. **把我们的静态二进制写进 `/data/local/tmp` 再 `cp` 到 `dumpstate` 的 inode**：
   `/system` 是只读且有 AVB/vbmeta（`flags=0x0000` 即校验开启，见
   `docs/OFFLINE-KCORE-KERNEL-ACCESS.md` §4），运行时改不了；但 ** DirtyFrag 给的就是
   页缓存写** —— 覆盖 `/system/bin/dumpstate` 已映射页 = 内容变、标签不变。
   ⚠ 未验：把整个 ELF **换掉**映射页后，execve 路径上的 `binfmt_elf` 是否还会从页缓存读
   （而不是从块设备）。**这是本方案最大的未知，必须在 QEMU 里先验，别上真机赌。**
3. **借 `execute_no_trans`**：`toolbox_exec` 等标签没有网络权限，此路目前无收益。

## 5. 我建议的执行顺序（先便宜后贵）

```
[0] 把 exploit/mkloader.py 的断言加严：数据段各串长度越界一律拒绝生成（现在只 assert HEAD 总量）
[1] 在 QEMU harness（docs/qemu-kit/harness/，已跑通）里先验 §4.2 那个未知：
      /system/bin/dumpstate 映射 → 改页缓存 → 再 execve → 看 child ctx 是不是 u:r:dumpstate:s0
      若成 ⇒ 方案 A 成立；若败 ⇒ 只剩方案 B 的"占据 adbd 域"或走 installd 两跳
[2] 写 v9：数据段重排（ctx 槽 ≥17B）+ 目标改 dumpstate，代码块保持 180B
[3] 过门禁：tools/check_payload.py（对 golden 逐字节 + [0x88,0x90)/[0x1c8,0x1d0) 保留 + --selftest 三例）
[4] App 侧：命令框加"切域自检"只读探针，先确认 shell 域有没有 setexec（Q11 只在 kernel 域测过，
      这一格还是空的，别再假设）
```

## 6. 明确还不知道的（写下来，免得被当成已知）

- `shell` 域有没有 `process setexec`：**未测**（Q11 测的是 `kernel` 域，结论是 EACCES+`permissive=0`）。
  若没有，App 内的"切域"必须靠载荷，不能靠通道。
- 改法 A 的 §4.2 页缓存语义：**未验**，且这是整个方案的关键假设。
- `dumpstate` 域的 `tcp_socket` 我查到的是 netdomain 展开后的
  `{bind,listen,accept,connect,read,write,create,getattr,setattr,shutdown,…}`；
  但**真机上 `nc` 是否受 `port` 类型限制**（`allow dumpstate port:tcp_socket name_bind`）我没查。
- 本方案**完全不产生** permissive；要 permissive 仍然只有内核写那一条路（`docs/CVE-FILTER-20261229.md`）。
