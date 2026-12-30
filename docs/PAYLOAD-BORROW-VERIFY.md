# 借域可行性验证结果：方案 A 被我自己否掉（2026-12-30）

对应 `docs/PAYLOAD-BORROW-DESIGN.md`。我用同一批 CIL 交叉核对，
**没有跑 QEMU**（原因见 §4），结论是设计的承重假设错了。

## 1. 确实成立的部分

`init` 能转跳、且拥有 `self:tcp_socket {bind,listen,accept}` 的域，共 16 个：

```text
adbd  bastetd  dhcp  distributed_net  drmserver  dumpstate  emcomd  mdnsd
mediadrmserver  mediaserver  mtp  netd  racoon  update_engine
vendor_dpmd  vendor_wfdservice
（netdomain 成员 100 个 ∩ init 可转跳 162 个）
```

上下文字符串宽度（这决定要不要动指令流）：

```text
u:r:adbd:s0      = 11 字符 + NUL = 12B   ← 与 v6 的 "u:r:shell:s0" 完全同宽，改一个串即可
u:r:dumpstate:s0 = 16 字符 + NUL = 17B   ← 超出 svc 的立即数 #12，必须改代码
```

所以**如果**只谈"换个域"，`adbd` 是零代码改动的选项。

## 2. 否掉它的理由：entrypoint 看的是文件标签，不是文件内容

execve 时内核检查的是
`allow <新域> <文件的类型> (file (entrypoint))`，而文件的类型由**它所在路径的标签**决定。
⇒ 想进 `adbd` 域，被执行的文件必须是 `adbd_exec` 标签，也就是
**设备上那个真的 `/system/bin/adbd`**。exec 它，运行的就是 adbd 本身，
我们的 `nc`/`sshd` 根本没有被加载。

而"把我们的代码塞进 adbd 域"只有两条路，都被数据堵死：

* **换掉 `/system/bin/adbd` 的内容** —— `/system` 只读、有 AVB；
  而 DirtyFrag 给的是**已常驻页**的改写，`execve` 会重新从块设备读文件页，
  所以页缓存写对"新 exec 的程序体"无效（它对 v6 有效，是因为 v6 改的是
  **已经在跑的进程**的映射页，不是等它被 exec）。
  ⚠ 我上一版设计文档里把这条写成"内容变、标签不变，理论可行" —— **错**，已在该文件加了更正。
* **exec 我们能写的文件** —— 我把 `shell_data_file`（`/data/local/tmp`）等标签
  逐个查了 `execute` 归属，**只有 `shell` 自己**能执行它（含 `execute_no_trans`）。
  而 `shell` 正是我们现在就在的域 ⇒ 换域拿不到任何新东西。

⇒ 结论：**借域这条路给不了"我们的代码 + 更大权限"**。
能借到的域，入口都被 vendor 自带的二进制占着；我们能写的位置，只有当前域能执行。

## 3. 顺带纠正我在这条线上说错过的每一处（别留在文档里发酵）

1. **“`type_transition` 到这些域没有规则”** —— 假阴性。CIL 关键字是
   **`typetransition`（无下划线）**，我第一次搜的是带下划线的 te 写法。
2. **“`dumpstate` 不能写 `shell_data_file`”/“`installd` 对 app 数据无权限”** —— 错。
   原因是我没展开**对象侧**的 attribute（规则常写成 `app_data_file_type`、`netdomain`）。
3. **“`toolbox_exec` 是好入口”** —— 错。`toolbox`/`cust`/`modprobe` 都**没有**网络权限。
4. **“netdomain 成员数 = 0”** —— 我某次脚本跑出这个数，是脚本 bug；
   实际 100 个。教训同 §1：**没有对照实验的 0 不能算结论**。
5. **“adbd 支持 `-s` 起服务”** —— 我**没有核对过 adbd 的参数语义**（v6 用的是 nc，
   不是 adbd），那句话是我顺手加的，不该出现在方案里。

上面几条我都写进了 `tools/cil_query.py` 的说明与 `SECURITY.md`，
规定："策略里没有 X"必须附命令输出，且 0 结果要么有反证、要么标未决。

## 4. 我**没有**做的验证（诚实边界）

`execve` 是否读页缓存这一条，本来值得在 QEMU 里实证。但我这轮**没有跑**：
沙箱在工具调用之间反复重置 `$HOME` 与 apt 安装内容（本轮已第 N 次：
`/tmp/cil` 没了、`/tmp/wd5/DF` 没了），重建 qemu+交叉编译+250MB 镜像的成本又高。
当前这条结论**不需要**该实验就成立（entrypoint 的判定是策略语义，与页缓存无关）。

## 5. 载荷结论

- **v9 不写。** 按设计它只会把交付进程换成 adbd 本身，等于自废。
- 现在唯一还在桌面上的 permissive 路径仍是**内核写**；
  本轮顺带确认可用的输入：`init` 位置有 16 个可转跳的联网域
  —— 这对"从 init 触发某个服务再劫持其常驻映射页"这类做法**有用**（因为改的是已在跑的进程），
  但需要先确定哪个目标进程值得改。
- 已完成的、可以直接接着用的东西：`tools/verify_vendor_sepolicy.py`（可跑）、
  `tools/cil_query.py`（已验证输出与手查一致）、`docs/qemu-kit/harness/`（上轮真跑通）。
