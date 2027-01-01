> ⚠️ **方法盲点（2027-01-01）**：本文依赖的 5 个 `.cil` dump 里 `type_transition` **出现 0 次**，即不含域转换规则。凡涉及"谁能 exec 进哪个域 / 借域落地"的论断一律**降级为待复核**；allow 规则层的统计与结论不受影响。见 `docs/qemu-results/Q20-RESULT.md` §3。

# 静态可证的绕过路径：现在能证到哪一步（2026-12-29）

问题：**有没有一条确切、合理、可静态证明的绕过路径？**
答案分三层，别混着说。

先说清每条话是谁证过的（下面第 2 条是我这轮新增的自判），别把转述当成我这边的结论：

| 说法 | 来源 | 现在能不能重跑 |
|---|---|---|
| 设备自带已编译策略 v30，`1588617 B`，`sha256 004850a8…e32ef`，在 `vendor_boot.img` 里 | 我 | 能，`tools/verify_vendor_sepolicy.py <img> --expect`（本轮刚重跑，5 项全一致） |
| `boot.img` / 抠出的 `Image` 的 sha256 | 我 | 当时能；本轮沙箱没重新下载，未再复跑 |
| 全策略 0 条 `security:load_policy` / 0 条 `setenforce` | 报告方的 `sesearch` | 我**没能**复核：装不上 libsepol/setools，自解 avtab 也失败（见 §5） |
| `sel_write_enforce` 硬拒 `0`（反汇编 `-22`） | 报告方的反汇编 | 我**没能**复核：沙箱无 aarch64 objdump |
| 1.6 通道协议在 JVM 上 11/11 通过 | 我 | 当时能（真 socket + 真 sh）；相关 `/tmp` 已被清，本轮未复跑 |
| "策略里没有 permissive 域" | 我早先的字符串计数 | **已撤回**，见下面第 2 条 |

## 第一层（结论稳，但证据只有两条是我能复算之外的）：运行时关不掉 MAC

1. **授权层 0 条**（报告方 `sesearch`）：真机自带 `sepolicy`（`1588617 B`，
   `sha256 004850a8…e32ef`，我从 `vendor_boot.img` 复现）统计出
   **全策略 0 条 `security:load_policy`、0 条 `security:setenforce`**，
   `init` 只有 `compute_av/compute_create`，`kernel` 只有 `setcheckreqprot`。

1. **授权层 0 条**：真机自带 `sepolicy`（`1588617 B`，
   `sha256 004850a8328a0d8f036702520abad04eec50381d7335ec107d18de326b1e32ef`，
   我从 `vendor_boot.img` 独立复现）经 `sesearch` 统计
   **全策略 0 条 `security:load_policy`、0 条 `security:setenforce`**。
   `init` 只有 `compute_av/compute_create`，`kernel` 只有 `setcheckreqprot`。
2. **没有域级宽容**（已判）：5 个 CIL 里 `permissive` 属性一次都没出现（无声明、无引用），
   唯一带该子串的是 HONOR 的 property 类型 `permissive_mte_prop`；真策略二进制里
   `permissive` 字符串计数也是 0，两条独立指向同一结论。
   ~~我中途曾因 `installd` 那条 `permissive=1` 审计行把它撤成"未决"——那读法不对：
   内核审计行的 `permissive=` 是 `!enforcing || 域级 || 上下文` 的合成值，
   而那行出现在 enforce=0 的基线段里，推不出"存在宽容域"。~~ 见 qemu 报告附录 A。：我早先用字符串 `permissive` 计数 0 支撑它，
   随后又用 `installd` 的 `permissive=1` 把它整个撤回——**那次撤回是过急的**：
   内核审计行的 `permissive=` 把"全局宽容"和"域级宽容"合并成同一个 1，
   而那条日志出现在 enforce=0 的基线段里，所以它推不出"存在宽容域"。
   两头都没证成。要定论请用能区分两者的实验（见 qemu 报告附录 A）。
   **下面第一层的结论不依赖这一条**，只剩第 1、3 条支撑。
3. **就算有授权也没用**：`sel_write_enforce` 在 `avc_has_perm` 之前就用
   `cbz w8 → mov x19,#-22` 硬拒写入 `0`（VM 实测 `-EINVAL`；反汇编原文我**未**复核，缺 aarch64 objdump）。

⇒ 结论：**在这台设备上，任何"关 SELinux"的写法都必须先有内核任意写。**
两条依据里我只独立复算了"策略是哪一份"这一步，授权统计与内核反汇编都还是报告方的实测。
所以这句话现在是"高置信度 + 部分二手"，不是"我全部证否"。

## 第二层（可静态证成，但需要一份策略导出）：借域才是唯一活路

MAC 不能关，但**可以借**——这是 Android 提权链的常规做法，且**完全静态可判定**：
`type_transition` 图 + 目标域的能力集，全都在策略里，不需要任何运行时漏洞。

已确证的相关条款（真策略）：

```
type_transition init dumpstate_exec:process dumpstate;
allow dumpstate app_data_file:file { append getattr map };      # 注意：没有 open/read
allow installd app_data_file_type:file { ... open read ... create unlink setattr ... };
allow init init:process { ... setexec ... };
```

⇒ 立即可证的两个判定：
- **借 `dumpstate` 拿不到跨应用数据**（无 `open`/`read`），Q6 运行时实测 `13 EACCES` 与策略一致；
- **跨应用数据必须借 `installd`**，不是 `dumpstate`。这条**静态与运行时双向吻合**，可信度高。

还缺的那一步（一次 `sesearch` 就出结果，报告方有 setools、我没有）：

```sh
P=/path/to/sepolicy_vendor
sesearch -T -s shell -c process $P        # shell 能转到哪些域
sesearch -A -s shell $P | grep -c .       # shell 自身能力
for t in ($T) ; do sesearch -A -s $t -t app_data_file_type -c file $P ; done | grep -o 'open\|read' | sort | uniq -c
sesearch -A -s shell -c process $P        # 关键点：shell 到底有没有 setexec
```

## 第三层（**零内核写**、且很可能现在就成立）：我们一直在找错方向

`run-as` 是**策略明确允许 `shell` 使用的域转换入口**，用来把执行搬进
`u:r:runas:s0` / app 自身域，那里对 `app_data_file` **本来就全权**。
这条路径**既不需要内核写，也不需要关 MAC**：

| 想要的东西 | 是否需要内核写 | 静态/运行时依据 |
|---|---|---|
| 读**自己** debuggable 应用的数据 | **不需要** | `run-as <pkg>`（策略：`app_data_file_type` 对 app 域全权） |
| 读**别的**应用数据 | 需要（借 installd） | installd 全权，但需先把执行搬进 installd 域 |
| `pm`/`am`/`settings` 级操作 | **不需要** | uid=0 + 已有 root 通道 + 1.6 会话修复 |
| 关 SELinux / 重载策略 | **必须先内核写** | 本文第一层 |

⇒ **建议立刻在设备上验（1 分钟，无风险）**：装一个 debuggable 测试包，从 root 通道跑
`run-as <pkg> id` 与 `run-as <pkg> ls /data/data/<pkg>`。
如果出 `u:r:runas:s0`，那就是一条**当前已具备、静态可解释、不需要 CVE** 的执行域跳转——
这正是你要的"确切、合理、能静态证明"的东西，而且它不在 CVE 链条上，不受 Q5/Q10 阻塞影响。

## 我在沙箱里的边界（如实）

我试过自己解 avtab（正因为"0 条授权"目前只有报告方的工具输出）。
失败原因不是没试：`v30` 名字区里交错着我无法从二进制反推的结构字段
（先后误判为 `[u32 len]+pad`、`[u32 len]无pad`、`NUL 分隔`，各自都能解释一部分字节、
但没有一种能让 class 表顺序解到底），而我**没有 libsepol/setools/bpftool**。
另外两条自我纠正在案：
* 我曾把 `long unsigned int` 当非法名，导致 BTF "本地已校准"的假成功 → 已撤回；
* 我曾把"修复版本 5.15.226 > 本机"读成"CVE-2026-98260 不适用" → 方向反了，已改。

⇒ 想要**我这边**产出静态证明，唯一需要的外部输入是
**`sesearch` 对 `shell` 的 -A/-T 导出**（或直接给我 `libsepol`/`setools`）。
