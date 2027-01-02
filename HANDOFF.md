# 交接文档：NDL-W00 DirtyFrag 项目状态（2026-12-30）

读者：全新会话的 agent。假设你**什么都不记得**。
所有"已证"都注明了**证据来源**（我复算 / 报告方实测 / 未复核）。

## 0. 项目目标与当前硬结论

目标：在 HONOR NDL-W00（MagicOS 8.0 / Android 14 / GKI `5.15.149-android13-8`）上，
用已取得的 uid=0 + DirtyFrag 页缓存写，拿下 SELinux（permissive 或等效能力）。

**当前结论（三条独立支撑，不可绕过）**：

1. **运行时关 SELinux 必须先有内核任意写。**
2. **借域给不了"我们的代码 + 更大权限"** —— entrypoint 看文件标签，不看内容（§5）。
3. **permissive 唯一在桌面上的路径是内核写**；候选排序见 §6。

## 1. 输入材料与已确证指纹

上传件（工作区 `uploads/`）：`images.7z`(260MB)、`0.zip`(5 个 CIL)、
`NDL-W00-2026-12-29.md`(QEMU 报告 Q1–Q10)、`vmlinux.btf.tar.gz`(**空文件**)。

| 项 | 值 | 谁验的 |
|---|---|---|
| `boot.img` sha256 | `73147e2c5b358f3d…` | 我 |
| `vendor_boot.img` sha256 | `6716168e33634013…` | 我 |
| 抽出的 `Image` | `52443648 B`，`1ac5de3eb5de80b7…` | 我 |
| 设备自带真策略 `sepolicy` | `1588617 B`，`004850a8328a0d8f…e32ef`，v30/8 sym/7 ocon | 我 |
| 内核 banner | `5.15.149-android13-8-gc3acd08bd6a7`，clang **14.0.7**（Android r450784e），LLD 14.0.7，构建 2024-12-19 | 报告方 QEMU 日志；我确认 Image 里 `linux_banner` 是模板串，只能靠跑内核拿到 |

**提取方法（两个坑）**：
- `Image` = `boot.img[0x1000 : 0x1000 + kernel_size]`，`kernel_size` 在 boot 头 **+0x08**（不是 +0x2c）。
- `vendor_boot`/`init_boot` 的 ramdisk 都是 **LZ4 legacy**（magic `0x184C2102`）**不是 gzip**。
  legacy 块头只有 `[4B 压缩长度][数据]`，**无原文长度字段** → 必须试探 `uncompressed_size`
  （`python-lz4` 的 `lz4.block.decompress`）。解压结果 `11 块 → 84524032 B`，cpio **788** 条。
  → 现成工具：`tools/verify_vendor_sepolicy.py <vendor_boot.img> --expect`（我已修成可跑，5 项全 PASS）。

## 2. 内核 config（我已从 IKCFG 独立复解，7113 行，存档 `docs/qemu-results/NDL-W00-config.txt`）

```
判定性否定（我实测）：
  # CONFIG_PROC_KCORE is not set     → /proc/kcore 不存在，"kcore 写"是物理断，不是权限问题
  # CONFIG_DEVMEM is not set
  # CONFIG_SYSVIPC is not set        → msg_msg 堆喷不可用
  # CONFIG_POSIX_MQUEUE is not set   → 备选喷路也没有
  # CONFIG_SECURITY_SELINUX_DISABLE / _BOOTPARAM is not set
  # CONFIG_KGDB、# CONFIG_DEVCOREDUMP、# CONFIG_SECURITY_LOCKDOWN_LSM：均无
  # CONFIG_TMPFS_XATTR is not set    → guest 里不能用 tmpfs 打 SELinux 标签（影响 Q6 可信度）
判定性肯定（我实测）：
  CONFIG_SECURITY_SELINUX_DEVELOP=y  → sel_write_enforce 存在（但函数体内硬拒，见 §4）
  CONFIG_SLAB_FREELIST_HARDENED=y + RANDOM=y → 占位需要堆指针泄漏，光解决 cache 归属不够
  CONFIG_CFI_CLANG=y  SHADOW_CALL_STACK=y  ARM64_PTR_AUTH=y  ARM64_PAN=y  VMAP_STACK=y
  CONFIG_RANDOMIZE_BASE=y（KASLR 两轮都验证启用） CONFIG_DEBUG_INFO_BTF=y CONFIG_KALLSYMS_ALL=y
  CONFIG_GCC_PLUGIN_RANDSTRUCT 不存在 → 结构布局可复现
  CONFIG_POSIX_TIMERS=y  CONFIG_UHID=y  CONFIG_UNIX=y  CONFIG_TRACING=y
  CONFIG_PANIC_ON_OOPS=y → 失手即重启
  CONFIG_BPF_SYSCALL=y 且 # CONFIG_BPF_UNPRIV_DEFAULT_OFF is not set（内核侧很松，策略挡）
  CONFIG_STATIC_USERMODEHELPER=y  CONFIG_MODULE_SIG_FORCE=y  CONFIG_USER_NS is not set
```

## 3. patch 区域与载荷不变量（动这里之前必读）

```
region = libdfroot.so[0x1df10 : 0x1e0e0] = 464B（host 写死）
  [0x000,0x088)  可占用的 loader 槽
  [0x088,0x090)  宿主 u64，原值 0x4700000000000000 —— 抹掉它 = 1.4 的真机 panic 成因
  [0x090,0x1c8)  entry 块：代码(45 条 = 180B, CODE_END=0xb4) + 数据串流
  [0x1c8,0x1d0)  host 维护尾部
门禁 tools/check_payload.py（我已重写，且修了两个真 bug）：
  - 基线是 tools/baseline/libdfroot.v6.golden.so（取自发布件 1.2），按 README.json 的 sha256 验真，
    篡改基线直接失败不降级。原实现的基线候选第一项就是 APK 内那份拷贝 = 自己和自己比。
  - --selftest 三例（原样 PASS / 抹宿主字段 FAIL / 代码挪 1 字节 FAIL）必须绿。
  - 我修的第二个 bug：is_adr 掩码原写 0x1F000000，漏了 bit31(op) → 把 ADRP 当 ADR，"adr 落点"一直假阳性。
发布基线：1.2 与 1.5 的 libdfroot.so **同一个文件** 35aff9c97dc091da…（我逐字节核对）
```


## 4. SELinux 判定：哪些已证、谁证的

| 结论 | 证据 | 强度 |
|---|---|---|
| **`write("0")` → `-EINVAL(22)`，`write("1")` → 成功；值未变则提前返回** | ①我方 QEMU 真跑（真策略加载后 enforce=0→1→0 序列）②我方 capstone 反汇编 `img+0x935354`：`cbz w8 → mov x19,#-0x16` 出现在状态变更前，同函数算出的 `0x3343370` 正是 VM kallsyms 的 `selinux_state` ③报告方 Q1 | **强（两条独立）** |
| 开机默认 **permissive**（`enforce=0`） | 我方 QEMU 实测 `[baseline] enforce at boot = 0`；且 Image 内 `androidboot.selinux`/`selinux=` **count=0**、`SELINUX_BOOTPARAM` 未开 ⇒ vendor_boot cmdline 里那句 `androidboot.selinux=enforcing` 对内核无效 | 强 |
| **无任何域级 permissive** | CIL：`(attribute permissive)` 声明 0、`typeattribute X permissive` 0、`(permissive X)` 0；真策略二进制 `permissive` 串 count=0。**注意我曾错误撤回过一次**（见 §7-2） | 中强（依赖未展开的 attribute 判定，报告方 sesearch 未复核） |
| 真策略全策略 **0 条** `security:load_policy` / `setenforce` | 报告方 `sesearch`。**我未能复核**（沙箱装不上 setools/libsepol，自解 avtab 失败） | 报告方实测 |
| `u:r:kernel:s0` 在 enforcing 下 `setexeccon` 全线 `-13 EACCES`，审计 `permissive=0` | 我方 QEMU 实测 | 强 |
| `init` 有 `process setexec` + 到 16 个联网域的 `typetransition` | CIL 交叉核对（netdomain 100 ∩ init 可转跳 162 = `adbd bastetd dhcp distributed_net drmserver dumpstate emcomd mdnsd mediadrmserver mediaserver mtp netd racoon update_engine vendor_dpmd vendor_wfdservice`），与报告 Q2 运行时结果吻合 | 强 |
| **借域不可行**（给我们的代码） | entrypoint 检查文件标签而非内容；`execve` 会从块设备重读程序页，而 DirtyFrag 改的是已常驻页；且所有可写标签里**只有 `shell` 自己能 execute**（含 `execute_no_trans`）| 强（策略语义推导）；页缓存语义那一格我在真 QEMU 里**没实测** |

## 4b. 2026-12-30 Q15 追加（真固件 QEMU 实测，详见 docs/qemu-results/Q15-BORROW-VERDICT.md）

- **ramfs 支持 `security.selinux` xattr**（我方实测 `set=0`，`getxattr` 回读到完整标签）
  ⇒ Q6 的打标可信。**更正我自己**：我曾因 `# CONFIG_TMPFS_XATTR is not set`
  怀疑 Q6 的 `setxattr ret=0` 不可能 —— 方向错了，ramfs 与 tmpfs 的 xattr 路径不同，
  不该用 tmpfs 的 config 去否 ramfs 的实测。
- **打标只能在 permissive 阶段做**：enforce=1 后 kernel 域连 `create` 都是 EACCES(Q14)。
  实验顺序必须"先建资源、后置 enforcing"。
- **kernel 域无任何 setexec**：五种目标（含 init 自己）全部 -13 EACCES，真策略 enforce=1 下复现。
- **`exec` 一个被打成 init_exec 的副本并不会落到 init 域** —— 策略里没有
  `typetransition kernel init_exec process init`（只有 init→其它域 162 条），
  无 trans 规则则不切域。我一度把 `[hop] code=0` 读成"已进入 init 域"，是错的。
- **T3（execve 读页缓存还是块设备）未获答案**：`/pc_test` 第一次 exec 就 EACCES(113)，
  页从未加载过，"两次结果一致"没有区分力。已标注作废，不用它做证据。
- 载荷判定：**借域能进那些域，但只能跑 vendor 自己的二进制**（entrypoint 绑标签）；
  要跑我们的代码必须写 `/system`|`/vendor`（只读+AVB）或劫持**已在运行**的目标进程
  （后者与 v6 等价，拿不到新权限）。⇒ 不存在"只改载荷就能拿到 permissive/等效能力"的方案，
  仍然只有内核写。

## 5. CVE 候选排序（详见 `docs/CVE-FILTER-20261229.md`、`docs/qemu-results/Q12-RESULTS-20261229.md`）

| 名次 | 候选 | 状态 |
|---|---|---|
| **1** | **CVE-2026-53361** AF_UNIX `__unix_gc()` vs `recv(MSG_OOB)` UAF | **前置已我方实测成立**：真内核下 `send/recv(MSG_OOB)` 均返回 1。`unix_stream_recv_urg` 符号在 Image，补丁指纹 `"Attempted MSG_OOB"`/`gc_in_progress` 各 0 次。有公开 HONOR YLP-W00 验证记录。原语落 `kmalloc-N`，绕开 Q10 的 fclone 归属死结 |
| 2 | CVE-2026-143204 TCP role-switch | 未修证据：`unhashed_state`(新增字段) 0 次 + 报告 Q3 行为 `listen->0`。**我自己在 QEMU 里没复现成功**（initramfs 未配 lo，得 ENETUNREACH=我的环境缺陷） |
| 3 | CVE-2026-98260 POSIX CPU timer | 子系统在（`posix_cpu_timers_exit` 存在、`POSIX_TIMERS=y`）。竞争型，但 **uffd 可用**故可做成确定性 |
| 4 | CVE-2026-143466 IPV6_ADDRFORM | 未修（选项仍在）。已连接态那一格我没测到（同上 lo 问题） |
| ✗ | 99491 wacom | 代码在但平板无该设备，够不着 |
| ✗ | CVE-2026-98260 的 msg_msg 变体 / 一切 msg_msg 喷 | `SYSVIPC` + `POSIX_MQUEUE` 双双未开（我实测） |
| ✗ | rxrpc / io_uring 家族 | 前者子系统不在（单串不算），后者按 task_work 语义判死 |
| **★** | **CVE-2026-43499 GhostLock** | **2026-12-31 推翻此前几何判死**：官方提取器与自编译版对 `boot.img`/`init_boot.img` 输出 66/66 字段一致，给出 `remove_waiter@0x17c7ae8 still uses current` 与 `multicast_waiter` 全几何；同族 NDL-W09 / HONOR 400 有已验证记录。本设备 profile 见 `docs/ghostlock/`，仍标 `unverified candidate`（缺 struct_slab_cache、无 fallback、需内核基址与 MAC 可达性在设备上确认） |

**关键版本推论（最硬）**：`5.15.149` + 2024-12 构建 + ASB 2024-12 的内核**不可能**含 2026-* 的回补。
⚠ 判据方向：修复版本**晚于**本机 = 本机**未修**（我曾读反，已在 §1c 改正）。

**重要修正**：`userfaultfd` 在 **init 位置可用** —— 我方 QEMU 实测 `userfaultfd -> fd=3 errno=0`，
尽管 `vm.unprivileged_userfaultfd=0`（判据是 `sysctl==0 && !CAP_SYS_PTRACE → EPERM`，PID 1 有该 cap）。
我此前写"uffd 被 sysctl+策略双重挡死"是**错的**（那次 EPERM 来自无 cap 的上下文）。

## 6. Q5 的偏移：仍未复核，且有来源疑点

- 报告给：`selinux_state.enforcing +0x0`、`.policy +0x68`、`selinux_policy.policydb +0x8`、
  `policydb.permissive_map +0x230`、`ebitmap_node{next+0x0, maps+0x8, startbit+0x38}`。
- **我只复核到头部数值**（`hdr_len=24 type_len=3508524 str_len=2472397`、位置 `Image+0x241FC64`），
  顺序解析 `btf_type` 到第 8–9 个类型就出现非法 `name_off`。修掉自己 3 个 bug 后仍不通。
- **来源疑点（很可能致命）**：magic 是 `0xEB9F`（split/BTF_EXT）。我这边沙箱与 Pi 4B 是同族内核
  `5.10.134-013.10.2.kangaroo.al8`，它的 `/sys/kernel/btf/vmlinux` **头字节完全相同**
  (`9f eb 01 00 18 00 00 00`)，而其中 `selinux_state`/`ebitmap_node`/`policydb` 各 **0 次**（没编 SELinux）。
  ⇒ 报告 Q5 可能读了**宿主内核**的 BTF。
  **判据**：`grep -c get_selinux_enforcing_from_kernel /proc/kallsyms`（Honor 必有，我在 Image 反汇编到）、
  `grep -c selinux_state <guest BTF>`、以及 `task_struct->init_task` 应为 `11760`。
- **别再做的事**：回传裸 BTF blob 让我自己解 —— 已证明浪费时间。要 `bpftool btf dump … raw` 的**文本**。
- ⚠ 该偏移来自 **5.15**，**不能**给 PR #4 的 BZH-W30 **4.14.116** 背书。

## 7. 我（协作方）已犯的错，接手者别重犯

1. **不读基线就测 enforce**：直接 `write("0")` 得 errno=0 会误判"硬拒失效"，因为开机是 permissive（0→0 提前返回）。
2. **过度撤回**：我曾用 `installd` 的 `permissive=1` 推翻"无宽容域"。错——审计行 `permissive=`
   是 `!enforcing || 域级 || 上下文` 的合成值，全局宽容时恒为 1。
3. **假成功当结论**：宣布"本机 BTF 已校准"其实基准里根本没有 SELinux 结构；
   宣布"Image kallsyms 名字表不可静态解析"过强——**名字都在**（`unix_stream_recv_urg` 等），
   不可解析的只是"名字→地址"配对表。
4. **`.replace()` 没匹配上却当真改了**：改文档/代码后**必须 grep 验证目标串真进去了**。
   我因此用旧二进制得出过一次假基线。
5. **cpio 填充算成 `len(hdr)%4`**：newc 头 110 恰好整除 4，等于漏填 → `Unable to mount root fs`。
   正确是 name+NUL 之后整段对齐 4。`mkits.py` 现在会把自己解回来逐字段校验。
6. **syscall 编号用 x86_64**：`userfaultfd` aarch64 是 **282**（323 是 x86_64）、`bpf` 是 **288**（439 是 x86_64）。
   用错会得到**假的 ENOSYS**，我据此差点写下"uffd 没编"。
7. **CIL 关键字**：`typetransition`（**无下划线**）；写成 `type_transition` 得到假的"无转跳规则"。
   还有：规则的**源和对象两侧都可能是 attribute**，只匹配类型名会漏掉 `netdomain`/`app_data_file_type`。
8. **AArch64 的 `LDADD/STADD` 没有 offset 寻址形式**（只有 `[Xn]`）。按 `ldadd _, [x?, #0x1ac]` 去搜
   必然 0 命中 → 那是**搜法无效**，不是"指令不存在"。编译器会先 `add x8,x?,#0x1ac`。
9. **判据方向**：修复版本晚于本机版本 = **脆弱**，不是不适用。

### 7b. 新增纪律（本轮两次教训）

10. **搜不到 ≠ 不存在**：我先是 `kernel:kernel_module` 查 0（其实 CIL 用了 `_33_0` 后缀类型名），
    又拿"Image 里 kgsl=0 次"判无 GPU 驱动（其实 .ko 在 vendor 分区、且我只看了 vendor_boot）。
    **凡是要用"0 次/无规则"支撑一个否定结论，必须先回答三问**：
    关键字拼写对不对？类型名有没有版本后缀？我该看的分区/文件在手上吗？
11. **只查 file/dir 就下"借域死路"的结论是错的** —— SELinux 的设备访问走 `chr_file`/`blk_file`，
    网络走 `tcp_socket` 等，属性侧还有 `netdomain` 这类 attribute。查权限必须**按类别穷举**。


## 8. 交付物清单（全部已在 origin/main）

- `tools/verify_vendor_sepolicy.py` — 从 vendor_boot 抽 sepolicy 并核对（可跑，5 项 PASS）
- `tools/cil_query.py` — CIL 权限查询（`trans/grants/entrypoint/exec`），已对照手查验证
- `tools/check_payload.py`（重写）+ `tools/baseline/{libdfroot.v6.golden.so,README.json}`
- `tools/extract_boot.py`、`tools/check_apk.py`
- `docs/qemu-results/NDL-W00-2026-12-29.md`（报告 Q1–Q10 + 附录 A/B/C，附录由我改写并标注未复核项）
- `docs/qemu-results/{MY-QEMU-Q11-2026-12-29,Q12-RESULTS-20261229,VERIFY-Q10-kernel-write}.md`
- `docs/{CVE-FILTER-20261229,BYPASS-STATIC-PROOF,PAYLOAD-BORROW-DESIGN(已标作废),PAYLOAD-BORROW-VERIFY,OFFLINE-KCORE-KERNEL-ACCESS}.md`
- `docs/qemu-kit/harness/{init.c,mkits.py,q11_shell_borrow.c,q12_cve_probe.c,build_initramfs.py,run-harness.sh,README.md}`
- `docs/LOADPOLICY.md`、`docs/kernel-images-analysis.md`(§1c)、`README.md`、`SECURITY.md`
- 1.6 产物 `app/dist/xyz.mrjiang32.mtroot-1.6.apk` `sha256 3e4623b710d2984e…`（**真机未验、未发 release**）

## 9. 建议的下一步（按性价比）

1. **回答 Q5/Q6 来源疑点**（零成本、一句话就能定）：确认那次 QEMU 的 BTF 与打标是在
   Honor `Image` 下还是宿主 Debian/al8 内核下。若搞混，`#3` 的整张偏移表要重做。
2. **静态查出"下一个劫持目标"**：从 `vendor ramdisk` 的 `*.rc` service 定义里，找出 §4 那 16 个联网域中
   **哪些进程真的长期常驻**，再看它们映射了哪个可替换的库 ctor（v6 的打法是改**正在运行**的进程，
   这条对页缓存写是有效的）。纯离线，不需要设备。
3. **shell 域有没有 `process setexec`——仍然空着**（Q11 只测了 kernel 域）。设备回来第一件事测这个。
4. 若走 53361：先 `bpftool`/文本 BTF 定 `selinux_state` 尺寸与 `permissive_map` 位置，
   用 uffd 把竞争做成确定，再谈触发；每次失败都是重启。
5. `kptr_restrict` 实测值未知（我只在 QEMU 里读到 0）；真机 `cat /proc/kallsyms` 能否给地址，需要设备。

## 10. 协作与安全注意

- **一个 classic PAT（repo+workflow）曾在对话里明文出现多次** → 立即 revoke，
  换单仓 fine-grained（`contents:write` + `pull_requests:write`）。
- GitHub merge 端点必须 **PUT**（POST 返回 404）。
- 提交作者按用户要求统一为 `Andrew M. Pines <me@mrjiang32.xyz>`。
- 沙箱事实：**`/tmp` 与 `$HOME` 会在工具调用之间被清空**（apt 装的包也随之丢失，`/home/user/tc`、
  `/tmp/vb`、`/tmp/wd*` 都消失过，磁盘 86%→70% 即是证据）。
  → 长活的东西请放在**工作区** `/workspace/<session>/work/` 或 `output/`；
  QEMU 那套要复用得每轮重装（`sudo apt-get install -y qemu-system-arm gcc-aarch64-linux-gnu`，2.9GB 够）。
  → **别在 `$HOME` 里留唯一副本**。
- 本环境无 `/dev/kvm`、2 核；用户手上有 Pi 4B（真 KVM，原生 aarch64，可板载编译）。
- 外部"agent 报告"的内容一律先当**待复核转述**：本项目里报告方的 Q5/Q6 各有一处我需要质疑，
  而我自己的初判也错过多次（§7）。文件层面的东西（哈希、config、CIL）一律自己复算。
