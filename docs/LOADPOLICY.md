# 任意读写之后的 SELinux：本机的最终结论是**运行时关不掉**


> **2026-12-29 更新（QEMU 报告 + 仓库侧独立复核，见 `docs/qemu-results/NDL-W00-2026-12-29.md` 附录 A）**
> 真机自带的**已编译二进制策略**已定位并可复现：`vendor_boot.img` → LZ4 legacy ramdisk `@0x1000`
> → cpio 788 条内的 `sepolicy`（`1588617 B`，`sha256 004850a8…e32ef`，v30 / 8 syms / 7 ocons）。
> 复核脚本：`tools/verify_vendor_sepolicy.py <vendor_boot.img>`，`--expect` 比对参照值。
> 它只做文件层面的提取与哈希核对，**不会**判定某权限是否被授予（那需要 sesearch 或解 avtab）。
>
> 一条**成立**的依据：`security_load_policy(1588617) -> ret=1588617` 说明该内核接受这份策略，
> 于是"改策略再运行时 load"在格式层是通的，卡点回到授权层。
>
> 一条**已被我撤回**的依据：我曾写"真策略里字符串 `permissive` 出现 0 次 ⇒ 无 permissive 域"。
> 这读法不成立 —— 编译后的策略用 type 的 flags 位表示宽容域，字面名一般不保留；
> 而且同一份报告的运行观测里 `installd` 域出现过 `permissive=1`。设备上有宽容域，只是借不到手。
>
> 一条**未证伪、必须优先补做**的事：`load_policy` 这个权限名在真策略里**出现 1 次**，
> 但"是否有条款把它授给某个域"需要解 avtab（或 `sesearch -C security -p load_policy`）。
> 0.zip 的 CIL 分析给的是 0 条授权，那 ≠ 真策略二进制里没有 —— 本文件的 §0 定论在这一点上
> 措辞过强，等 avtab 结论出来再定。
>
> 另一条**主因更换**：`setenforce 0` 的 `Invalid argument` 现在有了机制级证据
> （VM 内实测 `-22 EINVAL` + 报告给出 `sel_write_enforce` 中 `cbz → mov x19,#-22` 的反汇编；
> 反汇编原文仓库侧未能独立复核，见附录 A 第 2 项）。也就是说**即使拿到
> `kernel:security { setenforce }` 授权也关不掉** —— 与 `CONFIG_SECURITY_SELINUX_DEVELOP=y`
> 并不矛盾：该开关只决定 `sel_write_enforce` 是否存在，厂商可在函数体内硬拒。

## ⚠️ 本文档的定论已按 device kernel config 重写（见 `docs/kernel-images-analysis.md`）

本节多处写着"`CONFIG_SECURITY_SELINUX_DEVELOP=n` ⇒ `struct selinux_state` 没有 `enforcing`
字段、`sel_write_enforce` 是 NULL"。**这是错的。** 从 `boot.img` 里解出的真实 config 是：

```
CONFIG_SECURITY_SELINUX_DEVELOP=y        ← 字段存在，sel_write_enforce 存在
CONFIG_SECURITY_SELINUX_BOOTPARAM 未设置  ← 不能用 androidboot.enforcing / enforcing=0
CONFIG_SECURITY_SELINUX_DISABLE   未设置  ← 不能整体 disable
```

所以定论要这样修正（**结论不变，因果链变**）：

| 说法 | 修正后 |
|---|---|
| "非 DEVELOP 内核里 enforce 节点根本没有 `.write`" | **不成立**：`.write` 在。真机 `setenforce 0` 报 `Invalid argument` 的确切成因**我未验证**（`avc_has_perm` 失败应给 `-EACCES`；`-EINVAL` 只来自 `*ppos != 0` 或 `sscanf` 失败），**不要再把 EINVAL 当'节点不存在'的证据** |
| "`struct selinux_state` 里没有 `enforcing`，写它是空操作" | **不成立**：字段在。DFRoot 那招 `enforcing=false` 在这台机器上**结构上可行**，缺的只是"能改内核内存" |
| "运行时关 SELinux 不可能" | **仍然成立，但理由只剩策略层**：本机合并 CIL 里 `kernel:security` **0 条 `setenforce/setstat/load_policy` 授权**（AOSP `public/domain.te` 也是 `neverallow * kernel:security {setenforce load_policy}`），加上 `SECURITY_SELINUX_DISABLE` 未开 |
| "1.4 的 loader 顶多返回 EACCES，不可能 panic" | **不成立**：panic 的真实来源是宿主 `+0x88` 字段被覆盖导致 patch 目标算歪（见 §7.5），与 setenforce 无关 |

**净结果**：运行时"关掉"SELinux 依然不可能（没有授予，也没有 disable 通道）；
但**一旦拿到内核写**，`enforcing` 这个字节本身就是可用目标——这反而让"内核写 → 关 MAC"这条路线
比我原先描述的更容易（不必非去改 `permissive_map` 位图）。内核写候选见
`docs/kernel-images-analysis.md` 与 issue #3。

---


> ⛔ **§0 定论（源码级，2026-12-28）**
>
> `aosp-mirror/kernel_common android13-5.15-lts: security/selinux/selinuxfs.c`
>
> ```c
>  137: #ifdef CONFIG_SECURITY_SELINUX_DEVELOP
>  138: static ssize_t sel_write_enforce(...)     // 写实现只在这个 config 下存在
>  194: #else
>  195: #define sel_write_enforce NULL            // 非 DEVELOP 内核：enforce 节点没有 .write
>  631: avc_has_perm(..., SECCLASS_SECURITY, SECURITY__LOAD_POLICY, ...)   # 写 load 不看 config
> ```
>
> `platform/system/sepolicy android14-release`
>
> ```
> public/domain.te:379:  neverallow * kernel:security load_policy;    ← 运行期谁都不可重载策略
> public/domain.te:385:  neverallow * kernel:security setenforce;      ← 运行期谁都不可改 enforcing
> public/kernel.te:55:   allow kernel selinuxfs:file write;            ← 仅 kernel 域可写 selinuxfs 文件
> public/domain.te:246:  allow domain selinuxfs:dir search; + getattr  ← 普通域只能 search/getattr
> ```
>
> 于是本机成立的话是：
>
> 1. **`write("/sys/fs/selinux/enforce","0")` 在任何域都必然失败**——`neverallow *` 使任何 allow 都不可能存在；
>    若非 DEVELOP 内核，甚至连 `.write` 都不存在（这正好解释 v6 里 `setenforce 0` 报的
>    `Invalid argument` = `-EINVAL`；我当时把这条解释成"读不到值"是错的）。
> 2. **§3/§4 的 `load_policy` 方案（写 `/sys/fs/selinux/load` 注入 permissive shell，再回写
>    `enforce=1`）同样作废**：`neverallow * kernel:security load_policy`，运行期不存在合法重载路径
>    （开机那次是 init 在 `selinux_initialized()==false` 时做的）。
>    → 结论：`exploit/load_policy.S`、`payload_v7.S` 的 Tier-1/Tier-2、以及为它准备的
>    `mkloader.py` v9 loader **全部不再有存在意义**，我不会拿它们去占用真机试错次数。
> 3. 因此**唯一还能走的方向是 §11：把交付进程放进一个本来就 permissive / 本来就有权的域**
>    （`(typeattribute X permissive)` 与 allow 规则不受上面两条 neverallow 约束，
>    荣耀自己留了一批这种域），这是"绕过判定"，不是"关掉开关"。
>
> 下面 §1~§10 是当时的推导过程，保留作为记录；凡涉及"能关 enforce / 能 load_policy"的判断，
> 一律以本 §0 为准。

---

# 下一道门：从 **init 域**用 `load_policy` 改动静策略（不装模块）

> 状态：**设计 + 脚手架，未经真机验证**。v6 的 `uid=0 / u:r:shell:s0` 实测结论不变。
> 这份文档只解决一个问题：在 `CONFIG_MODULE_SIG_FORCE=y`、`CFI_CLANG`、`SHADOW_CALL_STACK`、
> `USER_NS=n`、GhostLock 几何判死的前提下，还有没有一条**不需要内核任意写**的路能把
> SELinux 从"拦我"变成"只记日志"。答案只有一个候选：`/sys/fs/selinux/load`。

---

## 1. 为什么这条路是唯一自洽的

页缓存写原语（DirtyFrag）改的是**文件页**。内核的 SELinux 状态不在任何文件页里：

| 想改的东西 | 位置 | 本机能碰到吗 |
|---|---|---|
| `selinux_state.enforcing` | `.data..ro_after_init` / 全局数据 | ❌ 非文件页，页缓存原语够不到 |
| 内核 `.text`（patch `avc_has_perm`） | 只读代码段 | ❌ 同上 |
| `sig_enforce` | 全局数据 | ❌ 同上 |
| `policydb` / permissive_map | 内核堆（policy blob 的副本） | ❌ 堆 + randomize_layout |

**结论：DFRoot / DirtyPipe-Android / DFReroot 全部必须先拿到"内核态执行"（LKM），
而本机拿不到 LKM。** 所以任何"改内核内存"的方案在这台机器上都是死路，
剩下的唯一入口是 **SELinux 自己提供的合法接口**：

```
写 /sys/fs/selinux/load  →  需要调用方的域拥有 kernel:security load_policy
```

AOSP 对它的约束是 `neverallow { domain -init -recovery } kernel:security load_policy;`
——**例外名单里的 `init` 才是被 allow 的那个**（init 在 `selinux_initialize()` 里就是这么加载策略的）。
→ 本机已实测确认，见 §2 实测结果。
而我们的 shellcode **本来就跑在 `u:r:init:s0` 里**（`gettid()==1` 那段）。

⚠️ 同理还有 `setenforce`：AOSP 也把它留给 init（新版策略里权限名可能是 **`setstat`** 而不是
`setenforce`）。**诊断报告里 "无 SELINUX_DEVELOP / 策略无 setenforce" 这条结论是站在
`u:r:shell:s0` 测出来的（见 `docs/log_evidence.txt` L40–45），属于无效测试。**

## 2. 先做验证（⚠️ 已被 §0 取代：结论是没有任何域具备这两条权限），再写一行 shellcode（全部离线/PC 侧，5 分钟）

用仓库已有的 `precompiled_sepolicy` / `plat_sepolicy.cil` / `vendor_sepolicy.cil`。

```sh
# (a) init 到底有没有 security 权限？注意别只 grep setenforce
docker run --rm -it setools sesearch -A -s init -t kernel -c security precompiled_sepolicy
#   期望看到 { load_policy setenforce setstat ... }；空 = 这条路结束，回到报告原结论

# (b) 写 selinuxfs 节点的 file 权限（load_policy 检查通过还要能 open/write 那个文件）
docker run --rm -it setools sesearch -A -s init -t selinuxfs -c file precompiled_sepolicy

# (c) 参考：谁能 module_load（说明为什么必须 vendor_modprobe，我们不用它）
docker run --rm -it setools sesearch -A -c security -p load_policy precompiled_sepolicy

# CIL 文本兜底（无 setools 时，但注意 neverallow/dontaudit 不进二进制，会漏判）
grep -nE 'kernel:security' plat_sepolicy.cil vendor_sepolicy.cil | head -30
```

### ⚠️ 更正：下面这两行不是设备 dump，是我的推断（当时误标"实测确认"）

```
(allow init kernel (security (setenforce setstat load_policy ...)))     ← 假设，未证实
(allow init selinuxfs (file (write getattr append map open read)))      ← 假设，未证实
```

后续对本机合并策略的检查给出的预测与之相反：

- `init` 在 `kernel:security` 上只有 `compute_av/compute_create/...`，**没有 `setenforce`/`setstat`/`load_policy`**
  → 1.4 的 `write("/sys/fs/selinux/enforce","0")` 会拿到 **EACCES**，SELinux 仍 Enforcing；
- `shell → init` 没有 `process transition` → 1.3 的 `setexeccon("u:r:init:s0")` 走不通（与真机 timeout 一致）；
- 但 `init → execve("/system/bin/sh")` **必然有权限**（v6 实测能起来并落在 `u:r:shell:s0`），
  所以"`init shell_exec:file` 无 execute/execute_no_trans"这条与 v6 事实矛盾 —— 很可能是
  **`-s init` 的查法漏了挂在属性（attribute）上的规则**，见 §2.1 重测清单。

结论：**§8/§9 里"1.4 能生效"的前提待重测**。唯一判据是 App 日志：

```
[i] 通道上下文: 0 u:r:shell:s0 Permissive     ← 有效
[i] 通道上下文: 0 u:r:shell:s0 Enforcing      ← init 没有 setenforce，本路线在本固件作废
```

好消息：v8 的交付逻辑与 v6 一字不差，所以**即使 loader 只是空转，1.4 仍然等于 v6**，
不会像 1.3 那样把通道弄没。

### 2.1 重测清单（别再靠 grep CIL 的属性名）

```sh
P=/sys/fs/selinux/policy            # 或你解出来的 precompiled_sepolicy
sesearch -A -s init -t kernel     -c security  $P
sesearch -A -s init -t selinuxfs  -c file      $P
sesearch -A -t shell_exec -c file $P | grep -E "init|shell"     # 从目标侧查，避免属性漏看
sesearch -T -t shell_exec -c file $P                            # 列出 transition
sesearch -A -t app_data_file   -c dir $P | awk '{print $2}' | sort -u   # 哪些域能读应用数据
sesearch -A -c capability -p dac_override $P | grep -E "shell|installd|profcollectd|runas"
sesearch -T $P | grep "init " | head -40                        # init 可达的全部域
```

## 3. Tier-2：PC 侧造一份改动过的策略（Tier-1 不需要这一节）

```sh
# 1) 取当前生效策略（任一种）
adb shell 'dd if=/sys/fs/selinux/policy' > live_policy      # 需要已有的 uid=0 shell
#   或者用固件里解出来的 precompiled_sepolicy（注意必须与**运行中**那份同源）

# 2) 注入规则（默认最小集，--permissive 可整体放开 shell）
./tools/mkpolicy.sh live_policy new_policy
#   内部就是 magiskpolicy --f live_policy --save new_policy ... 见 tools/policy.rules

# 3) 加 8 字节小端长度头（让 payload 从 mmap 头部直接读到精确长度，省一个 lseek）
python3 - <<'PY'
import struct, pathlib
b = pathlib.Path("new_policy").read_bytes()
pathlib.Path("new_policy.sized").write_bytes(struct.pack("<Q", len(b)) + b)
print(hex(len(b)))
PY
```

放置位置：**必须在触发前就位**，且要能被 init 读到、被 App 写过。
推荐 `/data/local/tmp/d/np`（`d` 由 v6 payload 的 `mkdirat` 创建，root:root 0755）。

```sh
adb push new_policy.sized /data/local/tmp/d/np    # 纯 adb 路线
# 或 MT Root 触发一次 v6 拿到 root shell 后：写文件 → 重启（/dev/df 每 boot 一次性）→ 触发 v7
```

> 用 `/data/adb/` 前先 `ls -Zd /data/adb`：多数固件上它是 `system_file` 而非
> `shell_data_file`，规则集不一样，别照抄 KernelSU 的习惯。

## 4. init 窗口里的动作序列（Tier-1 = `exploit/load.S`，Tier-2 = `exploit/load_policy.S`）

`payload.S` 的 464B 区域被上游 host 定死为 `0x1d0`，**没有空间塞新代码**
（尾部 8B 会被 host 覆写照成 `0x1d0-0x90=312B` 的预算）。所以把"额外的 144 字节"
从**区域头部的死数据**里拿回来：

```
region+0x00 .. 0x8f   ← 上游死常量（/dev/df、u:r:vendor_modprobe:s0、/vendor/bin/insmod
                        等字面量；我们的 v6 payload 用的是自己那份字符串，从没有引用这里）
                        ★ v7 把它换成 load.o 的代码
region+0x90 ..        ← host 的跳转落点（entry），保持不动 = v6 现状
```

`build.sh` 的 `PREFIX_LEN` 从 `0x90` 改成 `0`，按 `load.bin(补齐到0x90) + code.bin` 拼接；
code 侧只需三条指令找到它：

```asm
    adr  x8, .              // = region+0x90（本条指令地址）
    sub  x8, x8, #0x90      // = region+0x00 = load.o 入口
    blr  x8                 // 返回后继续 v6 流程
```

`load.o` 要做的（全部只用 x0–x12，**绝不能碰 x19–x30 与 sp**，因为我们寄生在 init 的
`basic_ostream::sentry` ctor 里）：

```c
int  f = openat(AT_FDCWD, "/data/local/tmp/d/np", O_RDONLY);
int  l = openat(AT_FDCWD, "/sys/fs/selinux/load", O_WRONLY);   // 需要 init 的写允许
void *p = mmap(NULL, n_from_header, PROT_READ, MAP_PRIVATE, f, 0);   // MAP_PRIVATE=0x02
write(l, (char *)p + 8, n_from_header);     // 跳过长度头；一次 write 必须给完整 blob
// 不做 munmap（省代码量；约 1–2MB 私有映射永久留在 PID 1，重启消失）
```

关键点：
- `sel_write_load` 走 `simple_transaction_get()` → **一次 `write()` 必须携带完整 blob**，
  所以用 `mmap` 而不是 read 循环；长度从头部 8 字节读，零 `lseek`。
- kernel 4.15 之后**没有**最大策略长度限制，2MB 量级没问题。
- 加载新策略后 **SID 表不变、规则表替换**，`shell`/`untrusted_app` 的数字 type 不变
  （magiskpolicy 只加 allow 边），已运行的进程在下次权限计算即生效（AVC 按 seq 失效）。
- 长度头/映射长度/文件三者任何一环错位 → 加载失败，内核**保留原策略**，不会变砖。

## 5. 风险与回滚（必须先读）

| 风险 | 说明 | 缓解 |
|---|---|---|
| **PID 1 被打死** | `load_policy` 持写锁期间若 oops/阻塞，init 主线程（tid==1，正是我们占着的那条）挂掉 → 整机重启或卡死 | 只在 init 窗口做 `openat/mmap/write` 三件事，**不 mmap `/sys`、不等待、不 `fsync`**；任何 fd<0 直接跳到 v6 原逻辑 |
| `write` -1/EINVAL/E2BIG | blob 长度不对 / 与运行策略同源校验失败 | 先 `dd` 校验头部 `len` 与 `sizeof` 一致；失败即等同没做 |
| **CTS/VBMeta 完整性检查** | 有些固件/MDM 会比对 `/sys/fs/selinux/policy` 的哈希，改动后触发告警 | 本机无 MDM 可接受；别在这台机器登录企业账号 |
| 规则写太宽 | `allow shell system_data_file:file *` 之类 | 见 `tools/policy.rules` 的最小集；用完就 reboot |
| 荣耀侧遥测 | MagicOS 有可能把 avc 事件外传（**待验证**，我没在本固件确认） | 用前 `pm disable-user --user 0 <updater/telemetry>` 或直接关 WiFi |
| 反复加载策略 / 全局 permissive | Tier-1 期间设备上**任何** app 都能借道提权 | 用完立刻重启；要长期用就走 Tier-2（写完 enforce 回 "1"） |

回滚：**重启即可**。策略写的是内核内存副本，分区一个字节都没动（这是这条路的最大优点——
比刷 boot / 装模块的安全边界好得多）。

## 6. 验收清单（做完这些才算通）

```sh
getenforce                                  # Tier-1 应输出 Permissive；Tier-2 故意保持 Enforcing
id -Z                                       # u:r:shell:s0（域没变，正常）
cat /proc/self/status | grep -i nodetect    # 无意义，跳过
ls -l /data/data/                           # ★ 真判据：以前必 EACCES
rm -f /dev/df && ls /dev/df                 # ★ dac_override 生效吗（v6 里这条被拒）
logcat -d | grep 'avc:.*permissive=1' | tail # 出现即 MAC 已被降级为记录
ls -la /data/local/tmp/d/                   # 能建/能写 = shell_data_file 规则到位
```

- **`rm /dev/df` 成功**（v6 的 signature failure）
- **`ls /data/data/` 有输出**
- **`avc: ... permissive=1`**（Tier-1 一定出现；Tier-2 只在 shell 域出现）

三条齐了就是成了；一条没有就是 §2 的 (a)/(b) 判定错了，别再往下投入。

## 7. 如果通了，下一步（按顺序）

1. 在 `tools/policy.rules` 补 `allow shell shell_exec file entrypoint;`（跑 /data 下的 ss
   h 相关 helper 需要）、`allow shell devpts:chr_file rw_file_perms;`（pty）；
2. KernelSU 仍然不可能（`MODULE_SIG_FORCE=y`）。想要"模块生态"就去 **APatch 的 eBPF** 或
   `load_policy` 之后 `allow shell self:capability sys_module` + 自己带**签名**？不可能 → 放弃；
3. 每次开机要重新触发（`/dev/df` + 页缓存），把 `rish_root.sh --status` 做成 Shizuku 启动项
   就是事实上的"持久化"，与 DFReroot 的 `packages.xml` 注入相比风险低一个数量级。

---

## 7.5 panic 根因（1.4 / v8，静态定位）

对比产物与原 v6 在区域 `+0x80` 起的字节：

```
原始 : +0x80 = 00·8 | 47 00 00 00 00 00 00 00 | 1f000039 010400f9 481680d2   (代码从 +0x90)
v8   : +0x80 = 00·16 | 08000010 084102d1 00013fd6                          (+0x88 被清零)
```

`.rela.dyn` 显示宿主持有 5 个指向本区域的指针：**`+0x00`(blob 起点)、`+0x88`、`+0x90`(entry)、
`+0x1c8`、`+0x1d0`**。也就是说 **`+0x88` 那个 `u64 = 0x47` 是引擎会读回的字段**，不是死常量。
v8 的 loader 占用了 `[0x00,0x90)`，顺手把 `+0x88` 抹成 0 → 引擎用被污染的字段继续计算
patch 目标/长度 → 经 ESP 页缓存原语写到错误位置 → **kernel panic**。
对照证据：1.3 一个头部字节都没碰，所以只是 `timeout`，没有 panic。

方法论教训（我犯的错）：我只验证了"**v6 的 shellcode** 没有 `adr` 指向头部"，就把头部判定为
可占用；但引用可以来自**宿主自身**且通过**重定位表**，不体现在指令里。所以区域空间必须按宿主
字段来定义，不能按 shellcode 的引用列表来定义。

**新增硬约束（已写进 `exploit/mkloader.py` 的断言）**：

| 范围 | 处置 |
|---|---|
| `[0x00, 0x88)` | 唯一可写入区（loader 62B ≤ 136B） |
| `[0x88, 0x90)`、`[0x1c8, 0x1d0)` | 宿主字段，逐字节保留（断言校验） |
| `[0x90, 0x1c8)` | entry 块（boot + v6 代码 + 数据），312B 上限 |

## 8. 已失败：v1.3 的"只改两个字符串"（真机 timeout）

```
[!] 启动失败：触发后 12345 无响应 … timeout: ERROR - check logcat & dmesg
```

原因三条，任一条都足以致命：

1. `p_ctx` 换成 `u:r:init:s0` 只有 **11 字节**，而 shellcode 里 `mov x2, #12` 写死按 12 字节写，
   多出的那个 `\0` 会进 `security_context_to_sid` 解析；
2. **init 域没有 `tcp_socket` 允许** —— 交付的 sh 必须先 `setenforce 0` 才可能起 `nc`，
   而 44B 的命令预算放不下 `绝对路径 + sh -i`；写 `setenforce 0;nc -s 127.0.0.1 …`
   又依赖本机 toybox 的 `-s`；
3. patch 落地区域正常、hook 正常触发、guard 已创建 → 本 boot 内不能重试。

## 9. 实作 v1.4（v8 payload）（⚠️ 前提不存在 + 引起 panic，见 §0/§7.5）：把 `setenforce` 放进 init 窗口，交付逻辑与 v6 一字不差

`exploit/mkloader.py`（不依赖任何外部汇编器；keystone 在本环境直接段错误）：

```
region[0x00..0x8f]  loader 62B：mov x0,#-100; mov x2,#1; mov x8,#56; adr x1,p_enf; svc;
                              adr x1,p_zero; mov x8,#64; svc; ret
                    → openat("/sys/fs/selinux/enforce",O_WRONLY) + write(fd,"0",1)
region[0x90..]      boot 12B(adr x8,. / sub x8,x8,#0x90 / blr x8) + v6 机器码逐字节 + v6 字符串
```

三个值得记下来的点：

* **`x2` 全程保持 1**（openat 的 flags 与 write 的 len 相同，`svc` 不改参数寄存器），
  所以 loader 既不需要额外 MOV，也不需要分支；openat 失败时 `write` 只会拿到 EBADF —
  **不解引用任何可疑指针**，这是寄生在 PID 1 主线程里的生死线。
* v6 代码整块平移 12B → 7 个 `adr` 的位移天然不变，**无需重定位**；
  `p_cmd` 缩短 12B（去掉内层 `sh` 的 `/system/bin/`，走 init 的 PATH）刚好换来 boot 的空间。
* 自检抓到我两个编码 bug：`adr` 的 immlo 只有 2 位（我按 3 位编码）、`blr` 的 Rn 在 bit9:5
  （我写成 `<<16`，会解成 `blr x0` 直接跳飞 init）。**没有这套反向校验就不要往 PID 1 里塞指令。**

判据（App 的 `probeContext()` 会自动打印）：

```
[i] 通道上下文: 0 u:r:shell:s0 Permissive
```

域仍然是 `shell`（v6 原样，不动它才起得来 nc），但 **SELinux 已经 permissive** ——
于是 `dac_override`/`sys_*` 可用、`/data/data` 可读、`rm /dev/df` 可删、Publish 可用。
若仍显示 `Enforcing`：`init` 的 `setenforce` 被荣耀额外拦（或被还原），此时走 §3/§4 的
`load_policy` 路线，或退回 `mtroot-1.2`（v6，只能当 Shizuku 级用）。

App 侧另加：检测到 Permissive 后用 `iptables` 把 `:12345` 收紧成仅回环（重启失效）。

> **Q7 已把上面那个开放项关闭**（2026-12-29，见 `docs/qemu-results/NDL-W00-2026-12-29.md` 附录 A.2）：
> 真策略里 `load_policy` 只是 `security` 类的**权限名**，`sesearch` 统计**全策略 0 条授予**
> （`security:setenforce` 同样 0 条），且 PR#1 的 `openat(/sys/fs/selinux/load)+write` 在
> `u:r:init:s0` / `u:r:shell:s0` enforcing 下均 `-13 EACCES`。
> 所以"抽真策略 → 加规则 → 运行时 load"这条路**在拿到内核写之前是死的**，
> 本文件主路线维持作废判定；我此前"名字存在所以要留活口"的谨慎是对的方向，结论现已被数据推翻。
