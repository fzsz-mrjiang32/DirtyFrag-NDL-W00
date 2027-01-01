# HONOR NDL-W00 root 可行性 · 实测报告

> 设备：HONOR NDL-W00（`HNNDL-Q`，SoC `bengal` / 骁龙 680，arm64-v8a）
> 系统：Android 14 / MagicOS 8.0.0.570(C00E563R101P3)，安全补丁 2024-12-01
> 内核：`Linux 5.15.149-android13-8-gc3acd08bd6a7`（GKI android13-5.15）
> 连接：无线 adb `192.168.1.6:41373`，shell uid=2000，SELinux Enforcing
> 测试方式：真机 adb + 固件静态分析 + 自编 aarch64 静态探针
> 结论日期：2026-12-12

---

## 0. 一句话结论

> ## ⚠ 更正（2026-12-31）：本报告的头条判断已不成立
>
> 1. **「GhostLock 栈几何判定为不可利用（waiter word = −28，要求 0..7）」——错。**
>    −28 是 **`pselect` 路由**的推导结果；而 5.15 的可用路由是 **`multicast_waiter`**。
>    用 LSPrivilege 官方 release 与我自编译的提取器（结果 66/66 字段一致）在本设备镜像上实测：
>    ```
>    CVE-2026-43499 primitive present (remove_waiter@0x17c7ae8 still uses current)
>    multicast waiter_off derived = 0x68 (setsockopt depth 0x358 - futex depth 0x2f0)
>    ```
>    ⇒ **原语存在，且 `multicast_waiter` 几何已求出**（`waiter_off=104`、`buffer_size=264`、
>    `task_offset=48`、`lock_offset=56`、`compact_waiter=1`）。详见
>    `docs/ghostlock/GHOSTLOCK-ASSESSMENT.md`。
>
> 2. **「无法通过任何公开手段 root」——过于绝对。**
>    同 KMI（android13-5.15）**同族机型** 已有公开的**已验证**记录：
>    HONOR 400 `5.15.180-android13-8-…-ab14563692`（LSPrivilege/`p20-eml` 路线，作者记 5 次冷启成功 2 次）、
>    HONOR Pad X8a `NDL-W09` `5.15.194-android13-8-…-g853eb7b6b965-ab15936612`
>    （`RXHrxh520/honor-pad-ndlw09-root`，自报 `su -c id` → `uid=0(root) context=u:r:ksu:s0`，
>    **bootloader 锁定、不写分区**）。
>
> 3. **仍然成立的约束**（不要误读本更正）：
>    - `CONFIG_MODULE_SIG_FORCE=y` 确实存在；但这些链的做法是**先用内核写清 `sig_enforce`
>      与 `modules_disabled`**，再 `finit_module`，因此"装不了 LKM"不是死结。
>    - 本设备精确 `uname -r`（`5.15.149-…`）**上游未验证**；提取器自标
>      `profile is an unverified candidate`，且缺 `struct_slab_cache`、无 fallback 路由。
>    - **本会话未在真机上跑通任何 exploit**，MAC 可达性与成功率仍须设备侧确认。
>      （此处原写"QEMU 内无法加载设备策略（`/sys/fs/selinux/load` → ENOENT）"**是错的，已更正**：
>      QEMU guest 内加载设备真策略**成功** —— 6 份日志一致记
>      `security_load_policy(1588617) -> 1588617 errno=0`
>      （`h/Q14.log:305`、`Q15:305`、`Q16:304`、`Q17:304`、`Q18:304`、`Q19:305`），并成功置 `enforce=1`。
>      受限上下文**可以**构造；真正缺的是 bionic loader 与真机时序（TCG 竞态成功率不可迁移）。
>
> 下面的 §3 与头条保留原文，仅作为当时的推导记录。

**这台机器无法通过任何公开手段 root。** 不是操作不到位，是层层硬锁叠加：bootloader 锁死 → 无法刷入任何镜像；`CONFIG_MODULE_SIG_FORCE=y` → 即使拿到 root 也装不了 KernelSU；GhostLock（CVE-2026-43499）漏洞确实在，但栈几何判定为不可利用（waiter word = −28，要求 0..7）。

唯一真实可用的特权上限是 **Shizuku（adb uid 2000）**，重启失效，且不能改 /system。

---

## 1. Bootloader / AVB 锁状态（真机读取，非推测）

| 检查项 | 实测值 | 含义 |
|---|---|---|
| `ro.boot.flash.locked` | `1` | 启动分区写保护开启 |
| `sys.oem_unlock_allowed` | `0` | 开发者选项里「OEM 解锁」被厂商关闭 |
| `ro.boot.vbmeta.device_state` | `locked` | AVB 2.0 校验链完整且强制 |
| `ro.boot.veritymode` | `enforcing` | dm-verity 强制 |
| `ro.build.tags` / `type` | `release-keys` / `user` | 量产签名包，`adb root` 直接拒绝 |
| 分区布局 | A/B + `init_boot` / `vendor_boot` / `vbmeta` / `dtbo` | 全链校验，无 orange state 降级通道 |
| 文件系统 | system=erofs（只读）、FBE 加密 | 运行时不可写系统分区 |

### 已实测失败的提权动作

```
adb shell insmod /data/local/tmp/kernelsu.ko
→ insmod: failed to load ...: Operation not permitted
adb root        → adbd cannot run as root in production builds
setenforce 0    → Permission denied
```

---

## 2. 为什么 KernelSU 在这台机器上永远不可能出现

三条路逐条死因，最后一条是配置层面的死锁：

| 模式 | 需要什么 | 本机情况 |
|---|---|---|
| GKI 内核补丁 | 刷 `boot.img`（内核在里面，实测 50MB） | bootloader `flash.locked=1`，fastboot 直接拒绝写入；即使写入，AVB digest 不匹配 = bootloop |
| LKM 模式 | `insmod kernelsu.ko` | 实测 `Operation not permitted`（模块加载本身就要 root，鸡生蛋）；且官方预编译 vermagic `5.15.202` ≠ 本机 `5.15.149` |
| 编进内核 | 重编内核 + 刷入 | 回到第 1 条 |

**外加一条不可绕过的**：`CONFIG_MODULE_SIG_FORCE=y`。内核只接受荣耀私钥签名的模块，`insmod` 在内核层面被拒。所以就算通过某种方式拿到 root，**KernelSU 依然装不上** —— 这不是技术难度问题，是配置层面的死锁。

---

## 3. GhostLock（CVE-2026-43499）：漏洞在，但几何判死  ← 本节结论已被上方更正推翻

### 3.1 漏洞确实命中

| 判定项 | 实测 | 结论 |
|---|---|---|
| 修复点 | 5.15 分支到 **5.15.212** 才修，本机 **5.15.149** | ✅ 在 |
| `CONFIG_FUTEX_PI` / `CONFIG_RT_MUTEXES` | 均 `=y` | ✅ 满足 |
| 触发门槛 | 只要 `pselect6` + futex PI，不要 CAP、不要 userns | ✅ 满足 |
| shell 域 seccomp | `Seccomp: 0`（无过滤器） | ✅ 满足 |

### 3.2 栈几何（决定成败的那一步）

利用要求 `rt_mutex_waiter` 落在 `pselect6` 的 `stack_fds` 可控窗口内（word 0..7）。两个 syscall 从同一栈顶 `sp0` 进入，逐帧测量：

| 函数 | 栈帧 | 关键局部变量位置 |
|---|---|---|
| `__arm64_sys_futex` | 0xa0 | — |
| `do_futex` | **0x140** | — |
| `futex_wait_requeue_pi` | 0x1a0 | `rt_waiter` @ `sp+0x90` |
| `__arm64_sys_pselect6` | 0xa0 | — |
| `core_sys_select` | 0x1c0 | `stack_fds`（256B）@ `sp+0x50` |

推算：

```
rt_waiter   绝对深度 = 0xa0 + 0x140 + 0x1a0 - 0x90 = 0x2f0   （sp0 之下）
stack_fds   覆盖范围 = 0x210 .. 0x110                        （sp0 之下）
两者重叠          = 0 字节
waiter word       = (0x210 - 0x2f0) / 8 = -28                （要求 0..7）
```

**判定：不可利用。** 与公开设备表里 OPPO PKW110（5.15.180，`do_futex` 帧同为 0x140 → word=−29）完全同构 —— 两个 5.15 样本全灭，本机是第三个相同结果。

要让 word ≥ 0，futex 链必须再短 0xa0 字节以上。这是 clang 14 + LTO/PGO 的编译产物，改不动。

### 3.3 关于"公开 PoC"

`JoinChang/ghostlock-oneplus`（522★）仓库里**只有 README + 截图 + Makefile，没有源码**。所谓"公开利用链"实际是一张设备支持表。即便几何合适，也没有可直接编译运行的东西。

---

## 4. 攻击面实测矩阵（本轮新增）

之前标"未验证"的几项，这轮用**自编 aarch64 静态 ELF** 直接打了 —— 宿主是 x86_64、无交叉编译器、无 sudo，因此手写机器码 + 手搓 ELF 头，并用 capstone 反汇编自校验。

### 4.1 syscall 可达性（真机输出）

| 测试 | 系统调用 | 返回 | 判定 |
|---|---|---|---|
| 环创建 | `io_uring_setup(8, params)` | **3**（fd） | ✅ 放行 |
| 环提交 | `io_uring_enter(fd,1,1,GETEVENTS)` | **1**，CQ `tail=1 head=1` | ✅ **SQE 提交 + 完成回执全通** |
| 匿名内存 | `memfd_create` | 4（fd） | ✅ 放行 |
| GPU 节点 | `openat("/dev/kgsl-3d0", O_RDWR)` | 5（fd） | ✅ 放行 |
| 用户态缺页 | `userfaultfd(0)` | −1 | ❌ EPERM |
| eBPF | `bpf(BPF_MAP_CREATE)` | −13 | ❌ EACCES |
| 网络过滤 | `socket(AF_NETLINK, NETLINK_NETFILTER)` | −13 | ❌ EACCES |

### 4.2 内核入口与硬化配置（`/proc/config.gz` 对 shell 可读）

**实测存在的缺陷**

| 项 | 实测值 | 影响 |
|---|---|---|
| `perf_event_paranoid` | **−1**（量产 user 包常规 2/3） | `simpleperf` 在 uid 2000 下采到内核态样本 **55.15%**，原始 IP 直出 `0xffffffd6c7a02130` 等 → **KASLR 被实际击穿** |
| `/dev/kgsl-3d0` | `crw-rw-rw-` | 任意 uid 可 open，Adreno 驱动全暴露 |
| `/proc/config.gz` | shell 可读 | 硬化配置无需猜测 |

**阻断提权的硬化项**

| 配置 | 实测 | 后果 |
|---|---|---|
| `CONFIG_USER_NS` | 未设置 | `unshare -U` → EINVAL，绝大多数公开 LPE 的前置条件缺失 |
| `CONFIG_NF_TABLES` | 未编入 | CVE-2024-1086 那一整类归零 |
| `CONFIG_MODULE_SIG_FORCE` | `y` | 自制模块一律拒绝 |
| `CFI_CLANG` + `SHADOW_CALL_STACK` + `VMAP_STACK` | 全 `y` | ROP / 栈溢出原语废掉 |
| `SLAB_FREELIST_HARDENED` + `_RANDOM` + `HARDENED_USERCOPY` + `DEBUG_LIST` | 全 `y` | 堆布局随机化 + 越界拷贝拦截 |
| `ARM64_PAN` + `RANDOMIZE_BASE` + `STATIC_USERMODEHELPER` | 全 `y` | 用户态碰不到内核页，无 usermodehelper 劫持 |
| `CONFIG_IO_URING` | `y` 且**实测可用** | ⚠️ 唯一"活着且面积大"的入口 |

---

## 5. 静态分析基础设施（本轮建成）

固件 4.76GB 基包已解，镜像已提取，并解决了上一轮卡住的符号表问题：

| 产物 | 说明 |
|---|---|
| `kernel_Image` | 从 `boot.img` 提取，50.0 MiB，PE 格式，`.text` VA==Raw==0x10000 |
| `syms.txt` | **192,068** 条完整 kallsyms（地址/类型/名字） |
| `secs.json` | PE 段表 |
| `ksymtab` 交叉验证 | 6,422 条导出符号，用作独立真值 |

**关键修正**：上一轮符号名与地址的配对存在 **4 个索引的系统错位**（名字表开头有 4 个空条目，地址表没有）。当时用"函数前导指令合法性"验证得到 400/400 通过，但这个测试是无效的 —— 错位一个符号后对面仍然是函数开头，照样 400/400。

改用 `__ksymtab`（条目自带 value/name 相对偏移，与 kallsyms 完全独立）做真值交叉验证：

```
修正前：一致 2   / 不一致 6420 = 0.0%
修正后：一致 6420 / 不一致 0   = 100.0%
```

本轮所有栈帧数字都建立在修正后的符号表上。

---

## 6. 自研 0-day 的可行性排序（诚实版）

1. **io_uring**（唯一"活着"的入口）
   - 实测可建环、可提交 SQE、可收回执，uid 2000 直接可用
   - 5.15.149 → 5.15.212 之间有 63 个 stable 版本的 io_uring 修复缺口
   - 代价：需自研 UAF/竞争利用；内核开了 `CFI_CLANG` + `SLAB_FREELIST_HARDENED`，拿到原语后还要做 CFI-safe 提权链
   - **现实评估：攻击面明确，但无公开 N-day，属数月级研究项目**
2. **kgsl（Adreno）**
   - 0666 全开，历史上出过多个 LPE，无现成 N-day
   - 代价：纯 fuzzing 投入，且需要 aarch64 工具链
3. **GhostLock** — 已判死（几何 word=−28）
4. **perf / binder** — perf 只是 KASLR 泄露（第 0 步已完成），binder 已知 CVE 已被 2024-12 补丁覆盖

**关键制约**：宿主 x86_64、无 `aarch64-linux-gnu-gcc`、无 NDK、无 sudo。本轮通过"手写机器码 + 手搓 ELF"绕过了这个限制做 syscall 探测，但**做不了真正的漏洞利用开发**（需要能编译复杂 C 代码、跑 fuzzer）。

---

## 6.5 CVE-2026-52933（io_uring `io_poll_get_ownership` 有符号比较）完整实测：触发成功，但利用链结构性判死

本轮对 5.15.149 缺失的修复 `72ab76ea`（`(unsigned int)atomic_read(&req->poll_refs) >= IO_POLL_REF_BIAS`）做了从触发到提权的完整验证。结论分两半：**漏洞可稳定触发，但无法转化为可用的内存破坏原语**。

### 6.5.1 触发链（已实测打通）

- 修复点：`io_poll_get_ownership()` 用有符号 `atomic_read() >= 128` 判 ownership。当 `IO_POLL_CANCEL_FLAG`(BIT31) 置位时 poll_refs 为负，永远走快速路径 `!(atomic_fetch_inc() & 0x3fffffff)`。
- 时序（subprocess `SIGSTOP` 期间完成）：子进程提交 `POLL_ADD(eventfd, TARGET_TAG)` + `READ(block_pipe)`；父进程写 block_pipe 唤醒 B、提交 `ASYNC_CANCEL TARGET_TAG` 使 P 进入 `io_poll_mark_cancelled`(OR BIT31)；4 线程写 eventfd **2^30 次**（实测 167s / 6.42M/s）使 poll_refs 低 30 位回绕，最后一次 `atomic_fetch_inc` 返回 `0xC0000000` → 同一 `io_task_work.node` 被 `wq_list_add_tail` 二次尾插 → **自环 `node->next = node`**；`locked_wake_batch` 释放 uring_lock + resumer `SIGCONT`。
- 实测自环：**3814 万 TARGET CQE / 15s，CQ 无溢出**（消费者线程持续推进 `cq.head`）。自环本身完全稳定。

### 6.5.2 为什么 28 分钟是硬下限

- 第一次完成：`refs` 1→0 → `io_dismantle_req` → 第一次 `fput(eventfd filp)`。
- 自环每轮 `io_poll_task_func` → `io_req_complete_post` → `req_ref_put_and_test` → `atomic_dec_and_test(&refs)` → refs 递减。
- 需 `refs` 从 0 经 **2^32 次** 回绕到 0 才触发第二次 `dismantle` → 第二次 `fput`。实测自环 2.54M/s → **约 28 分钟**。
- 所有缩短链经源码逐一否定：
  - `req_ref_get` 仅在 `io_wq_submit_work`（POLL_ADD 不走 io-wq）；
  - `req_ref_inc_not_zero` 仅在 `io_link_timeout_fn`，且要求 refs 非 0（此处已是 0）；
  - 复用 P 重置 refs=1 会被复用时 `io_file_get` 的 `fget` 抵消；
  - fixed-file 请求在 `io_dismantle_req` 明确不 `fput`；
  - 5.15 `SQE_VALID_FLAGS` 不含 `IOSQE_CQE_SKIP_SUCCESS`，无法跳过 CQE 写入提速；
  - `tctx` 为 per-thread，无法多线程并行递减同一 refs。

### 6.5.3 结构性判死点（关键）

第二次 `fput` 走 `fput_many` → `task_work_add(task, ____fput, TWA_RESUME)`：**必须 child 返回用户态才会真正 `__fput` 释放 file**。但 self-loop 使 child 卡在 `tctx_task_work` 的 `while(1)`；内核 `task_work_run` 的外层 `for(;;)` 必须等当前 `work->func()` 返回才处理下一项 → `____fput` 永不执行 → file 不释放 → stage2 的 `kcmp` 回收 / PTE 劫持无从开始。

试图打断自环的所有"干净"路径均被堵死：

| 打断路径 | 失效原因 |
|---|---|
| `io_poll_cancel_req` / `io_poll_update` | 依赖 `io_poll_find` 在 `cancel_hash` 查找，P 第一次完成后已 `hash_del` |
| `io_poll_wake` → `io_poll_execute` | 依赖 waitqueue，P 已被 `io_poll_remove_entries` 移除 |
| 父进程复用 P → `io_init_req` 覆盖 `node->next=NULL` | 触发 `io_flush_cached_locked_reqs` 与 child self-loop 并发访问 P → **实测内核崩溃重启** |

io-wq / SQPOLL 承载路线同样判死：`create_io_thread` 只设 `PF_IO_WORKER` 不设 `PF_KTHREAD`（fork.c:2046），`fput` 仍走 task_work；io-wq worker 主循环无 `io_run_task_work`；SQ 线程虽有，但仍卡在 `work->func()`。这是 Linux task_work 通用语义，与承载线程类型无关。

### 6.5.4 结论与产物

- **可稳定触发 double task_work 自环，但无法转化为 dangling filp，整条 UAF 提权链在 5.15 上走不通。**
- 附带修正：`cred_scan_and_patch` 字段偏移应为 `security +112 / user +120 / user_ns +128 / group_info +144`（原代码各多算 4 字节）。
- 产物：`/home/mrjiang32/fw/poc/root/trig7.c`（原始）、`trig8.c`（自环测速）、`trig9.c`（完整链）、`trig9test.c`（break 验证，会触发崩溃），zig 交叉编译脚本见工作日志。

---

## 7. 建议

| 选项 | 内容 |
|---|---|
| **A. 拉满 Shizuku** | 已是本机特权上限：卸预装（`pm uninstall --user 0`）、冻结（`pm disable-user`）、批量授权（`pm grant`）、改设置、改分辨率、input/screencap/logcat 自动化。重启失效，不碰 AVB |
| **B. 反馈硬化缺陷** | `perf_event_paranoid=-1` + `kgsl` 0666 是可修的攻击面放大项，值得作为安全问题提给荣耀 |
| **C. 换机** | root 是硬需求时，只有官方可解锁机型（Pixel / 一加 / 小米国际版）能走通完整链路 |
| **D. 继续自研** | 若坚持在本机做，方向只能是 io_uring；需先解决 aarch64 工具链（给 sudo 或装 NDK），工程量以月计，不保证出结果 |

---

## 附录：产物清单

```
/home/mrjiang32/fw/
├── kernel_Image            50MB 内核镜像（已校准地址映射）
├── syms.txt                192,068 条符号（ksymtab 100% 验证）
├── secs.json               PE 段表
├── kconfig.gz              内核配置（自设备导出）
├── img/image/              boot / init_boot / vendor_boot / vbmeta / dtbo
├── ghostlock/              公开仓库（仅 README，无源码）
└── probe/                  自编 aarch64 静态探针
    ├── p0..p6.bin          syscall 可达性分级测试
    ├── ring5.bin           io_uring 建环 + 提交 + 回执
    └── gen*.py / ring5.py  手写汇编器与 ELF 构造脚本
```

---

## 8. 2026-12-26 更新：DirtyFrag v5 取得 root shell（成功）

- 通过 DirtyFrag（CVE-2026-43284）页缓存写原语 patch `/system/lib64/libc++.so` 的 `basic_ostream::sentry` 构造函数：
  - 先修补 sentry 字段（`__ok_=false`, `__os_=&os`），消除了 v3/v4 的 `NULL __os_` → SIGSEGV → `kill_init` → AP_S_PANIC 重启问题。
  - shellcode（265B，位于 libdfroot.so 0x1df10 起 464B 区域的 0x90 前缀之后、0x1c8 之前）在 init 主线程（tid==1）执行，`/dev/df` 作每 boot 一次性 guard，`clone(SIGCHLD)` 后在子进程写 `/proc/self/attr/exec`=`u:r:shell:s0` 并 `execve("/system/bin/sh", ["/system/bin/sh","-c","/system/bin/nc -L -p 12345 /system/bin/sh -i"], {NULL})`。
- 策略依据（设备 `/system/etc/selinux/plat_sepolicy.cil`、`/vendor/etc/selinux/vendor_sepolicy.cil`）：`allow init shell (process (transition))`、`allow init self (process (setexec ...))`、`allow shell shell_exec (file (entrypoint ...)))`、`shell ∈ netdomain`（tcp_socket create/bind/listen/accept）。init 域本身无 tcp_socket 权限，故必须转 shell 域。
- 验证结果（2026-12-26 15:23:02，设备未重启）：
  - `uid=0(root) gid=0(root) groups=0(root),3009(readproc) context=u:r:shell:s0`，`CapEff=000001ffffffffff`；
  - `getenforce` = Enforcing；`setenforce 0` → Invalid argument（无 SELINUX_DEVELOP / 策略无 setenforce）；
  - shell 域无任何 capability allow：`dac_override` 被拒，不能写 `/data/local/tmp`、不能读 `/data/system`、不能 `rm /dev/df`；策略无 permissive 域，可 transition 的目标域（vendor_shell/runas/incident/perfetto/stats 等）均极受限且入口二进制缺失。
- 接入：`adb -s 192.168.1.6:43819 forward tcp:23456 tcp:12345` + `socat -,raw,echo=0 tcp:127.0.0.1:23456`（或 `/home/mrjiang32/fw/poc/dirtyfrag/root_shell.sh`）。app 10 秒超时清理仅恢复 libc++ 页，nc 监听进程（uid=0, PPID=1）存活至重启；下次触发需重启并重新点 UI（`df.root:id/btnRun` center 600,1752 两次，间隔约 1.4s）。
- 产物：`/home/mrjiang32/fw/poc/dirtyfrag/{payload.S,payload_text.bin,libdfroot.so,DirtyFrag-root.apk,root_shell.sh,run_v5_run.log,plat_sepolicy.cil,vendor_sepolicy.cil,precompiled_sepolicy}`。
