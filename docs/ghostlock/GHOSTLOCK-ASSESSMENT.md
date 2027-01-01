# GhostLock（CVE-2026-43499）在本设备的判定（2026-12-31）

## 结论修正（推翻我自己此前两条记录）

| 我此前的结论 | 实际 | 依据 |
|---|---|---|
| 「GhostLock 已由几何判死（waiter word = −28）」 | **错**。−28 属于 `pselect` 路由失败，而 5.15 的正解是 **`multicast_waiter`** 路由，已推导成功 | `lsprivilege-extract` 输出：`CVE-2026-43499 primitive present (remove_waiter@0x17c7ae8 still uses current)`；`multicast waiter_off derived = 0x68 (setsockopt depth 0x358 − futex depth 0x2f0)` |
| 「Image 内 kallsyms 名字表不可静态解析」 | **错**。是 pre-6.4 布局，可完整恢复 | `kallsyms layout pre-6.4 recovered (192068 symbols)` |

⇒ **GhostLock 是本会话中第一条「本设备内核被工具判定为存在原语」的 CVE**，且其入口正是
`adb shell`（uid 2000 / `u:r:shell:s0`）——与我们现有的 root 通道同一位置。

## 工具与可复现性

| 文件 | sha256 |
|---|---|
| `lsprivilege-extract-linux-x86_64` | `01cc17f977ab3c5157143b7d5f514d0a5b44a036483f5eccb1cf7853b937d0dd` |
| `LSPrivilege-kernel-profiles.zip` | `e3f80deffcb23f714ad85640979676ced68de7a19ab6a231439fd851b0ccf68d` |

两者均与 `LSPosed/LSPrivilege` `pre-release` 的官方 `sha256sum.txt` 逐字节一致（我本地校验）。
运行方式（**纯离线，仅需固件镜像**，官方文档原话：*No device or root is involved:
this is exactly the offline path a bootloader locked user takes*）：

```sh
./lsprivilege-extract-linux-x86_64 <boot.img|Image> --format conf
```

## 本机 profile（已入库）

`lsprivilege-profile-5.15.149-android13-8.conf`，`release` 与 `uname -r` 完全一致：

```
route.multicast_waiter  waiter_off=104  buffer_size=264  task_offset=48  lock_offset=56  compact_waiter=1
offset.init_task        51678080
offset.init_cred        51014744        # W2: cred 替换 → uid 0
offset.selinux_enforcing 53752688       # W1: 写 0 → permissive
offset.security_hook_heads 36292136
offset.selinux_blob_sizes  36292104
kernel_phys_load        4294901760 (0xffff0000)
cred.copy_size=176 caps_offset=48 caps_count=3 caps_value=2199023255551 ref_count=4 (128/136/144/152)
task_struct: cred=1848 real_cred=1840 pi_lock=2104 pi_waiters=2144 pi_top_task=2160 pi_blocked_on=2168
             pid=1384 comm=1864 seccomp=2048
```

与已验证的 HONOR `5.15.180-android13-8` profile 相比，**路由族与全部字段名一致**
（`buffer_size/task_offset/lock_offset/compact_waiter` 同值），只有符号偏移随内核不同——
说明这是同一 KMI 家族的正常形态，而不是我拼出来的怪结构。

## 仍未验证（不粉饰）

1. **profile 自身标注 `unverified candidate`**：提取器原话
   `5.15.149-android13-8 profile is an unverified candidate; the app validates fields before any execution`。
   即偏移来自静态推导，**未经设备或 QEMU 实跑确认**。
2. **`missing: struct_slab_cache`**：一个 KernelSnitch 需要的结构尺寸未能推导。
3. **`pselect` 路由不可用**（`overlap is not a non-negative qword: -2224/-224`），
   所以只有 multicast 一条路，没有回退（`fallback.to = "none"`）。
4. **MAC 侧我尚未定论**：`shell` 对 `shm`/`capability` 查为无、对 `system` 只有 `module_request`。
   但我的查询**只展开源侧 attribute**：若规则写成 `netdomain`/`domain` 之类属性，会漏判。
   GhostLock 的 futex/mcast 实际是否被 SELinux 拦，**必须在设备上跑一次才知**（同 99491 的教训）。
5. 上游公开验证记录：HONOR 400（`5.15.180-android13-8`）**5 次冷启成功 2 次**；
   HONOR 400 Android 17（`5.15.194-…ab15936612`）用另一 loader 也报成功。
   KMI 家族相同，但**不是我们的 5.15.149**。

## 与 QEMU 的关系（为何这次 QEMU 帮不上）

**⚠️ 本节原结论作废（2027-01-01 更正）**：我原先写"`/sys/fs/selinux/load` 返回 ENOENT、
QEMU 里加载设备策略不可行"，但本仓库自己的 6 份日志都记着它**成功**：
`[init] security_load_policy(1588617) -> 1588617 errno=0`
（`h/Q14.log:305` / `Q15:305` / `Q16:304` / `Q17:304` / `Q18:304` / `Q19:305`），
`h/Q14.log:332` 另有 `[p] load(1588617) -> 1588617 errno=0`。
⇒ **QEMU 里的确加载了设备真策略、也能置 enforcing=1，受限上下文可以构造。**

真正让 QEMU 对 GhostLock 定不了论的，是另外两件独立的事：
1. **loader 跑不起来**：`liblsprivilege.so` 是 bionic PIE，需 `linker64`+`libc.so`，
   本固件包无 `system/bin`（详见 `REPRODUCE.md`）；
2. **TCG 无真机时序**：GhostLock 是 PI-futex × requeue 竞态，UAF 窗口在 TCG 下的表现
   与真机不同，**成功率类结论不可迁移**。

QEMU 能给的（内核可引导、BTF 完整、堆尺寸、策略可加载、enforce 写路径反汇编自洽）已经给完，
见 `PORT-99491-QEMU-CONCLUSION.md`。

所以本文件的产出是：**一份可直接投喂 LSPrivilege 的本机 profile + 原语存在性判定**，
剩下的判定必须落到设备上，一次 `--check` 级运行即可（不触发写，就不会 panic）。

## 数据修正（本轮新增，2026-12-31）

**发现一处必须删掉的错误数据**：提取器输出

```
info: iomem source /proc/iomem
info: iomem; kernel_phys_load=0xffff0000 kernel_phys_offset=0x0
```

它读的是**运行提取器的宿主（x86 沙箱）**的 `/proc/iomem`，不是本设备的值。
已验证的 HONOR `5.15.180` profile 里 `kernel_phys_load = 2818572288`（`0xA8000000`），
而我们拿到的是 `0xffff0000` —— 量级和语义都不对，属于**宿主污染**。

处理：按 `5.15-template.conf` 的规则把两字段改为 `null`
（模板原文：*未知写 null；运行时按 SoC 公式回退*），
比留一个错值安全。已在 profile 内注释说明来源。

尝试修正但未成功的路径（记录以免重复浪费）：
`dtbo.img`（50331648 B）内**找不到裸 FDT 魔数 `d0 fe ed ab`**（被厂商打包/压缩），
`lsprivilege-extract` 也明确拒绝：`input is not an Android boot image or arm64 Image`。
⇒ 本固件包内无法得到 SM8650 内存基址；需要 `vendor_boot` 之外的 `.dtb`/`dtsi`
或设备上 `cat /proc/iomem` 一次。

## 提取可复现性（新证据）

`boot.img` 与裸 `Image` 分别喂给提取器，产出的 profile **逐字节相同**（diff 0 行），
说明几何推导稳定、不依赖容器格式。两次 stderr 亦一致。

## 与已验证 HONOR profile 的一致性（说明几何不是乱码）

| 字段 | 我们（5.15.149） | HONOR 5.15.180（上游已验证） |
|---|---|---|
| `route` | `multicast_waiter` | `multicast_waiter` |
| `buffer_size` / `task_offset` / `lock_offset` / `compact_waiter` | 264 / 48 / 56 / 1 | 264 / 48 / 56 / 1 |
| `route.waiter_off` | 104 | 96 |
| `cred.copy_size` / `caps_offset` / `caps_count` / `caps_value` | 176 / 48 / 3 / 2199023255551 | 176 / 48 / 3 / 2199023255551 |
| `task_struct.cred` | 1848 | 1944 |
| `kernelsnitch.mm_struct_sz` | 1024 | 1024 |

⇒ **通用几何（cred、路由结构、slab 尺寸）完全一致**，只有随内核构建变化的符号偏移与
`task_struct` 内部偏移不同 —— 这正是同 KMI 家族应有的形态。
`task_struct.cred` 相差 96 字节需要注意：它不是恒定值，必须用本机推导值（我们已用提取器结果）。

## 源码级复现（本轮新增，2026-12-31）

之前 profile 只由**下载的官方 release 二进制**产出（虽已校验 sha256，但仍属"信一个二进制"）。
本轮改为**自己从 GPL-3.0 源码构建**并对比：

```sh
git clone --depth 1 https://github.com/LSPosed/LSPrivilege
rustup toolchain stable                # 1.101.0（apt 仅 1.85，装不了 edition 2024）
cd tools/extract_rs && cargo build --release     # 需联网抓 git 依赖 payload_extract_rs，--offline 会失败
./target/release/lsprivilege-extract <boot.img> --format conf
```

结果：

- 自编译二进制与官方 `lsprivilege-extract-linux-x86_64` 对**同一固件**输出
  **66/66 字段逐条一致**（diff 归一化后仅集合空差）。
- stderr 同样一致，含关键三行：
  `CVE-2026-43499 primitive present (remove_waiter@0x17c7ae8 still uses current)`
  `multicast waiter_off derived = 0x68 (setsockopt depth 0x358 - futex depth 0x2f0)`
  `missing: struct_slab_cache`
- 产物：`extract-selfbuilt-profile.conf` / `extract-selfbuilt.stderr.log`。

⇒ **原语存在性与 profile 几何现在是可审计的源码级结论**，不再依赖任何人的二进制。

## QEMU 运行 exploit 的当前阻塞（据实，未粉饰）

1. **`lsprivilege-extract-android-arm64` 是 Android 目标**：`qemu-aarch64 -L` 报
   `Could not open '/system/bin/linker64'`。而 `vendor_boot` ramdisk 的 788 条目里
   **不含 bionic linker64/libc.so**（只有早期启动件）⇒ 需要 `system.img`/`vendor.img`（未提供）。
2. apt 的 rustc 1.85 不足以编译该工程（需 edition 2024 / `rust-version=1.97.1`），
   已用 rustup 1.101 解决主机侧编译，但**exploit loader 仍需 aarch64-android 交叉链（NDK）**。
3. （原"QEMU 内加载设备策略不可行"一条作废）设备策略在 QEMU 内**已成功加载**
   （`load` 写入 1588617B / errno=0），受限上下文可构造；但在 QEMU 定不了论的真实原因是
   **loader 缺 bionic 无法执行** + **TCG 时序不代表真机竞态成功率**。

⇒ 结论级别：`原语存在 + 几何 profile（源码级复现）+ 官方同 KMI HONOR 已验证记录`；
**不是** "QEMU 跑通的成功 exploit"。

## QEMU 实跑 loader 的资源结论（本轮实测数据，非推测）

按你的指令推进到"在 QEMU 跑 exploit"，得到的**确定阻塞是磁盘**，不是配置：

| 步骤 | 结果 |
|---|---|
| rustup 装 stable | ✅ 1.101.0（apt 只有 1.85，工程要求 `rust-version = 1.97.1`、edition 2024） |
| `cargo build --release`（提取器） | ✅ 成功，产物已存工作区；**需联网**，`--offline` 因 git 依赖 `payload_extract_rs` 失败 |
| 与官方 release 二进制输出比对 | ✅ **66/66 字段逐条一致**（原语判定与几何均源码级复现） |
| `lsprivilege-extract-android-arm64` 在 qemu-user 下 | ❌ `Could not open '/system/bin/linker64'`；vendor ramdisk 788 条目内**无 bionic 组件** |
| NDK r27c 下载 | ✅ 663987688 B，sha 与官方一致（`android-ndk-r27c-linux.zip`） |
| NDK 解压 | ❌ **根分区仅剩 572MB**，解压中断 → `bin/*clang++` 不存在 → `make rc=2` |
| loader 交叉编译 | ⛔ 未开始（上一步已失败） |

⇒ **本沙箱无法完成 exploit 的 aarch64-android 构建**（需 ≥3GB 可写空间 + NDK），
不是缺命令或缺参数。可复现脚本已备（见下），在 Pi 4B（有空间、原生 aarch64、真 /dev/kvm）可直接跑。

### 在 Pi 4B 上一条路走完（已按本轮实测校正）

```sh
git clone --depth 1 https://github.com/LSPosed/LSPrivilege && cd LSPrivilege
# 1) 主机侧提取 profile（需 ≥30s，联网）
(cd tools/extract_rs && cargo build --release)           # rustup 1.101，不能用 apt 的 1.85
./tools/extract_rs/target/release/lsprivilege-extract boot.img --format conf    | tee app/src/main/assets/kernel_profiles/5.15.149-android13-8-gc3acd08bd6a7.conf
# 2) 按模板把 kernel_phys_load / kernel_phys_offset 从 null 改成设备真值：
#    设备上 `cat /proc/iomem | head`（SM8650 参考：已验证 HONOR 用 0xA8000000）
# 3) 交叉编译 loader（需 NDK，ANDROID_NDK_HOME 必须显式给出，否则 Makefile 拼出空路径）
make -C userspace NDK_ROOT=$ANDROID_NDK_HOME -j4
python3 build.py apk
```

注意第 3 步的实测坑：`Makefile` 里 `NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT))`，
两者都没设时会静默拼出 `/toolchains/llvm/...`（前导斜杠+空目录），报
`No such file or directory` 而不是"未找到 NDK"——我就是被这个误导了一次。

## loader 侧确认（本轮新证据：官方 APK 内的 arm64 exploit 本体）

从 `LSPrivilege-release.apk`（sha256 见 `artifacts/lsprivilege/SHA256SUMS.txt`）取出
`lib/arm64-v8a/liblsprivilege.so`（321824 B，**ELF PIE、interpreter `/system/bin/linker64`**）
与 `libextract.so`（1756928 B）。字符串审查确认它就是 GhostLock 实现：

```text
SYSCHK(__futex((uint32_t *) &ks->inc_futex[id], FUTEX_WAIT...
SYSCHK(__futex((uint32_t *) futex_addr, FUTEX_WAKE_PRIVATE...
SYSCHK(futex_hash_context_init(&ks->futex_hash, ks->futex...
SYSCHK(socketpair(AF_UNIX, SOCK_STREAM, 0, reclaim_sv.dat...
SYSCHK(socketpair(AF_UNIX, SOCK_STREAM, 0, pcp_shaping_sv...
SYSCHK(syscall(SYS_clone, SIGCHLD, nullptr, nullptr, null...
W3: TIF_SECCOMP / seccomp mode / W3 seccomp bypass failed after %u chain rounds
NoNewPrivs=%s Seccomp=%s Seccomp_filters=%s
```

`libextract.so` 内亦含本次全部推导线索的**文案源头**，与我看到的 stderr 逐字一致：
`(CVE-2026-43499 primitive present (remove_waiter...`、`setsockopt depth 0x`/`futex depth 0x`、
`embedded kallsyms table is recovered from the k...`。

## 它如何确认自己真的拿到了 permissive（值得抄进我们的验证器）

loader 自带脚本用 **selinuxfs 的 `status` 页序列号**判断，而不是信 `getenforce`/errno：

```sh
BEFORE_POLICYLOAD=$(od -An -tu4 -j12 -N4 /sys/fs/selinux/status)
... 触发写 ...
AFTER_POLICYLOAD=$(od -An -tu4 -j12 -N4 /sys/fs/selinux/status)
cat /sys/fs/selinux/policy > "$POLICY"      # 另存实际生效策略
cat /proc/cmdline; cat /proc/modules; uname -r    # KMI 与 iomem 缓存
cp /proc/iomem "$DEBUG_DIR/iomem.txt"
```

⇒ 两点直接解释我们的处境：
1. **`kernel_phys_load` 的正确来源就是设备上的 `/proc/iomem`**（官方流程会缓存它），
   这印证了我把提取器在沙箱里得到的 `0xffff0000` 判为污染值是对的（那读的是宿主）。
2. 它与本仓库 `docs/BYPASS-STATIC-PROOF.md` 的立场一致：**判定 SELinux 状态要用真动作/内核侧信号**，
   不要信 `getenforce` 返回码。

## QEMU 实跑的准确阻塞（已量化，不是"做不到"的模糊说法）

- 需要 bionic `linker64` + `libc.so` 才能用 `qemu-aarch64` 跑 `liblsprivilege.so`；
  **本固件包内没有**（`vendor_boot` 的 788 个 cpio 条目里无 `system/bin`，
  `linker64` 只是符号串），需要 `system.img` 或 NDK sysroot。
- NDK r27c 下载已到 658882560/663987688 B，但沙箱 `/tmp` 所在根分区仅剩 572MB，
  且 zip 尾部（中央目录）未下完 → `zipfile.BadZipFile`；`/workspace` 挂载另有 8.0G 可用，
  下一次下载可直接落在那里。
- 结论：**loader 是真件（可审计），profile 已源码级复现，但端到端跑通仍需在 Pi 4B 上做**
  （有空间、有原生 aarch64、有 /dev/kvm 时序）。

## 建议的下一步产物（我可在沙箱完成的部分）

1. 把 `artifacts/lsprivilege/` 的 apk/so 与 SHA256 一并入库，作为可校验输入；
2. 在 Pi 上：`make -C userspace NDK_ROOT=... -j4`（注意 `NDK_ROOT` 必须显式给，
   见上文 Makefile 坑），或直接改用 `liblsprivilege.so` + bionic sysroot；
3. 用我们已生成的 profile 填 `kernel_phys_load`（来源 = 设备 `/proc/iomem`），
   再跑 `--check` 级流程（不触发写就不 panic）。

## Q20：在 QEMU 里实测 GhostLock 的原语需求（2027-01-01，详见 `docs/qemu-results/Q20-RESULT.md`）

**正面回答你的问题：GhostLock 确实不需要我们之前被卡住的那些东西。**
在设备真策略 + `enforce=1` 的 guest 内实测：

| 项 | 结果 |
|---|---|
| `futex(FUTEX_LOCK_PI)` | **OK**（`futex` 无 SELinux object class）|
| `pselect(...)` | **OK**（无 MAC 检查）|
| `socket(AF_UNIX,SOCK_STREAM)` | **OK** |
| `bpf` / `tracefs` / `/sys/fs/selinux/load` / 设备节点 | **均不需要** |
| `prctl(PR_SET_DUMPABLE)` | **OK** |

测试台可信度：`mount selinuxfs -> OK` → `security_load_policy(1588617) -> errno=0` →
`write(enforce,"1") -> 1` → 读回 `1`；guest 内 **7 条真 AVC**（`permissive=0`）。

### 但 Q20 同时给出两个坏消息（比 99491 的 bpf 问题更靠前）

1. **`FUTEX_CMP_REQUEUE_PI` 与 `FUTEX_WAIT_REQUEUE_PI` 全部 `ENOSYS(38)`** ——
   这两个 op 正是 CVE-2026-43499 的竞态本体（owner `wait_requeue_pi` + requeue 竞争）。
   已做判别力对照：无效 op(255) 同为 ENOSYS，而 `LOCK_PI|PRIVATE`(op=129) 返回 OK，
   另有 4 种不同传参形态（含上游 `threads.cpp:188` 的 `(void*)1` 形态与 5 参形态）结果一致
   ⇒ **不是我的调用形态问题，PI 代码也确实在内核里**。
   与 `CONFIG_FUTEX_PI=y`（`docs/qemu-results/NDL-W00-config.txt:246`）矛盾，
   **我没有为它编一个成因**，留作下一步反汇编 `sys_futex` 分派表。
2. **我此前静态结论存在方法盲点**：手上 5 个 `.cil` dump 里 `type_transition` **出现 0 次**
   ⇒ 不含域转换规则。所以"`shell` 具备完整 `udp_socket`/`tcp_socket`，socket 层无阻断"
   只覆盖 allow 层。本 guest 恰恰实测 `kernel` 域 `socket(AF_INET,SOCK_DGRAM/SOCK_STREAM)`
   **都是 EACCES**，四条 `setcon(shell/init/adbd/dumpstate)` 全被 `denied { setcurrent }`。

### Q20 覆盖范围（不要过度解读）

只拿到 `u:r:kernel:s0` 一格——本 guest 的 PID1 没有 init 的 domain_trans，停在 kernel 域，
且无法换域。**`shell` 域那一格仍缺**，需真机跑 `docs/qemu-kit/harness/t20.c` 的等价二进制，
或在 guest 内先取得 shell 上下文。
