# images.7z 离线分析：这台机器的门与 CVE 适用性

> 输入：`images.7z`（`boot.img` / `init_boot.img` / `vendor_boot.img` / `dtbo.img` / `vbmeta.img`）。
> 全部结论**在 PC 上离线得出**，没有上真机，也没有跑 qemu。

## 0. 沙箱环境（解释为什么这轮没有 qemu 结果）

```
/tmp  tmpfs 2.0G（每轮被清空）   /  9.4G 已用 6.5G → 2.9G 可用
RAM 3G / 2 核；/dev/kvm 不存在；无 qemu-system-aarch64；无交叉编译器；非 root
```
所以 qemu 系统镜像实验**必须放到别的执行环境**（见 §5）。本文只交付可离线复现的部分。

## 1. 镜像剖析

| 文件 | 实际内容 |
|---|---|
| `boot.img` | `ANDROID!` **hdr_v4**，page=4096，`kernel_size=0x1600000`（**22MiB**）；但 `+0x1000` 往后到 `dtb` 之间约 **100MB 是未压缩数据**：`ARM\x64` 头在 `+0x1038`，`Image` 头里 `image_size` 字段被二次覆写（读出来是垃圾），**不要信头字段，按 IKCFG 边界自己截** |
| `IKCFG_ST`（在 Image `+0x18044a0`） | 内含 gzip，**192539 字节内核 config** |
| `init_boot.img` | 空（kernel/ramdisk size=0，只有 padding），`BOOT`magic→全零 |
| `vendor_boot.img`  | `VNDRBOOT` **v4**：page=4096、dtb=3616256、vendor_ramdisk **lz4** 26MiB（当前沙箱没有 `lz4c`/`python-lz4`，未解） |

提取 config（可复现，不需要 `extract-ikconfig`）：

```python
img = open("Image","rb").read()
a = img.find(b"IKCFG_ST") + 8
b = img.find(b"IKCFG_ED")
import zlib; cfg = zlib.decompress(img[a:b], 16 + zlib.MAX_WBITS)   # 192539 字节
```

## 1b. ⭐ 两个改变打法的发现（优先级高于 qemu）

**(1) `CONFIG_GCC_PLUGIN_RANDSTRUCT` 没有开启。**
=> 结构体布局**没有随机化**，用同一份 GKI 源码 + 这份 `.config` + 同 clang 版本重建 `vmlinux`，
   再用 `pahole`/DWARF 就能拿到**与这台机器逐字节一致的结构偏移**。
   也就是说：`sock`/`sk_buff`/`cred`/`selinux_state`/`policydb` 的偏移**可以完全离线算出来**，
   不需要猜、不需要在真机上试。上一节那类 `selinux_state - 0x17c`、`cred + 0x40` 常数的
   "抄别人 build"风险，在这台机器上是**可消除的**。

**(2) `CONFIG_DEBUG_INFO_BTF=y`。**
   内核里的 `/sys/kernel/btf/vmlinux` 是 **0444** 的 —— 也就是**根目录下任何 uid 都可能直接读走**，
   它是"这个 build 的确切布局"的黄金来源。**请在真机上先试这一条（零风险、不写任何东西）：**
   ```sh
   adb shell 'ls -l /sys/kernel/btf/vmlinux; dd if=/sys/kernel/btf/vmlinux of=/data/local/tmp/d/vmlinux.btf bs=64k'
   adb pull /data/local/tmp/d/vmlinux.btf
   bpftool btf dump file vmlinux.btf format c > types.h   # PC 上看 struct 成员偏移
   ```
   若能读到，**上一轮我提的"偏移必须实测"这一半障碍直接消失**（还差 `System.map` 类符号地址，见下）。
   注意：SELinux 可能仍拦 `shell` 读该节点；被拦的话就退到 (1) 重建 vmlinux 的路线。

**(3) `CONFIG_KALLSYMS_ALL=y` + `KALLSYMS_BASE_RELATIVE=y`** → 镜像里带着**全量符号表（含 static 函数）**，
   可以从 `Image` 里直接解析出 `symbol -> _text 偏移`，配合 `perf paranoid=-1` 泄漏到的 slide
   就能算绝对地址；`sysctl kptr_restrict` 的遮蔽只影响 `/proc/kallsyms`，**不影响镜像里的表**。

**(4) `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,smack,tomoyo,apparmor,bpf"`**
   → **lockdown 在链上**。AVB 锁 + `MODULE_SIG_FORCE` 下 lockdown 大概率是 `integrity`，
   它会额外封 `/dev/mem`、`/dev/kmem`、kprobes 之类；**这是"即便有写也不能改 .text"的又一层**，
   所以目标应优先放在**数据**（`permissive_map`、`cred`）而不是 patch `avc_has_perm` 文本。
   在真机上确认：`cat /sys/kernel/security/lockdown`。

**(5) `CONFIG_MODVERSIONS=y`** → 你自己写的 `.ko` 除了签名，还要 CRC 匹配（用重建的 `vmlinux` 导出
   `Module.symvers` 即可解决，这条也纳入 (1) 的收益）。

## 2. ⚠️ 更正：我上一轮的一个决定性错误

```
CONFIG_SECURITY_SELINUX_DEVELOP=y
```

我上一轮说"本机 `DEVELOP=n`，所以 `struct selinux_state` 里**不存在** `enforcing` 字段、
`sel_write_enforce` 是 NULL"。**这是错的。**真实情况：

* `enforcing` 字段存在，`sel_write_enforce()` 存在；
* 所以 **`v6` 里 `setenforce 0` 报的 `Invalid argument` 不是"节点没有 write 实现"**，
  而是 **`avc_has_perm(..., SECURITY__SETENFORCE)` 被拒后内核走 `goto out`** 那条 `length = -EINVAL` 分支
  （`selinuxfs.c` 里权限失败确实返回 `-EINVAL`，不是 `-EPERM`——这点我之前记错了）。
  → 换句话说：**1.4 观察到的现象仍然与"策略里 0 条 `setenforce` 授权"完全一致**，
  但**我给的因果链是错的**。
* 更重要的后果：**DFRoot 那招 `WRITE_ONCE(enforcing, false)` 在这台机器上结构上是成立的**
  （字段在、`sel_write_enforce` 在、`CONFIG_SECURITY_SELINUX_BOOTPARAM` 未开所以不能靠 cmdline）。
  它缺的只是"**当前域有没有 `kernel:security setenforce`**"——而你的合并策略里是 **0 条授权**
  （AOSP 源码同样是 `neverallow * kernel:security setenforce/load_policy`）。
  → **"关不掉"这个结论不变，但因果链要改**：不是"字段被编译掉"，而是"没有任何域被授予权限"。
* ⚠️ **我上一轮对 `Invalid argument` 的解释也一并撤回**：既然 `.write` 存在，`avc_has_perm` 失败
  应返回 `-EACCES`（toybox 会打印 Permission denied），可你实测到的是 `-EINVAL`。
  `sel_write_enforce()` 里只有 `*ppos != 0` 和 `sscanf` 失败会返回 -EINVAL。
  **我没有验证过成因**，别再拿它当论据；要定案只需一次裸探测：`open(O_WRONLY)`+`write("0")`
  后自己打印 errno（放在 qemu 里做，不要放 payload 里赌）。

`docs/LOADPOLICY.md §0/§2` 已同步更正。

## 3. 这台机器的真实"门"（来自它自己的 config，不是推测）

| 门 | 值 | 对利用链的意义 |
|---|---|---|
| `CONFIG_USER_NS` | **未设置** | 第一 filter：**所有依赖 `unshare(CLONE_NEWUSER)` 的公开 PoC 直接不适用**（DirtyFrag 的 xfrm-ESP 变体就是这类；你 v6 走的是 Android `IpSecManager` 那条非 userns 路径，所以还能用） |
| `POSIX_TIMERS=y` `HIGH_RES_TIMERS=y` | y | CVE-2026-98260 的触发前提满足 |
| `KPROBES=y` `FTRACE=y` `KPROBE_EVENTS=y` `UPROBE_EVENTS=y` `KALLSYMS=y` | y | LKM 里可用 kprobe 取 `kallsyms_lookup_name`；ftrace 类"内核读/写配方"可用；`CONFIG_KALLSYMS_ALL` 未测（用 `grep KALLSYMS_ALL config` 确认） |
| `BPF_SYSCALL=y`、`USERFAULTFD=y` | y | 你实测的 `bpf→EACCES` / `userfaultfd→EPERM` 是 **策略/sysctl 挡的，不是没编**。拿到内核写或 permissive 域之后，这两条会**重新开门**（`vm.unprivileged_userfaultfd`、`kernel.bpf_disabled` 都可写） |
| `CFI_CLANG=y` `SHADOW_CALL_STACK=y` `ARM64_PAN=y` `ARM64_MTE=y` `VMAP_STACK=y` `HARDENED_USERCOPY=y` `SLAB_FREELIST_HARDENED/RANDOM=y` `DEBUG_LIST=y` `STACKPROTECTOR=y` | 全 y | 控制流劫持基本无望 → **只能打数据**；你 io_uring 研究里看到的 "corrupted list" oops 来自 `DEBUG_LIST=y` |
| `CONFIG_STATIC_USERMODEHELPER=y`（**含路径选项**） | y | `/proc/sys/kernel/modprobe` 劫持、call_usermodehelper 换 program 全线失效 |
| `CONFIG_MODULE_SIG_FORCE=y` `MODULES=y` | y | 未签名 `.ko` 必被拒；清 `sig_enforce` 是必要前置 |
| `ARM64_4K_PAGES=y` | y | 页大小 4096（`16K/64K` 均未选） |
| `CONFIG_SECURITY_SELINUX_BOOTPARAM` | **未设置** | 不能用 `enforcing=0` 内核参数走非 DEVELOP 那条 disable 路径 |

## 4. 补丁状态：静态标记判定（含方法学边界）

`.BTF` **不在这个 Image 里**（扫了 464 处 `\x97\xeb` 无合法头），但结构体成员名以明文留在
`.rodata`/名字表里，可以做"字段是否随修复引入"的判定：

| CVE | 修复引入的可辨识标记 | 镜像实测 | 结论 |
|---|---|---|---|
| **CVE-2026-143204** TCP 角色切换 UAF（`8cc3aef0cb19`：往 `inet_connection_sock` 的空洞插 1 字节 `unhashed_state`） | 新字段名 `unhashed_state` | `icsk_pmtu_cookie` **存在**、`unhashed_state` **不存在** | **强烈指向未回补 → 适用**。三条独立证据同向：字段缺失 + `5.15` 已 EOL 未带该补丁 + ASB 2024-12 |
| **CVE-2026-143466** `IPV6_ADDRFORM`（`31c5ea8a3296` 删分支） | 纯删代码，**无新符号** | `do_ipv6_setsockopt` 仍在 | **静态判不了**。用 §5 探针一：`setsockopt(IPPROTO_IPV6, 7, AF_INET)` → `ENOPROTOOPT`=已修，其它=未修（不竞争、不会崩） |
| **CVE-2026-98260** exec 失败路径 CPU-timer UAF | 修复是移动 `begin_new_exec()` 里的调用点，无新符号 | `posix_cpu_timers_exit` / `exit_itimers` / `release_task` 均在 | **靠版本判**：本机 5.15.107 < 修复版本 5.15.226；触发不需要 userns → 适用性高 |
| CVE-2026-43284 DirtyFrag | — | v6 真机可用 | 已确认未修（**但它只给文件页缓存写**，给不了内核段写） |
| CVE-2026-43500 rxrpc 变体 | 需 `rxrpc` | GKI 不含 | 不适用 |
| CVE-2026-43499 GhostLock / io_uring 家族 | 代码在 | 你的栈几何 (-28) 与 `task_work` 语义分析 | 已由你方判死，本文不复判 |

⚠️ **方法学边界（别把这套当确证）**：

* 符号名"不存在" ≠ 代码被删：`cleanup_timerqueue`、`io_poll_get_ownership` 这类
  static/被内联函数名本来就可能是 LBT 符号或根本不出现在名字表里。**我上面所有"缺失"结论里，
  只有"修复新增字段名缺失"这一类是可信的**（即 143204）；其余必须运行时定案。
* 同理：`enforcing`/`permissive_map`/`policydb` 这些名字出现在名字表里，可作为
  "该成员在 `__randomize_layout` 后的 build 里存在"的旁证，但**偏移仍必须实测**。

## 5. 交给下一个执行环境：qemu 套件（本沙箱做不到）

Pi 4B（Cortex-A72，ARMv8.2，64 位系统带 `/dev/kvm`）跑 ARM64 Android 镜像是最合适的组合：
同架构 + 硬件虚拟化 + 可在板上原生编译探针。必须满足项：

```sh
qemu-system-aarch64 -machine virt -cpu cortex-a72 -smp 2 -m 1024 -nodefaults \
  -kernel ./Image -initrd ./it.cpio.gz -no-reboot \    # ★ 一定要 -no-reboot：panic 时留下日志
  -netdev user,id=n0 -device virtio-net-device,netdev=n0 -device virtio-tablet-pci \
  -serial file:serial.log
# -append "console=ttyAMA0 panic=-1 kptrestrict=0 nokaslr"    # 先 nokaslr 验结构，再开 KASLR 验 slide
```

* **必须 `nokaslr` 先跑通**：你的 143204 链里 `selinux_state - 0x17c`、`cred + 0x40` 这类常数
  是**偏移假设**，KASLR 与 `__randomize_layout` 会让它在 qemu 与真机上都不成立。
* 注意 **qemu≠真机**：这里 boot 的是同一个 `kernel_Image`（结构/行为一致），但
  DT 是 `qemu virt`、initramfs 是自制、且**没有 Android 的 SELinux 策略加载**（策略在
  boot/vendor_boot 的 `.sepolicy` 里，qemu 下没有 init 加载它 → 你会在"无 SELinux"的状态下测到成功，
  这在真机上并不成立）。因此 qemu 适合做**结构偏移测量、竞争窗口稳定性、slab/回收命中率统计**，
  不适合做"绕过成功与否"的最终判据。
* `dtbo.img` / `vendor_boot.img` 是 **lz4**，解它们需要 `lz4c -d` 或 `pip install lz4`；
  `vbmeta.img` 28672 字节只是 AVB 元数据，别写。
* 三个零风险探针 + 偏移测量脚本见 `docs/qemu-kit/`（同一个 commit，可直接拷到 Pi 上编译）。

## 6. 仍然没有解决的事

* **vendor 是否私自回补**：只有行为探针能定案（`-o` 返回值 + `dmesg`）。
* **`CONFIG_SECURITY_SELINUX_DEVELOP=y` 与"0 条 setenforce 授权"共存** ——意味着 SELinux 的
  permissive 开关在内核里是**可写的**，只是**没有任何域被授予权限**；于是"能不能关"最终归结为
  "能不能不通过 `avc_has_perm` 就改到那个 bool"，即回到内核写原语。**这条路线重新变得可评估**。
* 1.4 的 `+0x88` 字段语义仍未反推出来；在此之前，任何占用区域头部的 payload 都不该上机。
