# P20 (EML) DirtyFrag Root 移植报告

> 基于 [`fzsz-mrjiang32/DirtyFrag-NDL-W00` PR #4（BZH-W30 移植）](https://github.com/fzsz-mrjiang32/DirtyFrag-NDL-W00/pull/4)，
> 目录结构、构建链与 APK 组成对齐上游 `exploit/bzh-w30/`；接口（hook 偏移 / payload 偏移 / 触发参数）
> 与上游一致，差异集中在 P20 的「无电脑、无 ADB、无外部文件」运行条件与诊断/探测代码。

## 1. 目标环境

| 项 | 值 |
| --- | --- |
| 设备 | HUAWEI P20（EML 系列，Kirin 970） |
| 系统 | HarmonyOS 3（底座约 Android 10 / API 29） |
| `uname -a` | `Linux localhost 4.14.116 #1 SMP PREEMPT Fri Apr 14 19:43:07 CST 2023 armv8l Android` |
| 用户态 | Termux `armv8l`（32 位用户态）；内核为 `aarch64` → payload / `.so` 全部 `aarch64-linux-musl` 构建 |
| 前置实测 | 同平台华为擎云 C3 上 DirtyFrag 已验证可行 |

## 2. 偏移零改动（与上游 BZH-W30 对照）

| 校验项 | BZH-W30（PR #4） | P20（实测） | 结论 |
| --- | --- | --- | --- |
| `/system/lib64/libc++.so` 大小 | 841832 B | 841832 B | 一致 |
| `0x7c0d4` 原指令 | `1f 00 00 39` = `0x3900001f`（`strb wzr,[x0]`） | `1f 00 00 39` | 一致 |
| `0xc1130` code cave | 3792 B 全零 | 3792 B 全零 | 一致 |
| `.rela.dyn` / `.rela.plt` 对 cave 的引用 | 0 | 0 | 一致 |
| 跳转字 | `0x14011417` | `0x14011417` | 一致 |
| 内核版本 | `4.14.116`（2022-08-19） | `4.14.116`（2023-04-14） | 同分支，编译日不同 |
| `libc++.so` SHA-256 | — | `9a30c7a29915eb00045ea429e35d9823b1f603bcca0f98cc60882d2cc2dcc3bf` | 本机采样 |

`0x7c0d4` 经 dynsym 确认是 `std::__1::basic_ostream<char>::sentry::sentry(basic_ostream&)`
的首指令（函数 0x7c0d4–0x7c124）。hook 把这条 `strb wzr,[x0]` 改成 `b 0xc1130`，payload
收尾处补回 `strb wzr,[x0]` 并跳回 `0x7c0d8` 继续跑原构造函数。因此 `exp_p20.c` 的
`HOOK_FILE` / `HOOK_OFF` / `PAYLOAD_OFF` 与上游完全一致。

## 3. 与上游的差异清单（`exploit/p20-eml/` ↔ `exploit/bzh-w30/`）

| 文件 | 与上游差异 |
| --- | --- |
| `aes256.h`, `mkblob.py`, `dfsh.c`, `df_shell.py`, `v27_a11y/accessibilityservice.xml` | 逐字节相同（`v27_a11y` 的 java/manifest 只改包名 `bzh.df`→`p20.df`、日志 TAG `DFBZH`→`DFP20`） |
| `exp_p20.c` | 首行注释；`if (!mode) mode = "root"`；删 `sleep(120)` 但**保留 native 返回前还原页缓存**；允许 `first_insn == branch` 幂等重触发；每次触发把 `/dev/df24` 等长改成 `/dev/dfXX` 随机 guard；其余与 `exp_bzh.c` 相同 |
| `payload_v26.S` | P20 运行条件 + init 域直连 TCP root shell + 诊断（§4、§7） |
| `README.md` | 按上游格式说明 P20 环境、构建与阶段边界 |
| `repack.py` | 仅把硬编码 Windows 路径改为脚本所在目录（上游文件本身无法在 Linux 复现） |

`exp_p20.c` 其余部分未动：`--encap-port/--sender-port/--spi/--aes-key`、`--mode test/root/restore`、
`trigger_orphan()` 双 fork 均与上游一致。

## 4. payload_v26.S 的 P20 改动（2656 B → 2224 B，code cave 3792 B，余量 1568 B）

| 改动 | 原因 |
| --- | --- |
| 入口保存 `x19–x28`（上游 v26 只保存 `x0–x18,x30`），`out:` 处 `add sp,#256` 并逐个恢复 | hook 命中的是 `sentry` 构造函数，调用方按 AAPCS64 假定 `x19–x28` 不被破坏；上游 v26 用完这些寄存器后直接返回，会污染 callee-saved 寄存器 |
| **去掉 `setexeccon(u:r:shell:s0)` 与 toybox `nc`**，改为 init 域直接 `socket/bind/listen(127.0.0.1:12345)` → `accept` → `clone` → `dup3(conn,0/1/2)` → `execve("/system/bin/sh", {"sh",NULL}, {"PATH=...",NULL})` | 2.2–2.5 实测 `setexeccon` 成功、`execve` 成功，但 `nc` 在 `u:r:shell:s0` 下始终没监听起来且 stderr 为空（`df9.n0` 空）。监听与 exec 都放在已验证可写 `property_service`、具备 `CAP_NET_BIND_SERVICE` 的 `u:r:init:s0` 域，彻底消除 shell 域 / nc / mksh 依赖；App 侧仍连 TCP 12345，协议零改动 |
| `.Lreport` 父进程保持 `child_exit`（2.7 回退） | 2.6 曾改为 `b out` 恢复现场，真机触发重启；退回 2.5 的已验证路径。`.Lserve` 子进程才是常驻监听者 |
| 端口常量 `0x3039` → `0x3930`（**2.8 修复**） | payload 直接 `strh` 写 `sockaddr_in.sin_port`，内存里必须是网络序 `30 39`；2.6/2.7 写 `0x3039` 在小端机落盘为 `39 30`，实际绑的是 `14640`，而 App/探针连的是 12345 → 永远显示未监听。2.8 改为 `0x3930` 后内核解出 12345 |
| guard 每次触发用随机名（`exp_p20.c` 等长替换 `/dev/df24` → `/dev/dfXX`） | 上次失败残留的 guard 会把后续触发永久挡在门外；等长替换不移动任何偏移 |
| `df9.g0 = "gd\|<guard rc>"`、`df9.g1 = "mm\|<mmap rc>"` | guard / mmap 失败时不再静默 `out` |
| `df9.p0 = "<sock fd>\|<bind rc>\|<listen rc>\|<fork rc>"`、`df9.s3 = "ex\|<execve rc>"` | 直接读 init 域 TCP 监听四步与 exec 失败码；不再需要 Termux 读 `/data/local/tmp`（`untrusted_app` 无权限） |

`payload len 2224 padded 2224`，`tail branch @0xc1868 = 0x17feea1c`，hook 跳转字仍为 `0x14011417`。

## 5. 构建链（与上游 README 一致，zig 0.13.0）

```sh
zig cc -target aarch64-linux-musl -c payload_v26.S -o payload.o
zig ld.lld --image-base=0 -Ttext=0xc1130 -o payload.elf payload.o
python mkblob.py
zig cc -target aarch64-linux-musl -static -O2 -o libdfroot.so exp_p20.c
zig cc -target aarch64-linux-musl -static -O2 -o dfsh dfsh.c    # 可选，P20 已不需要
# javac --release 11 → d8 --min-api 29 → aapt2 link → python repack.py → zipalign → apksigner
```

本次构建产物（3.0：复用现成 4.14.116 华为 KernelSU 模块 + DirtyFrag 加载）：

不再自研通信通道。复用 ryanleezh-cn/noh-an01-temproot 的 KirinSU（基于 CDY
ksu_cdy，UAPI v6，适配华为 4.14.116）模块源码 `ksu_noh.c`，用 P20 的 4.14.116
源码 + `p20_defconfig` 生成的配置头重新编译（`exploit/p20-eml/ksu_noh_p20/`）：

- 导出符号核对：60 个未定义符号全部由 P20 内核 EXPORT_SYMBOL 导出；
- vermagic `4.14.116 SMP preempt mod_unload modversions aarch64`；
- `__this_module` 832 B、`__cfi_check` 位于 4096 对齐 `.text.cfi`；
- `__versions` 为占位条目，P20 未开 MODULE_SIGNATURE，无需签名。

模块初始化末尾新增 `ksu_deploy_assets()`：用伪造 creds（uid0+full caps+init
session keyring，读写分别切 init/shell SELinux sid）把 App 暂存在
`/data/media/0/Download/df9`（FUSE 路径兜底）的 `su`、`ksud` 复制到
`/data/adb/{su,ksud,ksu/bin/...}`，并用 `inode->i_security->sid` 直接设成
`u:object_r:system_file:s0`（`deploy.log` 逐步记录结果）。同时读 `allow_uid`
把加载器 App 的 uid 加入白名单，使 App 能立即用 `/system/bin/su -c id` 自检。

加载链（`exploit/p20-eml/v30/`）：
1. 嵌入式 `kernelsu.ko`（64104 B）经 DirtyFrag CBC 写进 `/vendor/lib64/*.so`
   的页缓存（该文件为 vendor_file，vendor_modprobe 才有 module_load 权限）；
2. 656 B shellcode 写入 libc++.so 0xc1130，hook 0x7c0d4 `strb wzr,[x0]`；
3. init uid0 tid1 命中后 fork，子进程写 `u:r:vendor_modprobe:s0` 并
   `execve("/vendor/bin/insmod", [insmod, vendor_path])`（失败时试 toybox /
   /system/bin/insmod）；
4. 原生进程看到 guard `/dev/df30` 后还原 hook、再把 cave 写回原字节并校验。

App 3.0：
- 新 UI（`MT Root P20 · KernelSU`）：版本条、状态、日志；一键把 assets 里的
  `su`（720048 B）、`ksud`（3852968 B）、`KernelSU-Manager.apk`（7911818 B）
  暂存到 `/storage/emulated/0/Download/df9/`，写 `allow_uid` 与空 `deploy.log`；
- 触发加载链；轮询 `deploy.log`；用 `/system/bin/su -c id` 自检，
  成功后状态显示「Root 已就绪（KernelSU 已加载）」；
- 提供「安装 / 打开 KernelSU 管理器」，用内置 ApkProvider 拉起安装器
  （管理器为随包附带的 KernelSU Manager v3.1.0 / 32302，UAPI v6，Android 10 适配版）。

构建产物：
- `exploit/p20-eml/ksu_noh_p20/kernelsu.ko`：64104 B，SHA-256
  `808381d64b631e5abbb9e62f69321f8f0e965a208d0133a7ae5f6cbd0600481e`
- `exploit/p20-eml/v30/payload.bin`：656 B（内嵌于 libdfroot.so）
- `lib/arm64-v8a/libdfroot.so`：1264624 B，SHA-256
  `b77613a51684d9690f7f789a23810a42203f4bf668ee86fe9fc97af4e60e9dc4`
- `DFP20-MTRoot-v3.0-P20.apk`，SHA-256
  `53890a53c9e80c1b320cf08780ffec5c7ed3b36706500ef842119548b5391226`
  （versionCode 40 / 3.0-P20，minSdk 29 / targetSdk 29，同签名可覆盖旧版；
  大小 12,477,234 B，含读取/写入存储与 REQUEST_INSTALL_PACKAGES 权限）

旧版 2.14 及之前的自研通信 payload 全部作废，不再使用。

2.9 复盘：2.9 在 init 域追加了 `finit_module` / 创建 /dev、/data/local/tmp 文件 / AF_UNIX bind 等写操作探测，
且沿用了 2.7 起"只还原 hook 不清 cave"的还原逻辑；真机触发后出现卡死（截图无法保存、桌面无锁屏），
与 2.0/2.1 页缓存未还原的症状一致。2.10 把这两点都改掉：不做任何写操作/模块加载探测，并完整还原 cave。

2.8 真机实测结论（2026-12-31）：`df9.p0=d9|fffffff3|00000000|00000000` →
`socket` 成功、`bind(127.0.0.1:12345)` 返回 **-EACCES(-13)**（SELinux 拒绝 init 域 bind 端口），
`listen` 返回 0 只是因为未绑定的 socket 被内核自动绑到了随机临时端口，`fork` 成功。
即 2.6–2.8 的"init 域监听 TCP 12345"方案被 SELinux 在 bind 一步硬拒，不是字节序或代码问题。
2.9 起放弃该路线，转向"init 域探针 → 加载 KernelSU/NekoSU LKM"。

## 6. 与之前失败版本的根因对照

此前自行改造的 stage1 APK 出现 `exit=159`（= `128 + SIGSYS(31)`），日志里连 `libdfroot.so`
的首行输出都没有，说明进程在 `main()` 之前就被 Android 10 seccomp 杀死。根因是自改用
`aarch64-linux-gnu-gcc -static`（glibc 静态）而偏离上游的 `zig cc -target aarch64-linux-musl -static`
（musl 静态）。此后 payload / 应用全部回到上游实现（PR #4 的 v26 payload + main 分支的
MT Root `xyz.mrjiang32.mtroot`），只在其上做「运行条件替代 + 诊断 + 探测」的最小改动。

## 7. 真机诊断属性与已验证结论

### 7.1 `df9.*` property（App 日志与 `getprop` 均可读，无需 root）

| 属性 | 含义 |
| --- | --- |
| `df9.t1` | `hello`：已进入 `.Lreport`（guard、clone、mmap、TCP listen、二次 clone 全成功） |
| `df9.g0` | `gd\|<rc>`：guard `openat("/dev/dfXX")` 返回值，`ffffffef` = `-EEXIST`（已有实例占用） |
| `df9.g1` | `mm\|<rc>`：`mmap(2 MiB)` 返回值 |
| `df9.p0` | `<sock fd>\|<bind rc>\|<listen rc>\|<fork rc>`：init 域 TCP 监听四步，`00000000` 为成功 |
| `df9.s3` | `ex\|<rc>`：`execve("/system/bin/sh")` 失败时的 errno（成功则属性不出现） |

### 7.2 真机已验证结论（2.2–2.5 实测，stage-2 探测已从 payload 移除）

- `df9.p4=se|0000000c`：`setexeccon(u:r:shell:s0)` 成功写 12 字节；
- `df9.p6=vm|00000016`、`p7/p8` 未出现：`setexeccon(u:r:vendor_modprobe:s0)` 与
  `execve("/vendor/bin/modprobe")` 均成功；
- `df9.p9=fm|fffffff3`：init 域直接 `finit_module()` 被 SELinux 拒（-EACCES）；
- `restore site: hook=0x3900001f payload_head=00000000 rc=0/0 OK`：现场还原成功，不卡死；
- `nc` 在 `u:r:shell:s0` 下未监听且 stderr 为空 → 2.6 起不再走 shell 域 / nc，监听与 sh 全在 init 域。

这些探测代码已从 2.6 payload 移除以腾出 cave 空间；结论已固定，无需每次触发重复探测。

## 8. 阶段边界

- **阶段 1（本目录覆盖）**：DirtyFrag 页缓存写 → `u:r:init:s0` 的 `uid=0` root shell
  （init 域直接监听 `127.0.0.1:12345`，每连接 `clone` + `dup3` + `execve("/system/bin/sh")`）。
  触发：装 APK → 打开 MT Root → 「一键获取 Root」。
- **阶段 2（LKM / root 管理器）**：见 §10.2，P20 内核 `# CONFIG_KPROBES is not set`，
  KernelSU / KernelSU-Next 的 kprobe 集成是编译期硬依赖，BL 锁定下无法直接上 KSU；
  GhostLock `--perm` 同样未移植。
- **阶段 3（未适配）**：无障碍服务 `BootA11yService` 开机自启。

## 9. 上游 main 主线 MT root 应用接入

`app/` 来自上游 main 分支 `xyz.mrjiang32.mtroot`（完整 UI：一键获取 Root、Publish SSH、
实时日志与命令框），主体逐字节复用上游，仅做五处 P20 适配：

1. `app/build.sh`：`--min-sdk-version 31 --target-sdk-version 34` → `29 / 29`；
   `d8 --min-api 31` → `29`（P20 为 Android 10 / API 29）。
2. `exp_p20.c`：`if (!mode) mode = "root";`——上游 MT root 的 `triggerExploit()` 不传 `--mode`。
3. `exp_p20.c`：去掉 PR #4 的 120s dump window，但**保留页缓存还原**：触发后轮询 12345 最多 6s，
   再等 1.5s，在 native 返回前用当前 sk 把 hook 还原为 `0x3900001f`（2.7 起**不再清零 cave**，
   因为 `.Lserve` 常驻 root server 在 cave 里执行，清零会把它变成全零指令）；
   允许 `first_insn == branch` 时幂等重触发；每次触发换随机 guard 名。
   （2.0/2.1 曾误删还原，导致 hook 永久留在 libc++.so，整机 C++ 进程跳进 payload 后连锁卡死，2.2 修复。）
4. `payload_v26.S`：init 域直连 TCP root shell + 诊断（§4、§7）。
5. 版本与诊断：`AndroidManifest.xml` `versionCode 8→26`、`versionName 1.7→2.6-P20`、
   `android:label="MT Root P20"`；`MainActivity.java` 主页顶部动态从 `PackageManager` 读取
   versionName / versionCode 并连同 payload 2224B 一并显示（副标题 `NDL-W00` 改为 `EML-AL00/TL00`）；
   新增「诊断信息」按钮与 `collectDiagnostics()`：用反射读 `SystemProperties.get()` 把 payload 直写
   `/dev/socket/property_service` 的 `df9.*` 键及 `/dev/df*` guard、`:12345` 状态打印到 App 日志，
   触发后 2.5s / 6.5s / 超时自动采样，不再依赖 Termux `getprop` 与猜测文案。

**关于去掉 120 秒等待**：上游 main 分支的 `app/lib/arm64-v8a/libdfroot.so`（125224 B，
SHA-256 `35aff9c9…`）是面向 NDL-W00 / Android 14 / GKI `5.15.149-android13-8` 的 DFRoot LKM +
`/data/user_de/0/df.root/bootstrap` 持久化路线，只有 `sleep(1)`（double-fork 孤儿化），触发后
立即返回，`HANDOFF.md:140` 也明确其 5.15 偏移不能给 4.14.116 背书。P20 无法直接加载该 LKM，
故 native 沿用 PR #4 BZH-W30 的 one-shot 页缓存写，但必须对齐主线 `triggerExploit()` 的同步契约：
native 返回后 ESP 解密通道即消失，120 秒 dump window 不可能再执行，因此页缓存还原必须在
native 返回前、ESP 通道仍打开时完成（2.2 起已实现；重启也会清空页缓存）。

MT root 前端的 `triggerExploit()` 参数（`--encap-port` / `--sender-port` / `--spi` / `--aes-key`）
与 BZH-W30 `exp_bzh.c` 完全一致，root 通道端口同为 `127.0.0.1:12345`。

⚠️ exploit 运行有极低概率触发内核 panic 自动重启；仅用于自有设备并提前备份数据。

## 10. 模块加载签名行为：多仓库交叉核查

此前依据上游 `docs/LOADPOLICY.md` 的「`CONFIG_MODULE_SIG_FORCE=y` ⇒ KernelSU 不可能」推断 P20，
属于**把 NDL-W00 的设备配置误套到 Kirin 970**。跨仓库核查后结论如下。

### 10.1 源码级：签名检查的真实分支

| 来源 | 实现 | 结论 |
|---|---|---|
| Linux v4.14 `kernel/module.c` | `#ifdef CONFIG_MODULE_SIG` 才检查；否则 `module_sig_check()` 直接 `return 0` | 未开 `CONFIG_MODULE_SIG` 时完全不验签 |
| P20 开源内核 `HwFans/EML_AL00_TL00_02_HM_opensource` `kernel/module.c:2837-2877` | 与主线同构，仅多 `saaudit_log(MOD_SIGN, ...)`；`if (err == -ENOKEY && !sig_enforce) err = 0;` | 未签名模块在 `sig_enforce=0` 时放行；**签名块存在但损坏（`-EBADMSG`/`-EKEYREJECTED`）仍被拒**，自编 `.ko` 必须不带签名尾 |
| 同上 `kernel/module.c:287-290` | `sig_enforce = IS_ENABLED(CONFIG_MODULE_SIG_FORCE)`；仅未设 FORCE 时才有 `module_param(sig_enforce, bool_enable_only, 0644)` | `bool_enable_only` 只能 0→1，不能运行时把 1 改 0 |
| Linux 官方文档 `Documentation/admin-guide/module-signing.rst` | 所有签名检查都在内核内完成，insmod / modprobe / `init_module()` / `finit_module()` 走同一路径 | **不存在按 uid / capability / SELinux context 免签名的分支**；`vendor_modprobe` 能加载厂商 `.ko` 是因为那些文件本身合法签名 |
| `RamenFast/zenfone9-root/KERNELSU.md` | `insmod -f` 需要 `CONFIG_MODULE_FORCE_LOAD=y`；`ksud late-load` 负责符号重定位与 vermagic 重写；唯一硬门槛是 `CONFIG_MODULE_SIG_FORCE=y` | 若签名门槛不存在，可从临时 root 直接 late-load LKM |

### 10.2 P20 设备侧：公开配置与必须实测的项

`HwFans/EML_AL00_TL00_02_HM_opensource/kernel/arch/arm64/configs/merge_kirin970_defconfig`
（仓库 `README_Version.txt` 注明对应 **2021-08-27** 软件版本，早于本机 2023-04-14 鸿蒙 3）：

```
# CONFIG_MODULE_SIG is not set          ← module_sig_check() 为空，签名不是门槛
CONFIG_MODULES=y
CONFIG_MODVERSIONS=y
# CONFIG_MODULE_FORCE_LOAD is not set
# CONFIG_KPROBES is not set             ← KernelSU kprobe 路线不可用，需手动源码集成
CONFIG_CFI_CLANG=y
CONFIG_STRICT_KERNEL_RWX=y
# CONFIG_SECURITY_SELINUX_DEVELOP is not set
```

因此**「P20 未签名 `.ko` 一律被拒」的结论不成立**，但 KernelSU 仍不可直接加载：
`kernel/Kconfig` 明确 `config KSU ... depends on KPROBES && EXT4_FS`，而 P20 是
`# CONFIG_KPROBES is not set`（编译期选项，无法运行时打开；KernelSU-Next 同样依赖 kprobes），
叠加 `CONFIG_MODVERSIONS=y`、`CONFIG_LTO_CLANG=y` / `CONFIG_CFI_CLANG=y`、非 EXPORT_SYMBOL 符号限制，
以及 v1.0+ 已放弃非 GKI 内核。真正待验证的门槛是：
① 本机鸿蒙 3 内核是否仍保持 `CONFIG_MODULE_SIG=n`（`/proc/config.gz` 与 `/proc/cmdline` 的
`module.sig_enforce`）；② 能否拿到 SELinux `module_load` 授权与 `CAP_SYS_MODULE`（payload 的
`df9.p9` / `df9.p6` 把这两项做成一次触发就能读到的返回值）；③ `vermagic` / `__versions` 与
`CONFIG_CFI_CLANG`；④ `CONFIG_KPROBES=n` 意味着只能走 KernelSU 非 GKI 的「手动改源码」，
且仍需重编 boot.img（BL 锁）。

### 10.3 真机一次性验证（root shell 里执行）

```sh
echo "--- CMDLINE ---"; cat /proc/cmdline
echo "--- CONFIG ---"; zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(MODULE|MODULES|MODULE_SIG|MODULE_FORCE_LOAD|KPROBES|CFI_CLANG|KALLSYMS_ALL)' || echo config_gz_unreadable
echo "--- ENFORCE ---"; cat /sys/module/module/parameters/sig_enforce 2>&1; cat /sys/kernel/security/lockdown 2>&1
echo "--- KEYS ---"; keyctl show %:.builtin_trusted_keys 2>&1 | head -20
echo "--- KALLSYMS ---"; grep -wE 'sys_call_table|kallsyms_lookup_name|selinux_state|policydb_read' /proc/kallsyms | head -10
echo "--- SELINUX ---"; id -Z; getenforce
echo "--- LABELS ---"; ls -Z /vendor/bin/insmod /vendor/bin/modprobe /vendor/bin/toybox_vendor 2>&1
```

判据：`CONFIG_MODULE_SIG=n` 或 `sig_enforce=0` 时未签名 `.ko` 在签名层面可通过；
若 `CONFIG_MODULE_SIG=y` 且 `sig_enforce=1`，则必须内核信任密钥签名，自编模块被拒。

## 11. v3.1：DirtyFrag 触发链改用 DFRoot 上游源码（P20 最小适配）

3.0 的 `v30/exp_p20_v30.c` + `v30/payload_v30.S` 是自写的触发/壳代码，用户明确要求
「触发漏洞也用现成的，不要自写」。3.1 把触发整段替换为
[`diabl0w/DFRoot`](https://github.com/diabl0w/DFRoot) 的源码，commit
`7a6513a69ce4c1a90b68d857c26347bf166ffe10`（2026-11-06）：

- native：`app/src/main/jni/{exp.c, elf_parser.c, libcxx.S, splicehelper.c, include.inc, aes256.h}`
  → 放在 `exploit/p20-eml/v31/upstream/`，与上游 diff 见 `v31/v31_p20.patch`；
- Java：`app/src/main/java/df/root/ExploitRunner.java` 的 IpSecManager 段
  → `app/src/.../DfrootRunner.java`（去掉上游的 SU-manager 选择 / libksud 暂存，因为
  KirinSU 模块自己从 `/data/media/0/Download/df9` 部署 su/ksud）。

保持不变的上游核心：AES-CBC 的 IV 计算（`AES_ECB_DEC(old)^desired`）、ESP 40 字节组包、
`vmsplice` + `splice(file→pipe→UDP)`、`compute_iv`/`patch_file_cbc`、`find_hook_target()`
（dynsym 查符号、尾部 slack/零 run cave、BTI/PAC 前导处理）、libc++→libbase fallback、
`hook_insn`/`jmpback` 计算、`libcxx.S` 的 uid0+tid1 判定、`/dev/df33` 互斥、clone/fork、
`/proc/self/attr/exec` 写 `u:r:vendor_modprobe:s0`、execve insmod、`cleanup()` 还原。

### 11.1 P20 适配点（7 条）

1. **KO 内嵌**：上游 8 个 GKI `dfroot-*.ko` → 只嵌 `ko/kernelsu-p20.ko`（= `ksu_noh_p20/kernelsu.ko`，
   64104 B，SHA-256 `808381d6…481e`），`KoImage[]` 仅 `{10, 4, 14}`；
2. **`read_device_versions()`**：`4.14` 直接返回 Android 10（鸿蒙 `uname -r` 无 `androidN` 串）；
3. **`detect_ko_target()`**：加 P20 的 `libstagefright_*` 候选并要求 `st_size >= KO 大小`，
   否则扫描 `/vendor/lib64` 取最小够大的 `.so`；
4. **直接读优先**：`g_direct = open(ko_target)` 成功则不 patch `crash_dump64`，
   KO 走 `use_helper=0`（`splice(fd)→UDP`）写入；失败才走 crash_dump64 桥
   （同时探测 `/apex/com.android.runtime/bin/crash_dump64` 与 `/system/bin/crash_dump64`）；
5. **成功标志**：`/dev/dfm0..6` → 读 `deploy.log` 末行 `done`（KirinSU `ksu_deploy_assets()` 写），
   轮询 10 s → 30 s；
6. **`libcxx.S` 兜底**：`/vendor/bin/insmod` 后再试 `/system/bin/insmod`、
   `/vendor/bin/toybox insmod`、`/vendor/bin/toybox_vendor insmod`（鸿蒙是否带
   `/vendor/bin/insmod` 真机未确认）；
7. **构建兼容**：musl 缺 `TEMP_FAILURE_RETRY` 宏 → 在 `exp.c` 补定义；`elf_parser.c`
   补 `<stdint.h>/<sys/types.h>`。

### 11.2 构建后校验

用上游 `find_hook_target()` 在 P20 的 `libc++.so`（SHA-256 `9a30c7a2…c3bf`）上实测：

```
rc=0 hook=0x7c0d4 payload=0xc1130 first=0x3900001f
```

即上游代码自行定位到与 3.0 人工核对完全相同的 `sentry` hook 偏移与 `0xc1130` cave，
无需 libbase fallback。

### 11.3 v3.1 产物

| 文件 | 大小 | SHA-256 |
|---|---|---|
| `exploit/p20-eml/v31/libdfroot.so`（strip） | 152784 B | `5a42b71477252e04c3e13c3150b8342fde2856c159d17e64f8ef29b0cb5f2f21` |
| `exploit/p20-eml/v31/ko/kernelsu-p20.ko` | 64104 B | `808381d64b631e5abbb9e62f69321f8f0e965a208d0133a7ae5f6cbd0600481e` |
| `app/dist/xyz.mrjiang32.mtroot-3.1-P20.apk` | 11363122 B | `6b220ec2a4452f55d94d856187f361965c3f9a5612f29d8728d7a4c54f47c5ca` |
| `DFP20-MTRoot-v3.1-P20.apk`（=上，workspace 交付） | 同上 | 同上 |

App 变更：`AndroidManifest.xml` versionCode 40→41 / versionName 3.0-P20→3.1-P20；
`MainActivity.triggerExploit()` 改调 `DfrootRunner.run()`；进入时先跑一次 `su` 自检，
已 root 直接返回；失败时若 `/dev/df33` 已存在，提示重启（一次性互斥）。
`app/build.sh` 重写为自包含流程（本环境路径：`tools/bt/android-14` + `tools/platform29/android-10/android.jar`）。

### 11.4 真机待确认（3.1 首次）

- native 日志 `found ko_target: <path> (direct|bridge, crash_dump64=...)`：direct 代表
  P20 的 untrusted_app 可读 vendor_file；bridge 代表走了 crash_dump64。
- `patch: ... <- kernelsu.ko (64104 bytes, ...)` 与 `kernelsu: deploy done` 是否出现；
- `[su]` 自检是否 `uid=0`；若 `deploy.log` 为空，需看是 3 条 insmod 路径全失败还是
  insmod 被 SELinux/module 校验拒绝（此时重启后换路径再试）。

## 12. v3.2：3.1 真机结果与定位版

3.1（DFRoot 上游触发 + KirinSU KO）真机日志：`found ko_target: /vendor/lib64/libhiai_hcs.so
(direct, crash_dump64=/system/bin/crash_dump64)` → 写 KO 64112 B 成功 → `Found: hook=0x7c0d4
shellcode=0xc1130 len=680` → 写 cave/蹦床成功 → `=== init === Triggering hook...` →
`libc++: loading custom module`（**`/dev/df33` guard 已创建，说明 init uid0/tid1 的 shellcode
确实执行了**）→ `timeout` → 还原成功，但 `deploy.log` 为空、`/system/bin/su` 不存在。

结论：DFRoot 上游触发链（页缓存写、hook、orphan、shellcode 入口、guard）在 P20 上全部工作；
失败在 guard 之后的 insmod 一步，且 3.1 的 shellcode 丢弃了 insmod 的 stderr，原因不可见。

3.2 只改 `v32/libcxx.S`（加诊断）与 App 读 `df9.*` 属性：

- `df9.t1=v32`；`df9.a0`=8 个候选二进制的 faccessat 位图；`df9.a1`=attr/exec 写入返回值；
- fork 子进程依次 exec：`/vendor/bin/insmod`、`/system/bin/insmod`、
  `/vendor/bin/toybox insmod`、`/vendor/bin/toybox_vendor insmod`、`/vendor/bin/modprobe`；
  每次失败发 `df9.e0="<idx>|<errno>"`；
- wait4 得到 `df9.s0`（raw status）；stderr 经管道读回、清洗后发 `df9.m0/m1`（各 80 B）；
- `exp.c` 的 `shell_orig` 1024→4096；blob 2656 B ≤ 3792 cave；
- App 在触发后追加 `[diag] ...` 行（SystemProperties 反射，失败则 getprop）。

构建：`v32/build_v32.sh` → `libdfroot.so` 154760 B，SHA-256
`561f9dc1db425aa3667481ebd9514f23ffc4e998e0eaaeda4f56ed848bd6dce2`；
qemu-aarch64 冒烟通过（发现并修掉 `ldr x24,[sp]` 应为 `ldr w24,[sp]` 的 fd 读取宽度 bug）；
`find_hook_target` 仍为 `0x7c0d4 / 0xc1130 / 0x3900001f`。
APK `DFP20-MTRoot-v3.2-P20.apk` 11367218 B，SHA-256
`1614924b44288cb01a3719ecb252022ee63d383aec7d9b2d2294afec237911be`（versionCode 42 / 3.2-P20）。

## 13. v3.3：3.2 真机结果与第二步诊断

3.2 真机 `[diag]`：`t1=v32 ; a0=000000fb ; a1=00000016 ; s0=00000100`，无 `e0`、无 `m0/m1`。

- `a0=0xfb`：仅 `/vendor/bin/toybox` 不存在，其余 7 条路径都在（含 `/vendor/bin/insmod`、
  `/vendor/bin/toybox_vendor`、`/system/bin/insmod`、`/system/bin/sh`、`/vendor/bin/sh`）。
- `a1=0x16`：写 `u:r:vendor_modprobe:s0` 成功（22 B）。
- `s0=0x0100`：子进程退出码 1；`e0` 缺省说明首次 `execve("/vendor/bin/insmod")` 成功；
  `m0/m1` 缺省说明 stderr 管道读到 0 字节。

定位：v32 未保证 fd 0/1/2 被占用，若 init 的 1/2 是关的，`pipe2()` 返回 1、2，
子进程 `dup3(2,2,0)`=EINVAL 后 `close(2)` 把 stderr 关掉，insmod 报错全部丢失，
只剩退出码 1（qemu 冒烟宿主 0/1/2 都在，未暴露）。

v3.3 改动（仅 `v33/libcxx.S`，exp 不动）：

1. 进 worker 先 `openat("/dev/null", O_RDWR)` ×3 且不关闭 → `pipe2()` 必得 ≥3 的 fd；
2. 每条探针独立 fork/pipe，stdout+stderr 同时接管道；不再“exec 成功即停”；
3. 7 条探针（d 即属性名数字）：0 `/system/bin/sh -c "echo V33OK 1>&2"`（init 域，自检捕获）、
   1 `/vendor/bin/insmod`（无参）、2 `/vendor/bin/insmod <ko>`、3 `/system/bin/insmod <ko>`、
   4 `/vendor/bin/toybox_vendor insmod <ko>`、5 `/vendor/bin/sh -c "cat /proc/self/attr/current"`、
   6 `/vendor/bin/sh -c "insmod <ko>;echo R=$?"`；
4. 属性：`df9.s<d>`（wait4 状态）、`df9.m<d>`/`df9.x<d>`（输出前/后 80 B）、
   `df9.e<d>`（execve errno，仅失败时）；新增 `df9.lk` = `readlink("/vendor/bin/insmod")`。

校验：blob 2440 B（padded 2448 ≤ 3792）；`find_hook_target` 仍得
`hook=0x7c0d4 payload=0xc1130 first=0x3900001f`；qemu-aarch64 冒烟通过（7 探针属性齐全）。
产物：`v33/libdfroot.so` 154,544 B（`612ca7a2…c873`）；APK `DFP20-MTRoot-v3.3-P20.apk`
11,367,218 B（`1ab7df86…7d0b`，versionCode 44 / 3.3-P20）。

## 14. v3.4：3.3 真机 panic → 回退到安全探针子集

3.3（/dev/df33 守卫 + fd 修复 + 7 探针）真机 panic。3.1/3.2 未 panic，3.3 新增 7 条探针：
0 sh echo(init)、1 insmod 无参、2 /vendor/bin/insmod ko、3 /system/bin/insmod ko、
4 toybox_vendor insmod ko、5 vendor sh cat attr、6 vendor sh -c insmod。

判断：探针 3/4/6 中某条让另一个 insmod（不同于 2 号，2 号在 3.1/3.2 已证 exit 1 不加载）
真正调进模块加载，撞上 P20 内核硬门槛之一：CONFIG_CFI_CLANG + HKIP_CFI_HARDEN + 非
permissive（kernel/cfi.c handle_cfi_failure → VENDOR_EXCEPTION/BUG）；
add_module_to_shadow() 的 BUG_ON（__cfi_check 页对齐、shadow 槽位）或 cfi_harden 的
BUG_ON；或 ksu_noh_init 在 P20 上 oops（CONFIG_PANIC_ON_OOPS=y）。

v3.4 仅改 libcxx.S 探针表 + 守卫名 `/dev/df34`（App/exp 同步），保留 fd 修复与独立管道，
删除 3/4/6，保留并重排为 0 → 1 → 5 → 2（把与 3.1/3.2 等价的 2 放最后）。
若 3.4 不 panic，`df9.m2` 即 3.1/3.2 丢失的 insmod 报错原文。

校验：blob 2380 B（padded 2384 ≤ 3792）；find_hook_target → 0x7c0d4/0xc1130/0x3900001f；
libdfroot.so 154,480 B（c14f68c0…2adb）；APK 3.4-P20 11,367,218 B（4e509014…3e71），
versionCode 45。

## 15. v3.5：panе 根因定位在 cleanup 还原 cave，改为 cave 常驻 + panic_on_oops=0

3.4 真机仍在 exp 退出、App 打出「原生返回非 0」的瞬间 panic。该时刻正是 30 s 超时后
`cleanup()` 执行完、exp 返回。上游 cleanup 先还原 16 B trampoline，再逐块（16 B/次，
149 次 UDP/ESP 往返）把 2384 B cave 写回全 0。arm64 对文件页缓存被非写路径改写不做
I-cache invalidate：还原期间/之后仍有 CPU 上缓存着旧 trampoline（跳 0xc1130）的进程
（init 的日志/reaper 必经 `ostream::sentry`）跳进 cave，此时 cave 开头已被清 0（`udf #0`）
→ SIGILL；踩中 init（PID 1）→ `Attempted to kill init!` → panic。与 2.13 的教训
（子进程在 cave 中被清零）同源。3.3/3.4 探针多、fork/exec 多，缓存了跳转的 CPU/进程
更多，故命中概率大增；3.1/3.2 属幸存。

v3.5 改动：
1. `v35/exp.c cleanup()` 只还原 trampoline（16 B），**不还原 cave**；cave 为对齐空闲区，
   shellcode 自带 `uid==0 && tid==1` + `/dev/df35` O_EXCL 守卫，恒执行原指令并跳回，
   常驻安全（差异留到重启）。
2. `v35/libcxx.S` 开头尽力写 `/proc/sys/kernel/{panic_on_oops,panic_on_warn,dmesg_restrict,kptr_restrict}=0`，
   位图发布 `df9.pc`；探针仍为 v3.4 的 4 条（0/1/5/2），守卫 `/dev/df35`。
3. App 读 `df9.pc`，versionCode 46 / 3.5-P20。

校验：blob 2668 B（padded 2672 ≤ 3792）；find_hook_target 仍 0x7c0d4/0xc1130/0x3900001f；
qemu 冒烟 df9.pc=0000000f、s0..s2/s5/m 齐全；libdfroot.so 154,752 B（25c9255e…a754）；
APK 11,367,218 B（308b2050…21e7）。

## 16. v3.5 真机仍 panic + 超时 → v3.6 回到 v32 的分离 worker 架构

3.5 真机：仍 30 s 超时（deploy.log 无 done、su 不工作），panic 出现在“4 阶段完整跑完、
屏幕截图时”（约触发后 75 s）。3.5 的 cleanup 只写 16 B trampoline、不还原 cave，
而 panic 从 3.4 的“native 返回瞬间（~30 s）”推迟到 ~75 s，说明：
- cleanup 的 cave 还原不是 panic 根因（3.5 不还原也 panic）；
- 3.3–3.5 相对 3.1/3.2 的共同差异是 shellcode 把探针/`wait4`/属性发布都放进了
  **init 主线程**（3.1/3.2 是主线程 clone 后立刻 `ret_common`，全部工作在 fork 出的
  worker 里做）；3.5 的 sysctl 写入也是附加变量。

v3.6 以 `v32/libcxx.S`（真机不 panic 的版本）为基线，只做最小修改：
1. worker 开头 `openat("/dev/null",O_RDWR)` ×3（不关闭）→ `pipe2()` 必得 fd≥3，
   修复 3.2 的 `s0=0100` 但 `m0/m1` 为空的根因（`dup3(2,2)` EINVAL 后 `close(2)`）；
2. 子进程只保留 `/vendor/bin/insmod <ko>` 一条 exec（删除 3.2 从未执行到的 i1..i4）；
3. 新增 `df9.w0` / `df9.wn` 标记 worker 起止；去掉 3.4/3.5 的 3 条探针与 sysctl；
4. 主线程流程保持 v32：`guard(/dev/df36) → t1=v36 → a0 → clone(worker) → 返回`；
5. `exp.c` 沿用 v35 cleanup（只还原 trampoline，cave 常驻），marker `/dev/df36`。

校验：blob 2324 B（padded 2336）；find_hook_target 仍 `0x7c0d4/0xc1130/0x3900001f`；
qemu 冒烟（假 insmod 输出 stderr）：`t1=v36 a0 w0 a1 s0=00000100 m0=FAKE[...] wn=1`；
`libdfroot.so` 154408 B `c8b7c2b9…b821`；APK 3.6-P20 11367218 B
`3eb7c565…0790`（versionCode 47）。

## 17. v3.7：截图不可用 → App 把日志落盘到 ui.log；v3.6 payload 不变

3.5 现场新情况：攻击开始后系统截图无法保存（截图时 panic/重启），所以无法用截图回传
`[diag]`。另外 3.5 时 `ko_target` 选中的是 `/vendor/lib64/libhiai_hcs.so`（HiAI 库，
EMUI 截屏OCR/识屏相关），其前 64 KB 页缓存被 kernelsu.ko 覆盖，取景/识屏类功能可能加载
到损坏的 .so —— 列为待验证假设，不作为已确认结论。

v3.7 只改 App（native 仍是 v3.6 的 libdfroot.so，`c8b7c2b9…b821`）：
1. `appendLog()` 同时追加写入 `/storage/emulated/0/Download/df9/ui.log`（每次点击开始时
   清空），含 `[vendor]` 行（/vendor/lib64 中 ≥60000 B 的 .so 名+大小，最多 3500 字符）；
2. 结束写 `=== 流程结束 ===`，异常写堆栈；
3. 这样即使 panic/重启/截图失败，重启后仍可用文件管理器取出 ui.log 文本回传；
4. versionCode 48 / 3.7-P20，APK 11367218 B，SHA-256
   `66283429166903af40c92c15944dd0f00497b2506a7b887deacae7a5678b952b`。

关于“上游能用为什么这里不行”：上游 DFRoot 自带 8 个 GKI 5.10–6.18 的 dfroot.ko 及其
配套 AVB/SELinux 环境，P20 是华为 4.14 非 GKI（上游直接 Unsupported kernel）。我们复用
的上游触发链（页缓存写、libc++ hook 定位 0x7c0d4/0xc1130、init 域 shellcode、attr/exec、
execve insmod）在 P20 上已逐项验证可用；断点在“vendor_modprobe + insmod 加载我们自己的
4.14 KirinSU KO”这一步（insmod exit 1、stderr 尚未拿到）。3.3–3.5 的 panic 来自我们重写的
诊断 payload，不是上游；3.6/3.7 已退回 3.2 不 panic 的分离 worker 结构。

## 18. 全面复核（preflight S0–S8 / delivery D1–D12）与 v3.8 修补

复核方式：对 3.6/3.7 产物做可复现校验（哈希、签名、dex 字符串、blob 尺寸、qemu 冒烟重跑），
并按 S0–S8、D1–D12 逐项核对本轮及此前交付流程。

复核确认（证据）：
- 3.7 APK：versionCode 48 / 3.7-P20，11367218 B，`66283429…952b`，与 `app/dist` 副本逐字节相同，
  apksigner verify 通过；内嵌 `libdfroot.so` = `c8b7c2b9…b821`（= v36 构建产物）；
  assets/KernelSU-Manager.apk = `d17e753d…c828`（= 独立管理器 APK）；
  assets/su `38cd2524…`、assets/ksud `2211e8cc…`。
- v36 blob：raw 2324 B / padded 2336 B ≤ cave 3792 B；重跑 find_hook_target：
  `rc=0 hook=0x7c0d4 payload=0xc1130 first=0x3900001f`。
- qemu 冒烟重跑（假 insmod）：`t1=v36, a0=000000fb, w0=1, a1=ffffffea, s0=00000100,
  m0="FAKE-INMOD: failed to load /vendor/lib64/libbinderdebug.so: Invalid argument.", wn=1`。
- v32→v36 diff 仅：守卫/版本名、worker 内 `/dev/null`×3、`w0/wn` 标记、删除 i1..i4 四条 fallback
  exec、exp cleanup 改为 cave 常驻。主线程未新增任何工作。

复核发现并已在 v3.8 修复：
1. `readDf9Props()` 键列表缺 `df9.a1` → v36 的 `a1` 在 SystemProperties 主路径下不会出现在 `[diag]`
   （与此前 README 表格“a1 会显示”的表述不一致）。3.8 已补 `df9.a1`。
2. 失败提示文案仍为 `/dev/df 已存在`（实际检查 `/dev/df36`）。3.8 已改为 `/dev/df36 已存在`。
3. `v36/libcxx.S` 头注释仍列 4 条已删除的 insmod 路径。已修正注释（纯注释，libdfroot.so 未变）。

v3.8：versionCode 49 / 3.8-P20，APK 11367218 B，SHA-256
`89b19a882792b64b810a2cdb479c5e4a036644433d5130b5c758db77b9fec6a8`；
native 未变（`c8b7c2b9…b821`）。

流程审计（对既往回合）：
- 3.5 之后请求“发 3.5 截图”时，用户上一句已写“panic 出现在…屏幕截图时”，未先按“截图不可保存”
  设计落盘通道，多消耗一轮；3.7 已改 ui.log 实时落盘。
- 设备日志/截图需用户在真机侧提供（agent 无 adb），属物理限制而非责任转嫁；3.7 起不再依赖截图。
- 既往回合未发现越过 S1（伪澄清）、S3（形态未定）的开工记录；3.6 的 `[diag]` 字段覆盖断言不实，
  已在 3.8 修正。

## 19. v3.9：3.7 真机结果（不 panic、insmod 静默 exit 1）与 v37 worker 内多探针

3.7（v3.7-P20 vc48，native=v36）真机日志（4 阶段完整，未 panic）：

- `found ko_target: /vendor/lib64/libhiai_hcs.so (direct, crash_dump64=/system/bin/crash_dump64)`，
  `kernelsu.ko` 64112 B 写入 `/vendor/lib64/libhiai_hcs.so+0x0`（`[vendor]` 清单显示该库
  64384 B，是 `/vendor/lib64` 中 ≥64112 B 的最小候选）；
- `Found: hook=0x7c0d4 shellcode=0xc1130 len=2324`，shellcode 2336 B + trampoline 16 B 写入；
- `libc++: loading custom module` → `timeout` → cleanup 只还原 trampoline、cave 常驻；
- `[diag] t1=v36 ; a0=000000fb ; w0=00000001 ; wn=00000001 ; s0=00000100 ;`
  （无 a1——3.7 App 尚未读；无 m0/m1；无 e0）；
- 30 s 无 `deploy.log done`，`/system/bin/su` 不存在。

结论：

1. “主线程只 guard/t1/a0/clone、其余全在 worker” 的架构在真机连续运行不 panic，
   3.3–3.5 的 panic 属于把探针/wait4 放进 init 主线程那套实现（3.5 去掉 cave 还原仍 panic）。
2. worker 完整收尾（w0/wn 均 1）；child `execve("/vendor/bin/insmod")` 成功（无 e0），
   退出码 1（s0=0x0100）；**stdout+stderr 0 字节**（m0/m1 缺失）。
3. v36 已把 worker 的 fd 顶到 ≥3（qemu 冒烟可捕获假 insmod 的 stderr），故真机
   `/vendor/bin/insmod` 是**静默 exit 1**，不同于 AOSP toybox insmod 的
   `perror_exit("failed to load %s")`。需换入口/换命令取真正报错。

v37（仅改 `v37/libcxx.S`，exp 仅 marker `/dev/df37`）：

- 主线程不变；worker 内：/dev/null×3、w0、`df9.lk=readlinkat("/vendor/bin/insmod")`；
- 5 条独立 fork+pipe+wait4 探针（d=0..4）：
  0 `/vendor/bin/sh -c "echo P0OK; cat /proc/self/attr/current"`；
  1 `/vendor/bin/insmod` 无参；2 `/vendor/bin/insmod <ko>`；
  3 `/system/bin/insmod <ko>`；4 `/vendor/bin/toybox_vendor insmod <ko>`；
  每条先写 attr/exec=vendor_modprobe，发布 `df9.s<d>`/`df9.m<d>`/`df9.x<d>`，
  execve 失败发 `df9.e0="<d>|<errno>"`；结束发 `df9.wn=1`。
- 实现：探针表用 `.word sym-libcxx_data` 偏移（blob 搬 cave 后仍有效）；动态属性名
  `df9.<c><d>` 现场拼于栈上；`.Lhex8` 统一 8 位十六进制；栈帧 512 B。
- 校验：blob raw 2516 / padded 2528 ≤ 3792；`find_hook_target` 仍
  `0x7c0d4/0xc1130/0x3900001f`；qemu 冒烟属性齐全（含 lk=toybox_vendor、m0 自检、
  m2 含错误原文、m4/x4 80 字节切分、静默 exit 1 时无 m3）。
- 产物：`v37/libdfroot.so` 154,600 B（`c685b5f0…1205`）；APK `DFP20-MTRoot-v3.9-P20.apk`
  11,367,218 B（`473c8194…2697`，versionCode 50 / 3.9-P20）；
  App 仅把一次性提示的节点名从 `/dev/df36` 改为 `/dev/df37`。

真机待确认（v3.9）：`df9.lk` 指向哪个文件；`m0` 是否 `P0OK` + 域字符串（验证捕获与切域）；
`m2/m3/m4` 中哪条 insmod 输出报错原文（vermagic/Unknown symbol/Operation not permitted
等）；若仍全部静默，下一版在 worker 里读 `/dev/kmsg` 增量（`lseek(SEEK_END)` 后读取）
取内核侧模块加载拒绝原因。

## 20. v4.0 / native v38：3.9 真机结果与 fd 管线自检

3.9（v3.9-P20 vc50，native v37）真机 `[diag]`：

```
t1=v37 ; a0=000000fb ; a1=00000016 ; lk=toybox_vendor ; w0=00000001 ; wn=00000001 ;
s0=00007f00 ; e0=3|0000000d ; s1=00000100 ; s2=00000100 ; s3=00007f00 ; s4=00000100 ;
```

- `lk=toybox_vendor`：`/vendor/bin/insmod` 是 toybox_vendor 的软链；
- probe0 `/vendor/bin/sh` exec 失败（s0=0x7f00，e0 被后写的 probe3 覆盖）；probe3
  `/system/bin/insmod` exec 失败（e0=`3|0000000d`，EACCES，vendor_modprobe 不允许 exec
  system_file）；probe4 `/vendor/bin/toybox_vendor insmod <ko>` 与 probe1/2 exit 1；
- **5 条探针的 stdout+stderr 管道均 0 字节**（无 m/x 属性），连 `/vendor/bin/insmod` 无参
  也没有 usage 输出；`a1=0x16` 是本次开机早先 v36 留下的旧属性（v37 不再写 a1）。

待分辨：(A) 华为 toybox insmod 静默 exit 1；(B) 设备上子进程 fd1/2 没接到管道（qemu 冒烟
宿主 fd 布局不同未暴露）。

v38（仅 libcxx.S + exp marker `/dev/df38`）在同一 worker 探针框架加管线自检属性：

- `df9.o0`：3 次 `openat("/dev/null",O_RDWR)` 返回值（hex×3，`|` 分隔）
- `df9.o1`：`pipe2` rc、pfd0、pfd1
- `df9.o2`：`prlimit64(0,RLIMIT_NOFILE=7,0,&old)` → `cur|max`
- `df9.o3`：子进程两次 `dup3(write→1/2)` 返回值（成功返回 newfd，即 1 与 2）
- 探针 0..4：`insmod --help`、`insmod`（无参）、`insmod <ko>`、`insmod --version`、
  `modprobe --help`（均带 attr/exec 切域）

校验：blob raw/padded 2832 ≤ 3792；`find_hook_target` 仍 `0x7c0d4/0xc1130/0x3900001f`；
qemu 冒烟（假 toybox_vendor 脚本）得到 `o0=4|5|6`、`o1=0|7|8`、`o2=000f4240|000f4240`、
`o3=1|2`、`s0=0 m0=usage...`、`s1=0x100 m1=insmod: 1...`、`s2=0x100 m2=failed to load...`、
`s3=0 m3=toybox 0.8.0`、`s4=0 m4=usage modprobe`、`wn=1`。
产物：`v38/libdfroot.so` 154,920 B（`30545f2e…a13d`）；APK `DFP20-MTRoot-v4.0-P20.apk`
11,367,218 B（`ba030cad…e40c`，versionCode 51 / 4.0-P20）；App 增读 `df9.o0..o3`，
一次性提示节点改 `/dev/df38`。

## 21. v4.1 / native v39：管线自检全绿、toybox 零输出 → 改为内核日志增量捕获

v4.0（native v38）真机 `[diag]`：`o0=0000001f|00000020|00000021`（3 次 open /dev/null 成功，
fd 31/32/33）、`o1=00000000|00000026|00000027`（pipe2 成功，fd 38/39）、
`o2=00008000|00008000`（RLIMIT_NOFILE=32768）、`o3=00000001|00000002`（子进程 dup3 成功，
dup3 成功返回 newfd）→ **捕获管线在真机上完全正常**。而探针结果为
`s0=00000000`（insmod --help exit 0 无输出）、`s3=00000000`（--version exit 0 无输出）、
`s4=00000000`（modprobe --help exit 0 无输出）、`s1/s2=00000100`（无参/ko exit 1 无输出）。
标准 toybox 的 --help/--version/usage 路径必然向 stdio 打印，因此结论是
**华为 toybox_vendor 不向 stdout/stderr 输出任何内容**（输出被改到 hilog 或为静默定制），
用户态无法从它获得报错文本。（`e0=3|0000000d` 为本次开机早先 v37 残留属性。）

v39（仅 `v39/libcxx.S` + exp marker `/dev/df39`）：worker 在探针前
`openat("/dev/kmsg", O_RDONLY|O_NONBLOCK)` 并 `lseek(SEEK_END)`（4.14 devkmsg_open 从最旧
记录开始），探针后 `read` 最多 6 条记录（每条 ≤512 B；内核对超长记录返回 -EINVAL 且已消费，
EAGAIN 停止），清洗后发布 `df9.k<d>`（前 80 字符）/`df9.z<d>`（后 80 字符），d=0..5；
`df9.o4` = `open_rc|seek_rc`。App 4.1 增读 `o4/k/z` 键并新增 `[bin]` 行（列出 /vendor/bin
中 20KB–4MB 文件，为 Plan-B 自写 loader ELF 载体选择做准备）；一次性提示节点 `/dev/df39`。

qemu 冒烟：容器 `/dev/kmsg`（qemu-user 直通宿主内核），假 toybox_vendor 向其写消息 →
worker 读到并发布（含内核 ext-header `级别,序号,时间戳,-;正文`）。校验：blob
raw/padded 3184 ≤ 3792；`find_hook_target` 仍 `0x7c0d4/0xc1130/0x3900001f`；
`libdfroot.so` 155,256 B（`772a59fa…bdad`）；APK 11,367,218 B
（`3a85f86b…540c`，versionCode 52 / 4.1-P20）。

真机判读表见 `exploit/p20-eml/v39/README.md`：avc module_load 拒绝 / disagrees about
version / Unknown symbol / Invalid module format / 全空（→ Plan-B 自写 loader 覆盖
+x vendor_file 后直接 finit_module）。

## 22. v4.2 / native v40：4.1 kmsg 证实管道写被拒 → Plan-B 自写 loader 载体

4.1（v4.1-P20 vc52，native v39）真机 `[diag]` 首次拿到内核侧记录：

- `k3/k4: avc: denied { write } comm="insmod" path="pipe:[513048]"`——**vendor_modprobe
  写 init 创建的管道被 SELinux 拒绝**，这才是历轮 stdout/stderr 全空的根因（修正 4.0 的
  "华为 toybox 静默"结论：toybox 在打印，写管道被拦）；`--help` exit 0、`exit 1` 与
  "打印失败照常退出"完全吻合；
- `k0/k1: audit_lost=3968 audit_rate_limit=5 backlog_limit=64`（累计）——探针窗口内管道写
  的 avc 循环把可能存在的 module_load 拒绝记录挤出 audit（限速 5/s、backlog 64）；
- `k5` comm=insmod 写 /dev/df36 属 printk 上下文噪声；
- `o0..o4` 再次全绿（fd 31/32/33、kmsg fd 35 open+lseek 正常）。

内核源码核实（security/selinux/hooks.c）：`init_module` 查
`allow <domain> <domain>:system module_load`（自反）；`finit_module` 另查 `fd:use` +
`<文件标签>:system module_load`；syscall 号 finit_module=273、init_module=105。

v40（`v40/libcxx.S` + `v40/loader.c` + `v40/exp.c`）：

1. **Plan-B loader**（静态 nostdlib aarch64，1776 B）：`openat(ko) → finit_module →
   fallback init_module(精确 64112 B) → exit(errno)`；exp 触发前把它写入
   `/vendor/bin/bcc`（47184 B，真机 [bin] 实测唯一 ≥20KB 的 /vendor/bin 可执行）与
   `/vendor/bin/toybox_vendor` 的页缓存（best-effort，cleanup 还原）；
2. 探针减为 2 条：0 `/vendor/bin/insmod <ko>`、1 `/vendor/bin/bcc <ko> 64112`；子进程
   close(1)/close(2)（EBADF 无 avc，彻底消除 kmsg 噪声源）；结果只靠 `df9.s<d>` 低字节
   = errno 与 kmsg 增量；
3. kmsg 增量 8 条（k0..k7/z0..z7）；新增 `df9.p0/p1` = /proc/modules 前 160 字节
   （模块是否真加载的直接证据）；
4. App：keys 重写 + `[mod]` 行（/vendor/lib/modules/*.ko，Plan-C 载体候选）+ 守卫
   `/dev/df40`；versionCode 53 / 4.2-P20。

校验：blob raw 3004/padded 3008 ≤ 3792；`find_hook_target` 仍
`0x7c0d4/0xc1130/0x3900001f`；loader qemu 语义验证（无参 210；finit/init 为 qemu-user
6.2 未实现，真机内核不受影响）；blob qemu 冒烟
`t1=v40 s0=00000d00 s1=00001600 k0="SMOKE insmod: …" wn=1`（退出码→s<d> 低字节与
kmsg 链路正确）。修复实现期发现的 1 个 bug：p0/p1 发布误将长度放 x3（.Lsendprop 取 x2）。

产物：`v40/libdfroot.so` 157,856 B（`96646e7f…b0ce`）；APK 11,375,410 B
（`23cfd78d…1425`，versionCode 53 / 4.2-P20）。

真机判读：`s0/s1` 低字节 = errno（0=加载成功；13=EACCES；22/8=格式；211=读文件被拒；
100(hex)=华为 toybox 旧基线 exit 1）；k 记录含 avc module_load/read 拒绝原文；p0/p1 见
kernelsu 是否已加载。
