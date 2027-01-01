# GhostLock 复现清单（沙箱已验证 / 做不到之处 / Pi 最短路径）

## 已在沙箱完成并验证，可直接引用为事实

| 步骤 | 结果 |
|---|---|
| clone LSPosed/LSPrivilege | ok（273MB） |
| Rust 版本 | apt 仅 1.85，工程要求 `rust-version = 1.97.1` + edition 2024 → 用 sh.rustup.rs 装 **1.101.0** |
| `cargo build --release`（tools/extract_rs） | 成功；**必须联网**（git 依赖 payload_extract_rs，`--offline` 失败） |
| 自编译提取器 vs 官方 release 二进制（同一 boot.img） | **66/66 字段逐条一致**，stderr 一致 |
| LSPrivilege-release.apk（3067087B） | sha256 `b558a2659b12d89ffdb3708f5dd96de94b2f4f3b16942dd9fe0ae77c632f0f0e` ＝官方 sha256sum.txt |
| lib/arm64-v8a/liblsprivilege.so | sha256 `1b7ae16055047592330f42cc09371361899ef2968b0f280267220aaddb9b4ea2` ＝官方；ELF64 **PIE**，interp `/system/bin/linker64` |
| 原语判定 | `CVE-2026-43499 primitive present (remove_waiter@0x17c7ae8 still uses current)` |
| 路由几何 | `multicast_waiter`: waiter_off=104, buffer_size=264, task_offset=48, lock_offset=56, compact_waiter=1 |

## 本机 profile 关键值

```text
release                    = "5.15.149-android13-8-gc3acd08bd6a7"   # 必须与 uname -r 逐字一致
offset.selinux_enforcing   = 53752688
offset.init_cred           = 51014744
offset.init_task           = 51678080
offset.security_hook_heads = 36292136
task_struct  cred=1848 real_cred=1840 pi_lock=2104 pi_waiters=2144 pi_top_task=2160 pi_blocked_on=2168
cred         copy_size=176 caps_offset=48 caps_count=3 caps_value=2199023255551 ref_count=4
kernel_phys_load = null   # 只能来自设备 /proc/iomem
```

## 沙箱做不到的（据实说明原因）

1. **qemu-user 跑 loader**：需要 bionic `linker64`/`libc.so`，本固件包没有 —— `vendor_boot` 的 788 个 cpio 条目内无 `system/bin`，`linker64` 只是符号串。
2. **下 NDK 取 sysroot**：沙箱根分区可用恒定 572MB（删的文件不在这块盘上），NDK 664MB 反复停在 658878464B ⇒ 缺 zip 中央目录 ⇒ `BadZipFile`。`/workspace` 有 8.7G 但为网络挂载，未验证。
3. **QEMU 完整系统内跑**：唯一硬缺的是 **bionic**（`linker64`+`libc.so`；本固件包无 `system/bin`，554 个 ELF 全是 `.ko`）。
   ~~`/sys/fs/selinux/load` ENOENT ⇒ 构造不出真机 `shell` 受限上下文~~ **【此说作废，2027-01-01】**：`h/init.c:38` 以 fstype `selinuxfs` 挂载（`init.c:39` 另挂 `/selinux` 兜底）、`init.c:48` 打开 `load` 后写入设备真策略**成功** —— `h/Q14.log:305`、`Q15:305`、`Q16:304`、`Q17:304`、`Q18:304`、`Q19:305` 一致记
   `security_load_policy(1588617) -> 1588617 errno=0`，`h/Q14.log:332` 另有 `[p] load(...) -> 1588617 errno=0`，且随后成功置 `enforce=1` ⇒ **受限上下文确实可以构造**。
   在 QEMU 定不了论的真实原因只剩两条：loader 无 bionic 不能执行；**TCG 时序不代表真机竞态成功率**。

## Pi 4B 最短路径

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk-r27c   # 必须显式：Makefile 空值会静默拼出 "/toolchains/…"
make -C LSPrivilege/userspace NDK_ROOT=$ANDROID_NDK_HOME -j4
python3 LSPrivilege/build.py apk

adb shell uname -r                # 必须等于 release 字段
adb shell cat /proc/iomem | head  # 填 kernel_phys_load

# 只读预检（不触发写就不会 panic）
adb shell ls -lZ /dev/uhid
adb shell 'ls -d /sys/kernel/debug/tracing 2>&1 | head -1'
adb shell id -G                   # 是否含 readtracefs
```

## 风险（写在最前）

- `panic_on_oops` 编译期固定（`/proc/sys/kernel/panic_oops` 不存在）且 `panic_timeout=-1`
  ⇒ 失手 = **设备僵住，只能长按电源**，不是自动重启。
- 本精确 `uname -r` 上游未验证；提取器自标 `unverified candidate`；缺 `struct_slab_cache`；
  无 fallback 路由（`pselect` 已判定不可用）。

## 追加实测：本固件确实无法提供 bionic（最后一击已试）

| 尝试 | 结果 |
|---|---|
| 在 `vendor_boot` ramdisk（788 条目）里找 `linker64`/`*.so` 可执行体 | 无：`.img` 全是 `vendor/firmware/ts/*.img`（触摸屏固件，非 ext4/erofs）；554 个 ELF 头**全部是 `.ko`**，无一 PIE 可执行体 |
| `unshare -r` 造 userns 以拿到 `CAP_SYS_PTRACE` 跑 loader | ❌ 前提不存在：`# CONFIG_USER_NS is not set` |
| 下 NDK 取 bionic sysroot | ❌ 沙箱根分区恒定 572MB 可用，NDK 停在 658878464/663987688B → `BadZipFile` |
| 取官方 arm64 提取器用 qemu-user 跑 | ❌ 同缺 bionic；且沙箱已回收 `/tmp` 中的该文件 |

⇒ **在本地沙箱里已无任何未试路径**（不是"没继续找"，是这几条依赖的资源本环境给不出：
真机 bionic 侧 `linker64`+`libc.so`、或 ≥3GB 的可写根分区、或 `CONFIG_USER_NS`——**该内核关闭了后者**）。

`android13-5.15` 的 `.ko` 加载路径也仍受 `MODULE_SIG_FORCE=y` 制约；上游链的做法是
**先用内核写清 `sig_enforce`/`modules_disabled` 再 `finit_module`**，因此 loader 本体必须真跑，
不能靠预加载绕开。

## 沙箱可交付 vs 必须在设备上做（终局分工）

沙箱已完成（可复核）：
- 原语存在性 + 路由几何 —— **自编译提取器与官方二进制 66/66 字段一致**；
- 本机 profile 全套偏移；
- 官方 loader/APK 的 sha256 与 `sha256sum.txt` 完全一致（审计的是真件）；
- loader 内部特征确认它就是 GhostLock（`__futex(FUTEX_WAIT/WAKE_PRIVATE)`、
  `futex_hash_context_init`、`socketpair` 回收套接字、`SYS_clone`、W3 `TIF_SECCOMP`）；
- 其自检方式：读 `/sys/fs/selinux/status` 偏移 12 的 u32（POLICYLOAD 序号），**不信 getenforce**。

必须在设备/Pi 上完成：
1. `uname -r` 与 profile 的 `release` 核对（逐字）；
2. `/proc/iomem` → 填 `kernel_phys_load`；
3. `id -G` 是否含 `readtracefs`、`/dev/uhid` 是否真实存在（决定可用路径）；
4. `make -C userspace NDK_ROOT=... ` + `build.py apk`，随后 `--check` 级运行。
