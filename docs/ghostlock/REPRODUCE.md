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
3. **QEMU 完整系统内跑**：仍需 bionic，且 `/sys/fs/selinux/load` 为 **ENOENT`（`CONFIG_SECURITY_SELINUX_DISABLE` 未编译）⇒ 构造不出真机 `shell` 受限上下文，跑了不构成证据。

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
