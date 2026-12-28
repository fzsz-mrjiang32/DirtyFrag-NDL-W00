# 内置 OpenSSH 运行时（SSH 服务 · Publish）

`xyz.mrjiang32.mtroot` 的 Publish 开关会启动一个内置的 OpenSSH sshd，
监听 `0.0.0.0:2222`，允许 root **公钥登录**与 **密码登录**（随机 12 位密码，
在 App 的 SSH 信息卡里显示/可重新生成），连接进来就是设备上的 uid=0 shell
（SELinux 域 `u:r:shell:s0`，与 root shell 相同）。

运行时打包在 `app/assets/sshruntime.tar.gz`（约 4.7 MB，以 **STORED** 方式存入 APK，
App 直接按 zip 条目偏移从 `base.apk` 中 `tail|head` 取出字节，无需任何传输）。

## 组件来源

- OpenSSH **10.6p2-2**、OpenSSL **4.1.1**、krb5 **1.22.5**、ldns **1.9.2-1**、
  libandroid-support **29**、libandroid-glob **0.6-3**、libresolv-wrapper **1.1.8**、
  zlib **1.4**、termux-auth **1.5.0-2**（仅头文件/ABI 参考）——均取自
  [Termux](https://github.com/termux/termux-packages) 的 aarch64 deb 包（`openssh`/`openssl` 等）。
- 许可证：OpenSSH 为 BSD 风格；OpenSSL 与 libandroid-support 为 Apache-2.0；
  krb5 为 MIT；ldns / libandroid-glob / libresolv-wrapper 为 BSD；zlib 为 zlib。
  详见 `app/THIRD_PARTY_NOTICES.md`。

### 关于 `libtermux-auth.so`

上游 Termux 的 termux-auth 是 **GPL-3.0**，与本项目（GPL-2.0-only）不兼容。
`sshd-session` / `sshd-auth` 仅引用其中的 `termux_auth(user, password)`（Termux
给 OpenSSH 打的补丁：密码认证不走 /etc/shadow，而是调用它）。因此
`lib/libtermux-auth.so` 被替换成本仓库自写的极简桩
`app/sshruntime/termux_auth_stub.S`（GPL-2.0-only，导出同样的 4 个符号）：

- `termux_auth(user, password)`：计算 password 的 **FNV-1a 64-bit** 哈希并转成
  16 位小写十六进制，与 `/data/local/tmp/d/etc/pw`（root 0600，App 在启动 Publish
  时写入，内容为密码哈希而非明文）逐字节比较，相同返回 `true`。
- 其余 3 个符号（`termux_passwd_hash` / `termux_change_passwd` /
  `termux_remove_passwd`）返回 `NULL`/`false`，未被调用。

```bash
llvm-mc -triple=aarch64-linux-android29 -filetype=obj termux_auth_stub.S -o termux_auth_stub.o
ld.lld -shared -soname libtermux-auth.so termux_auth_stub.o -o libtermux-auth.so
```

## 运行时目录布局

解包到 `/data/local/tmp/d`（目录 777，`root:root` 提取文件）：

```
bin/sshd, bin/ssh-keygen     Termux 二进制，内嵌路径已从
                             /data/data/com.termux/files/usr 改为 /data/local/tmp/d
lib/                         13 个依赖 .so（见上；libtermux-auth.so 为自写桩）
libexec/sshd-session, sshd-auth
etc/sshd_config, etc/pw        运行期生成：pw 为密码的 FNV-1a 64-bit 哈希（16 位 hex）；
                             etc/.ver 为运行时版本标记（App 据此判断是否需要重新解包）
run/                         运行期生成：host key、id_ed25519（客户端私钥）、
                             authorized_keys、sshd.pid、sshd.log
var/empty/                   chroot 目录（实际 chroot 已打补丁跳过）
h/.keep                      占位（$HOME）
bin/bash -> /system/bin/sh   软链（/system/etc/passwd 为空，sshd 默认 shell 路径）
```

## 对 Termux 二进制的补丁（必须，因为 root shell 无任何 capability）

root shell 是 `uid=0` 但 SELinux 域为 `u:r:shell:s0`，**没有任何 capability allow**，
所以以下系统调用全部 EPERM，必须在二进制层绕过：

| 位置 | 补丁 |
| --- | --- |
| 二进制内路径字符串 | `/data/data/com.termux/files/usr` → `/data/local/tmp/d`；`.../home` → `/data/local/tmp/d/h` |
| `sshd-session` `chroot@plt` 调用 | 改为 `mov w0,#0`（跳过 chroot） |
| `sshd-auth` 两处 `chroot@plt` 调用 | 改为 `nop`/返回 0 |
| `setgroups` / `initgroups` / `setgid` / `setegid` / `seteuid` / `setuid` / `setresuid` / `setresgid` / `setregid@plt` | 一律改为返回 0 |
| `permanently_set_uid` 函数入口 | 直接 `mov w0,#0; ret`（否则报 `was able to restore old [e]gid` 退出） |

`etc/sshd_config` 关键项：

```
Port 2222
ListenAddress 0.0.0.0
HostKey /data/local/tmp/d/run/ssh_host_ed25519_key
PidFile /data/local/tmp/d/run/sshd.pid
AuthorizedKeysFile /data/local/tmp/d/run/authorized_keys
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
StrictModes no
UseDNS no
PrintMotd no
AllowUsers root
LogLevel VERBOSE
```

（去掉了 Termux 默认配置里的 `UsePAM` / `PrintLastLog` 等 Termux 补丁专属项。）

## 重新打包

```bash
cd app/sshruntime
# 目录 sshtest/ 由上面的 Termux deb 解包 + 补丁得到（termux_auth_stub.S 替换 lib/libtermux-auth.so）
tar --owner=0 --group=0 --numeric-owner -czf ../../assets/sshruntime.tar.gz \
    -C /path/to/sshtest bin lib libexec etc var h run
# 注意 run/ 必须为空目录；属主写 0:0 后 root shell 解包时无需 chown
```

`app/build.sh` 的 `aapt2 link` 带 `-0 gz`，让 `assets/sshruntime.tar.gz` 在 APK 内以
STORED 保存——**1.2 起这只是备选路径的前提**：

- **主路径（1.2 新增）**：root shell 执行 `/system/bin/unzip -p base.apk assets/sshruntime.tar.gz | gzip -dc | tar xof -`，
  STORED / DEFLATE 都能读；
- **备路径**：`MainActivity.findStoredEntry()` 解析 zip 中央目录拿 `{偏移, 大小}` 后
  `tail -c +N | head -c M`（`/system/bin/unzip` 不可用时才走）。

1.1 只有备路径，所以**经 MT 管理器安装 / 应用克隆（隐私空间）重打包**（assets 被重新压缩、
条目偏移变化）时必然失败并报 “未找到未压缩的 assets”。因此：

> **请用 `adb install` 安装原始 APK**。安装包一旦被第三方工具重打包，1.2 虽然还能解包，
> 但 `lib/arm64-v8a/libdfroot.so` 的页缓存补丁常量可能已对不上，提权会失效。

构建后用 `tools/check_apk.py` 自检（它会同时模拟“被重压缩”的副本，验证两条路径）。

## 绕开 APK 解析的另一条路（推荐排障时先用）

```sh
adb push app/assets/sshruntime.tar.gz /data/local/tmp/sshruntime.tar.gz
```

1.3 的 `deployRuntime()` 会**优先** `cat` 这个文件（其次 `unzip -p`、最后才是 zip 偏移法），
所以只要 root 通道能起来、这个文件在，Publish 就能成，与打包/安装方式完全无关。
