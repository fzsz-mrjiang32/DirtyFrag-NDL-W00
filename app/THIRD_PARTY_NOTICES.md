# Third-party notices

本仓库本体（`exploit/`、`app/` 的 Java/壳脚本与 `app/sshruntime/termux_auth_stub.S`）
以 **GPL-2.0-only** 发布（见根目录 `LICENSE`）。它是上游 DirtyFrag（GPL-2.0-only）
针对荣耀 NDL-W00 的衍生作品，故不能升级为 GPL-3.0/AGPL。

## 随 APK 以「聚合体」分发的独立可执行文件 / 共享库

`app/assets/sshruntime.tar.gz` 内的 OpenSSH 运行时是独立的程序与库（App 通过
root shell 将其释放到 `/data/local/tmp/d` 并以独立进程运行，不与 GPL-2.0 的
App 代码链接），来自 [Termux packages](https://github.com/termux/termux-packages)
的 aarch64 预编译包：

| 组件 | 版本 | 许可证 |
| --- | --- | --- |
| OpenSSH (`sshd`, `ssh-keygen`, `sshd-session`, `sshd-auth`) | 10.6p2-2 | OpenSSH 许可证（BSD 风格 + 公有领域部分） |
| OpenSSL (`libcrypto.so.4`, `libssl.so.4`) | 4.1.1 | Apache-2.0 |
| MIT Kerberos 5 (`libkrb5.so.3`, `libk5crypto.so.3`, `libgssapi_krb5.so.2`, `libkrb5support.so.0`, `libcom_err.so.3`) | 1.22.5 | MIT |
| ldns (`libldns.so`) | 1.9.2-1 | BSD-3-Clause |
| libandroid-glob (`libandroid-glob.so`) | 0.6-3 | BSD（UC Berkeley） |
| libandroid-resolv-wrapper (`libresolv_wrapper.so`) | 1.1.8 | BSD-3-Clause |
| libandroid-support (`libandroid-support.so`) | 29 | Apache-2.0 |
| zlib (`libz.so.1`) | 1.4 | zlib |
| `libtermux-auth.so` | — | **已替换为本仓库自写的 GPL-2.0-only 桩**（`app/sshruntime/termux_auth_stub.S`）。上游 termux-auth 1.5.0 为 GPL-3.0，与 GPL-2.0-only 不兼容；桩实现 `termux_auth()`：校验 SSH 密码的 FNV-1a 64-bit 哈希是否等于 `/data/local/tmp/d/etc/pw`（App 写入）中的 16 位十六进制值，其余 3 个符号返回空/失败。 |

上述二进制的完整源码可从 Termux 对应版本的 `termux-packages` 配方与上游
OpenSSH/OpenSSL/krb5/ldns/zlib 仓库获取；对 OpenSSH 二进制所做的二进制级补丁
（路径替换、跳过 chroot / set*id / permanently_set_uid）见 `app/sshruntime/README.md`。

各处许可证全文可在对应 Termux 包内 `share/doc/<pkg>/copyright` 找到；OpenSSL 与
Apache-2.0 组件适用 Apache License 2.0（<https://www.apache.org/licenses/LICENSE-2.0>）。
