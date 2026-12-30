# SECURITY

这个项目会把一个 uid=0 的通道开在这台设备上。下面几条是**必须先看的真实风险**，
不是免责声明。

## 1. v6 现状（已发布产物）——两个 P0

### P0-1 `nc` 监听 `0.0.0.0:12345`，**无鉴权 root shell**

`exploit/payload.S` 交付的命令是：

```
/system/bin/nc -L -p 12345 /system/bin/sh -i
```

toybox `nc -L` 绑的是 `INADDR_ANY`（payload 自己的注释也写着 `0.0.0.0:12345`，
README 里写的 `127.0.0.1` 与代码不符）。也就是说：

> **同一局域网/同一 WiFi 下的任何设备，`nc <pad-ip> 12345` 就是这台平板的 root shell。**

再叠加下面两条，危害被放大：

- 因为 `shell` 域没有 `dac_override` 的 SELinux 允许，**`rm /dev/df` 会失败** →
  guard 删不掉 → 这个监听**在本 boot 内无法关闭**，只能重启；
- `app/`（MT Root）的 `Publish` 开关只控制 sshd，**关不掉 nc**（nc 是 payload 起的，
  UI 也不持有它的 pid）。

修复进度：`mtroot-1.3-lb.apk`（本 PR）把交付命令改成
`setenforce 0;nc -L -s 127.0.0.1 -p 12345 sh` —— 既绑回环，又因为落在 **init 域**里先做了
`setenforce 0`，之后 `rm /dev/df` 可行，所以"本 boot 内关不掉监听"这条同时被解掉。
`mtroot-1.3-any.apk` 仍绑 `0.0.0.0`（用于本机 `toybox nc` 不支持 `-s` 的情况），用它之前请关 WiFi。
`exploit/payload_v7.S` 是同一目标的 shellcode 版（未采用，见 docs/LOADPOLICY.md §8）。
在 v7 验证/未上机之前，**请不要在不可信网络里触发 v6**。临时缓解：

```sh
# 触发前关掉 WiFi，只用 adb（USB/无线 adb 都行）
svc wifi disable; svc data disable
```

### P0-2 用 FNV-1a 当 SSH 口令哈希

`app/sshruntime/termux_auth_stub.S` 把口令的 FNV-1a 64 位哈希写进 `/data/local/tmp/d/etc/pw`。
FNV-1a 是**非加密哈希**：无盐、可预测、64 位碰撞在秒级字典攻击下不可靠，
而它保护的是一个 uid=0 的 SSH。建议之一：

- 默认 `PasswordAuthentication no`，只走 `mtroot_id_ed25519`（App 已经生成了密钥，
  口令分支可以整块关掉）；或
- 桩改成调 bionic 的 `crypt()`（支持 `$6$` salted SHA-512），blob 里存 `$6$salt$hash`；或
- 至少把 `etc/pw` 的比较改成**恒定时间 + 每次启动重新生成的随机口令**（现在的 12 位随机
  口令 + 64 位哈希，等于给字典攻击开了门）。

### 「停止 root 通道」（MT Root 1.6+，App 层，未设备上验证）

1.6 加了显式停止入口：向已有 root 会话发

```
pkill -f 'nc -L -p 12345'; sleep 0.3; pgrep -f 'nc -L -p 12345' || echo __STOPPED__
```

要点：**必须 `pkill -f` 匹配监听进程自身**（`nc -L` 的 argv），按名字杀不到；且**不假设成功**，
用 `pgrep` 复查后再报。副作用：杀掉后该 boot 内通常**无法再次启动监听**（`nc -L` 无
`SO_REUSEADDR`，地址处于 TIME_WAIT），想再接就得重启 —— 日志里会这样提示。
注意 `exploit/payload.S` 本身未改（`0.0.0.0` + 无鉴权仍是 P0-1，绑回环要等 v7 类改动上机）。

## 2. 分发物与密钥

- `exploit/signing/pwn.jks`、`app/signing/pwn.jks`（别名/口令都写在 README 和 build.sh 里）
  随仓库公开。任何拿到仓库的人都能产出与 MT Root **同签名**的 APK，可被系统当成覆盖安装；
  一旦后续走 `packages.xml` / shared-user 那类方案，同签名就意味着权限继承。
  建议：真机用的 key 不入库，仓库只保留 `create-keystore.sh` 之类的生成脚本。
- `app/dist/xyz.mrjiang32.mtroot-1.1.apk`、`exploit/DirtyFrag-root.apk` 是**预编译产物**。
  请为每个 release 记录 SHA-256 与可复现构建说明，否则别人无法验证"源码 = 二进制"。

## 3. 使用边界

- 只在**你自己拥有或已获书面授权**的设备上运行。
- 本 PR 的 v7 会**改动态 SELinux 策略**：
  - 不写分区、不刷 boot、不动 AVB → **重启完全回滚**（这是它比装模块/刷镜像安全得多的地方）；
  - 但策略降级期间，设备上的**任何** app 都可能借道提权。所以：**不要在这台设备上装
    来路不明的 APK、不要开着 root 通道去点链接**；用完立即重启。
  - 部分固件/MDM 会校验 `/sys/fs/selinux/policy` 的完整性并告警；企业账号/合规环境不要试。
- 触发瞬间你占据的是 **PID 1 主线程的一部分执行流**（libc++ 的 `sentry` ctor）。
  任何在这段的 panic/崩溃都可能触发 `panic_on_oops` 或 `AP_S_PANIC` 重启。
  保持 `BLKROSET`（bootstrap/`set_partitions_ro`）等价物：**别给分区写权限**，
  别在实验期间做 OTA。

## 4. 漏洞披露

本机实测可上报给荣耀的硬化缺陷（不涉及本提权链本身）：

| 项 | 实测 | 影响 |
|---|---|---|
| `kernel.perf_event_paranoid` | `-1`（量产 user 包异常值） | **任何 app 域都能做 KASLR 泄露**，不只是 shell |
| `/dev/kgsl-3d0` | `crw-rw-rw-` | Adreno 驱动面全开，未授权进程可直接 ioctl |
| `/proc/config.gz` | shell 可读 | 量产包通常应关闭；否则攻击者无需猜测即可拿到全部硬化配置 |

建议按 `security@honor.com` 的流程分别独立报告，不要与利用链一起提交。

## 策略查询的正确姿势

`tools/cil_query.py` 是从 CIL 文本判权限的唯一指定工具，两个坑它已经替你踩了：

1. **关键字是 `typetransition`（无下划线）**。写成 `type_transition` 会静默返回 0 条，
   我因此一度判"没有任何域转跳规则"，把结论方向搞反了。
2. **规则的源和对象两侧都可能是 attribute**。只匹配类型名会漏掉 `netdomain`、
   `app_data_file_type` 这类真正给权限的规则 —— 我曾据此错判"`dumpstate` 不能写
   `/data/local/tmp`、`installd` 对 app 数据没权限"。

任何"策略里没有 X"的陈述，都必须先给出这条命令的输出：

```sh
python3 tools/cil_query.py <cil目录> grants <源域> <类> <对象>
python3 tools/cil_query.py <cil目录> trans <目标域>
```
