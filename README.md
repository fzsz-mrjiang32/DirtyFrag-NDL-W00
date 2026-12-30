# DirtyFrag-NDL-W00

HONOR NDL-W00（Android 14 / MagicOS 8.0 / `5.15.107-perf+` / BL 锁定）的本地提权研究：
用 DirtyFrag（CVE-2026-43284）拿到 `u:r:shell:s0` 的 `uid=0` 通道，配套 App **MT Root**（内置 OpenSSH）。

> ⚠️ **不是完整 root**。SELinux 运行时**关不掉**（原因见下），`/system` 不可写，KernelSU/Magisk 装不上。
> 仅限自有设备研究。

## 版本状态

| 版本 | 结果 | 说明 |
|---|---|---|
| **1.2** | ✅ 可用 | 修好 SSH 解包误报：取流不再依赖 assets 是否 STORED / 是否被安装器重打包 |
| **1.5** | 🧪 预发布，**真机未验** | App 层修复：root 会话常驻 + 环境预置（`cd`/`pm`/`am`/`dpm` 之前不可用的根因是每条命令新建连接 + `execve` 传空 envp）；运行时改用 `AssetManager` 流式推送。`libdfroot.so` 与 1.2 **逐字节相同**，不改 payload |
| **1.7** | 源码（尚未产出 APK） | 修 shell 两个真实缺陷：**超时/断连不再丢弃已收到的输出**（以前 rootExec 在超时时把整段输出丢掉，界面上就表现为"没有输出"）；新增**逐行流式输出**（命令框「流式输出」勾选，长命令不再像卡死）。另外修掉我上一版提交里 `runSymbolForensics()` 的两处语法错（裸双引号 + 字符串内换行）——那段当时标了"未构建"却没做语法检查，是坏代码。逻辑级实测见 `docs/qemu-results/streaming-jvm-test.md` |
| **1.6** | 构建产物，**真机未验 / 未发布** | 只动 App 层：结束哨兵改成换行包裹 + 子串匹配（修 1.5 把 `cd`/`false`/`rm` 这类无输出命令误判成超时——原因是交互 shell 的提示符 `$ ` 不带换行，会和哨兵挤在同一行）；超时与断连不再伪装成"命令没有输出"；运行时推送加 `gzip -t`、长度校验和一次重推；新增「停止 root 通道」按钮。payload 与 1.2/1.5 逐字节相同。做到过的验证只有：把 `rootExecRx`/`clean` 方法体抽出来在 JVM 里跑真 socket + 真 `/bin/sh`，11 项通过。**没有装过设备。** |
| 1.3 | ❌ 真机 timeout | 把交付进程改到 init 域：`u:r:init:s0` 只有 11B 而代码写死 12B，且 init 无 `tcp_socket` 授权 |
| 1.4 | ⛔ 真机 **panic→重启**，已置 draft | 占用 patch 区域头部时抹掉了宿主字段 `+0x88` |

## 下载

**MT Root 1.5（预发布）**：<https://github.com/fzsz-mrjiang32/DirtyFrag-NDL-W00/releases/tag/mtroot-1.5>
`sha256 b56657137f84c8c309aab736ecc77b7c54942b919ac6af255a51d773a83ccbab`（4932287 B，可覆盖 1.2–1.4 安装）
日常用请装 **1.2**；1.4 已转 draft（真机 panic）。
**MT Root 1.6** 只是仓库产物（`app/dist/`，PR #7 内），未建 release、未上设备：
`sha256 3e4623b710d2984ecb6cd8b1bdbe2187b7e45b1c780f948dbb0814a4fab83625`（4932287 B）

> 仓库一致性提醒（这行是 2026-12-29 复核时加的）：`app/dist/…-1.6.apk` 是提交 `40e4405`
> 的产物，**不含**后来加进源码的 `runSymbolForensics()` / 「BTF 只读取证」按钮
> （我在 APK 的 dex 里查过这个名字，确实不存在）。当前源码里那些改动**尚未编译**
> `build.sh` 的探测修复后能构建，但那轮之后沙箱把 javac/SDK 清空了，所以没重新出包。
> 也就是说：现在的源码比已提交的 APK 更靠前，别把两者当同一个东西读。

## 快速开始

```sh
adb install -r app/dist/xyz.mrjiang32.mtroot-1.5.apk
# 打开 → 「一键获取 Root」→ 日志看这一行判定：
#   [i] 通道上下文: 0 u:r:shell:s0 Enforcing
# 装不上 SSH 就先预置（与 APK 打包方式无关）：
adb push app/assets/sshruntime.tar.gz /data/local/tmp/
# 然后开 Publish → adb forward tcp:2222 tcp:2222 → ssh -p 2222 root@127.0.0.1
```

只想读自己应用的数据：**不用这些**，`adb shell run-as <你的debuggable包>` 就够（策略本来就允许）。

## 三个已定结论

1. **关不掉 SELinux**：设备合并策略里 `kernel:security` 的 `setenforce/setstat/load_policy` **0 条授权**、`permissive` 域 **0 个**；真机 `setenforce 0` 报的是 `EINVAL`（成因我**没验证**，别再当成"节点不存在"的证据）。
2. **别占 patch 区域头部**：宿主经 `.rela.dyn` 引用 `+0x00/+0x88/+0x90/+0x1c8/+0x1d0`，`+0x88` 被覆盖 → 1.4 panic。门禁已写进 `tools/check_payload.py`（回归：1.4→FAIL、1.2/1.5→PASS）。
3. **下一步只剩内核写原语**：`boot.img` 实测 `CONFIG_SECURITY_SELINUX_DEVELOP=y`、`RANDSTRUCT` 未开、`BTF=y`、`USER_NS` 未设置 → 偏移可离线算；候选 **CVE-2026-143204**（镜像里缺修复字段 `unhashed_state`，强烈指向未回补）。

## 仓库

```
exploit/      payload.S(v6) · mkinit.py · mkloader.py · scan_*.py · *.so 变体
app/          MT Root 源码与 dist/*.apk
tools/        check_apk.py · check_payload.py · extract_boot.py · mkpolicy.sh
docs/         LOADPOLICY.md · kernel-images-analysis.md · qemu-kit/ · archive/(完整历史 README)
```

详细记录：[issue #2](../../issues/2)（关不掉的定论）· [issue #3](../../issues/3)（内核写候选）
· [#5](../../issues/5) [#6](../../issues/6)（从 #4 吸收的实验阶梯与判据）。

## 安全（务必读）

* **所有现行版本（含 1.5）**：payload 的 `nc` 绑 `0.0.0.0:12345` 且无鉴权；`rm /dev/df` 又被拒 → 本 boot 内关不掉。**触发前先关 WiFi**。
* SSH 口令用 FNV-1a 64 位（非加密、无盐）——**别在不可信网络开 Publish**。
* 仓库里的 `pwn.jks` 可公开推导，别把它当访问控制。
* 详见 [SECURITY.md](SECURITY.md)。任何 permissive 状态下设备上的**所有**应用都能借道提权，用完重启。

GPL-2.0-only（与上游一致）。
