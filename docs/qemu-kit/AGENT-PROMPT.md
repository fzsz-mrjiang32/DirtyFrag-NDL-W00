# 任务书（复制下面整段给有 KVM 的执行环境 / 另一个 agent）

> 使用方式：把 §A 整段作为提示词发给对方；§B 是验收材料要求，不满足就退回。

---

## A. 提示词（可直接粘贴）

```
你是系统安全实验执行 agent。目标：在 qemu 里用真机 kernel_Image + 真合并策略复现下面结论，
只输出"有日志证据的事实"，不允许推测性成功。

【环境硬要求】
- aarch64 主机（如树莓派 4/5）或带 /dev/kvm 的 x86_64（TCG 太慢，KVM 才能跑 hung_task 相关时间尺度）
- qemu-system-aarch64 ≥ 6.2（需支持 virt + cortex-a72/a57），busybox，cpio，(python3-pyelftools 或 7zip)
- 磁盘 ≥ 4G（Image 100MB 级 + initramfs + 日志），/tmp 不要是 tmpfs（实验要跨步骤留存）

【输入材料（缺一不可，缺就先索要，不要自己造）】
1. NDL-W00：boot.img（内含未压缩 ARM64 Image，`tools/extract_boot.py` 可直接抠 Image/config）
2. NDL-W00：合并策略 precompiled_sepolicy + 5 个 .cil（已给：0.zip，缺 precompiled_sepolicy 请索要）
3. BZH-W30（PR #4 用）：boot.img 或 Image（4.14.116）、bzh.jks 可选、ghostlock_bzh.c（PR 里没有）
4. 两台机器各自的 `/proc/config.gz` 与 `/proc/kallsyms`（真机能拿就带上；NDL 的 kallsyms 已确认可从 Image 解）

【先做的事（顺序不许换）】
0. `python3 tools/extract_boot.py boot.img --image Image --config config.txt --markers --gates` 存档全部判定
1. 造 initramfs（模板见仓库 docs/qemu-kit/README.md），把仓库里 docs/qemu-kit/policy_replay.c 编译成
   静态 aarch64 二进制当作 /init，参数传 precompiled_sepolicy
2. 启动（务必带 -no-reboot，否则 panic 后你看不到日志）：
   qemu-system-aarch64 -machine virt -cpu cortex-a72 -enable-kvm -smp 2 -m 1024 \
     -kernel Image -initrd it.cpio.gz -no-reboot -serial file:qemu.log \
     -netdev user,id=n0,restrict=on -device virtio-net-device,netdev=n0 \
     -append "console=ttyAMA0 panic=-1 kptr_restrict=0 nokaslr"
   第一轮 nokaslr；第二轮去掉 nokaslr 验证 slide 处理
3. 记录：串口全量日志、panic 时 /sys/fs/pstore/console-ramoops-0、qemu.log

【必答问题（每条都要贴原始命令输出，不许只写结论）】
Q1 policy_replay 写 /selinux/enforce 的**真实 errno**（裸 open+write）是什么？EACCES/EPERM/EINVAL？
   这决定 NDL-W00 上"关 MAC"是否只死在授权层。
Q2 `setexeccon("u:r:dumpstate:s0")` / `("u:r:installd:s0")` 在加载真策略后是否被接受？
   若接受，execve 之后 `cat /proc/self/attr/current` 是什么？（注意 qemu 没有 /system 与对应文件标签，
   请用 `run_init_process`/手工 setfscreate 或在 initramfs 里按 file_contexts 建标签副本，说明做法）
Q3 CVE-2026-143204 行为探针（policy_replay 内置）：
   A) listen→shutdown→connect ; B) connect→connect(AF_UNSPEC)→listen。
   **只以 EINVAL 判"已修"**；0/ECONNREFUSED/其它一律记"未修（适用）"并附原文。
   另在 BZH-W30 的 4.14 Image 上跑同一探针（该内核补丁基线更老，预期"未修"，请证实）。
Q4 CVE-2026-143466 行为探针：setsockopt(IPV6_ADDRFORM) 的错误码原文。
Q5 偏移实测（不要抄常数表）：用 Image 的 kallsyms + `perf`/`/sys/kernel/debug` 或 crash/drgn，输出
   `selinux_state.enforcing` 是否在结构内（NDL 预期=在，因 DEVELOP=y）、`policydb.permissive_map`
   的 map/highbit 分别在 +? 、`struct ebitmap_node` 的 next/bits/startbit 偏移。
   → 这条专门用来判定 PR #4 里 `*(u32*)(F+0x38) = startbit` 是否成立（若 node=map 指针所指对象，
     startbit 在 +0x10/+0x18，+0x38 需要解释；请给出你在该内核上实测的偏移，而不是复述文档）。
Q6（可选，做不动就直说）NDL-W00 上借域可行性：在带真策略的 VM 里验证
   `typetransition init dumpstate_exec dumpstate` 是否真的可达，以及 dumpstate 域能否
   读 `/data/data`（qemu 里没有 /data，请在 initramfs 里造 /data/data 并打标签 app_data_file）。

【禁止事项】
- 禁止为了"跑通"修改内核或跳过策略加载；禁止把 qemu 结果当"绕过成功"，最终判定仍需真机
  （qemu 无 Android 全部挂载/SELinux 上下文/厂商 LSM 钩子）。
- 禁止在没有日志的情况下写"通过/失败"；每条结论后面必须跟可复制的命令输出。
- 禁止往任何真机发实验 payload（NDL-W00 真机已发生 1 次 panic；MT Root 1.4 处于 draft 不下发）。
- 遇到 panic/hung_task：只收集日志并停止，不要连续重试超过 3 次。

【交付】
把结果写成 docs/qemu-results/<device>-<date>.md（结构：环境指纹 / 每条 Q 的命令原文+输出 /
无法回答的项+原因），并在 PR 里链接。
```

---

## B. 验收标准（谁来判定都按这个）

1. 每条结论都有**粘贴的命令与输出**，没有输出的一律标"未完成"。
2. Q1 必须给出 errno 数字与对应符号（`-13 EACCES` / `-22 EINVAL` 等）。
3. Q5 必须给出你**从该 Image 实测/反汇编得到的偏移**，并明确写"是否与 PR#4 的 `F+0x38` 一致"。
4. 任何"已修/未修"结论必须同时来自行为探针与反汇编两个来源；只有单一来源时写"待复核"。
5. 不允许修改本仓库既有文件以外的东西；产物落在 `docs/qemu-results/`。

## C. 我在无 KVM 环境已完成的（作为基线，不重复劳动）

- `docs/kernel-images-analysis.md`：NDL-W00 真实 config、修复指纹（`unhashed_state` 缺失 → 143204 适用）
- `tools/extract_boot.py`（已对真 boot.img 跑通）、`tools/check_payload.py`（宿主字段硬/软门禁，能抓 1.4）
- `docs/qemu-kit/policy_replay.c`：**已 gcc 编译通过**并本机跑过一轮（只证明工具无语法/逻辑崩溃，
  不代表目标内核结论）
