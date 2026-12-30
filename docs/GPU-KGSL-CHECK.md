# GPU/kgsl 路线核实（回应用户 2026-12-30 的关键突破主张）

## 结论速览

| 用户主张 | 核实结果 |
|---|---|
| `shell → gpu_device:chr_file` 有 `open/read/write/ioctl/map` | **✘ 错**：`shell` 只有 **`getattr`**（stat 级别，`open()` 会被 MAC 拒） |
| 已有 root shell 能直接打开 `/dev/kgsl-3d0` | **✘ 在 `u:r:shell:s0` 下不能** |
| 但有别的域能 | **✔ 成立**：`adbd`（= adb shell 的域）与 `dumpstate` 都有全套 `chr_file` |
| kgsl 在这台机器上 | **✔ 成立，但要更正我的第一反应**：`Image` 里 `kgsl` **0 次**，我一度判"无 KGSL"；实际 KGSL 打包在 **`lib/modules/msm_drm.ko`（5194023 B）** 内部，vendor ramdisk 里没有单独的 `kgsl.ko` |
| 载荷可当独立 ELF，不用塞 472B | **✔ 概念成立**（不需要 init payload 参与），但见下方"落地点"——**执行位置被策略卡住** |
| 我此前说的"借域是死路" | **✘ 我说错了**，我当时只查了 `file`/`dir`，字符设备是另一套类别。此处更正 |

## 1. 策略实测（5 个 CIL、31703 条规则，我自己查的）

```text
gpu_device:chr_file
  shell      = ['getattr']                                                     ← 打不开
  dumpstate  = [append getattr ioctl lock map open read watch watch_reads write]
  adbd       = [append getattr ioctl lock map open read watch watch_reads ...]

  另：init / installd / untrusted_app 对 gpu_device 无授权
```

`shell` 的全部设备节点访问能力弱得惊人（每个 `*_device` 只有 `getattr`），
所以"root shell 直接开 GPU"这条路在这台设备的策略上是被封的。

## 2. 但有一条真实的等效路径：`adbd` 域

`adbd`（adb shell 的域）有 `gpu_device` 全套权限 —— 若你能用 **adb**（而不是只用我们自建的 nc 通道），
执行上下文就已经具备打 kgsl 的 MAC 条件，DAC 上 root/uid 0 也满足。
需要确认（只有设备能答）：

```sh
id -Z                 # adb shell 是不是 u:r:adbd:s0；若是 u:r:shell:s0 则同样只有 getattr
getprop service.adb.root
getprop ro.debuggable
ls -Z /dev/kgsl-3d0   # 确认标签真是 gpu_device（厂商可能改名）
```

## 3. 决定性的坏消息：我们**造不出**落在那些域的代码

"独立 ELF"必须能被**该域执行**，而执行检查是
`allow <域> <文件标签>:file {execute,execute_no_trans}`。我把所有域都查了一遍，
**能 exec `/data/local/tmp`（`shell_data_file`）的域只有一个：`shell` 自己**，
而 `shell` 恰恰没有 GPU 权限。

```text
可 exec shell_data_file 的域 = [shell]        ← 仅此一个
dumpstate -> system_file     = execute execute_no_trans   ← 只能跑 /system 自带的
adbd      -> system_file     = execute execute_no_trans
adbd      -> shell_data_file = append create getattr ioctl lock open read（无 execute）
adbd      -> shell_exec      = execute（无 execute_no_trans ⇒ 会转跳到 shell 域）
```

⇒ 从 `shell`-root 用 `setexeccon("u:r:adbd:s0")` 再 `execve`：
- exec `/system/bin/*` → 跑的是厂商代码，不是我们的；
- exec `/data/local/tmp/x` → 即使改 `shell_exec` 标签（`adbd` 对其是 `execute` 不带
  `execute_no_trans`），内核会按 `shell_exec` 的 typetransition **转跳到 `shell` 域**，
  而不是 `adbd`。
  ⚠ 且"能否给 `/data` 下的文件打成 `shell_exec`"本身要先在设备上验
  （`/data` 是 f2fs/ext4，`restorecon` 用的是 file_contexts；SELinux 会拒绝给
  `shell_data_file` 挂载点设不匹配的标签，这条我没验，不写成结论）。

## 4. 因此路线修正

**不是"把 ELF 跑在 adbd 域"** —— 那需要"我们能写 ∧ 该域能执行"的标签交集，实测为空。

真正可能的两条：

**a) 走 adb**（若 #2 的 `id -Z` 真是 `adbd`）：不需要我们的载荷参与，直接在 adb shell 里
push + 执行一个 ELF —— 但那时执行的 SELinux 上下文是 `adbd`，**而 `adbd` 不能 exec
`shell_data_file`**，所以必须把 ELF 放到 `adbd` 能执行的路径（`/data/local/tmp` 不行；
`/system` 只读）。⇒ **adb 路线同样卡在这一步**，除非 `adb root` 后用 `run-as`/其他标签手段。

**b) 用 kgsl 只需要 `open`+`ioctl`，所以目标是"已经在 GPU 域里运行的某个进程"**，
即复用 v6 的把戏（改**正在运行**进程的映射），而不是新 exec 一个进程。
候选：`surfaceflinger`、`gpuservice`、`hal_graphics_composer`、`hwservicehost`、某个 app 进程 ——
但 v6 的注入点是 `libdfroot.so` 的 ctor，它现在被 mmap 进 init；
要让它在 GPU 域进程里跑，需要该进程也加载我们能改写的库 —— 这才是 DirtyFrag 页缓存写的正确用法。

## 5. 我欠你的两处更正（已写进仓库）

1. 我上一轮说"借域是**空集/死路**"，只查了 `file`/`dir`，**漏了 `chr_file`/`tcp_socket` 等设备类别**
   —— 而 GPU 恰好在 `chr_file` 上。结论要重下：**借域这条路不是空集，只是执行侧被卡**。
2. 我说"KGSL 不存在"下得太快（只看了 `Image`，KGSL 其实在 `msm_drm.ko` 里）。

## 6. 下一步能真正判生死的三个数据点（都需要设备）

```sh
id -Z ; getprop ro.debuggable ; getprop service.adb.root      # adbd 是否 root、域是什么
ls -Z /dev/kgsl-3d0                                            # 标签是否真是 gpu_device
adb shell 'toybox cat /proc/slabinfo | grep -i -E "kgsl|drawobj"'   # 驱动已加载 + 对象布局
unzlib lib/modules/msm_drm.ko 里的版本/特征串                   # 判 CVE 是否回补（我这边能做）
```
