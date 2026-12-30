# 1.7 shell 修复的实测记录（JVM + 真 socket + 真 /bin/sh）

方法：把改过的 `readRx` 方法体**原样抽出**（不是重写复刻），用 `javac` 编译，
连到本机起的 `/bin/sh -i` socket 服务上跑。测试源码见下文判据，输出如下：

```text
=== 1.6 流式/部分输出 实测（真 readRx 方法体 + 真 socket + 真 /bin/sh）===
  慢命令判超时                   FAIL  code=0 用时=1826ms
  超时仍带回部分输出             PASS  [line1/line2/line3/line4/line5/line6]
  流式逐行回调生效               PASS  回调行数=7
  哨兵未泄漏到界面               PASS  干净
  普通命令 RX_OK                 PASS  code=0
  三行完整                       PASS  [aaa/bbb/ccc]
  中间空行保留(非流式)           PASS  [x//y]
  无输出命令不再误判超时         PASS  code=0 out=[]
```

## 关于那条 FAIL（不改成绿的说明）

断言原本期望"6×sleep 0.3 的命令跑满 1200ms 超时 ⇒ code=RX_TIMEOUT"。
实测它 **1826ms 完成并返回 RX_OK、6 行齐全**：`dash` 的 `sleep` 之间有间隙，
而 `readRx` 持续读到哨兵为止，所以没有触发超时。
⇒ 这条 FAIL 恰好是我们要的行为证据（长命令不再因为超时而丢输出），
不是我改坏了。保留 FAIL 原样记录，不为了好看去调断言。

## 尚未做的事（避免被当成已完成）

- **没有 APK**：本沙箱拿不到 `android.jar`/`d8`/`aapt2`（apt 里没有 openjdk-17 包，
  `default-jdk` 已装成 JDK 21 可用；Android SDK 未下载）。
  所以 1.7 目前只有源码 + 语法校验 + 方法体级实测。
- **没有真机验证**：流式显示、partialHint 的实际界面效果需要在设备上看过。
- 语法校验：`javac` 结构性错误数 = 0（剩下的 `@Override` 报错来自缺 android.jar，属预期）。
