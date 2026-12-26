#!/bin/bash
# 主机端：通过 adb forward 连接设备上的 root shell（设备侧 127.0.0.1:12345）
# 用法：
#   ./host/root_shell.sh [adb序列号]
#   ADB_SERIAL=192.168.1.6:43819 ./host/root_shell.sh
#   printf 'id\n' | ./host/root_shell.sh
set -u

SER="${ADB_SERIAL:-${1:-}}"
if [ -z "$SER" ]; then
  SER=$(adb devices | awk 'NR>1 && $2=="device" {print $1; exit}')
fi
if [ -z "$SER" ]; then
  echo "未找到在线的 adb 设备" >&2
  exit 1
fi

LPORT="${LPORT:-23456}"
adb -s "$SER" forward tcp:"$LPORT" tcp:12345 >/dev/null || {
  echo "adb forward 失败（设备未连接或无线 adb 端口已变化）" >&2
  exit 1
}

if [ -t 0 ] && command -v socat >/dev/null 2>&1; then
  exec socat -,raw,echo=0 tcp:127.0.0.1:"$LPORT"
elif command -v socat >/dev/null 2>&1; then
  { cat; sleep 2; } | socat - tcp:127.0.0.1:"$LPORT"
elif command -v nc >/dev/null 2>&1; then
  nc 127.0.0.1 "$LPORT"
else
  python3 - "$LPORT" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port))
def rx():
    while True:
        try:
            d = s.recv(4096)
        except OSError:
            break
        if not d:
            break
        sys.stdout.buffer.write(d)
        sys.stdout.buffer.flush()
t = threading.Thread(target=rx, daemon=True)
t.start()
try:
    for line in sys.stdin.buffer:
        s.sendall(line)
    t.join(timeout=2)
except KeyboardInterrupt:
    pass
PY
fi
