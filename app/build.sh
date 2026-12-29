#!/bin/bash
# Build xyz.mrjiang32.mtroot (minimal DirtyFrag front-end + bundled OpenSSH sshd)
# Output: app/dist/xyz.mrjiang32.mtroot-1.2.apk
# 1.2: 运行时提取改为 unzip -p 主路径（不再要求 assets 必须 STORED），
#      构建后强制跑 tools/check_apk.py 自检（含"被安装器重压缩"场景）
set -euo pipefail
cd "$(dirname "$0")"
if [ -x "$HOME/.workbuddy/toolchains/jdk-21/bin/javac" ]; then
  export JAVA_HOME="$HOME/.workbuddy/toolchains/jdk-21"
  export PATH="$JAVA_HOME/bin:$PATH"
fi

SDK="${ANDROID_SDK:-$HOME/.workbuddy/toolchains/android-sdk}"
BT="$SDK/build-tools/34.0.0"
AJAR="$SDK/platforms/android-34/android.jar"
# 默认从 manifest 取版本，避免包名与真实 versionName 脱钩（上一版就写错成 1.3）
MAN_VER=$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' AndroidManifest.xml | head -1)
VER="${VER:-${MAN_VER:-0.0}}"
SUF="${SUFFIX:-}"
[ "$VER" = "0.0" ] && { echo "!! 取不到 versionName，拒绝产出无版本名 APK"; exit 1; }
OUT="${OUT:-dist/xyz.mrjiang32.mtroot-${VER}${SUF:+-$SUF}.apk}"
# 允许换 payload 变体（如 init 版）：LIBDFROOT=/tmp/libdfroot.init_lb.so ./build.sh
LIB="${LIBDFROOT:-lib/arm64-v8a/libdfroot.so}"
KS="signing/pwn.jks"
mkdir -p build dist
rm -rf build/*
export LIB="$LIB"

echo "[1/9] aapt2 compile (resources)   (payload: $LIB)"
"$BT/aapt2" compile --dir res -o build/resources.zip

echo "[2/9] aapt2 link (manifest + resources + assets)"
"$BT/aapt2" link \
  --manifest AndroidManifest.xml \
  -I "$AJAR" \
  -A assets \
  -0 gz \
  --min-sdk-version 31 --target-sdk-version 34 \
  -o build/base.apk \
  build/resources.zip

echo "[3/9] javac"
find src -name '*.java' > build/sources.txt
javac --release 11 -encoding UTF-8 -classpath "$AJAR" -d build/classes @build/sources.txt

echo "[4/9] d8"
mkdir -p build/dex
find build/classes -name '*.class' > build/classes.txt
"$BT/d8" --lib "$AJAR" --min-api 31 --output build/dex @build/classes.txt

echo "[5/9] add classes.dex + libdfroot.so"
python3 - <<'PY'
import zipfile, os, shutil
src = 'build/base.apk'
dst = 'build/unsigned.apk'
shutil.copyfile(src, dst)
with zipfile.ZipFile(dst, 'a', zipfile.ZIP_DEFLATED) as z:
    names = set(z.namelist())
    def add(name, path, stored=False):
        if name in names: return
        zi = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        with open(path, 'rb') as f: z.writestr(zi, f.read())
    add('classes.dex', 'build/dex/classes.dex')
    add('lib/arm64-v8a/libdfroot.so', os.environ.get('LIB', 'lib/arm64-v8a/libdfroot.so'), stored=True)
print('  entries:', len(zipfile.ZipFile(dst).namelist()))
PY

echo "[6/9] zipalign + apksigner"
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:pwnpass --key-pass pass:pwnpass \
  --ks-key-alias pwn --out "$OUT" build/aligned.apk
"$BT/apksigner" verify --print-certs "$OUT" | head -5

echo "[7/9] 构建自检（复刻设备上的取条目逻辑 + 模拟被重压缩的安装包）"
python3 ../tools/check_apk.py "$OUT" --deflate-copy /tmp/mtroot_repacked_check.apk

echo "[8/9] payload 区域校验（loader / boot / v6 代码三段不变量）"
V="${PAYLOAD_V:-auto}"; if [ "$V" = auto ]; then
  if OUT="$OUT" python3 -c "import zipfile,os,sys; sys.exit(0 if b'/sys/fs/selinux/enforce' in zipfile.ZipFile(os.environ['OUT']).read('lib/arm64-v8a/libdfroot.so') else 1)"; then V=v8; else V=v6; fi
  echo "    自动识别 payload 变体: $V"
fi
python3 ../tools/check_payload.py "$OUT" "$V" || { echo "payload 校验失败" >&2; exit 1; }

echo "[9/9] done: $OUT ($(stat -c%s "$OUT") bytes)"
sha256sum "$OUT" | tee "$OUT.sha256"
