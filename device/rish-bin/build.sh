#!/bin/sh
# 从源码重建零依赖静态 aarch64 ELF：device/df-rish
# 依赖：clang++（支持 -target aarch64-linux-android）；无需 NDK / libc / 动态库
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"
clang++ -target aarch64-linux-android -nostdlib -static \
  -fno-exceptions -fno-rtti -ffreestanding -fno-stack-protector -O2 \
  -Wl,-e,_start -o device/df-rish device/rish-bin/df-rish.cpp device/rish-bin/df_apk.S
echo "built: $ROOT/device/df-rish"
