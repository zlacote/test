#!/bin/bash
# Build the native executables of the test app into its jniLibs directory.
# They are executables named lib*.so so that the package installer extracts
# them to nativeLibraryDir. Needs an NDK: NDK_HOME, or ANDROID_HOME/ndk/NDK_VERSION,
# or ANDROID_NDK_LATEST_HOME.
set -euo pipefail
cd "$(dirname "$0")/.."

NDK="${NDK_HOME:-}"
[ -z "$NDK" ] && [ -n "${NDK_VERSION:-}" ] && NDK="${ANDROID_HOME:-}/ndk/$NDK_VERSION"
[ -d "$NDK" ] || NDK="${ANDROID_NDK_LATEST_HOME:-}"
[ -d "$NDK" ] || { echo "no NDK found"; exit 1; }
echo "ndk: $NDK"

OUT=android/app/src/main/jniLibs/arm64-v8a
rm -rf "$OUT"
mkdir -p "$OUT"
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
TGT="--target=aarch64-linux-android29"
PAGE="-Wl,-z,max-page-size=16384"

"$CC" $TGT -O2 -fPIE -pie $PAGE -o "$OUT/libayanaprobe.so" probe/probe.c
"$CC" $TGT -O2 -fPIE -pie $PAGE -o "$OUT/libayanatrue.so" android/native/true.c
"$CC" $TGT -O2 -fPIE -pie -fno-stack-protector $PAGE -o "$OUT/libayanafound.so" probe/foundation.c -lnativewindow
# Fixed-address executable at the proposed 64-bit runtime home.
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector -O2 $PAGE \
  -Wl,--image-base=0x7f00000000 -o "$OUT/libayanahigh.so" android/native/high.c
# 32-bit address space layout: where a 32-bit runtime can live.
"$CC" --target=armv7a-linux-androideabi29 -O2 -fPIE -pie $PAGE -o "$OUT/libayanalayout32.so" probe/layout.c
# 32-bit ARM build: checks whether the device still runs 32-bit programs.
"$CC" --target=armv7a-linux-androideabi29 -O2 -fPIE -pie $PAGE -o "$OUT/libayanatrue32.so" android/native/true.c
"$CC" $TGT -static -nostdlib -fno-pie -ffreestanding -fno-stack-protector \
  -mno-outline-atomics -O2 $PAGE -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanarun.so" launcher/ayana-run.c
file "$OUT"/* || true
