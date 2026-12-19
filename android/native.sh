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
NM="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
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
# Milestone 1, Step 1: generated tables, freestanding core objects + invariant check,
# and the on-device verification binary (BPF simulator, dispatch, live seccomp).
mkdir -p build/gen build/obj-arm64
python3 tools/gen-syscalls.py --arch aarch64 --out-dir build/gen
CORE_FS="-std=c11 -O2 -ffreestanding -fno-builtin -fno-stack-protector -mno-outline-atomics -mbranch-protection=bti -Wall -Wextra -Werror -Wframe-larger-than=512 -Icore/include -Ibuild/gen"
"$CC" $TGT $CORE_FS -c core/runtime/filter.c -o build/obj-arm64/filter.o
"$CC" $TGT $CORE_FS -c core/runtime/dispatch.c -o build/obj-arm64/dispatch.o
for obj in build/obj-arm64/filter.o build/obj-arm64/dispatch.o; do
  undef=$("$NM" -u "$obj" | awk '$2 != "ayana_syscalls_aarch64"')
  if [ -n "$undef" ]; then
    echo "ERROR: external symbols in $obj:"
    echo "$undef"
    exit 1
  fi
done
echo "arm64 core invariants OK: 0 external symbols, stack frames <= 512 B"
"$CC" $TGT -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror $PAGE \
  -DAYANA_STEP1_ALL_IN_ONE -Icore/include -Ibuild/gen \
  -o "$OUT/libayanastep1.so" \
  tests/host/test_conformance.c tests/host/test_bpf_sim.c tests/host/test_dispatch.c \
  build/obj-arm64/filter.o build/obj-arm64/dispatch.o

file "$OUT"/* || true
