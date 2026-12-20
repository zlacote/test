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
# Milestone 1: generated tables, freestanding core objects + invariant checks,
# Step 1 verification binary, Step 2a/2b fixed-address runtime (libayanart.so),
# and on-device payloads (libayanastep2a.so, libayanastep2b.so).
mkdir -p build/gen build/obj-arm64
python3 tools/gen-syscalls.py --arch aarch64 --out-dir build/gen

CORE_FS="-std=c11 -O2 -ffreestanding -fno-builtin -fno-stack-protector -mno-outline-atomics -mbranch-protection=bti -Wall -Wextra -Werror -Wframe-larger-than=512 -Icore/include -Ibuild/gen"
CORE_MODS="filter dispatch util uaccess alloc stacks fd_policy brk elf_load prog_seccomp signals token shared_state keeper_ipc vfd mount ns_uts_time ns_user ns_pid engine_min"
CORE_OBJS=""
for mod in $CORE_MODS; do
  "$CC" $TGT $CORE_FS -c "core/runtime/${mod}.c" -o "build/obj-arm64/${mod}.o"
  CORE_OBJS="$CORE_OBJS build/obj-arm64/${mod}.o"
done
"$CC" $TGT $CORE_FS -c core/runtime/main.c -o build/obj-arm64/main.o
"$CC" $TGT -c core/runtime/start_aarch64.S -o build/obj-arm64/start_aarch64.o

for obj in $CORE_OBJS build/obj-arm64/main.o; do
  undef=$("$NM" -u "$obj" | awk '$2 !~ /^ayana_/ && $2 != "memcpy" && $2 != "memmove" && $2 != "memset"')
  if [ -n "$undef" ]; then
    echo "ERROR: external symbols in $obj:"
    echo "$undef"
    exit 1
  fi
done
RESOLVED_DEFS=$(for obj in $CORE_OBJS build/obj-arm64/main.o build/obj-arm64/start_aarch64.o; do "$NM" --defined-only "$obj" | awk '{print $3}'; done | sort -u)
UNRESOLVED=$(for obj in $CORE_OBJS build/obj-arm64/main.o; do "$NM" -u "$obj" | awk '$2 ~ /^ayana_/ {print $2}'; done | sort -u | awk '$0 != "ayana_syscalls_aarch64"' | comm -23 - <(echo "$RESOLVED_DEFS"))
if [ -n "$UNRESOLVED" ]; then
  echo "ERROR: ayana_* symbols referenced but not defined in arm64 core objects:"
  echo "$UNRESOLVED"
  exit 1
fi
echo "arm64 core object invariants OK: 0 external symbols, ayana_* references resolve, stack frames <= 512 B"

# Step 1 verification binary (BPF simulator, dispatch, live seccomp).
"$CC" $TGT -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror $PAGE \
  -DAYANA_STEP1_ALL_IN_ONE -Icore/include -Ibuild/gen \
  -o "$OUT/libayanastep1.so" \
  tests/host/test_conformance.c tests/host/test_bpf_sim.c tests/host/test_dispatch.c \
  build/obj-arm64/filter.o build/obj-arm64/dispatch.o

# Freestanding fixed-address runtime binary at 0x7f00000000 (1 GB window).
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -mno-outline-atomics -mbranch-protection=bti -O2 $PAGE \
  -Wl,--image-base=0x7f00000000 \
  -o "$OUT/libayanart.so" \
  build/obj-arm64/start_aarch64.o build/obj-arm64/main.o $CORE_OBJS
undef_rt=$("$NM" -u "$OUT/libayanart.so" || true)
if [ -n "$undef_rt" ]; then
  echo "ERROR: undefined symbols in final libayanart.so:"
  echo "$undef_rt"
  exit 1
fi
echo "libayanart.so built cleanly: 0 undefined symbols"

# Step 2a & 2b on-device static payloads executed inside libayanart.so.
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep2a.so" tests/host/test_step2a_device.c
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep2b.so" tests/host/test_step2b_device.c
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -mno-outline-atomics \
  -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep2c.so" tests/host/test_step2c_device.c
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -mno-outline-atomics -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep3a.so" tests/host/test_step3a_device.c
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -mno-outline-atomics -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep3b.so" tests/host/test_step3b_device.c
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -mno-outline-atomics -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep4.so" tests/host/test_step4_device.c
"$CC" $TGT -static -nostdlib -ffreestanding -fno-pie -fno-stack-protector \
  -mno-outline-atomics -O2 $PAGE -Icore/include -Wl,--image-base=0x10000000 \
  -o "$OUT/libayanastep5.so" tests/host/test_step5_device.c
"$CC" $TGT -std=c11 -O2 -fPIE -pie -pthread -Wall -Wextra -Werror $PAGE \
  -Icore/include -Ikeeper -o "$OUT/libayanakeeper.so" \
  keeper/keeper.c keeper/keeper_main.c build/obj-arm64/shared_state.o build/obj-arm64/util.o

file "$OUT"/* || true
