#!/bin/bash
# Milestone 1 host build, freestanding invariant checks, and unit test runner.
set -euo pipefail
cd "$(dirname "$0")/../.."

CC="${CC:-gcc}"
NM="${NM:-nm}"
PYTHON="${PYTHON:-python3}"

mkdir -p build/gen build/obj build/bin

echo "=== 1. Generate syscall table and BPF filter ==="
"$PYTHON" tools/gen-syscalls.py --arch aarch64 --out-dir build/gen

echo "=== 2. Compile freestanding core objects + invariant checks ==="
CFLAGS_FS="-std=c11 -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror -Wframe-larger-than=512 -Icore/include -Ibuild/gen"
CORE_MODS="filter dispatch util uaccess alloc stacks fd_policy brk elf_load prog_seccomp signals token shared_state keeper_ipc vfd mount ns_uts_time ns_user ns_pid engine_min"
CORE_OBJS=""
for mod in $CORE_MODS; do
  "$CC" $CFLAGS_FS -c "core/runtime/${mod}.c" -o "build/obj/${mod}.o"
  CORE_OBJS="$CORE_OBJS build/obj/${mod}.o"
done

for obj in $CORE_OBJS; do
  undef=$("$NM" -u "$obj" | awk '$2 !~ /^ayana_/')
  if [ -n "$undef" ]; then
    echo "ERROR: unexpected external symbols in $obj:"
    echo "$undef"
    exit 1
  fi
done
echo "  invariants OK: 0 external symbols across all 20 core objects, stack frames <= 512 B"

UACCESS_ARCH_OBJ=""
if [ "$(uname -m)" = "x86_64" ]; then
  "$CC" -c core/runtime/uaccess_x86_64.S -o build/obj/uaccess_x86_64.o
  UACCESS_ARCH_OBJ="build/obj/uaccess_x86_64.o"
fi

# Every ayana_* reference in the core objects must be defined by a core object
# (or the uaccess arch object). Only the generated table symbol, which the test
# binaries provide, is allowed to stay unresolved, as in step 1.
RESOLVED_DEFS=$(for obj in $CORE_OBJS $UACCESS_ARCH_OBJ; do "$NM" --defined-only "$obj" | awk '{print $3}'; done | sort -u)
UNRESOLVED=$(for obj in $CORE_OBJS $UACCESS_ARCH_OBJ; do "$NM" -u "$obj" | awk '$2 ~ /^ayana_/ {print $2}'; done | sort -u | awk '$0 != "ayana_syscalls_aarch64"' | comm -23 - <(echo "$RESOLVED_DEFS"))
if [ -n "$UNRESOLVED" ]; then
  echo "ERROR: ayana_* symbols referenced but not defined in core objects:"
  echo "$UNRESOLVED"
  exit 1
fi
echo "  ayana_* references resolve inside core objects (except ayana_syscalls_aarch64)"

echo "=== 3. Build and run host tests ==="
CFLAGS_HOST="-std=c11 -O2 -Wall -Wextra -Werror -Icore/include -Ibuild/gen"
"$CC" $CFLAGS_HOST tests/host/test_bpf_sim.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_bpf_sim
"$CC" $CFLAGS_HOST tests/host/test_dispatch.c build/obj/dispatch.o -o build/bin/test_dispatch
"$CC" $CFLAGS_HOST tests/host/test_conformance.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_conformance
"$CC" $CFLAGS_HOST tests/host/test_step2a_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step2a_host
"$CC" $CFLAGS_HOST tests/host/test_step2b_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step2b_host
"$CC" $CFLAGS_HOST tests/host/test_step2c_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -lpthread -o build/bin/test_step2c_host
"$CC" $CFLAGS_HOST tests/host/test_step3a_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step3a_host
"$CC" $CFLAGS_HOST tests/host/test_step3b_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step3b_host
"$CC" $CFLAGS_HOST -pthread -Ikeeper keeper/keeper.c keeper/keeper_main.c build/obj/shared_state.o build/obj/util.o -o build/bin/ayana-keeper
"$CC" $CFLAGS_HOST tests/host/test_step4_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step4_host
"$CC" $CFLAGS_HOST tests/host/test_step5_conformance.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step5_conformance

TO=""
command -v timeout >/dev/null 2>&1 && TO="timeout 60"
$TO ./build/bin/test_bpf_sim
$TO ./build/bin/test_dispatch
$TO ./build/bin/test_conformance
$TO ./build/bin/test_step2a_host
$TO ./build/bin/test_step2b_host
$TO ./build/bin/test_step2c_host
$TO ./build/bin/test_step3a_host
$TO ./build/bin/test_step3b_host
$TO ./build/bin/test_step4_host
$TO ./build/bin/test_step5_conformance
