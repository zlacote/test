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
CORE_MODS="filter dispatch util uaccess alloc stacks fd_policy brk elf_load prog_seccomp signals engine_min"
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
echo "  invariants OK: 0 external symbols across all 12 core objects, stack frames <= 512 B"

UACCESS_ARCH_OBJ=""
if [ "$(uname -m)" = "x86_64" ]; then
  "$CC" -c core/runtime/uaccess_x86_64.S -o build/obj/uaccess_x86_64.o
  UACCESS_ARCH_OBJ="build/obj/uaccess_x86_64.o"
fi

echo "=== 3. Build and run host tests ==="
CFLAGS_HOST="-std=c11 -O2 -Wall -Wextra -Werror -Icore/include -Ibuild/gen"
"$CC" $CFLAGS_HOST tests/host/test_bpf_sim.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_bpf_sim
"$CC" $CFLAGS_HOST tests/host/test_dispatch.c build/obj/dispatch.o -o build/bin/test_dispatch
"$CC" $CFLAGS_HOST tests/host/test_conformance.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_conformance
"$CC" $CFLAGS_HOST tests/host/test_step2a_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step2a_host
"$CC" $CFLAGS_HOST tests/host/test_step2b_host.c $CORE_OBJS $UACCESS_ARCH_OBJ -o build/bin/test_step2b_host

./build/bin/test_bpf_sim
./build/bin/test_dispatch
./build/bin/test_conformance
./build/bin/test_step2a_host
./build/bin/test_step2b_host
