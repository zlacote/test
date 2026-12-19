#!/bin/bash
# Milestone 1, Step 1 host build, invariant checks, and test runner.
set -euo pipefail
cd "$(dirname "$0")/../.."

CC="${CC:-gcc}"
NM="${NM:-nm}"
PYTHON="${PYTHON:-python3}"

mkdir -p build/gen build/obj build/bin

echo "=== 1. Generate syscall table and BPF filter ==="
"$PYTHON" tools/gen-syscalls.py --arch aarch64 --out-dir build/gen

echo "=== 2. Compile freestanding runtime objects + invariant checks ==="
CFLAGS_FS="-std=c11 -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror -Wframe-larger-than=512 -Icore/include -Ibuild/gen"
"$CC" $CFLAGS_FS -c core/runtime/filter.c -o build/obj/filter.o
"$CC" $CFLAGS_FS -c core/runtime/dispatch.c -o build/obj/dispatch.o

for obj in build/obj/filter.o build/obj/dispatch.o; do
  undef=$("$NM" -u "$obj" | awk '$2 != "ayana_syscalls_aarch64"')
  if [ -n "$undef" ]; then
    echo "ERROR: unexpected external symbols in $obj:"
    echo "$undef"
    exit 1
  fi
done
echo "  invariants OK: 0 external symbols in filter.o + dispatch.o, stack frames <= 512 B"

echo "=== 3. Build and run host tests ==="
CFLAGS_HOST="-std=c11 -O2 -Wall -Wextra -Werror -Icore/include -Ibuild/gen"
"$CC" $CFLAGS_HOST tests/host/test_bpf_sim.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_bpf_sim
"$CC" $CFLAGS_HOST tests/host/test_dispatch.c build/obj/dispatch.o -o build/bin/test_dispatch
"$CC" $CFLAGS_HOST tests/host/test_conformance.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_conformance
"$CC" $CFLAGS_HOST -DAYANA_STEP1_ALL_IN_ONE tests/host/test_conformance.c tests/host/test_bpf_sim.c tests/host/test_dispatch.c build/obj/filter.o build/obj/dispatch.o -o build/bin/test_step1_all

./build/bin/test_bpf_sim
./build/bin/test_dispatch
./build/bin/test_conformance
./build/bin/test_step1_all
