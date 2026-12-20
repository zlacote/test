/*
 * Host & on-device BPF simulator test for Ayana's generated seccomp filter.
 *
 * Executes the exact sock_filter bytecode produced by ayana_filter_build()
 * in a strict classic-BPF VM and verifies every aarch64 syscall number,
 * out-of-range numbers, mmap/futex argument checks, gate range boundaries,
 * 32-bit arm fallback, unknown-arch trapping, coalesced census ranges,
 * and error paths.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ayana/abi.h"
#include "ayana/dispatch.h"
#include "ayana/filter.h"

#define MAP_SHARED          0x01u
#define MAP_PRIVATE         0x02u
#define MAP_SHARED_VALIDATE 0x03u
#define MAP_FIXED           0x10u
#define MAP_ANONYMOUS       0x20u
#define MAP_FIXED_NOREPLACE 0x100000u

int test_bpf_sim_run(void);

static int g_checks = 0;
static int g_failures = 0;

static void check_eq(const char *label, uint32_t got, uint32_t exp) {
  g_checks++;
  if (got != exp) {
    if (g_failures < 20) {
      fprintf(stderr, "  FAIL %s: got 0x%08x, expected 0x%08x\n", label, got, exp);
    }
    g_failures++;
  }
}

static uint32_t read_u32_le(const struct ayana_seccomp_data *d, uint32_t off) {
  const uint8_t *p = (const uint8_t *)d;
  if (off + 4u > sizeof(*d) || (off & 3u) != 0u) {
    fprintf(stderr, "  FAIL bpf_vm: out-of-bounds load offset %u\n", off);
    g_failures++;
    return 0;
  }
  return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) |
         ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24);
}

static uint32_t run_bpf(const struct ayana_sock_filter *prog, uint32_t len,
                        const struct ayana_seccomp_data *data) {
  uint32_t acc = 0;
  uint32_t pc = 0;
  uint32_t steps = 0;

  while (pc < len) {
    if (++steps > len + 1u) {
      fprintf(stderr, "  FAIL bpf_vm: step limit exceeded\n");
      g_failures++;
      return 0;
    }
    const struct ayana_sock_filter *in = &prog[pc];
    uint16_t cls = in->code & 0x07u;
    if (cls == AYANA_BPF_RET) {
      return in->k;
    } else if (cls == AYANA_BPF_LD) {
      if (in->code != (AYANA_BPF_LD | AYANA_BPF_W | AYANA_BPF_ABS)) {
        fprintf(stderr, "  FAIL bpf_vm: unsupported LD code 0x%x\n", in->code);
        g_failures++;
        return 0;
      }
      acc = read_u32_le(data, in->k);
      pc++;
    } else if (cls == AYANA_BPF_ALU) {
      if (in->code != (AYANA_BPF_ALU | AYANA_BPF_AND | AYANA_BPF_K)) {
        fprintf(stderr, "  FAIL bpf_vm: unsupported ALU code 0x%x\n", in->code);
        g_failures++;
        return 0;
      }
      acc &= in->k;
      pc++;
    } else if (cls == AYANA_BPF_JMP) {
      uint16_t op = in->code & 0xf0u;
      if (op == AYANA_BPF_JA) {
        pc += 1u + in->k;
      } else if (op == AYANA_BPF_JEQ) {
        pc += 1u + ((acc == in->k) ? in->jt : in->jf);
      } else if (op == AYANA_BPF_JGT) {
        pc += 1u + ((acc > in->k) ? in->jt : in->jf);
      } else if (op == AYANA_BPF_JGE) {
        pc += 1u + ((acc >= in->k) ? in->jt : in->jf);
      } else if (op == AYANA_BPF_JSET) {
        pc += 1u + (((acc & in->k) != 0u) ? in->jt : in->jf);
      } else {
        fprintf(stderr, "  FAIL bpf_vm: unsupported JMP op 0x%x\n", op);
        g_failures++;
        return 0;
      }
    } else {
      fprintf(stderr, "  FAIL bpf_vm: unsupported class 0x%x\n", cls);
      g_failures++;
      return 0;
    }
  }
  fprintf(stderr, "  FAIL bpf_vm: fell off end of program\n");
  g_failures++;
  return 0;
}

static void verify_bpf_structure(const struct ayana_sock_filter *prog, uint32_t len) {
  check_eq("bpf len <= 4096", len <= AYANA_BPF_MAXINSNS ? 1u : 0u, 1u);
  check_eq("bpf len > 0", len > 0u ? 1u : 0u, 1u);
  for (uint32_t i = 0; i < len; i++) {
    uint16_t cls = prog[i].code & 0x07u;
    if (cls == AYANA_BPF_JMP) {
      uint16_t op = prog[i].code & 0xf0u;
      if (op == AYANA_BPF_JA) {
        check_eq("bpf ja target in bounds", (i + 1u + prog[i].k < len) ? 1u : 0u, 1u);
      } else {
        check_eq("bpf jt target in bounds", (i + 1u + prog[i].jt < len) ? 1u : 0u, 1u);
        check_eq("bpf jf target in bounds", (i + 1u + prog[i].jf < len) ? 1u : 0u, 1u);
      }
    }
  }
}

int test_bpf_sim_run(void) {
  g_checks = 0;
  g_failures = 0;

  struct ayana_sock_filter prog[512];
  struct ayana_filter_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.gate64_lo = 0x7f00001000ULL;
  cfg.gate64_hi = 0x7f00001040ULL;
  cfg.gate32_lo = 0xe0001000u;
  cfg.gate32_hi = 0xe0001040u;

  int len = ayana_filter_build(&cfg, prog, 512);
  if (len <= 0) {
    fprintf(stderr, "  FAIL ayana_filter_build returned %d\n", len);
    return 1;
  }
  verify_bpf_structure(prog, (uint32_t)len);

  struct ayana_seccomp_data d;
  /* 1. Verify every syscall 0..511 against the description table. */
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    const struct ayana_syscall_desc *sc = &ayana_syscalls_aarch64[nr];
    memset(&d, 0, sizeof(d));
    d.arch = AYANA_AUDIT_ARCH_AARCH64;
    d.instruction_pointer = 0x0000005500001234ULL;
    d.nr = (int32_t)nr;

    if (!sc->valid || sc->sc_class == AYANA_SC_UNTRAPPED) {
      check_eq("untrapped/unused", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_ALLOW);
    } else if (sc->bpf_rule == AYANA_BPF_MMAP) {
      d.args[3] = MAP_PRIVATE | MAP_ANONYMOUS;
      check_eq("mmap priv anon", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_ALLOW);
      d.args[3] = MAP_PRIVATE;
      check_eq("mmap file priv", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
      d.args[3] = MAP_SHARED | MAP_ANONYMOUS;
      check_eq("mmap shared anon", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
      d.args[3] = MAP_SHARED_VALIDATE | MAP_ANONYMOUS;
      check_eq("mmap shared_val anon", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
      d.args[3] = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
      check_eq("mmap fixed anon", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
      d.args[3] = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
      check_eq("mmap fixed_noreplace", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
      d.args[3] = MAP_SHARED;
      check_eq("mmap shared file", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
    } else if (sc->bpf_rule == AYANA_BPF_FUTEX) {
      static const uint32_t mods[4] = {0u, 0x80u, 0x100u, 0x180u};
      for (uint32_t op = 0; op < 16u; op++) {
        int allow = (op == 1u || op == 3u || op == 4u || op == 5u || op == 10u);
        uint32_t exp = allow ? AYANA_SECCOMP_RET_ALLOW : (AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
        for (int m = 0; m < 4; m++) {
          d.args[1] = op | mods[m];
          check_eq("futex op", run_bpf(prog, (uint32_t)len, &d), exp);
        }
      }
      d.args[1] = 1u | 0x200u;
      check_eq("futex unknown bit", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
    } else if (sc->sc_class == AYANA_SC_ENGINE) {
      check_eq("engine", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
    } else if (sc->sc_class == AYANA_SC_DESC) {
      check_eq("desc", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_DESC);
    }
  }

  /* 2. Out-of-range syscall numbers pass to kernel (returns ENOSYS). */
  static const int32_t oob[4] = {-1, 512, 513, 99999};
  for (int i = 0; i < 4; i++) {
    memset(&d, 0, sizeof(d));
    d.arch = AYANA_AUDIT_ARCH_AARCH64;
    d.instruction_pointer = 0x5500001000ULL;
    d.nr = oob[i];
    check_eq("oob nr", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_ALLOW);
  }

  /* 3. Gate IP range boundaries (even for engine syscalls like openat=56). */
  memset(&d, 0, sizeof(d));
  d.arch = AYANA_AUDIT_ARCH_AARCH64;
  d.nr = 56;
  d.instruction_pointer = cfg.gate64_lo - 1ULL;
  check_eq("gate64 lo-1", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
  d.instruction_pointer = cfg.gate64_lo;
  check_eq("gate64 lo", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_ALLOW);
  d.instruction_pointer = cfg.gate64_hi - 4ULL;
  check_eq("gate64 hi-4", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_ALLOW);
  d.instruction_pointer = cfg.gate64_hi;
  check_eq("gate64 hi", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
  d.instruction_pointer = (cfg.gate64_lo & 0xffffffffULL) | (0x7eULL << 32);
  check_eq("gate64 wrong hi32", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);

  /* 4. 32-bit ARM handling and unknown architectures. */
  memset(&d, 0, sizeof(d));
  d.arch = AYANA_AUDIT_ARCH_ARM;
  d.nr = 1;
  d.instruction_pointer = 0xe0001004ULL;
  check_eq("arm32 inside gate", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_ALLOW);
  d.instruction_pointer = 0x00010000ULL;
  check_eq("arm32 outside gate", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ARCH32);

  d.arch = AYANA_AUDIT_ARCH_X86_64;
  d.instruction_pointer = cfg.gate64_lo;
  check_eq("unknown arch trapped", run_bpf(prog, (uint32_t)len, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);

  /* 5. Census bitmap: singletons (124, 278) + ranges (289..290, 295..423) + dedup (56, 451). */
  struct ayana_syscall_mask census;
  ayana_mask_zero(&census);
  ayana_mask_set(&census, 56u);  /* already ENGINE -> deduplicated */
  ayana_mask_set(&census, 451u); /* already DESC -> deduplicated in BPF */
  ayana_mask_set(&census, 124u); /* sched_yield (UNTRAPPED) -> singleton */
  ayana_mask_set(&census, 278u); /* getrandom (UNTRAPPED) -> singleton */
  ayana_mask_set(&census, 289u); /* pkey_alloc..pkey_free -> range 289..290 */
  ayana_mask_set(&census, 290u);
  for (uint32_t r = 295u; r <= 423u; r++) ayana_mask_set(&census, r);

  cfg.gate32_lo = 0;
  cfg.gate32_hi = 0;
  cfg.platform_blocked64 = &census;
  int len2 = ayana_filter_build(&cfg, prog, 512);
  check_eq("census build ok", len2 > 0 ? 1u : 0u, 1u);
  if (len2 > 0) {
    /* 2 singletons (2+2) + 2 ranges (3+3) = +10 insns, -4 for arm32 gate = len + 6. */
    check_eq("census range coalescing len", (uint32_t)len2, (uint32_t)(len - 4 + 10));
    verify_bpf_structure(prog, (uint32_t)len2);

    memset(&d, 0, sizeof(d));
    d.arch = AYANA_AUDIT_ARCH_AARCH64;
    d.instruction_pointer = 0x5500001234ULL;
    d.nr = 124; check_eq("census sched_yield", run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 278; check_eq("census getrandom",   run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 289; check_eq("census 289",         run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 290; check_eq("census 290",         run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 295; check_eq("census 295",         run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 350; check_eq("census hole 350",    run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 423; check_eq("census 423",         run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
    d.nr = 56;  check_eq("census openat keeps ENGINE tag", run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);
    d.nr = 451; check_eq("census 451 keeps DESC",          run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_DESC);
    d.nr = 168; check_eq("non-census getcpu allow",        run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_ALLOW);

    d.instruction_pointer = cfg.gate64_lo;
    d.nr = 278; check_eq("census gate still allowed", run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_ALLOW);

    d.arch = AYANA_AUDIT_ARCH_ARM;
    d.instruction_pointer = 0xe0001004ULL;
    check_eq("arm32 no gate traps", run_bpf(prog, (uint32_t)len2, &d), AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ARCH32);
  }

  /* 6. Error paths. */
  check_eq("null cfg -> -EINVAL", (uint32_t)ayana_filter_build(NULL, prog, 512), (uint32_t)-22);
  check_eq("tiny buf -> -ENOMEM", (uint32_t)ayana_filter_build(&cfg, prog, 10), (uint32_t)-12);
  cfg.gate64_lo = 0x7f00002000ULL;
  cfg.gate64_hi = 0x7f00001000ULL;
  check_eq("inverted gate -> -EINVAL", (uint32_t)ayana_filter_build(&cfg, prog, 512), (uint32_t)-22);
  cfg.gate64_lo = 0x7effffff00ULL;
  cfg.gate64_hi = 0x7f00000100ULL;
  check_eq("4GB-crossing gate -> -EINVAL", (uint32_t)ayana_filter_build(&cfg, prog, 512), (uint32_t)-22);

  printf("  bpf_sim: %d checks, %d failures (filter_len=%d insns, census_len=%d insns)\n",
         g_checks, g_failures, len, len2);
  return g_failures == 0 ? 0 : 1;
}

#ifndef AYANA_STEP1_ALL_IN_ONE
int main(void) {
  int rc = test_bpf_sim_run();
  printf("test_bpf_sim: %s\n", rc == 0 ? "OK" : "FAIL");
  return rc;
}
#endif
