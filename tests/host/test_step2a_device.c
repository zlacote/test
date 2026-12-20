/*
 * Freestanding static aarch64 payload executed INSIDE libayanart.so on-device
 * to verify Milestone 1, Step 2a end-to-end on real hardware:
 *   1. Fixed runtime header page at 0x7f00800000 (AYNA magic)
 *   2. Virtual brk (placed after program, NOT after 0x7f runtime; grow/shrink/zero)
 *   3. Guarded copy_from_user / copy_to_user -> -EFAULT without crashing
 *   4. Virtual RLIMIT_NOFILE & reserved descriptor protection
 *   5. Runtime window protection (MAP_FIXED into 0x7f00000000 -> -ENOMEM)
 *   6. Platform-blocked syscalls (set_robust_list, rseq, clone3, census 451 & 289)
 */
#include <stdint.h>
#include "ayana/abi.h"

#define NR_OPENAT        56
#define NR_CLOSE         57
#define NR_PIPE2         59
#define NR_WRITE         64
#define NR_EXIT_GROUP    94
#define NR_SET_ROBUST    99
#define NR_SETITIMER     103
#define NR_UNAME         160
#define NR_GETRLIMIT     163
#define NR_SETRLIMIT     164
#define NR_BRK           214
#define NR_MMAP          222
#define NR_PRLIMIT64     261
#define NR_PKEY_ALLOC    289
#define NR_RSEQ          293
#define NR_CLONE3        435
#define NR_CLOSE_RANGE   436
#define NR_CACHESTAT     451

#define E_BADF   9
#define E_NOMEM  12
#define E_FAULT  14
#define E_MFILE  24
#define E_NOSYS  38

struct rl64 { uint64_t cur, max; };
struct k_itimerval { int64_t it_iv_s, it_iv_us, it_val_s, it_val_us; };

static long raw6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  register long x3 __asm__("x3") = a3;
  register long x4 __asm__("x4") = a4;
  register long x5 __asm__("x5") = a5;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "memory");
  return x0;
}

static void puts_fd(const char *s) {
  long n = 0;
  while (s[n]) n++;
  raw6(NR_WRITE, 1, (long)(uintptr_t)s, n, 0, 0, 0);
}

static int g_fail = 0;
static void report(const char *name, int ok) {
  puts_fd(ok ? "  OK   " : "  FAIL ");
  puts_fd(name);
  puts_fd("\n");
  if (!ok) g_fail++;
}

void _start(void) {
  /* 10-second kernel watchdog (setitimer is UNTRAPPED) so a bug can never hang. */
  struct k_itimerval tv = {0, 0, 10, 0};
  raw6(NR_SETITIMER, 0 /* ITIMER_REAL */, (long)(uintptr_t)&tv, 0, 0, 0, 0);

  puts_fd("step2a in-runtime verification:\n");

  /* 1. Fixed header page at 0x7f00800000. */
  const struct ayana_header_page *hdr = (const struct ayana_header_page *)(uintptr_t)AYANA_HEADER_ADDR_64;
  report("header_page_magic", hdr->magic == AYANA_HEADER_MAGIC && hdr->version == AYANA_HEADER_VERSION);

  /* 2. Virtual brk: below runtime window, grow/write/shrink/regrow-zeroed. */
  uint64_t b0 = (uint64_t)raw6(NR_BRK, 0, 0, 0, 0, 0, 0);
  int brk_ok = (b0 != 0u && b0 < AYANA_WINDOW_BASE_64);
  uint64_t b1 = (uint64_t)raw6(NR_BRK, (long)(b0 + 8192u), 0, 0, 0, 0, 0);
  if (b1 != b0 + 8192u) brk_ok = 0;
  if (brk_ok) {
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)b0;
    p[0] = 0x42;
    p[5000] = 0x77;
    uint64_t b2 = (uint64_t)raw6(NR_BRK, (long)(b0 + 1000u), 0, 0, 0, 0, 0);
    uint64_t b3 = (uint64_t)raw6(NR_BRK, (long)(b0 + 6000u), 0, 0, 0, 0, 0);
    if (b2 != b0 + 1000u || b3 != b0 + 6000u || p[0] != 0x42 || p[1500] != 0 || p[5000] != 0) brk_ok = 0;
  }
  report("virtual_brk", brk_ok);

  /* 3. Guarded copy_from_user / copy_to_user -> -EFAULT without crashing or looping. */
  long r_uname_null = raw6(NR_UNAME, 0, 0, 0, 0, 0, 0);
  long r_open_null = raw6(NR_OPENAT, -100, 0, 0, 0, 0, 0);
  long r_prl_bad = raw6(NR_PRLIMIT64, 0, 7, 0x1000, 0, 0, 0);
  char uts[512];
  long r_uname_ok = raw6(NR_UNAME, (long)(uintptr_t)uts, 0, 0, 0, 0, 0);
  report("guarded_uaccess_efault",
         r_uname_null == -E_FAULT && r_open_null == -E_FAULT &&
         r_prl_bad == -E_FAULT && r_uname_ok == 0);

  /* 4. Virtual RLIMIT_NOFILE & reserved descriptor protection. */
  struct rl64 orig = {0, 0};
  int rl_ok = (raw6(NR_GETRLIMIT, 7, (long)(uintptr_t)&orig, 0, 0, 0, 0) == 0 && orig.max > 64u);
  struct rl64 tight = {12u, 12u};
  if (raw6(NR_SETRLIMIT, 7, (long)(uintptr_t)&tight, 0, 0, 0, 0) != 0) rl_ok = 0;
  int opened[16];
  int cnt = 0;
  long hit_emfile = 0;
  for (int i = 0; i < 16; i++) {
    int pf[2] = {-1, -1};
    long pr = raw6(NR_PIPE2, (long)(uintptr_t)pf, 0, 0, 0, 0, 0);
    if (pr == -E_MFILE) { hit_emfile = 1; break; }
    if (pr == 0) {
      if (cnt < 15) opened[cnt++] = pf[0];
      if (cnt < 15) opened[cnt++] = pf[1];
    }
  }
  for (int i = 0; i < cnt; i++) raw6(NR_CLOSE, opened[i], 0, 0, 0, 0, 0);
  long r_res_close = raw6(NR_CLOSE, (long)hdr->reserved_fd_floor, 0, 0, 0, 0, 0);
  long r_cr = raw6(NR_CLOSE_RANGE, 3, 0xffffffffU, 0, 0, 0, 0);
  report("virtual_nofile_and_reserved",
         rl_ok && hit_emfile && r_res_close == -E_BADF && r_cr == 0);

  /* 5. Runtime window protection: MAP_FIXED into 0x7f00000000 -> -ENOMEM. */
  long r_win = raw6(NR_MMAP, (long)AYANA_WINDOW_BASE_64, 4096, 3, 0x32 /* PRIV|ANON|FIXED */, -1, 0);
  report("window_map_fixed_enomem", r_win == -E_NOMEM);

  /* 6. Platform-blocked syscalls (static + census 451 & 289) -> -ENOSYS. */
  long r_rob = raw6(NR_SET_ROBUST, 0, 0, 0, 0, 0, 0);
  long r_rsq = raw6(NR_RSEQ, 0, 0, 0, 0, 0, 0);
  long r_cl3 = raw6(NR_CLONE3, 0, 0, 0, 0, 0, 0);
  long r_cst = raw6(NR_CACHESTAT, 0, 0, 0, 0, 0, 0);
  long r_pka = raw6(NR_PKEY_ALLOC, 0, 0, 0, 0, 0, 0);
  report("platform_and_census_enosys",
         r_rob == -E_NOSYS && r_rsq == -E_NOSYS && r_cl3 == -E_NOSYS &&
         r_cst == -E_NOSYS && r_pka == -E_NOSYS);

  puts_fd(g_fail == 0 ? "step2a device result: OK\n" : "step2a device result: FAIL\n");
  raw6(NR_EXIT_GROUP, g_fail ? 1 : 0, 0, 0, 0, 0, 0);
  for (;;) {}
}
