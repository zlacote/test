/*
 * Milestone 1, Step 5 on-device aarch64 live conformance & trap-cost
 * micro-benchmark executed inside libayanart.so + libayanakeeper.so.
 *
 * Verifies live Linux error-code parity (ENOENT, EFAULT, EACCES on directory
 * execve, EBUSY on /proc, ESRCH on foreign kill) and measures per-call latency
 * in nanoseconds for:
 *   - untrapped syscall (getrandom)
 *   - trapped ENGINE syscall (getpid)
 *   - trapped path syscall pair (openat + close of /etc/os-release)
 *   - keeper-served generated /proc VFD (openat + read + close of /proc/uptime)
 */
#include <stdint.h>
#include "ayana/abi.h"

#define NR_UNLINKAT       35
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_READ           63
#define NR_WRITE          64
#define NR_EXIT_GROUP     94
#define NR_SETITIMER      103
#define NR_CLOCK_GETTIME  113
#define NR_KILL           129
#define NR_UNAME          160
#define NR_GETPID         172
#define NR_EXECVE         221
#define NR_GETRANDOM      278

#define AT_FDCWD_V        -100L
#define AT_REMOVEDIR_V    0x200L
#define O_RDONLY_V        0L
#define CLOCK_MONOTONIC_V 1L

#define E_NOENT_V         2L
#define E_SRCH_V          3L
#define E_ACCES_V         13L
#define E_FAULT_V         14L
#define E_BUSY_V          16L

struct k_itimerval { int64_t iv_s, iv_us, val_s, val_us; };
struct k_ts { int64_t sec, nsec; };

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

static void put_u64(uint64_t v) {
  char buf[24];
  int n = 0;
  if (v == 0u) { puts_fd("0"); return; }
  while (v > 0u && n < 22) { buf[n++] = (char)('0' + (v % 10u)); v /= 10u; }
  char out[24];
  for (int i = 0; i < n; i++) out[i] = buf[n - 1 - i];
  out[n] = '\0';
  puts_fd(out);
}

static uint64_t now_ns(void) {
  struct k_ts ts = {0, 0};
  raw6(NR_CLOCK_GETTIME, CLOCK_MONOTONIC_V, (long)(uintptr_t)&ts, 0, 0, 0, 0);
  return (uint64_t)ts.sec * 1000000000ULL + (uint64_t)ts.nsec;
}

static int g_fail = 0;
static void report(const char *name, int ok) {
  puts_fd(ok ? "  OK   " : "  FAIL ");
  puts_fd(name);
  puts_fd("\n");
  if (!ok) g_fail++;
}

static void bench_line(const char *label, uint64_t ns_per_op) {
  puts_fd("  BENCH ");
  puts_fd(label);
  puts_fd(": ");
  put_u64(ns_per_op);
  puts_fd(" ns/op (");
  put_u64(ns_per_op / 1000ULL);
  puts_fd(".");
  put_u64((ns_per_op % 1000ULL) / 100ULL);
  puts_fd(" us)\n");
}

static __attribute__((used)) void step5_main(uint64_t *sp) {
  (void)sp;
  struct k_itimerval wd = {0, 0, 20, 0};
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&wd, 0, 0, 0, 0);

  puts_fd("step5 on-device conformance + trap-cost benchmarks:\n");

  /* 1. Live arm64 error-code conformance inside libayanart.so. */
  long r_noent = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/no-such-file-step5", O_RDONLY_V, 0, 0, 0);
  long r_fault = raw6(NR_UNAME, 0, 0, 0, 0, 0, 0);
  long r_busy  = raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/proc", AT_REMOVEDIR_V, 0, 0, 0);
  long r_srch  = raw6(NR_KILL, 888888, 0, 0, 0, 0, 0);
  char *ev_a[] = { "/etc", 0 };
  char *ev_e[] = { 0 };
  long r_edir  = raw6(NR_EXECVE, (long)(uintptr_t)"/etc", (long)(uintptr_t)ev_a, (long)(uintptr_t)ev_e, 0, 0, 0);

  report("conformance_errno_parity",
         r_noent == -E_NOENT_V && r_fault == -E_FAULT_V &&
         r_busy == -E_BUSY_V && r_srch == -E_SRCH_V && r_edir == -E_ACCES_V);

  /* 2. Micro-benchmarks at trap cost (exact ns/op on Galaxy S23). */
  uint64_t rnd = 0;
  uint64_t t0 = now_ns();
  for (uint32_t i = 0; i < 5000u; i++) {
    raw6(NR_GETRANDOM, (long)(uintptr_t)&rnd, sizeof(rnd), 0, 0, 0, 0);
  }
  uint64_t t1 = now_ns();
  bench_line("untrapped_getrandom", (t1 - t0) / 5000ULL);

  t0 = now_ns();
  for (uint32_t i = 0; i < 5000u; i++) {
    raw6(NR_GETPID, 0, 0, 0, 0, 0, 0);
  }
  t1 = now_ns();
  bench_line("trapped_getpid", (t1 - t0) / 5000ULL);

  t0 = now_ns();
  for (uint32_t i = 0; i < 1000u; i++) {
    long fd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/etc/os-release", O_RDONLY_V, 0, 0, 0);
    if (fd >= 0) raw6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
  }
  t1 = now_ns();
  bench_line("trapped_openat_close_rootfs", (t1 - t0) / 1000ULL);

  char ubuf[64];
  t0 = now_ns();
  for (uint32_t i = 0; i < 200u; i++) {
    long fd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/uptime", O_RDONLY_V, 0, 0, 0);
    if (fd >= 0) {
      raw6(NR_READ, fd, (long)(uintptr_t)ubuf, (long)sizeof(ubuf), 0, 0, 0);
      raw6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
    }
  }
  t1 = now_ns();
  bench_line("keeper_vfd_open_read_close", (t1 - t0) / 200ULL);

  puts_fd(g_fail == 0 ? "step5 device result: OK\n" : "step5 device result: FAIL\n");
  raw6(NR_EXIT_GROUP, g_fail ? 1 : 0, 0, 0, 0, 0, 0);
  for (;;) {}
}

__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl step5_main\n"
    "  brk #0\n"
);
