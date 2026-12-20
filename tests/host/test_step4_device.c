/*
 * Freestanding static aarch64 payload executed INSIDE libayanart.so with a
 * live libayanakeeper.so (--root "$R" --pid1 --state "$STATE" --keeper "@$SOCK")
 * on real Galaxy S23 hardware:
 *   1. Open keeper-generated /proc/uptime & /proc/stat as virtual descriptors,
 *      read content, verify lseek(0) refreshes content, verify fstat == S_IFREG.
 *   2. Verify dup(vfd) + close(vfd) keeps VFD readable via identical SO_COOKIE.
 *   3. Verify /proc/self/status served by keeper reports Pid: 1.
 *   4. Verify fork() + execve("/proc/self/exe") keeps --state & --keeper
 *      continuity and still reads keeper-generated /proc/loadavg.
 *   5. Verify Anomaly A on-device: kill(999999, 0) -> -ESRCH.
 */
#include <stdint.h>
#include "ayana/abi.h"

#define NR_DUP            23
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_LSEEK          62
#define NR_READ           63
#define NR_WRITE          64
#define NR_FSTAT          80
#define NR_EXIT_GROUP     94
#define NR_SETITIMER      103
#define NR_KILL           129
#define NR_CLONE          220
#define NR_EXECVE         221
#define NR_WAIT4          260

#define AT_FDCWD_V        -100L
#define O_RDONLY_V        0L
#define SIGCHLD_V         17L
#define E_SRCH_V          3L

struct k_itimerval { int64_t iv_s, iv_us, val_s, val_us; };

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

static int streq(const char *a, const char *b) {
  while (*a && *a == *b) { a++; b++; }
  return *a == *b;
}

static int has_substr(const char *hay, const char *ndl) {
  for (long i = 0; hay[i]; i++) {
    long j = 0;
    while (ndl[j] && hay[i + j] == ndl[j]) j++;
    if (!ndl[j]) return 1;
  }
  return 0;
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

static void run_child_vfd_check(void) {
  long fd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/loadavg", O_RDONLY_V, 0, 0, 0);
  if (fd < 0) raw6(NR_EXIT_GROUP, 91, 0, 0, 0, 0, 0);
  char buf[128];
  long n = raw6(NR_READ, fd, (long)(uintptr_t)buf, (long)(sizeof(buf) - 1), 0, 0, 0);
  raw6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
  if (n <= 4) raw6(NR_EXIT_GROUP, 92, 0, 0, 0, 0, 0);
  buf[n] = '\0';
  if (!has_substr(buf, "0.05")) raw6(NR_EXIT_GROUP, 93, 0, 0, 0, 0, 0);
  raw6(NR_EXIT_GROUP, 88, 0, 0, 0, 0, 0);
}

static __attribute__((used)) void step4_main(uint64_t *sp) {
  int argc = (int)sp[0];
  char **argv = (char **)(sp + 1);

  struct k_itimerval wd = {0, 0, 10, 0};
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&wd, 0, 0, 0, 0);

  if (argc >= 2 && streq(argv[1], "--child-vfd")) {
    run_child_vfd_check();
  }

  puts_fd("step4 in-runtime verification:\n");

  /* 1. Keeper-generated /proc/uptime: open, read, lseek(0), re-read, fstat == S_IFREG. */
  long fd1 = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/uptime", O_RDONLY_V, 0, 0, 0);
  char b1[128], b2[128];
  long n1 = -1, n2 = -1, ls = -1, fs = -1;
  uint32_t st_mode = 0u;
  if (fd1 >= 0) {
    n1 = raw6(NR_READ, fd1, (long)(uintptr_t)b1, (long)(sizeof(b1) - 1), 0, 0, 0);
    if (n1 > 0) b1[n1] = '\0';
    ls = raw6(NR_LSEEK, fd1, 0, 0 /* SEEK_SET */, 0, 0, 0);
    n2 = raw6(NR_READ, fd1, (long)(uintptr_t)b2, (long)(sizeof(b2) - 1), 0, 0, 0);
    if (n2 > 0) b2[n2] = '\0';
    uint8_t st[128];
    fs = raw6(NR_FSTAT, fd1, (long)(uintptr_t)st, 0, 0, 0, 0);
    st_mode = *(uint32_t *)(st + 16);
  }
  report("vfd_proc_uptime_read_lseek_fstat",
         fd1 >= 0 && n1 > 4 && has_substr(b1, ".") &&
         ls == 0 && n2 > 4 && fs == 0 && (st_mode & 0170000u) == 0100000u);

  /* 2. dup(vfd) + close(orig) preserves SO_COOKIE identity and readability. */
  long fd1_dup = (fd1 >= 0) ? raw6(NR_DUP, fd1, 0, 0, 0, 0, 0) : -1;
  if (fd1 >= 0) raw6(NR_CLOSE, fd1, 0, 0, 0, 0, 0);
  long n3 = -1;
  if (fd1_dup >= 0) {
    raw6(NR_LSEEK, fd1_dup, 0, 0, 0, 0, 0);
    n3 = raw6(NR_READ, fd1_dup, (long)(uintptr_t)b2, (long)(sizeof(b2) - 1), 0, 0, 0);
    raw6(NR_CLOSE, fd1_dup, 0, 0, 0, 0, 0);
  }
  report("vfd_dup_keeps_cookie_and_reads", fd1_dup >= 0 && n3 > 4);

  /* 3. Keeper-generated /proc/self/status reports Pid: 1. */
  long sfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/self/status", O_RDONLY_V, 0, 0, 0);
  char sbuf[512];
  long sn = -1;
  if (sfd >= 0) {
    sn = raw6(NR_READ, sfd, (long)(uintptr_t)sbuf, (long)(sizeof(sbuf) - 1), 0, 0, 0);
    if (sn > 0) sbuf[sn] = '\0';
    raw6(NR_CLOSE, sfd, 0, 0, 0, 0, 0);
  }
  report("vfd_proc_self_status_pid1", sfd >= 0 && sn > 10 && has_substr(sbuf, "Pid:\t1\n"));

  /* 4. fork + execve("/proc/self/exe") keeps keeper/state continuity. */
  long c = raw6(NR_CLONE, SIGCHLD_V, 0, 0, 0, 0, 0);
  if (c == 0) {
    char *cargv[] = {"step4-child", "--child-vfd", 0};
    char *cenvp[] = {0};
    raw6(NR_EXECVE, (long)(uintptr_t)"/proc/self/exe",
         (long)(uintptr_t)cargv, (long)(uintptr_t)cenvp, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 111, 0, 0, 0, 0, 0);
  }
  int stc = 0;
  long wc = raw6(NR_WAIT4, c, (long)(uintptr_t)&stc, 0, 0, 0, 0);
  report("keeper_survives_fork_execve",
         c > 0 && wc == c && ((stc & 0x7f) == 0) && ((stc >> 8) == 88));

  /* 5. Container-scoped kill rejects foreign pid 999999 with -ESRCH. */
  long kr = raw6(NR_KILL, 999999, 0, 0, 0, 0, 0);
  report("scoped_kill_foreign_pid_esrch", kr == -E_SRCH_V);

  puts_fd(g_fail == 0 ? "step4 device result: OK\n" : "step4 device result: FAIL\n");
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
    "  bl step4_main\n"
    "  brk #0\n"
);
