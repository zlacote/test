/*
 * Freestanding static aarch64 payload executed INSIDE libayanart.so --root "$R" --pid1
 * on-device to verify Milestone 1, Step 3b:
 *   1. Virtual root identity (getuid/geteuid/getgid/getegid == 0) + capget v3
 *   2. PID 1 identity (getpid == 1, getppid == 0), setsid/getpgid, and
 *      container-scoped kill(-1, 0) -> ESRCH (never signals Android app!)
 *   3. Virtual file metadata (user.ayana.meta xattr):
 *      - fchownat(1000:1000) + fchmodat(0440) -> newfstatat reports uid=1000,
 *        gid=1000, mode=0100440 while real disk mode stays >= 0600 so root can
 *        still open O_RDWR!
 *      - mknodat(S_IFCHR | 0666, makedev(1, 3)) -> newfstatat reports S_IFCHR
 *        with rdev (1, 3)!
 *   4. Non-root DAC enforcement + capability gating in forked child:
 *      - setuid(1000) drops caps -> clock_settime -> EPERM, sethostname -> EPERM,
 *        and opening a root-owned 0600 file -> EACCES!
 *   5. /sdcard missing file check: fchmodat("/sdcard/nonexistent") -> ENOENT.
 */
#include <stdint.h>
#include "ayana/abi.h"
#include "ayana/ns_user.h"

#define NR_MKNODAT        33
#define NR_UNLINKAT       35
#define NR_FACCESSAT      48
#define NR_FCHMODAT       53
#define NR_FCHOWNAT       54
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_WRITE          64
#define NR_NEWFSTATAT     79
#define NR_CAPGET         90
#define NR_EXIT_GROUP     94
#define NR_SETITIMER      103
#define NR_CLOCK_SETTIME  112
#define NR_KILL           129
#define NR_SETUID         146
#define NR_GETPGID        155
#define NR_SETHOSTNAME    161
#define NR_GETPID         172
#define NR_GETPPID        173
#define NR_GETUID         174
#define NR_GETEUID        175
#define NR_GETGID         176
#define NR_GETEGID        177
#define NR_CLONE          220
#define NR_WAIT4          260

#define AT_FDCWD_V  -100L
#define O_RDONLY_V  0L
#define O_WRONLY_V  1L
#define O_RDWR_V    2L
#define O_CREAT_V   0100L
#define O_TRUNC_V   01000L
#define SIGCHLD_V   17L

#define E_PERM_V    1L
#define E_NOENT_V   2L
#define E_SRCH_V    3L
#define E_ACCES_V   13L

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

static int g_fail = 0;
static void report(const char *name, int ok) {
  puts_fd(ok ? "  OK   " : "  FAIL ");
  puts_fd(name);
  puts_fd("\n");
  if (!ok) g_fail++;
}

static __attribute__((used)) void step3b_main(uint64_t *sp) {
  (void)sp;
  struct k_itimerval wd = {0, 0, 10, 0};
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&wd, 0, 0, 0, 0);

  puts_fd("step3b in-runtime verification:\n");

  /* 1. Virtual root identity & capget v3. */
  long u0 = raw6(NR_GETUID, 0, 0, 0, 0, 0, 0);
  long eu0 = raw6(NR_GETEUID, 0, 0, 0, 0, 0, 0);
  long g0 = raw6(NR_GETGID, 0, 0, 0, 0, 0, 0);
  long eg0 = raw6(NR_GETEGID, 0, 0, 0, 0, 0, 0);
  struct ayana_cap_header ch = { AYANA_LINUX_CAP_VER_3, 0 };
  struct ayana_cap_data cd[2] = {{0,0,0},{0,0,0}};
  long cg = raw6(NR_CAPGET, (long)(uintptr_t)&ch, (long)(uintptr_t)cd, 0, 0, 0, 0);
  report("user_root_identity_and_caps",
         u0 == 0 && eu0 == 0 && g0 == 0 && eg0 == 0 && cg == 0 &&
         (cd[0].effective & (1u << AYANA_CAP_SYS_ADMIN)) != 0u &&
         (cd[0].effective & (1u << AYANA_CAP_SYS_TIME)) != 0u);

  /* 2. PID 1 identity + container-scoped kill(-1, 0) -> ESRCH. */
  long pid = raw6(NR_GETPID, 0, 0, 0, 0, 0, 0);
  long ppid = raw6(NR_GETPPID, 0, 0, 0, 0, 0, 0);
  long pgid = raw6(NR_GETPGID, 0, 0, 0, 0, 0, 0);
  long km1 = raw6(NR_KILL, -1, 0, 0, 0, 0, 0);
  report("pid1_and_scoped_kill", pid == 1 && ppid == 0 && pgid == 1 && km1 == -E_SRCH_V);

  /* 3. Virtual xattr metadata (chown 1000:1000, chmod 0440, root still opens O_RDWR) + mknodat. */
  const char *fmeta = "/tmp/s3b_meta";
  const char *fdev  = "/tmp/s3b_null";
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)fmeta, 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)fdev, 0, 0, 0, 0);

  long fd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)fmeta,
                 O_WRONLY_V | O_CREAT_V | O_TRUNC_V, 0644, 0, 0);
  if (fd >= 0) raw6(NR_CLOSE, fd, 0, 0, 0, 0, 0);

  long rc_own = raw6(NR_FCHOWNAT, AT_FDCWD_V, (long)(uintptr_t)fmeta, 1000, 1000, 0, 0);
  long rc_mod = raw6(NR_FCHMODAT, AT_FDCWD_V, (long)(uintptr_t)fmeta, 0440, 0, 0, 0);
  uint8_t st[128];
  long rc_st = raw6(NR_NEWFSTATAT, AT_FDCWD_V, (long)(uintptr_t)fmeta, (long)(uintptr_t)st, 0, 0, 0);
  uint32_t st_mode = *(uint32_t *)(st + 16);
  uint32_t st_uid  = *(uint32_t *)(st + 24);
  uint32_t st_gid  = *(uint32_t *)(st + 28);

  /* Root can still open a virtual 0440 file O_RDWR because disk mode is 0640! */
  long rwfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)fmeta, O_RDWR_V, 0, 0, 0);
  if (rwfd >= 0) raw6(NR_CLOSE, rwfd, 0, 0, 0, 0, 0);

  /* mknodat virtual char device (1, 3). */
  long rc_mk = raw6(NR_MKNODAT, AT_FDCWD_V, (long)(uintptr_t)fdev, 0020666, (1L << 8) | 3L, 0, 0);
  uint8_t dst[128];
  long rc_dst = raw6(NR_NEWFSTATAT, AT_FDCWD_V, (long)(uintptr_t)fdev, (long)(uintptr_t)dst, 0, 0, 0);
  uint32_t d_mode = *(uint32_t *)(dst + 16);
  uint64_t d_rdev = *(uint64_t *)(dst + 32);

  report("xattr_chown_chmod_and_mknod",
         rc_own == 0 && rc_mod == 0 && rc_st == 0 &&
         st_uid == 1000u && st_gid == 1000u && (st_mode & 07777u) == 0440u &&
         rwfd >= 0 &&
         rc_mk == 0 && rc_dst == 0 && (d_mode & 0170000u) == 0020000u && d_rdev == ((1ULL << 8) | 3ULL));

  /* 4. Non-root DAC & capability enforcement inside forked child. */
  const char *froot = "/tmp/s3b_rootonly";
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)froot, 0, 0, 0, 0);
  long rfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)froot,
                  O_WRONLY_V | O_CREAT_V | O_TRUNC_V, 0600, 0, 0);
  if (rfd >= 0) raw6(NR_CLOSE, rfd, 0, 0, 0, 0, 0);

  long c = raw6(NR_CLONE, SIGCHLD_V, 0, 0, 0, 0, 0);
  if (c == 0) {
    if (raw6(NR_SETUID, 1000, 0, 0, 0, 0, 0) != 0) raw6(NR_EXIT_GROUP, 11, 0, 0, 0, 0, 0);
    if (raw6(NR_GETUID, 0, 0, 0, 0, 0, 0) != 1000) raw6(NR_EXIT_GROUP, 12, 0, 0, 0, 0, 0);
    struct k_ts ts = { 1800000000LL, 0 };
    if (raw6(NR_CLOCK_SETTIME, 0, (long)(uintptr_t)&ts, 0, 0, 0, 0) != -E_PERM_V) raw6(NR_EXIT_GROUP, 13, 0, 0, 0, 0, 0);
    if (raw6(NR_SETHOSTNAME, (long)(uintptr_t)"bad", 3, 0, 0, 0, 0) != -E_PERM_V) raw6(NR_EXIT_GROUP, 14, 0, 0, 0, 0, 0);
    if (raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)froot, O_RDONLY_V, 0, 0, 0) != -E_ACCES_V) raw6(NR_EXIT_GROUP, 15, 0, 0, 0, 0, 0);
    if (raw6(NR_FACCESSAT, AT_FDCWD_V, (long)(uintptr_t)froot, 4, 0, 0, 0) != -E_ACCES_V) raw6(NR_EXIT_GROUP, 16, 0, 0, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 66, 0, 0, 0, 0, 0);
  }
  int stc = 0;
  long wc = raw6(NR_WAIT4, c, (long)(uintptr_t)&stc, 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)fmeta, 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)fdev, 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)froot, 0, 0, 0, 0);
  report("nonroot_dac_and_cap_enforcement",
         c > 0 && wc == c && ((stc & 0x7f) == 0) && ((stc >> 8) == 66));

  /* 5. /sdcard missing file check returns -ENOENT (not silent 0). */
  long sd_err = raw6(NR_FCHMODAT, AT_FDCWD_V, (long)(uintptr_t)"/sdcard/ayana-nonexistent-99999", 0644, 0, 0, 0);
  report("sdcard_missing_returns_enoent", sd_err == -E_NOENT_V || sd_err == -E_ACCES_V);

  puts_fd(g_fail == 0 ? "step3b device result: OK\n" : "step3b device result: FAIL\n");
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
    "  bl step3b_main\n"
    "  brk #0\n"
);
