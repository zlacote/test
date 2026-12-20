/*
 * Freestanding static aarch64 payload executed INSIDE libayanart.so --root "$R"
 * on-device to verify Milestone 1, Step 3a:
 *   1. UTS namespace: --hostname initial value, unshare(CLONE_NEWUTS),
 *      sethostname + setdomainname -> uname reflects both
 *   2. Time namespace + continuity across execve: clock_settime(+3600s),
 *      fork + execve("/proc/self/exe") -> child inherits hostname, domainname,
 *      and +3600s virtual realtime clock offset
 *   3. Mount namespace & path resolution: chdir("/etc") + getcwd() == "/etc",
 *      openat("/etc/os-release") via RESOLVE_IN_ROOT, unlinkat("/proc") -> EBUSY
 *   4. Dynamic bind mount (MS_BIND | MS_RDONLY): read ok, write -> EROFS, umount2 ok
 *   5. Hardlink fallback copy on Android app storage + symlinkat/readlinkat unmap
 */
#include <stdint.h>
#include "ayana/abi.h"
#include "ayana/ns_uts_time.h"

#define NR_GETCWD         17
#define NR_MKDIRAT        34
#define NR_UNLINKAT       35
#define NR_SYMLINKAT      36
#define NR_LINKAT         37
#define NR_UMOUNT2        39
#define NR_MOUNT          40
#define NR_CHDIR          49
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_READ           63
#define NR_WRITE          64
#define NR_READLINKAT     78
#define NR_EXIT_GROUP     94
#define NR_UNSHARE        97
#define NR_SETITIMER      103
#define NR_CLOCK_SETTIME  112
#define NR_CLOCK_GETTIME  113
#define NR_UNAME          160
#define NR_SETHOSTNAME    161
#define NR_SETDOMAINNAME  162
#define NR_CLONE          220
#define NR_EXECVE         221
#define NR_WAIT4          260

#define AT_FDCWD_V        -100L
#define AT_REMOVEDIR_V    0x200L
#define O_RDONLY_V        0L
#define O_WRONLY_V        1L
#define O_CREAT_V         0100L
#define O_TRUNC_V         01000L
#define SIGCHLD_V         17L
#define CLONE_NEWUTS_V    0x04000000L
#define MS_RDONLY_V       0x0001L
#define MS_BIND_V         0x1000L
#define E_BUSY_V          16L
#define E_ROFS_V          30L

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

static int64_t parse_i64(const char *s) {
  int64_t v = 0;
  while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
  return v;
}

static void fmt_i64(int64_t v, char *buf) {
  char tmp[32];
  int n = 0;
  if (v == 0) { buf[0] = '0'; buf[1] = '\0'; return; }
  while (v > 0 && n < 30) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
  int p = 0;
  while (n > 0) buf[p++] = tmp[--n];
  buf[p] = '\0';
}

static void run_child_check(int argc, char **argv) {
  if (argc != 3) raw6(NR_EXIT_GROUP, 90, 0, 0, 0, 0, 0);
  struct ayana_utsname u;
  if (raw6(NR_UNAME, (long)(uintptr_t)&u, 0, 0, 0, 0, 0) != 0) raw6(NR_EXIT_GROUP, 91, 0, 0, 0, 0, 0);
  if (!streq(u.nodename, "box-two") || !streq(u.domainname, "local.test")) {
    raw6(NR_EXIT_GROUP, 92, 0, 0, 0, 0, 0);
  }
  int64_t expected_sec = parse_i64(argv[2]);
  struct ayana_timespec ts = {0, 0};
  if (raw6(NR_CLOCK_GETTIME, 0, (long)(uintptr_t)&ts, 0, 0, 0, 0) != 0) {
    raw6(NR_EXIT_GROUP, 93, 0, 0, 0, 0, 0);
  }
  if (ts.tv_sec < expected_sec - 5 || ts.tv_sec > expected_sec + 15) {
    raw6(NR_EXIT_GROUP, 94, 0, 0, 0, 0, 0);
  }
  raw6(NR_EXIT_GROUP, 55, 0, 0, 0, 0, 0);
}

static __attribute__((used)) void step3a_main(uint64_t *sp) {
  int argc = (int)sp[0];
  char **argv = (char **)(sp + 1);

  struct k_itimerval wd = {0, 0, 10, 0};
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&wd, 0, 0, 0, 0);

  if (argc >= 2 && streq(argv[1], "--child-ns")) {
    run_child_check(argc, argv);
  }

  puts_fd("step3a in-runtime verification:\n");

  /* 1. UTS namespace: --hostname initial value + unshare + sethostname/setdomainname. */
  struct ayana_utsname u1, u2;
  long ur1 = raw6(NR_UNAME, (long)(uintptr_t)&u1, 0, 0, 0, 0, 0);
  long ush = raw6(NR_UNSHARE, CLONE_NEWUTS_V, 0, 0, 0, 0, 0);
  long sh = raw6(NR_SETHOSTNAME, (long)(uintptr_t)"box-two", 7, 0, 0, 0, 0);
  long sd = raw6(NR_SETDOMAINNAME, (long)(uintptr_t)"local.test", 10, 0, 0, 0, 0);
  long ur2 = raw6(NR_UNAME, (long)(uintptr_t)&u2, 0, 0, 0, 0, 0);
  report("uts_hostname_and_unshare",
         ur1 == 0 && streq(u1.nodename, "ayana-box") &&
         ush == 0 && sh == 0 && sd == 0 && ur2 == 0 &&
         streq(u2.nodename, "box-two") && streq(u2.domainname, "local.test"));

  /* 2. Time offset + UTS continuity across fork + execve("/proc/self/exe"). */
  struct ayana_timespec t0 = {0, 0}, t1 = {0, 0};
  long cg0 = raw6(NR_CLOCK_GETTIME, 0, (long)(uintptr_t)&t0, 0, 0, 0, 0);
  struct ayana_timespec want = { t0.tv_sec + 3600, t0.tv_nsec };
  long cs = raw6(NR_CLOCK_SETTIME, 0, (long)(uintptr_t)&want, 0, 0, 0, 0);
  long cg1 = raw6(NR_CLOCK_GETTIME, 0, (long)(uintptr_t)&t1, 0, 0, 0, 0);
  char exp_s[32];
  fmt_i64(want.tv_sec, exp_s);

  long cp = raw6(NR_CLONE, SIGCHLD_V, 0, 0, 0, 0, 0);
  if (cp == 0) {
    char *cargv[] = {"step3a-child", "--child-ns", exp_s, 0};
    char *cenvp[] = {0};
    raw6(NR_EXECVE, (long)(uintptr_t)"/proc/self/exe",
         (long)(uintptr_t)cargv, (long)(uintptr_t)cenvp, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 111, 0, 0, 0, 0, 0);
  }
  int st = 0;
  long wr = raw6(NR_WAIT4, cp, (long)(uintptr_t)&st, 0, 0, 0, 0);
  report("uts_and_time_survive_execve",
         cg0 == 0 && cs == 0 && cg1 == 0 &&
         t1.tv_sec >= want.tv_sec - 2 && t1.tv_sec <= want.tv_sec + 5 &&
         cp > 0 && wr == cp && ((st & 0x7f) == 0) && ((st >> 8) == 55));

  /* 3. Mount namespace: chdir("/etc"), getcwd == "/etc", openat("/etc/os-release"), unlinkat("/proc") -> EBUSY. */
  long cd1 = raw6(NR_CHDIR, (long)(uintptr_t)"/etc", 0, 0, 0, 0, 0);
  char cwdbuf[256];
  long cw = raw6(NR_GETCWD, (long)(uintptr_t)cwdbuf, (long)sizeof(cwdbuf), 0, 0, 0, 0);
  long osfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/etc/os-release", O_RDONLY_V, 0, 0, 0);
  char osbuf[256];
  long osn = 0;
  if (osfd >= 0) {
    osn = raw6(NR_READ, osfd, (long)(uintptr_t)osbuf, (long)(sizeof(osbuf) - 1), 0, 0, 0);
    if (osn > 0) osbuf[osn] = '\0';
    raw6(NR_CLOSE, osfd, 0, 0, 0, 0, 0);
  }
  long busy_r = raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/proc", AT_REMOVEDIR_V, 0, 0, 0);
  raw6(NR_CHDIR, (long)(uintptr_t)"/", 0, 0, 0, 0, 0);
  report("mount_root_cwd_and_tripwire",
         cd1 == 0 && cw > 1 && streq(cwdbuf, "/etc") &&
         osfd >= 0 && osn > 0 && has_substr(osbuf, "Debian") &&
         busy_r == -E_BUSY_V);

  /* 4. Dynamic read-only bind mount & umount2. */
  raw6(NR_MKDIRAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_src", 0755, 0, 0, 0);
  raw6(NR_MKDIRAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_mnt", 0755, 0, 0, 0);
  long wfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_src/hi",
                  O_WRONLY_V | O_CREAT_V | O_TRUNC_V, 0644, 0, 0);
  if (wfd >= 0) {
    raw6(NR_WRITE, wfd, (long)(uintptr_t)"bind-ok", 7, 0, 0, 0);
    raw6(NR_CLOSE, wfd, 0, 0, 0, 0, 0);
  }
  long mr = raw6(NR_MOUNT, (long)(uintptr_t)"/tmp/s3a_src", (long)(uintptr_t)"/tmp/s3a_mnt",
                 0, MS_BIND_V | MS_RDONLY_V, 0, 0);
  long rfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_mnt/hi", O_RDONLY_V, 0, 0, 0);
  char bbuf[16];
  long bn = 0;
  if (rfd >= 0) {
    bn = raw6(NR_READ, rfd, (long)(uintptr_t)bbuf, 7, 0, 0, 0);
    bbuf[(bn > 0) ? bn : 0] = '\0';
    raw6(NR_CLOSE, rfd, 0, 0, 0, 0, 0);
  }
  long ro_err = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_mnt/hi", O_WRONLY_V, 0, 0, 0);
  long umr = raw6(NR_UMOUNT2, (long)(uintptr_t)"/tmp/s3a_mnt", 0, 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_src/hi", 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_src", AT_REMOVEDIR_V, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_mnt", AT_REMOVEDIR_V, 0, 0, 0);
  report("mount_bind_ro_and_umount",
         mr == 0 && bn == 7 && streq(bbuf, "bind-ok") && ro_err == -E_ROFS_V && umr == 0);

  /* 5. Hardlink fallback copy + symlinkat/readlinkat unmap. */
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h1", 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h2", 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_sym", 0, 0, 0, 0);
  long hfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h1",
                  O_WRONLY_V | O_CREAT_V | O_TRUNC_V, 0644, 0, 0);
  if (hfd >= 0) {
    raw6(NR_WRITE, hfd, (long)(uintptr_t)"hl-copy", 7, 0, 0, 0);
    raw6(NR_CLOSE, hfd, 0, 0, 0, 0, 0);
  }
  long lr = raw6(NR_LINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h1",
                 AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h2", 0, 0);
  long h2fd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h2", O_RDONLY_V, 0, 0, 0);
  char hbuf[16];
  long hn = 0;
  if (h2fd >= 0) {
    hn = raw6(NR_READ, h2fd, (long)(uintptr_t)hbuf, 7, 0, 0, 0);
    hbuf[(hn > 0) ? hn : 0] = '\0';
    raw6(NR_CLOSE, h2fd, 0, 0, 0, 0, 0);
  }
  long symr = raw6(NR_SYMLINKAT, (long)(uintptr_t)"/usr/bin/mawk",
                   AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_sym", 0, 0, 0);
  char rlink[64];
  long rln = raw6(NR_READLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_sym",
                  (long)(uintptr_t)rlink, (long)(sizeof(rlink) - 1), 0, 0);
  if (rln > 0) rlink[rln] = '\0';
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h1", 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_h2", 0, 0, 0, 0);
  raw6(NR_UNLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/tmp/s3a_sym", 0, 0, 0, 0);
  report("hardlink_and_symlink_unmap",
         lr == 0 && hn == 7 && streq(hbuf, "hl-copy") &&
         symr == 0 && rln > 0 && streq(rlink, "/usr/bin/mawk"));

  puts_fd(g_fail == 0 ? "step3a device result: OK\n" : "step3a device result: FAIL\n");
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
    "  bl step3a_main\n"
    "  brk #0\n"
);
