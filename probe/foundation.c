/*
 * Foundation probe: kernel facts the Ayana engine design depends on.
 *   A. openat2 RESOLVE_IN_ROOT: in-root path resolution by the kernel.
 *   B. extended attributes (user.*) on app files: metadata storage.
 *   C. seccomp trap data when filters stack: SIGSYS virtualization.
 *   D. trap delivery on a tiny thread stack, with and without sigaltstack.
 *   E. cost of one seccomp trap and of in-root resolution.
 * Usage: foundation DIR   (DIR: a writable scratch directory)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#define WRONG 250
#define NR_OPENAT2 437
#define IN_ROOT 0x10
struct how { uint64_t flags, mode, resolve; };

static char dir[1024], root[1200];

/* ---------------- raw syscalls (no libc, usable on any stack) ---------------- */
#if defined(__aarch64__)
static inline long raw3(long nr, long a, long b, long c) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
}
#elif defined(__x86_64__)
static inline long raw3(long nr, long a, long b, long c) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
  return r;
}
#else
#error unsupported
#endif

static long now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000L + t.tv_nsec;
}

static void guarded(const char *name, int (*f)(void)) {
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    alarm(20);
    int r = f();
    fflush(stdout);
    _exit(r & 0xff);
  }
  int st = 0;
  waitpid(p, &st, 0);
  if (WIFEXITED(st)) {
    int c = WEXITSTATUS(st);
    if (c == 0) printf("%-34s OK\n", name);
    else if (c == WRONG) printf("%-34s FAIL wrong result\n", name);
    else printf("%-34s FAIL errno=%d (%s)\n", name, c, strerror(c));
  } else if (WIFSIGNALED(st)) {
    printf("%-34s KILLED signal=%d (%s)\n", name, WTERMSIG(st), strsignal(WTERMSIG(st)));
  }
  fflush(stdout);
}

/* ---------------- seccomp helpers ---------------- */
static int trap_filter(long nr, unsigned data) {
  struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | (data & SECCOMP_RET_DATA)),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog p = {4, f};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return errno;
  return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) ? errno : 0;
}

static volatile int g_errno_seen = -1;
static volatile long g_traps;
static void on_sys(int s, siginfo_t *si, void *c) {
  (void)s;
  (void)c;
  g_errno_seen = si->si_errno;
  g_traps++;
}
static int install_sys(int onstack) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sys;
  sa.sa_flags = SA_SIGINFO | (onstack ? SA_ONSTACK : 0);
  return sigaction(SIGSYS, &sa, 0) ? errno : 0;
}

/* ---------------- A. openat2 in-root ---------------- */
static void mk(const char *rel, const char *content) {
  char p[1400];
  snprintf(p, sizeof p, "%s/%s", root, rel);
  FILE *f = fopen(p, "w");
  if (f) { fputs(content, f); fclose(f); }
}
static void ln(const char *target, const char *rel) {
  char p[1400];
  snprintf(p, sizeof p, "%s/%s", root, rel);
  unlink(p);
  if (symlink(target, p)) perror("symlink");
}
static void md(const char *rel) {
  char p[1400];
  snprintf(p, sizeof p, "%s/%s", root, rel);
  mkdir(p, 0755);
}
static void build_tree(void) {
  md("");
  md("usr");
  md("usr/bin");
  md("etc");
  md("etc/alternatives");
  mk("usr/bin/mawk", "mawk\n");
  ln("/usr/bin/mawk", "etc/alternatives/awk");
  ln("/etc/alternatives/awk", "usr/bin/awk");
  ln("mawk", "usr/bin/rel");
  ln("/usr", "lnusr");
}
static long open_in_root(int rfd, const char *path, uint64_t flags) {
  struct how h = {flags, 0, IN_ROOT};
  long fd = syscall(NR_OPENAT2, rfd, path, &h, sizeof h);
  return fd < 0 ? -errno : fd;
}
static int read_is(long fd, const char *want) {
  char b[64] = {0};
  if (read((int)fd, b, sizeof b - 1) < 0) return 0;
  return strcmp(b, want) == 0;
}
static int a_chain(void) {
  int r = open(root, O_PATH | O_DIRECTORY);
  if (r < 0) return errno;
  long fd = open_in_root(r, "usr/bin/awk", O_RDONLY);
  if (fd < 0) return (int)-fd;
  return read_is(fd, "mawk\n") ? 0 : WRONG;
}
static int a_abs(void) {
  int r = open(root, O_PATH | O_DIRECTORY);
  long fd = open_in_root(r, "/lnusr/bin/awk", O_RDONLY);
  if (fd < 0) return (int)-fd;
  return read_is(fd, "mawk\n") ? 0 : WRONG;
}
static int a_escape(void) {
  int r = open(root, O_PATH | O_DIRECTORY);
  long fd = open_in_root(r, "../../../../../../usr/bin/mawk", O_RDONLY);
  if (fd < 0) { printf("    escape attempt -> errno %ld\n", -fd); return WRONG; }
  return read_is(fd, "mawk\n") ? 0 : WRONG; /* ".." clamps at root: lands on our mawk */
}
static int a_nofollow(void) {
  int r = open(root, O_PATH | O_DIRECTORY);
  long fd = open_in_root(r, "etc/alternatives/awk", O_PATH | O_NOFOLLOW);
  if (fd < 0) return (int)-fd;
  struct stat st;
  if (fstatat((int)fd, "", &st, AT_EMPTY_PATH)) return errno;
  return S_ISLNK(st.st_mode) ? 0 : WRONG;
}
static int a_parent_ops(void) {
  int r = open(root, O_PATH | O_DIRECTORY);
  long d = open_in_root(r, "/lnusr/bin", O_PATH | O_DIRECTORY);
  if (d < 0) return (int)-d;
  int f = openat((int)d, "created", O_CREAT | O_WRONLY | O_TRUNC, 0644);
  if (f < 0) return errno;
  close(f);
  if (renameat((int)d, "created", (int)d, "renamed")) return errno;
  if (unlinkat((int)d, "renamed", 0)) return errno;
  if (mkdirat((int)d, "sub", 0755) || unlinkat((int)d, "sub", AT_REMOVEDIR)) return errno;
  return 0;
}

/* ---------------- B. xattr ---------------- */
static int x_on(const char *base, int dirmode) {
  char p[1400];
  snprintf(p, sizeof p, "%s/xattr-probe%s", base, dirmode ? "-dir" : "");
  if (dirmode) { rmdir(p); if (mkdir(p, 0755)) return errno; }
  else { int f = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644); if (f < 0) return errno; close(f); }
  const char v[] = "uid=1000 gid=1000 mode=4755";
  int r = 0;
  if (setxattr(p, "user.ayana.meta", v, sizeof v, 0)) r = errno;
  else {
    char b[64] = {0};
    ssize_t n = getxattr(p, "user.ayana.meta", b, sizeof b);
    if (n != (ssize_t)sizeof v || memcmp(b, v, sizeof v)) r = WRONG;
  }
  if (dirmode) rmdir(p); else unlink(p);
  return r;
}
static int x_file_cache(void) { return x_on(dir, 0); }
static int x_dir_cache(void) { return x_on(dir, 1); }
static int x_file_home(void) { const char *h = getenv("HOME"); return x_on(h ? h : dir, 0); }
static int x_symlink(void) {
  char p[1400];
  snprintf(p, sizeof p, "%s/xattr-link", dir);
  unlink(p);
  if (symlink("target", p)) return errno;
  int r = lsetxattr(p, "user.ayana.meta", "x", 1, 0) ? errno : 0;
  unlink(p);
  return r; /* EPERM expected: Linux refuses user.* on symlinks */
}
static int x_list(void) {
  char b[512];
  ssize_t n = listxattr(dir, b, sizeof b);
  if (n < 0) return errno;
  printf("    xattrs on scratch dir:");
  for (ssize_t i = 0; i < n; i += (ssize_t)strlen(b + i) + 1) printf(" %s", b + i);
  printf("\n");
  return 0;
}

/* ---------------- C. stacked trap data ---------------- */
static int c_two_filters(void) {
  if (install_sys(0) || trap_filter(__NR_getppid, 1) || trap_filter(__NR_getppid, 2)) return errno ? errno : WRONG;
  raw3(__NR_getppid, 0, 0, 0);
  printf("    filters data 1 (older) and 2 (newer) both trap: si_errno=%d\n", g_errno_seen);
  return 0;
}
static int c_platform_vs_own(void) {
  if (install_sys(0) || trap_filter(__NR_set_robust_list, 7)) return errno ? errno : WRONG;
  raw3(__NR_set_robust_list, 0, 0, 0);
  printf("    set_robust_list, own filter data 7 over platform filter: si_errno=%d\n", g_errno_seen);
  return 0;
}

/* ---------------- D. tiny stack ---------------- */
static volatile int g_done;
static char *g_alt;
static int g_use_alt;
static int tiny_thread(void *arg) {
  (void)arg;
  if (g_use_alt) {
    stack_t ss = {.ss_sp = g_alt, .ss_flags = 0, .ss_size = 65536};
    raw3(__NR_sigaltstack, (long)&ss, 0, 0);
  }
  for (int i = 0; i < 1000; i++) raw3(__NR_getppid, 0, 0, 0);
  g_done = 1;
  raw3(__NR_exit, 0, 0, 0);
  return 0;
}
static int d_run(int use_alt) {
  g_use_alt = use_alt;
  if (install_sys(1) || trap_filter(__NR_getppid, 3)) return errno ? errno : WRONG;
  long pg = sysconf(_SC_PAGESIZE);
  char *m = mmap(0, 4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  g_alt = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED || g_alt == MAP_FAILED) return errno;
  if (mprotect(m, 3 * pg, PROT_NONE)) return errno; /* guard below the stack */
  char *top = m + 3 * pg + 2048;                   /* 2 KB of usable stack, like a fresh goroutine */
  top = (char *)((uintptr_t)top & ~(uintptr_t)15);
  int fl = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
  if (clone(tiny_thread, top, fl, 0) < 0) return errno;
  for (int i = 0; i < 300 && !g_done; i++) usleep(10000);
  printf("    traps handled: %ld\n", g_traps);
  return g_done ? 0 : WRONG;
}
static int d_with_alt(void) { return d_run(1); }
static int d_without_alt(void) { return d_run(0); }

/* ---------------- E. costs ---------------- */
static int e_trap_cost(void) {
  enum { N = 100000 };
  long t0 = now_ns();
  for (int i = 0; i < N; i++) raw3(__NR_getppid, 0, 0, 0);
  long plain = (now_ns() - t0) / N;
  if (install_sys(0) || trap_filter(__NR_getppid, 4)) return errno ? errno : WRONG;
  t0 = now_ns();
  for (int i = 0; i < N; i++) raw3(__NR_getppid, 0, 0, 0);
  long trapped = (now_ns() - t0) / N;
  printf("    syscall plain: %ld ns, through trap + handler: %ld ns\n", plain, trapped);
  return 0;
}
static int e_resolve_cost(void) {
  enum { N = 20000 };
  int r = open(root, O_PATH | O_DIRECTORY);
  char real[1400];
  snprintf(real, sizeof real, "%s/usr/bin/mawk", root);
  long t0 = now_ns();
  for (int i = 0; i < N; i++) close(open(real, O_PATH));
  long a = (now_ns() - t0) / N;
  t0 = now_ns();
  for (int i = 0; i < N; i++) close((int)open_in_root(r, "usr/bin/awk", O_PATH));
  long b = (now_ns() - t0) / N;
  t0 = now_ns();
  for (int i = 0; i < N; i++) {
    long d = open_in_root(r, "usr/bin", O_PATH | O_DIRECTORY);
    struct stat st;
    fstatat((int)d, "mawk", &st, 0);
    close((int)d);
  }
  long c = (now_ns() - t0) / N;
  printf("    open real path: %ld ns, in-root via 2 symlinks: %ld ns, in-root parent + fstatat: %ld ns\n", a, b, c);
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) { fprintf(stderr, "usage: foundation DIR\n"); return 2; }
  snprintf(dir, sizeof dir, "%s", argv[1]);
  snprintf(root, sizeof root, "%s/found-root", dir);
  build_tree();

  printf("-- A. openat2 in-root resolution --\n");
  guarded("absolute symlink chain", a_chain);
  guarded("absolute path + dir symlink", a_abs);
  guarded("'..' cannot leave root", a_escape);
  guarded("O_PATH|O_NOFOLLOW sees symlink", a_nofollow);
  guarded("ops relative to in-root parent", a_parent_ops);

  printf("\n-- B. extended attributes --\n");
  guarded("user.* on file (cache dir)", x_file_cache);
  guarded("user.* on directory", x_dir_cache);
  guarded("user.* on file (files dir)", x_file_home);
  guarded("user.* on symlink (EPERM expected)", x_symlink);
  guarded("list attributes", x_list);

  printf("\n-- C. trap data when filters stack --\n");
  guarded("two own filters", c_two_filters);
  guarded("own filter over platform filter", c_platform_vs_own);

  printf("\n-- D. trap on a 2 KB thread stack --\n");
  guarded("with sigaltstack + SA_ONSTACK", d_with_alt);
  guarded("without sigaltstack (crash expected)", d_without_alt);

  printf("\n-- E. costs --\n");
  guarded("trap cost", e_trap_cost);
  guarded("in-root resolution cost", e_resolve_cost);
  return 0;
}
