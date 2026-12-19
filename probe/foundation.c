/*
 * Foundation probe: kernel facts the Ayana engine design depends on.
 *   A. openat2 RESOLVE_IN_ROOT: in-root path resolution by the kernel.
 *   B. extended attributes (user.*) on app files: metadata storage.
 *   C. seccomp trap data when filters stack: SIGSYS virtualization.
 *   D. trap delivery on a tiny thread stack, with and without sigaltstack.
 *   E. cost of one seccomp trap and of in-root resolution.
 *   F. kernel services a full Linux userland needs: pty, unix sockets,
 *      shared futex, inotify, subreaper, ptrace, O_TMPFILE, limits, space.
 *   G. death and observation: PI futex owner death, pidfd, ptrace exit
 *      event on SIGKILL, what a tracer sees of a trapped syscall,
 *      oom_score_adj.
 *   H. survival and address space: dirty page tracking (soft-dirty,
 *      userfaultfd, mprotect), memory pressure source, parent-death signal,
 *      default-death re-raise, vDSO, address space top, GPU device nodes,
 *      page hashing speed.
 *   I. second review: xattrs on FIFOs and sockets, atomic name exchange,
 *      freezing a grandchild's threads with ptrace (and what their sleeping
 *      calls return), cost of a permanent tracer, pidfd_getfd, ptrace
 *      scope.
 *   J. learned patching and the keeper: replacing a page of file-backed
 *      code by a patched anonymous copy; ptrace of a process that belongs
 *      to another Android process of the app (not a descendant).
 *   K. third review: replacing a code page while another thread runs it,
 *      a filter added to all threads at once (TSYNC), sleeping reads under
 *      a ptrace freeze, mode-0000 directories as mount tripwires, a free
 *      pocket below a fixed-address executable.
 *   L. fourth review: placeholder descriptors (O_PATH, socket whose peer
 *      learns the last close), resolution without symlinks, a process that
 *      declares itself non-dumpable, descriptor and credential passing,
 *      signalfd, a real subreaper for a container's pid 1, syscall user
 *      dispatch, the cost of an indirect call to a syscall gate.
 *   M. fifth review: ctime of a file written again through an already dirty
 *      shared page, flock between processes and its release on SIGKILL, a
 *      breakpoint written by ptrace into file-backed code, the round-trip
 *      latency between processes (a request to the keeper), binding ports
 *      22 and 53.
 *   N. GPU frames: whether the memory of an Android graphics buffer (the
 *      kind the display takes without a copy) can be given to the GPU
 *      kernel driver that Mesa's Adreno driver uses (/dev/kgsl-3d0), so
 *      frames rendered by Mesa could reach the screen without a copy.
 *   O. sixth round: which binds the platform refuses (protocol, address,
 *      port), reading memory that Android has swapped out (snapshot cost),
 *      what the page map tells about swapped pages, branch protection
 *      (BTI) on executable mappings.
 *   P. restore of a process on a new exec: its pointer-authentication
 *      keys (return addresses on a saved stack are signed with them), its
 *      vDSO at the old address, and paging another process's memory in
 *      and out (process_madvise) around a snapshot.
 *   Q. answers to P: pointer authentication switched off at exec (signed
 *      values then survive a new exec), bringing another process's swapped
 *      memory back by reading it, and running one syscall inside a stopped
 *      process with ptrace (how the keeper can ask a process to page its
 *      memory out).
 *   R. seventh round: which syscall another thread of a process is in, read
 *      without stopping it; reopening a pipe and a deleted file through
 *      /proc/self/fd/N; a socket's 64-bit cookie seen through a passed copy;
 *      descriptors kept alive inside a socket that nobody reads (a
 *      descriptor store); writing one word into another process's memory.
 *   S. eighth round: a socket's cookie after its peer was killed; binding
 *      and connecting a unix socket through /proc/self/fd/<dir>/<name>
 *      (paths over 108 bytes); whether an own seccomp filter needs the
 *      no-new-privileges flag; reading a running thread's address by
 *      putting it on the reader's CPU.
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
#include <sys/inotify.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <linux/futex.h>
#include <termios.h>
#include <elf.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/userfaultfd.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/signalfd.h>
#include <sys/file.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#ifdef __ANDROID__
#include <android/hardware_buffer.h>
#endif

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

/* ---------------- F. kernel services ---------------- */
static int f_pty(void) {
  int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
  if (m < 0) return errno;
  if (grantpt(m) || unlockpt(m)) return errno;
  char *n = ptsname(m);
  if (!n) return errno;
  pid_t p = fork();
  if (p == 0) {
    setsid();
    int s = open(n, O_RDWR); /* becomes the controlling terminal */
    if (s < 0) _exit(1);
    if (ioctl(s, TIOCSCTTY, 0)) _exit(2);
    if (write(s, "pty-ok\n", 7) != 7) _exit(3);
    _exit(0);
  }
  char b[32] = {0};
  usleep(100000);
  ssize_t k = read(m, b, sizeof b - 1);
  int st = 0;
  waitpid(p, &st, 0);
  printf("    pty %s, child status %d, read: %.*s", n, WEXITSTATUS(st), (int)(k > 0 ? k : 0), b);
  if (k <= 0 || !strstr(b, "pty-ok")) printf("\n");
  return (WEXITSTATUS(st) == 0 && k > 0) ? 0 : WRONG;
}
static int unix_pair(struct sockaddr_un *a, socklen_t len) {
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) return errno;
  if (bind(s, (struct sockaddr *)a, len) || listen(s, 1)) return errno;
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  if (connect(c, (struct sockaddr *)a, len)) return errno;
  int x = accept(s, 0, 0);
  if (x < 0) return errno;
  if (write(c, "hi", 2) != 2) return errno;
  char b[2];
  return read(x, b, 2) == 2 ? 0 : WRONG;
}
static int f_unix_path(void) {
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "%s/sock", dir);
  unlink(a.sun_path);
  printf("    socket path length %zu of %zu\n", strlen(a.sun_path), sizeof a.sun_path - 1);
  int r = unix_pair(&a, sizeof a);
  unlink(a.sun_path);
  return r;
}
static int f_unix_abstract(void) {
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  const char name[] = "ayana-probe-abstract";
  memcpy(a.sun_path + 1, name, sizeof name - 1);
  return unix_pair(&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + sizeof name - 1));
}
static int f_shared_futex(void) {
  int fd = (int)syscall(__NR_memfd_create, "ayana-futex", 0);
  if (fd < 0 || ftruncate(fd, 4096)) return errno;
  volatile int *w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (w == MAP_FAILED) return errno;
  *w = 0;
  pid_t p = fork();
  if (p == 0) {
    usleep(100000);
    *w = 1;
    syscall(__NR_futex, w, FUTEX_WAKE, 1, 0, 0, 0); /* shared, not FUTEX_PRIVATE */
    _exit(0);
  }
  struct timespec to = {3, 0};
  long t0 = now_ns();
  while (*w == 0) syscall(__NR_futex, w, FUTEX_WAIT, 0, &to, 0, 0);
  waitpid(p, 0, 0);
  printf("    woken across processes after %ld ms\n", (now_ns() - t0) / 1000000);
  return 0;
}
static int f_inotify(void) {
  int in = inotify_init1(IN_NONBLOCK);
  if (in < 0) return errno;
  if (inotify_add_watch(in, dir, IN_CREATE) < 0) return errno;
  char p[1400];
  snprintf(p, sizeof p, "%s/inotify-file", dir);
  close(open(p, O_CREAT | O_WRONLY, 0644));
  unlink(p);
  char b[4096];
  usleep(50000);
  return read(in, b, sizeof b) > 0 ? 0 : WRONG;
}
static int f_subreaper(void) { return prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) ? errno : 0; }
static int f_ptrace(void) {
  static volatile long secret = 0x5eed;
  pid_t p = fork();
  if (p == 0) {
    if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(10);
    raise(SIGSTOP);
    _exit(0);
  }
  int st = 0;
  waitpid(p, &st, 0);
  if (!WIFSTOPPED(st)) return WRONG;
  long v = 0;
  struct iovec l = {&v, sizeof v}, r = {(void *)&secret, sizeof v};
  long n = process_vm_readv(p, &l, 1, &r, 1, 0);
  printf("    traced child stopped; process_vm_readv %s (0x%lx)\n", n == sizeof v ? "ok" : strerror(errno), v);
  ptrace(PTRACE_CONT, p, 0, 0);
  waitpid(p, &st, 0);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : WRONG;
}
static int f_tmpfile(void) {
  int f = open(dir, O_TMPFILE | O_RDWR, 0600);
  if (f < 0) return errno;
  return write(f, "x", 1) == 1 ? 0 : errno;
}
static int f_xattr_sizes(void) {
  char p[1400];
  snprintf(p, sizeof p, "%s/xattr-size", dir);
  close(open(p, O_CREAT | O_WRONLY, 0644));
  static char v[16384];
  memset(v, 'a', sizeof v);
  int best = 0;
  for (int sz = 64; sz <= 16384; sz *= 2)
    if (!setxattr(p, "user.ayana.size", v, sz, 0)) best = sz;
  char b[64];
  enum { N = 20000 };
  long t0 = now_ns();
  for (int i = 0; i < N; i++) getxattr(p, "user.ayana.none", b, sizeof b);
  long miss = (now_ns() - t0) / N;
  setxattr(p, "user.ayana.small", "uid=0", 5, 0);
  t0 = now_ns();
  for (int i = 0; i < N; i++) getxattr(p, "user.ayana.small", b, sizeof b);
  long hit = (now_ns() - t0) / N;
  struct stat st;
  t0 = now_ns();
  for (int i = 0; i < N; i++) stat(p, &st);
  long sstat = (now_ns() - t0) / N;
  unlink(p);
  printf("    largest value stored: %d bytes; getxattr absent %ld ns, present %ld ns; stat %ld ns\n", best, miss, hit, sstat);
  return best ? 0 : WRONG;
}
static int f_limits(void) {
  struct rlimit r;
  getrlimit(RLIMIT_NOFILE, &r);
  printf("    open files: %ld / %ld", (long)r.rlim_cur, (long)r.rlim_max);
  getrlimit(RLIMIT_NPROC, &r);
  printf("; processes: %ld / %ld", (long)r.rlim_cur, (long)r.rlim_max);
  getrlimit(RLIMIT_STACK, &r);
  printf("; stack: %ld KB\n", (long)r.rlim_cur / 1024);
  struct statfs fs;
  if (statfs(dir, &fs)) return errno;
  printf("    statfs: free %lld MB, available %lld MB, total %lld MB\n",
         (long long)fs.f_bfree * fs.f_bsize >> 20, (long long)fs.f_bavail * fs.f_bsize >> 20,
         (long long)fs.f_blocks * fs.f_bsize >> 20);
  return 0;
}

/* ---------------- G. death and observation ---------------- */
static int g_pi_death(void) {
  volatile uint32_t *w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (w == MAP_FAILED) return errno;
  *w = 0;
  pid_t a = fork();
  if (a == 0) {
    if (syscall(__NR_futex, w, FUTEX_LOCK_PI, 0, 0, 0, 0)) _exit(9);
    pause();
  }
  usleep(100000);
  if (*w == 0) return WRONG;
  int pfd[2];
  if (pipe(pfd)) return errno;
  pid_t b = fork();
  if (b == 0) {
    long r = syscall(__NR_futex, w, FUTEX_LOCK_PI, 0, 0, 0, 0);
    uint32_t v = *w;
    char out[2] = {(char)(r == 0), (char)((v & FUTEX_OWNER_DIED) != 0)};
    if (write(pfd[1], out, 2) != 2) _exit(1);
    _exit(0);
  }
  usleep(100000);
  kill(a, SIGKILL);
  waitpid(a, 0, 0);
  char in[2] = {0, 0};
  struct pollfd pf = {pfd[0], POLLIN, 0};
  if (poll(&pf, 1, 3000) <= 0) { kill(b, SIGKILL); printf("    waiter still blocked after owner SIGKILL\n"); return WRONG; }
  if (read(pfd[0], in, 2) != 2) return WRONG;
  waitpid(b, 0, 0);
  printf("    owner SIGKILLed: waiter acquired=%d, owner-died bit=%d\n", in[0], in[1]);
  return (in[0] && in[1]) ? 0 : WRONG;
}
static int g_pidfd(void) {
  pid_t c = fork();
  if (c == 0) pause();
  int pfd = (int)syscall(434 /* pidfd_open */, c, 0);
  if (pfd < 0) { kill(c, SIGKILL); return errno; }
  kill(c, SIGKILL);
  struct pollfd pf = {pfd, POLLIN, 0};
  int r = poll(&pf, 1, 3000);
  waitpid(c, 0, 0);
  return r == 1 ? 0 : WRONG;
}
static int g_ptrace_exit(void) {
  pid_t d = fork();
  if (d == 0) { ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP); pause(); _exit(0); }
  int st;
  waitpid(d, &st, 0);
  if (ptrace(PTRACE_SETOPTIONS, d, 0, PTRACE_O_TRACEEXIT)) return errno;
  ptrace(PTRACE_CONT, d, 0, 0);
  usleep(50000);
  kill(d, SIGKILL);
  waitpid(d, &st, 0);
  int stopped = WIFSTOPPED(st) && (st >> 16) == PTRACE_EVENT_EXIT;
  printf("    after SIGKILL: %s\n", stopped ? "exit-event stop, memory still readable" : "gone without a stop");
  if (stopped) { ptrace(PTRACE_CONT, d, 0, 0); waitpid(d, &st, 0); }
  return 0;
}
static long tracee_nr(pid_t p) {
#if defined(__aarch64__)
  struct { unsigned long long regs[31], sp, pc, pstate; } r;
  struct iovec io = {&r, sizeof r};
  if (ptrace(PTRACE_GETREGSET, p, NT_PRSTATUS, &io)) return -1;
  return (long)r.regs[8];
#else
  struct { unsigned long r[27]; } r; /* user_regs_struct: orig_rax is index 15 */
  struct iovec io = {&r, sizeof r};
  if (ptrace(PTRACE_GETREGSET, p, NT_PRSTATUS, &io)) return -1;
  return (long)r.r[15];
#endif
}
static int g_tracer_view(void) {
  pid_t c = fork();
  if (c == 0) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    if (install_sys(0) || trap_filter(__NR_getppid, 5)) _exit(1);
    raise(SIGUSR1); /* marker: from here on the tracer records */
    raw3(__NR_getppid, 0, 0, 0);
    raw3(__NR_exit_group, 0, 0, 0);
  }
  int st;
  waitpid(c, &st, 0);
  ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACESYSGOOD);
  int rec = 0, n = 0, sig = 0;
  printf("    tracer sees:");
  for (int i = 0; i < 400 && n < 10; i++) {
    if (ptrace(PTRACE_SYSCALL, c, 0, sig)) break;
    sig = 0;
    if (waitpid(c, &st, 0) < 0 || WIFEXITED(st) || WIFSIGNALED(st)) break;
    if (!WIFSTOPPED(st)) continue;
    int s2 = WSTOPSIG(st);
    if (s2 == (SIGTRAP | 0x80)) {
      if (rec) { printf(" sys:%ld", tracee_nr(c)); n++; }
    } else {
      if (s2 == SIGUSR1) rec = 1;
      else if (rec) { printf(" signal:%d", s2); n++; }
      sig = (s2 == SIGUSR1) ? 0 : s2;
    }
  }
  printf("   (getppid=%d, SIGSYS=%d)\n", __NR_getppid, SIGSYS);
  kill(c, SIGKILL);
  waitpid(c, 0, 0);
  return 0;
}
static int g_oom_adj(void) {
  char b[16] = {0};
  int f = open("/proc/self/oom_score_adj", O_RDWR);
  if (f < 0) return errno;
  if (read(f, b, sizeof b - 1) < 0) return errno;
  int cur = atoi(b), want = cur + 100 > 1000 ? 1000 : cur + 100;
  char w[16];
  int n = snprintf(w, sizeof w, "%d", want);
  lseek(f, 0, SEEK_SET);
  int r = write(f, w, n) == n ? 0 : errno;
  printf("    oom_score_adj %d, raising to %d: %s\n", cur, want, r ? strerror(r) : "allowed");
  return r;
}

/* ---------------- H. survival and address space ---------------- */
static int h_softdirty(void) {
  int c = open("/proc/self/clear_refs", O_WRONLY);
  if (c < 0) return errno;
  char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  m[0] = 1;
  if (write(c, "4", 1) != 1) return errno;
  int pm = open("/proc/self/pagemap", O_RDONLY);
  if (pm < 0) return errno;
  uint64_t e0 = 0, e1 = 0;
  off_t off = (uintptr_t)m / 4096 * 8;
  if (pread(pm, &e0, 8, off) != 8) return errno;
  m[0] = 2;
  if (pread(pm, &e1, 8, off) != 8) return errno;
  int b0 = (int)(e0 >> 55 & 1), b1 = (int)(e1 >> 55 & 1);
  printf("    soft-dirty bit after clear: %d, after write: %d\n", b0, b1);
  return (b0 == 0 && b1 == 1) ? 0 : WRONG;
}
static int h_uffd(void) {
  int fd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK | 1 /* UFFD_USER_MODE_ONLY */);
  if (fd < 0) {
    int e = errno;
    fd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return e;
    printf("    user-mode-only flag refused (errno %d), plain works\n", e);
  }
  struct uffdio_api api = {.api = UFFD_API, .features = 0};
  if (ioctl(fd, UFFDIO_API, &api)) return errno;
  printf("    features 0x%llx, write-protect %s\n", (unsigned long long)api.features,
         (api.features & (1ULL << 0) /* PAGEFAULT_FLAG_WP */) ? "yes" : "no");
  char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  m[0] = 1;
  struct uffdio_register rg = {.range = {(uintptr_t)m, 4096}, .mode = UFFDIO_REGISTER_MODE_WP};
  if (ioctl(fd, UFFDIO_REGISTER, &rg)) { printf("    register write-protect: errno %d\n", errno); return 0; }
  struct uffdio_writeprotect wp = {.range = {(uintptr_t)m, 4096}, .mode = UFFDIO_WRITEPROTECT_MODE_WP};
  printf("    write-protect a page: %s\n", ioctl(fd, UFFDIO_WRITEPROTECT, &wp) ? strerror(errno) : "ok");
  return 0;
}
static char *g_mp;
static void on_segv(int s, siginfo_t *si, void *c) {
  (void)s; (void)c;
  mprotect((void *)((uintptr_t)si->si_addr & ~4095UL), 4096, PROT_READ | PROT_WRITE);
}
static int h_mprotect_cost(void) {
  enum { N = 2000 };
  struct sigaction sa = {0};
  sa.sa_sigaction = on_segv;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0);
  g_mp = mmap(0, N * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  for (int i = 0; i < N; i++) g_mp[i * 4096] = 1;
  mprotect(g_mp, N * 4096, PROT_READ);
  long t = now_ns();
  for (int i = 0; i < N; i++) g_mp[i * 4096] = 2;
  printf("    first write to a protected page: %ld ns\n", (now_ns() - t) / N);
  return 0;
}
static int h_pressure(void) {
  char b[256] = {0};
  int f = open("/proc/pressure/memory", O_RDONLY);
  if (f < 0) { printf("    /proc/pressure/memory: %s\n", strerror(errno)); }
  else { if (read(f, b, sizeof b - 1) > 0) printf("    %s", b); close(f); }
  f = open("/proc/meminfo", O_RDONLY);
  printf("    /proc/meminfo: %s\n", f < 0 ? strerror(errno) : "readable");
  return 0;
}
static int h_pdeathsig(void) {
  int pfd[2];
  if (pipe(pfd)) return errno;
  pid_t mid = fork();
  if (mid == 0) {
    pid_t c = fork();
    if (c == 0) {
      sigset_t ss;
      sigemptyset(&ss);
      sigaddset(&ss, SIGRTMIN + 3);
      sigprocmask(SIG_BLOCK, &ss, 0);
      prctl(PR_SET_PDEATHSIG, SIGRTMIN + 3);
      if (write(pfd[1], "r", 1) != 1) _exit(1);
      struct timespec to = {5, 0};
      int got = sigtimedwait(&ss, 0, &to);
      char r = got == SIGRTMIN + 3 ? 'y' : 'n';
      if (write(pfd[1], &r, 1) != 1) _exit(1);
      _exit(0);
    }
    char x;
    if (read(pfd[0], &x, 1) != 1) _exit(1);
    _exit(0); /* parent dies */
  }
  waitpid(mid, 0, 0);
  char r = 0;
  struct pollfd pf = {pfd[0], POLLIN, 0};
  if (poll(&pf, 1, 6000) <= 0 || read(pfd[0], &r, 1) != 1) return WRONG;
  printf("    catchable signal on parent death delivered: %c\n", r);
  return r == 'y' ? 0 : WRONG;
}
static void on_term(int s) {
  /* the runtime's cleanup would run here, then the default action */
  signal(s, SIG_DFL);
  sigset_t ss;
  sigemptyset(&ss);
  sigaddset(&ss, s);
  sigprocmask(SIG_UNBLOCK, &ss, 0);
  raise(s);
}
static int h_reraise(void) {
  pid_t c = fork();
  if (c == 0) { signal(SIGTERM, on_term); pause(); _exit(0); }
  usleep(50000);
  kill(c, SIGTERM);
  int st;
  waitpid(c, &st, 0);
  printf("    child status: %s %d\n", WIFSIGNALED(st) ? "killed by signal" : "exited", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
  return (WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM) ? 0 : WRONG;
}
static int h_space(void) {
  int sp;
  printf("    vDSO at %p; stack near %p; mmap near %p\n", (void *)getauxval(AT_SYSINFO_EHDR), (void *)&sp,
         mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  void *hi = (void *)0x7f00000000UL;
  void *r = mmap(hi, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  printf("    fixed map at %p: %s\n", hi, r == MAP_FAILED ? strerror(errno) : "ok");
  return 0;
}
/* Snapshot change detection without touching the program: hash every page
 * and compare with the previous snapshot. Measures the pause per MB. */
static int h_hash_speed(void) {
  enum { MB = 64 };
  size_t n = (size_t)MB << 20;
  uint64_t *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) return errno;
  for (size_t i = 0; i < n / 8; i++) m[i] = i * 0x9e3779b97f4a7c15ULL;
  uint64_t acc = 0;
  long t = now_ns();
  for (size_t pg = 0; pg < n / 4096; pg++) {
    const uint64_t *w = m + pg * 512;
    uint64_t h0 = pg, h1 = ~pg, h2 = 0, h3 = 0;
    for (int i = 0; i < 512; i += 4) {
      h0 = (h0 ^ w[i]) * 0xff51afd7ed558ccdULL;
      h1 = (h1 ^ w[i + 1]) * 0xc4ceb9fe1a85ec53ULL;
      h2 = (h2 ^ w[i + 2]) * 0xff51afd7ed558ccdULL;
      h3 = (h3 ^ w[i + 3]) * 0xc4ceb9fe1a85ec53ULL;
    }
    acc += h0 ^ h1 ^ h2 ^ h3;
  }
  long dt = now_ns() - t;
  printf("    page hashing: %ld MB/s (%ld ms per 100 MB) [%llx]\n", (long)(MB * 1000000000.0 / dt),
         (long)(dt / 1000000.0 * 100 / MB), (unsigned long long)(acc & 0xf));
  return 0;
}
static int h_gpu(void) {
  const char *n[] = {"/dev/kgsl-3d0", "/dev/mali0", "/dev/dri/renderD128", "/dev/dri/card0"};
  for (int i = 0; i < 4; i++) {
    int f = open(n[i], O_RDWR | O_CLOEXEC);
    printf("    %-20s %s\n", n[i], f < 0 ? strerror(errno) : "opened");
    if (f >= 0) close(f);
  }
  return 0;
}

/* ---------------- I. second review ---------------- */
static int i_xattr_special(void) {
  char f[1300], so[1300];
  snprintf(f, sizeof f, "%s/i-fifo", dir);
  snprintf(so, sizeof so, "%s/i-sock", dir);
  unlink(f);
  unlink(so);
  if (mkfifo(f, 0600)) return errno;
  int rf = setxattr(f, "user.ayana.t", "1", 1, 0) ? errno : 0;
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "%s", so);
  int rs = bind(s, (struct sockaddr *)&a, sizeof a) ? -errno : (setxattr(so, "user.ayana.t", "1", 1, 0) ? errno : 0);
  printf("    user.* on FIFO: %s; on socket file: %s\n", rf ? strerror(rf) : "ok",
         rs < 0 ? "bind failed" : rs ? strerror(rs) : "ok");
  return 0;
}
static int i_exchange(void) {
  /* Turn a regular file into a link to a store entry in one step: a
   * symlink is prepared at the store name pointing at itself, then the two
   * names are exchanged. */
  char a[1300], st[1300], buf[64] = {0};
  snprintf(a, sizeof a, "%s/i-file", dir);
  snprintf(st, sizeof st, "%s/i-store", dir);
  unlink(a);
  unlink(st);
  int fd = open(a, O_CREAT | O_WRONLY, 0600);
  if (fd < 0 || write(fd, "content", 7) != 7) return errno;
  close(fd);
  if (symlink(st, st)) return errno;
  if (syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, st, 2 /* RENAME_EXCHANGE */)) return errno;
  char l[1300] = {0};
  if (readlink(a, l, sizeof l - 1) < 0) return errno;
  fd = open(a, O_RDONLY);
  if (fd < 0) return errno;
  if (read(fd, buf, sizeof buf - 1) < 0) return errno;
  printf("    after exchange: name is a link to the store: %s, reads: %s\n", strcmp(l, st) ? "no" : "yes", buf);
  return (!strcmp(l, st) && !strcmp(buf, "content")) ? 0 : WRONG;
}

struct sleeper { int kind; long rc; int err; long ms; };
static int g_rep[2];
static void *sleeper_thread(void *arg) {
  struct sleeper r = {(int)(long)arg, 0, 0, 0};
  long t = now_ns();
  if (r.kind == 0) {
    int ep = epoll_create1(0);
    struct epoll_event ev;
    r.rc = epoll_wait(ep, &ev, 1, 1500);
  } else if (r.kind == 1) {
    struct timespec ts = {1, 200000000};
    r.rc = nanosleep(&ts, 0);
  } else if (r.kind == 2) {
    int p[2];
    if (pipe(p)) return 0;
    struct pollfd pf = {p[0], POLLIN, 0};
    r.rc = poll(&pf, 1, 1300);
  } else {
    int p[2];
    if (pipe(p)) return 0;
    struct timeval tv = {1, 400000};
    fd_set fs;
    FD_ZERO(&fs);
    FD_SET(p[0], &fs);
    r.rc = select(p[0] + 1, &fs, 0, 0, &tv);
  }
  r.err = r.rc < 0 ? errno : 0;
  r.ms = (now_ns() - t) / 1000000;
  if (write(g_rep[1], &r, sizeof r) != sizeof r) {}
  return 0;
}
static int i_freeze(void) {
  char b[16] = {0};
  int y = open("/proc/sys/kernel/yama/ptrace_scope", O_RDONLY);
  if (y >= 0) { if (read(y, b, sizeof b - 1) < 0) b[0] = 0; close(y); }
  printf("    yama ptrace_scope: %s\n", y < 0 ? strerror(errno) : b);
  if (pipe(g_rep)) return errno;
  int gp[2];
  if (pipe(gp)) return errno;
  pid_t c = fork();
  if (c == 0) {
    pid_t g = fork();
    if (g == 0) {
      pthread_t t[3];
      for (long k = 1; k < 4; k++) pthread_create(&t[k - 1], 0, sleeper_thread, (void *)k);
      sleeper_thread((void *)0);
      for (int k = 0; k < 3; k++) pthread_join(t[k], 0);
      _exit(0);
    }
    if (write(gp[1], &g, sizeof g) != sizeof g) _exit(1);
    waitpid(g, 0, 0);
    _exit(0);
  }
  pid_t g;
  if (read(gp[0], &g, sizeof g) != sizeof g) return WRONG;
  usleep(300000);
  char td[64];
  snprintf(td, sizeof td, "/proc/%d/task", g);
  DIR *d = opendir(td);
  if (!d) return errno;
  pid_t tids[16];
  int n = 0, seized = 0, stopped = 0;
  struct dirent *e;
  while ((e = readdir(d)) && n < 16) if (e->d_name[0] != '.') tids[n++] = atoi(e->d_name);
  closedir(d);
  long t0 = now_ns();
  for (int i = 0; i < n; i++) {
    if (ptrace(PTRACE_SEIZE, tids[i], 0, 0)) { printf("    seize thread %d of grandchild: %s\n", tids[i], strerror(errno)); continue; }
    seized++;
    ptrace(PTRACE_INTERRUPT, tids[i], 0, 0);
  }
  printf("    nr of each frozen thread (x8 or orig_rax):");
  for (int i = 0; i < n; i++) {
    int st;
    if (waitpid(tids[i], &st, __WALL) == tids[i] && WIFSTOPPED(st)) { stopped++; printf(" %ld", tracee_nr(tids[i])); }
  }
  printf("\n    threads %d, seized %d, stopped %d, freeze took %ld us\n", n, seized, stopped, (now_ns() - t0) / 1000);
  usleep(400000);
  for (int i = 0; i < n; i++) ptrace(PTRACE_DETACH, tids[i], 0, 0);
  const char *nm[] = {"epoll_wait 1500ms", "nanosleep 1200ms", "poll 1300ms", "select 1400ms"};
  for (int k = 0; k < 4; k++) {
    struct sleeper r;
    struct pollfd pf = {g_rep[0], POLLIN, 0};
    if (poll(&pf, 1, 4000) <= 0 || read(g_rep[0], &r, sizeof r) != sizeof r) break;
    printf("    %-18s returned %ld %s after %ld ms\n", nm[r.kind], r.rc, r.err ? strerror(r.err) : "", r.ms);
  }
  waitpid(c, 0, 0);
  return seized == n && n > 0 ? 0 : WRONG;
}
static void on_usr1(int s) { (void)s; }
static void traced_work(int out) {
  signal(SIGUSR1, on_usr1);
  long t = now_ns();
  for (int i = 0; i < 2000; i++) raise(SIGUSR1);
  long sig_ns = (now_ns() - t) / 2000;
  t = now_ns();
  for (int i = 0; i < 200; i++) {
    pid_t k = fork();
    if (k == 0) _exit(0);
    waitpid(k, 0, 0);
  }
  long fork_us = (now_ns() - t) / 200 / 1000;
  long r[2] = {sig_ns, fork_us};
  if (write(out, r, sizeof r) != sizeof r) {}
}
static int i_tracer_cost(void) {
  int p[2];
  if (pipe(p)) return errno;
  pid_t x = fork();
  if (x == 0) { traced_work(p[1]); _exit(0); }
  long base[2];
  if (read(p[0], base, sizeof base) != sizeof base) return WRONG;
  waitpid(x, 0, 0);
  x = fork();
  if (x == 0) { raise(SIGSTOP); traced_work(p[1]); _exit(0); }
  int st;
  waitpid(x, &st, WUNTRACED);
  if (ptrace(PTRACE_SEIZE, x, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXIT | PTRACE_O_EXITKILL)) return errno;
  kill(x, SIGCONT);
  for (;;) {
    pid_t w = waitpid(-1, &st, __WALL);
    if (w < 0) break;
    if (w == x && (WIFEXITED(st) || WIFSIGNALED(st))) break;
    if (!WIFSTOPPED(st)) continue;
    int sig = WSTOPSIG(st), ev = st >> 16;
    int inject = (ev == 0 && sig != SIGSTOP && sig != SIGTRAP) ? sig : 0;
    if (ev == PTRACE_EVENT_STOP) inject = 0;
    if (ev == 0 && sig == SIGCONT) inject = SIGCONT;
    ptrace(PTRACE_CONT, w, 0, inject);
  }
  long tr[2];
  struct pollfd pf = {p[0], POLLIN, 0};
  if (poll(&pf, 1, 3000) <= 0 || read(p[0], tr, sizeof tr) != sizeof tr) return WRONG;
  printf("    caught signal: %ld ns untraced, %ld ns under a tracer\n", base[0], tr[0]);
  printf("    fork+exit+wait: %ld us untraced, %ld us under a tracer\n", base[1], tr[1]);
  return 0;
}
static int i_getfd(void) {
  int p[2];
  if (pipe(p)) return errno;
  pid_t c = fork();
  if (c == 0) { pause(); _exit(0); }
  int pfd = (int)syscall(434, c, 0);
  int r = pfd < 0 ? errno : 0;
  int fd = pfd < 0 ? -1 : (int)syscall(438 /* pidfd_getfd */, pfd, p[0], 0);
  if (pfd >= 0 && fd < 0) r = errno;
  kill(c, SIGKILL);
  waitpid(c, 0, 0);
  printf("    pidfd_getfd of a child's descriptor: %s\n", r ? strerror(r) : "ok");
  return r;
}

/* ---------------- J. learned patching, keeper ---------------- */
static int j_patch_page(void) {
#if defined(__aarch64__)
  static const uint32_t ret1[] = {0x52800020, 0xd65f03c0}; /* mov w0,#1; ret */
  const uint32_t mov42 = 0x52800540;                        /* mov w0,#42 */
  const size_t n = sizeof ret1;
#else
  static const unsigned char ret1[] = {0xb8, 1, 0, 0, 0, 0xc3}; /* mov eax,1; ret */
  const size_t n = sizeof ret1;
#endif
  char path[1300];
  snprintf(path, sizeof path, "%s/j-code", dir);
  int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
  if (fd < 0) return errno;
  char page[4096];
  memset(page, 0, sizeof page);
  memcpy(page, ret1, n);
  if (write(fd, page, sizeof page) != (ssize_t)sizeof page) return errno;
  void *code = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
  if (code == MAP_FAILED) return errno;
  int before = ((int (*)(void))code)();
  /* Replace the page, at the same address, by a patched anonymous copy. */
  char copy[4096];
  memcpy(copy, code, sizeof copy);
#if defined(__aarch64__)
  memcpy(copy, &mov42, 4);
#else
  copy[1] = 42;
#endif
  void *anon = mmap(code, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (anon != code) return errno;
  memcpy(anon, copy, sizeof copy);
  __builtin___clear_cache((char *)anon, (char *)anon + 4096);
  if (mprotect(anon, 4096, PROT_READ | PROT_EXEC)) return errno;
  int after = ((int (*)(void))anon)();
  printf("    file-backed code returned %d; after replacing its page by a patched anonymous copy: %d\n", before, after);
  return before == 1 && after == 42 ? 0 : WRONG;
}
static int j_keeper(void) {
  const char *pf = getenv("AYANA_ENGINE_CHILD_PIDFILE");
  if (!pf) { printf("    no process of another Android process to test (host run)\n"); return 0; }
  char b[32] = {0};
  int f = open(pf, O_RDONLY);
  if (f < 0) return errno;
  if (read(f, b, sizeof b - 1) <= 0) return WRONG;
  pid_t t = atoi(b);
  char st[64], line[256];
  snprintf(st, sizeof st, "/proc/%d/status", t);
  FILE *sf = fopen(st, "r");
  int ppid = -1;
  while (sf && fgets(line, sizeof line, sf)) if (!strncmp(line, "PPid:", 5)) ppid = atoi(line + 5);
  if (sf) fclose(sf);
  printf("    target %d, its parent %d, this probe %d\n", t, ppid, getpid());
  if (ptrace(PTRACE_SEIZE, t, 0, 0)) { int e = errno; printf("    seize: %s\n", strerror(e)); return e; }
  ptrace(PTRACE_INTERRUPT, t, 0, 0);
  int s2;
  pid_t w = waitpid(t, &s2, __WALL);
  printf("    interrupt: %s; detach: %s\n", (w == t && WIFSTOPPED(s2)) ? "stopped" : "no stop",
         ptrace(PTRACE_DETACH, t, 0, 0) ? strerror(errno) : "ok");
  return w == t ? 0 : WRONG;
}

/* ---------------- K. third review ---------------- */
static void *g_kpage;
static volatile int g_kstop;
static volatile long g_kcalls, g_kseen42;
static void *k_runner(void *a) {
  (void)a;
  while (!g_kstop) {
    int v = ((int (*)(void))g_kpage)();
    g_kcalls++;
    if (v == 42) g_kseen42++;
  }
  return 0;
}
static int k_page_swap(void) {
  /* A page is prepared elsewhere, made executable there, and moved over the
   * live code page in one call while another thread keeps executing it. */
  pid_t c = fork();
  if (c == 0) {
#if defined(__aarch64__)
    const uint32_t r1[] = {0x52800020, 0xd65f03c0}, r42[] = {0x52800540, 0xd65f03c0};
#else
    const unsigned char r1[] = {0xb8, 1, 0, 0, 0, 0xc3}, r42[] = {0xb8, 42, 0, 0, 0, 0xc3};
#endif
    g_kpage = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(g_kpage, r1, sizeof r1);
    __builtin___clear_cache((char *)g_kpage, (char *)g_kpage + 4096);
    mprotect(g_kpage, 4096, PROT_READ | PROT_EXEC);
    pthread_t t;
    pthread_create(&t, 0, k_runner, 0);
    long fails = 0;
    for (int i = 0; i < 2000; i++) {
      void *n = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (i & 1) memcpy(n, r1, sizeof r1); else memcpy(n, r42, sizeof r42);
      __builtin___clear_cache((char *)n, (char *)n + 4096);
      mprotect(n, 4096, PROT_READ | PROT_EXEC);
      if (mremap(n, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, g_kpage) != g_kpage) fails++;
    }
    g_kstop = 1;
    pthread_join(t, 0);
    printf("    2000 swaps of a live code page: %ld failed; other thread made %ld calls, %ld saw the patch\n", fails,
           g_kcalls, g_kseen42);
    fflush(stdout);
    _exit(fails == 0 && g_kseen42 > 0 ? 0 : 3);
  }
  int st;
  waitpid(c, &st, 0);
  if (WIFSIGNALED(st)) printf("    the running thread crashed: signal %d\n", WTERMSIG(st));
  return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : WRONG;
}
static volatile long g_ktsync_other = -1;
static void *k_tsync_other(void *a) {
  (void)a;
  usleep(200000);
  g_ktsync_other = syscall(__NR_getppid) < 0 ? errno : 0;
  return 0;
}
static int k_tsync(void) {
  pid_t c = fork();
  if (c == 0) {
    pthread_t t;
    pthread_create(&t, 0, k_tsync_other, 0);
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 77),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {4, f};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    long r = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 1 /* TSYNC */, &p);
    pthread_join(t, 0);
    printf("    add filter to all threads: %s; the other thread's call then got errno %ld (77 = filtered)\n",
           r ? strerror(errno) : "ok", g_ktsync_other);
    fflush(stdout);
    _exit(r == 0 && g_ktsync_other == 77 ? 0 : 3);
  }
  int st;
  waitpid(c, &st, 0);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : WRONG;
}
struct kread { int kind; long rc; int err; long ms; };
static int g_krep[2], g_kfd[3][2];
static void *k_reader(void *a) {
  struct kread r = {(int)(long)a, 0, 0, 0};
  char b[8];
  long t = now_ns();
  r.rc = read(g_kfd[r.kind][0], b, sizeof b);
  r.err = r.rc < 0 ? errno : 0;
  r.ms = (now_ns() - t) / 1000000;
  if (write(g_krep[1], &r, sizeof r) != sizeof r) {}
  return 0;
}
static int k_freeze_reads(void) {
  if (pipe(g_krep) || pipe(g_kfd[0]) || socketpair(AF_UNIX, SOCK_STREAM, 0, g_kfd[1]) ||
      socketpair(AF_UNIX, SOCK_STREAM, 0, g_kfd[2]))
    return errno;
  struct timeval tv = {1, 500000};
  setsockopt(g_kfd[2][0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  pid_t g = fork();
  if (g == 0) {
    pthread_t t[3];
    for (long k = 0; k < 3; k++) pthread_create(&t[k], 0, k_reader, (void *)k);
    usleep(1200000);
    if (write(g_kfd[0][1], "x", 1) != 1 || write(g_kfd[1][1], "x", 1) != 1) {}
    for (int k = 0; k < 3; k++) pthread_join(t[k], 0);
    _exit(0);
  }
  usleep(300000);
  char td[64];
  snprintf(td, sizeof td, "/proc/%d/task", g);
  DIR *d = opendir(td);
  if (!d) return errno;
  pid_t tids[8];
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) && n < 8) if (e->d_name[0] != '.') tids[n++] = atoi(e->d_name);
  closedir(d);
  for (int i = 0; i < n; i++) if (!ptrace(PTRACE_SEIZE, tids[i], 0, 0)) ptrace(PTRACE_INTERRUPT, tids[i], 0, 0);
  for (int i = 0; i < n; i++) { int st; waitpid(tids[i], &st, __WALL); }
  usleep(400000);
  for (int i = 0; i < n; i++) ptrace(PTRACE_DETACH, tids[i], 0, 0);
  const char *nm[] = {"pipe read (data at 1200 ms)", "socket read (data at 1200 ms)", "socket read, 1500 ms timeout"};
  for (int k = 0; k < 3; k++) {
    struct kread r;
    struct pollfd pf = {g_krep[0], POLLIN, 0};
    if (poll(&pf, 1, 4000) <= 0 || read(g_krep[0], &r, sizeof r) != sizeof r) break;
    printf("    %-30s returned %ld %s after %ld ms\n", nm[r.kind], r.rc, r.err ? strerror(r.err) : "", r.ms);
  }
  waitpid(g, 0, 0);
  return 0;
}
static int k_tripwire(void) {
  char root[1300], p[1400];
  snprintf(root, sizeof root, "%s/k-root", dir);
  snprintf(p, sizeof p, "%s/proc", root);
  chmod(p, 0700);
  rmdir(p);
  snprintf(p, sizeof p, "%s/etc/mtab", root);
  unlink(p);
  snprintf(p, sizeof p, "%s/etc", root);
  rmdir(p);
  rmdir(root);
  if (mkdir(root, 0700)) return errno;
  snprintf(p, sizeof p, "%s/etc", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/etc/mtab", root);
  if (symlink("/proc/self/mounts", p)) return errno;
  snprintf(p, sizeof p, "%s/proc", root);
  if (mkdir(p, 0) || chmod(p, 0)) return errno;
  int rfd = open(root, O_PATH | O_DIRECTORY);
  struct how h = {O_RDONLY, 0, IN_ROOT};
  int a = (int)syscall(437 /* openat2 */, rfd, "/etc/mtab", &h, sizeof h);
  int ea = a < 0 ? errno : 0;
  int b = (int)syscall(437, rfd, "/proc/self/status", &h, sizeof h);
  int eb = b < 0 ? errno : 0;
  int efd = openat(rfd, "etc", O_PATH | O_DIRECTORY);
  /* A relative path that leaves its directory: the runtime first tries
   * RESOLVE_BENEATH, gets EXDEV and falls back to the absolute route. */
  struct how hb = {O_RDONLY, 0, 0x08 /* RESOLVE_BENEATH */};
  int c = (int)syscall(437, efd, "../proc/x", &hb, sizeof hb);
  int ec = c < 0 ? errno : 0;
  struct stat stb;
  int ls = fstatat(rfd, "proc", &stb, AT_SYMLINK_NOFOLLOW);
  printf("    through a symlink into it: %s; absolute path into it: %s; relative path leaving its directory: %s; "
         "stat of the directory itself: %s (mode %o)\n",
         ea ? strerror(ea) : "opened", eb ? strerror(eb) : "opened", ec ? strerror(ec) : "opened",
         ls ? strerror(errno) : "ok", ls ? 0 : (unsigned)(stb.st_mode & 07777));
  snprintf(p, sizeof p, "%s/proc", root);
  chmod(p, 0700);
  return ea == EACCES && eb == EACCES && ec == EXDEV ? 0 : WRONG;
}
static int k_low_pocket(void) {
  char b[32] = {0};
  int f = open("/proc/sys/vm/mmap_min_addr", O_RDONLY);
  if (f >= 0) { if (read(f, b, sizeof b - 1) < 0) b[0] = 0; close(f); }
  printf("    mmap_min_addr: %s", f < 0 ? "unreadable\n" : b);
  uintptr_t cand[] = {0x100000, 0x200000, 0x300000, 0x3f0000};
  for (unsigned i = 0; i < 4; i++) {
    void *r = mmap((void *)cand[i], 0x10000, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    printf("    64 KB fixed at %#lx: %s\n", (unsigned long)cand[i], r == (void *)cand[i] ? "ok" : strerror(errno));
    if (r != MAP_FAILED) munmap(r, 0x10000);
  }
  return 0;
}

/* ---------------- L. fourth review ---------------- */
static int l_opath(void) {
  int fd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return errno;
  char b[4];
  int r = read(fd, b, 1) < 0 ? errno : 0;
  int w = write(fd, b, 1) < 0 ? errno : 0;
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN};
  int e = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) ? errno : 0;
  struct pollfd pf = {fd, POLLIN, 0};
  poll(&pf, 1, 0);
  printf("    O_PATH placeholder: read %s, write %s, epoll_ctl %s, poll revents 0x%x\n", r ? strerror(r) : "ok",
         w ? strerror(w) : "ok", e ? strerror(e) : "ok", pf.revents);
  return r == EBADF && w == EBADF ? 0 : WRONG;
}
static int l_last_close(void) {
  /* The owner keeps one end of a socket pair; the other end is the
   * program's descriptor, copied by fork and dup. The owner must see EOF
   * exactly when the last copy is gone, also when a holder is SIGKILLed. */
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp)) return errno;
  pid_t c = fork();
  if (c == 0) {
    close(sp[0]);
    int d = dup(sp[1]);
    pid_t g = fork();
    if (g == 0) { pause(); _exit(0); }
    close(sp[1]);
    close(d);
    usleep(100000);
    kill(g, SIGKILL);
    waitpid(g, 0, 0);
    _exit(0);
  }
  close(sp[1]);
  char b;
  struct pollfd pf = {sp[0], POLLIN, 0};
  int before = 0;
  long t0 = now_ns();
  if (poll(&pf, 1, 50) == 0) before = 1; /* nothing yet: copies alive */
  int r = poll(&pf, 1, 3000);
  long n = r > 0 ? read(sp[0], &b, 1) : -1;
  printf("    owner end: quiet while copies lived: %s; EOF after the last holder was killed: %s (%ld ms)\n",
         before ? "yes" : "no", n == 0 ? "yes" : "no", (now_ns() - t0) / 1000000);
  waitpid(c, 0, 0);
  return before && n == 0 ? 0 : WRONG;
}
static int l_no_symlinks(void) {
  char p[1300], l[1300];
  snprintf(p, sizeof p, "%s/l-real", dir);
  snprintf(l, sizeof l, "%s/l-link", dir);
  mkdir(p, 0700);
  unlink(l);
  if (symlink("l-real", l)) return errno;
  int dfd = open(dir, O_PATH | O_DIRECTORY);
  struct how h = {O_PATH, 0, 0x04 /* RESOLVE_NO_SYMLINKS */};
  int a = (int)syscall(437, dfd, "l-real", &h, sizeof h);
  int ea = a < 0 ? errno : 0;
  int b = (int)syscall(437, dfd, "l-link", &h, sizeof h);
  int eb = b < 0 ? errno : 0;
  printf("    no-symlink resolution: plain path %s, through a symlink %s\n", ea ? strerror(ea) : "opened",
         eb ? strerror(eb) : "opened");
  return ea == 0 && eb == ELOOP ? 0 : WRONG;
}
static int l_dumpable(void) {
  int sp[2];
  if (pipe(sp)) return errno;
  pid_t c = fork();
  if (c == 0) {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (write(sp[1], "r", 1) != 1) _exit(1);
    pause();
    _exit(0);
  }
  char x;
  if (read(sp[0], &x, 1) != 1) return WRONG;
  int s = ptrace(PTRACE_SEIZE, c, 0, 0) ? errno : 0;
  if (!s) ptrace(PTRACE_DETACH, c, 0, 0);
  long v = 0;
  struct iovec lo = {&v, sizeof v}, re = {(void *)&g_kstop, sizeof v};
  int m = process_vm_readv(c, &lo, 1, &re, 1, 0) < 0 ? errno : 0;
  int pfd = (int)syscall(434, c, 0);
  int g = pfd < 0 ? errno : ((int)syscall(438, pfd, 0, 0) < 0 ? errno : 0);
  kill(c, SIGKILL);
  waitpid(c, 0, 0);
  printf("    child that set dumpable 0, seen by its parent: seize %s, read memory %s, take descriptor %s\n",
         s ? strerror(s) : "ok", m ? strerror(m) : "ok", g ? strerror(g) : "ok");
  return 0;
}
static int l_pass(void) {
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) return errno;
  int on = 1;
  setsockopt(sp[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof on);
  pid_t c = fork();
  if (c == 0) {
    int fd = open(dir, O_PATH | O_DIRECTORY);
    char cbuf[CMSG_SPACE(sizeof(int))] = {0};
    char d = 'x';
    struct iovec io = {&d, 1};
    struct msghdr mh = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof fd);
    _exit(sendmsg(sp[1], &mh, 0) == 1 ? 0 : 1);
  }
  char cbuf[256];
  char d;
  struct iovec io = {&d, 1};
  struct msghdr mh = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
  long n = recvmsg(sp[0], &mh, 0);
  int got = -1, cpid = -1, cuid = -1;
  for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
    if (cm->cmsg_type == SCM_RIGHTS) memcpy(&got, CMSG_DATA(cm), sizeof got);
    if (cm->cmsg_type == SCM_CREDENTIALS) {
      struct ucred u;
      memcpy(&u, CMSG_DATA(cm), sizeof u);
      cpid = u.pid;
      cuid = u.uid;
    }
  }
  waitpid(c, 0, 0);
  printf("    descriptor passed: %s; credentials attached: pid %d (sender %d), uid %d\n",
         n == 1 && got >= 0 ? "yes" : "no", cpid, c, cuid);
  return n == 1 && got >= 0 ? 0 : WRONG;
}
static int l_signalfd(void) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGUSR2);
  sigprocmask(SIG_BLOCK, &m, 0);
  int fd = signalfd(-1, &m, SFD_CLOEXEC);
  if (fd < 0) return errno;
  pid_t c = fork();
  if (c == 0) { kill(getppid(), SIGUSR2); _exit(0); }
  struct signalfd_siginfo si;
  struct pollfd pf = {fd, POLLIN, 0};
  long n = poll(&pf, 1, 2000) > 0 ? read(fd, &si, sizeof si) : -1;
  waitpid(c, 0, 0);
  printf("    signalfd read: %s, sender pid %u (child %d)\n", n == sizeof si ? "ok" : "failed",
         n == sizeof si ? si.ssi_pid : 0, c);
  close(fd);
  sigprocmask(SIG_UNBLOCK, &m, 0);
  return n == sizeof si ? 0 : WRONG;
}
static int l_subreaper_pid1(void) {
  int p[2];
  if (pipe(p)) return errno;
  pid_t s = fork();
  if (s == 0) {
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    pid_t c = fork();
    if (c == 0) {
      pid_t g = fork();
      if (g == 0) { usleep(200000); pid_t pp = getppid(); if (write(p[1], &pp, sizeof pp) != sizeof pp) {} _exit(0); }
      _exit(0); /* the middle process dies: g is orphaned */
    }
    waitpid(c, 0, 0);
    pid_t me = getpid();
    if (write(p[1], &me, sizeof me) != sizeof me) _exit(1);
    while (wait(0) > 0) {}
    _exit(0);
  }
  pid_t me = 0, pp = 0;
  if (read(p[0], &me, sizeof me) != sizeof me || read(p[0], &pp, sizeof pp) != sizeof pp) return WRONG;
  waitpid(s, 0, 0);
  printf("    orphan's new parent %d, the process acting as pid 1 %d\n", pp, me);
  return pp == me ? 0 : WRONG;
}
static int l_sud(void) {
  char sel = 0;
  long r = prctl(59 /* PR_SET_SYSCALL_USER_DISPATCH */, 1 /* ON */, 0, 0, &sel);
  int e = r ? errno : 0;
  if (!r) prctl(59, 0, 0, 0, 0);
  printf("    syscall user dispatch: %s\n", e ? strerror(e) : "available");
  return 0;
}
#if defined(__aarch64__)
void l_gate(void);
__asm__(".text\n.global l_gate\n.type l_gate, %function\nl_gate:\n\tsvc #0\n\tret\n");
static void *volatile g_target = (void *)l_gate;
static int l_stub_cost(void) {
  enum { N = 1000000 };
  long t = now_ns();
  for (int i = 0; i < N; i++) {
    register long x8 __asm__("x8") = __NR_getppid;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
  }
  long direct = now_ns() - t;
  t = now_ns();
  for (int i = 0; i < N; i++) {
    register long x8 __asm__("x8") = __NR_getppid;
    register long x0 __asm__("x0");
    /* What a patched site and its stub do: spill 3 registers below a
     * lowered stack pointer, load the target, call it, restore. */
    __asm__ volatile("sub sp, sp, #32\n\t"
                     "stp x16, x17, [sp]\n\t"
                     "str x30, [sp, #16]\n\t"
                     "ldr x16, %[tp]\n\t"
                     "blr x16\n\t"
                     "ldp x16, x17, [sp]\n\t"
                     "ldr x30, [sp, #16]\n\t"
                     "add sp, sp, #32\n\t"
                     : "=r"(x0)
                     : "r"(x8), [tp] "m"(g_target)
                     : "memory", "x16", "x17", "x30");
  }
  long stub = now_ns() - t;
  printf("    getppid: direct %ld ns, through a stub and an indirect gate %ld ns (+%ld ns)\n", direct / N, stub / N,
         (stub - direct) / N);
  return 0;
}
#else
static int l_stub_cost(void) { printf("    (arm64 only)\n"); return 0; }
#endif

/* ---------------- M. fifth review ---------------- */
static int m_ctime_dirty(void) {
  char path[1300];
  snprintf(path, sizeof path, "%s/m-shared", dir);
  int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
  if (fd < 0 || ftruncate(fd, 4096)) return errno;
  char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (m == MAP_FAILED) return errno;
  m[0] = 1;
  struct stat a, b, c;
  fstat(fd, &a);
  usleep(1100000);
  m[1] = 2; /* same page, already dirty */
  fstat(fd, &b);
  msync(m, 4096, MS_SYNC);
  usleep(1100000);
  m[2] = 3; /* page clean again after msync */
  fstat(fd, &c);
  printf("    shared mapping: second write to a dirty page changed ctime: %s; write after msync changed it: %s\n",
         a.st_ctim.tv_sec != b.st_ctim.tv_sec || a.st_ctim.tv_nsec != b.st_ctim.tv_nsec ? "yes" : "no",
         b.st_ctim.tv_sec != c.st_ctim.tv_sec || b.st_ctim.tv_nsec != c.st_ctim.tv_nsec ? "yes" : "no");
  munmap(m, 4096);
  close(fd);
  return 0;
}
static int m_flock(void) {
  char path[1300];
  snprintf(path, sizeof path, "%s/m-lock", dir);
  int p[2];
  if (pipe(p)) return errno;
  pid_t c = fork();
  if (c == 0) {
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (flock(fd, LOCK_EX)) _exit(1);
    if (write(p[1], "l", 1) != 1) _exit(1);
    pause();
    _exit(0);
  }
  char x;
  if (read(p[0], &x, 1) != 1) return WRONG;
  int fd = open(path, O_CREAT | O_RDWR, 0600);
  int busy = flock(fd, LOCK_EX | LOCK_NB) ? errno : 0;
  long t = now_ns();
  kill(c, SIGKILL);
  waitpid(c, 0, 0);
  int got = flock(fd, LOCK_EX | LOCK_NB) ? errno : 0;
  printf("    second process: %s while held; after the holder was killed: %s (%ld us)\n",
         busy ? strerror(busy) : "got it", got ? strerror(got) : "got it", (now_ns() - t) / 1000);
  return busy == EWOULDBLOCK && got == 0 ? 0 : WRONG;
}
static int m_poketext(void) {
#if defined(__aarch64__)
  static const uint32_t ret1[] = {0x52800020, 0xd65f03c0};
  const long patched = 0xd65f03c052800540L; /* mov w0,#42; ret */
#else
  static const unsigned char ret1[] = {0xb8, 1, 0, 0, 0, 0xc3};
  const long patched = 0xc30000002ab8L;
#endif
  char path[1300];
  snprintf(path, sizeof path, "%s/m-code", dir);
  int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
  char page[4096] = {0};
  memcpy(page, ret1, sizeof ret1);
  if (fd < 0 || write(fd, page, sizeof page) != (ssize_t)sizeof page) return errno;
  void *code = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
  if (code == MAP_FAILED) return errno;
  int p[2];
  if (pipe(p)) return errno;
  pid_t c = fork();
  if (c == 0) {
    raise(SIGSTOP);
    int v = ((int (*)(void))code)();
    if (write(p[1], &v, sizeof v) != sizeof v) _exit(1);
    _exit(0);
  }
  int st;
  waitpid(c, &st, WUNTRACED);
  int e = ptrace(PTRACE_SEIZE, c, 0, 0) ? errno : 0;
  if (!e) {
    ptrace(PTRACE_INTERRUPT, c, 0, 0);
    waitpid(c, &st, 0);
    e = ptrace(PTRACE_POKETEXT, c, code, (void *)patched) ? errno : 0;
    ptrace(PTRACE_DETACH, c, 0, 0);
  }
  kill(c, SIGCONT);
  int v = 0;
  struct pollfd pf = {p[0], POLLIN, 0};
  int ok = poll(&pf, 1, 3000) > 0 && read(p[0], &v, sizeof v) == sizeof v;
  waitpid(c, &st, 0);
  printf("    write into a child's file-backed code with ptrace: %s; the child then ran: %s\n",
         e ? strerror(e) : "ok", ok ? (v == 42 ? "the new code" : "the old code") : "nothing (crashed)");
  return e == 0 && ok && v == 42 ? 0 : WRONG;
}
static int m_ipc(void) {
  enum { N = 20000 };
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp)) return errno;
  volatile uint32_t *w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  w[0] = 0;
  pid_t c = fork();
  if (c == 0) {
    char b;
    for (int i = 0; i < N; i++) {
      if (read(sp[1], &b, 1) != 1 || write(sp[1], &b, 1) != 1) _exit(1);
    }
    for (uint32_t i = 0; i < N; i++) {
      while (w[0] != 2 * i + 1) syscall(__NR_futex, w, FUTEX_WAIT, 2 * i, 0, 0, 0);
      w[0] = 2 * i + 2;
      syscall(__NR_futex, w, FUTEX_WAKE, 1, 0, 0, 0);
    }
    _exit(0);
  }
  char b = 'x';
  long t = now_ns();
  for (int i = 0; i < N; i++) {
    if (write(sp[0], &b, 1) != 1 || read(sp[0], &b, 1) != 1) return WRONG;
  }
  long sock = (now_ns() - t) / N;
  t = now_ns();
  for (uint32_t i = 0; i < N; i++) {
    w[0] = 2 * i + 1;
    syscall(__NR_futex, w, FUTEX_WAKE, 1, 0, 0, 0);
    while (w[0] != 2 * i + 2) syscall(__NR_futex, w, FUTEX_WAIT, 2 * i + 1, 0, 0, 0);
  }
  long fut = (now_ns() - t) / N;
  waitpid(c, 0, 0);
  printf("    round trip to another process: socket %ld ns, shared memory with futex %ld ns\n", sock, fut);
  return 0;
}
static int m_low_ports(void) {
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(53)};
  inet_pton(AF_INET, "127.0.0.53", &a.sin_addr);
  int e53 = bind(u, (struct sockaddr *)&a, sizeof a) ? errno : 0;
  int t = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in b = {.sin_family = AF_INET, .sin_port = htons(22)};
  int e22 = bind(t, (struct sockaddr *)&b, sizeof b) ? errno : 0;
  char v[16] = {0};
  int f = open("/proc/sys/net/ipv4/ip_unprivileged_port_start", O_RDONLY);
  if (f >= 0) { if (read(f, v, sizeof v - 1) < 0) v[0] = 0; close(f); }
  printf("    bind udp 127.0.0.53:53 %s, tcp :22 %s; ip_unprivileged_port_start: %s\n", e53 ? strerror(e53) : "ok",
         e22 ? strerror(e22) : "ok", f < 0 ? "unreadable" : v);
  close(u);
  close(t);
  return 0;
}

/* ---------------- N. GPU frames ---------------- */
#ifdef __ANDROID__
/* From the kernel's msm_kgsl.h (stable UAPI of the Adreno driver). */
struct kgsl_gpuobj_import {
  uint64_t priv;
  uint64_t priv_len;
  uint64_t flags;
  unsigned int type;
  unsigned int id;
};
struct kgsl_gpuobj_import_dma_buf {
  int fd;
};
struct kgsl_gpuobj_free {
  uint64_t flags;
  uint64_t priv;
  unsigned int id;
  unsigned int type;
  unsigned int len;
};
#define KGSL_USER_MEM_TYPE_DMABUF 3
#define IOCTL_KGSL_GPUOBJ_IMPORT _IOWR(0x09, 0x48, struct kgsl_gpuobj_import)
#define IOCTL_KGSL_GPUOBJ_FREE _IOW(0x09, 0x46, struct kgsl_gpuobj_free)

static int n_ahb_kgsl(void) {
  AHardwareBuffer_Desc d = {.width = 1920, .height = 1080, .layers = 1,
                            .format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM,
                            .usage = AHARDWAREBUFFER_USAGE_GPU_COLOR_OUTPUT | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE |
                                     AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY};
  AHardwareBuffer *b = 0;
  int e = AHardwareBuffer_allocate(&d, &b);
  if (e) { printf("    allocate a 1920x1080 display buffer: error %d\n", e); return WRONG; }
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) return errno;
  e = AHardwareBuffer_sendHandleToUnixSocket(b, sp[0]);
  if (e) { printf("    send the buffer's handle: error %d\n", e); return WRONG; }
  /* Collect the descriptors of the handle; the bytes are not needed. */
  int fds[16], nfd = 0;
  for (int round = 0; round < 4 && nfd == 0; round++) {
    char data[4096];
    char cbuf[CMSG_SPACE(sizeof(int) * 16)];
    struct iovec io = {data, sizeof data};
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof cbuf;
    struct pollfd pf = {sp[1], POLLIN, 0};
    if (poll(&pf, 1, 1000) <= 0) break;
    if (recvmsg(sp[1], &m, MSG_DONTWAIT) <= 0) break;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
      if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
        int n = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for (int i = 0; i < n && nfd < 16; i++) fds[nfd++] = ((int *)CMSG_DATA(c))[i];
      }
  }
  printf("    display buffer allocated; its handle carries %d descriptor(s)\n", nfd);
  int kg = open("/dev/kgsl-3d0", O_RDWR | O_CLOEXEC);
  if (kg < 0) { printf("    /dev/kgsl-3d0: %s\n", strerror(errno)); return WRONG; }
  int imported = 0;
  for (int i = 0; i < nfd; i++) {
    char link[64], target[256];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fds[i]);
    ssize_t n = readlink(link, target, sizeof target - 1);
    target[n > 0 ? n : 0] = 0;
    struct kgsl_gpuobj_import_dma_buf db = {fds[i]};
    struct kgsl_gpuobj_import im = {.priv = (uint64_t)(uintptr_t)&db, .priv_len = sizeof db,
                                    .type = KGSL_USER_MEM_TYPE_DMABUF};
    int r = ioctl(kg, IOCTL_KGSL_GPUOBJ_IMPORT, &im) ? errno : 0;
    printf("    descriptor %d (%s): GPU driver import %s%s\n", i, target, r ? "refused: " : "ok",
           r ? strerror(r) : "");
    if (!r) {
      imported++;
      struct kgsl_gpuobj_free f = {.id = im.id};
      ioctl(kg, IOCTL_KGSL_GPUOBJ_FREE, &f);
    }
  }
  close(kg);
  AHardwareBuffer_release(b);
  printf("    frames rendered by Mesa can reach the display without a copy: %s\n", imported ? "yes" : "no");
  return 0;
}
#endif

/* ---------------- O. sixth round ---------------- */
static int o_bind_matrix(void) {
  const char *addrs[] = {"0.0.0.0", "127.0.0.1", "127.0.0.35"};
  int ports[] = {22, 53, 80, 5353};
  for (int t = 0; t < 2; t++) {
    printf("    %s:", t ? "tcp" : "udp");
    for (int a = 0; a < 3; a++)
      for (int q = 0; q < 4; q++) {
        int fd = socket(AF_INET, t ? SOCK_STREAM : SOCK_DGRAM, 0);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(ports[q])};
        inet_pton(AF_INET, addrs[a], &sa.sin_addr);
        int e = bind(fd, (struct sockaddr *)&sa, sizeof sa) ? errno : 0;
        printf(" %s:%d=%s", addrs[a], ports[q], e ? (e == EACCES ? "EACCES" : e == EADDRINUSE ? "INUSE" : strerror(e)) : "ok");
        close(fd);
      }
    printf("\n");
  }
  return 0;
}
#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif
static int o_swapped(void) {
  size_t len = 128UL << 20;
  uint64_t *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) return errno;
  uint64_t x = 88172645463325252ULL;
  for (size_t i = 0; i < len / 8; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; m[i] = x; }
  long t = now_ns();
  uint64_t h = 0;
  for (size_t i = 0; i < len / 8; i++) h = h * 31 + m[i];
  long resident = now_ns() - t;
  int e = madvise(m, len, MADV_PAGEOUT) ? errno : 0;
  usleep(300000);
  /* page map: bit 63 present, bit 62 swapped */
  int pm = open("/proc/self/pagemap", O_RDONLY);
  size_t pages = len / 4096, sw = 0, pr = 0, nonzero_entry = 0;
  for (size_t i = 0; pm >= 0 && i < pages; i += 64) {
    uint64_t ent;
    if (pread(pm, &ent, 8, (off_t)(((uintptr_t)m / 4096 + i) * 8)) != 8) break;
    if (ent >> 63 & 1) pr++;
    if (ent >> 62 & 1) { sw++; if (ent & ((1ULL << 55) - 1)) nonzero_entry++; }
  }
  if (pm >= 0) close(pm);
  t = now_ns();
  for (size_t i = 0; i < len / 8; i++) h = h * 31 + m[i];
  long swapped = now_ns() - t;
  printf("    page out: %s; sampled pages present %zu, swapped %zu (of %zu), swapped entries with a visible swap location %zu\n",
         e ? strerror(e) : "ok", pr, sw, pages / 64, nonzero_entry);
  printf("    reading 128 MB: resident %ld ms, after page-out %ld ms (%s)\n", resident / 1000000, swapped / 1000000,
         h ? "hashed" : "-");
  munmap(m, len);
  return 0;
}
#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif
static int o_bti(void) {
  unsigned long hw2 = getauxval(AT_HWCAP2);
  void *a = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int e1 = mprotect(a, 4096, PROT_READ | PROT_EXEC | PROT_BTI) ? errno : 0;
  char buf[128] = "";
  FILE *f = fopen("/proc/self/smaps", "r");
  char line[512];
  int in = 0;
  while (f && fgets(line, sizeof line, f)) {
    unsigned long lo = strtoul(line, 0, 16);
    if (strchr(line, '-') && line[0] != ' ' && strlen(line) > 20 && line[strlen(line) - 1] == '\n' && strstr(line, " ") && !strncmp(line + strcspn(line, " "), " ", 1))
      in = lo == (unsigned long)a;
    if (in && !strncmp(line, "VmFlags:", 8)) { snprintf(buf, sizeof buf, "%s", line + 8); buf[strcspn(buf, "\n")] = 0; break; }
  }
  if (f) fclose(f);
  printf("    CPU branch protection (BTI): %s; executable anonymous page with BTI: %s; its flags:%s\n",
         hw2 & (1UL << 17) ? "yes" : "no", e1 ? strerror(e1) : "ok", buf);
  munmap(a, 4096);
  return 0;
}

/* ---------------- P. restore on a new exec ---------------- */
#if defined(__aarch64__)
#ifndef NT_ARM_PACA_KEYS
#define NT_ARM_PACA_KEYS 0x407
#endif
struct pac_keys { uint64_t k[8]; }; /* apia, apib, apda, apdb: 128 bits each */
static uint64_t pac_sign(uint64_t ptr, uint64_t mod) {
  register uint64_t x17 __asm__("x17") = ptr;
  register uint64_t x16 __asm__("x16") = mod;
  __asm__ volatile("hint #8" : "+r"(x17) : "r"(x16)); /* PACIA1716 */
  return x17;
}
static uint64_t pac_auth(uint64_t ptr, uint64_t mod) {
  register uint64_t x17 __asm__("x17") = ptr;
  register uint64_t x16 __asm__("x16") = mod;
  __asm__ volatile("hint #12" : "+r"(x17) : "r"(x16)); /* AUTIA1716 */
  return x17;
}
#define PAC_PTR 0x0000007f12345678ULL
#define PAC_MOD 42
static int pac_mode(int argc, char **argv) {
  if (!strcmp(argv[1], "--pac-sign")) {
    uint64_t v = pac_sign(PAC_PTR, PAC_MOD);
    FILE *f = fopen(argv[2], "w");
    if (f) { fprintf(f, "%llx\n", (unsigned long long)v); fclose(f); }
    raise(SIGSTOP);
    return 0;
  }
  if (!strcmp(argv[1], "--pac-off-sign") || !strcmp(argv[1], "--pac-off-auth")) {
    long r = prctl(60 /* PR_PAC_SET_ENABLED_KEYS */, 15UL, 0UL, 0UL, 0UL);
    if (r) r = errno;
    if (!strcmp(argv[1], "--pac-off-sign")) {
      uint64_t v = pac_sign(PAC_PTR, PAC_MOD);
      FILE *f = fopen(argv[2], "w");
      if (f) { fprintf(f, "%llx %ld\n", (unsigned long long)v, r); fclose(f); }
      return 0;
    }
    uint64_t v = strtoull(argv[2], 0, 16);
    return pac_auth(v, PAC_MOD) == PAC_PTR ? 0 : 1;
  }
  if (!strcmp(argv[1], "--pac-enabled")) {
    return (int)prctl(61 /* PR_PAC_GET_ENABLED_KEYS */, 0, 0, 0, 0);
  }
  if (!strcmp(argv[1], "--pac-auth")) {
    uint64_t v = strtoull(argv[2], 0, 16);
    uint64_t r = pac_auth(v, PAC_MOD);
    return r == PAC_PTR ? 0 : 1;
  }
  return -1;
}
static int pac_child(const char *self, const char *mode, const char *arg) {
  pid_t c = fork();
  if (c == 0) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    execl(self, self, mode, arg, (char *)0);
    _exit(127);
  }
  int st;
  waitpid(c, &st, 0); /* stopped at exec */
  return c;
}
static int p_pac(void) {
  if (!(getauxval(AT_HWCAP) & (1UL << 30))) { printf("    pointer authentication: not on this CPU\n"); return 0; }
  char self[1024], file[1300];
  ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
  if (n <= 0) return errno;
  self[n] = 0;
  snprintf(file, sizeof file, "%s/p-signed", dir);
  /* A: a fresh exec signs a pointer, then stops; read its keys. */
  pid_t a = pac_child(self, "--pac-sign", file);
  ptrace(PTRACE_CONT, a, 0, 0);
  int st;
  waitpid(a, &st, 0); /* its own SIGSTOP */
  struct pac_keys ka;
  struct iovec io = {&ka, sizeof ka};
  int eg = ptrace(PTRACE_GETREGSET, a, NT_ARM_PACA_KEYS, &io) ? errno : 0;
  kill(a, SIGKILL);
  waitpid(a, &st, 0);
  char signed_hex[64] = "";
  FILE *f = fopen(file, "r");
  if (f) { if (!fgets(signed_hex, sizeof signed_hex, f)) signed_hex[0] = 0; fclose(f); }
  signed_hex[strcspn(signed_hex, "\n")] = 0;
  /* B1: another fresh exec authenticates it with its own new keys. */
  pid_t b1 = pac_child(self, "--pac-auth", signed_hex);
  ptrace(PTRACE_CONT, b1, 0, 0);
  waitpid(b1, &st, 0);
  const char *own = WIFEXITED(st) ? (WEXITSTATUS(st) == 0 ? "valid" : "invalid pointer") : "killed by a signal";
  /* B2: same, after its keys were set to A's. */
  int es = -1;
  const char *restored = "not tried";
  if (!eg) {
    pid_t b2 = pac_child(self, "--pac-auth", signed_hex);
    struct iovec io2 = {&ka, sizeof ka};
    es = ptrace(PTRACE_SETREGSET, b2, NT_ARM_PACA_KEYS, &io2) ? errno : 0;
    ptrace(PTRACE_CONT, b2, 0, 0);
    waitpid(b2, &st, 0);
    restored = WIFEXITED(st) ? (WEXITSTATUS(st) == 0 ? "valid" : "invalid pointer") : "killed by a signal";
  }
  printf("    signed in one exec (%s), authenticated in a new exec: %s\n", signed_hex, own);
  printf("    read keys with ptrace: %s; set them in the new exec: %s; then authenticated: %s\n",
         eg ? strerror(eg) : "ok", es < 0 ? "-" : es ? strerror(es) : "ok", restored);
  return 0;
}
static void *vdso_sym(char *base, const char *name) {
  Elf64_Ehdr *eh = (Elf64_Ehdr *)base;
  Elf64_Shdr *sh = (Elf64_Shdr *)(base + eh->e_shoff);
  Elf64_Phdr *ph = (Elf64_Phdr *)(base + eh->e_phoff);
  uint64_t load = 0;
  for (int i = 0; i < eh->e_phnum; i++)
    if (ph[i].p_type == PT_LOAD) { load = ph[i].p_vaddr; break; }
  for (int i = 0; i < eh->e_shnum; i++) {
    if (sh[i].sh_type != SHT_DYNSYM) continue;
    Elf64_Sym *sym = (Elf64_Sym *)(base + sh[i].sh_offset);
    char *str = base + sh[sh[i].sh_link].sh_offset;
    for (size_t k = 0; k < sh[i].sh_size / sizeof *sym; k++)
      if (sym[k].st_value && !strcmp(str + sym[k].st_name, name)) return base + (sym[k].st_value - load);
  }
  return 0;
}
static int p_vdso_move(void) {
  int p[2];
  if (pipe(p)) return errno;
  pid_t c = fork();
  if (c == 0) {
    char out[300];
    unsigned long vlo = 0, vhi = 0, dlo = 0, dhi = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    while (f && fgets(line, sizeof line, f)) {
      unsigned long a, b;
      if (sscanf(line, "%lx-%lx", &a, &b) != 2) continue;
      if (strstr(line, "[vvar]")) { if (!vlo) vlo = a; vhi = b; }
      if (strstr(line, "[vdso]")) { dlo = a; dhi = b; }
    }
    if (f) fclose(f);
    unsigned long lo = vlo && vlo < dlo ? vlo : dlo, hi = vhi > dhi ? vhi : dhi;
    char *res = mmap(0, hi - lo + (1UL << 20), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *dst = (char *)(((unsigned long)res + 0xfffff) & ~0xfffffUL);
    int ok = 1;
    if (vlo && mremap((void *)vlo, vhi - vlo, vhi - vlo, MREMAP_MAYMOVE | MREMAP_FIXED, dst + (vlo - lo)) == MAP_FAILED) ok = 0;
    char *nd = mremap((void *)dlo, dhi - dlo, dhi - dlo, MREMAP_MAYMOVE | MREMAP_FIXED, dst + (dlo - lo));
    if (nd == MAP_FAILED) ok = 0;
    long t = -1;
    if (ok) {
      int (*cg)(int, struct timespec *) = (int (*)(int, struct timespec *))vdso_sym(nd, "__kernel_clock_gettime");
      struct timespec ts = {0, 0};
      if (cg && cg(CLOCK_MONOTONIC, &ts) == 0) t = ts.tv_sec;
    }
    int k = snprintf(out, sizeof out, "    vDSO with its data page moved by mremap: %s; clock_gettime through the moved vDSO: %s\n",
                     ok ? "ok" : strerror(errno), t >= 0 ? "works" : "fails");
    if (write(p[1], out, k) != k) _exit(1);
    _exit(0);
  }
  close(p[1]);
  char buf[400];
  ssize_t n;
  int st;
  struct pollfd pf = {p[0], POLLIN, 0};
  n = poll(&pf, 1, 3000) > 0 ? read(p[0], buf, sizeof buf - 1) : 0;
  waitpid(c, &st, 0);
  if (n > 0) { buf[n] = 0; printf("%s", buf); }
  else printf("    vDSO move: the child %s\n", WIFSIGNALED(st) ? strsignal(WTERMSIG(st)) : "said nothing");
  return 0;
}
#endif
static int p_madvise_other(void) {
  size_t len = 64UL << 20;
  int p[2], q[2];
  if (pipe(p) || pipe(q)) return errno;
  pid_t c = fork();
  if (c == 0) {
    char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (size_t i = 0; i < len; i += 4096) m[i] = (char)(i >> 12) | 1;
    if (write(p[1], &m, sizeof m) != sizeof m) _exit(1);
    char x;
    if (read(q[0], &x, 1) != 1) _exit(1);
    _exit(0);
  }
  char *m;
  if (read(p[0], &m, sizeof m) != sizeof m) return WRONG;
  int pfd = (int)syscall(434, c, 0);
  struct iovec io = {m, len};
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/pagemap", c);
  long r1 = syscall(440, pfd, &io, 1, 21 /* MADV_PAGEOUT */, 0);
  int e1 = r1 < 0 ? errno : 0;
  usleep(200000);
  size_t sw = 0, pr = 0;
  int pm = open(path, O_RDONLY);
  for (size_t i = 0; pm >= 0 && i < len / 4096; i += 64) {
    uint64_t ent;
    if (pread(pm, &ent, 8, (off_t)(((uintptr_t)m / 4096 + i) * 8)) != 8) break;
    sw += ent >> 62 & 1;
    pr += ent >> 63 & 1;
  }
  long t = now_ns();
  long r2 = syscall(440, pfd, &io, 1, 3 /* MADV_WILLNEED */, 0);
  int e2 = r2 < 0 ? errno : 0;
  long tw = (now_ns() - t) / 1000;
  usleep(200000);
  size_t pr2 = 0, sw2 = 0;
  for (size_t i = 0; pm >= 0 && i < len / 4096; i += 64) {
    uint64_t ent;
    if (pread(pm, &ent, 8, (off_t)(((uintptr_t)m / 4096 + i) * 8)) != 8) break;
    pr2 += ent >> 63 & 1;
    sw2 += ent >> 62 & 1;
  }
  if (pm >= 0) close(pm);
  if (write(q[1], "x", 1) != 1) return WRONG;
  int st;
  waitpid(c, &st, 0);
  printf("    another process's memory, page out: %s (sampled: %zu swapped, %zu present); bring back in: %s in %ld us (sampled: %zu present, %zu still swapped)\n",
         e1 ? strerror(e1) : "ok", sw, pr, e2 ? strerror(e2) : "ok", tw, pr2, sw2);
  return 0;
}

/* ---------------- Q. answers to P ---------------- */
#if defined(__aarch64__)
static int run_self(const char *self, const char *a1, const char *a2) {
  pid_t c = fork();
  if (c == 0) { execl(self, self, a1, a2, (char *)0); _exit(127); }
  int st;
  waitpid(c, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}
static int q_pac_off(void) {
  if (!(getauxval(AT_HWCAP) & (1UL << 30))) { printf("    pointer authentication: not on this CPU\n"); return 0; }
  char self[1024], file[1300], line[128] = "";
  ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
  if (n <= 0) return errno;
  self[n] = 0;
  snprintf(file, sizeof file, "%s/q-signed", dir);
  int keys_after_exec = run_self(self, "--pac-enabled", "x");
  run_self(self, "--pac-off-sign", file);
  FILE *f = fopen(file, "r");
  if (f) { if (!fgets(line, sizeof line, f)) line[0] = 0; fclose(f); }
  unsigned long long v = 0;
  long r = -2;
  sscanf(line, "%llx %ld", &v, &r);
  char hex[32];
  snprintf(hex, sizeof hex, "%llx", v);
  int auth = run_self(self, "--pac-off-auth", hex);
  printf("    keys enabled after a plain exec: 0x%x; switching them off: %s; pointer signed with keys off: %s; checked in a new exec with keys off: %s\n",
         keys_after_exec, r == 0 ? "ok" : r == -2 ? "no answer" : strerror((int)r), v == PAC_PTR ? "unchanged" : "changed",
         auth == 0 ? "valid" : auth < 0 ? "killed by a signal" : "invalid");
  return 0;
}
__asm__(".text\n.global q_gadget\nq_gadget:\n svc #0\n brk #0\n");
extern char q_gadget[];
static int q_inject(void) {
  size_t len = 16UL << 20;
  int p[2];
  if (pipe(p)) return errno;
  pid_t c = fork();
  if (c == 0) {
    char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (size_t i = 0; i < len; i += 4096) m[i] = 1;
    if (write(p[1], &m, sizeof m) != sizeof m) _exit(1);
    for (volatile unsigned long k = 0;; k++) if (k % 100000000 == 0) usleep(1000);
  }
  char *m;
  if (read(p[0], &m, sizeof m) != sizeof m) return WRONG;
  int st;
  if (ptrace(PTRACE_SEIZE, c, 0, 0) || ptrace(PTRACE_INTERRUPT, c, 0, 0)) { kill(c, SIGKILL); waitpid(c, 0, 0); return errno; }
  waitpid(c, &st, 0);
  struct user_regs_struct { uint64_t regs[31]; uint64_t sp, pc, pstate; } saved, r;
  struct iovec io = {&saved, sizeof saved};
  ptrace(PTRACE_GETREGSET, c, 1 /* NT_PRSTATUS */, &io);
  r = saved;
  r.pc = (uint64_t)(uintptr_t)q_gadget;
  r.regs[8] = __NR_madvise;
  r.regs[0] = (uint64_t)(uintptr_t)m;
  r.regs[1] = len;
  r.regs[2] = 21; /* MADV_PAGEOUT */
  io.iov_base = &r;
  ptrace(PTRACE_SETREGSET, c, 1, &io);
  ptrace(PTRACE_SYSCALL, c, 0, 0);
  waitpid(c, &st, 0); /* entry */
  ptrace(PTRACE_SYSCALL, c, 0, 0);
  waitpid(c, &st, 0); /* exit */
  struct user_regs_struct after;
  io.iov_base = &after;
  ptrace(PTRACE_GETREGSET, c, 1, &io);
  long ret = (long)after.regs[0];
  io.iov_base = &saved;
  ptrace(PTRACE_SETREGSET, c, 1, &io);
  ptrace(PTRACE_DETACH, c, 0, 0);
  usleep(200000);
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/pagemap", c);
  int pm = open(path, O_RDONLY);
  size_t sw = 0, tot = 0;
  for (size_t i = 0; pm >= 0 && i < len / 4096; i += 16, tot++) {
    uint64_t ent;
    if (pread(pm, &ent, 8, (off_t)(((uintptr_t)m / 4096 + i) * 8)) != 8) break;
    sw += ent >> 62 & 1;
  }
  /* bring it back by reading it from here */
  char *buf = malloc(len);
  struct iovec lv = {buf, len}, rv = {m, len};
  long t = now_ns();
  ssize_t got = process_vm_readv(c, &lv, 1, &rv, 1, 0);
  long us = (now_ns() - t) / 1000;
  size_t pr = 0;
  for (size_t i = 0; pm >= 0 && i < len / 4096; i += 16) {
    uint64_t ent;
    if (pread(pm, &ent, 8, (off_t)(((uintptr_t)m / 4096 + i) * 8)) != 8) break;
    pr += ent >> 63 & 1;
  }
  if (pm >= 0) close(pm);
  free(buf);
  int alive = kill(c, 0) == 0 && waitpid(c, &st, WNOHANG) == 0;
  kill(c, SIGKILL);
  waitpid(c, &st, 0);
  printf("    madvise run inside a stopped process with ptrace: returned %ld; then swapped %zu of %zu sampled pages; the process ran on: %s\n",
         ret, sw, tot, alive ? "yes" : "no");
  printf("    reading its swapped memory from outside: %zd bytes in %ld us; present afterwards %zu of %zu sampled\n", got, us, pr, tot);
  return 0;
}
#endif

/* ---------------- R. seventh round ---------------- */
static volatile int r_spin_stop;
static void *r_spin(void *a) { (void)a; while (!r_spin_stop) {} return 0; }
static void *r_block(void *a) { char c; if (read(*(int *)a, &c, 1) < 0) {} return 0; }
static int r_task_syscall(void) {
  int p[2];
  if (pipe(p)) return errno;
  pthread_t t1, t2;
  pthread_create(&t1, 0, r_spin, 0);
  pthread_create(&t2, 0, r_block, &p[0]);
  usleep(100000);
  char dirp[64];
  snprintf(dirp, sizeof dirp, "/proc/self/task");
  DIR *d = opendir(dirp);
  struct dirent *e;
  int shown = 0;
  while (d && (e = readdir(d)) && shown < 4) {
    if (e->d_name[0] == '.' || atoi(e->d_name) == (int)syscall(SYS_gettid)) continue;
    char path[128], buf[256] = "";
    snprintf(path, sizeof path, "/proc/self/task/%s/syscall", e->d_name);
    int fd = open(path, O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
    if (fd >= 0) close(fd);
    if (n > 0) { buf[n] = 0; buf[strcspn(buf, "\n")] = 0; }
    /* print only the syscall number and the last field (user pc) */
    char *last = strrchr(buf, ' ');
    printf("    other thread %s: %s\n", e->d_name, n < 0 ? strerror(errno) : !strncmp(buf, "running", 7) ? "running" :
           (snprintf(path, sizeof path, "syscall %.*s, user pc %s", (int)strcspn(buf, " "), buf, last ? last + 1 : "?"), path));
    shown++;
  }
  if (d) closedir(d);
  r_spin_stop = 1;
  if (write(p[1], "x", 1) != 1) {}
  pthread_join(t1, 0);
  pthread_join(t2, 0);
  close(p[0]);
  close(p[1]);
  return 0;
}
static int r_fd_reopen(void) {
  int p[2];
  if (pipe(p)) return errno;
  if (write(p[1], "pipe-ok", 7) != 7) return WRONG;
  char path[64], buf[16] = "";
  snprintf(path, sizeof path, "/proc/self/fd/%d", p[0]);
  int fd = open(path, O_RDONLY);
  ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
  int e1 = fd < 0 ? errno : 0;
  if (fd >= 0) close(fd);
  if (n > 0) buf[n] = 0;
  char file[1300];
  snprintf(file, sizeof file, "%s/r-deleted", dir);
  int f = open(file, O_CREAT | O_TRUNC | O_RDWR, 0600);
  if (write(f, "gone-ok", 7) != 7) return WRONG;
  unlink(file);
  snprintf(path, sizeof path, "/proc/self/fd/%d", f);
  int g = open(path, O_RDONLY);
  char buf2[16] = "";
  ssize_t n2 = g >= 0 ? read(g, buf2, sizeof buf2 - 1) : -1;
  int e2 = g < 0 ? errno : 0;
  if (g >= 0) close(g);
  if (n2 > 0) buf2[n2] = 0;
  close(f);
  close(p[0]);
  close(p[1]);
  printf("    reopen a pipe through /proc/self/fd: %s; a deleted file: %s\n", e1 ? strerror(e1) : buf, e2 ? strerror(e2) : buf2);
  return 0;
}
#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif
static int r_cookie_store(void) {
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) return errno;
  uint64_t c0 = 0, c1 = 0, cd = 0;
  socklen_t l = sizeof c0;
  int e = getsockopt(sp[0], SOL_SOCKET, SO_COOKIE, &c0, &l) ? errno : 0;
  l = sizeof c1;
  getsockopt(sp[1], SOL_SOCKET, SO_COOKIE, &c1, &l);
  int d = dup(sp[0]);
  l = sizeof cd;
  getsockopt(d, SOL_SOCKET, SO_COOKIE, &cd, &l);
  printf("    socket cookie: %s; the two ends differ: %s; a copy of an end has the same: %s\n", e ? strerror(e) : "ok",
         c0 != c1 ? "yes" : "no", cd == c0 ? "yes" : "no");
  close(d);
  /* descriptor store: 1000 descriptors parked in a socket nobody reads,
   * 250 per message */
  int vault[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, vault)) return errno;
  int parked = 0, err = 0;
  for (int msg = 0; msg < 4 && !err; msg++) {
    int fds[250];
    for (int i = 0; i < 250; i++) {
      int a[2];
      if (socketpair(AF_UNIX, SOCK_STREAM, 0, a)) { err = errno; for (int k = 0; k < i; k++) close(fds[k]); break; }
      close(a[0]);
      fds[i] = a[1];
    }
    if (err) break;
    char cb[CMSG_SPACE(sizeof fds)];
    struct msghdr m = {0};
    struct iovec io = {&msg, sizeof msg};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = cb;
    m.msg_controllen = sizeof cb;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof fds);
    memcpy(CMSG_DATA(c), fds, sizeof fds);
    if (sendmsg(vault[0], &m, MSG_DONTWAIT) < 0) err = errno;
    else parked += 250;
    for (int i = 0; i < 250; i++) close(fds[i]);
  }
  int got = 0;
  for (;;) {
    int idx;
    char cb[CMSG_SPACE(sizeof(int) * 250)];
    struct msghdr m = {0};
    struct iovec io = {&idx, sizeof idx};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = cb;
    m.msg_controllen = sizeof cb;
    if (recvmsg(vault[1], &m, MSG_DONTWAIT) < 0) break;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (c && c->cmsg_type == SCM_RIGHTS) {
      int n = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
      for (int i = 0; i < n; i++) { int fd; memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof fd); close(fd); got++; }
    }
  }
  close(vault[0]);
  close(vault[1]);
  printf("    descriptor store: parked %d (stopped by: %s), taken back %d\n", parked, err ? strerror(err) : "nothing", got);
  close(sp[0]);
  close(sp[1]);
  return 0;
}
static int r_poke_word(void) {
  volatile uint64_t *w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  *w = 1;
  int p[2];
  if (pipe(p)) return errno;
  pid_t c = fork();
  if (c == 0) {
    long t = now_ns();
    while (*w == 1 && now_ns() - t < 2000000000L) {}
    char r = *w == 2 ? 'y' : 'n';
    if (write(p[1], &r, 1) != 1) _exit(1);
    _exit(0);
  }
  usleep(50000);
  uint64_t two = 2;
  struct iovec lv = {&two, sizeof two}, rv = {(void *)w, sizeof two};
  ssize_t n = process_vm_writev(c, &lv, 1, &rv, 1, 0);
  int e = n < 0 ? errno : 0;
  char r = '?';
  struct pollfd pf = {p[0], POLLIN, 0};
  if (poll(&pf, 1, 3000) > 0 && read(p[0], &r, 1) != 1) r = '?';
  waitpid(c, 0, 0);
  printf("    one word written into another process's memory: %s; it saw the change: %s\n", e ? strerror(e) : "ok",
         r == 'y' ? "yes" : "no");
  return 0;
}

/* ---------------- S. eighth round ---------------- */
static int s_cookie_dead_peer(void) {
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) return errno;
  uint64_t before = 0, after = 0;
  socklen_t l = sizeof before;
  getsockopt(sp[0], SOL_SOCKET, SO_COOKIE, &before, &l);
  pid_t c = fork();
  if (c == 0) { close(sp[0]); pause(); _exit(0); }
  close(sp[1]);
  kill(c, SIGKILL);
  waitpid(c, 0, 0);
  struct pollfd pf = {sp[0], POLLIN, 0};
  poll(&pf, 1, 1000);
  l = sizeof after;
  int e = getsockopt(sp[0], SOL_SOCKET, SO_COOKIE, &after, &l) ? errno : 0;
  printf("    after the peer's owner was killed: poll shows %s; cookie %s\n", pf.revents & POLLHUP ? "hang-up" : "no hang-up",
         e ? strerror(e) : after == before ? "unchanged" : "changed");
  close(sp[0]);
  return 0;
}
static int s_unix_via_dirfd(void) {
  char d[1300];
  snprintf(d, sizeof d, "%s/s-sockdir", dir);
  mkdir(d, 0700);
  int dfd = open(d, O_PATH | O_DIRECTORY);
  if (dfd < 0) return errno;
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/sock", dfd);
  char unlinkp[1400];
  snprintf(unlinkp, sizeof unlinkp, "%s/sock", d);
  unlink(unlinkp);
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  int eb = bind(srv, (struct sockaddr *)&a, sizeof a) ? errno : 0;
  if (!eb) listen(srv, 1);
  int cl = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un b = {.sun_family = AF_UNIX};
  snprintf(b.sun_path, sizeof b.sun_path, "%s", unlinkp);
  int ec = strlen(unlinkp) < sizeof b.sun_path ? (connect(cl, (struct sockaddr *)&b, sizeof b) ? errno : 0) : ENAMETOOLONG;
  struct sockaddr_un g;
  socklen_t gl = sizeof g;
  memset(&g, 0, sizeof g);
  getsockname(srv, (struct sockaddr *)&g, &gl);
  struct stat st;
  int isock = stat(unlinkp, &st) == 0 && S_ISSOCK(st.st_mode);
  printf("    bind through /proc/self/fd/<dir>/sock: %s; socket file created in the directory: %s; connect by its real path: %s; the socket reports its name as \"%s\"\n",
         eb ? strerror(eb) : "ok", isock ? "yes" : "no", ec ? strerror(ec) : "ok", g.sun_path);
  close(cl);
  close(srv);
  close(dfd);
  unlink(unlinkp);
  return 0;
}
static int s_nnp(void) {
  pid_t c = fork();
  if (c == 0) {
    int before = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
    struct sock_fprog p = {1, f};
    int e1 = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) ? errno : 0;
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int e2 = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) ? errno : 0;
    int after = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    printf("    no-new-privileges at start: %d; own filter without it: %s; with it: %s; flag afterwards: %d\n", before,
           e1 ? strerror(e1) : "ok", e2 ? strerror(e2) : "ok", after);
    _exit(0);
  }
  waitpid(c, 0, 0);
  return 0;
}
static volatile int s_spin_stop;
static volatile pid_t s_spin_tid;
static void *s_spin(void *a) {
  (void)a;
  s_spin_tid = (pid_t)syscall(SYS_gettid);
  while (!s_spin_stop) {}
  return 0;
}
static int s_cosched(void) {
  pthread_t t;
  pthread_create(&t, 0, s_spin, 0);
  while (!s_spin_tid) usleep(1000);
  usleep(50000);
  char path[96], buf[256];
  snprintf(path, sizeof path, "/proc/self/task/%d/syscall", s_spin_tid);
  int fd = open(path, O_RDONLY);
  ssize_t n = fd >= 0 ? pread(fd, buf, sizeof buf - 1, 0) : -1;
  buf[n > 0 ? n : 0] = 0;
  int before_running = !strncmp(buf, "running", 7);
  /* put the spinning thread and this thread on this thread's CPU */
  int cpu = sched_getcpu();
  cpu_set_t one, old_me, old_it;
  CPU_ZERO(&one);
  CPU_SET(cpu, &one);
  sched_getaffinity(0, sizeof old_me, &old_me);
  sched_getaffinity(s_spin_tid, sizeof old_it, &old_it);
  int e1 = sched_setaffinity(0, sizeof one, &one) ? errno : 0;
  int e2 = sched_setaffinity(s_spin_tid, sizeof one, &one) ? errno : 0;
  sched_yield();
  int seen = 0, tries = 0;
  for (; tries < 100 && !seen; tries++) {
    n = pread(fd, buf, sizeof buf - 1, 0);
    buf[n > 0 ? n : 0] = 0;
    if (n > 0 && strncmp(buf, "running", 7)) seen = 1;
  }
  sched_setaffinity(s_spin_tid, sizeof old_it, &old_it);
  sched_setaffinity(0, sizeof old_me, &old_me);
  s_spin_stop = 1;
  pthread_join(t, 0);
  if (fd >= 0) close(fd);
  buf[strcspn(buf, "\n")] = 0;
  char *last = strrchr(buf, ' ');
  printf("    spinning thread: %s alone; sharing this CPU (pinning: %s, %s): address %s after %d read(s)\n",
         before_running ? "running" : "not running", e1 ? strerror(e1) : "ok", e2 ? strerror(e2) : "ok",
         seen ? (last ? last + 1 : buf) : "never seen", tries);
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
#if defined(__aarch64__)
  if (argc >= 3 && !strncmp(argv[1], "--pac-", 6)) return pac_mode(argc, argv);
#endif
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

  printf("\n-- F. kernel services --\n");
  guarded("pty + controlling terminal", f_pty);
  guarded("unix socket, path", f_unix_path);
  guarded("unix socket, abstract name", f_unix_abstract);
  guarded("shared futex across fork", f_shared_futex);
  guarded("inotify", f_inotify);
  guarded("child subreaper", f_subreaper);
  guarded("ptrace own child", f_ptrace);
  guarded("O_TMPFILE", f_tmpfile);
  guarded("xattr sizes and cost", f_xattr_sizes);
  guarded("limits and free space", f_limits);

  printf("\n-- G. death and observation --\n");
  guarded("PI futex: owner SIGKILLed", g_pi_death);
  guarded("pidfd notices death", g_pidfd);
  guarded("ptrace exit event on SIGKILL", g_ptrace_exit);
  guarded("what a tracer sees of a trap", g_tracer_view);
  guarded("raise own oom_score_adj", g_oom_adj);

  printf("\n-- H. survival and address space --\n");
  guarded("soft-dirty page tracking", h_softdirty);
  guarded("userfaultfd", h_uffd);
  guarded("mprotect write tracking cost", h_mprotect_cost);
  guarded("memory pressure sources", h_pressure);
  guarded("catchable parent-death signal", h_pdeathsig);
  guarded("cleanup then default death", h_reraise);
  guarded("address space layout", h_space);
  guarded("GPU device nodes", h_gpu);
  guarded("page hashing speed", h_hash_speed);

  printf("\n-- I. second review --\n");
  guarded("xattrs on FIFO and socket", i_xattr_special);
  guarded("atomic exchange into a link", i_exchange);
  guarded("freeze a grandchild with ptrace", i_freeze);
  guarded("cost of a permanent tracer", i_tracer_cost);
  guarded("pidfd_getfd", i_getfd);

  printf("\n-- J. learned patching, keeper --\n");
  guarded("patch a page of file-backed code", j_patch_page);
  guarded("ptrace a non-descendant (keeper)", j_keeper);

  printf("\n-- K. third review --\n");
  guarded("swap a live code page", k_page_swap);
  guarded("filter added to all threads", k_tsync);
  guarded("sleeping reads under a freeze", k_freeze_reads);
  guarded("mode-0000 tripwire directory", k_tripwire);
  guarded("pocket below a low executable", k_low_pocket);

  printf("\n-- L. fourth review --\n");
  guarded("O_PATH placeholder descriptor", l_opath);
  guarded("socket placeholder sees last close", l_last_close);
  guarded("resolution without symlinks", l_no_symlinks);
  guarded("non-dumpable process", l_dumpable);
  guarded("descriptor and credential passing", l_pass);
  guarded("signalfd", l_signalfd);
  guarded("real subreaper as pid 1", l_subreaper_pid1);
  guarded("syscall user dispatch", l_sud);
  guarded("stub with indirect gate cost", l_stub_cost);

  printf("\n-- M. fifth review --\n");
  guarded("ctime and dirty shared pages", m_ctime_dirty);
  guarded("flock between processes", m_flock);
  guarded("ptrace write into file-backed code", m_poketext);
  guarded("process round-trip latency", m_ipc);
  guarded("low ports 22 and 53", m_low_ports);

#ifdef __ANDROID__
  printf("\n-- N. GPU frames --\n");
  guarded("display buffer into the GPU driver", n_ahb_kgsl);
#endif

  printf("\n-- O. sixth round --\n");
  guarded("binds the platform refuses", o_bind_matrix);
  guarded("reading swapped-out memory", o_swapped);
  guarded("branch protection on code pages", o_bti);

  printf("\n-- P. restore on a new exec --\n");
#if defined(__aarch64__)
  guarded("pointer authentication keys", p_pac);
  guarded("vDSO moved to an old address", p_vdso_move);
#endif
  guarded("page another process out and in", p_madvise_other);

#if defined(__aarch64__)
  printf("\n-- Q. answers to P --\n");
  guarded("pointer authentication switched off", q_pac_off);
  guarded("syscall injected; swap-in from outside", q_inject);
#endif

  printf("\n-- R. seventh round --\n");
  guarded("another thread's syscall, read live", r_task_syscall);
  guarded("reopen through /proc/self/fd", r_fd_reopen);
  guarded("socket cookie; descriptor store", r_cookie_store);
  guarded("write a word into another process", r_poke_word);

  printf("\n-- S. eighth round --\n");
  guarded("cookie after the peer died", s_cookie_dead_peer);
  guarded("unix socket via directory fd", s_unix_via_dirfd);
  guarded("own filter and no-new-privs", s_nnp);
  guarded("running thread read on shared CPU", s_cosched);
  return 0;
}
