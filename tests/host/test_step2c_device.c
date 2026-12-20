/*
 * Freestanding static aarch64 payload executed INSIDE libayanart.so on-device
 * to verify Milestone 1, Step 2c on real Galaxy S23 hardware:
 *   1. fork (clone without CLONE_VM) + child trapped syscalls + pipe + wait4
 *   2. fork + execve("/proc/self/exe") continuity via reserved token fd:
 *      - clean argv & envp (zero runtime args/token leaked)
 *      - Seccomp_filters stays 2 (runtime filter inherited, NOT stacked)
 *      - readlinkat("/proc/self/exe") returns virtual program path
 *      - virtual no_new_privs and virtual RLIMIT_NOFILE survive execve
 *   3. vfork (CLONE_VM | CLONE_VFORK) + execve("/proc/self/exe"):
 *      - child's prctl(PR_SET_NO_NEW_PRIVS, 1) does NOT mutate parent
 *      - parent resumes cleanly on its own stack with all registers intact
 *   4. execveat(memfd, "", AT_EMPTY_PATH) (fexecve from an in-memory ELF)
 *   5. 2 waves x 8 concurrent threads (16 threads total) created via raw
 *      clone(CLONE_VM|CLONE_THREAD|...) exercising per-thread 128 KB
 *      sigaltstack, guarded copy_to_user EFAULT inside each thread, and
 *      safe exit + lock-free slot reclamation (ayana_thread_exit_on_user_stack)
 */
#include <stdint.h>
#include "ayana/abi.h"

#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_PIPE2          59
#define NR_READ           63
#define NR_WRITE          64
#define NR_READLINKAT     78
#define NR_EXIT           93
#define NR_EXIT_GROUP     94
#define NR_FUTEX          98
#define NR_SETITIMER      103
#define NR_UNAME          160
#define NR_GETRLIMIT      163
#define NR_SETRLIMIT      164
#define NR_PRCTL          167
#define NR_GETPID         172
#define NR_GETTID         178
#define NR_CLONE          220
#define NR_EXECVE         221
#define NR_WAIT4          260
#define NR_MEMFD_CREATE   279
#define NR_EXECVEAT       281

#define AT_FDCWD_V        -100L
#define AT_EMPTY_PATH_V   0x1000L
#define O_RDONLY_V        0L
#define O_CLOEXEC_V       02000000L
#define SIGCHLD_V         17L

#define CLONE_VM_V            0x00000100ULL
#define CLONE_FS_V            0x00000200ULL
#define CLONE_FILES_V         0x00000400ULL
#define CLONE_SIGHAND_V       0x00000800ULL
#define CLONE_VFORK_V         0x00004000ULL
#define CLONE_THREAD_V        0x00010000ULL
#define CLONE_CHILD_CLEARTID_V 0x00200000ULL
#define CLONE_CHILD_SETTID_V   0x01000000ULL

#define FUTEX_WAIT_V      0L
#define E_FAULT_V         14L

struct rl64 { uint64_t cur, max; };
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

static int read_seccomp_filters_count(void) {
  long fd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/self/status", O_RDONLY_V, 0, 0, 0);
  if (fd < 0) return -1;
  char buf[2048];
  long n = raw6(NR_READ, fd, (long)(uintptr_t)buf, (long)(sizeof(buf) - 1), 0, 0, 0);
  raw6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
  if (n <= 0) return -1;
  buf[n] = '\0';
  const char *key = "Seccomp_filters:";
  for (long i = 0; buf[i]; i++) {
    long j = 0;
    while (key[j] && buf[i + j] == key[j]) j++;
    if (!key[j]) {
      long k = i + j;
      while (buf[k] == ' ' || buf[k] == '\t') k++;
      int v = 0;
      while (buf[k] >= '0' && buf[k] <= '9') { v = v * 10 + (buf[k] - '0'); k++; }
      return v;
    }
  }
  return -1;
}

/* Child mode executed after execve / vfork+execve / execveat(memfd). */
static void run_child_check(int argc, char **argv, char **envp) {
  const struct ayana_header_page *hdr = (const struct ayana_header_page *)(uintptr_t)AYANA_HEADER_ADDR_64;
  if (hdr->magic != AYANA_HEADER_MAGIC) raw6(NR_EXIT_GROUP, 90, 0, 0, 0, 0, 0);
  if (argc != 3 || !streq(argv[0], "child-exec-ok") || !streq(argv[1], "--child-check")) {
    raw6(NR_EXIT_GROUP, 91, 0, 0, 0, 0, 0);
  }
  /* Verify envp has exactly 1 expected entry (no token or runtime leakage). */
  if (!envp || !envp[0] || envp[1] != 0) raw6(NR_EXIT_GROUP, 92, 0, 0, 0, 0, 0);

  /* Seccomp_filters must stay 2 (platform + 1 inherited runtime filter). */
  int sf = read_seccomp_filters_count();
  if (sf != 2) raw6(NR_EXIT_GROUP, 93, 0, 0, 0, 0, 0);

  /* /proc/self/exe must NOT expose libayanart.so. */
  char exe_buf[256];
  long el = raw6(NR_READLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/self/exe",
                 (long)(uintptr_t)exe_buf, (long)(sizeof(exe_buf) - 1), 0, 0);
  if (el <= 0) raw6(NR_EXIT_GROUP, 94, 0, 0, 0, 0, 0);
  exe_buf[el] = '\0';
  if (has_substr(exe_buf, "libayanart.so")) raw6(NR_EXIT_GROUP, 95, 0, 0, 0, 0, 0);

  if (streq(argv[2], "exec")) {
    if (!streq(envp[0], "KEEP=yes")) raw6(NR_EXIT_GROUP, 96, 0, 0, 0, 0, 0);
    long nnp = raw6(NR_PRCTL, 39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0, 0);
    struct rl64 rl = {0, 0};
    raw6(NR_GETRLIMIT, 7, (long)(uintptr_t)&rl, 0, 0, 0, 0);
    if (nnp != 1 || rl.cur != 64u || rl.max != 128u) raw6(NR_EXIT_GROUP, 97, 0, 0, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 42, 0, 0, 0, 0, 0);
  }
  if (streq(argv[2], "vfork")) {
    if (!streq(envp[0], "VFORK=1")) raw6(NR_EXIT_GROUP, 98, 0, 0, 0, 0, 0);
    if (raw6(NR_PRCTL, 39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0, 0) != 1) {
      raw6(NR_EXIT_GROUP, 98, 0, 0, 0, 0, 0);
    }
    raw6(NR_EXIT_GROUP, 43, 0, 0, 0, 0, 0);
  }
  if (streq(argv[2], "memfd")) {
    if (!streq(envp[0], "MEMFD=1")) raw6(NR_EXIT_GROUP, 99, 0, 0, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 44, 0, 0, 0, 0, 0);
  }
  raw6(NR_EXIT_GROUP, 89, 0, 0, 0, 0, 0);
}

/* --- Test 5: Multi-threaded clone & slot reuse --- */
#define NTHREADS_WAVE 8
static uint8_t g_tstacks[NTHREADS_WAVE][16384] __attribute__((aligned(16)));
static volatile int32_t g_ctid[NTHREADS_WAVE];
static volatile int32_t g_t_ok = 0;

/* Pure-asm helper to spawn a thread that calls thread_worker(arg) on its own
 * user stack without touching the parent's stack after clone returns 0. */
extern long spawn_raw_thread(uint64_t flags, void *stack_top, volatile int32_t *ctid,
                             void (*fn)(long), long arg);
__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl spawn_raw_thread\n"
    ".type spawn_raw_thread, %function\n"
    "spawn_raw_thread:\n"
    "  sub x1, x1, #16\n"
    "  stp x3, x4, [x1]\n"       /* save (fn, arg) on child's own user stack */
    "  mov x4, x2\n"             /* x4 = ctid */
    "  mov x2, xzr\n"            /* ptid = NULL */
    "  mov x3, xzr\n"            /* tls = 0 */
    "  mov x8, #220\n"           /* __NR_clone */
    "  svc #0\n"
    "  cbnz x0, 1f\n"
    "  ldp x9, x0, [sp], #16\n"  /* child: pop fn into x9, arg into x0 */
    "  blr x9\n"
    "  mov x8, #93\n"            /* __NR_exit */
    "  mov x0, #0\n"
    "  svc #0\n"
    "  brk #0\n"
    "1:\n"
    "  ret\n"
);

static void thread_worker(long idx) {
  (void)idx;
  long my_pid = raw6(NR_GETPID, 0, 0, 0, 0, 0, 0);
  long my_tid = raw6(NR_GETTID, 0, 0, 0, 0, 0, 0);
  /* Exercise guarded copy_to_user EFAULT (nested SIGSEGV on this thread's own 128 KB sigaltstack). */
  long ef = raw6(NR_UNAME, 0, 0, 0, 0, 0, 0);
  char uts[512];
  long uok = raw6(NR_UNAME, (long)(uintptr_t)uts, 0, 0, 0, 0, 0);
  if (my_tid > 0 && my_tid != my_pid && ef == -E_FAULT_V && uok == 0) {
    __atomic_fetch_add(&g_t_ok, 1, __ATOMIC_ACQ_REL);
  }
}

static __attribute__((used)) void step2c_main(uint64_t *sp) {
  int argc = (int)sp[0];
  char **argv = (char **)(sp + 1);
  char **envp = argv + argc + 1;

  struct k_itimerval wd = {0, 0, 10, 0};
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&wd, 0, 0, 0, 0);

  if (argc >= 2 && streq(argv[1], "--child-check")) {
    run_child_check(argc, argv, envp);
  }

  puts_fd("step2c in-runtime verification:\n");
  long parent_pid = raw6(NR_GETPID, 0, 0, 0, 0, 0, 0);

  /* 1. fork + child trapped syscalls + pipe + wait4. */
  int pfd[2] = {-1, -1};
  raw6(NR_PIPE2, (long)(uintptr_t)pfd, 0, 0, 0, 0, 0);
  long c1 = raw6(NR_CLONE, SIGCHLD_V, 0, 0, 0, 0, 0);
  if (c1 == 0) {
    raw6(NR_CLOSE, pfd[0], 0, 0, 0, 0, 0);
    long cpid = raw6(NR_GETPID, 0, 0, 0, 0, 0, 0);
    long ef = raw6(NR_UNAME, 0, 0, 0, 0, 0, 0);
    uint8_t ok = (cpid > 0 && cpid != parent_pid && ef == -E_FAULT_V) ? 0x5au : 0x00u;
    raw6(NR_WRITE, pfd[1], (long)(uintptr_t)&ok, 1, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 77, 0, 0, 0, 0, 0);
  }
  raw6(NR_CLOSE, pfd[1], 0, 0, 0, 0, 0);
  uint8_t got_b = 0;
  raw6(NR_READ, pfd[0], (long)(uintptr_t)&got_b, 1, 0, 0, 0);
  raw6(NR_CLOSE, pfd[0], 0, 0, 0, 0, 0);
  int st1 = 0;
  long w1 = raw6(NR_WAIT4, c1, (long)(uintptr_t)&st1, 0, 0, 0, 0);
  report("fork_and_child_isolation",
         c1 > 0 && w1 == c1 && ((st1 & 0x7f) == 0) && ((st1 >> 8) == 77) && got_b == 0x5au);

  /* 2. fork + execve("/proc/self/exe") with token continuity & clean argv/envp. */
  long c2 = raw6(NR_CLONE, SIGCHLD_V, 0, 0, 0, 0, 0);
  if (c2 == 0) {
    raw6(NR_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
    struct rl64 rl = {64u, 128u};
    raw6(NR_SETRLIMIT, 7, (long)(uintptr_t)&rl, 0, 0, 0, 0);
    char *cargv[] = {"child-exec-ok", "--child-check", "exec", 0};
    char *cenvp[] = {"KEEP=yes", 0};
    raw6(NR_EXECVE, (long)(uintptr_t)"/proc/self/exe",
         (long)(uintptr_t)cargv, (long)(uintptr_t)cenvp, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 111, 0, 0, 0, 0, 0);
  }
  int st2 = 0;
  long w2 = raw6(NR_WAIT4, c2, (long)(uintptr_t)&st2, 0, 0, 0, 0);
  report("fork_execve_token_continuity",
         c2 > 0 && w2 == c2 && ((st2 & 0x7f) == 0) && ((st2 >> 8) == 42));

  /* 3. vfork (CLONE_VM | CLONE_VFORK) + execve("/proc/self/exe") + parent state untouched. */
  long nnp_before = raw6(NR_PRCTL, 39, 0, 0, 0, 0, 0);
  long c3 = raw6(NR_CLONE, (long)(CLONE_VM_V | CLONE_VFORK_V | SIGCHLD_V), 0, 0, 0, 0, 0);
  if (c3 == 0) {
    raw6(NR_PRCTL, 38 /* must not leak into parent */, 1, 0, 0, 0, 0);
    char *vargv[] = {"child-exec-ok", "--child-check", "vfork", 0};
    char *venvp[] = {"VFORK=1", 0};
    raw6(NR_EXECVE, (long)(uintptr_t)"/proc/self/exe",
         (long)(uintptr_t)vargv, (long)(uintptr_t)venvp, 0, 0, 0);
    raw6(NR_EXIT_GROUP, 112, 0, 0, 0, 0, 0);
  }
  int st3 = 0;
  long w3 = raw6(NR_WAIT4, c3, (long)(uintptr_t)&st3, 0, 0, 0, 0);
  long nnp_after = raw6(NR_PRCTL, 39, 0, 0, 0, 0, 0);
  report("vfork_execve_and_parent_safe",
         c3 > 0 && w3 == c3 && ((st3 & 0x7f) == 0) && ((st3 >> 8) == 43) &&
         nnp_before == 0 && nnp_after == 0);

  /* 4. execveat(memfd, "", AT_EMPTY_PATH) (fexecve from memfd). */
  int memfd_ok = 0;
  char self_path[256];
  long sl = raw6(NR_READLINKAT, AT_FDCWD_V, (long)(uintptr_t)"/proc/self/exe",
                 (long)(uintptr_t)self_path, (long)(sizeof(self_path) - 1), 0, 0);
  if (sl > 0) {
    self_path[sl] = '\0';
    long sfd = raw6(NR_OPENAT, AT_FDCWD_V, (long)(uintptr_t)self_path, O_RDONLY_V | O_CLOEXEC_V, 0, 0, 0);
    long mfd = raw6(NR_MEMFD_CREATE, (long)(uintptr_t)"step2c-mem", 0, 0, 0, 0, 0);
    if (sfd >= 0 && mfd >= 0) {
      char copy_buf[4096];
      for (;;) {
        long r = raw6(NR_READ, sfd, (long)(uintptr_t)copy_buf, (long)sizeof(copy_buf), 0, 0, 0);
        if (r <= 0) break;
        raw6(NR_WRITE, mfd, (long)(uintptr_t)copy_buf, r, 0, 0, 0);
      }
      raw6(NR_CLOSE, sfd, 0, 0, 0, 0, 0);
      long c4 = raw6(NR_CLONE, SIGCHLD_V, 0, 0, 0, 0, 0);
      if (c4 == 0) {
        char *margv[] = {"child-exec-ok", "--child-check", "memfd", 0};
        char *menvp[] = {"MEMFD=1", 0};
        raw6(NR_EXECVEAT, mfd, (long)(uintptr_t)"",
             (long)(uintptr_t)margv, (long)(uintptr_t)menvp, AT_EMPTY_PATH_V, 0);
        raw6(NR_EXIT_GROUP, 113, 0, 0, 0, 0, 0);
      }
      raw6(NR_CLOSE, mfd, 0, 0, 0, 0, 0);
      int st4 = 0;
      long w4 = raw6(NR_WAIT4, c4, (long)(uintptr_t)&st4, 0, 0, 0, 0);
      memfd_ok = (c4 > 0 && w4 == c4 && ((st4 & 0x7f) == 0) && ((st4 >> 8) == 44));
    }
  }
  report("execveat_memfd_fexecve", memfd_ok);

  /* 5. 2 waves x 8 concurrent threads (16 total) + slot reuse via safe thread exit. */
  uint64_t tflags = CLONE_VM_V | CLONE_FS_V | CLONE_FILES_V | CLONE_SIGHAND_V |
                    CLONE_THREAD_V | CLONE_CHILD_SETTID_V | CLONE_CHILD_CLEARTID_V;
  g_t_ok = 0;
  int all_spawned = 1;
  for (int wave = 0; wave < 2; wave++) {
    for (int i = 0; i < NTHREADS_WAVE; i++) {
      g_ctid[i] = 1;
      void *top = (void *)(g_tstacks[i] + sizeof(g_tstacks[i]));
      long tid = spawn_raw_thread(tflags, top, &g_ctid[i], thread_worker, i);
      if (tid <= 0) all_spawned = 0;
    }
    for (int i = 0; i < NTHREADS_WAVE; i++) {
      int32_t cur;
      while ((cur = __atomic_load_n(&g_ctid[i], __ATOMIC_ACQUIRE)) != 0) {
        raw6(NR_FUTEX, (long)(uintptr_t)&g_ctid[i], FUTEX_WAIT_V, cur, 0, 0, 0);
      }
    }
  }
  report("clone_16_threads_and_slot_reuse", all_spawned && g_t_ok == (2 * NTHREADS_WAVE));

  puts_fd(g_fail == 0 ? "step2c device result: OK\n" : "step2c device result: FAIL\n");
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
    "  bl step2c_main\n"
    "  brk #0\n"
);
