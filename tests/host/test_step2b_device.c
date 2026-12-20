/*
 * Freestanding static aarch64 payload executed INSIDE libayanart.so on-device
 * to verify Milestone 1, Step 2b on real Galaxy S23 hardware:
 *   1. Virtual sigaction hides runtime SIGSYS/SIGSEGV/SIGBUS handlers
 *   2. Virtual sigprocmask allows blocking SIGSYS virtually without breaking traps
 *   3. Signal delivery on program's virtual sigaltstack + ucontext register
 *      modification taking effect on return (B24)
 *   4. rt_sigreturn preserves runtime's real 128 KB sigaltstack (verified by
 *      guarded uaccess SIGSEGV -> -EFAULT right after handler return!)
 *   5. 100x non-returning jump (siglongjmp pattern) out of a signal handler
 *      proving runtime stack is completely unwound before handler entry (F6)
 *   6. Deferred asynchronous signal arriving while inside runtime (nanosleep
 *      interrupted by SIGALRM, delivered cleanly on runtime exit)
 *   7. Program's own seccomp-BPF filter:
 *      - SECCOMP_RET_ERRNO|EACCES on ENGINE syscall (getuid=174)
 *      - SECCOMP_RET_ERRNO|EPERM  on DESC syscall (lseek=62)
 *      - SECCOMP_RET_TRAP|0x42    on ENGINE syscall (getpid=172) -> virtual SIGSYS
 *      - SECCOMP_RET_ERRNO|ENOENT on UNTRAPPED syscall (sched_yield=124)
 */
#include <stdint.h>
#include "ayana/abi.h"
#include "ayana/filter.h"
#include "ayana/signals.h"

#define NR_LSEEK          62
#define NR_WRITE          64
#define NR_EXIT_GROUP     94
#define NR_NANOSLEEP      101
#define NR_SETITIMER      103
#define NR_SCHED_YIELD    124
#define NR_TGKILL         131
#define NR_SIGALTSTACK    132
#define NR_RT_SIGACTION   134
#define NR_RT_SIGPROCMASK 135
#define NR_UNAME          160
#define NR_PRCTL          167
#define NR_GETPID         172
#define NR_GETUID         174
#define NR_GETTID         178
#define NR_CLONE          220
#define NR_WAIT4          260
#define NR_SECCOMP        277

#define E_PERM   1
#define E_NOENT  2
#define E_INTR   4
#define E_ACCES  13
#define E_FAULT  14

struct k_itimerval { int64_t iv_s, iv_us, val_s, val_us; };
struct k_timespec { int64_t sec, nsec; };
struct k_fprog { uint16_t len, pad[3]; uint64_t filter; };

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

/* --- Test 3: virtual altstack + ucontext register edit --- */
static uint8_t g_prog_altstack[32768] __attribute__((aligned(16)));
static volatile int g_usr1_hits = 0;
static volatile int g_usr1_on_alt = 0;
static volatile uint64_t g_usr1_uc_sp = 0;

static void usr1_edit_handler(int sig, struct ayana_siginfo_raw *si, void *uc_v) {
  (void)sig; (void)si;
  uint64_t cur_sp;
  __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
  uint64_t lo = (uint64_t)(uintptr_t)g_prog_altstack;
  uint64_t hi = lo + sizeof(g_prog_altstack);
  g_usr1_on_alt = (cur_sp >= lo && cur_sp < hi) ? 1 : 0;

  /* Rewrite saved x19 in ucontext to 0x1337c0de to prove edits take effect! */
  uint8_t *uc = (uint8_t *)uc_v;
  uint64_t magic = 0x1337c0deULL;
  uint64_t *x19_slot = (uint64_t *)(uc + AYANA_AARCH64_UC_REGS_OFF + 19u * 8u);
  *x19_slot = magic;
  g_usr1_uc_sp = *(uint64_t *)(uc + AYANA_AARCH64_UC_SP_OFF);
  g_usr1_hits++;
}

/* Helper with x19 pinned across self-tgkill so we observe ucontext edit. */
static uint64_t trigger_usr1_and_read_x19(long pid, long tid) {
  register uint64_t r19 __asm__("x19") = 0x1111ULL;
  register long x8 __asm__("x8") = NR_TGKILL;
  register long x0 __asm__("x0") = pid;
  register long x1 __asm__("x1") = tid;
  register long x2 __asm__("x2") = AYANA_SIGUSR1;
  __asm__ volatile("svc #0"
                   : "+r"(x0), "+r"(r19)
                   : "r"(x8), "r"(x1), "r"(x2)
                   : "memory");
  return r19;
}

/* --- Test 5: 100x non-returning longjmp out of signal handler (F6) --- */
/* Pure assembly setjmp/longjmp saving all aarch64 callee-saved registers
 * (x19..x28, x29, x30, sp) with zero compiler prologue/epilogue interference. */
struct mini_jmpbuf { uint64_t regs[13]; };
static struct mini_jmpbuf g_jb;
static volatile int g_jmp_count = 0;

extern int mini_setjmp(struct mini_jmpbuf *jb) __attribute__((returns_twice));
extern void __attribute__((noreturn)) mini_longjmp(struct mini_jmpbuf *jb);

__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl mini_setjmp\n"
    ".type mini_setjmp, %function\n"
    "mini_setjmp:\n"
    "  stp x19, x20, [x0, #0]\n"
    "  stp x21, x22, [x0, #16]\n"
    "  stp x23, x24, [x0, #32]\n"
    "  stp x25, x26, [x0, #48]\n"
    "  stp x27, x28, [x0, #64]\n"
    "  stp x29, x30, [x0, #80]\n"
    "  mov x9, sp\n"
    "  str x9, [x0, #96]\n"
    "  mov w0, #0\n"
    "  ret\n"
    ".balign 16\n"
    ".globl mini_longjmp\n"
    ".type mini_longjmp, %function\n"
    "mini_longjmp:\n"
    "  ldp x19, x20, [x0, #0]\n"
    "  ldp x21, x22, [x0, #16]\n"
    "  ldp x23, x24, [x0, #32]\n"
    "  ldp x25, x26, [x0, #48]\n"
    "  ldp x27, x28, [x0, #64]\n"
    "  ldp x29, x30, [x0, #80]\n"
    "  ldr x9, [x0, #96]\n"
    "  mov sp, x9\n"
    "  mov w0, #1\n"
    "  ret\n"
);

static void usr2_longjmp_handler(int sig, struct ayana_siginfo_raw *si, void *uc) {
  (void)sig; (void)si; (void)uc;
  g_jmp_count++;
  /* Unblock SIGUSR2 before jumping out (just like glibc siglongjmp). */
  uint64_t bit = ayana_sig_bit(AYANA_SIGUSR2);
  raw6(NR_RT_SIGPROCMASK, AYANA_SIG_UNBLOCK, (long)(uintptr_t)&bit, 0, 8, 0, 0);
  mini_longjmp(&g_jb);
}

/* --- Test 6: deferred SIGALRM interrupting nanosleep --- */
static volatile int g_alrm_hits = 0;
static void alrm_handler(int sig, struct ayana_siginfo_raw *si, void *uc) {
  (void)sig; (void)si; (void)uc;
  g_alrm_hits++;
}

/* --- Test 6b: rapid SIGCHLD storm with caught handler (dash/dpkg pattern) --- */
static volatile int g_chld_hits = 0;
static void chld_handler(int sig, struct ayana_siginfo_raw *si, void *uc) {
  (void)sig; (void)si; (void)uc;
  g_chld_hits++;
}

/* --- Test 7: virtual SIGSYS from program's SECCOMP_RET_TRAP --- */
static volatile int g_sigsys_hits = 0;
static volatile int32_t g_sigsys_nr = 0;
static volatile int32_t g_sigsys_errno = 0;
static void sigsys_prog_handler(int sig, struct ayana_siginfo_raw *si, void *uc) {
  (void)sig; (void)uc;
  g_sigsys_hits++;
  g_sigsys_errno = si->si_errno;
  int32_t nr = 0;
  for (int i = 0; i < 4; i++) ((uint8_t *)&nr)[i] = si->fields[8 + i];
  g_sigsys_nr = nr;
}

void _start(void) {
  puts_fd("step2b in-runtime verification:\n");

  long pid = raw6(NR_GETPID, 0, 0, 0, 0, 0, 0);
  long tid = raw6(NR_GETTID, 0, 0, 0, 0, 0, 0);

  /* 1. Virtual sigaction hides runtime SIGSYS/SIGSEGV/SIGBUS handlers. */
  struct ayana_ksigaction q_sys, q_segv, q_bus;
  q_sys.handler = q_segv.handler = q_bus.handler = 0xdeadbeefULL;
  long r1 = raw6(NR_RT_SIGACTION, AYANA_SIGSYS, 0, (long)(uintptr_t)&q_sys, 8, 0, 0);
  long r2 = raw6(NR_RT_SIGACTION, AYANA_SIGSEGV, 0, (long)(uintptr_t)&q_segv, 8, 0, 0);
  long r3 = raw6(NR_RT_SIGACTION, AYANA_SIGBUS, 0, (long)(uintptr_t)&q_bus, 8, 0, 0);
  report("sigaction_hides_runtime",
         r1 == 0 && r2 == 0 && r3 == 0 &&
         q_sys.handler == 0 && q_segv.handler == 0 && q_bus.handler == 0);

  /* 2. Blocking SIGSYS virtually does not kill trapped syscalls. */
  uint64_t blk_sys = ayana_sig_bit(AYANA_SIGSYS);
  uint64_t prev_m = 0, cur_m = 0;
  long bm1 = raw6(NR_RT_SIGPROCMASK, AYANA_SIG_BLOCK, (long)(uintptr_t)&blk_sys, (long)(uintptr_t)&prev_m, 8, 0, 0);
  long pid2 = raw6(NR_GETPID, 0, 0, 0, 0, 0, 0); /* trapped ENGINE syscall while SIGSYS virtually blocked! */
  long bm2 = raw6(NR_RT_SIGPROCMASK, AYANA_SIG_UNBLOCK, (long)(uintptr_t)&blk_sys, (long)(uintptr_t)&cur_m, 8, 0, 0);
  report("sigprocmask_virtual_sigsys",
         bm1 == 0 && bm2 == 0 && pid2 == pid && (cur_m & blk_sys) != 0ULL);

  /* 3. Signal delivery on virtual altstack + ucontext x19 edit taking effect. */
  struct ayana_stack_t ss = { (uint64_t)(uintptr_t)g_prog_altstack, 0, 0, sizeof(g_prog_altstack) };
  long sr = raw6(NR_SIGALTSTACK, (long)(uintptr_t)&ss, 0, 0, 0, 0, 0);
  struct ayana_ksigaction sa1 = { (uint64_t)(uintptr_t)usr1_edit_handler, AYANA_SA_SIGINFO | AYANA_SA_ONSTACK, 0, 0 };
  long ar1 = raw6(NR_RT_SIGACTION, AYANA_SIGUSR1, (long)(uintptr_t)&sa1, 0, 8, 0, 0);
  uint64_t edited_x19 = trigger_usr1_and_read_x19(pid, tid);
  report("sigaltstack_and_ucontext_edit",
         sr == 0 && ar1 == 0 && g_usr1_hits == 1 && g_usr1_on_alt == 1 &&
         edited_x19 == 0x1337c0deULL && g_usr1_uc_sp != 0);

  /* 4. After returning from handler (whose virtual altstack is now disabled),
   * our real 128 KB runtime sigaltstack must still be intact -> uaccess EFAULT works! */
  struct ayana_stack_t dis = { 0, AYANA_SS_DISABLE, 0, 0 };
  raw6(NR_SIGALTSTACK, (long)(uintptr_t)&dis, 0, 0, 0, 0, 0);
  long ef = raw6(NR_UNAME, 0, 0, 0, 0, 0, 0);
  report("sigreturn_preserves_rt_altstack", ef == -E_FAULT);

  /* 5. 100x non-returning longjmp out of signal handler (F6: zero runtime stack leak). */
  struct ayana_ksigaction sa2 = { (uint64_t)(uintptr_t)usr2_longjmp_handler, AYANA_SA_SIGINFO, 0, 0 };
  raw6(NR_RT_SIGACTION, AYANA_SIGUSR2, (long)(uintptr_t)&sa2, 0, 8, 0, 0);
  for (volatile int i = 0; i < 100; i++) {
    if (mini_setjmp(&g_jb) == 0) {
      raw6(NR_TGKILL, pid, tid, AYANA_SIGUSR2, 0, 0, 0);
    }
  }
  report("siglongjmp_100x_no_leak", g_jmp_count == 100);

  /* 6. Async SIGALRM interrupting blocking nanosleep inside runtime -> deferred & delivered cleanly. */
  struct ayana_ksigaction sa_alrm = { (uint64_t)(uintptr_t)alrm_handler, AYANA_SA_SIGINFO, 0, 0 };
  raw6(NR_RT_SIGACTION, AYANA_SIGALRM, (long)(uintptr_t)&sa_alrm, 0, 8, 0, 0);
  struct k_itimerval itv = { 0, 0, 0, 80000 }; /* 80 ms */
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&itv, 0, 0, 0, 0);
  struct k_timespec req = { 2, 0 };
  long nsr = raw6(NR_NANOSLEEP, (long)(uintptr_t)&req, 0, 0, 0, 0, 0);
  report("deferred_async_signal_nanosleep", nsr == -E_INTR && g_alrm_hits == 1);

  /* Re-arm 10-second fatal watchdog (reset SIGALRM to SIG_DFL). */
  struct ayana_ksigaction dfl = { 0, 0, 0, 0 };
  raw6(NR_RT_SIGACTION, AYANA_SIGALRM, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
  struct k_itimerval wd = { 0, 0, 10, 0 };
  raw6(NR_SETITIMER, 0, (long)(uintptr_t)&wd, 0, 0, 0, 0);

  /* 7. Program's own seccomp-BPF filter (B9):
   *    - virtual PR_GET_NO_NEW_PRIVS starts 0, seccomp fails EACCES before PR_SET_NO_NEW_PRIVS
   *    - after PR_SET_NO_NEW_PRIVS(1): install filter blocking:
   *        getuid (174, ENGINE)     -> ERRNO | EACCES
   *        lseek  (62,  DESC)       -> ERRNO | EPERM
   *        getpid (172, ENGINE)     -> TRAP  | 0x42  (delivered to virtual SIGSYS handler)
   *        sched_yield (124, UNTRAPPED) -> ERRNO | ENOENT (enforced by kernel copy!) */
  long nnp0 = raw6(NR_PRCTL, 39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0, 0);
  struct ayana_ksigaction sa_sys = { (uint64_t)(uintptr_t)sigsys_prog_handler, AYANA_SA_SIGINFO, 0, 0 };
  raw6(NR_RT_SIGACTION, AYANA_SIGSYS, (long)(uintptr_t)&sa_sys, 0, 8, 0, 0);

  struct ayana_sock_filter pf[] = {
      { 0x20, 0, 0, 0 },                                    /* LD nr */
      { 0x15, 0, 1, NR_GETUID },
      { 0x06, 0, 0, AYANA_SECCOMP_RET_ERRNO | E_ACCES },
      { 0x15, 0, 1, NR_LSEEK },
      { 0x06, 0, 0, AYANA_SECCOMP_RET_ERRNO | E_PERM },
      { 0x15, 0, 1, NR_GETPID },
      { 0x06, 0, 0, AYANA_SECCOMP_RET_TRAP | 0x42u },
      { 0x15, 0, 1, NR_SCHED_YIELD },
      { 0x06, 0, 0, AYANA_SECCOMP_RET_ERRNO | E_NOENT },
      { 0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW },
  };
  struct k_fprog fp = { 10, {0, 0, 0}, (uint64_t)(uintptr_t)pf };

  long sc_before = raw6(NR_SECCOMP, 1, 0, (long)(uintptr_t)&fp, 0, 0, 0);
  long nnp_set = raw6(NR_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
  long nnp1 = raw6(NR_PRCTL, 39, 0, 0, 0, 0, 0);
  long sc_ok = raw6(NR_SECCOMP, 1, 0, (long)(uintptr_t)&fp, 0, 0, 0);
  long sc_mode = raw6(NR_PRCTL, 21 /* PR_GET_SECCOMP */, 0, 0, 0, 0, 0);

  long r_uid = raw6(NR_GETUID, 0, 0, 0, 0, 0, 0);
  long r_lsk = raw6(NR_LSEEK, 0, 0, 0, 0, 0, 0);
  long r_yld = raw6(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
  raw6(NR_GETPID, 0, 0, 0, 0, 0, 0); /* triggers virtual SIGSYS */

  report("prog_seccomp_nnp_and_errno",
         nnp0 == 0 && sc_before == -E_ACCES && nnp_set == 0 && nnp1 == 1 &&
         sc_ok == 0 && sc_mode == 2 &&
         r_uid == -E_ACCES && r_lsk == -E_PERM && r_yld == -E_NOENT);
  report("prog_seccomp_trap_virtual_sigsys",
         g_sigsys_hits == 1 && g_sigsys_nr == NR_GETPID && g_sigsys_errno == 0x42);

  /* 8. Rapid SIGCHLD storm (16 fast child exits while parent calls sigprocmask & wait4). */
  struct ayana_ksigaction sa_chld = { (uint64_t)(uintptr_t)chld_handler, 0, 0, 0 };
  raw6(NR_RT_SIGACTION, AYANA_SIGCHLD, (long)(uintptr_t)&sa_chld, 0, 8, 0, 0);
  int chld_ok = 1;
  uint64_t chld_bit = ayana_sig_bit(AYANA_SIGCHLD);
  for (int i = 0; i < 16; i++) {
    raw6(NR_RT_SIGPROCMASK, AYANA_SIG_BLOCK, (long)(uintptr_t)&chld_bit, 0, 8, 0, 0);
    long cp = raw6(NR_CLONE, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (cp == 0) raw6(NR_EXIT_GROUP, 0, 0, 0, 0, 0, 0);
    raw6(NR_RT_SIGPROCMASK, AYANA_SIG_UNBLOCK, (long)(uintptr_t)&chld_bit, 0, 8, 0, 0);
    int st = 0;
    long wr;
    do { wr = raw6(NR_WAIT4, cp, (long)(uintptr_t)&st, 0, 0, 0, 0); } while (wr == -E_INTR);
    if (cp <= 0 || wr != cp || st != 0) chld_ok = 0;
  }
  raw6(NR_RT_SIGACTION, AYANA_SIGCHLD, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
  report("sigchld_storm_16x_no_145", chld_ok && g_chld_hits > 0);

  puts_fd(g_fail == 0 ? "step2b device result: OK\n" : "step2b device result: FAIL\n");
  raw6(NR_EXIT_GROUP, g_fail ? 1 : 0, 0, 0, 0, 0, 0);
  for (;;) {}
}
