/*
 * Host unit tests for Milestone 1, Step 2b:
 *   1. Program seccomp-BPF validator (bounds, div-by-zero, bad opcodes, trailing RET)
 *   2. Program seccomp-BPF interpreter (LD/LDX/ST/STX/ALU/JMP/MISC/RET_A)
 *   3. Multi-filter stacking precedence (KILL_PROCESS > KILL_THREAD > TRAP > ERRNO > ALLOW,
 *      newest wins ties)
 *   4. Kernel filter gate64-allow prefix wrapper
 *   5. Signal virtualization: virtual sigaction hiding SIGSYS/SIGSEGV/SIGBUS,
 *      virtual sigprocmask keeping protected signals unblocked, virtual sigaltstack,
 *      deferred queue + pending_exit_work counter, and aarch64 rt_sigframe builder
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ayana/abi.h"
#include "ayana/engine.h"
#include "ayana/prog_seccomp.h"
#include "ayana/signals.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(const char *label, int cond) {
  g_checks++;
  if (!cond) {
    if (g_failures < 25) fprintf(stderr, "  FAIL %s\n", label);
    g_failures++;
  }
}

/* Mock runtime ops for unit-testing signals.c on any host architecture. */
static long g_last_gate_nr = -1;
static long g_last_gate_a0 = 0;
static uint64_t g_last_real_mask = 0;
static uint64_t g_last_real_handler = 0;
static uint64_t g_last_real_sa_flags = 0;
static uint64_t g_last_real_sa_mask = 0;
static uint64_t g_last_suspend_mask = 0;
static int g_gate_calls = 0;
static int g_fail_copy_to_user = 0;

static long mock_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  (void)a2; (void)a3; (void)a4; (void)a5;
  g_gate_calls++;
  g_last_gate_nr = nr;
  g_last_gate_a0 = a0;
  if (nr == 134 /* rt_sigaction */ && a1 != 0) {
    const struct ayana_ksigaction *ka = (const struct ayana_ksigaction *)(uintptr_t)a1;
    g_last_real_handler = ka->handler;
    g_last_real_sa_flags = ka->flags;
    g_last_real_sa_mask = ka->mask;
  } else if (nr == 133 /* rt_sigsuspend */ && a0 != 0) {
    g_last_suspend_mask = *(const uint64_t *)(uintptr_t)a0;
  } else if (nr == 135 /* rt_sigprocmask */ && a1 != 0) {
    g_last_real_mask = *(const uint64_t *)(uintptr_t)a1;
  } else if (nr == 136 /* rt_sigpending */ && a0 != 0) {
    *(uint64_t *)(uintptr_t)a0 = ayana_sig_bit(AYANA_SIGUSR2);
  }
  return 0;
}

static long mock_copy_from(void *dst, const void *src, uint64_t len) {
  if (!src && len > 0) return -EFAULT;
  memcpy(dst, src, (size_t)len);
  return 0;
}

static long mock_copy_to(void *dst, const void *src, uint64_t len) {
  if (g_fail_copy_to_user || (!dst && len > 0)) return -EFAULT;
  memcpy(dst, src, (size_t)len);
  return 0;
}

static long mock_copy_str(char *dst, const char *src, uint64_t max_len) {
  if (!src || max_len == 0) return -EFAULT;
  size_t n = strnlen(src, (size_t)max_len);
  if (n >= max_len) return -ENAMETOOLONG;
  memcpy(dst, src, n + 1);
  return (long)n;
}

static const struct ayana_runtime_ops g_mock_ops = {
    .gate = mock_gate,
    .copy_from_user = mock_copy_from,
    .copy_to_user = mock_copy_to,
    .copy_str_from_user = mock_copy_str,
};

static void test_prog_seccomp(void) {
  /* 1. Validator rejections. */
  struct ayana_sock_filter bad_no_ret[] = { {0x20, 0, 0, 0} };
  check("val: missing trailing RET", ayana_prog_seccomp_validate(bad_no_ret, 1) == -EINVAL);

  struct ayana_sock_filter bad_oob_off[] = {
      {0x20, 0, 0, 64}, /* >= sizeof(seccomp_data) */
      {0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW},
  };
  check("val: oob seccomp_data offset", ayana_prog_seccomp_validate(bad_oob_off, 2) == -EINVAL);

  struct ayana_sock_filter bad_unaligned[] = {
      {0x20, 0, 0, 2},
      {0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW},
  };
  check("val: unaligned load", ayana_prog_seccomp_validate(bad_unaligned, 2) == -EINVAL);

  struct ayana_sock_filter bad_div0[] = {
      {0x00, 0, 0, 10}, /* LD IMM 10 */
      {0x34, 0, 0, 0},  /* ALU DIV K=0 */
      {0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW},
  };
  check("val: div by zero", ayana_prog_seccomp_validate(bad_div0, 3) == -EINVAL);

  struct ayana_sock_filter bad_jmp[] = {
      {0x15, 5, 0, 0},  /* jt=5 out of bounds */
      {0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW},
  };
  check("val: oob jump", ayana_prog_seccomp_validate(bad_jmp, 2) == -EINVAL);

  /* 2. Full ALU + scratch + X + RET_A test. */
  struct ayana_sock_filter alu_prog[] = {
      {0x20, 0, 0, 0},              /* A = nr */
      {0x07, 0, 0, 0},              /* TAX: X = nr */
      {0x00, 0, 0, 100},            /* LD IMM 100 */
      {0x0c, 0, 0, 0},              /* ADD X -> 100 + nr */
      {0x02, 0, 0, 3},              /* ST M[3] */
      {0x00, 0, 0, 0},              /* A = 0 */
      {0x60, 0, 0, 3},              /* LD M[3] -> 100 + nr */
      {0x44, 0, 0, AYANA_SECCOMP_RET_ERRNO}, /* OR ERRNO */
      {0x16, 0, 0, 0},              /* RET A */
  };
  check("val: alu_prog valid", ayana_prog_seccomp_validate(alu_prog, 9) == 0);
  struct ayana_seccomp_data sd;
  memset(&sd, 0, sizeof(sd));
  sd.arch = AYANA_AUDIT_ARCH_AARCH64;
  sd.nr = 13;
  check("vm: alu+scratch+RET_A", ayana_prog_seccomp_run_one(alu_prog, 9, &sd) == (AYANA_SECCOMP_RET_ERRNO | 113u));

  /* 3. Multi-filter stacking & Linux precedence (newest wins ties, KILL_PROCESS strongest). */
  struct ayana_sock_filter f_old[] = {
      {0x20, 0, 0, 0},
      {0x15, 0, 1, 174}, /* getuid -> ERRNO | 1 */
      {0x06, 0, 0, AYANA_SECCOMP_RET_ERRNO | 1u},
      {0x15, 0, 1, 172}, /* getpid -> TRAP | 0x11 */
      {0x06, 0, 0, AYANA_SECCOMP_RET_TRAP | 0x11u},
      {0x15, 0, 1, 40},  /* mount -> KILL_THREAD */
      {0x06, 0, 0, AYANA_SECCOMP_RET_KILL_THREAD},
      {0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW},
  };
  struct ayana_sock_filter f_new[] = {
      {0x20, 0, 0, 0},
      {0x15, 0, 1, 174}, /* getuid -> ERRNO | 13 (tie: newest wins!) */
      {0x06, 0, 0, AYANA_SECCOMP_RET_ERRNO | 13u},
      {0x15, 0, 1, 172}, /* getpid -> ERRNO | 13 (weaker than old TRAP: TRAP wins!) */
      {0x06, 0, 0, AYANA_SECCOMP_RET_ERRNO | 13u},
      {0x15, 0, 1, 40},  /* mount -> KILL_PROCESS (stronger than KILL_THREAD!) */
      {0x06, 0, 0, AYANA_SECCOMP_RET_KILL_PROCESS},
      {0x06, 0, 0, AYANA_SECCOMP_RET_ALLOW},
  };

  struct ayana_prog_seccomp_state ps;
  ayana_prog_seccomp_init(&ps);
  check("ps: append old", ayana_prog_seccomp_append(&ps, f_old, 8, 0) == 0);
  check("ps: append new", ayana_prog_seccomp_append(&ps, f_new, 8, 0) == 0);
  check("ps: count==2 mode==2", ps.count == 2u && ps.mode == 2u);

  sd.nr = 174;
  check("ps: ERRNO tie -> newest wins (13)", ayana_prog_seccomp_eval(&ps, &sd) == (AYANA_SECCOMP_RET_ERRNO | 13u));
  sd.nr = 172;
  check("ps: TRAP beats ERRNO", ayana_prog_seccomp_eval(&ps, &sd) == (AYANA_SECCOMP_RET_TRAP | 0x11u));
  sd.nr = 40;
  check("ps: KILL_PROCESS beats KILL_THREAD", ayana_prog_seccomp_eval(&ps, &sd) == AYANA_SECCOMP_RET_KILL_PROCESS);
  sd.nr = 63;
  check("ps: unmatched -> ALLOW", ayana_prog_seccomp_eval(&ps, &sd) == AYANA_SECCOMP_RET_ALLOW);

  /* 4. Kernel gate-allow prefix wrapper. */
  struct ayana_sock_filter wrapped[64];
  uint64_t glo = 0x7f00001000ULL, ghi = 0x7f00001040ULL;
  int wlen = ayana_prog_seccomp_wrap_kernel(glo, ghi, f_new, 8, wrapped, 64);
  check("wrap: len == 16", wlen == 16);
  sd.nr = 40; /* mount -> KILL_PROCESS outside gate, ALLOW inside gate! */
  sd.instruction_pointer = glo + 8ULL;
  check("wrap: inside gate -> ALLOW", ayana_prog_seccomp_run_one(wrapped, (uint32_t)wlen, &sd) == AYANA_SECCOMP_RET_ALLOW);
  sd.instruction_pointer = 0x0000005500002000ULL;
  check("wrap: outside gate -> KILL_PROCESS", ayana_prog_seccomp_run_one(wrapped, (uint32_t)wlen, &sd) == AYANA_SECCOMP_RET_KILL_PROCESS);
}

static void test_signals(void) {
  struct ayana_header_page hdr;
  struct ayana_proc_public pub;
  memset(&hdr, 0, sizeof(hdr));
  memset(&pub, 0, sizeof(pub));

  struct ayana_thread t;
  memset(&t, 0, sizeof(t));
  t.ops = &g_mock_ops;
  t.header = &hdr;
  t.pub_state = &pub;
  t.window_base = AYANA_WINDOW_BASE_64;
  t.window_size = AYANA_WINDOW_SIZE_64;

  struct ayana_sig_table tbl;
  struct ayana_thread_sig_state ts;
  ayana_sig_table_init(&tbl);
  ayana_sig_thread_init(&ts);

  /* 1. rt_sigaction hides runtime handlers for SIGSYS/SIGSEGV/SIGBUS and
   * installs trampoline in real kernel for normal signals. */
  g_gate_calls = 0;
  struct ayana_ksigaction act = { 0x5500112200ULL, AYANA_SA_SIGINFO | AYANA_SA_ONSTACK, 0, ayana_sig_bit(AYANA_SIGUSR2) };
  struct ayana_ksigaction oact;
  memset(&oact, 0xff, sizeof(oact));
  check("sigaction SIGSYS virtual only",
        ayana_sig_rt_sigaction(&t, &tbl, AYANA_SIGSYS, &act, &oact, 8, 0x7f00002000ULL, 134) == 0 &&
        g_gate_calls == 0 && oact.handler == AYANA_SIG_DFL);
  check("sigaction SIGSYS query returns virtual",
        ayana_sig_rt_sigaction(&t, &tbl, AYANA_SIGSYS, NULL, &oact, 8, 0x7f00002000ULL, 134) == 0 &&
        oact.handler == 0x5500112200ULL);
  check("sigaction SIGKILL -> EINVAL",
        ayana_sig_rt_sigaction(&t, &tbl, AYANA_SIGKILL, &act, NULL, 8, 0x7f00002000ULL, 134) == -EINVAL);

  check("sigaction SIGUSR1 installs trampoline",
        ayana_sig_rt_sigaction(&t, &tbl, AYANA_SIGUSR1, &act, NULL, 8, 0x7f00002000ULL, 134) == 0 &&
        g_gate_calls == 1 && g_last_real_handler == 0x7f00002000ULL);

  /* 2. rt_sigprocmask keeps protected signals unblocked in kernel, virtual intact. */
  uint64_t block_all = ~0ULL;
  uint64_t old_m = 0;
  check("sigprocmask block all",
        ayana_sig_rt_sigprocmask(&t, &ts, AYANA_SIG_SETMASK, &block_all, &old_m, 8, 135) == 0);
  check("virt mask has SIGSYS, lacks SIGKILL",
        (ts.virt_mask & ayana_sig_bit(AYANA_SIGSYS)) != 0ULL &&
        (ts.virt_mask & ayana_sig_bit(AYANA_SIGKILL)) == 0ULL);
  check("real mask strips SIGSYS|SIGSEGV|SIGBUS",
        (g_last_real_mask & AYANA_SIG_PROTECTED_MASK) == 0ULL);

  uint64_t empty = 0ULL;
  check("sigprocmask unblock all",
        ayana_sig_rt_sigprocmask(&t, &ts, AYANA_SIG_SETMASK, &empty, &old_m, 8, 135) == 0 &&
        (old_m & ayana_sig_bit(AYANA_SIGSYS)) != 0ULL);

  /* 3. Virtual sigaltstack. */
  uint8_t fake_alt[16384] __attribute__((aligned(16)));
  struct ayana_stack_t ss = { (uint64_t)(uintptr_t)fake_alt, 0, 0, sizeof(fake_alt) };
  struct ayana_stack_t oss;
  check("sigaltstack set", ayana_sig_sigaltstack(&t, &ts, &ss, &oss, 0x1000) == 0 && oss.ss_flags == AYANA_SS_DISABLE);
  check("sigaltstack query on-stack",
        ayana_sig_sigaltstack(&t, &ts, NULL, &oss, (uint64_t)(uintptr_t)fake_alt + 64) == 0 &&
        (oss.ss_flags & AYANA_SS_ONSTACK) != 0);
  check("sigaltstack change while on-stack -> EPERM",
        ayana_sig_sigaltstack(&t, &ts, &ss, NULL, (uint64_t)(uintptr_t)fake_alt + 64) == -EPERM);

  /* 4. Deferred async signal queue + pending_exit_work counter + rt_sigpending. */
  struct ayana_siginfo_raw si;
  ayana_sig_fill_seccomp_siginfo(&si, 172, AYANA_AUDIT_ARCH_AARCH64, 0x550044ULL, 0x42u);
  check("defer push increments pending_exit_work",
        ayana_sig_defer_push(&ts, &hdr, AYANA_SIGUSR1, &si) == 1 && hdr.pending_exit_work == 1ULL);
  uint64_t pend = 0;
  check("sigpending merges kernel + deferred",
        ayana_sig_rt_sigpending(&t, &ts, &pend, 8, 136) == 0 &&
        (pend & ayana_sig_bit(AYANA_SIGUSR1)) != 0ULL &&
        (pend & ayana_sig_bit(AYANA_SIGUSR2)) != 0ULL);

  struct ayana_deferred_sig popped;
  check("defer pop decrements pending_exit_work",
        ayana_sig_defer_pop_unblocked(&ts, &hdr, &popped) == 1 &&
        popped.sig == AYANA_SIGUSR1 && hdr.pending_exit_work == 0ULL);

  /* 5. aarch64 frame delivery onto virtual altstack + trailer + kernel_uc rewrite. */
  uint8_t kuc[AYANA_AARCH64_UC_SIZE];
  memset(kuc, 0, sizeof(kuc));
  uint64_t prog_sp = 0x0000007000010000ULL;
  uint64_t prog_pc = 0x0000005500009990ULL;
  memcpy(kuc + AYANA_AARCH64_UC_SP_OFF, &prog_sp, 8);
  memcpy(kuc + AYANA_AARCH64_UC_PC_OFF, &prog_pc, 8);

  void *fake_slot = (void *)0x7f08928000ULL;
  int dr = ayana_sig_deliver_aarch64(&t, &tbl, &ts, fake_slot, AYANA_SIGUSR1, &si,
                                     kuc, 0x7f00003000ULL, 134);
  check("deliver onto virt altstack == 1", dr == 1);

  uint64_t new_sp = 0, new_pc = 0, new_x0 = 0, new_x30 = 0, new_k_mask = 0;
  memcpy(&new_sp,  kuc + AYANA_AARCH64_UC_SP_OFF, 8);
  memcpy(&new_pc,  kuc + AYANA_AARCH64_UC_PC_OFF, 8);
  memcpy(&new_x0,  kuc + AYANA_AARCH64_UC_REGS_OFF, 8);
  memcpy(&new_x30, kuc + AYANA_AARCH64_UC_REGS_OFF + 30u * 8u, 8);
  memcpy(&new_k_mask, kuc + AYANA_AARCH64_UC_SIGMASK_OFF, 8);

  check("deliver: sp inside program virt_altstack",
        new_sp >= (uint64_t)(uintptr_t)fake_alt && new_sp < (uint64_t)(uintptr_t)fake_alt + sizeof(fake_alt));
  check("deliver: pc == handler, x0 == sig, x30 == return_stub",
        new_pc == 0x5500112200ULL && new_x0 == AYANA_SIGUSR1 && new_x30 == 0x7f00003000ULL);
  check("deliver: trailer magic & slot written",
        *(uint64_t *)(uintptr_t)(new_sp + AYANA_AARCH64_RT_SIGFRAME_SIZE) == AYANA_SIGFRAME_MAGIC &&
        *(uint64_t *)(uintptr_t)(new_sp + AYANA_AARCH64_RT_SIGFRAME_SIZE + 8u) == (uint64_t)(uintptr_t)fake_slot);
  check("deliver: mask updated with sig + act.mask",
        (ts.virt_mask & ayana_sig_bit(AYANA_SIGUSR1)) != 0ULL &&
        (ts.virt_mask & ayana_sig_bit(AYANA_SIGUSR2)) != 0ULL &&
        (new_k_mask & AYANA_SIG_PROTECTED_MASK) == 0ULL);

  /* 6. Trampoline real_act masks async signals (no SA_NODEFER) to prevent runtime-stack nesting. */
  uint64_t expect_tramp_mask = (~AYANA_SIG_PROTECTED_MASK) & (~AYANA_SIG_UNCATCHABLE_MASK);
  check("sigaction: trampoline blocks async signals without SA_NODEFER",
        (g_last_real_sa_flags & AYANA_SA_NODEFER) == 0ULL &&
        g_last_real_sa_mask == expect_tramp_mask);

  /* 7. Distinct delivery return codes: -2 for stack fault/window overlap (SIGSEGV),
   *    0 for SIGCHLD SIG_DFL, -1 for fatal SIGTERM SIG_DFL. */
  g_fail_copy_to_user = 1;
  check("deliver: stack EFAULT -> -2 (SIGSEGV)",
        ayana_sig_deliver_aarch64(&t, &tbl, &ts, fake_slot, AYANA_SIGUSR1,
                                  &si, kuc, 0x7f00003000ULL, 134) == -2);
  g_fail_copy_to_user = 0;

  uint64_t win_sp = AYANA_STACK_POOL_ADDR_64 + 0x10000ULL;
  struct ayana_stack_t saved_alt = ts.virt_altstack;
  ts.virt_altstack.ss_flags = AYANA_SS_DISABLE;
  memcpy(kuc + AYANA_AARCH64_UC_SP_OFF, &win_sp, 8);
  check("deliver: sp in runtime window (no altstack) -> -2 (SIGSEGV, never 145)",
        ayana_sig_deliver_aarch64(&t, &tbl, &ts, fake_slot, AYANA_SIGUSR1,
                                  &si, kuc, 0x7f00003000ULL, 134) == -2);
  memcpy(kuc + AYANA_AARCH64_UC_SP_OFF, &prog_sp, 8);
  ts.virt_altstack = saved_alt;

  check("deliver: SIGCHLD SIG_DFL -> 0 (ignored)",
        ayana_sig_deliver_aarch64(&t, &tbl, &ts, fake_slot, AYANA_SIGCHLD,
                                  &si, kuc, 0x7f00003000ULL, 134) == 0);
  check("deliver: SIGTERM SIG_DFL -> -1 (fatal)",
        ayana_sig_deliver_aarch64(&t, &tbl, &ts, fake_slot, AYANA_SIGTERM,
                                  &si, kuc, 0x7f00003000ULL, 134) == -1);

  /* 8. rt_sigsuspend POSIX virt_mask swap, deferred delivery, and saved-mask restore. */
  uint64_t blk_usr1 = ayana_sig_bit(AYANA_SIGUSR1);
  ayana_sig_rt_sigprocmask(&t, &ts, AYANA_SIG_SETMASK, &blk_usr1, NULL, 8, 135);
  uint64_t sus_in = ~0ULL;
  g_last_suspend_mask = ~0ULL;
  check("sigsuspend: strips protected & saves prior virt_mask",
        ayana_sig_rt_sigsuspend(&t, &ts, &sus_in, 8, 133) == 0 &&
        (g_last_suspend_mask & (AYANA_SIG_PROTECTED_MASK | AYANA_SIG_UNCATCHABLE_MASK)) == 0ULL &&
        ts.has_saved_mask == 1u && ts.saved_virt_mask == blk_usr1);
  check("sigsuspend: finish_saved_mask restores original virt_mask when no handler runs",
        ayana_sig_finish_saved_mask(&t, &ts) == 1 &&
        ts.has_saved_mask == 0u && ts.virt_mask == blk_usr1);

  /* Signal blocked in virt_mask, unblocked ONLY by sigsuspend mask (0):
   * push deferred SIGUSR1 -> sigsuspend returns -EINTR immediately, pops SIGUSR1,
   * delivers frame whose saved uc_sigmask restores blk_usr1 on return! */
  ayana_sig_defer_push(&ts, &hdr, AYANA_SIGUSR1, &si);
  uint64_t sus_unblock = 0ULL;
  check("sigsuspend: already-deferred unblocked signal returns -EINTR with temp virt_mask",
        ayana_sig_rt_sigsuspend(&t, &ts, &sus_unblock, 8, 133) == -EINTR &&
        ts.virt_mask == 0ULL && ts.has_saved_mask == 1u && ts.saved_virt_mask == blk_usr1);
  struct ayana_deferred_sig spop;
  check("sigsuspend: deferred SIGUSR1 is now unblocked and popped",
        ayana_sig_defer_pop_unblocked(&ts, &hdr, &spop) == 1 && spop.sig == AYANA_SIGUSR1);
  memset(kuc, 0, sizeof(kuc));
  memcpy(kuc + AYANA_AARCH64_UC_SP_OFF, &prog_sp, 8);
  memcpy(kuc + AYANA_AARCH64_UC_PC_OFF, &prog_pc, 8);
  int sdr = ayana_sig_deliver_aarch64(&t, &tbl, &ts, fake_slot, spop.sig, &spop.info,
                                      kuc, 0x7f00003000ULL, 134);
  uint64_t sus_frame_sp = 0, frame_saved_mask = 0;
  memcpy(&sus_frame_sp, kuc + AYANA_AARCH64_UC_SP_OFF, 8);
  if (sus_frame_sp != 0) {
    memcpy(&frame_saved_mask,
           (const void *)(uintptr_t)(sus_frame_sp + 128u + AYANA_AARCH64_UC_SIGMASK_OFF), 8);
  }
  check("sigsuspend: delivered frame restores pre-suspend virt_mask & clears has_saved_mask",
        sdr == 1 && frame_saved_mask == blk_usr1 && ts.has_saved_mask == 0u);
  ayana_sig_rt_sigprocmask(&t, &ts, AYANA_SIG_SETMASK, &empty, NULL, 8, 135);

  /* 8b. Host unit test for runtime-window deferred delivery predicate (ayana_sig_should_defer). */
  ts.in_runtime = 1u;
  check("should_defer: in_runtime=1 -> defer",
        ayana_sig_should_defer(&t, &ts, prog_pc, prog_sp) == 1);
  ts.in_runtime = 0u;
  check("should_defer: pc in runtime window -> defer",
        ayana_sig_should_defer(&t, &ts, AYANA_WINDOW_BASE_64 + 0x100ULL, prog_sp) == 1);
  check("should_defer: sp on runtime 128KB stack -> defer",
        ayana_sig_should_defer(&t, &ts, prog_pc, AYANA_STACK_POOL_ADDR_64 + 0x10000ULL) == 1);
  check("should_defer: program pc & sp -> deliver (0)",
        ayana_sig_should_defer(&t, &ts, prog_pc, prog_sp) == 0);

  /* 9. vfork child rt_sigaction returns old_act without mutating parent sig_table. */
  struct ayana_thread vf = t;
  vf.is_vfork_child = 1u;
  struct ayana_ksigaction dfl_act = { AYANA_SIG_DFL, 0, 0, 0 };
  struct ayana_ksigaction got_old;
  memset(&got_old, 0, sizeof(got_old));
  check("vfork: rt_sigaction returns parent old_act & leaves parent table intact",
        ayana_sig_rt_sigaction(&vf, &tbl, AYANA_SIGUSR1, &dfl_act, &got_old, 8, 0x7f00002000ULL, 134) == 0 &&
        got_old.handler == 0x5500112200ULL &&
        tbl.actions[AYANA_SIGUSR1 - 1].handler == 0x5500112200ULL);
}

int main(void) {
  test_prog_seccomp();
  test_signals();
  printf("  step2b_host: %d checks, %d failures\n", g_checks, g_failures);
  printf("test_step2b_host: %s\n", g_failures == 0 ? "OK" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
