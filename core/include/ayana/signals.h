/*
 * Signal virtualization (execution-model 4.4, decisions B4, B6, B24, F3, F5, F6).
 *
 * Manages:
 *   - Per-process virtual signal dispositions (signals 1..64), hiding runtime
 *     handlers and trampolines from rt_sigaction queries.
 *   - Per-thread virtual signal mask, virtual sigaltstack, and deferred
 *     asynchronous signal queue while executing inside the runtime.
 *   - Exact Linux aarch64 rt_sigframe layout and frame builder so program
 *     handlers run on the program's stack/altstack after leaving the runtime,
 *     with edits to ucontext registers/pc/sigmask taking effect on return.
 */
#ifndef AYANA_SIGNALS_H
#define AYANA_SIGNALS_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/abi.h"
#include "ayana/engine.h"
#include "ayana/util.h"

#define AYANA_NSIG 64u

#define AYANA_SIGHUP    1
#define AYANA_SIGINT    2
#define AYANA_SIGQUIT   3
#define AYANA_SIGILL    4
#define AYANA_SIGTRAP   5
#define AYANA_SIGABRT   6
#define AYANA_SIGBUS    7
#define AYANA_SIGFPE    8
#define AYANA_SIGKILL   9
#define AYANA_SIGUSR1   10
#define AYANA_SIGSEGV   11
#define AYANA_SIGUSR2   12
#define AYANA_SIGPIPE   13
#define AYANA_SIGALRM   14
#define AYANA_SIGTERM   15
#define AYANA_SIGCHLD   17
#define AYANA_SIGCONT   18
#define AYANA_SIGSTOP   19
#define AYANA_SIGTSTP   20
#define AYANA_SIGTTIN   21
#define AYANA_SIGTTOU   22
#define AYANA_SIGURG    23
#define AYANA_SIGWINCH  28
#define AYANA_SIGSYS    31

#define AYANA_SIG_DFL   0ULL
#define AYANA_SIG_IGN   1ULL

#define AYANA_SA_NOCLDSTOP 0x00000001ULL
#define AYANA_SA_NOCLDWAIT 0x00000002ULL
#define AYANA_SA_SIGINFO   0x00000004ULL
#define AYANA_SA_ONSTACK   0x08000000ULL
#define AYANA_SA_RESTART   0x10000000ULL
#define AYANA_SA_NODEFER   0x40000000ULL
#define AYANA_SA_RESETHAND 0x80000000ULL

#define AYANA_SS_ONSTACK   1
#define AYANA_SS_DISABLE   2
#define AYANA_MINSIGSTKSZ  2048ULL

#define AYANA_SIG_BLOCK    0
#define AYANA_SIG_UNBLOCK  1
#define AYANA_SIG_SETMASK  2

#define AYANA_SIGFRAME_MAGIC 0x4159534652414d45ULL /* "AYSFRAME" */
#define AYANA_DEFERRED_CAP   16u

static inline uint64_t ayana_sig_bit(int sig) {
  if (sig < 1 || sig > (int)AYANA_NSIG) return 0ULL;
  return 1ULL << (uint32_t)(sig - 1);
}

/* Signals the runtime must never allow the program to block or replace in the
 * real kernel (SIGSYS for interception, SIGSEGV/SIGBUS for guarded copies). */
#define AYANA_SIG_PROTECTED_MASK \
  ((1ULL << (AYANA_SIGSYS - 1)) | (1ULL << (AYANA_SIGSEGV - 1)) | (1ULL << (AYANA_SIGBUS - 1)))

#define AYANA_SIG_UNCATCHABLE_MASK \
  ((1ULL << (AYANA_SIGKILL - 1)) | (1ULL << (AYANA_SIGSTOP - 1)))

/* Exact kernel rt_sigaction struct on 64-bit Linux (32 bytes). */
struct ayana_ksigaction {
  uint64_t handler;
  uint64_t flags;
  uint64_t restorer;
  uint64_t mask;
};

/* Exact kernel stack_t on 64-bit Linux (24 bytes). */
struct ayana_stack_t {
  uint64_t ss_sp;
  int32_t  ss_flags;
  uint32_t pad;
  uint64_t ss_size;
};

/* Exact Linux 128-byte siginfo_t container (architecture-neutral raw storage). */
struct ayana_siginfo_raw {
  int32_t  si_signo;
  int32_t  si_errno;
  int32_t  si_code;
  uint32_t pad0;
  uint8_t  fields[112];
};

/* Exact Linux aarch64 sigcontext / ucontext_t offsets (section 4.4). */
#define AYANA_AARCH64_UC_FLAGS_OFF      0u
#define AYANA_AARCH64_UC_LINK_OFF       8u
#define AYANA_AARCH64_UC_STACK_OFF      16u
#define AYANA_AARCH64_UC_SIGMASK_OFF    40u
#define AYANA_AARCH64_UC_MCONTEXT_OFF   176u
#define AYANA_AARCH64_UC_REGS_OFF       184u
#define AYANA_AARCH64_UC_SP_OFF         432u
#define AYANA_AARCH64_UC_PC_OFF         440u
#define AYANA_AARCH64_UC_PSTATE_OFF     448u
#define AYANA_AARCH64_UC_RESERVED_OFF   464u
#define AYANA_AARCH64_UC_SIZE           4560u
#define AYANA_AARCH64_RT_SIGFRAME_SIZE  (128u + AYANA_AARCH64_UC_SIZE) /* 4688 = 0x1250 */
#define AYANA_AARCH64_PROG_FRAME_SIZE   (AYANA_AARCH64_RT_SIGFRAME_SIZE + 16u) /* 4704 = 0x1260 */

/* Per-process virtual signal disposition table. */
struct ayana_sig_table {
  uint32_t lock;
  struct ayana_ksigaction actions[AYANA_NSIG]; /* index = sig - 1 */
};

/* One deferred asynchronous signal recorded while in_runtime != 0. */
struct ayana_deferred_sig {
  int32_t sig;
  uint32_t pad;
  struct ayana_siginfo_raw info;
};

/* Per-thread virtual signal state (embedded in struct ayana_thread_slot). */
struct ayana_thread_sig_state {
  uint64_t virt_mask;
  struct ayana_stack_t virt_altstack;
  uint32_t in_runtime;
  uint32_t deferred_head;
  uint32_t deferred_tail;
  uint32_t deferred_count;
  struct ayana_deferred_sig deferred[AYANA_DEFERRED_CAP];
  uint64_t saved_virt_mask;
  uint32_t has_saved_mask;
  uint32_t pad_sig;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_ksigaction) == 32, "ksigaction size");
_Static_assert(sizeof(struct ayana_stack_t) == 24, "stack_t size");
_Static_assert(sizeof(struct ayana_siginfo_raw) == 128, "siginfo_raw size");
_Static_assert(AYANA_AARCH64_RT_SIGFRAME_SIZE == 0x1250u, "rt_sigframe size");
_Static_assert((AYANA_AARCH64_PROG_FRAME_SIZE & 15u) == 0u, "prog frame 16B aligned");
#endif

void ayana_sig_table_init(struct ayana_sig_table *tbl);
void ayana_sig_thread_init(struct ayana_thread_sig_state *ts);

/* Returns 1 if default action for `sig` is to ignore (SIGCHLD, SIGURG, SIGWINCH). */
int ayana_sig_default_ignored(int sig);

/* Virtual rt_sigaction(sig, act, oact, sigsetsize).
 * `trampoline_addr` is installed in the real kernel for non-protected signals
 * when the program sets a handler. */
long ayana_sig_rt_sigaction(struct ayana_thread *t,
                            struct ayana_sig_table *tbl,
                            int sig,
                            const void *user_act,
                            void *user_oact,
                            uint64_t sigsetsize,
                            uint64_t trampoline_addr,
                            long nr_rt_sigaction);

/* Virtual rt_sigprocmask(how, set, oset, sigsetsize). */
long ayana_sig_rt_sigprocmask(struct ayana_thread *t,
                              struct ayana_thread_sig_state *ts,
                              int how,
                              const void *user_set,
                              void *user_oset,
                              uint64_t sigsetsize,
                              long nr_rt_sigprocmask);

/* Virtual rt_sigpending(set, sigsetsize): merges kernel pending + deferred queue. */
long ayana_sig_rt_sigpending(struct ayana_thread *t,
                             const struct ayana_thread_sig_state *ts,
                             void *user_set,
                             uint64_t sigsetsize,
                             long nr_rt_sigpending);

/* Virtual rt_sigsuspend(mask, sigsetsize): temporarily replaces ts->virt_mask
 * (saving the prior mask in ts->saved_virt_mask, matching Linux TIF_RESTORE_SIGMASK)
 * and strips protected signals before calling the kernel. */
long ayana_sig_rt_sigsuspend(struct ayana_thread *t,
                             struct ayana_thread_sig_state *ts,
                             const void *user_set,
                             uint64_t sigsetsize,
                             long nr_rt_sigsuspend);

/* Restore ts->saved_virt_mask if a saved mask is still pending after syscall exit
 * without entering a signal handler. Returns 1 if restored, 0 otherwise. */
int ayana_sig_finish_saved_mask(struct ayana_thread *t,
                                struct ayana_thread_sig_state *ts);

/* True if an asynchronous signal arriving at (uc_pc, uc_sp) must be deferred
 * because the thread is executing inside the runtime or on its runtime stack. */
static inline int ayana_sig_should_defer(const struct ayana_thread *t,
                                         const struct ayana_thread_sig_state *ts,
                                         uint64_t uc_pc,
                                         uint64_t uc_sp) {
  if (!t || !ts) return 0;
  if (__atomic_load_n(&ts->in_runtime, __ATOMIC_ACQUIRE) != 0u) return 1;
  if (ayana_overlaps_window(uc_pc, 4u, t->window_base, t->window_size)) return 1;
  if (ayana_overlaps_window(uc_sp, 16u, t->window_base, t->window_size)) return 1;
  return 0;
}

/* Sync kernel-inherited SIG_IGN dispositions into virtual sig_table after execve. */
void ayana_sig_sync_inherited_ign(struct ayana_thread *t,
                                  struct ayana_sig_table *tbl,
                                  long nr_rt_sigaction);

/* Virtual sigaltstack(ss, oss) checked against interrupted `user_sp`. */
long ayana_sig_sigaltstack(struct ayana_thread *t,
                           struct ayana_thread_sig_state *ts,
                           const void *user_ss,
                           void *user_oss,
                           uint64_t user_sp);

/* Queue an asynchronous signal while `in_runtime != 0`; increments
 * header->pending_exit_work atomically. Returns 1 if queued, 0 if full. */
int ayana_sig_defer_push(struct ayana_thread_sig_state *ts,
                         struct ayana_header_page *hdr,
                         int sig,
                         const struct ayana_siginfo_raw *info);

/* Pop the next unblocked deferred signal from `ts`. Returns 1 if popped. */
int ayana_sig_defer_pop_unblocked(struct ayana_thread_sig_state *ts,
                                  struct ayana_header_page *hdr,
                                  struct ayana_deferred_sig *out);

/* Build a virtual SIGSYS siginfo_t for SECCOMP_RET_TRAP (SYS_SECCOMP = 1). */
void ayana_sig_fill_seccomp_siginfo(struct ayana_siginfo_raw *out,
                                    int32_t syscall_nr,
                                    uint32_t arch,
                                    uint64_t call_addr,
                                    uint32_t trap_data);

/* Build the program's exact Linux aarch64 rt_sigframe on the program's stack
 * (or virtual sigaltstack) via guarded copy_to_user, update virtual mask and
 * SA_RESETHAND, and rewrite `kernel_uc` so returning from the current kernel
 * signal handler enters the program's handler cleanly with zero runtime stack
 * held.
 *
 * Returns:
 *   1 if frame was built and `kernel_uc` rewritten to enter program handler
 *   0 if signal is ignored (or SIG_DFL is ignore)
 *  -1 if signal should take fatal default action (SIG_DFL fatal)
 *  -2 if stack frame delivery failed (EFAULT / overflow / window overlap -> SIGSEGV)
 */
int ayana_sig_deliver_aarch64(struct ayana_thread *t,
                              struct ayana_sig_table *tbl,
                              struct ayana_thread_sig_state *ts,
                              void *slot_ptr,
                              int sig,
                              const struct ayana_siginfo_raw *info,
                              void *kernel_uc,
                              uint64_t return_stub_addr,
                              long nr_rt_sigaction);

#endif /* AYANA_SIGNALS_H */
