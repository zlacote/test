/*
 * Signal virtualization (execution-model 4.4, decisions B4, B6, B24, F3, F5, F6).
 */
#ifndef AYANA_SIGNALS_H
#define AYANA_SIGNALS_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/abi.h"
#include "ayana/engine.h"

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

#define AYANA_SIGFRAME_MAGIC 0x4159534652414d45ULL
#define AYANA_DEFERRED_CAP   16u

static inline uint64_t ayana_sig_bit(int sig) {
  if (sig < 1 || sig > (int)AYANA_NSIG) return 0ULL;
  return 1ULL << (uint32_t)(sig - 1);
}

#define AYANA_SIG_PROTECTED_MASK \
  ((1ULL << (AYANA_SIGSYS - 1)) | (1ULL << (AYANA_SIGSEGV - 1)) | (1ULL << (AYANA_SIGBUS - 1)))

#define AYANA_SIG_UNCATCHABLE_MASK \
  ((1ULL << (AYANA_SIGKILL - 1)) | (1ULL << (AYANA_SIGSTOP - 1)))

struct ayana_ksigaction {
  uint64_t handler;
  uint64_t flags;
  uint64_t restorer;
  uint64_t mask;
};

struct ayana_stack_t {
  uint64_t ss_sp;
  int32_t  ss_flags;
  uint32_t pad;
  uint64_t ss_size;
};

struct ayana_siginfo_raw {
  int32_t  si_signo;
  int32_t  si_errno;
  int32_t  si_code;
  uint32_t pad0;
  uint8_t  fields[112];
};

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
#define AYANA_AARCH64_RT_SIGFRAME_SIZE  (128u + AYANA_AARCH64_UC_SIZE)
#define AYANA_AARCH64_PROG_FRAME_SIZE   (AYANA_AARCH64_RT_SIGFRAME_SIZE + 16u)

struct ayana_sig_table {
  uint32_t lock;
  struct ayana_ksigaction actions[AYANA_NSIG];
};

struct ayana_deferred_sig {
  int32_t sig;
  uint32_t pad;
  struct ayana_siginfo_raw info;
};

struct ayana_thread_sig_state {
  uint64_t virt_mask;
  struct ayana_stack_t virt_altstack;
  uint32_t in_runtime;
  uint32_t deferred_head;
  uint32_t deferred_tail;
  uint32_t deferred_count;
  struct ayana_deferred_sig deferred[AYANA_DEFERRED_CAP];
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
int  ayana_sig_default_ignored(int sig);

long ayana_sig_rt_sigaction(struct ayana_thread *t,
                            struct ayana_sig_table *tbl,
                            int sig,
                            const void *user_act,
                            void *user_oact,
                            uint64_t sigsetsize,
                            uint64_t trampoline_addr,
                            long nr_rt_sigaction);

long ayana_sig_rt_sigprocmask(struct ayana_thread *t,
                              struct ayana_thread_sig_state *ts,
                              int how,
                              const void *user_set,
                              void *user_oset,
                              uint64_t sigsetsize,
                              long nr_rt_sigprocmask);

long ayana_sig_rt_sigpending(struct ayana_thread *t,
                             const struct ayana_thread_sig_state *ts,
                             void *user_set,
                             uint64_t sigsetsize,
                             long nr_rt_sigpending);

long ayana_sig_sigaltstack(struct ayana_thread *t,
                           struct ayana_thread_sig_state *ts,
                           const void *user_ss,
                           void *user_oss,
                           uint64_t user_sp);

int ayana_sig_defer_push(struct ayana_thread_sig_state *ts,
                         struct ayana_header_page *hdr,
                         int sig,
                         const struct ayana_siginfo_raw *info);

int ayana_sig_defer_pop_unblocked(struct ayana_thread_sig_state *ts,
                                  struct ayana_header_page *hdr,
                                  struct ayana_deferred_sig *out);

void ayana_sig_fill_seccomp_siginfo(struct ayana_siginfo_raw *out,
                                    int32_t syscall_nr,
                                    uint32_t arch,
                                    uint64_t call_addr,
                                    uint32_t trap_data);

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
