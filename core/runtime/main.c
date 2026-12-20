/*
 * Ayana freestanding aarch64 runtime binary entry (Milestone 1, Step 2b).
 *
 * Linked at fixed address 0x7f00000000 carrying the 1 GB runtime window as
 * zero-initialised BSS. Zero libc; zero external symbols.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <sys/ucontext.h>

#include "ayana/abi.h"
#include "ayana/alloc.h"
#include "ayana/brk.h"
#include "ayana/dispatch.h"
#include "ayana/elf_load.h"
#include "ayana/engine.h"
#include "ayana/engine_min.h"
#include "ayana/mount.h"
#include "ayana/ns_pid.h"
#include "ayana/ns_user.h"
#include "ayana/ns_uts_time.h"
#include "ayana/fd_policy.h"
#include "ayana/filter.h"
#include "ayana/keeper_ipc.h"
#include "ayana/prog_seccomp.h"
#include "ayana/shared_state.h"
#include "ayana/signals.h"
#include "ayana/token.h"
#include "ayana/stacks.h"
#include "ayana/uaccess.h"
#include "ayana/util.h"

#if defined(__aarch64__) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(siginfo_t) == 128, "aarch64 siginfo_t size");
_Static_assert(sizeof(ucontext_t) == AYANA_AARCH64_UC_SIZE, "aarch64 ucontext_t size");
_Static_assert(offsetof(ucontext_t, uc_stack) == AYANA_AARCH64_UC_STACK_OFF, "uc_stack offset");
_Static_assert(offsetof(ucontext_t, uc_sigmask) == AYANA_AARCH64_UC_SIGMASK_OFF, "uc_sigmask offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.regs) == AYANA_AARCH64_UC_REGS_OFF, "uc regs offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.sp) == AYANA_AARCH64_UC_SP_OFF, "uc sp offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.pc) == AYANA_AARCH64_UC_PC_OFF, "uc pc offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.pstate) == AYANA_AARCH64_UC_PSTATE_OFF, "uc pstate offset");
#endif

void *memcpy(void *d, const void *s, size_t n) { return ayana_memcpy(d, s, n); }
void *memmove(void *d, const void *s, size_t n) { return ayana_memmove(d, s, n); }
void *memset(void *d, int c, size_t n) { return ayana_memset(d, c, n); }

extern char ayana_gate_start[];
extern char ayana_gate_end[];
extern long ayana_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
extern void ayana_sigsys_entry(int sig, siginfo_t *si, void *uctx);
extern void ayana_sigfault_entry(int sig, siginfo_t *si, void *uctx);
extern void ayana_sig_trampoline_entry(int sig, siginfo_t *si, void *uctx);
extern void ayana_sig_return_stub(void);
extern void __attribute__((noreturn)) ayana_jump_to_program(void *sp, void *entry);
extern long ayana_clone_thread_gate(uint64_t flags, void *child_boot_sp, void *ptid,
                                    void *tls, void *ctid, struct ayana_thread_slot *child_slot);
extern void __attribute__((noreturn)) ayana_thread_exit_on_user_stack(
    long code, uint64_t user_sp, struct ayana_stack_pool *pool, struct ayana_thread_slot *slot);



#define NR_DUP3           24
#define NR_FCNTL          25
#define NR_CHDIR          49
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_WRITE          64
#define NR_PREAD64        67
#define NR_READLINKAT     78
#define NR_EXIT           93
#define NR_EXIT_GROUP     94
#define NR_TGKILL         131
#define NR_SIGALTSTACK    132
#define NR_RT_SIGACTION   134
#define NR_RT_SIGPROCMASK 135
#define NR_PRCTL          167
#define NR_SOCKET         198
#define NR_CONNECT        203
#define NR_SENDTO         206
#define NR_RECVFROM       207
#define NR_GETPID         172
#define NR_GETUID         174
#define NR_GETGID         176
#define NR_GETTID         178
#define NR_MUNMAP         215
#define NR_CLONE          220
#define NR_MMAP           222
#define NR_MPROTECT       226
#define NR_PRLIMIT64      261
#define NR_SECCOMP        277
#define NR_MEMFD_CREATE   279

#define CLONE_VM_BIT      0x00000100ULL
#define CLONE_VFORK_BIT   0x00004000ULL
#define E_AGAIN           11L
#define AYANA_FD_CEILING_CAP 65536ULL

#define AT_FDCWD_VAL       -100L
#define O_RDONLY_VAL       0L
#define O_DIRECTORY_VAL    040000L
#define O_CLOEXEC_VAL      02000000L
#define O_PATH_VAL         010000000L
#define NR_GETCWD          17
#define NR_OPENAT2         437
#define AT_PAGESZ_TAG      6ULL
#define AT_NULL_TAG        0ULL
#define PR_SET_NNP         38L
#define SECCOMP_SET_FILTER 1L
#define RLIMIT_NOFILE_ID   7L
#define E_INTR             4L

struct k_rlimit64 { uint64_t rlim_cur, rlim_max; };

/* 1 GB window mapped as part of the runtime ELF image at 0x7f00000000. */
static uint8_t g_window[AYANA_WINDOW_SIZE_64] __attribute__((aligned(16384)));

static struct ayana_alloc_pool g_alloc_pool;
static struct ayana_stack_pool g_stack_pool;
static struct ayana_syscall_mask g_platform_blocked;
static struct ayana_sock_filter g_filter_buf[512];

/* Single-threaded one-time startup scratch (keeps ayana_rt_main frame <= 512 B). */
static struct ayana_elf_info g_init_elf_info;
static struct ayana_elf_info g_init_interp_info;
static struct ayana_min_setup_cfg g_init_scfg;
static struct ayana_filter_config g_init_fcfg;
static struct ayana_state_token g_init_tok;
static char g_init_self_path[AYANA_TOKEN_PATH_MAX];
static char g_init_root_real[AYANA_TOKEN_PATH_MAX];
static char g_init_root_kreal[AYANA_TOKEN_PATH_MAX];
static char g_init_hostname[AYANA_UTS_NAME_LEN];
static char g_init_keeper_sock[AYANA_TOKEN_SOCK_MAX];
static uint32_t g_init_keeper_sock_len;
static __attribute__((noinline))
void rt_connect_and_register_keeper(struct ayana_thread_slot *slot, uint32_t op) {
  if (!slot || g_init_keeper_sock_len == 0u) return;
  struct ayana_keeper_syscalls knrs = {
      NR_SOCKET, NR_CONNECT, NR_SENDTO, NR_RECVFROM, NR_CLOSE,
  };
  if (ayana_keeper_conn_connect(&slot->keeper, g_init_keeper_sock, g_init_keeper_sock_len,
                                ayana_gate, &knrs) == 0) {
    /* Park keeper connection fd in the reserved descriptor range [floor+8..floor+63]
     * so user close()/close_range()/RLIMIT_NOFILE can never touch it (4.5, B13). */
    uint64_t floor = slot->thread.header ? slot->thread.header->reserved_fd_floor : 0u;
    if (floor > 0u) {
      long dst = (long)(floor + AYANA_RFD_KEEPER_BASE + (slot->index % 56u));
      if (slot->keeper.fd != dst &&
          ayana_gate(NR_DUP3, slot->keeper.fd, dst, O_CLOEXEC_VAL, 0, 0, 0) >= 0) {
        ayana_gate(NR_CLOSE, slot->keeper.fd, 0, 0, 0, 0, 0);
        slot->keeper.fd = (int32_t)dst;
      }
    }
    slot->thread.keeper_conn = &slot->keeper;
    if (op != 0u) {
      struct ayana_keeper_req req;
      struct ayana_keeper_rep rep;
      ayana_memset(&req, 0, sizeof(req));
      ayana_memset(&rep, 0, sizeof(rep));
      req.op = op;
      req.pid_real = slot->thread.pid_real;
      req.tid_real = slot->thread.tid_real;
      req.pid_virt = slot->thread.pid_virt;
      if (ayana_keeper_conn_rpc(&slot->keeper, &req, &rep, ayana_gate, &knrs) == 0 &&
          (op == AYANA_KOP_PROC_FORK || op == AYANA_KOP_PROC_EXEC) &&
          rep.val0 != 0ULL && rep.val0 != (uint64_t)slot->thread.pid_virt) {
        ayana_min_update_pid_virt(&slot->thread, (uint32_t)rep.val0);
      }
    }
  }
}

static struct ayana_mount_table g_init_mt;
static struct ayana_mount_scratch g_init_msc;

static const struct ayana_runtime_ops g_runtime_ops = {
    .gate = ayana_gate,
    .copy_from_user = ayana_uaccess_copy_from_user,
    .copy_to_user = ayana_uaccess_copy_to_user,
    .copy_str_from_user = ayana_uaccess_copy_str_from_user,
};

static const struct ayana_elf_syscalls g_elf_nrs = {
    .nr_pread64 = NR_PREAD64,
    .nr_mmap = NR_MMAP,
    .nr_munmap = NR_MUNMAP,
};

static void rt_write_err(const char *s) {
  ayana_gate(NR_WRITE, 2, (long)(uintptr_t)s, (long)ayana_strlen(s), 0, 0, 0);
}

static void __attribute__((noreturn)) rt_die(const char *msg) {
  rt_write_err("ayana-rt: ");
  rt_write_err(msg);
  rt_write_err("\n");
  ayana_gate(NR_EXIT_GROUP, 127, 0, 0, 0, 0, 0);
  for (;;) {}
}

/* Terminate the process with default signal death (exact WTERMSIG). */
static void __attribute__((noreturn)) rt_die_signal(int sig) {
  struct ayana_ksigaction dfl;
  ayana_memset(&dfl, 0, sizeof(dfl));
  ayana_gate(NR_RT_SIGACTION, sig, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
  uint64_t bit = ayana_sig_bit(sig);
  ayana_gate(NR_RT_SIGPROCMASK, AYANA_SIG_UNBLOCK, (long)(uintptr_t)&bit, 0, 8, 0, 0);
  long pid = ayana_gate(NR_GETPID, 0, 0, 0, 0, 0, 0);
  long tid = ayana_gate(NR_GETTID, 0, 0, 0, 0, 0, 0);
  ayana_gate(NR_TGKILL, pid, tid, sig, 0, 0, 0);
  ayana_gate(NR_EXIT_GROUP, 128 + sig, 0, 0, 0, 0, 0);
  for (;;) {}
}

static long rt_mprotect_cb(void *addr, uint64_t len, int prot) {
  return ayana_gate(NR_MPROTECT, (long)(uintptr_t)addr, (long)len, (long)prot, 0, 0, 0);
}

static int is_syscall_restartable(long nr) {
  /* Timed waits & sigsuspend never auto-restart on SA_RESTART on Linux. */
  if (nr == 22 || nr == 72 || nr == 73 || nr == 101 || nr == 115 ||
      nr == 133 || nr == 137 || nr == 441) {
    return 0;
  }
  return 1;
}

/* SIGSEGV / SIGBUS handler on the 128 KB signal/runtime stack. */
__attribute__((used))
void ayana_sigfault_c(int sig, siginfo_t *si, void *uctx_v, struct ayana_thread_slot *slot) {
  ucontext_t *uc = (ucontext_t *)uctx_v;
  uint64_t pc = (uint64_t)uc->uc_mcontext.pc;
  if (ayana_uaccess_recover(&pc)) {
    uc->uc_mcontext.pc = pc;
    return;
  }

  /* Genuine program fault: honour virtual SIGSEGV/SIGBUS disposition (B24). */
  struct ayana_thread *t = &slot->thread;
  struct ayana_sig_table *tbl = ayana_min_get_sig_table(t);
  __atomic_store_n(&slot->sig.in_runtime, 0u, __ATOMIC_RELEASE);
  if (tbl) {
    int dr = ayana_sig_deliver_aarch64(t, tbl, &slot->sig, slot, sig,
                                       (const struct ayana_siginfo_raw *)si,
                                       uc, (uint64_t)(uintptr_t)ayana_sig_return_stub,
                                       NR_RT_SIGACTION);
    if (dr == 1) return;
  }
  /* Default fatal fault: reset handler and return to faulting instruction. */
  struct ayana_ksigaction dfl;
  ayana_memset(&dfl, 0, sizeof(dfl));
  ayana_gate(NR_RT_SIGACTION, sig, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
  uint64_t bit = ayana_sig_bit(sig);
  ayana_gate(NR_RT_SIGPROCMASK, AYANA_SIG_UNBLOCK, (long)(uintptr_t)&bit, 0, 8, 0, 0);
}

/* Runtime trampoline for all program-installed signal handlers (4.4). */
__attribute__((used))
void ayana_sig_trampoline_c(int sig, siginfo_t *si, void *uctx_v, struct ayana_thread_slot *slot) {
  ucontext_t *uc = (ucontext_t *)uctx_v;
  struct ayana_thread *t = &slot->thread;

  /* Defer asynchronous signals arriving while inside the runtime -- including
   * the SIGSYS/SIGFAULT entry prologues before in_runtime=1 and return stub. */
  if (ayana_sig_should_defer(t, &slot->sig,
                             (uint64_t)uc->uc_mcontext.pc,
                             (uint64_t)uc->uc_mcontext.sp)) {
    ayana_sig_defer_push(&slot->sig, t->header, sig, (const struct ayana_siginfo_raw *)si);
    return;
  }

  struct ayana_sig_table *tbl = ayana_min_get_sig_table(t);
  if (!tbl) return;
  int dr = ayana_sig_deliver_aarch64(t, tbl, &slot->sig, slot, sig,
                                     (const struct ayana_siginfo_raw *)si,
                                     uc, (uint64_t)(uintptr_t)ayana_sig_return_stub,
                                     NR_RT_SIGACTION);
  if (dr == -2) rt_die_signal(AYANA_SIGSEGV);
  if (dr < 0) rt_die_signal(sig);
}


/*
 * First C code executed by a newly cloned thread or vfork child on its own
 * 128 KB runtime stack (4.3, 4.8, B6, B21). Returns child_entry_frame so
 * ayana_thread_child_trampoline enters ayana_sigreturn_gate directly.
 */
__attribute__((used))
uint64_t ayana_thread_child_start(struct ayana_thread_slot *slot) {
  struct ayana_thread *t = &slot->thread;
  t->tid_real = (uint32_t)ayana_gate(NR_GETTID, 0, 0, 0, 0, 0, 0);
  t->tid_virt = t->tid_real;
  t->keeper_conn = NULL;
  if (!t->is_vfork_child && g_init_keeper_sock_len > 0u) {
    rt_connect_and_register_keeper(slot, 0u);
  }
  if (t->is_vfork_child) {
    t->pid_real = (uint32_t)ayana_gate(NR_GETPID, 0, 0, 0, 0, 0, 0);
    t->pid_virt = t->pid_real;
  }

  /* Register this thread's real 128 KB sigaltstack (decision B6). */
  struct ayana_stack_t ss;
  ss.ss_sp = slot->alt_stack_base;
  ss.ss_flags = 0;
  ss.pad = 0;
  ss.ss_size = slot->alt_stack_size;
  ayana_gate(NR_SIGALTSTACK, (long)(uintptr_t)&ss, 0, 0, 0, 0, 0);

  /* Block non-protected async signals until ayana_sigreturn_gate atomically
   * switches sp/pc to program space and restores uc_sigmask (closes race window). */
  uint64_t block_async = ~AYANA_SIG_PROTECTED_MASK;
  ayana_gate(NR_RT_SIGPROCMASK, AYANA_SIG_SETMASK, (long)(uintptr_t)&block_async, 0, 8, 0, 0);
  __atomic_store_n(&slot->sig.in_runtime, 0u, __ATOMIC_RELEASE);
  return slot->child_entry_frame;
}

/*
 * Engine-owned clone / fork / vfork handler (execution-model 4.5, 4.8, B21, D6).
 * Marked noinline to keep ayana_sigsys_c stack frame bounded <= 512 B.
 */
static __attribute__((noinline))
long rt_handle_clone(struct ayana_thread_slot *slot, ucontext_t *uc, const long args[6]) {
  struct ayana_thread *t = &slot->thread;
  uint64_t flags = (uint64_t)args[0];

  /* Case A: Thread creation (CLONE_VM) or vfork (CLONE_VM | CLONE_VFORK). */
  if ((flags & CLONE_VM_BIT) != 0ULL) {
    struct ayana_thread_slot *cslot = ayana_stacks_alloc(&g_stack_pool);
    if (!cslot) return -E_AGAIN;

    int is_vfork = ((flags & CLONE_VFORK_BIT) != 0ULL) ? 1 : 0;
    cslot->thread = *t;
    cslot->thread.sig_state = &cslot->sig;
    cslot->thread.arena = &cslot->arena;
    cslot->thread.lock_depth = 0u;
    cslot->thread.is_vfork_child = (uint32_t)is_vfork;
    if (is_vfork) ayana_min_init_vfork_shadow(t, &cslot->thread.vfork);
    cslot->sig.virt_mask = slot->sig.virt_mask;
    __atomic_store_n(&cslot->sig.in_runtime, 1u, __ATOMIC_RELEASE);

    /* Build kernel-authentic rt_sigframe at the top of cslot's 128 KB stack
     * so ayana_sigreturn_gate restores all 31 GPRs, FPSIMD, PSTATE, sp, pc,
     * sigmask, and 128 KB sigaltstack with zero BTI faults. */
    uint64_t frame_addr = (cslot->rt_stack_top - AYANA_AARCH64_PROG_FRAME_SIZE) & ~15ULL;
    uint8_t *frame = (uint8_t *)(uintptr_t)frame_addr;
    ayana_memset(frame, 0, 128u);
    ayana_memcpy(frame + 128u, uc, AYANA_AARCH64_UC_SIZE);

    uint64_t zero = 0ULL;
    uint64_t child_sp = (args[1] != 0L) ? (uint64_t)args[1] : (uint64_t)uc->uc_mcontext.sp;
    uint64_t real_mask = cslot->sig.virt_mask & ~AYANA_SIG_PROTECTED_MASK;
    struct ayana_stack_t child_ss;
    child_ss.ss_sp = cslot->alt_stack_base;
    child_ss.ss_flags = 0;
    child_ss.pad = 0;
    child_ss.ss_size = cslot->alt_stack_size;

    ayana_memcpy(frame + 128u + AYANA_AARCH64_UC_REGS_OFF, &zero, sizeof(zero));
    ayana_memcpy(frame + 128u + AYANA_AARCH64_UC_SP_OFF, &child_sp, sizeof(child_sp));
    ayana_memcpy(frame + 128u + AYANA_AARCH64_UC_STACK_OFF, &child_ss, sizeof(child_ss));
    ayana_memcpy(frame + 128u + AYANA_AARCH64_UC_SIGMASK_OFF, &real_mask, sizeof(real_mask));

    cslot->child_entry_frame = frame_addr;
    uint64_t child_boot_sp = (frame_addr - 64ULL) & ~15ULL;

    long r = ayana_clone_thread_gate(flags, (void *)(uintptr_t)child_boot_sp,
                                     (void *)(uintptr_t)args[2],
                                     (void *)(uintptr_t)args[3],
                                     (void *)(uintptr_t)args[4],
                                     cslot);
    if (r > 0 && is_vfork) {
      ayana_min_record_child(t, (uint32_t)r);
    }
    if (r < 0 || is_vfork) {
      /* On CLONE_VFORK the kernel wakes the parent only after the child has
       * exec'd or exited, so reclaiming cslot here is leak-free and race-free. */
      ayana_stacks_free(&g_stack_pool, cslot);
    }
    return r;
  }

  /* Case B: fork (no CLONE_VM) -- CoW address space; clean up vanished threads in child. */
  long r = t->ops->gate(NR_CLONE, args[0], 0, args[2], args[3], args[4], 0);
  if (r > 0) {
    ayana_min_record_child(t, (uint32_t)r);
  } else if (r == 0) {
    ayana_stacks_post_fork(&g_stack_pool, slot);
    ayana_keeper_conn_close(&slot->keeper, t->ops->gate, NR_CLOSE);
    t->keeper_conn = NULL;
    t->pid_real = (uint32_t)t->ops->gate(NR_GETPID, 0, 0, 0, 0, 0, 0);
    t->pid_virt = t->pid_real;
    t->tid_real = (uint32_t)t->ops->gate(NR_GETTID, 0, 0, 0, 0, 0, 0);
    t->tid_virt = t->tid_real;
    t->is_vfork_child = 0u;
    ayana_min_post_fork(t, t->tid_real);
    rt_connect_and_register_keeper(slot, AYANA_KOP_PROC_FORK);
    slot->sig.deferred_head = 0u;
    slot->sig.deferred_tail = 0u;
    slot->sig.deferred_count = 0u;
    slot->sig.has_saved_mask = 0u;
    __atomic_store_n(&t->header->pending_exit_work, 0ULL, __ATOMIC_RELEASE);
    if (args[1] != 0L) {
      uc->uc_mcontext.sp = (uint64_t)args[1];
    }
  }
  return r;
}

static __attribute__((noinline))
int rt_deliver_deferred_on_exit(struct ayana_thread_slot *slot,
                                struct ayana_sig_table *tbl,
                                ucontext_t *uc,
                                long nr, long ret, long arg0,
                                unsigned long site, uint64_t stub_addr) {
  struct ayana_thread *t = &slot->thread;
  while (__atomic_load_n(&t->header->pending_exit_work, __ATOMIC_ACQUIRE) != 0ULL) {
    struct ayana_deferred_sig def;
    if (!tbl || !ayana_sig_defer_pop_unblocked(&slot->sig, t->header, &def)) break;
    if (ret == -E_INTR && is_syscall_restartable(nr) &&
        (tbl->actions[def.sig - 1].flags & AYANA_SA_RESTART) != 0ULL) {
      uc->uc_mcontext.regs[0] = (uint64_t)arg0;
      uc->uc_mcontext.pc = (uint64_t)site;
    }
    int dr = ayana_sig_deliver_aarch64(t, tbl, &slot->sig, slot, def.sig,
                                       &def.info, uc, stub_addr, NR_RT_SIGACTION);
    if (dr == 1) return 1;
    if (dr == -2) rt_die_signal(AYANA_SIGSEGV);
    if (dr < 0) rt_die_signal(def.sig);
  }
  return 0;
}

/* C body of SIGSYS handler on the thread's 128 KB signal/runtime stack. */
__attribute__((used))
void ayana_sigsys_c(int sig, siginfo_t *si, void *uctx_v, struct ayana_thread_slot *slot) {
  (void)sig;
  ucontext_t *uc = (ucontext_t *)uctx_v;
  long nr = (long)si->si_syscall;
  uint32_t tag = (uint32_t)si->si_errno;
  long args[6];
  for (int i = 0; i < 6; i++) args[i] = (long)uc->uc_mcontext.regs[i];
  unsigned long site = (unsigned long)uc->uc_mcontext.pc - 4UL;

  struct ayana_thread *t = &slot->thread;
  struct ayana_sig_table *tbl = ayana_min_get_sig_table(t);
  uint64_t stub_addr = (uint64_t)(uintptr_t)ayana_sig_return_stub;

  /* 1. Untagged SIGSYS (or program's own SECCOMP_RET_TRAP winning in kernel). */
  if (!ayana_is_runtime_tag(tag)) {
    __atomic_store_n(&slot->sig.in_runtime, 0u, __ATOMIC_RELEASE);
    if (tbl) {
      int dr = ayana_sig_deliver_aarch64(t, tbl, &slot->sig, slot, AYANA_SIGSYS,
                                         (const struct ayana_siginfo_raw *)si,
                                         uc, stub_addr, NR_RT_SIGACTION);
      if (dr == 1) return;
      if (dr == -2) rt_die_signal(AYANA_SIGSEGV);
    }
    rt_die_signal(AYANA_SIGSYS);
  }

  __atomic_store_n(&slot->sig.in_runtime, 1u, __ATOMIC_RELEASE);
  t->user_sp = (uint64_t)uc->uc_mcontext.sp;

  uint64_t *disp_tbl = (uint64_t *)(uintptr_t)t->header->dispatch_table;
  uint64_t target = (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR)
                        ? disp_tbl[nr]
                        : t->header->gate_entry;
  long ret = 0;
  int ran_syscall = 1;

  /* 2. Program seccomp filter evaluation (4.2, B9). */
  if (target == t->header->prog_seccomp_entry) {
    const struct ayana_prog_seccomp_state *ps = ayana_min_get_prog_seccomp(t);
    struct ayana_seccomp_data sd;
    sd.nr = (int32_t)nr;
    sd.arch = AYANA_AUDIT_ARCH_AARCH64;
    sd.instruction_pointer = (uint64_t)site;
    for (int i = 0; i < 6; i++) sd.args[i] = (uint64_t)args[i];

    uint32_t verdict = ayana_prog_seccomp_eval(ps, &sd);
    uint32_t act = verdict & AYANA_SECCOMP_RET_ACTION_FULL;
    uint32_t data = verdict & AYANA_SECCOMP_RET_DATA;

    if (act == AYANA_SECCOMP_RET_KILL_PROCESS || act == AYANA_SECCOMP_RET_KILL_THREAD) {
      __atomic_store_n(&slot->sig.in_runtime, 0u, __ATOMIC_RELEASE);
      rt_die_signal(AYANA_SIGSYS);
    } else if (act == AYANA_SECCOMP_RET_TRAP) {
      struct ayana_siginfo_raw ssi;
      ayana_sig_fill_seccomp_siginfo(&ssi, (int32_t)nr, AYANA_AUDIT_ARCH_AARCH64,
                                     (uint64_t)site + 4ULL, data);
      __atomic_store_n(&slot->sig.in_runtime, 0u, __ATOMIC_RELEASE);
      if (tbl) {
        int dr = ayana_sig_deliver_aarch64(t, tbl, &slot->sig, slot, AYANA_SIGSYS,
                                           &ssi, uc, stub_addr, NR_RT_SIGACTION);
        if (dr == 1) return;
        if (dr == -2) rt_die_signal(AYANA_SIGSEGV);
      }
      rt_die_signal(AYANA_SIGSYS);
    } else if (act == AYANA_SECCOMP_RET_ERRNO) {
      ret = -(long)(data & 0xfffu);
      ran_syscall = 0;
    } else {
      /* ALLOW / LOG: continue to base dispatch route. */
      enum ayana_dispatch_kind base_k = ayana_dispatch_base_route(
          (uint32_t)nr, t->cond_flags, t->platform_blocked);
      target = (base_k == AYANA_DISP_DIRECT) ? t->header->gate_entry : t->header->engine_entry;
    }
  }

  if (ran_syscall) {
    if (nr == NR_CLONE) {
      ret = rt_handle_clone(slot, uc, args);
    } else if (nr == NR_EXIT && !t->is_vfork_child && t->tid_real != t->pid_real) {
      ayana_keeper_conn_close(&slot->keeper, t->ops->gate, NR_CLOSE);
      ayana_thread_exit_on_user_stack(args[0], (uint64_t)uc->uc_mcontext.sp, &g_stack_pool, slot);
    } else if (target == t->header->gate_entry) {
      ret = t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
    } else {
      ret = ayana_engine_syscall(t, nr, args, site);
    }
  }
  uc->uc_mcontext.regs[0] = (uint64_t)ret;

  /* Mask async signals before leaving in_runtime when the program catches any
   * signal (or has deferred work / saved sigsuspend mask) so no trampoline can
   * fire while sp is still on our 128 KB runtime stack. Kernel rt_sigreturn
   * atomically switches sp/pc back to program space and restores uc->uc_sigmask. */
  if ((t->pub_state && __atomic_load_n(&t->pub_state->sig_caught, __ATOMIC_ACQUIRE) != 0ULL) ||
      __atomic_load_n(&t->header->pending_exit_work, __ATOMIC_ACQUIRE) != 0ULL ||
      slot->sig.has_saved_mask != 0u) {
    uint64_t blk_async = ~AYANA_SIG_PROTECTED_MASK;
    ayana_gate(NR_RT_SIGPROCMASK, AYANA_SIG_SETMASK, (long)(uintptr_t)&blk_async, 0, 8, 0, 0);
  }

  /* 3. Single-load exit work check for deferred asynchronous signals (4.4, B27).
   * Check before restoring any saved rt_sigsuspend mask so signals unblocked only
   * by the suspend mask are popped and delivered with the prior mask saved in
   * their signal frame (exact Linux TIF_RESTORE_SIGMASK semantics). */
  __atomic_store_n(&slot->sig.in_runtime, 0u, __ATOMIC_RELEASE);
  int entered_handler = 0;
  if (__atomic_load_n(&t->header->pending_exit_work, __ATOMIC_ACQUIRE) != 0ULL) {
    entered_handler = rt_deliver_deferred_on_exit(slot, tbl, uc, nr, ret, args[0], site, stub_addr);
  }
  if (!entered_handler) {
    if (slot->sig.has_saved_mask != 0u) {
      ayana_sig_finish_saved_mask(t, &slot->sig);
    }
    uint64_t real_mask = slot->sig.virt_mask & ~AYANA_SIG_PROTECTED_MASK;
    ayana_memcpy(&uc->uc_sigmask, &real_mask, sizeof(real_mask));
  }
}

static void parse_census_csv(const char *s, struct ayana_syscall_mask *m) {
  while (*s) {
    uint32_t v = 0;
    int any = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10u + (uint32_t)(*s - '0'); s++; any = 1; }
    if (any && v < AYANA_MAX_SYSCALL_NR) ayana_mask_set(m, v);
    if (*s == ',') s++;
    else if (*s) break;
  }
}

static __attribute__((noinline)) void rt_install_signals_and_seccomp(struct ayana_thread_slot *slot0, int install_filter) {
  struct ayana_stack_t ss;
  ss.ss_sp = slot0->alt_stack_base;
  ss.ss_flags = 0;
  ss.pad = 0;
  ss.ss_size = slot0->alt_stack_size;
  if (ayana_gate(NR_SIGALTSTACK, (long)(uintptr_t)&ss, 0, 0, 0, 0, 0) != 0) {
    rt_die("sigaltstack failed");
  }

  struct ayana_ksigaction sa;
  ayana_memset(&sa, 0, sizeof(sa));
  sa.handler = (uint64_t)(uintptr_t)ayana_sigfault_entry;
  sa.flags = AYANA_SA_SIGINFO | AYANA_SA_ONSTACK | AYANA_SA_NODEFER;
  if (ayana_gate(NR_RT_SIGACTION, AYANA_SIGSEGV, (long)(uintptr_t)&sa, 0, 8, 0, 0) != 0 ||
      ayana_gate(NR_RT_SIGACTION, AYANA_SIGBUS,  (long)(uintptr_t)&sa, 0, 8, 0, 0) != 0) {
    rt_die("fault handler install failed");
  }

  sa.handler = (uint64_t)(uintptr_t)ayana_sigsys_entry;
  if (ayana_gate(NR_RT_SIGACTION, AYANA_SIGSYS, (long)(uintptr_t)&sa, 0, 8, 0, 0) != 0) {
    rt_die("SIGSYS handler install failed");
  }
  uint64_t init_mask = 0ULL;
  ayana_gate(NR_RT_SIGPROCMASK, AYANA_SIG_SETMASK, 0, (long)(uintptr_t)&init_mask, 8, 0, 0);
  slot0->sig.virt_mask = init_mask & ~AYANA_SIG_UNCATCHABLE_MASK;

  uint64_t unblock = AYANA_SIG_PROTECTED_MASK;
  ayana_gate(NR_RT_SIGPROCMASK, AYANA_SIG_UNBLOCK, (long)(uintptr_t)&unblock, 0, 8, 0, 0);

  ayana_sig_sync_inherited_ign(&slot0->thread, ayana_min_get_sig_table(&slot0->thread), NR_RT_SIGACTION);

  if (!install_filter) return;

  ayana_memset(&g_init_fcfg, 0, sizeof(g_init_fcfg));
  g_init_fcfg.gate64_lo = (uint64_t)(uintptr_t)ayana_gate_start;
  g_init_fcfg.gate64_hi = (uint64_t)(uintptr_t)ayana_gate_end;
  g_init_fcfg.platform_blocked64 = &g_platform_blocked;

  int flen = ayana_filter_build(&g_init_fcfg, g_filter_buf, 512u);
  if (flen <= 0) rt_die("BPF filter build failed");

  if (ayana_gate(NR_PRCTL, PR_SET_NNP, 1, 0, 0, 0, 0) != 0) {
    rt_die("prctl NO_NEW_PRIVS failed");
  }
  struct ayana_sock_fprog fprog = {(uint16_t)flen, g_filter_buf};
  if (ayana_gate(NR_SECCOMP, SECCOMP_SET_FILTER, 0, (long)(uintptr_t)&fprog, 0, 0, 0) != 0) {
    rt_die("seccomp install failed");
  }
}


static __attribute__((noinline))
long rt_open_initial_elf(int from_token, uint64_t reserved_floor,
                         const char *target_arg, int32_t *out_interp_fd) {
  *out_interp_fd = -1;
  if (from_token) {
    if ((g_init_tok.flags & AYANA_TOK_F_HAS_INTERP) != 0u) {
      *out_interp_fd = (int32_t)(reserved_floor + AYANA_RFD_INTERP);
    }
    return (long)(reserved_floor + AYANA_RFD_TARGET);
  }
  struct ayana_mount_syscalls mnrs = { NR_OPENAT, NR_OPENAT2, NR_READLINKAT, NR_GETCWD, NR_CLOSE };
  long fd = ayana_mount_open(&g_init_mt, AT_FDCWD_VAL, target_arg,
                             (uint64_t)(O_RDONLY_VAL | O_CLOEXEC_VAL), 0ULL,
                             &g_init_msc, ayana_gate, &mnrs);
  if (fd < 0) return fd;

  /* Inspect PT_INTERP so `libayanart.so --root R /usr/bin/bash` works directly
   * without requiring ld.so on the command line (execution-model 4.1). */
  uint8_t eh[64];
  if (ayana_gate(NR_PREAD64, fd, (long)(uintptr_t)eh, 64, 0, 0, 0) == 64 &&
      eh[0] == 0x7fu && eh[1] == 'E' && eh[2] == 'L' && eh[3] == 'F' && eh[4] == 2u) {
    uint64_t phoff = 0;
    uint16_t phent = 0, phnum = 0;
    ayana_memcpy(&phoff, eh + 32, 8);
    ayana_memcpy(&phent, eh + 54, 2);
    ayana_memcpy(&phnum, eh + 56, 2);
    if (phent == 56u && phnum <= 64u) {
      for (uint16_t i = 0; i < phnum; i++) {
        uint8_t ph[56];
        if (ayana_gate(NR_PREAD64, fd, (long)(uintptr_t)ph, 56, (long)(phoff + (uint64_t)i * 56u), 0, 0) != 56) break;
        uint32_t ptype = 0;
        ayana_memcpy(&ptype, ph, 4);
        if (ptype == 3u /* PT_INTERP */) {
          uint64_t ioff = 0, isz = 0;
          ayana_memcpy(&ioff, ph + 8, 8);
          ayana_memcpy(&isz, ph + 32, 8);
          if (isz >= 2u && isz < sizeof(g_init_msc.tmp)) {
            if (ayana_gate(NR_PREAD64, fd, (long)(uintptr_t)g_init_msc.tmp, (long)isz, (long)ioff, 0, 0) == (long)isz) {
              g_init_msc.tmp[isz - 1u] = '\0';
              long ifd = ayana_mount_open(&g_init_mt, AT_FDCWD_VAL, g_init_msc.tmp,
                                          (uint64_t)(O_RDONLY_VAL | O_CLOEXEC_VAL), 0ULL,
                                          &g_init_msc, ayana_gate, &mnrs);
              if (ifd >= 0) *out_interp_fd = (int32_t)ifd;
            }
          }
          break;
        }
      }
    }
  }
  return fd;
}

__attribute__((used))
void ayana_rt_main(uint64_t *orig_sp) {
  int argc = (int)orig_sp[0];
  char **argv = (char **)(orig_sp + 1);
  char **envp = argv + argc + 1;
  char **ep = envp;
  while (*ep) ep++;
  uint64_t *auxv = (uint64_t *)(ep + 1);

  uint64_t page_size = 4096u;
  for (uint64_t *a = auxv; a[0] != AT_NULL_TAG; a += 2) {
    if (a[0] == AT_PAGESZ_TAG && a[1] != 0u) page_size = a[1];
  }

  uint64_t win_lo = (uint64_t)(uintptr_t)g_window;
  uint64_t win_hi = win_lo + sizeof(g_window);
  if (win_lo > AYANA_HEADER_ADDR_64 || AYANA_WINDOW_END_64 > win_hi) {
    rt_die("runtime window layout mismatch");
  }

  /* Deterministic reserved-descriptor ceiling: min(rlim_max, 65536) so
   * dup3 into reserved_floor works identically across Android and Linux hosts
   * without allocating multi-MB kernel fdtables. */
  struct k_rlimit64 rl = {1024u, 4096u};
  ayana_gate(NR_PRLIMIT64, 0, RLIMIT_NOFILE_ID, 0, (long)(uintptr_t)&rl, 0, 0);
  uint64_t init_cur = rl.rlim_cur;
  uint64_t fd_ceiling = rl.rlim_max;
  if (fd_ceiling > AYANA_FD_CEILING_CAP) fd_ceiling = AYANA_FD_CEILING_CAP;
  if (rl.rlim_cur < fd_ceiling) {
    struct k_rlimit64 raise_rl = {fd_ceiling, rl.rlim_max};
    ayana_gate(NR_PRLIMIT64, 0, RLIMIT_NOFILE_ID, (long)(uintptr_t)&raise_rl, 0, 0, 0);
  }
  uint64_t reserved_floor = (fd_ceiling > AYANA_RESERVED_FD_COUNT + 32ULL)
                                ? (fd_ceiling - AYANA_RESERVED_FD_COUNT)
                                : (fd_ceiling / 2ULL);

  /* Probe for a continuity state token on reserved_floor + AYANA_RFD_TOKEN
   * (execution-model 4.5, B10). Absent (-EBADF) means fresh CLI launch. */
  struct ayana_token_syscalls tok_nrs = {
      NR_MEMFD_CREATE, NR_WRITE, NR_PREAD64, NR_DUP3, NR_CLOSE,
  };
  int tok_rc = ayana_token_consume_fd(&g_init_tok, reserved_floor, ayana_gate, &tok_nrs);
  if (tok_rc < 0) rt_die("corrupt state token");
  int from_token = (tok_rc == 1);

  ayana_mask_zero(&g_platform_blocked);
  g_init_root_real[0] = '\0';
  g_init_root_kreal[0] = '\0';
  g_init_hostname[0] = '\0';
  const char *state_path = NULL;
  uint32_t keeper_len = 0u;
  int32_t root_fd = -1;
  int as_pid1 = 0;
  uint32_t init_virt_uid = 0u;
  int argi = 0;

  if (from_token) {
    g_platform_blocked = g_init_tok.platform_blocked;
    ayana_memcpy(g_init_self_path, g_init_tok.self_rt_path, AYANA_TOKEN_PATH_MAX);
    if ((g_init_tok.flags & AYANA_TOK_F_HAS_ROOT) != 0u) {
      ayana_memcpy(g_init_root_real, g_init_tok.root_real, AYANA_TOKEN_PATH_MAX);
      ayana_memcpy(g_init_root_kreal, g_init_tok.root_kreal, AYANA_TOKEN_PATH_MAX);
      root_fd = (int32_t)(reserved_floor + AYANA_RFD_ROOT);
      ayana_gate(NR_FCNTL, root_fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */, 0, 0, 0);
    }
    if ((g_init_tok.flags & AYANA_TOK_F_HAS_KEEPER) != 0u &&
        g_init_tok.keeper_sock_len <= AYANA_TOKEN_SOCK_MAX) {
      ayana_memcpy(g_init_keeper_sock, g_init_tok.keeper_sock_path, g_init_tok.keeper_sock_len);
      keeper_len = g_init_tok.keeper_sock_len;
    }
    argi = 0;
  } else {
    argi = 1;
    while (argi < argc) {
      if (ayana_strcmp(argv[argi], "--census") == 0 && argi + 1 < argc) {
        parse_census_csv(argv[argi + 1], &g_platform_blocked);
        argi += 2;
      } else if (ayana_strcmp(argv[argi], "--root") == 0 && argi + 1 < argc) {
        size_t rn = ayana_strnlen(argv[argi + 1], sizeof(g_init_root_real) - 1u);
        ayana_memcpy(g_init_root_real, argv[argi + 1], rn);
        g_init_root_real[rn] = '\0';
        argi += 2;
      } else if (ayana_strcmp(argv[argi], "--hostname") == 0 && argi + 1 < argc) {
        size_t hn = ayana_strnlen(argv[argi + 1], sizeof(g_init_hostname) - 1u);
        ayana_memcpy(g_init_hostname, argv[argi + 1], hn);
        g_init_hostname[hn] = '\0';
        argi += 2;
      } else if (ayana_strcmp(argv[argi], "--pid1") == 0) {
        as_pid1 = 1;
        argi++;
      } else if (ayana_strcmp(argv[argi], "--uid") == 0 && argi + 1 < argc) {
        const char *us = argv[argi + 1];
        uint32_t uv = 0u;
        while (*us >= '0' && *us <= '9') { uv = uv * 10u + (uint32_t)(*us - '0'); us++; }
        init_virt_uid = uv;
        argi += 2;
      } else if (ayana_strcmp(argv[argi], "--state") == 0 && argi + 1 < argc) {
        state_path = argv[argi + 1];
        argi += 2;
      } else if (ayana_strcmp(argv[argi], "--keeper") == 0 && argi + 1 < argc) {
        const char *ks = argv[argi + 1];
        size_t kl = ayana_strnlen(ks, AYANA_TOKEN_SOCK_MAX);
        if (kl > 0u) {
          ayana_memcpy(g_init_keeper_sock, ks, kl);
          if (ks[0] == '@') g_init_keeper_sock[0] = '\0';
          keeper_len = (uint32_t)kl;
        }
        argi += 2;
      } else if (ayana_strcmp(argv[argi], "--") == 0) {
        argi++;
        break;
      } else {
        break;
      }
    }
    if (argi >= argc) rt_die("usage: ayana-rt [--root DIR] [--census nr,...] ELF [ARGS...]");

    long sl = ayana_gate(NR_READLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)"/proc/self/exe",
                         (long)(uintptr_t)g_init_self_path, (long)(sizeof(g_init_self_path) - 1u), 0, 0);
    g_init_self_path[(sl > 0) ? sl : 0] = '\0';

    if (g_init_root_real[0] != '\0') {
      long rfd = ayana_gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)g_init_root_real,
                            O_PATH_VAL | O_DIRECTORY_VAL | O_CLOEXEC_VAL, 0, 0, 0);
      if (rfd < 0) rt_die("cannot open --root directory");
      long dst_rfd = (long)(reserved_floor + AYANA_RFD_ROOT);
      if (ayana_gate(NR_DUP3, rfd, dst_rfd, O_CLOEXEC_VAL, 0, 0, 0) < 0) {
        rt_die("cannot park root_fd");
      }
      ayana_gate(NR_CLOSE, rfd, 0, 0, 0, 0, 0);
      root_fd = (int32_t)dst_rfd;

      /* Query kernel canonical path of root_fd for reverse translation. */
      char fdp[32];
      ayana_memcpy(fdp, "/proc/self/fd/", 14u);
      char dig[16];
      int dt = 0;
      uint64_t uv = (uint64_t)root_fd;
      do { dig[dt++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv > 0u && dt < 15);
      int pos = 14;
      while (dt > 0) fdp[pos++] = dig[--dt];
      fdp[pos] = '\0';
      long kl = ayana_gate(NR_READLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)fdp,
                           (long)(uintptr_t)g_init_root_kreal, (long)(sizeof(g_init_root_kreal) - 1u), 0, 0);
      g_init_root_kreal[(kl > 0) ? kl : 0] = '\0';
      /* Enter container root so initial relative paths resolve inside rootfs, not host cwd. */
      ayana_gate(NR_CHDIR, (long)(uintptr_t)g_init_root_real, 0, 0, 0, 0, 0);
    }
  }
  ayana_mount_init(&g_init_mt, g_init_root_real, g_init_root_kreal, root_fd);

  struct ayana_header_page *hdr = (struct ayana_header_page *)(uintptr_t)AYANA_HEADER_ADDR_64;
  struct ayana_proc_public *pub = (struct ayana_proc_public *)(uintptr_t)AYANA_PUBLIC_STATE_ADDR_64;
  uint64_t *own_tbl = (uint64_t *)(uintptr_t)AYANA_DISPATCH_ADDR_64;
  uint64_t *bell_tbl = (uint64_t *)(uintptr_t)AYANA_DOORBELL_ADDR_64;

  ayana_memset(hdr, 0, sizeof(*hdr));
  ayana_memset(pub, 0, sizeof(*pub));
  hdr->magic = AYANA_HEADER_MAGIC;
  hdr->version = AYANA_HEADER_VERSION;
  hdr->own_dispatch_table = (uint64_t)(uintptr_t)own_tbl;
  hdr->dispatch_table = hdr->own_dispatch_table;
  hdr->gate_entry = 1u;
  hdr->desc_limit_entry = 2u;
  hdr->desc_mgmt_entry = 3u;
  hdr->sock_fast_entry = 4u;
  hdr->engine_entry = 5u;
  hdr->prog_seccomp_entry = 6u;
  hdr->doorbell_entry = 7u;

  ayana_alloc_pool_init(&g_alloc_pool, (void *)(uintptr_t)AYANA_ARENA_ADDR_64, AYANA_ARENA_SIZE_64);
  if (ayana_stacks_init(&g_stack_pool, AYANA_STACK_POOL_ADDR_64, AYANA_STACK_POOL_SIZE_64,
                        rt_mprotect_cb, &g_alloc_pool) != 0) {
    rt_die("stack pool init failed");
  }
  struct ayana_thread_slot *slot0 = ayana_stacks_alloc(&g_stack_pool);
  if (!slot0) rt_die("slot0 alloc failed");

  int32_t interp_fd = -1;
  long elf_fd = rt_open_initial_elf(from_token, reserved_floor, argv[argi], &interp_fd);
  if (elf_fd < 0) rt_die("cannot open target ELF");

  ayana_memset(&g_init_elf_info, 0, sizeof(g_init_elf_info));
  uint64_t full_win_size = ayana_align_up(win_hi - AYANA_WINDOW_BASE_64, page_size);
  long lr = ayana_elf_load_fd((int)elf_fd, page_size,
                              AYANA_WINDOW_BASE_64, full_win_size,
                              ayana_gate, &g_elf_nrs, &g_init_elf_info);
  ayana_gate(NR_CLOSE, elf_fd, 0, 0, 0, 0, 0);
  if (lr != 0) rt_die("ELF load failed");

  uint64_t at_base = 0u;
  uint64_t jump_entry = g_init_elf_info.entry;
  if (interp_fd >= 0) {
    ayana_memset(&g_init_interp_info, 0, sizeof(g_init_interp_info));
    lr = ayana_elf_load_fd((int)interp_fd, page_size,
                           AYANA_WINDOW_BASE_64, full_win_size,
                           ayana_gate, &g_elf_nrs, &g_init_interp_info);
    ayana_gate(NR_CLOSE, interp_fd, 0, 0, 0, 0, 0);
    if (lr != 0) rt_die("ELF interpreter load failed");
    at_base = g_init_interp_info.load_bias;
    jump_entry = g_init_interp_info.entry;
  }

  int32_t shstate_fd = -1;
  if (from_token && (g_init_tok.flags & AYANA_TOK_F_HAS_STATE) != 0u) {
    shstate_fd = (int32_t)(reserved_floor + AYANA_RFD_STATE);
    ayana_gate(NR_FCNTL, shstate_fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */, 0, 0, 0);
  } else if (state_path) {
    long sfd = ayana_gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)state_path,
                          O_RDONLY_VAL | O_CLOEXEC_VAL, 0, 0, 0);
    if (sfd >= 0) {
      long rfd_s = (long)(reserved_floor + AYANA_RFD_STATE);
      if (ayana_gate(NR_DUP3, sfd, rfd_s, O_CLOEXEC_VAL, 0, 0, 0) >= 0) {
        shstate_fd = (int32_t)rfd_s;
      }
      ayana_gate(NR_CLOSE, sfd, 0, 0, 0, 0, 0);
    }
  }

  struct ayana_thread *t = &slot0->thread;
  t->ops = &g_runtime_ops;
  t->header = hdr;
  t->pub_state = pub;
  t->platform_blocked = &g_platform_blocked;
  t->dispatch_table = own_tbl;
  t->window_base = AYANA_WINDOW_BASE_64;
  t->window_size = full_win_size;
  t->sig_state = &slot0->sig;
  t->arena = &slot0->arena;
  t->page_size = (uint32_t)page_size;
  t->pid_real = (uint32_t)ayana_gate(NR_GETPID, 0, 0, 0, 0, 0, 0);
  t->pid_virt = (from_token && g_init_tok.pid_virt != 0u)
                    ? g_init_tok.pid_virt
                    : (as_pid1 ? 1u : t->pid_real);
  t->tid_real = (uint32_t)ayana_gate(NR_GETTID, 0, 0, 0, 0, 0, 0);
  t->tid_virt = (t->pid_virt == 1u) ? 1u : t->tid_real;
  if (t->pid_virt == 1u) {
    ayana_pid_enable_subreaper(ayana_gate, NR_PRCTL);
  }

  ayana_memset(&g_init_scfg, 0, sizeof(g_init_scfg));
  g_init_scfg.pool = &g_alloc_pool;
  g_init_scfg.arena = &slot0->arena;
  g_init_scfg.brk_base = g_init_elf_info.brk_base;
  g_init_scfg.real_nofile_max = fd_ceiling;
  g_init_scfg.init_nofile_cur = from_token ? g_init_tok.rlimit_nofile_cur : init_cur;
  g_init_scfg.init_nofile_max = from_token ? g_init_tok.rlimit_nofile_max : 0u;
  g_init_scfg.gate64_lo = (uint64_t)(uintptr_t)ayana_gate_start;
  g_init_scfg.gate64_hi = (uint64_t)(uintptr_t)ayana_gate_end;
  g_init_scfg.sig_trampoline_addr = (uint64_t)(uintptr_t)ayana_sig_trampoline_entry;
  g_init_scfg.sig_return_stub_addr = (uint64_t)(uintptr_t)ayana_sig_return_stub;
  g_init_scfg.disp_targets.direct = hdr->gate_entry;
  g_init_scfg.disp_targets.desc_limit = hdr->desc_limit_entry;
  g_init_scfg.disp_targets.desc_mgmt = hdr->desc_mgmt_entry;
  g_init_scfg.disp_targets.sock_fast = hdr->sock_fast_entry;
  g_init_scfg.disp_targets.engine = hdr->engine_entry;
  g_init_scfg.disp_targets.prog_seccomp = hdr->prog_seccomp_entry;
  g_init_scfg.self_rt_path = g_init_self_path;
  g_init_scfg.vexec_path = from_token ? g_init_tok.vexec_path : argv[argi];
  g_init_scfg.root_real = g_init_root_real;
  g_init_scfg.root_kreal = g_init_root_kreal;
  g_init_scfg.chroot_prefix = from_token ? g_init_tok.chroot_prefix : "/";
  g_init_scfg.root_fd = root_fd;
  g_init_scfg.uts_nodename = from_token ? g_init_tok.uts_nodename : g_init_hostname;
  g_init_scfg.uts_domainname = from_token ? g_init_tok.uts_domainname : "(none)";
  g_init_scfg.time_mono_off_ns = from_token ? g_init_tok.time_mono_off_ns : 0;
  g_init_scfg.time_boot_off_ns = from_token ? g_init_tok.time_boot_off_ns : 0;
  g_init_scfg.time_real_off_ns = from_token ? g_init_tok.time_real_off_ns : 0;
  g_init_scfg.real_uid = (uint32_t)ayana_gate(NR_GETUID, 0, 0, 0, 0, 0, 0);
  g_init_scfg.real_gid = (uint32_t)ayana_gate(NR_GETGID, 0, 0, 0, 0, 0, 0);
  g_init_scfg.has_tok_creds = (uint32_t)from_token;
  g_init_scfg.ruid = from_token ? g_init_tok.ruid : init_virt_uid;
  g_init_scfg.euid = from_token ? g_init_tok.euid : init_virt_uid;
  g_init_scfg.suid = from_token ? g_init_tok.suid : init_virt_uid;
  g_init_scfg.fsuid = from_token ? g_init_tok.fsuid : init_virt_uid;
  g_init_scfg.rgid = from_token ? g_init_tok.rgid : init_virt_uid;
  g_init_scfg.egid = from_token ? g_init_tok.egid : init_virt_uid;
  g_init_scfg.sgid = from_token ? g_init_tok.sgid : init_virt_uid;
  g_init_scfg.fsgid = from_token ? g_init_tok.fsgid : init_virt_uid;
  g_init_scfg.cap_eff = from_token ? g_init_tok.cap_eff : 0ULL;
  g_init_scfg.cap_prm = from_token ? g_init_tok.cap_prm : 0ULL;
  g_init_scfg.cap_inh = from_token ? g_init_tok.cap_inh : 0ULL;
  g_init_scfg.ppid_virt = from_token ? g_init_tok.ppid_virt : 0u;
  g_init_scfg.pgid_virt = from_token ? g_init_tok.pgid_virt : t->pid_virt;
  g_init_scfg.sid_virt = from_token ? g_init_tok.sid_virt : t->pid_virt;
  g_init_scfg.keeper_sock_path = g_init_keeper_sock;
  g_init_scfg.keeper_sock_len = keeper_len;
  g_init_scfg.shstate_fd = shstate_fd;
  g_init_scfg.init_no_new_privs = from_token ? g_init_tok.virt_no_new_privs : 0u;
  g_init_scfg.init_dumpable = from_token ? g_init_tok.virt_dumpable : 1u;
  g_init_scfg.generation = from_token ? g_init_tok.generation : 0u;

  ayana_engine_init(t, -1);
  ayana_min_engine_setup(t, &g_init_scfg);
  g_init_keeper_sock_len = keeper_len;
  if (shstate_fd >= 0) {
    ayana_min_attach_shstate(t, shstate_fd, page_size);
  }
  if (keeper_len > 0u) {
    rt_connect_and_register_keeper(slot0, from_token ? AYANA_KOP_PROC_EXEC : AYANA_KOP_PROC_FORK);
    if (from_token) ayana_min_sync_vfd_cond(t);
  }
  ayana_dispatch_fill(own_tbl, t->cond_flags, &g_platform_blocked, &g_init_scfg.disp_targets);
  ayana_dispatch_fill_doorbell(bell_tbl, hdr->doorbell_entry);

  int need_filter = !(from_token && (g_init_tok.flags & AYANA_TOK_F_FILTER_INSTALLED) != 0u);
  rt_install_signals_and_seccomp(slot0, need_filter);

  uint64_t vec_bytes = 65536u;
  void *stack_slot = (void *)(uintptr_t)(((uint64_t)(uintptr_t)orig_sp - 16384u - vec_bytes) & ~15ULL);
  int set_sec = (from_token && (g_init_tok.flags & AYANA_TOK_F_SET_SECURE) != 0u) ? 1 : 0;
  void *new_sp = ayana_elf_build_stack(stack_slot, vec_bytes,
                                       argc - argi, argv + argi, envp, auxv,
                                       &g_init_elf_info, at_base, set_sec, 1);
  if (!new_sp) rt_die("initial stack build failed");

  ayana_jump_to_program(new_sp, (void *)(uintptr_t)jump_entry);
}
