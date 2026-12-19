/*
 * Ayana freestanding aarch64 runtime binary entry (Milestone 1, Step 2a).
 *
 * Linked at fixed address 0x7f00000000 carrying the 1 GB runtime window as
 * zero-initialised BSS so the kernel reserves the entire window at exec
 * before placing the vDSO or any top-down mapping (decision B15, B22).
 *
 * Zero libc; zero external symbols.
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
#include "ayana/fd_policy.h"
#include "ayana/filter.h"
#include "ayana/stacks.h"
#include "ayana/uaccess.h"
#include "ayana/util.h"

#if defined(__aarch64__) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(ucontext_t, uc_mcontext.regs) == 184, "aarch64 ucontext regs offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.pc) == 440, "aarch64 ucontext pc offset");
#endif

/* Compiler-emitted fallback symbols (forward to freestanding util). */
void *memcpy(void *d, const void *s, size_t n) { return ayana_memcpy(d, s, n); }
void *memmove(void *d, const void *s, size_t n) { return ayana_memmove(d, s, n); }
void *memset(void *d, int c, size_t n) { return ayana_memset(d, c, n); }

extern char ayana_gate_start[];
extern char ayana_gate_end[];
extern long ayana_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
extern void ayana_sigsys_entry(int sig, siginfo_t *si, void *uctx);
extern void __attribute__((noreturn)) ayana_jump_to_program(void *sp, void *entry);

extern void ayana_min_engine_setup(struct ayana_thread *t,
                                   struct ayana_alloc_pool *pool,
                                   struct ayana_arena *arena,
                                   uint64_t brk_base,
                                   uint64_t real_nofile_max,
                                   uint64_t init_nofile_cur);

/* Linux aarch64 syscall numbers used during bootstrap. */
#define NR_OPENAT        56
#define NR_CLOSE         57
#define NR_WRITE         64
#define NR_PREAD64       67
#define NR_EXIT_GROUP    94
#define NR_SIGALTSTACK   132
#define NR_RT_SIGACTION  134
#define NR_RT_SIGPROCMASK 135
#define NR_PRCTL         167
#define NR_GETPID        172
#define NR_GETTID        178
#define NR_MUNMAP        215
#define NR_MMAP          222
#define NR_MPROTECT      226
#define NR_PRLIMIT64     261
#define NR_SECCOMP       277

#define AT_FDCWD_VAL     -100L
#define O_RDONLY_VAL     0L
#define O_CLOEXEC_VAL    02000000L
#define AT_PAGESZ_TAG    6ULL
#define AT_NULL_TAG      0ULL
#define PR_SET_NNP       38L
#define SECCOMP_SET_FILTER 1L
#define RLIMIT_NOFILE_ID 7L

#define SA_SIGINFO_BIT   0x00000004UL
#define SA_ONSTACK_BIT   0x08000000UL
#define SA_NODEFER_BIT   0x40000000UL

struct k_sigaction {
  void *handler;
  uint64_t flags;
  void *restorer;
  uint64_t mask;
};

struct k_stack {
  void *ss_sp;
  int32_t ss_flags;
  uint32_t pad;
  uint64_t ss_size;
};

struct k_rlimit64 {
  uint64_t rlim_cur;
  uint64_t rlim_max;
};

/* 1 GB window mapped as part of the runtime ELF image at 0x7f00000000. */
static uint8_t g_window[AYANA_WINDOW_SIZE_64] __attribute__((aligned(16384)));

static struct ayana_alloc_pool g_alloc_pool;
static struct ayana_stack_pool g_stack_pool;
static struct ayana_syscall_mask g_platform_blocked;
static struct ayana_sock_filter g_filter_buf[512];

static const struct ayana_runtime_ops g_runtime_ops = {
    .gate = ayana_gate,
    .copy_from_user = ayana_uaccess_copy_from_user,
    .copy_to_user = ayana_uaccess_copy_to_user,
    .copy_str_from_user = ayana_uaccess_copy_str_from_user,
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

static long rt_mprotect_cb(void *addr, uint64_t len, int prot) {
  return ayana_gate(NR_MPROTECT, (long)(uintptr_t)addr, (long)len, (long)prot, 0, 0, 0);
}

/* SIGSEGV / SIGBUS handler on alternate signal stack: recovers guarded copies. */
static void rt_sigfault_handler(int sig, siginfo_t *si, void *uctx_v) {
  (void)si;
  ucontext_t *uc = (ucontext_t *)uctx_v;
  uint64_t pc = (uint64_t)uc->uc_mcontext.pc;
  if (ayana_uaccess_recover(&pc)) {
    uc->uc_mcontext.pc = pc;
    return;
  }
  /* Genuine program fault: restore default disposition and re-raise. */
  struct k_sigaction dfl;
  ayana_memset(&dfl, 0, sizeof(dfl));
  ayana_gate(NR_RT_SIGACTION, sig, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
  uint64_t mask = 1ULL << (sig - 1);
  ayana_gate(NR_RT_SIGPROCMASK, 1 /* SIG_UNBLOCK */, (long)(uintptr_t)&mask, 0, 8, 0, 0);
}

/* C body of SIGSYS handler, called on the thread's 64 KB runtime stack. */
__attribute__((used))
void ayana_sigsys_c(int sig, siginfo_t *si, void *uctx_v, struct ayana_thread_slot *slot) {
  (void)sig;
  ucontext_t *uc = (ucontext_t *)uctx_v;
  long nr = (long)si->si_syscall;
  uint32_t tag = (uint32_t)si->si_errno;
  long args[6];
  for (int i = 0; i < 6; i++) args[i] = (long)uc->uc_mcontext.regs[i];
  unsigned long site = (unsigned long)uc->uc_mcontext.pc - 4UL;

  if (!ayana_is_runtime_tag(tag)) {
    /* Untagged SIGSYS: belongs to program's own filter (full virt in Step 2b). */
    uc->uc_mcontext.regs[0] = (uint64_t)(long)(-38);
    return;
  }

  struct ayana_thread *t = &slot->thread;
  uint64_t *tbl = (uint64_t *)(uintptr_t)t->header->dispatch_table;
  uint64_t target = (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR)
                        ? tbl[nr]
                        : t->header->gate_entry;
  long ret;
  if (target == t->header->gate_entry) {
    ret = t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
  } else {
    ret = ayana_engine_syscall(t, nr, args, site);
  }
  uc->uc_mcontext.regs[0] = (uint64_t)ret;
}

static void parse_census_csv(const char *s, struct ayana_syscall_mask *m) {
  while (*s) {
    uint32_t v = 0;
    int any = 0;
    while (*s >= '0' && *s <= '9') {
      v = v * 10u + (uint32_t)(*s - '0');
      s++;
      any = 1;
    }
    if (any && v < AYANA_MAX_SYSCALL_NR) ayana_mask_set(m, v);
    if (*s == ',') s++;
    else if (*s) break;
  }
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

  /* Verify fixed runtime window bounds before touching fixed offsets. */
  uint64_t win_lo = (uint64_t)(uintptr_t)g_window;
  uint64_t win_hi = win_lo + sizeof(g_window);
  if (win_lo > AYANA_HEADER_ADDR_64 || AYANA_WINDOW_END_64 > win_hi) {
    rt_die("runtime window layout mismatch");
  }

  /* Parse Step 2a standalone CLI options (--census a,b,c) before program path. */
  ayana_mask_zero(&g_platform_blocked);
  int argi = 1;
  while (argi < argc) {
    if (ayana_strcmp(argv[argi], "--census") == 0 && argi + 1 < argc) {
      parse_census_csv(argv[argi + 1], &g_platform_blocked);
      argi += 2;
    } else if (ayana_strcmp(argv[argi], "--") == 0) {
      argi++;
      break;
    } else {
      break;
    }
  }
  if (argi >= argc) rt_die("usage: ayana-rt [--census nr,...] ELF [ARGS...]");

  /* 1. Initialise fixed ABI structures inside the 1 GB runtime window. */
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

  /* 2. Initialise engine arena pool and lock-free thread stack pool. */
  ayana_alloc_pool_init(&g_alloc_pool, (void *)(uintptr_t)AYANA_ARENA_ADDR_64, AYANA_ARENA_SIZE_64);
  if (ayana_stacks_init(&g_stack_pool, AYANA_STACK_POOL_ADDR_64, AYANA_STACK_POOL_SIZE_64,
                        rt_mprotect_cb, &g_alloc_pool) != 0) {
    rt_die("stack pool init failed");
  }
  struct ayana_thread_slot *slot0 = ayana_stacks_alloc(&g_stack_pool);
  if (!slot0) rt_die("slot0 alloc failed");

  /* 3. Pin real RLIMIT_NOFILE soft == hard so runtime always keeps reserved fds. */
  struct k_rlimit64 rl = {1024u, 4096u};
  ayana_gate(NR_PRLIMIT64, 0, RLIMIT_NOFILE_ID, 0, (long)(uintptr_t)&rl, 0, 0);
  uint64_t init_cur = rl.rlim_cur;
  if (rl.rlim_cur < rl.rlim_max) {
    struct k_rlimit64 raise_rl = {rl.rlim_max, rl.rlim_max};
    ayana_gate(NR_PRLIMIT64, 0, RLIMIT_NOFILE_ID, (long)(uintptr_t)&raise_rl, 0, 0, 0);
  }

  /* 4. Open target ELF before seccomp/load (by fd, decision B16). */
  long elf_fd = ayana_gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)argv[argi],
                           O_RDONLY_VAL | O_CLOEXEC_VAL, 0, 0, 0);
  if (elf_fd < 0) rt_die("cannot open target ELF");

  struct ayana_elf_syscalls elf_nrs = {
      .nr_pread64 = NR_PREAD64,
      .nr_mmap = NR_MMAP,
      .nr_munmap = NR_MUNMAP,
  };
  struct ayana_elf_info elf_info;
  ayana_memset(&elf_info, 0, sizeof(elf_info));
  long lr = ayana_elf_load_fd((int)elf_fd, page_size,
                              AYANA_WINDOW_BASE_64, AYANA_WINDOW_SIZE_64,
                              ayana_gate, &elf_nrs, &elf_info);
  ayana_gate(NR_CLOSE, elf_fd, 0, 0, 0, 0, 0);
  if (lr != 0) rt_die("ELF load failed");

  /* 5. Wire thread context, engine, and dispatch tables. */
  struct ayana_thread *t = &slot0->thread;
  t->ops = &g_runtime_ops;
  t->header = hdr;
  t->pub_state = pub;
  t->platform_blocked = &g_platform_blocked;
  t->dispatch_table = own_tbl;
  t->window_base = AYANA_WINDOW_BASE_64;
  t->window_size = ayana_align_up(win_hi - AYANA_WINDOW_BASE_64, page_size);
  t->page_size = (uint32_t)page_size;
  t->pid_real = (uint32_t)ayana_gate(NR_GETPID, 0, 0, 0, 0, 0, 0);
  t->pid_virt = t->pid_real;
  t->tid_real = (uint32_t)ayana_gate(NR_GETTID, 0, 0, 0, 0, 0, 0);
  t->tid_virt = t->tid_real;

  ayana_engine_init(t, -1);
  ayana_min_engine_setup(t, &g_alloc_pool, &slot0->arena,
                         elf_info.brk_base, rl.rlim_max, init_cur);

  struct ayana_dispatch_targets dt = {
      .direct       = hdr->gate_entry,
      .desc_limit   = hdr->desc_limit_entry,
      .desc_mgmt    = hdr->desc_mgmt_entry,
      .sock_fast    = hdr->sock_fast_entry,
      .engine       = hdr->engine_entry,
      .prog_seccomp = hdr->prog_seccomp_entry,
  };
  ayana_dispatch_fill(own_tbl, t->cond_flags, &g_platform_blocked, &dt);
  ayana_dispatch_fill_doorbell(bell_tbl, hdr->doorbell_entry);

  /* 6. Install slot0's alternate signal stack and runtime signal handlers. */
  struct k_stack ss;
  ss.ss_sp = (void *)(uintptr_t)slot0->alt_stack_base;
  ss.ss_flags = 0;
  ss.pad = 0;
  ss.ss_size = slot0->alt_stack_size;
  if (ayana_gate(NR_SIGALTSTACK, (long)(uintptr_t)&ss, 0, 0, 0, 0, 0) != 0) {
    rt_die("sigaltstack failed");
  }

  struct k_sigaction sa;
  ayana_memset(&sa, 0, sizeof(sa));
  sa.handler = (void *)rt_sigfault_handler;
  sa.flags = SA_SIGINFO_BIT | SA_ONSTACK_BIT | SA_NODEFER_BIT;
  if (ayana_gate(NR_RT_SIGACTION, 11 /* SIGSEGV */, (long)(uintptr_t)&sa, 0, 8, 0, 0) != 0 ||
      ayana_gate(NR_RT_SIGACTION, 7  /* SIGBUS */,  (long)(uintptr_t)&sa, 0, 8, 0, 0) != 0) {
    rt_die("fault handler install failed");
  }

  sa.handler = (void *)ayana_sigsys_entry;
  if (ayana_gate(NR_RT_SIGACTION, 31 /* SIGSYS */, (long)(uintptr_t)&sa, 0, 8, 0, 0) != 0) {
    rt_die("SIGSYS handler install failed");
  }
  uint64_t unblock = (1ULL << 30) | (1ULL << 10) | (1ULL << 6);
  ayana_gate(NR_RT_SIGPROCMASK, 1 /* SIG_UNBLOCK */, (long)(uintptr_t)&unblock, 0, 8, 0, 0);

  /* 7. Build and install generated seccomp BPF filter. */
  struct ayana_filter_config fcfg;
  ayana_memset(&fcfg, 0, sizeof(fcfg));
  fcfg.gate64_lo = (uint64_t)(uintptr_t)ayana_gate_start;
  fcfg.gate64_hi = (uint64_t)(uintptr_t)ayana_gate_end;
  fcfg.platform_blocked64 = &g_platform_blocked;

  int flen = ayana_filter_build(&fcfg, g_filter_buf, 512u);
  if (flen <= 0) rt_die("BPF filter build failed");

  if (ayana_gate(NR_PRCTL, PR_SET_NNP, 1, 0, 0, 0, 0) != 0) {
    rt_die("prctl NO_NEW_PRIVS failed");
  }
  struct ayana_sock_fprog fprog = {(uint16_t)flen, g_filter_buf};
  if (ayana_gate(NR_SECCOMP, SECCOMP_SET_FILTER, 0, (long)(uintptr_t)&fprog, 0, 0, 0) != 0) {
    rt_die("seccomp install failed");
  }

  /* 8. Build initial Linux stack on the kernel's [stack] below orig_sp and jump. */
  uint64_t vec_bytes = 65536u;
  void *stack_slot = (void *)(uintptr_t)(((uint64_t)(uintptr_t)orig_sp - 16384u - vec_bytes) & ~15ULL);
  void *new_sp = ayana_elf_build_stack(stack_slot, vec_bytes,
                                       argc - argi, argv + argi, envp, auxv,
                                       &elf_info, 0u, 0, 1);
  if (!new_sp) rt_die("initial stack build failed");

  ayana_jump_to_program(new_sp, (void *)(uintptr_t)elf_info.entry);
}
