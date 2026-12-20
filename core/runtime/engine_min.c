/*
 * Milestone 1, Step 2b engine implementation behind core/include/ayana/engine.h.
 *
 * Implements:
 *   - Platform-blocked syscall handling (census mask + ENOSYS fallbacks)
 *   - Virtual brk emulation (decision B25)
 *   - Virtual RLIMIT_NOFILE & reserved descriptor protection (B13, B23)
 *   - Runtime window protection on fixed/explicit memory operations (B22)
 *   - Guarded copy_from_user / copy_to_user EFAULT enforcement (C22)
 *   - Full signal virtualization: rt_sigaction, rt_sigprocmask, rt_sigpending,
 *     sigaltstack (4.4, B4, B6, B24, F3, F5, F6)
 *   - Virtual no_new_privs and dumpable prctl flags (C21, C31)
 *   - Program seccomp-BPF filter installation & runtime evaluation (4.2, B9)
 *   - Lock-depth invariant check before blocking syscalls (section 5)
 *
 * Built freestanding with zero libc and zero external symbols.
 */
#define _GNU_SOURCE
#include <stdint.h>

#include "ayana/abi.h"
#include "ayana/alloc.h"
#include "ayana/brk.h"
#include "ayana/dispatch.h"
#include "ayana/engine.h"
#include "ayana/fd_policy.h"
#include "ayana/prog_seccomp.h"
#include "ayana/signals.h"
#include "ayana/util.h"

#define NR_DUP            23
#define NR_DUP3           24
#define NR_FCNTL          25
#define NR_CLOSE          57
#define NR_PIPE2          59
#define NR_UTIMENSAT      88
#define NR_SET_ROBUST     99
#define NR_SIGALTSTACK    132
#define NR_RT_SIGACTION   134
#define NR_RT_SIGPROCMASK 135
#define NR_RT_SIGPENDING  136
#define NR_UNAME          160
#define NR_GETRLIMIT      163
#define NR_SETRLIMIT      164
#define NR_PRCTL          167
#define NR_SOCKETPAIR     199
#define NR_BRK            214
#define NR_MUNMAP         215
#define NR_MREMAP         216
#define NR_MMAP           222
#define NR_MPROTECT       226
#define NR_MADVISE        233
#define NR_PRLIMIT64      261
#define NR_SECCOMP        277
#define NR_PKEY_MPROTECT  288
#define NR_CLOSE_RANGE    436

#define E_PERM      1
#define E_BADF      9
#define E_NOMEM     12
#define E_ACCES     13
#define E_FAULT     14
#define E_INVAL     22
#define E_MFILE     24
#define E_NOSYS     38
#define E_OPNOTSUPP 95

#define RLIMIT_NOFILE_NUM   7
#define F_DUPFD_CMD         0
#define F_DUPFD_CLOEXEC_CMD 1030

#define MAP_FIXED_BIT           0x10UL
#define MAP_FIXED_NOREPLACE_BIT 0x100000UL
#define MREMAP_FIXED_BIT        0x02UL

#define PR_GET_DUMPABLE_OP      3
#define PR_SET_DUMPABLE_OP      4
#define PR_GET_SECCOMP_OP       21
#define PR_SET_SECCOMP_OP       22
#define PR_SET_NO_NEW_PRIVS_OP  38
#define PR_GET_NO_NEW_PRIVS_OP  39

#define SECCOMP_SET_MODE_FILTER_OP  1
#define SECCOMP_GET_ACTION_AVAIL_OP 2
#define SECCOMP_FILTER_FLAG_NEW_LISTENER_BIT (1u << 3)

struct ayana_rlimit64 {
  uint64_t rlim_cur;
  uint64_t rlim_max;
};

struct ayana_user_fprog {
  uint16_t len;
  uint16_t pad[3];
  uint64_t filter;
};

struct ayana_min_ctx {
  struct ayana_brk_state brk;
  struct ayana_fd_policy fd_policy;
  struct ayana_sig_table sig_table;
  struct ayana_prog_seccomp_state prog_seccomp;
  struct ayana_alloc_pool *pool;
  struct ayana_cache_arena cache;
  struct ayana_arena *main_arena;
  struct ayana_sock_filter *wrap_scratch;
  struct ayana_dispatch_targets disp_targets;
  uint64_t gate64_lo;
  uint64_t gate64_hi;
  uint64_t sig_trampoline_addr;
  uint64_t sig_return_stub_addr;
  uint32_t virt_no_new_privs;
  uint32_t virt_dumpable;
  uint32_t lock_violation_count;
};

struct ayana_min_setup_cfg {
  struct ayana_alloc_pool *pool;
  struct ayana_arena *arena;
  uint64_t brk_base;
  uint64_t real_nofile_max;
  uint64_t init_nofile_cur;
  uint64_t gate64_lo;
  uint64_t gate64_hi;
  uint64_t sig_trampoline_addr;
  uint64_t sig_return_stub_addr;
  struct ayana_dispatch_targets disp_targets;
};

static inline void pub_begin(struct ayana_proc_public *p) {
  if (!p) return;
  __atomic_fetch_add(&p->seq, 1ULL, __ATOMIC_ACQ_REL);
}

static inline void pub_end(struct ayana_proc_public *p) {
  if (!p) return;
  __atomic_fetch_add(&p->seq, 1ULL, __ATOMIC_RELEASE);
}

static void sync_public_state(struct ayana_thread *t, struct ayana_min_ctx *ctx) {
  if (t->header) {
    __atomic_store_n(&t->header->nofile_soft_limit, ctx->fd_policy.virt_cur, __ATOMIC_RELEASE);
    __atomic_store_n(&t->header->reserved_fd_floor, ctx->fd_policy.reserved_floor, __ATOMIC_RELEASE);
  }
  if (t->pub_state) {
    pub_begin(t->pub_state);
    t->pub_state->rlimit_nofile_cur = ctx->fd_policy.virt_cur;
    t->pub_state->rlimit_nofile_max = ctx->fd_policy.virt_max;
    t->pub_state->brk_base = ctx->brk.base;
    t->pub_state->brk_cur = ctx->brk.cur;
    t->pub_state->dumpable = ctx->virt_dumpable;
    t->pub_state->no_new_privs = ctx->virt_no_new_privs;
    t->pub_state->seccomp_mode = ctx->prog_seccomp.mode;
    t->pub_state->seccomp_filters = ctx->prog_seccomp.count;
    pub_end(t->pub_state);
  }
}

void ayana_min_engine_setup(struct ayana_thread *t, const struct ayana_min_setup_cfg *scfg) {
  if (!t || !scfg || !scfg->pool) return;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)ayana_alloc_pool_carve(scfg->pool, sizeof(*ctx));
  if (!ctx) return;
  ayana_memset(ctx, 0, sizeof(*ctx));
  ctx->pool = scfg->pool;
  ctx->main_arena = scfg->arena;
  ctx->gate64_lo = scfg->gate64_lo;
  ctx->gate64_hi = scfg->gate64_hi;
  ctx->sig_trampoline_addr = scfg->sig_trampoline_addr;
  ctx->sig_return_stub_addr = scfg->sig_return_stub_addr;
  ctx->disp_targets = scfg->disp_targets;
  ctx->virt_dumpable = 1u;
  ctx->virt_no_new_privs = 0u;
  ayana_cache_arena_init(&ctx->cache, scfg->pool);
  ayana_brk_init(&ctx->brk, scfg->brk_base, t->page_size ? t->page_size : 4096u,
                 t->window_base, t->window_size);
  ayana_fd_policy_init(&ctx->fd_policy, scfg->real_nofile_max, scfg->init_nofile_cur);
  ayana_sig_table_init(&ctx->sig_table);
  ayana_prog_seccomp_init(&ctx->prog_seccomp);
  t->engine_ctx = ctx;
  sync_public_state(t, ctx);
}

struct ayana_sig_table *ayana_min_get_sig_table(struct ayana_thread *t) {
  if (!t || !t->engine_ctx) return NULL;
  return &((struct ayana_min_ctx *)t->engine_ctx)->sig_table;
}

const struct ayana_prog_seccomp_state *ayana_min_get_prog_seccomp(struct ayana_thread *t) {
  if (!t || !t->engine_ctx) return NULL;
  return &((struct ayana_min_ctx *)t->engine_ctx)->prog_seccomp;
}

void ayana_engine_init(struct ayana_thread *t, int token_fd) {
  (void)token_fd;
  if (!t) return;
  t->cond_flags |= AYANA_COND_NOFILE_LIMIT;
}

void ayana_engine_signal(struct ayana_thread *t, int sig, siginfo_t *si, void *uctx) {
  (void)t; (void)sig; (void)si; (void)uctx;
}

long ayana_engine_restore(struct ayana_thread *t, int reader_fd) {
  (void)t; (void)reader_fd;
  return -E_NOSYS;
}

static long install_prog_filter(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                                uint32_t flags, const void *user_fprog) {
  if (!ctx->virt_no_new_privs) return -E_ACCES;
  if (!user_fprog) return -E_FAULT;
  if (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER_BIT) return -E_OPNOTSUPP;

  struct ayana_user_fprog fp;
  long cr = t->ops->copy_from_user(&fp, user_fprog, sizeof(fp));
  if (cr < 0) return cr;
  if (fp.len == 0u || fp.len > AYANA_PROG_SECCOMP_MAX_INSNS || fp.filter == 0u) {
    return -E_INVAL;
  }

  uint64_t bytes = (uint64_t)fp.len * sizeof(struct ayana_sock_filter);
  struct ayana_sock_filter *copy = (struct ayana_sock_filter *)ayana_alloc_pool_carve(ctx->pool, bytes);
  if (!copy) return -E_NOMEM;
  cr = t->ops->copy_from_user(copy, (const void *)(uintptr_t)fp.filter, bytes);
  if (cr < 0) return cr;

  if (ayana_prog_seccomp_validate(copy, fp.len) != 0) return -E_INVAL;

  if (!ctx->wrap_scratch) {
    ctx->wrap_scratch = (struct ayana_sock_filter *)ayana_alloc_pool_carve(
        ctx->pool, (uint64_t)AYANA_BPF_MAXINSNS * sizeof(struct ayana_sock_filter));
    if (!ctx->wrap_scratch) return -E_NOMEM;
  }

  int wlen = ayana_prog_seccomp_wrap_kernel(ctx->gate64_lo, ctx->gate64_hi,
                                            copy, fp.len,
                                            ctx->wrap_scratch, AYANA_BPF_MAXINSNS);
  if (wlen <= 0) return wlen;

  struct ayana_sock_fprog kfprog;
  kfprog.len = (uint16_t)wlen;
  kfprog.filter = ctx->wrap_scratch;
  long kr = t->ops->gate(NR_SECCOMP, SECCOMP_SET_MODE_FILTER_OP, (long)flags,
                         (long)(uintptr_t)&kfprog, 0, 0, 0);
  if (kr < 0) return kr;

  int ar = ayana_prog_seccomp_append(&ctx->prog_seccomp, copy, fp.len, (uint16_t)flags);
  if (ar < 0) return ar;

  uint32_t old_cond = t->cond_flags;
  if ((old_cond & AYANA_COND_PROG_FILTER) == 0u) {
    t->cond_flags = old_cond | AYANA_COND_PROG_FILTER;
    ayana_dispatch_update(t->dispatch_table, old_cond, t->cond_flags,
                          t->platform_blocked, &ctx->disp_targets);
  }
  sync_public_state(t, ctx);
  return 0;
}

static long handle_seccomp_syscall(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                                   const long args[6]) {
  uint32_t op = (uint32_t)args[0];
  uint32_t flags = (uint32_t)args[1];
  if (op == SECCOMP_SET_MODE_FILTER_OP) {
    return install_prog_filter(t, ctx, flags, (const void *)(uintptr_t)args[2]);
  }
  if (op == SECCOMP_GET_ACTION_AVAIL_OP) {
    if (flags != 0u) return -E_INVAL;
    uint32_t act = 0u;
    long cr = t->ops->copy_from_user(&act, (const void *)(uintptr_t)args[2], sizeof(act));
    if (cr < 0) return cr;
    if (act == AYANA_SECCOMP_RET_KILL_PROCESS || act == AYANA_SECCOMP_RET_KILL_THREAD ||
        act == AYANA_SECCOMP_RET_TRAP || act == AYANA_SECCOMP_RET_ERRNO ||
        act == AYANA_SECCOMP_RET_TRACE || act == AYANA_SECCOMP_RET_LOG ||
        act == AYANA_SECCOMP_RET_ALLOW) {
      return 0;
    }
    return -E_OPNOTSUPP;
  }
  return -E_INVAL;
}

static long handle_prctl(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
  int opt = (int)args[0];
  if (opt == PR_SET_NO_NEW_PRIVS_OP) {
    if (args[1] != 1L || args[2] != 0L || args[3] != 0L || args[4] != 0L) return -E_INVAL;
    ctx->virt_no_new_privs = 1u;
    sync_public_state(t, ctx);
    return 0;
  }
  if (opt == PR_GET_NO_NEW_PRIVS_OP) {
    return (long)ctx->virt_no_new_privs;
  }
  if (opt == PR_SET_DUMPABLE_OP) {
    if (args[1] != 0L && args[1] != 1L) return -E_INVAL;
    ctx->virt_dumpable = (uint32_t)args[1];
    sync_public_state(t, ctx);
    return 0;
  }
  if (opt == PR_GET_DUMPABLE_OP) {
    return (long)ctx->virt_dumpable;
  }
  if (opt == PR_GET_SECCOMP_OP) {
    return (long)ctx->prog_seccomp.mode;
  }
  if (opt == PR_SET_SECCOMP_OP) {
    if (args[1] == 2L /* SECCOMP_MODE_FILTER */) {
      return install_prog_filter(t, ctx, 0u, (const void *)(uintptr_t)args[2]);
    }
    return -E_INVAL;
  }
  return t->ops->gate(NR_PRCTL, args[0], args[1], args[2], args[3], args[4], args[5]);
}

static long validate_path_args(struct ayana_thread *t, long nr,
                               const struct ayana_syscall_desc *d,
                               const long args[6]) {
  char probe[256];
  for (int i = 0; i < 2; i++) {
    int p = d->path_arg[i];
    if (p < 0) continue;
    const char *user_p = (const char *)(uintptr_t)args[p];
    if (!user_p) {
      if (nr == NR_UTIMENSAT) continue;
      return -E_FAULT;
    }
    long r = t->ops->copy_str_from_user(probe, user_p, sizeof(probe));
    if (r == -E_FAULT) return -E_FAULT;
  }
  return 0;
}

static long handle_rlimit(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                          long nr, const long args[6]) {
  if (nr == NR_GETRLIMIT) {
    if (args[0] == RLIMIT_NOFILE_NUM) {
      struct ayana_rlimit64 rl = {ctx->fd_policy.virt_cur, ctx->fd_policy.virt_max};
      long cr = t->ops->copy_to_user((void *)(uintptr_t)args[1], &rl, sizeof(rl));
      return cr < 0 ? cr : 0;
    }
    return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
  }
  if (nr == NR_SETRLIMIT) {
    if (args[0] == RLIMIT_NOFILE_NUM) {
      struct ayana_rlimit64 rl;
      long cr = t->ops->copy_from_user(&rl, (const void *)(uintptr_t)args[1], sizeof(rl));
      if (cr < 0) return cr;
      long sr = ayana_fd_policy_setrlimit(&ctx->fd_policy, rl.rlim_cur, rl.rlim_max, 0);
      if (sr == 0) sync_public_state(t, ctx);
      return sr;
    }
    return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
  }
  if ((args[0] == 0 || (uint32_t)args[0] == t->pid_virt) && args[1] == RLIMIT_NOFILE_NUM) {
    struct ayana_rlimit64 old_rl = {ctx->fd_policy.virt_cur, ctx->fd_policy.virt_max};
    struct ayana_rlimit64 new_rl;
    int has_new = (args[2] != 0);
    if (has_new) {
      long cr = t->ops->copy_from_user(&new_rl, (const void *)(uintptr_t)args[2], sizeof(new_rl));
      if (cr < 0) return cr;
    }
    if (args[3] != 0) {
      long cr = t->ops->copy_to_user((void *)(uintptr_t)args[3], &old_rl, sizeof(old_rl));
      if (cr < 0) return cr;
    }
    if (has_new) {
      long sr = ayana_fd_policy_setrlimit(&ctx->fd_policy, new_rl.rlim_cur, new_rl.rlim_max, 0);
      if (sr < 0) return sr;
      sync_public_state(t, ctx);
    }
    return 0;
  }
  return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
}

long ayana_engine_syscall(struct ayana_thread *t, long nr, long args[6], unsigned long site) {
  (void)site;
  if (!t || !t->ops || !t->ops->gate) return -E_NOSYS;

  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;

  if (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR &&
      t->platform_blocked && ayana_mask_test(t->platform_blocked, (uint32_t)nr)) {
    return -E_NOSYS;
  }

  const struct ayana_syscall_desc *d =
      (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR && ayana_syscalls_aarch64[nr].valid)
          ? &ayana_syscalls_aarch64[nr]
          : NULL;

  if (d && (d->flags & AYANA_SCF_BLOCK) && t->lock_depth != 0u) {
    if (ctx) ctx->lock_violation_count++;
    return -E_INVAL;
  }

  if (d && (d->flags & AYANA_SCF_ENOSYS)) return -E_NOSYS;
  if (nr == NR_SET_ROBUST) return -E_NOSYS;

  /* Virtual signal syscalls (4.4). */
  if (ctx && t->sig_state) {
    struct ayana_thread_sig_state *ts = (struct ayana_thread_sig_state *)t->sig_state;
    if (nr == NR_RT_SIGACTION) {
      return ayana_sig_rt_sigaction(t, &ctx->sig_table, (int)args[0],
                                    (const void *)(uintptr_t)args[1],
                                    (void *)(uintptr_t)args[2],
                                    (uint64_t)args[3],
                                    ctx->sig_trampoline_addr, NR_RT_SIGACTION);
    }
    if (nr == NR_RT_SIGPROCMASK) {
      return ayana_sig_rt_sigprocmask(t, ts, (int)args[0],
                                      (const void *)(uintptr_t)args[1],
                                      (void *)(uintptr_t)args[2],
                                      (uint64_t)args[3], NR_RT_SIGPROCMASK);
    }
    if (nr == NR_RT_SIGPENDING) {
      return ayana_sig_rt_sigpending(t, ts, (void *)(uintptr_t)args[0],
                                     (uint64_t)args[1], NR_RT_SIGPENDING);
    }
    if (nr == NR_SIGALTSTACK) {
      return ayana_sig_sigaltstack(t, ts,
                                   (const void *)(uintptr_t)args[0],
                                   (void *)(uintptr_t)args[1],
                                   t->user_sp);
    }
  }

  /* Program seccomp & virtual prctl flags (4.2, C21, C31). */
  if (nr == NR_SECCOMP && ctx) return handle_seccomp_syscall(t, ctx, args);
  if (nr == NR_PRCTL && ctx) return handle_prctl(t, ctx, args);

  if (nr == NR_BRK && ctx) {
    uint64_t r = ayana_brk_set(&ctx->brk, (uint64_t)args[0], t->ops->gate, NR_MMAP, NR_MUNMAP);
    sync_public_state(t, ctx);
    return (long)r;
  }

  if ((nr == NR_GETRLIMIT || nr == NR_SETRLIMIT || nr == NR_PRLIMIT64) && ctx) {
    return handle_rlimit(t, ctx, nr, args);
  }

  if (nr == NR_UNAME && ctx && ctx->main_arena) {
    void *ubuf = ayana_arena_alloc(ctx->main_arena, 512u);
    if (!ubuf) return -E_NOMEM;
    long r = t->ops->gate(NR_UNAME, (long)(uintptr_t)ubuf, 0, 0, 0, 0, 0);
    if (r == 0) {
      long cr = t->ops->copy_to_user((void *)(uintptr_t)args[0], ubuf, 390u);
      if (cr < 0) r = cr;
    }
    ayana_arena_free(ctx->main_arena, ubuf, 512u);
    return r;
  }

  if (t->window_size != 0u) {
    if (nr == NR_MMAP) {
      uint64_t fl = (uint64_t)args[3];
      if ((fl & (MAP_FIXED_BIT | MAP_FIXED_NOREPLACE_BIT)) != 0u &&
          ayana_overlaps_window((uint64_t)args[0], (uint64_t)args[1], t->window_base, t->window_size)) {
        return -E_NOMEM;
      }
    } else if (nr == NR_MUNMAP || nr == NR_MPROTECT || nr == NR_MADVISE || nr == NR_PKEY_MPROTECT) {
      if (ayana_overlaps_window((uint64_t)args[0], (uint64_t)args[1], t->window_base, t->window_size)) {
        return (nr == NR_MUNMAP) ? 0 : -E_NOMEM;
      }
    } else if (nr == NR_MREMAP) {
      if (ayana_overlaps_window((uint64_t)args[0], (uint64_t)args[1], t->window_base, t->window_size)) {
        return -E_NOMEM;
      }
      if (((uint64_t)args[3] & MREMAP_FIXED_BIT) != 0u &&
          ayana_overlaps_window((uint64_t)args[4], (uint64_t)args[2], t->window_base, t->window_size)) {
        return -E_NOMEM;
      }
    }
  }

  if (ctx) {
    if (nr == NR_CLOSE) {
      if (ayana_fd_is_reserved(&ctx->fd_policy, args[0])) return -E_BADF;
    } else if (nr == NR_CLOSE_RANGE) {
      uint32_t clamped = 0u;
      int rc = ayana_fd_clamp_close_range(&ctx->fd_policy,
                                          (uint32_t)args[0], (uint32_t)args[1], &clamped);
      if (rc < 0) return rc;
      if (rc == 0) return 0;
      return t->ops->gate(NR_CLOSE_RANGE, args[0], (long)clamped, args[2], 0, 0, 0);
    } else if (nr == NR_DUP) {
      if (ayana_fd_is_reserved(&ctx->fd_policy, args[0])) return -E_BADF;
      long nfd = t->ops->gate(NR_DUP, args[0], 0, 0, 0, 0, 0);
      if (nfd >= 0 && ayana_fd_check_new(&ctx->fd_policy, nfd) < 0) {
        t->ops->gate(NR_CLOSE, nfd, 0, 0, 0, 0, 0);
        return -E_MFILE;
      }
      return nfd;
    } else if (nr == NR_DUP3) {
      if (ayana_fd_is_reserved(&ctx->fd_policy, args[0])) return -E_BADF;
      long dc = ayana_fd_check_dup_target(&ctx->fd_policy, args[1]);
      if (dc < 0) return dc;
    } else if (nr == NR_FCNTL) {
      if (ayana_fd_is_reserved(&ctx->fd_policy, args[0])) return -E_BADF;
      if (args[1] == F_DUPFD_CMD || args[1] == F_DUPFD_CLOEXEC_CMD) {
        long fc = ayana_fd_check_fcntl_dup_arg(&ctx->fd_policy, args[2]);
        if (fc < 0) return fc;
        long nfd = t->ops->gate(NR_FCNTL, args[0], args[1], args[2], 0, 0, 0);
        if (nfd >= 0 && ayana_fd_check_new(&ctx->fd_policy, nfd) < 0) {
          t->ops->gate(NR_CLOSE, nfd, 0, 0, 0, 0, 0);
          return -E_MFILE;
        }
        return nfd;
      }
    }
  }

  if (d && (d->path_arg[0] >= 0 || d->path_arg[1] >= 0)) {
    long pv = validate_path_args(t, nr, d, args);
    if (pv < 0) return pv;
  }

  long r = t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);

  if (ctx && d && r >= 0) {
    if (d->fd_out_kind == AYANA_FDOUT_RET) {
      if (ayana_fd_check_new(&ctx->fd_policy, r) < 0) {
        t->ops->gate(NR_CLOSE, r, 0, 0, 0, 0, 0);
        return -E_MFILE;
      }
    } else if (d->fd_out_kind == AYANA_FDOUT_PAIR0 || d->fd_out_kind == AYANA_FDOUT_PAIR3) {
      int pair_arg = (d->fd_out_kind == AYANA_FDOUT_PAIR0) ? 0 : 3;
      int fds[2] = {-1, -1};
      if (t->ops->copy_from_user(fds, (const void *)(uintptr_t)args[pair_arg], sizeof(fds)) == 0) {
        if (ayana_fd_check_pair(&ctx->fd_policy, fds[0], fds[1]) < 0) {
          t->ops->gate(NR_CLOSE, fds[0], 0, 0, 0, 0, 0);
          t->ops->gate(NR_CLOSE, fds[1], 0, 0, 0, 0, 0);
          return -E_MFILE;
        }
      }
    }
  }
  return r;
}
