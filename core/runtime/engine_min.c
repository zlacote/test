/*
 * Milestone 1, Step 2a engine implementation behind core/include/ayana/engine.h.
 *
 * Implements the Step 2a runtime core responsibilities:
 *   - Platform-blocked syscall handling (census mask + ENOSYS fallbacks)
 *   - Virtual brk emulation (decision B25)
 *   - Virtual RLIMIT_NOFILE & reserved descriptor protection (B13, B23)
 *   - Runtime window protection on fixed/explicit memory operations (B22)
 *   - Guarded copy_from_user / copy_to_user EFAULT enforcement (C22)
 *   - Protection of SIGSYS/SIGSEGV/SIGBUS before full Step 2b signal virt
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
#include "ayana/util.h"

/* Linux aarch64 syscall numbers used inside the Step 2a core engine. */
#define NR_DUP           23
#define NR_DUP3          24
#define NR_FCNTL         25
#define NR_CLOSE         57
#define NR_PIPE2         59
#define NR_SET_ROBUST    99
#define NR_RT_SIGACTION  134
#define NR_RT_SIGPROCMASK 135
#define NR_UNAME         160
#define NR_GETRLIMIT     163
#define NR_SETRLIMIT     164
#define NR_SOCKETPAIR    199
#define NR_BRK           214
#define NR_MUNMAP        215
#define NR_MREMAP        216
#define NR_MMAP          222
#define NR_MPROTECT      226
#define NR_MADVISE       233
#define NR_PRLIMIT64     261
#define NR_PKEY_MPROTECT 288
#define NR_CLOSE_RANGE   436

#define E_PERM    1
#define E_BADF    9
#define E_NOMEM   12
#define E_FAULT   14
#define E_INVAL   22
#define E_MFILE   24
#define E_NOSYS   38

#define RLIMIT_NOFILE_NUM  7
#define F_DUPFD_CMD        0
#define F_DUPFD_CLOEXEC_CMD 1030

#define MAP_FIXED_BIT           0x10UL
#define MAP_FIXED_NOREPLACE_BIT 0x100000UL
#define MREMAP_FIXED_BIT        0x02UL

#define SIG_BLOCK_OP   0
#define SIG_SETMASK_OP 2
#define SIGBUS_NUM     7
#define SIGSEGV_NUM    11
#define SIGSYS_NUM     31

struct ayana_rlimit64 {
  uint64_t rlim_cur;
  uint64_t rlim_max;
};

struct ayana_ksigaction {
  uint64_t handler;
  uint64_t flags;
  uint64_t restorer;
  uint64_t mask;
};

/* Engine-private per-process context allocated in the runtime window. */
struct ayana_min_ctx {
  struct ayana_brk_state brk;
  struct ayana_fd_policy fd_policy;
  struct ayana_alloc_pool *pool;
  struct ayana_cache_arena cache;
  struct ayana_arena *main_arena;
  uint32_t lock_violation_count;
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
    pub_end(t->pub_state);
  }
}

/* Helper exposed to main.c to bind Step 2a engine context after ELF load. */
void ayana_min_engine_setup(struct ayana_thread *t,
                            struct ayana_alloc_pool *pool,
                            struct ayana_arena *arena,
                            uint64_t brk_base,
                            uint64_t real_nofile_max,
                            uint64_t init_nofile_cur) {
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)ayana_alloc_pool_carve(pool, sizeof(*ctx));
  if (!ctx) return;
  ayana_memset(ctx, 0, sizeof(*ctx));
  ctx->pool = pool;
  ctx->main_arena = arena;
  ayana_cache_arena_init(&ctx->cache, pool);
  ayana_brk_init(&ctx->brk, brk_base, t->page_size ? t->page_size : 4096u,
                 t->window_base, t->window_size);
  ayana_fd_policy_init(&ctx->fd_policy, real_nofile_max, init_nofile_cur);
  t->engine_ctx = ctx;
  sync_public_state(t, ctx);
}

void ayana_engine_init(struct ayana_thread *t, int token_fd) {
  (void)token_fd;
  if (!t) return;
  t->cond_flags |= AYANA_COND_NOFILE_LIMIT;
}

void ayana_engine_signal(struct ayana_thread *t, int sig, siginfo_t *si, void *uctx) {
  (void)t;
  (void)sig;
  (void)si;
  (void)uctx;
}

long ayana_engine_restore(struct ayana_thread *t, int reader_fd) {
  (void)t;
  (void)reader_fd;
  return -E_NOSYS;
}

static long validate_path_args(struct ayana_thread *t, const struct ayana_syscall_desc *d,
                               const long args[6]) {
  char probe[256];
  for (int i = 0; i < 2; i++) {
    int p = d->path_arg[i];
    if (p < 0) continue;
    const char *user_p = (const char *)(uintptr_t)args[p];
    if (!user_p) return -E_FAULT;
    /* Probe first 256 bytes via guarded copy; -ENAMETOOLONG here just means
     * the string is valid and longer than 255 bytes (kernel enforces PATH_MAX). */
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
  /* prlimit64(pid, resource, new_limit, old_limit) */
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

  /* 1. Platform-blocked census bitmap: never call gate for a platform-killed syscall. */
  if (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR &&
      t->platform_blocked && ayana_mask_test(t->platform_blocked, (uint32_t)nr)) {
    return -E_NOSYS;
  }

  const struct ayana_syscall_desc *d =
      (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR && ayana_syscalls_aarch64[nr].valid)
          ? &ayana_syscalls_aarch64[nr]
          : NULL;

  /* 2. Lock-discipline assertion before any potentially blocking syscall (section 5). */
  if (d && (d->flags & AYANA_SCF_BLOCK) && t->lock_depth != 0u) {
    if (ctx) ctx->lock_violation_count++;
    return -E_INVAL;
  }

  /* 3. Platform-fallback syscalls returning -ENOSYS. */
  if (d && (d->flags & AYANA_SCF_ENOSYS)) return -E_NOSYS;
  if (nr == NR_SET_ROBUST) return -E_NOSYS;

  /* 4. Virtual brk (B25). */
  if (nr == NR_BRK && ctx) {
    uint64_t r = ayana_brk_set(&ctx->brk, (uint64_t)args[0], t->ops->gate, NR_MMAP, NR_MUNMAP);
    sync_public_state(t, ctx);
    return (long)r;
  }

  /* 5. Virtual RLIMIT_NOFILE (B23). */
  if ((nr == NR_GETRLIMIT || nr == NR_SETRLIMIT || nr == NR_PRLIMIT64) && ctx) {
    return handle_rlimit(t, ctx, nr, args);
  }

  /* 6. Guarded copy on uname (verifies copy_to_user -> -EFAULT). */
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

  /* 7. Runtime window protection on explicit-address memory syscalls (4.5, 10). */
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

  /* 8. Reserved descriptors & virtual RLIMIT_NOFILE enforcement (B13, B23). */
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

  /* 9. Minimal signal guard for Step 2a (replaced by full signal virt in Step 2b). */
  if (nr == NR_RT_SIGPROCMASK) {
    uint64_t protect = (1ULL << (SIGSYS_NUM - 1)) | (1ULL << (SIGSEGV_NUM - 1)) | (1ULL << (SIGBUS_NUM - 1));
    if (args[1] != 0 && (args[0] == SIG_BLOCK_OP || args[0] == SIG_SETMASK_OP)) {
      uint64_t set = 0;
      long cr = t->ops->copy_from_user(&set, (const void *)(uintptr_t)args[1], sizeof(set));
      if (cr < 0) return cr;
      set &= ~protect;
      return t->ops->gate(NR_RT_SIGPROCMASK, args[0], (long)(uintptr_t)&set, args[2], args[3], 0, 0);
    }
  } else if (nr == NR_RT_SIGACTION) {
    int sig = (int)args[0];
    if (sig == SIGSYS_NUM || sig == SIGSEGV_NUM || sig == SIGBUS_NUM) {
      if (args[2] != 0) {
        struct ayana_ksigaction zero_sa;
        ayana_memset(&zero_sa, 0, sizeof(zero_sa));
        long cr = t->ops->copy_to_user((void *)(uintptr_t)args[2], &zero_sa, sizeof(zero_sa));
        if (cr < 0) return cr;
      }
      return 0;
    }
    if (args[1] != 0) {
      struct ayana_ksigaction ksa;
      long cr = t->ops->copy_from_user(&ksa, (const void *)(uintptr_t)args[1], sizeof(ksa));
      if (cr < 0) return cr;
      ksa.mask &= ~((1ULL << (SIGSYS_NUM - 1)) | (1ULL << (SIGSEGV_NUM - 1)) | (1ULL << (SIGBUS_NUM - 1)));
      return t->ops->gate(NR_RT_SIGACTION, args[0], (long)(uintptr_t)&ksa, args[2], args[3], 0, 0);
    }
  }

  /* 10. Validate path pointers via guarded copy before forwarding to gate. */
  if (d && (d->path_arg[0] >= 0 || d->path_arg[1] >= 0)) {
    long pv = validate_path_args(t, d, args);
    if (pv < 0) return pv;
  }

  /* 11. Forward to kernel gate and apply virtual RLIMIT_NOFILE on new fds. */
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
