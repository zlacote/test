/*
 * Milestone 1, Step 3a engine implementation behind core/include/ayana/engine.h.
 *
 * Implements:
 *   - Platform-blocked syscall handling (census mask + ENOSYS fallbacks)
 *   - Virtual brk emulation (decision B25)
 *   - Virtual RLIMIT_NOFILE & reserved descriptor protection (B13, B23)
 *   - Runtime window protection on fixed/explicit memory operations (B22)
 *   - Guarded copy_from_user / copy_to_user EFAULT enforcement (C22)
 *   - Full signal virtualization (4.4, B4, B6, B24, F3, F5, F6)
 *   - Virtual no_new_privs, dumpable, and per-vfork shadow state (4.5, C21, C31)
 *   - Program seccomp-BPF filter installation & runtime evaluation (4.2, B9)
 *   - Continuity across execve / execveat with token fd & PT_INTERP (4.5, B10)
 *   - Mount namespace & path resolution (3.1, 4.6), reverse getcwd/readlinkat,
 *     hardlink fallback copy, chroot, dynamic mount/umount2
 *   - Virtual UTS and Time namespaces (3.4, 4.8) and virtual unshare()
 *   - Lock-depth invariant check before blocking syscalls (section 5)
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>

#include "ayana/abi.h"
#include "ayana/alloc.h"
#include "ayana/brk.h"
#include "ayana/dispatch.h"
#include "ayana/engine.h"
#include "ayana/engine_min.h"
#include "ayana/fd_policy.h"
#include "ayana/keeper_ipc.h"
#include "ayana/mount.h"
#include "ayana/ns_uts_time.h"
#include "ayana/prog_seccomp.h"
#include "ayana/shared_state.h"
#include "ayana/signals.h"
#include "ayana/token.h"
#include "ayana/util.h"

#define NR_GETCWD         17
#define NR_DUP            23
#define NR_DUP3           24
#define NR_FCNTL          25
#define NR_UNLINKAT       35
#define NR_SYMLINKAT      36
#define NR_LINKAT         37
#define NR_RENAMEAT       38
#define NR_UMOUNT2        39
#define NR_MOUNT          40
#define NR_CHROOT         51
#define NR_FCHMODAT       53
#define NR_FCHOWNAT       54
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_PIPE2          59
#define NR_READ           63
#define NR_WRITE          64
#define NR_PREAD64        67
#define NR_SENDFILE       71
#define NR_READLINKAT     78
#define NR_NEWFSTATAT     79
#define NR_UTIMENSAT      88
#define NR_UNSHARE        97
#define NR_SET_ROBUST     99
#define NR_CLOCK_SETTIME  112
#define NR_CLOCK_GETTIME  113
#define NR_CLOCK_NSLEEP   115
#define NR_SIGALTSTACK    132
#define NR_RT_SIGACTION   134
#define NR_RT_SIGPROCMASK 135
#define NR_RT_SIGPENDING  136
#define NR_UNAME          160
#define NR_SETHOSTNAME    161
#define NR_SETDOMAINNAME  162
#define NR_GETRLIMIT      163
#define NR_SETRLIMIT      164
#define NR_PRCTL          167
#define NR_GETTIMEOFDAY   169
#define NR_SOCKETPAIR     199
#define NR_BRK            214
#define NR_MUNMAP         215
#define NR_MREMAP         216
#define NR_EXECVE         221
#define NR_MMAP           222
#define NR_MPROTECT       226
#define NR_MADVISE        233
#define NR_PRLIMIT64      261
#define NR_RENAMEAT2      276
#define NR_SECCOMP        277
#define NR_MEMFD_CREATE   279
#define NR_EXECVEAT       281
#define NR_COPY_FRANGE    285
#define NR_PKEY_MPROTECT  288
#define NR_STATX          291
#define NR_CLOSE_RANGE    436
#define NR_OPENAT2        437
#define NR_FCHMODAT2      452

#define E_PERM      1
#define E_NOENT     2
#define E_NOEXEC    8
#define E_BADF      9
#define E_NOMEM     12
#define E_ACCES     13
#define E_FAULT     14
#define E_BUSY      16
#define E_NOTDIR    20
#define E_INVAL     22
#define E_MFILE     24
#define E_ROFS      30
#define E_RANGE     34
#define E_NOSYS     38
#define E_LOOP      40
#define E_OPNOTSUPP 95

#define AT_FDCWD_VAL        -100L
#define AT_SYMLINK_NOFOLLOW 0x100L
#define AT_SYMLINK_FOLLOW   0x400L
#define AT_EMPTY_PATH_BIT   0x1000L
#define O_RDONLY_VAL        0L
#define O_WRONLY_VAL        1L
#define O_CREAT_VAL         0100L
#define O_EXCL_VAL          0200L
#define O_DIRECTORY_VAL     040000L
#define O_CLOEXEC_VAL       02000000L
#define O_PATH_VAL          010000000L
#define F_SETFD_CMD         2
#define FD_CLOEXEC_VAL      1

#define RLIMIT_NOFILE_NUM   7
#define F_DUPFD_CMD         0
#define F_DUPFD_CLOEXEC_CMD 1030
#define MAP_FIXED_BIT       0x10UL
#define MAP_FIXED_NOREPLACE_BIT 0x100000UL
#define MREMAP_FIXED_BIT    0x02UL

#define MS_RDONLY_BIT       0x0001UL
#define MS_REMOUNT_BIT      0x0020UL
#define MS_BIND_BIT         0x1000UL

#define CLONE_NEWTIME_BIT   0x00000080UL
#define CLONE_NEWNS_BIT     0x00020000UL
#define CLONE_NEWUTS_BIT    0x04000000UL
#define CLONE_NEWIPC_BIT    0x08000000UL
#define CLONE_NEWUSER_BIT   0x10000000UL
#define CLONE_NEWPID_BIT    0x20000000UL
#define CLONE_NEWNET_BIT    0x40000000UL

#define PR_GET_DUMPABLE_OP     3
#define PR_SET_DUMPABLE_OP     4
#define PR_GET_SECCOMP_OP      21
#define PR_SET_SECCOMP_OP      22
#define PR_SET_NO_NEW_PRIVS_OP 38
#define PR_GET_NO_NEW_PRIVS_OP 39
#define SECCOMP_SET_MODE_FILTER_OP  1
#define SECCOMP_GET_ACTION_AVAIL_OP 2
#define SECCOMP_FILTER_FLAG_NEW_LISTENER_BIT (1u << 3)

#if defined(__aarch64__)
#define STAT_MODE_OFF 16u
#else
#define STAT_MODE_OFF 24u
#endif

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
  struct ayana_mount_table mount;
  struct ayana_uts_state uts;
  struct ayana_time_state time_ns;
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
  uint32_t generation;
  int32_t  shstate_fd;
  struct ayana_shstate_view shstate;
  char     self_rt_path[AYANA_TOKEN_PATH_MAX];
  char     vexec_path[AYANA_TOKEN_PATH_MAX];
  char     keeper_sock_path[AYANA_TOKEN_SOCK_MAX];
  uint32_t keeper_sock_len;
  uint32_t lock_violation_count;
};

static const struct ayana_mount_syscalls g_mnt_nrs = {
    .nr_openat = NR_OPENAT,
    .nr_openat2 = NR_OPENAT2,
    .nr_readlinkat = NR_READLINKAT,
    .nr_getcwd = NR_GETCWD,
    .nr_close = NR_CLOSE,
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

static void sync_time_cond_flag(struct ayana_thread *t, struct ayana_min_ctx *ctx) {
  if (!t || !ctx) return;
  uint32_t old_c = t->cond_flags;
  uint32_t new_c = ayana_time_is_nonzero(&ctx->time_ns)
                       ? (old_c | AYANA_COND_TIME_OFFSET)
                       : (old_c & ~AYANA_COND_TIME_OFFSET);
  if (new_c != old_c) {
    t->cond_flags = new_c;
    if (t->dispatch_table) {
      ayana_dispatch_update(t->dispatch_table, old_c, new_c,
                            t->platform_blocked, &ctx->disp_targets);
    }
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
  ctx->virt_dumpable = scfg->init_dumpable ? 1u : 0u;
  ctx->virt_no_new_privs = scfg->init_no_new_privs ? 1u : 0u;
  ctx->generation = scfg->generation;
  ctx->shstate_fd = scfg->shstate_fd;
  if (scfg->self_rt_path && scfg->self_rt_path[0]) {
    size_t n = ayana_strnlen(scfg->self_rt_path, AYANA_TOKEN_PATH_MAX - 1u);
    ayana_memcpy(ctx->self_rt_path, scfg->self_rt_path, n);
    ctx->self_rt_path[n] = '\0';
  }
  if (scfg->vexec_path && scfg->vexec_path[0]) {
    size_t n = ayana_strnlen(scfg->vexec_path, AYANA_TOKEN_PATH_MAX - 1u);
    ayana_memcpy(ctx->vexec_path, scfg->vexec_path, n);
    ctx->vexec_path[n] = '\0';
  }
  if (scfg->keeper_sock_path && scfg->keeper_sock_len > 0u &&
      scfg->keeper_sock_len <= AYANA_TOKEN_SOCK_MAX) {
    ayana_memcpy(ctx->keeper_sock_path, scfg->keeper_sock_path, scfg->keeper_sock_len);
    ctx->keeper_sock_len = scfg->keeper_sock_len;
  }

  ayana_cache_arena_init(&ctx->cache, scfg->pool);
  ayana_brk_init(&ctx->brk, scfg->brk_base, t->page_size ? t->page_size : 4096u,
                 t->window_base, t->window_size);
  ayana_fd_policy_init(&ctx->fd_policy, scfg->real_nofile_max, scfg->init_nofile_cur);
  if (scfg->init_nofile_max > 0u && scfg->init_nofile_max < ctx->fd_policy.virt_max) {
    ctx->fd_policy.virt_max = scfg->init_nofile_max;
    if (ctx->fd_policy.virt_cur > ctx->fd_policy.virt_max) {
      ctx->fd_policy.virt_cur = ctx->fd_policy.virt_max;
    }
  }
  ayana_sig_table_init(&ctx->sig_table);
  ayana_prog_seccomp_init(&ctx->prog_seccomp);
  ayana_mount_init(&ctx->mount, scfg->root_real, scfg->root_kreal, scfg->root_fd);
  if (scfg->chroot_prefix && scfg->chroot_prefix[0] == '/') {
    size_t cn = ayana_strnlen(scfg->chroot_prefix, sizeof(ctx->mount.chroot_prefix) - 1u);
    ayana_memcpy(ctx->mount.chroot_prefix, scfg->chroot_prefix, cn);
    ctx->mount.chroot_prefix[cn] = '\0';
  }
  ayana_uts_init(&ctx->uts, scfg->uts_nodename, scfg->uts_domainname);
  ayana_time_init(&ctx->time_ns, scfg->time_mono_off_ns,
                  scfg->time_boot_off_ns, scfg->time_real_off_ns);
  t->engine_ctx = ctx;
  if (ayana_time_is_nonzero(&ctx->time_ns)) {
    t->cond_flags |= AYANA_COND_TIME_OFFSET;
  }
  sync_public_state(t, ctx);
}

void ayana_min_post_fork(struct ayana_thread *t, uint32_t child_tid) {
  if (!t || !t->engine_ctx) return;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;
  ayana_cache_post_fork(&ctx->cache, child_tid);
  __atomic_store_n(&ctx->brk.lock, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&ctx->sig_table.lock, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&ctx->prog_seccomp.lock, 0u, __ATOMIC_RELEASE);
  ayana_mount_post_fork(&ctx->mount);
  ayana_uts_post_fork(&ctx->uts);
  ayana_time_post_fork(&ctx->time_ns);
}

void ayana_min_init_vfork_shadow(struct ayana_thread *t, struct ayana_vfork_shadow *out) {
  if (!out) return;
  ayana_memset(out, 0, sizeof(*out));
  if (!t || !t->engine_ctx) return;
  const struct ayana_min_ctx *ctx = (const struct ayana_min_ctx *)t->engine_ctx;
  out->virt_no_new_privs = ctx->virt_no_new_privs;
  out->virt_dumpable = ctx->virt_dumpable;
  out->rlimit_nofile_cur = ctx->fd_policy.virt_cur;
  out->rlimit_nofile_max = ctx->fd_policy.virt_max;
}

int ayana_min_attach_shstate(struct ayana_thread *t, int fd, uint64_t initial_size) {
  if (!t || !t->engine_ctx || !t->ops || !t->ops->gate || fd < 0) return -E_INVAL;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;
  struct ayana_shstate_syscalls snrs = { NR_MMAP, NR_MUNMAP };
  long r = ayana_shstate_attach(&ctx->shstate, fd, initial_size, t->ops->gate, &snrs);
  if (r == 0) ctx->shstate_fd = fd;
  return (int)r;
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

static inline struct ayana_arena *thread_arena(struct ayana_thread *t, struct ayana_min_ctx *ctx) {
  return t->arena ? (struct ayana_arena *)t->arena : (ctx ? ctx->main_arena : NULL);
}

static long install_prog_filter(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                                uint32_t flags, const void *user_fprog) {
  uint32_t nnp = t->is_vfork_child ? t->vfork.virt_no_new_privs : ctx->virt_no_new_privs;
  if (!nnp) return -E_ACCES;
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

static long handle_seccomp_syscall(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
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
    if (t->is_vfork_child) {
      t->vfork.virt_no_new_privs = 1u;
    } else {
      ctx->virt_no_new_privs = 1u;
      sync_public_state(t, ctx);
    }
    return 0;
  }
  if (opt == PR_GET_NO_NEW_PRIVS_OP) {
    return (long)(t->is_vfork_child ? t->vfork.virt_no_new_privs : ctx->virt_no_new_privs);
  }
  if (opt == PR_SET_DUMPABLE_OP) {
    if (args[1] != 0L && args[1] != 1L) return -E_INVAL;
    if (t->is_vfork_child) {
      t->vfork.virt_dumpable = (uint32_t)args[1];
    } else {
      ctx->virt_dumpable = (uint32_t)args[1];
      sync_public_state(t, ctx);
    }
    return 0;
  }
  if (opt == PR_GET_DUMPABLE_OP) {
    return (long)(t->is_vfork_child ? t->vfork.virt_dumpable : ctx->virt_dumpable);
  }
  if (opt == PR_GET_SECCOMP_OP) {
    return (long)ctx->prog_seccomp.mode;
  }
  if (opt == PR_SET_SECCOMP_OP) {
    if (args[1] == 2L) {
      return install_prog_filter(t, ctx, 0u, (const void *)(uintptr_t)args[2]);
    }
    return -E_INVAL;
  }
  return t->ops->gate(NR_PRCTL, args[0], args[1], args[2], args[3], args[4], args[5]);
}

/* Dedicated noinline uname handler: stack-local 390 B utsname (zero arena needed,
 * never fails with -ENOMEM) + virtual UTS nodename/domainname translation (3.4). */
static __attribute__((noinline))
long handle_uname_fallback(struct ayana_thread *t, struct ayana_min_ctx *ctx, void *user_buf) {
  long r = t->ops->gate(NR_UNAME, (long)(uintptr_t)user_buf, 0, 0, 0, 0, 0);
  if (r == 0 && ctx) {
    uint8_t *ub = (uint8_t *)user_buf;
    if (ctx->uts.nodename[0] != '\0') {
      t->ops->copy_to_user(ub + offsetof(struct ayana_utsname, nodename),
                           ctx->uts.nodename, AYANA_UTS_NAME_LEN);
    }
    if (ctx->uts.domainname[0] != '\0') {
      t->ops->copy_to_user(ub + offsetof(struct ayana_utsname, domainname),
                           ctx->uts.domainname, AYANA_UTS_NAME_LEN);
    }
  }
  return r;
}

static __attribute__((noinline))
long handle_uname(struct ayana_thread *t, struct ayana_min_ctx *ctx, void *user_buf) {
  if (!user_buf) return -E_FAULT;
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return handle_uname_fallback(t, ctx, user_buf);
  struct ayana_utsname *u = (struct ayana_utsname *)ayana_arena_alloc(ar, sizeof(*u));
  if (!u) return handle_uname_fallback(t, ctx, user_buf);
  long r = t->ops->gate(NR_UNAME, (long)(uintptr_t)u, 0, 0, 0, 0, 0);
  if (r == 0) {
    if (ctx) ayana_uts_apply(&ctx->uts, u);
    long cr = t->ops->copy_to_user(user_buf, u, sizeof(*u));
    if (cr < 0) r = cr;
  }
  ayana_arena_free(ar, u, sizeof(*u));
  return r;
}

static long handle_rlimit(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                          long nr, const long args[6]) {
  uint64_t cur_v = t->is_vfork_child ? t->vfork.rlimit_nofile_cur : ctx->fd_policy.virt_cur;
  uint64_t max_v = t->is_vfork_child ? t->vfork.rlimit_nofile_max : ctx->fd_policy.virt_max;

  if (nr == NR_GETRLIMIT) {
    if (args[0] == RLIMIT_NOFILE_NUM) {
      struct ayana_rlimit64 rl = {cur_v, max_v};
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
      if (t->is_vfork_child) {
        if (rl.rlim_cur > rl.rlim_max) return -E_INVAL;
        if (rl.rlim_max > t->vfork.rlimit_nofile_max) return -E_PERM;
        t->vfork.rlimit_nofile_cur = rl.rlim_cur;
        t->vfork.rlimit_nofile_max = rl.rlim_max;
        return 0;
      }
      long sr = ayana_fd_policy_setrlimit(&ctx->fd_policy, rl.rlim_cur, rl.rlim_max, 0);
      if (sr == 0) sync_public_state(t, ctx);
      return sr;
    }
    return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
  }
  if ((args[0] == 0 || (uint32_t)args[0] == t->pid_virt) && args[1] == RLIMIT_NOFILE_NUM) {
    struct ayana_rlimit64 old_rl = {cur_v, max_v};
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
      if (t->is_vfork_child) {
        if (new_rl.rlim_cur > new_rl.rlim_max) return -E_INVAL;
        if (new_rl.rlim_max > t->vfork.rlimit_nofile_max) return -E_PERM;
        t->vfork.rlimit_nofile_cur = new_rl.rlim_cur;
        t->vfork.rlimit_nofile_max = new_rl.rlim_max;
        return 0;
      }
      long sr = ayana_fd_policy_setrlimit(&ctx->fd_policy, new_rl.rlim_cur, new_rl.rlim_max, 0);
      if (sr < 0) return sr;
      sync_public_state(t, ctx);
    }
    return 0;
  }
  return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
}

/* Scratch block allocated in thread arena for execve / path translation. */
struct ayana_exec_scratch {
  char path[512];
  char interp[256];
  char arg[256];
  char hdr[256];
  char *argv_vec[128];
  struct ayana_mount_scratch msc;
  struct ayana_state_token tok;
};

struct ayana_elf64_ehdr_min {
  uint8_t  e_ident[16];
  uint16_t e_type;
  uint16_t e_machine;
  uint32_t e_version;
  uint64_t e_entry;
  uint64_t e_phoff;
  uint64_t e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize;
  uint16_t e_phentsize;
  uint16_t e_phnum;
  uint16_t e_shentsize;
  uint16_t e_shnum;
  uint16_t e_shstrndx;
};

struct ayana_elf64_phdr_min {
  uint32_t p_type;
  uint32_t p_flags;
  uint64_t p_offset;
  uint64_t p_vaddr;
  uint64_t p_paddr;
  uint64_t p_filesz;
  uint64_t p_memsz;
  uint64_t p_align;
};

static long exec_find_pt_interp(ayana_gate_fn gate, int fd, const uint8_t *hdr,
                                long hdr_len, char *out_interp, uint32_t cap) {
  if (hdr_len < (long)sizeof(struct ayana_elf64_ehdr_min)) return 0;
  struct ayana_elf64_ehdr_min eh;
  ayana_memcpy(&eh, hdr, sizeof(eh));
  if (eh.e_ident[4] != 2u || eh.e_ident[5] != 1u ||
      eh.e_phentsize != sizeof(struct ayana_elf64_phdr_min) || eh.e_phnum > 64u) {
    return -E_NOEXEC;
  }
  for (uint16_t i = 0; i < eh.e_phnum; i++) {
    struct ayana_elf64_phdr_min ph;
    long off = (long)(eh.e_phoff + (uint64_t)i * sizeof(ph));
    if (gate(NR_PREAD64, fd, (long)(uintptr_t)&ph, (long)sizeof(ph), off, 0, 0) != (long)sizeof(ph)) {
      return -E_NOEXEC;
    }
    if (ph.p_type == 3u) {
      if (ph.p_filesz < 2u || ph.p_filesz >= cap) return -E_NOEXEC;
      long rn = gate(NR_PREAD64, fd, (long)(uintptr_t)out_interp,
                     (long)ph.p_filesz, (long)ph.p_offset, 0, 0);
      if (rn != (long)ph.p_filesz) return -E_NOEXEC;
      out_interp[ph.p_filesz - 1u] = '\0';
      return 1;
    }
  }
  return 0;
}

static long handle_execve(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                          long nr, const long args[6]) {
  if (!ctx || ctx->self_rt_path[0] == '\0') return -E_NOEXEC;
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return -E_NOMEM;

  long dirfd = (nr == NR_EXECVEAT) ? args[0] : AT_FDCWD_VAL;
  const char *user_path = (const char *)(uintptr_t)((nr == NR_EXECVEAT) ? args[1] : args[0]);
  long user_argv = (nr == NR_EXECVEAT) ? args[2] : args[1];
  long user_envp = (nr == NR_EXECVEAT) ? args[3] : args[2];
  long flags = (nr == NR_EXECVEAT) ? args[4] : 0L;

  struct ayana_exec_scratch *sc = (struct ayana_exec_scratch *)ayana_arena_alloc(ar, sizeof(*sc));
  if (!sc) return -E_NOMEM;
  ayana_memset(sc, 0, sizeof(*sc));

  long pr = t->ops->copy_str_from_user(sc->path, user_path, sizeof(sc->path));
  if (pr < 0) {
    ayana_arena_free(ar, sc, sizeof(*sc));
    return pr;
  }

  long target_fd = -1;
  if (nr == NR_EXECVEAT && (flags & AT_EMPTY_PATH_BIT) != 0L && sc->path[0] == '\0') {
    if (ayana_fd_is_reserved(&ctx->fd_policy, dirfd)) {
      ayana_arena_free(ar, sc, sizeof(*sc));
      return -E_BADF;
    }
    target_fd = t->ops->gate(NR_FCNTL, dirfd, F_DUPFD_CLOEXEC_CMD, 0, 0, 0, 0);
    if (target_fd < 0) {
      ayana_arena_free(ar, sc, sizeof(*sc));
      return target_fd;
    }
    ayana_memcpy(sc->path, "/proc/self/fd/exec", 19u);
  } else {
    if (ayana_strcmp(sc->path, "/proc/self/exe") == 0 && ctx->vexec_path[0] != '\0') {
      size_t vn = ayana_strnlen(ctx->vexec_path, sizeof(sc->path) - 1u);
      ayana_memcpy(sc->path, ctx->vexec_path, vn + 1u);
    }
    target_fd = ayana_mount_open(&ctx->mount, dirfd, sc->path,
                                 (uint64_t)(O_RDONLY_VAL | O_CLOEXEC_VAL), 0ULL,
                                 &sc->msc, t->ops->gate, &g_mnt_nrs);
    if (target_fd < 0) {
      ayana_arena_free(ar, sc, sizeof(*sc));
      return target_fd;
    }
  }

  long final_argv = user_argv;
  long interp_fd = -1;
  long err = -E_NOEXEC;

  for (int depth = 0; ; depth++) {
    if (depth > 4) { err = -E_LOOP; goto fail_close; }
    long hn = t->ops->gate(NR_PREAD64, target_fd, (long)(uintptr_t)sc->hdr,
                           (long)(sizeof(sc->hdr) - 1u), 0, 0, 0);
    if (hn < 2) { err = -E_NOEXEC; goto fail_close; }
    sc->hdr[hn] = '\0';

    if (sc->hdr[0] == '#' && sc->hdr[1] == '!') {
      long i = 2, j = 0;
      while (sc->hdr[i] == ' ' || sc->hdr[i] == '\t') i++;
      while (sc->hdr[i] && sc->hdr[i] != ' ' && sc->hdr[i] != '\t' &&
             sc->hdr[i] != '\n' && sc->hdr[i] != '\r' && j < (long)sizeof(sc->interp) - 1) {
        sc->interp[j++] = sc->hdr[i++];
      }
      sc->interp[j] = '\0';
      if (j == 0) { err = -E_NOEXEC; goto fail_close; }
      while (sc->hdr[i] == ' ' || sc->hdr[i] == '\t') i++;
      j = 0;
      while (sc->hdr[i] && sc->hdr[i] != '\n' && sc->hdr[i] != '\r' &&
             j < (long)sizeof(sc->arg) - 1) {
        sc->arg[j++] = sc->hdr[i++];
      }
      while (j > 0 && (sc->arg[j - 1] == ' ' || sc->arg[j - 1] == '\t')) j--;
      sc->arg[j] = '\0';

      uint32_t out_i = 0;
      sc->argv_vec[out_i++] = sc->interp;
      if (sc->arg[0] != '\0') sc->argv_vec[out_i++] = sc->arg;
      sc->argv_vec[out_i++] = sc->path;
      if (user_argv != 0) {
        for (uint32_t k = 1u; out_i < 126u; k++) {
          char *ap = NULL;
          long cr = t->ops->copy_from_user(&ap, (const char *const *)(uintptr_t)user_argv + k, sizeof(ap));
          if (cr < 0) { err = cr; goto fail_close; }
          if (!ap) break;
          sc->argv_vec[out_i++] = ap;
        }
      }
      sc->argv_vec[out_i] = NULL;
      final_argv = (long)(uintptr_t)sc->argv_vec;

      t->ops->gate(NR_CLOSE, target_fd, 0, 0, 0, 0, 0);
      target_fd = ayana_mount_open(&ctx->mount, AT_FDCWD_VAL, sc->interp,
                                   (uint64_t)(O_RDONLY_VAL | O_CLOEXEC_VAL), 0ULL,
                                   &sc->msc, t->ops->gate, &g_mnt_nrs);
      if (target_fd < 0) { err = target_fd; goto fail_close; }
      continue;
    }

    if (hn >= 4 && (uint8_t)sc->hdr[0] == 0x7fu && sc->hdr[1] == 'E' &&
        sc->hdr[2] == 'L' && sc->hdr[3] == 'F') {
      long has_i = exec_find_pt_interp(t->ops->gate, (int)target_fd,
                                       (const uint8_t *)sc->hdr, hn,
                                       sc->interp, (uint32_t)sizeof(sc->interp));
      if (has_i < 0) { err = has_i; goto fail_close; }
      if (has_i > 0) {
        interp_fd = ayana_mount_open(&ctx->mount, AT_FDCWD_VAL, sc->interp,
                                     (uint64_t)(O_RDONLY_VAL | O_CLOEXEC_VAL), 0ULL,
                                     &sc->msc, t->ops->gate, &g_mnt_nrs);
        if (interp_fd < 0) { err = interp_fd; goto fail_close; }
      }
      break;
    }

    err = -E_NOEXEC;
    goto fail_close;
  }

  ayana_token_init(&sc->tok);
  sc->tok.flags = AYANA_TOK_F_FILTER_INSTALLED;
  if (interp_fd >= 0) sc->tok.flags |= AYANA_TOK_F_HAS_INTERP;
  if (ctx->shstate_fd >= 0) sc->tok.flags |= AYANA_TOK_F_HAS_STATE;
  if (ctx->mount.active_ns) {
    sc->tok.flags |= AYANA_TOK_F_HAS_ROOT;
    ayana_memcpy(sc->tok.root_real, ctx->mount.root_real, AYANA_TOKEN_PATH_MAX);
    ayana_memcpy(sc->tok.root_kreal, ctx->mount.root_kreal, AYANA_TOKEN_PATH_MAX);
    ayana_memcpy(sc->tok.chroot_prefix, ctx->mount.chroot_prefix, sizeof(sc->tok.chroot_prefix));
  }
  ayana_memcpy(sc->tok.uts_nodename, ctx->uts.nodename, AYANA_UTS_NAME_LEN);
  ayana_memcpy(sc->tok.uts_domainname, ctx->uts.domainname, AYANA_UTS_NAME_LEN);
  sc->tok.time_mono_off_ns = ctx->time_ns.monotonic_off_ns;
  sc->tok.time_boot_off_ns = ctx->time_ns.boottime_off_ns;
  sc->tok.time_real_off_ns = ctx->time_ns.realtime_off_ns;

  if (ctx->keeper_sock_len > 0u) {
    sc->tok.flags |= AYANA_TOK_F_HAS_KEEPER;
    ayana_memcpy(sc->tok.keeper_sock_path, ctx->keeper_sock_path, ctx->keeper_sock_len);
    sc->tok.keeper_sock_len = ctx->keeper_sock_len;
  }
  sc->tok.generation = ctx->generation + 1u;
  sc->tok.pid_virt = t->pid_virt;
  /* Propagate vfork child's own shadow state if exec'ing from vfork (4.5). */
  sc->tok.virt_no_new_privs = t->is_vfork_child ? t->vfork.virt_no_new_privs : ctx->virt_no_new_privs;
  sc->tok.virt_dumpable = t->is_vfork_child ? t->vfork.virt_dumpable : ctx->virt_dumpable;
  sc->tok.rlimit_nofile_cur = t->is_vfork_child ? t->vfork.rlimit_nofile_cur : ctx->fd_policy.virt_cur;
  sc->tok.rlimit_nofile_max = t->is_vfork_child ? t->vfork.rlimit_nofile_max : ctx->fd_policy.virt_max;
  if (t->platform_blocked) sc->tok.platform_blocked = *t->platform_blocked;
  ayana_memcpy(sc->tok.self_rt_path, ctx->self_rt_path, AYANA_TOKEN_PATH_MAX);
  size_t vn = ayana_strnlen(sc->path, AYANA_TOKEN_PATH_MAX - 1u);
  ayana_memcpy(sc->tok.vexec_path, sc->path, vn);
  sc->tok.vexec_path[vn] = '\0';

  uint64_t floor = ctx->fd_policy.reserved_floor;
  struct ayana_token_syscalls tnrs = {
      NR_MEMFD_CREATE, NR_WRITE, NR_PREAD64, NR_DUP3, NR_CLOSE,
  };
  err = ayana_token_stage_fd(&sc->tok, floor, t->ops->gate, &tnrs);
  if (err < 0) goto fail_close;

  long rfd_target = (long)(floor + AYANA_RFD_TARGET);
  long dr = t->ops->gate(NR_DUP3, target_fd, rfd_target, 0, 0, 0, 0);
  t->ops->gate(NR_CLOSE, target_fd, 0, 0, 0, 0, 0);
  target_fd = -1;
  if (dr < 0) { err = dr; goto fail_staged; }

  long rfd_interp = (long)(floor + AYANA_RFD_INTERP);
  if (interp_fd >= 0) {
    dr = t->ops->gate(NR_DUP3, interp_fd, rfd_interp, 0, 0, 0, 0);
    t->ops->gate(NR_CLOSE, interp_fd, 0, 0, 0, 0, 0);
    interp_fd = -1;
    if (dr < 0) { err = dr; goto fail_staged; }
  }

  if (ctx->shstate_fd >= 0) {
    t->ops->gate(NR_FCNTL, ctx->shstate_fd, F_SETFD_CMD, 0, 0, 0, 0);
  }
  if (ctx->mount.root_fd >= 0) {
    t->ops->gate(NR_FCNTL, ctx->mount.root_fd, F_SETFD_CMD, 0, 0, 0, 0);
  }

  err = t->ops->gate(NR_EXECVE, (long)(uintptr_t)ctx->self_rt_path,
                     final_argv, user_envp, 0, 0, 0);

  if (ctx->shstate_fd >= 0) {
    t->ops->gate(NR_FCNTL, ctx->shstate_fd, F_SETFD_CMD, FD_CLOEXEC_VAL, 0, 0, 0);
  }
  if (ctx->mount.root_fd >= 0) {
    t->ops->gate(NR_FCNTL, ctx->mount.root_fd, F_SETFD_CMD, FD_CLOEXEC_VAL, 0, 0, 0);
  }
fail_staged:
  t->ops->gate(NR_CLOSE, (long)(floor + AYANA_RFD_TOKEN), 0, 0, 0, 0, 0);
  t->ops->gate(NR_CLOSE, rfd_target, 0, 0, 0, 0, 0);
  if (sc->tok.flags & AYANA_TOK_F_HAS_INTERP) {
    t->ops->gate(NR_CLOSE, (long)(floor + AYANA_RFD_INTERP), 0, 0, 0, 0, 0);
  }
fail_close:
  if (target_fd >= 0) t->ops->gate(NR_CLOSE, target_fd, 0, 0, 0, 0, 0);
  if (interp_fd >= 0) t->ops->gate(NR_CLOSE, interp_fd, 0, 0, 0, 0, 0);
  ayana_arena_free(ar, sc, sizeof(*sc));
  return err;
}

static long handle_getcwd(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
  void *ubuf = (void *)(uintptr_t)args[0];
  uint64_t ucap = (uint64_t)args[1];
  if (!ubuf || ucap == 0u) return -E_FAULT;
  if (!ctx->mount.active_ns) {
    return t->ops->gate(NR_GETCWD, args[0], args[1], 0, 0, 0, 0);
  }
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return -E_NOMEM;
  struct ayana_mount_scratch *sc = (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc));
  if (!sc) return -E_NOMEM;

  long r = t->ops->gate(NR_GETCWD, (long)(uintptr_t)sc->real, (long)sizeof(sc->real), 0, 0, 0, 0);
  if (r > 1) {
    long vl = ayana_mount_unmap_real(&ctx->mount, sc->real, (uint32_t)(r - 1),
                                     sc->virt, sizeof(sc->virt));
    if (vl < 0) {
      r = vl;
    } else if ((uint64_t)vl + 1u > ucap) {
      r = -E_RANGE;
    } else {
      long cr = t->ops->copy_to_user(ubuf, sc->virt, (uint64_t)vl + 1u);
      r = (cr < 0) ? cr : (vl + 1);
    }
  }
  ayana_arena_free(ar, sc, sizeof(*sc));
  return r;
}

static long handle_readlinkat(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return -E_NOMEM;
  struct ayana_mount_scratch *sc = (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc));
  if (!sc) return -E_NOMEM;

  long n = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[1], sizeof(sc->tmp));
  if (n < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return n; }

  uint64_t ucap = (uint64_t)args[3];
  if ((long)ucap <= 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return -E_INVAL; }

  if (ayana_strcmp(sc->tmp, "/proc/self/exe") == 0 && ctx->vexec_path[0] != '\0') {
    size_t vlen = ayana_strlen(ctx->vexec_path);
    if (vlen > ucap) vlen = (size_t)ucap;
    long cr = t->ops->copy_to_user((void *)(uintptr_t)args[2], ctx->vexec_path, vlen);
    ayana_arena_free(ar, sc, sizeof(*sc));
    return cr < 0 ? cr : (long)vlen;
  }

  long dirfd = args[0];
  const char *rpath = sc->tmp;
  if (ctx->mount.active_ns) {
    struct ayana_mount_match m;
    int rc = ayana_mount_resolve_at(&ctx->mount, dirfd, sc->tmp, sc, &m, t->ops->gate, &g_mnt_nrs);
    if (rc < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return rc; }
    dirfd = AT_FDCWD_VAL;
    rpath = sc->real;
  }

  long rn = t->ops->gate(NR_READLINKAT, dirfd, (long)(uintptr_t)rpath,
                         (long)(uintptr_t)sc->tmp, (long)(sizeof(sc->tmp) - 1u), 0, 0);
  if (rn <= 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return rn; }
  sc->tmp[rn] = '\0';

  const char *out_s = sc->tmp;
  long out_len = rn;
  if (ctx->mount.active_ns) {
    long ul = ayana_mount_unmap_real(&ctx->mount, sc->tmp, (uint32_t)rn,
                                     sc->virt, sizeof(sc->virt));
    if (ul > 0) { out_s = sc->virt; out_len = ul; }
  }
  if ((uint64_t)out_len > ucap) out_len = (long)ucap;
  long cr = t->ops->copy_to_user((void *)(uintptr_t)args[2], out_s, (uint64_t)out_len);
  ayana_arena_free(ar, sc, sizeof(*sc));
  return cr < 0 ? cr : out_len;
}

/* Hardlink fallback copy when Android app storage refuses linkat() with EACCES/EPERM. */
static __attribute__((noinline))
long emu_hardlink_copy(struct ayana_thread *t, struct ayana_mount_scratch *sc,
                       const char *old_real, const char *new_real, long flags) {
  uint8_t st[160];
  long sf = (flags & AT_SYMLINK_FOLLOW) ? 0L : AT_SYMLINK_NOFOLLOW;
  long r = t->ops->gate(NR_NEWFSTATAT, AT_FDCWD_VAL, (long)(uintptr_t)old_real,
                        (long)(uintptr_t)st, sf, 0, 0);
  if (r < 0) return r;
  uint32_t mode = 0;
  ayana_memcpy(&mode, st + STAT_MODE_OFF, sizeof(mode));

  if ((mode & 0170000u) == 0120000u) {
    long rn = t->ops->gate(NR_READLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)old_real,
                           (long)(uintptr_t)sc->tmp, (long)(sizeof(sc->tmp) - 1u), 0, 0);
    if (rn < 0) return rn;
    sc->tmp[rn] = '\0';
    return t->ops->gate(NR_SYMLINKAT, (long)(uintptr_t)sc->tmp, AT_FDCWD_VAL,
                        (long)(uintptr_t)new_real, 0, 0, 0);
  }
  if ((mode & 0170000u) != 0100000u) return -E_PERM;

  long in_fd = t->ops->gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)old_real,
                            O_RDONLY_VAL | O_CLOEXEC_VAL, 0, 0, 0);
  if (in_fd < 0) return in_fd;
  long out_fd = t->ops->gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)new_real,
                             O_WRONLY_VAL | O_CREAT_VAL | O_EXCL_VAL | O_CLOEXEC_VAL,
                             (long)((mode & 07777u) | 0600u), 0, 0);
  if (out_fd < 0) {
    t->ops->gate(NR_CLOSE, in_fd, 0, 0, 0, 0, 0);
    return out_fd;
  }
  r = 0;
  for (;;) {
    long k = t->ops->gate(NR_READ, in_fd, (long)(uintptr_t)sc->tmp, (long)sizeof(sc->tmp), 0, 0, 0);
    if (k == 0) break;
    if (k < 0) { r = k; break; }
    long off = 0;
    while (off < k) {
      long w = t->ops->gate(NR_WRITE, out_fd, (long)(uintptr_t)(sc->tmp + off), k - off, 0, 0, 0);
      if (w <= 0) { r = (w < 0) ? w : -E_INVAL; break; }
      off += w;
    }
    if (r < 0) break;
  }
  t->ops->gate(NR_CLOSE, in_fd, 0, 0, 0, 0, 0);
  t->ops->gate(NR_CLOSE, out_fd, 0, 0, 0, 0, 0);
  if (r < 0) t->ops->gate(NR_UNLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)new_real, 0, 0, 0, 0);
  return r;
}

static long handle_mount_umount(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                                long nr, const long args[6]) {
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return -E_NOMEM;
  struct ayana_mount_scratch *sc = (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc));
  if (!sc) return -E_NOMEM;

  long r = -E_INVAL;
  if (nr == NR_UMOUNT2) {
    long n = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[0], sizeof(sc->tmp));
    if (n < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return n; }
    struct ayana_mount_match m;
    int rc = ayana_mount_resolve_at(&ctx->mount, AT_FDCWD_VAL, sc->tmp, sc, &m,
                                    t->ops->gate, &g_mnt_nrs);
    r = (rc < 0) ? rc : ayana_mount_remove(&ctx->mount, sc->virt);
  } else {
    /* mount(source, target, fstype, flags, data) */
    uint64_t mflags = (uint64_t)args[3];
    uint32_t rflags = AYANA_MNT_F_RUNTIME | ((mflags & MS_RDONLY_BIT) ? AYANA_MNT_F_RDONLY : 0u);
    long tn = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[1], sizeof(sc->tmp));
    if (tn < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return tn; }
    struct ayana_mount_match tm;
    int trc = ayana_mount_resolve_at(&ctx->mount, AT_FDCWD_VAL, sc->tmp, sc, &tm,
                                     t->ops->gate, &g_mnt_nrs);
    if (trc < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return trc; }

    if ((mflags & MS_BIND_BIT) != 0ULL && args[0] != 0) {
      struct ayana_mount_scratch *sc2 =
          (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc2));
      if (!sc2) { ayana_arena_free(ar, sc, sizeof(*sc)); return -E_NOMEM; }
      long sn = t->ops->copy_str_from_user(sc2->tmp, (const char *)(uintptr_t)args[0], sizeof(sc2->tmp));
      if (sn < 0) {
        ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return sn;
      }
      struct ayana_mount_match sm;
      int src_rc = ayana_mount_resolve_at(&ctx->mount, AT_FDCWD_VAL, sc2->tmp, sc2, &sm,
                                          t->ops->gate, &g_mnt_nrs);
      r = (src_rc < 0) ? src_rc : ayana_mount_add(&ctx->mount, sc->virt, sc2->real, AYANA_MNT_DIR, rflags, -1);
      ayana_arena_free(ar, sc2, sizeof(*sc2));
    } else {
      r = ayana_mount_add(&ctx->mount, sc->virt, sc->real, AYANA_MNT_DIR, rflags, -1);
    }
  }
  ayana_arena_free(ar, sc, sizeof(*sc));
  return r;
}

static long handle_chroot(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
  if (!ctx->mount.active_ns) return -E_PERM;
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return -E_NOMEM;
  struct ayana_mount_scratch *sc = (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc));
  if (!sc) return -E_NOMEM;

  long n = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[0], sizeof(sc->tmp));
  if (n < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return n; }

  struct ayana_mount_match m;
  int rc = ayana_mount_resolve_at(&ctx->mount, AT_FDCWD_VAL, sc->tmp, sc, &m,
                                  t->ops->gate, &g_mnt_nrs);
  if (rc < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return rc; }

  long dfd = t->ops->gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)sc->real,
                          O_PATH_VAL | O_DIRECTORY_VAL | O_CLOEXEC_VAL, 0, 0, 0);
  if (dfd < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return dfd; }
  t->ops->gate(NR_CLOSE, dfd, 0, 0, 0, 0, 0);

  size_t vn = ayana_strnlen(sc->virt, sizeof(ctx->mount.chroot_prefix) - 1u);
  ayana_memcpy(ctx->mount.chroot_prefix, sc->virt, vn);
  ctx->mount.chroot_prefix[vn] = '\0';
  ayana_arena_free(ar, sc, sizeof(*sc));
  return 0;
}

static long handle_unshare(struct ayana_min_ctx *ctx, uint64_t flags) {
  uint64_t supported = CLONE_NEWNS_BIT | CLONE_NEWUTS_BIT | CLONE_NEWTIME_BIT |
                       CLONE_NEWUSER_BIT | CLONE_NEWIPC_BIT | CLONE_NEWPID_BIT | CLONE_NEWNET_BIT;
  if ((flags & ~supported) != 0ULL) return -E_INVAL;
  if (flags & CLONE_NEWUTS_BIT) ctx->uts.ns_id++;
  if (flags & CLONE_NEWTIME_BIT) ctx->time_ns.ns_id++;
  return 0;
}

/* Table-driven path syscall translator (principle 7: driven by ayana_syscalls_aarch64). */
static __attribute__((noinline))
long handle_path_syscall(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                         long nr, const struct ayana_syscall_desc *d,
                         const long args[6]) {
  struct ayana_arena *ar = thread_arena(t, ctx);
  if (!ar) return -E_NOMEM;
  struct ayana_mount_scratch *sc = (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc));
  if (!sc) return -E_NOMEM;

  long x[6];
  for (int i = 0; i < 6; i++) x[i] = args[i];

  /* Fast dedicated handling for openat / openat2. */
  if (nr == NR_OPENAT || nr == NR_OPENAT2) {
    long pr = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[1], sizeof(sc->tmp));
    if (pr < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return pr; }
    uint64_t oflags = (uint64_t)args[2];
    uint64_t omode = (uint64_t)args[3];
    if (nr == NR_OPENAT2) {
      struct ayana_open_how how;
      long cr = t->ops->copy_from_user(&how, (const void *)(uintptr_t)args[2], sizeof(how));
      if (cr < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return cr; }
      oflags = how.flags;
      omode = how.mode;
    }
    long fd = ayana_mount_open(&ctx->mount, args[0], sc->tmp, oflags, omode,
                               sc, t->ops->gate, &g_mnt_nrs);
    ayana_arena_free(ar, sc, sizeof(*sc));
    if (fd >= 0 && ayana_fd_check_new(&ctx->fd_policy, fd) < 0) {
      t->ops->gate(NR_CLOSE, fd, 0, 0, 0, 0, 0);
      return -E_MFILE;
    }
    return fd;
  }

  /* Special empty-path cases (utimensat NULL path, newfstatat/statx AT_EMPTY_PATH). */
  if (nr == NR_UTIMENSAT && args[1] == 0) {
    ayana_arena_free(ar, sc, sizeof(*sc));
    return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
  }
  if ((nr == NR_NEWFSTATAT && (args[3] & AT_EMPTY_PATH_BIT) != 0) ||
      (nr == NR_STATX && (args[2] & AT_EMPTY_PATH_BIT) != 0)) {
    long pr = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[1], sizeof(sc->tmp));
    if (pr < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return pr; }
    if (sc->tmp[0] == '\0') {
      ayana_arena_free(ar, sc, sizeof(*sc));
      return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
    }
  }

  /* Translate up to 2 path arguments via mount table into a second buffer if needed. */
  struct ayana_mount_scratch *sc2 = NULL;
  struct ayana_mount_match m[2];
  ayana_memset(m, 0, sizeof(m));

  for (int i = 0; i < 2; i++) {
    int pa = d->path_arg[i];
    if (pa < 0) continue;
    /* symlinkat(target, newdirfd, linkpath): never rewrite symlink target (3.1). */
    if (nr == NR_SYMLINKAT && i == 0) continue;

    const char *up = (const char *)(uintptr_t)args[pa];
    if (!up) {
      if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
      ayana_arena_free(ar, sc, sizeof(*sc));
      return -E_FAULT;
    }

    struct ayana_mount_scratch *cur = sc;
    if (i == 1) {
      sc2 = (struct ayana_mount_scratch *)ayana_arena_alloc(ar, sizeof(*sc2));
      if (!sc2) { ayana_arena_free(ar, sc, sizeof(*sc)); return -E_NOMEM; }
      cur = sc2;
    }

    long pr = t->ops->copy_str_from_user(cur->tmp, up, sizeof(cur->tmp));
    if (pr < 0) {
      if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
      ayana_arena_free(ar, sc, sizeof(*sc));
      return pr;
    }

    if (ctx->mount.active_ns) {
      int da = d->dirfd_arg[i];
      long dfd = (da >= 0) ? args[da] : AT_FDCWD_VAL;
      int rc = ayana_mount_resolve_at(&ctx->mount, dfd, cur->tmp, cur, &m[i],
                                      t->ops->gate, &g_mnt_nrs);
      if (rc < 0) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return rc;
      }

      /* Refuse removing or renaming an active mount point (4.6). */
      if ((nr == NR_UNLINKAT || nr == NR_RENAMEAT || nr == NR_RENAMEAT2) &&
          ayana_mount_is_mountpoint(&ctx->mount, cur->virt)) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return -E_BUSY;
      }
      /* Shared storage (/sdcard) vfat-like semantics (3.1). */
      if ((m[i].flags & AYANA_MNT_F_SHARED_STORAGE) != 0u) {
        if (nr == NR_SYMLINKAT) {
          if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
          ayana_arena_free(ar, sc, sizeof(*sc));
          return -E_PERM;
        }
        if (nr == NR_FCHMODAT || nr == NR_FCHMODAT2 || nr == NR_FCHOWNAT) {
          if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
          ayana_arena_free(ar, sc, sizeof(*sc));
          return 0;
        }
      }
      /* Read-only mount check for disk-modifying syscalls. */
      if ((m[i].flags & AYANA_MNT_F_RDONLY) != 0u && (d->flags & AYANA_SCF_DISK_MOD) != 0u) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return -E_ROFS;
      }

      x[pa] = (long)(uintptr_t)cur->real;
      if (da >= 0) x[da] = AT_FDCWD_VAL;
    }
  }

  long r = t->ops->gate(nr, x[0], x[1], x[2], x[3], x[4], x[5]);

  /* Hardlink fallback copy on Android app storage (EACCES / EPERM). */
  if (nr == NR_LINKAT && (r == -E_ACCES || r == -E_PERM)) {
    const char *old_p = (const char *)(uintptr_t)x[1];
    const char *new_p = (const char *)(uintptr_t)x[3];
    r = emu_hardlink_copy(t, sc, old_p, new_p, x[4]);
  }

  if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
  ayana_arena_free(ar, sc, sizeof(*sc));
  return r;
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

  /* Continuity across execve / execveat (4.5, B10, B16). */
  if ((nr == NR_EXECVE || nr == NR_EXECVEAT) && ctx) {
    return handle_execve(t, ctx, nr, args);
  }

  /* Mount namespace operations & reverse path translations (3.1, 4.6). */
  if (ctx) {
    if (nr == NR_GETCWD) return handle_getcwd(t, ctx, args);
    if (nr == NR_READLINKAT) return handle_readlinkat(t, ctx, args);
    if (nr == NR_MOUNT || nr == NR_UMOUNT2) return handle_mount_umount(t, ctx, nr, args);
    if (nr == NR_CHROOT) return handle_chroot(t, ctx, args);
    if (nr == NR_UNSHARE) return handle_unshare(ctx, (uint64_t)args[0]);
  }

  /* Virtual UTS and Time namespaces (3.4). */
  if (nr == NR_UNAME) {
    return handle_uname(t, ctx, (void *)(uintptr_t)args[0]);
  }
  if (ctx) {
    if (nr == NR_SETHOSTNAME) {
      return ayana_uts_sethostname(&ctx->uts, t, (const void *)(uintptr_t)args[0], args[1], 1);
    }
    if (nr == NR_SETDOMAINNAME) {
      return ayana_uts_setdomainname(&ctx->uts, t, (const void *)(uintptr_t)args[0], args[1], 1);
    }
    if (nr == NR_CLOCK_GETTIME) {
      return ayana_time_clock_gettime(t, &ctx->time_ns, (int)args[0],
                                      (void *)(uintptr_t)args[1], NR_CLOCK_GETTIME);
    }
    if (nr == NR_GETTIMEOFDAY) {
      return ayana_time_gettimeofday(t, &ctx->time_ns, (void *)(uintptr_t)args[0],
                                     (void *)(uintptr_t)args[1], NR_GETTIMEOFDAY);
    }
    if (nr == NR_CLOCK_SETTIME) {
      long sr = ayana_time_clock_settime(t, &ctx->time_ns, (int)args[0],
                                         (const void *)(uintptr_t)args[1], 1, NR_CLOCK_GETTIME);
      if (sr == 0) sync_time_cond_flag(t, ctx);
      return sr;
    }
    if (nr == NR_CLOCK_NSLEEP) {
      return ayana_time_clock_nanosleep(t, &ctx->time_ns, (int)args[0], (int)args[1],
                                        (const void *)(uintptr_t)args[2],
                                        (void *)(uintptr_t)args[3], NR_CLOCK_NSLEEP);
    }
  }

  /* Virtual signal syscalls (4.4). */
  if (ctx && t->sig_state) {
    struct ayana_thread_sig_state *ts = (struct ayana_thread_sig_state *)t->sig_state;
    if (nr == NR_RT_SIGACTION) {
      if (t->is_vfork_child && args[1] != 0) return 0;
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
      return ayana_sig_sigaltstack(t, ts, (const void *)(uintptr_t)args[0],
                                   (void *)(uintptr_t)args[1], t->user_sp);
    }
  }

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

  if (t->window_size != 0u) {
    if (nr == NR_MMAP) {
      uint64_t fl = (uint64_t)args[3];
      if ((fl & (MAP_FIXED_BIT | MAP_FIXED_NOREPLACE_BIT)) != 0u &&
          ayana_overlaps_window((uint64_t)args[0], (uint64_t)args[1],
                                t->window_base, t->window_size)) {
        return -E_NOMEM;
      }
    } else if (nr == NR_MUNMAP || nr == NR_MPROTECT || nr == NR_MADVISE || nr == NR_PKEY_MPROTECT) {
      if (ayana_overlaps_window((uint64_t)args[0], (uint64_t)args[1],
                                t->window_base, t->window_size)) {
        return (nr == NR_MUNMAP) ? 0 : -E_NOMEM;
      }
    } else if (nr == NR_MREMAP) {
      if (ayana_overlaps_window((uint64_t)args[0], (uint64_t)args[1],
                                t->window_base, t->window_size)) {
        return -E_NOMEM;
      }
      if (((uint64_t)args[3] & MREMAP_FIXED_BIT) != 0u &&
          ayana_overlaps_window((uint64_t)args[4], (uint64_t)args[2],
                                t->window_base, t->window_size)) {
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

  /* Table-driven path translation for all remaining path syscalls. */
  if (ctx && d && (d->path_arg[0] >= 0 || d->path_arg[1] >= 0)) {
    return handle_path_syscall(t, ctx, nr, d, args);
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
