/*
 * Milestone 1, Step 3b engine implementation behind core/include/ayana/engine.h.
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
 *     Milestone 1 linkat copy fallback (replaced by hardlink store in Step 7),
 *     chroot, dynamic mount/umount2
 *   - User namespace (3.2): virtual uid/gid/groups/capabilities, user.ayana.meta
 *     xattr metadata, real disk mode >= 0600/0700, non-root DAC checks, virtual
 *     setuid/setgid + AT_SECURE on execve, mknodat device nodes
 *   - PID namespace (3.3): identity & translated PIDs, pid 1 subreaper,
 *     setpgid/getpgid/getsid/setsid, container-scoped kill(-1/0/-pgid)
 *   - Virtual UTS and Time namespaces (3.4) and virtual unshare()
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
#include "ayana/ns_pid.h"
#include "ayana/ns_user.h"
#include "ayana/ns_uts_time.h"
#include "ayana/prog_seccomp.h"
#include "ayana/shared_state.h"
#include "ayana/signals.h"
#include "ayana/token.h"
#include "ayana/vfd.h"
#include "ayana/util.h"

#define NR_LSETXATTR      6
#define NR_FSETXATTR      7
#define NR_GETXATTR       8
#define NR_LGETXATTR      9
#define NR_FGETXATTR      10
#define NR_GETCWD         17
#define NR_DUP            23
#define NR_DUP3           24
#define NR_FCNTL          25
#define NR_MKNODAT        33
#define NR_MKDIRAT        34
#define NR_UNLINKAT       35
#define NR_SYMLINKAT      36
#define NR_LINKAT         37
#define NR_RENAMEAT       38
#define NR_UMOUNT2        39
#define NR_MOUNT          40
#define NR_TRUNCATE       45
#define NR_FACCESSAT      48
#define NR_CHDIR          49
#define NR_CHROOT         51
#define NR_FCHMOD         52
#define NR_FCHMODAT       53
#define NR_FCHOWNAT       54
#define NR_FCHOWN         55
#define NR_OPENAT         56
#define NR_CLOSE          57
#define NR_PIPE2          59
#define NR_LSEEK          62
#define NR_READ           63
#define NR_WRITE          64
#define NR_PREAD64        67
#define NR_READLINKAT     78
#define NR_NEWFSTATAT     79
#define NR_FSTAT          80
#define NR_UTIMENSAT      88
#define NR_CAPGET         90
#define NR_CAPSET         91
#define NR_WAITID         95
#define NR_UNSHARE        97
#define NR_SET_ROBUST     99
#define NR_CLOCK_SETTIME  112
#define NR_CLOCK_GETTIME  113
#define NR_CLOCK_NSLEEP   115
#define NR_KILL           129
#define NR_TKILL          130
#define NR_TGKILL         131
#define NR_SIGALTSTACK    132
#define NR_RT_SIGSUSPEND  133
#define NR_RT_SIGACTION   134
#define NR_RT_SIGPROCMASK 135
#define NR_RT_SIGPENDING  136
#define NR_SETREGID       143
#define NR_SETGID         144
#define NR_SETREUID       145
#define NR_SETUID         146
#define NR_SETRESUID      147
#define NR_GETRESUID      148
#define NR_SETRESGID      149
#define NR_GETRESGID      150
#define NR_SETFSUID       151
#define NR_SETFSGID       152
#define NR_SETPGID        154
#define NR_GETPGID        155
#define NR_GETSID         156
#define NR_SETSID         157
#define NR_GETGROUPS      158
#define NR_SETGROUPS      159
#define NR_UNAME          160
#define NR_SETHOSTNAME    161
#define NR_SETDOMAINNAME  162
#define NR_GETRLIMIT      163
#define NR_SETRLIMIT      164
#define NR_PRCTL          167
#define NR_GETTIMEOFDAY   169
#define NR_GETPID         172
#define NR_GETPPID        173
#define NR_GETUID         174
#define NR_GETEUID        175
#define NR_GETGID         176
#define NR_GETEGID        177
#define NR_GETTID         178
#define NR_BRK            214
#define NR_MUNMAP         215
#define NR_MREMAP         216
#define NR_EXECVE         221
#define NR_MMAP           222
#define NR_GETSOCKOPT     209
#define NR_SENDMSG        211
#define NR_RECVMSG        212
#define NR_MPROTECT       226
#define NR_MADVISE        233
#define NR_WAIT4          260
#define NR_PRLIMIT64      261
#define NR_RENAMEAT2      276
#define NR_SECCOMP        277
#define NR_MEMFD_CREATE   279
#define NR_EXECVEAT       281
#define NR_PKEY_MPROTECT  288
#define NR_STATX          291
#define NR_CLOSE_RANGE    436
#define NR_OPENAT2        437
#define NR_FACCESSAT2     439
#define NR_FCHMODAT2      452

#define E_PERM      1
#define E_NOENT     2
#define E_NOEXEC    8
#define E_BADF      9
#define E_CHILD     10
#define E_NOMEM     12
#define E_ACCES     13
#define E_FAULT     14
#define E_BUSY      16
#define E_NOTDIR    20
#define E_ISDIR     21
#define E_INVAL     22
#define E_MFILE     24
#define E_ROFS      30
#define E_RANGE     34
#define E_NAMETOOLONG 36
#define E_NOSYS     38
#define E_LOOP      40
#define E_OPNOTSUPP 95

#define AT_FDCWD_VAL        -100L
#define AT_SYMLINK_NOFOLLOW 0x100L
#define AT_REMOVEDIR_VAL    0x200L
#define WNOWAIT_VAL         0x01000000L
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
#define PR_GET_KEEPCAPS_OP     7
#define PR_SET_KEEPCAPS_OP     8
#define PR_GET_SECCOMP_OP      21
#define PR_SET_SECCOMP_OP      22
#define PR_SET_NO_NEW_PRIVS_OP 38
#define PR_GET_NO_NEW_PRIVS_OP 39
#define SECCOMP_SET_MODE_FILTER_OP  1
#define SECCOMP_GET_ACTION_AVAIL_OP 2
#define SECCOMP_FILTER_FLAG_NEW_LISTENER_BIT (1u << 3)

#if defined(__aarch64__)
#define STAT_MODE_OFF 16u
#define STAT_UID_OFF  24u
#define STAT_GID_OFF  28u
#define STAT_SIZE_BYTES 128u
#else
#define STAT_MODE_OFF 24u
#define STAT_UID_OFF  28u
#define STAT_GID_OFF  32u
#define STAT_SIZE_BYTES 144u
#endif
#define STATX_SIZE_BYTES 256u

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
  struct ayana_creds creds;
  struct ayana_pid_state pid_ns;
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

static const struct ayana_vfd_syscalls g_vfd_nrs = {
    .nr_getsockopt = NR_GETSOCKOPT,
    .nr_fstat = NR_FSTAT,
    .nr_sendmsg = NR_SENDMSG,
    .nr_recvmsg = NR_RECVMSG,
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

  /* User namespace credentials (3.2): virtual root (0:0) by default, or restored from token. */
  ayana_creds_init(&ctx->creds, scfg->real_uid, scfg->real_gid, scfg->ruid, scfg->rgid);
  if (scfg->has_tok_creds) {
    ctx->creds.ruid = scfg->ruid;
    ctx->creds.euid = scfg->euid;
    ctx->creds.suid = scfg->suid;
    ctx->creds.fsuid = scfg->fsuid;
    ctx->creds.rgid = scfg->rgid;
    ctx->creds.egid = scfg->egid;
    ctx->creds.sgid = scfg->sgid;
    ctx->creds.fsgid = scfg->fsgid;
    ctx->creds.cap_eff = scfg->cap_eff;
    ctx->creds.cap_prm = scfg->cap_prm;
    ctx->creds.cap_inh = scfg->cap_inh;
  }

  /* PID namespace state (3.3). */
  ayana_pid_init(&ctx->pid_ns, t->pid_real, t->pid_virt,
                 scfg->ppid_virt, scfg->pgid_virt, scfg->sid_virt);
  if (ctx->pid_ns.is_translated) {
    t->cond_flags |= AYANA_COND_PID_TRANS;
  }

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
  ayana_creds_post_fork(&ctx->creds);
  ayana_pid_post_fork(&ctx->pid_ns, t->pid_real, t->pid_virt);
}

void ayana_min_record_child(struct ayana_thread *t, uint32_t child_pid) {
  if (!t || !t->engine_ctx || child_pid == 0u) return;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;
  ayana_pid_record_local_child(&ctx->pid_ns, child_pid);
}

void ayana_min_update_pid_virt(struct ayana_thread *t, uint32_t new_pid_virt) {
  if (!t || !t->engine_ctx || new_pid_virt == 0u) return;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;
  if (t->tid_real == t->pid_real) t->tid_virt = new_pid_virt;
  t->pid_virt = new_pid_virt;
  ctx->pid_ns.pid_virt = new_pid_virt;
  ctx->pid_ns.is_init = (new_pid_virt == 1u) ? 1u : 0u;
  ctx->pid_ns.is_translated = (new_pid_virt != ctx->pid_ns.pid_real) ? 1u : 0u;
  if (ctx->pid_ns.is_translated && (t->cond_flags & AYANA_COND_PID_TRANS) == 0u) {
    uint32_t old_c = t->cond_flags;
    t->cond_flags = old_c | AYANA_COND_PID_TRANS;
    if (t->dispatch_table) {
      ayana_dispatch_update(t->dispatch_table, old_c, t->cond_flags,
                            t->platform_blocked, &ctx->disp_targets);
    }
  }
}

void ayana_min_set_vfd_active(struct ayana_thread *t) {
  if (!t || !t->engine_ctx) return;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;
  uint32_t old_c = t->cond_flags;
  if ((old_c & AYANA_COND_VFD) == 0u) {
    t->cond_flags = old_c | AYANA_COND_VFD;
    if (t->dispatch_table) {
      ayana_dispatch_update(t->dispatch_table, old_c, t->cond_flags,
                            t->platform_blocked, &ctx->disp_targets);
    }
  }
}

void ayana_min_sync_vfd_cond(struct ayana_thread *t) {
  if (!t || !t->engine_ctx) return;
  struct ayana_min_ctx *ctx = (struct ayana_min_ctx *)t->engine_ctx;
  if (!ctx->shstate.base) return;
  struct ayana_sh_vfd cell;
  if (ayana_shstate_read_cell(&ctx->shstate, AYANA_TBL_VFDS, 0u, &cell, sizeof(cell)) == 1) {
    ayana_min_set_vfd_active(t);
  }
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
  if (opt == PR_GET_KEEPCAPS_OP) {
    return (long)ctx->creds.keep_caps;
  }
  if (opt == PR_SET_KEEPCAPS_OP) {
    if (args[1] != 0L && args[1] != 1L) return -E_INVAL;
    if (!t->is_vfork_child) ctx->creds.keep_caps = (uint32_t)args[1];
    return 0;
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
  int can_raise = ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_RESOURCE);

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
        if (rl.rlim_max > t->vfork.rlimit_nofile_max && !can_raise) return -E_PERM;
        t->vfork.rlimit_nofile_cur = rl.rlim_cur;
        t->vfork.rlimit_nofile_max = rl.rlim_max;
        return 0;
      }
      long sr = ayana_fd_policy_setrlimit(&ctx->fd_policy, rl.rlim_cur, rl.rlim_max, can_raise);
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
        if (new_rl.rlim_max > t->vfork.rlimit_nofile_max && !can_raise) return -E_PERM;
        t->vfork.rlimit_nofile_cur = new_rl.rlim_cur;
        t->vfork.rlimit_nofile_max = new_rl.rlim_max;
        return 0;
      }
      long sr = ayana_fd_policy_setrlimit(&ctx->fd_policy, new_rl.rlim_cur, new_rl.rlim_max, can_raise);
      if (sr < 0) return sr;
      sync_public_state(t, ctx);
    }
    return 0;
  }
  return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
}

static long handle_user_ns_syscalls(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                                    long nr, const long args[6], int *handled) {
  *handled = 1;
  switch (nr) {
    case NR_GETUID:  return (long)ctx->creds.ruid;
    case NR_GETEUID: return (long)ctx->creds.euid;
    case NR_GETGID:  return (long)ctx->creds.rgid;
    case NR_GETEGID: return (long)ctx->creds.egid;
    case NR_GETRESUID:
      return ayana_creds_getresuid(&ctx->creds, t, (void *)(uintptr_t)args[0],
                                   (void *)(uintptr_t)args[1], (void *)(uintptr_t)args[2]);
    case NR_GETRESGID:
      return ayana_creds_getresgid(&ctx->creds, t, (void *)(uintptr_t)args[0],
                                   (void *)(uintptr_t)args[1], (void *)(uintptr_t)args[2]);
    case NR_SETUID:    return ayana_creds_setuid(&ctx->creds, (uint32_t)args[0]);
    case NR_SETGID:    return ayana_creds_setgid(&ctx->creds, (uint32_t)args[0]);
    case NR_SETREUID:  return ayana_creds_setreuid(&ctx->creds, (uint32_t)args[0], (uint32_t)args[1]);
    case NR_SETREGID:  return ayana_creds_setregid(&ctx->creds, (uint32_t)args[0], (uint32_t)args[1]);
    case NR_SETRESUID: return ayana_creds_setresuid(&ctx->creds, (uint32_t)args[0], (uint32_t)args[1], (uint32_t)args[2]);
    case NR_SETRESGID: return ayana_creds_setresgid(&ctx->creds, (uint32_t)args[0], (uint32_t)args[1], (uint32_t)args[2]);
    case NR_SETFSUID:  return ayana_creds_setfsuid(&ctx->creds, (uint32_t)args[0]);
    case NR_SETFSGID:  return ayana_creds_setfsgid(&ctx->creds, (uint32_t)args[0]);
    case NR_GETGROUPS: return ayana_creds_getgroups(&ctx->creds, t, args[0], (void *)(uintptr_t)args[1]);
    case NR_SETGROUPS: return ayana_creds_setgroups(&ctx->creds, t, args[0], (const void *)(uintptr_t)args[1]);
    case NR_CAPGET:    return ayana_creds_capget(&ctx->creds, t, (void *)(uintptr_t)args[0], (void *)(uintptr_t)args[1]);
    case NR_CAPSET:    return ayana_creds_capset(&ctx->creds, t, (void *)(uintptr_t)args[0], (const void *)(uintptr_t)args[1]);
    default:
      *handled = 0;
      return 0;
  }
}

static long handle_pid_ns_syscalls(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                                   long nr, const long args[6], int *handled) {
  *handled = 1;
  switch (nr) {
    case NR_GETPID:
      return (long)(t->is_vfork_child ? t->pid_virt : ctx->pid_ns.pid_virt);
    case NR_GETPPID:
      if (t->is_vfork_child) return (long)ctx->pid_ns.pid_virt;
      if (ctx->pid_ns.ppid_virt != 0u) return (long)ctx->pid_ns.ppid_virt;
      if (ctx->pid_ns.is_init) return 0;
      return t->ops->gate(NR_GETPPID, 0, 0, 0, 0, 0, 0);
    case NR_GETTID:
      return (long)t->tid_virt;
    case NR_GETPGID:
      return ayana_pid_getpgid(&ctx->pid_ns, &ctx->shstate, (uint32_t)args[0],
                               t->ops->gate, NR_GETPGID);
    case NR_SETPGID:
      return ayana_pid_setpgid(&ctx->pid_ns, &ctx->shstate, (uint32_t)args[0], (uint32_t)args[1],
                               t->ops->gate, NR_SETPGID);
    case NR_GETSID:
      return ayana_pid_getsid(&ctx->pid_ns, &ctx->shstate, (uint32_t)args[0],
                              t->ops->gate, NR_GETSID);
    case NR_SETSID:
      return ayana_pid_setsid(&ctx->pid_ns, t->ops->gate, NR_SETSID);
    case NR_KILL:
      return ayana_pid_kill(t, &ctx->pid_ns, &ctx->shstate, (int32_t)args[0], (int)args[1],
                            ctx->creds.euid, ayana_creds_has_cap(&ctx->creds, AYANA_CAP_KILL),
                            NR_KILL);
    case NR_TKILL: {
      int32_t tid32 = (int32_t)args[0];
      if (tid32 <= 0) return -E_INVAL;
      uint32_t vtid = (uint32_t)tid32;
      if (vtid == t->tid_virt) {
        return t->ops->gate(NR_TGKILL, (long)ctx->pid_ns.pid_real, (long)t->tid_real, args[1], 0, 0, 0);
      }
      /* Try own process thread group first (kernel rejects non-member tids safely). */
      long r = t->ops->gate(NR_TGKILL, (long)ctx->pid_ns.pid_real, (long)vtid, args[1], 0, 0, 0);
      if (r != -3 /* -ESRCH */) return r;
      uint32_t rtid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, vtid);
      if (rtid == 0u) return -3;
      return t->ops->gate(NR_TGKILL, (long)rtid, (long)rtid, args[1], 0, 0, 0);
    }
    case NR_TGKILL: {
      int32_t tgid32 = (int32_t)args[0];
      int32_t tid32 = (int32_t)args[1];
      if (tgid32 <= 0 || tid32 <= 0) return -E_INVAL;
      uint32_t rtgid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, (uint32_t)tgid32);
      if (rtgid == 0u) return -3 /* -ESRCH */;
      uint32_t rtid;
      if (rtgid == ctx->pid_ns.pid_real) {
        rtid = ((uint32_t)args[1] == t->tid_virt) ? t->tid_real : (uint32_t)args[1];
      } else {
        rtid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, (uint32_t)args[1]);
        if (rtid == 0u) return -3 /* -ESRCH */;
      }
      return t->ops->gate(NR_TGKILL, (long)rtgid, (long)rtid, args[2], 0, 0, 0);
    }
    default:
      *handled = 0;
      return 0;
  }
}

struct ayana_exec_scratch {
  char path[512];
  char interp[256];
  char arg[256];
  char hdr[256];
  char *argv_vec[512];
  struct ayana_mount_scratch msc;
  struct ayana_creds next_creds;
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

  long dirfd = (nr == NR_EXECVEAT) ? (long)(int32_t)args[0] : AT_FDCWD_VAL;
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
    if (hn == -E_ISDIR) { err = -E_ACCES; goto fail_close; }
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
        for (uint32_t k = 1u; out_i < 510u; k++) {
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

  /* Apply virtual setuid / setgid bits from target_fd xattr metadata (3.2). */
  sc->next_creds = ctx->creds;
  uint32_t nnp_eff = t->is_vfork_child ? t->vfork.virt_no_new_privs : ctx->virt_no_new_privs;
  int set_secure = 0;
  struct ayana_xattr_meta tmeta;
  if (ayana_meta_get_fd(t->ops->gate, NR_FGETXATTR, (int)target_fd, &tmeta)) {
    uint32_t fuid = (tmeta.flags & AYANA_META_F_HAS_UID) ? tmeta.uid : 0u;
    uint32_t fgid = (tmeta.flags & AYANA_META_F_HAS_GID) ? tmeta.gid : 0u;
    uint32_t fmod = (tmeta.flags & AYANA_META_F_HAS_MODE) ? tmeta.mode : 0755u;
    ayana_creds_apply_exec(&sc->next_creds, fuid, fgid, fmod, nnp_eff, &set_secure);
  }

  ayana_token_init(&sc->tok);
  sc->tok.flags = AYANA_TOK_F_FILTER_INSTALLED;
  if (interp_fd >= 0) sc->tok.flags |= AYANA_TOK_F_HAS_INTERP;
  if (ctx->shstate_fd >= 0) sc->tok.flags |= AYANA_TOK_F_HAS_STATE;
  if (set_secure) sc->tok.flags |= AYANA_TOK_F_SET_SECURE;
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

  sc->tok.ruid = sc->next_creds.ruid;
  sc->tok.euid = sc->next_creds.euid;
  sc->tok.suid = sc->next_creds.suid;
  sc->tok.fsuid = sc->next_creds.fsuid;
  sc->tok.rgid = sc->next_creds.rgid;
  sc->tok.egid = sc->next_creds.egid;
  sc->tok.sgid = sc->next_creds.sgid;
  sc->tok.fsgid = sc->next_creds.fsgid;
  sc->tok.cap_eff = sc->next_creds.cap_eff;
  sc->tok.cap_prm = sc->next_creds.cap_prm;
  sc->tok.cap_inh = sc->next_creds.cap_inh;

  sc->tok.pid_virt = t->is_vfork_child ? t->pid_virt : ctx->pid_ns.pid_virt;
  sc->tok.ppid_virt = t->is_vfork_child ? ctx->pid_ns.pid_virt : ctx->pid_ns.ppid_virt;
  sc->tok.pgid_virt = ctx->pid_ns.pgid_virt;
  sc->tok.sid_virt = ctx->pid_ns.sid_virt;

  if (ctx->keeper_sock_len > 0u) {
    sc->tok.flags |= AYANA_TOK_F_HAS_KEEPER;
    ayana_memcpy(sc->tok.keeper_sock_path, ctx->keeper_sock_path, ctx->keeper_sock_len);
    sc->tok.keeper_sock_len = ctx->keeper_sock_len;
  }
  sc->tok.generation = ctx->generation + 1u;
  sc->tok.virt_no_new_privs = nnp_eff;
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

  long dirfd = (long)(int32_t)args[0];
  const char *rpath = sc->tmp;
  if (ctx->mount.active_ns) {
    struct ayana_mount_match m;
    int rc = ayana_mount_resolve_at(&ctx->mount, dirfd, sc->tmp, sc, &m, t->ops->gate, &g_mnt_nrs);
    if (rc < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return rc; }
    /* A refine error (-ELOOP, -ENAMETOOLONG, ...) leaves sc->real half-built:
     * never hand that path to the kernel, return the error instead. */
    int rrc = ayana_mount_refine_real(&ctx->mount, &m, 1, sc, t->ops->gate, &g_mnt_nrs);
    if (rrc < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return rrc; }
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

/* Milestone 1 linkat fallback copy when Android app storage refuses hard links
 * with EACCES/EPERM (full hard-link inode store arrives in Milestone 2, Step 7). */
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
  if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_ADMIN)) return -E_PERM;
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
    if (rc < 0) {
      r = rc;
    } else {
      int32_t old_fd = -1;
      r = ayana_mount_remove_ex(&ctx->mount, sc->virt, &old_fd);
      if (r == 0 && old_fd >= 0 && old_fd != ctx->mount.root_fd) {
        t->ops->gate(NR_CLOSE, (long)old_fd, 0, 0, 0, 0, 0);
      }
    }
  } else {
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
  if (!ctx->mount.active_ns || !ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_CHROOT)) {
    return -E_PERM;
  }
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
  if ((flags & CLONE_NEWUSER_BIT) != 0ULL) {
    ctx->creds.ns_id++;
    ctx->creds.cap_eff = AYANA_CAP_FULL_MASK;
    ctx->creds.cap_prm = AYANA_CAP_FULL_MASK;
    ctx->creds.cap_bnd = AYANA_CAP_FULL_MASK;
  } else if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_ADMIN)) {
    return -E_PERM;
  }
  if (flags & CLONE_NEWUTS_BIT) ctx->uts.ns_id++;
  if (flags & CLONE_NEWTIME_BIT) ctx->time_ns.ns_id++;
  if (flags & CLONE_NEWPID_BIT) ctx->pid_ns.ns_id++;
  return 0;
}

/* Virtual fchmod / fchown / fstat on an already-open descriptor. */

static __attribute__((noinline))
int patch_vfd_fstat(struct ayana_thread *t, struct ayana_min_ctx *ctx, int fd, uint8_t *st) {
  struct ayana_sh_vfd vfd;
  if (!ayana_vfd_lookup(&ctx->shstate, fd, &vfd, t->ops->gate, NR_GETSOCKOPT, NR_FSTAT)) {
    return 0;
  }
  uint64_t vsz = 0;
  uint32_t vmod = 0100444u;
  ayana_vfd_stat_meta((struct ayana_keeper_conn *)t->keeper_conn, vfd.cookie,
                      &vsz, &vmod, t->ops->gate, &g_vfd_nrs);
  uint32_t z = 0u;
  ayana_memcpy(st + STAT_MODE_OFF, &vmod, 4u);
  ayana_memcpy(st + STAT_UID_OFF, &z, 4u);
  ayana_memcpy(st + STAT_GID_OFF, &z, 4u);
  ayana_memcpy(st + 48u, &vsz, 8u);
  return 1;
}

static __attribute__((noinline))
long handle_fd_meta(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                    long nr, const long args[6]) {
  int fd = (int)args[0];
  if (ayana_fd_is_reserved(&ctx->fd_policy, fd)) return -E_BADF;

  if (nr == NR_FSTAT) {
    uint8_t st[160];
    long r = t->ops->gate(NR_FSTAT, fd, (long)(uintptr_t)st, 0, 0, 0, 0);
    if (r < 0) return r;
    if ((t->cond_flags & AYANA_COND_VFD) != 0u && t->keeper_conn && ctx->shstate.base) {
      if (patch_vfd_fstat(t, ctx, fd, st)) {
        long cr = t->ops->copy_to_user((void *)(uintptr_t)args[1], st, STAT_SIZE_BYTES);
        return cr < 0 ? cr : 0;
      }
    }
    struct ayana_xattr_meta meta;
    int has_m = ayana_meta_get_fd(t->ops->gate, NR_FGETXATTR, fd, &meta);
    ayana_stat_patch_aarch64(st, ctx->creds.real_uid, ctx->creds.real_gid,
                             has_m ? &meta : NULL, 0);
    long cr = t->ops->copy_to_user((void *)(uintptr_t)args[1], st, STAT_SIZE_BYTES);
    return cr < 0 ? cr : 0;
  }

  if (nr == NR_FCHMOD) {
    uint8_t st[160];
    long sr = t->ops->gate(NR_FSTAT, fd, (long)(uintptr_t)st, 0, 0, 0, 0);
    if (sr < 0) return sr;
    uint32_t cur_mode = 0u;
    ayana_memcpy(&cur_mode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = cur_mode & 0170000u;
    int is_dir = (ftype == 0040000u) ? 1 : 0;
    int can_xattr = (ftype == 0100000u || ftype == 0040000u) ? 1 : 0;

    struct ayana_xattr_meta meta;
    int has_m = ayana_meta_get_fd(t->ops->gate, NR_FGETXATTR, fd, &meta);
    uint32_t fuid = (has_m && (meta.flags & AYANA_META_F_HAS_UID)) ? meta.uid : 0u;
    if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_FOWNER) && ctx->creds.euid != fuid) {
      return -E_PERM;
    }

    uint32_t virt_mode = (uint32_t)args[1] & 07777u;
    uint32_t disk_mode = 0u;
    int need_x = ayana_disk_mode_for_virt(virt_mode, is_dir, &disk_mode);
    long r = t->ops->gate(NR_FCHMOD, fd, (long)disk_mode, 0, 0, 0, 0);
    if (r < 0) return r;
    if (can_xattr && (need_x || has_m)) {
      if (!has_m) ayana_memset(&meta, 0, sizeof(meta));
      meta.flags |= AYANA_META_F_HAS_MODE;
      meta.mode = virt_mode;
      long mr = ayana_meta_set_fd(t->ops->gate, NR_FSETXATTR, fd, &meta);
      if (mr < 0) return mr;
    }
    return 0;
  }

  if (nr == NR_FCHOWN) {
    uint8_t st[160];
    long sr = t->ops->gate(NR_FSTAT, fd, (long)(uintptr_t)st, 0, 0, 0, 0);
    if (sr < 0) return sr;
    uint32_t cur_mode = 0u;
    ayana_memcpy(&cur_mode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = cur_mode & 0170000u;
    uint32_t new_uid = (uint32_t)args[1];
    uint32_t new_gid = (uint32_t)args[2];
    if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_CHOWN)) {
      if (new_uid != 0xffffffffu && new_uid != ctx->creds.euid) return -E_PERM;
      if (new_gid != 0xffffffffu && !ayana_creds_in_group(&ctx->creds, new_gid)) return -E_PERM;
    }
    if (ftype != 0100000u && ftype != 0040000u) return 0; /* Linux forbids user.* xattr on pipes/devs/socks */
    struct ayana_xattr_meta meta;
    if (!ayana_meta_get_fd(t->ops->gate, NR_FGETXATTR, fd, &meta)) {
      ayana_memset(&meta, 0, sizeof(meta));
    }
    if (new_uid != 0xffffffffu) { meta.uid = new_uid; meta.flags |= AYANA_META_F_HAS_UID; }
    if (new_gid != 0xffffffffu) { meta.gid = new_gid; meta.flags |= AYANA_META_F_HAS_GID; }
    long mr = ayana_meta_set_fd(t->ops->gate, NR_FSETXATTR, fd, &meta);
    if (mr < 0) return mr;
    return 0;
  }

  return -E_NOSYS;
}

static __attribute__((noinline))
long handle_path_meta_ops(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                          long nr, const char *real_p, int is_shared_storage,
                          const long args[6]) {
  if (nr == NR_FCHMODAT || nr == NR_FCHMODAT2) {
    long flags = (nr == NR_FCHMODAT2) ? args[3] : 0L;
    uint8_t st[160];
    long sr = t->ops->gate(NR_NEWFSTATAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                           (long)(uintptr_t)st,
                           (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0L, 0, 0);
    if (sr < 0) return sr; /* returns -ENOENT even on /sdcard when file does not exist! */
    if (is_shared_storage) return 0;

    uint32_t cur_mode = 0u;
    ayana_memcpy(&cur_mode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = cur_mode & 0170000u;
    int is_dir = (ftype == 0040000u) ? 1 : 0;
    int can_xattr = (ftype == 0100000u || ftype == 0040000u) ? 1 : 0;

    struct ayana_xattr_meta meta;
    int has_m = ayana_meta_get_path(t->ops->gate, NR_LGETXATTR, real_p, &meta);
    uint32_t fuid = (has_m && (meta.flags & AYANA_META_F_HAS_UID)) ? meta.uid : 0u;
    if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_FOWNER) && ctx->creds.euid != fuid) {
      return -E_PERM;
    }

    uint32_t virt_mode = (uint32_t)args[2] & 07777u;
    uint32_t disk_mode = 0u;
    int need_x = ayana_disk_mode_for_virt(virt_mode, is_dir, &disk_mode);
    long r = t->ops->gate(NR_FCHMODAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                          (long)disk_mode, 0, 0, 0);
    if (r < 0) return r;
    if (can_xattr && (need_x || has_m)) {
      if (!has_m) ayana_memset(&meta, 0, sizeof(meta));
      meta.flags |= AYANA_META_F_HAS_MODE;
      meta.mode = virt_mode;
      long mr = ayana_meta_set_path(t->ops->gate, NR_LSETXATTR, real_p, &meta);
      if (mr < 0) return mr;
    }
    return 0;
  }

  if (nr == NR_FCHOWNAT) {
    uint8_t st[160];
    long sr = t->ops->gate(NR_NEWFSTATAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                           (long)(uintptr_t)st,
                           (args[4] & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0L, 0, 0);
    if (sr < 0) return sr; /* returns -ENOENT even on /sdcard when file does not exist! */
    if (is_shared_storage) return 0;

    uint32_t cur_mode = 0u;
    ayana_memcpy(&cur_mode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = cur_mode & 0170000u;

    uint32_t new_uid = (uint32_t)args[2];
    uint32_t new_gid = (uint32_t)args[3];
    if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_CHOWN)) {
      if (new_uid != 0xffffffffu && new_uid != ctx->creds.euid) return -E_PERM;
      if (new_gid != 0xffffffffu && !ayana_creds_in_group(&ctx->creds, new_gid)) return -E_PERM;
    }
    /* Linux VFS forbids user.* xattrs on symlinks, FIFOs, sockets, and real devices. */
    if (ftype != 0100000u && ftype != 0040000u) return 0;

    struct ayana_xattr_meta meta;
    if (!ayana_meta_get_path(t->ops->gate, NR_LGETXATTR, real_p, &meta)) {
      ayana_memset(&meta, 0, sizeof(meta));
    }
    if (new_uid != 0xffffffffu) { meta.uid = new_uid; meta.flags |= AYANA_META_F_HAS_UID; }
    if (new_gid != 0xffffffffu) { meta.gid = new_gid; meta.flags |= AYANA_META_F_HAS_GID; }
    long mr = ayana_meta_set_path(t->ops->gate, NR_LSETXATTR, real_p, &meta);
    if (mr < 0) return mr;
    return 0;
  }

  if (nr == NR_MKDIRAT) {
    uint32_t virt_mode = (uint32_t)args[2] & 07777u;
    uint32_t disk_mode = 0u;
    int need_x = ayana_disk_mode_for_virt(virt_mode, 1, &disk_mode);
    long r = t->ops->gate(NR_MKDIRAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                          (long)disk_mode, 0, 0, 0);
    if (r < 0) return r;
    if (!is_shared_storage && (need_x || ctx->creds.fsuid != 0u || ctx->creds.fsgid != 0u)) {
      struct ayana_xattr_meta meta;
      ayana_memset(&meta, 0, sizeof(meta));
      if (ctx->creds.fsuid != 0u) { meta.uid = ctx->creds.fsuid; meta.flags |= AYANA_META_F_HAS_UID; }
      if (ctx->creds.fsgid != 0u) { meta.gid = ctx->creds.fsgid; meta.flags |= AYANA_META_F_HAS_GID; }
      if (need_x) { meta.mode = virt_mode; meta.flags |= AYANA_META_F_HAS_MODE; }
      if (meta.flags != 0u) {
        long mr = ayana_meta_set_path(t->ops->gate, NR_LSETXATTR, real_p, &meta);
        if (mr < 0) {
          t->ops->gate(NR_UNLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p, AT_REMOVEDIR_VAL, 0, 0, 0);
          return mr;
        }
      }
    }
    return 0;
  }

  if (nr == NR_MKNODAT) {
    uint32_t mode = (uint32_t)args[2];
    uint32_t ftype = mode & 0170000u;
    if (ftype == 0020000u || ftype == 0060000u) {
      if (!ayana_creds_has_cap(&ctx->creds, AYANA_CAP_MKNOD)) return -E_PERM;
      long fd = t->ops->gate(NR_OPENAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                             O_WRONLY_VAL | O_CREAT_VAL | O_EXCL_VAL | O_CLOEXEC_VAL,
                             0600, 0, 0);
      if (fd < 0) return fd;
      uint64_t dev = (uint64_t)args[3];
      struct ayana_xattr_meta meta;
      ayana_memset(&meta, 0, sizeof(meta));
      meta.flags = AYANA_META_F_HAS_UID | AYANA_META_F_HAS_GID |
                   AYANA_META_F_HAS_MODE | AYANA_META_F_HAS_RDEV;
      meta.uid = ctx->creds.fsuid;
      meta.gid = ctx->creds.fsgid;
      meta.mode = mode;
      meta.rdev_major = (uint32_t)(((dev >> 8) & 0xfffu) | ((dev >> 32) & 0xfffff000u));
      meta.rdev_minor = (uint32_t)((dev & 0xffu) | ((dev >> 12) & 0xffffff00u));
      long mr = ayana_meta_set_fd(t->ops->gate, NR_FSETXATTR, (int)fd, &meta);
      t->ops->gate(NR_CLOSE, fd, 0, 0, 0, 0, 0);
      if (mr < 0) {
        t->ops->gate(NR_UNLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p, 0, 0, 0, 0);
        return mr;
      }
      return 0;
    }
    return t->ops->gate(NR_MKNODAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                        args[2], args[3], 0, 0);
  }

  if (nr == NR_FACCESSAT || nr == NR_FACCESSAT2) {
    uint8_t st[160];
    long sr = t->ops->gate(NR_NEWFSTATAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                           (long)(uintptr_t)st, 0, 0, 0);
    if (sr < 0) return sr;
    uint32_t want = (uint32_t)args[2] & 7u;
    if (want == 0u) return 0; /* F_OK */
    uint32_t pre_mode = 0u;
    ayana_memcpy(&pre_mode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = pre_mode & 0170000u;
    struct ayana_xattr_meta meta;
    int has_m = (!is_shared_storage && (ftype == 0100000u || ftype == 0040000u))
                    ? ayana_meta_get_path(t->ops->gate, NR_LGETXATTR, real_p, &meta)
                    : 0;
    ayana_stat_patch_aarch64(st, ctx->creds.real_uid, ctx->creds.real_gid,
                             has_m ? &meta : NULL, is_shared_storage);
    uint32_t fuid = 0u, fgid = 0u, fmode = 0u;
    ayana_memcpy(&fuid, st + STAT_UID_OFF, 4u);
    ayana_memcpy(&fgid, st + STAT_GID_OFF, 4u);
    ayana_memcpy(&fmode, st + STAT_MODE_OFF, 4u);
    return ayana_dac_check(&ctx->creds, fuid, fgid, fmode, want);
  }

  return -E_NOSYS;
}

static void fmt_fd_proc_path(long fd, char out[32]) {
  ayana_memcpy(out, "/proc/self/fd/", 14u);
  char d[16];
  int dt = 0;
  uint64_t uv = (uint64_t)fd;
  do { d[dt++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv > 0u && dt < 15);
  int p = 14;
  while (dt > 0) out[p++] = d[--dt];
  out[p] = '\0';
}

/* Fast O_PATH RESOLVE_IN_ROOT path for newfstatat/statx/faccessat on rootfs:
 * eliminates parent openat2 + readlinkat(/proc/self/fd) + second kernel path walk,
 * returns -ENOENT in 1 syscall, and skips getxattr completely on symlinks/FIFOs.
 * Sets *out_handled = 1 if answered (success or definitive errno). */
static __attribute__((noinline))
long try_stat_or_access_opath(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                              long nr, const struct ayana_mount_match *m,
                              int nofollow, struct ayana_mount_scratch *sc,
                              const long args[6], int *out_handled) {
  *out_handled = 0;
  long ofd = ayana_mount_open_opath(&ctx->mount, m, nofollow, sc, t->ops->gate, &g_mnt_nrs);
  if (ofd < 0) {
    if (ofd == -E_NOENT || ofd == -E_NOTDIR || ofd == -E_LOOP || ofd == -E_NAMETOOLONG) {
      *out_handled = 1;
      return ofd;
    }
    return 0; /* tripwire -EACCES, -EXDEV, -ENOSYS -> fall back cleanly */
  }

  *out_handled = 1;
  int is_ss = (m->flags & AYANA_MNT_F_SHARED_STORAGE) ? 1 : 0;

  if (nr == NR_FACCESSAT || nr == NR_FACCESSAT2) {
    uint32_t want = (uint32_t)args[2] & 7u;
    if (want == 0u) {
      t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0);
      return 0; /* F_OK */
    }
    uint8_t *st = (uint8_t *)sc->cwd;
    long sr = t->ops->gate(NR_FSTAT, ofd, (long)(uintptr_t)st, 0, 0, 0, 0);
    if (sr < 0) { t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0); return sr; }
    uint32_t fmode = 0u;
    ayana_memcpy(&fmode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = fmode & 0170000u;
    struct ayana_xattr_meta meta;
    int has_m = 0;
    if (!is_ss && (ftype == 0100000u || ftype == 0040000u)) {
      char fdp[32];
      fmt_fd_proc_path(ofd, fdp);
      has_m = ayana_meta_get_path(t->ops->gate, NR_GETXATTR, fdp, &meta);
    }
    t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0);
    ayana_stat_patch_aarch64(st, ctx->creds.real_uid, ctx->creds.real_gid,
                             has_m ? &meta : NULL, is_ss);
    uint32_t fuid = 0u, fgid = 0u;
    ayana_memcpy(&fuid, st + STAT_UID_OFF, 4u);
    ayana_memcpy(&fgid, st + STAT_GID_OFF, 4u);
    ayana_memcpy(&fmode, st + STAT_MODE_OFF, 4u);
    return ayana_dac_check(&ctx->creds, fuid, fgid, fmode, want);
  }

  if (nr == NR_NEWFSTATAT) {
    uint8_t *st = (uint8_t *)sc->cwd;
    long r = t->ops->gate(NR_FSTAT, ofd, (long)(uintptr_t)st, 0, 0, 0, 0);
    if (r < 0) { t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0); return r; }
    uint32_t fmode = 0u;
    ayana_memcpy(&fmode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = fmode & 0170000u;
    struct ayana_xattr_meta meta;
    int has_m = 0;
    if (!is_ss && (ftype == 0100000u || ftype == 0040000u)) {
      char fdp[32];
      fmt_fd_proc_path(ofd, fdp);
      has_m = ayana_meta_get_path(t->ops->gate, NR_GETXATTR, fdp, &meta);
    }
    t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0);
    ayana_stat_patch_aarch64(st, ctx->creds.real_uid, ctx->creds.real_gid,
                             has_m ? &meta : NULL, is_ss);
    long cr = t->ops->copy_to_user((void *)(uintptr_t)args[2], st, STAT_SIZE_BYTES);
    return cr < 0 ? cr : 0;
  }

  /* NR_STATX */
  uint8_t *sx = (uint8_t *)sc->cwd;
  long r = t->ops->gate(NR_STATX, ofd, (long)(uintptr_t)"",
                        args[2] | AT_EMPTY_PATH_BIT, args[3], (long)(uintptr_t)sx, 0);
  if (r < 0) { t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0); return r; }
  uint16_t smode = 0u;
  ayana_memcpy(&smode, sx + 0x1cu, 2u); /* stx_mode offset 28 */
  uint32_t ftype = (uint32_t)smode & 0170000u;
  struct ayana_xattr_meta meta;
  int has_m = 0;
  if (!is_ss && (ftype == 0100000u || ftype == 0040000u)) {
    char fdp[32];
    fmt_fd_proc_path(ofd, fdp);
    has_m = ayana_meta_get_path(t->ops->gate, NR_GETXATTR, fdp, &meta);
  }
  t->ops->gate(NR_CLOSE, ofd, 0, 0, 0, 0, 0);
  ayana_statx_patch(sx, ctx->creds.real_uid, ctx->creds.real_gid,
                    has_m ? &meta : NULL, is_ss);
  long cr = t->ops->copy_to_user((void *)(uintptr_t)args[4], sx, STATX_SIZE_BYTES);
  return cr < 0 ? cr : 0;
}

static __attribute__((noinline))
long handle_stat_path(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                      long nr, const char *real_p, int is_shared_storage,
                      const long args[6]) {
  if (nr == NR_NEWFSTATAT) {
    uint8_t st[160];
    long r = t->ops->gate(NR_NEWFSTATAT, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                          (long)(uintptr_t)st, args[3], 0, 0);
    if (r < 0) return r;
    uint32_t pre_mode = 0u;
    ayana_memcpy(&pre_mode, st + STAT_MODE_OFF, 4u);
    uint32_t ftype = pre_mode & 0170000u;
    struct ayana_xattr_meta meta;
    int has_m = (!is_shared_storage && (ftype == 0100000u || ftype == 0040000u))
                    ? ayana_meta_get_path(t->ops->gate, NR_LGETXATTR, real_p, &meta)
                    : 0;
    ayana_stat_patch_aarch64(st, ctx->creds.real_uid, ctx->creds.real_gid,
                             has_m ? &meta : NULL, is_shared_storage);
    long cr = t->ops->copy_to_user((void *)(uintptr_t)args[2], st, STAT_SIZE_BYTES);
    return cr < 0 ? cr : 0;
  }
  if (nr == NR_STATX) {
    uint8_t sx[STATX_SIZE_BYTES];
    long r = t->ops->gate(NR_STATX, AT_FDCWD_VAL, (long)(uintptr_t)real_p,
                          args[2], args[3], (long)(uintptr_t)sx, 0);
    if (r < 0) return r;
    struct ayana_xattr_meta meta;
    int has_m = (!is_shared_storage) ? ayana_meta_get_path(t->ops->gate, NR_LGETXATTR, real_p, &meta) : 0;
    ayana_statx_patch(sx, ctx->creds.real_uid, ctx->creds.real_gid,
                      has_m ? &meta : NULL, is_shared_storage);
    long cr = t->ops->copy_to_user((void *)(uintptr_t)args[4], sx, STATX_SIZE_BYTES);
    return cr < 0 ? cr : 0;
  }
  return -E_NOSYS;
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

  /* Fast dedicated handling for openat / openat2 (+ non-root DAC check + disk mode rule). */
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

    uint32_t disk_mode = (uint32_t)omode;
    int need_xattr_mode = 0;
    if ((oflags & (uint64_t)O_CREAT_VAL) != 0ULL) {
      need_xattr_mode = ayana_disk_mode_for_virt((uint32_t)omode, 0, &disk_mode);
    }

    /* Non-root virtual DAC check on existing target file (3.2). */
    if (ctx->creds.euid != 0u && !ayana_creds_has_cap(&ctx->creds, AYANA_CAP_DAC_OVERRIDE)) {
      struct ayana_mount_match dm;
      const char *chk_p = sc->tmp;
      int is_ss = 0;
      if (ctx->mount.active_ns) {
        if (ayana_mount_resolve_at(&ctx->mount, args[0], sc->tmp, sc, &dm, t->ops->gate, &g_mnt_nrs) > 0) {
          chk_p = sc->real;
          is_ss = (dm.flags & AYANA_MNT_F_SHARED_STORAGE) ? 1 : 0;
        }
      }
      uint8_t *st = (uint8_t *)sc->cwd; /* 1024 B arena scratch */
      if (t->ops->gate(NR_NEWFSTATAT, AT_FDCWD_VAL, (long)(uintptr_t)chk_p,
                       (long)(uintptr_t)st, 0, 0, 0) == 0) {
        struct ayana_xattr_meta meta;
        int hm = (!is_ss) ? ayana_meta_get_path(t->ops->gate, NR_LGETXATTR, chk_p, &meta) : 0;
        ayana_stat_patch_aarch64(st, ctx->creds.real_uid, ctx->creds.real_gid,
                                 hm ? &meta : NULL, is_ss);
        uint32_t fuid = 0u, fgid = 0u, fmode = 0u;
        ayana_memcpy(&fuid, st + STAT_UID_OFF, 4u);
        ayana_memcpy(&fgid, st + STAT_GID_OFF, 4u);
        ayana_memcpy(&fmode, st + STAT_MODE_OFF, 4u);
        uint32_t acc = (uint32_t)(oflags & 3ULL);
        uint32_t want = (acc == 0u) ? 4u : ((acc == 1u) ? 2u : 6u);
        if (ayana_dac_check(&ctx->creds, fuid, fgid, fmode, want) < 0) {
          ayana_arena_free(ar, sc, sizeof(*sc));
          return -E_ACCES;
        }
      }
    }

    /* Route keeper-generated /proc files through VFD_OPEN when keeper is connected (4.9). */
    if (t->keeper_conn && ((struct ayana_keeper_conn *)t->keeper_conn)->fd >= 0 &&
        ctx->shstate.base) {
      struct ayana_mount_match gm;
      const char *vp_chk = sc->tmp;
      if (ctx->mount.active_ns) {
        if (ayana_mount_resolve_at(&ctx->mount, args[0], sc->tmp, sc, &gm,
                                   t->ops->gate, &g_mnt_nrs) > 0) {
          vp_chk = sc->virt;
        }
      }
      if (ayana_vfd_is_generated_path(vp_chk)) {
        long vfd = ayana_vfd_open((struct ayana_keeper_conn *)t->keeper_conn,
                                  ctx->pid_ns.pid_real, ctx->pid_ns.pid_virt,
                                  vp_chk, oflags, t->ops->gate, &g_vfd_nrs);
        ayana_arena_free(ar, sc, sizeof(*sc));
        if (vfd >= 0) {
          if (ayana_fd_check_new(&ctx->fd_policy, vfd) < 0) {
            t->ops->gate(NR_CLOSE, vfd, 0, 0, 0, 0, 0);
            return -E_MFILE;
          }
          ayana_min_set_vfd_active(t);
        }
        return vfd;
      }
    }

    int creat_is_ss = 0;
    int creat_existed = 0;
    int creat_resolved = 0;
    if ((oflags & (uint64_t)O_CREAT_VAL) != 0ULL &&
        (need_xattr_mode || ctx->creds.fsuid != 0u || ctx->creds.fsgid != 0u)) {
      struct ayana_mount_match cm;
      const char *chk_p = sc->tmp;
      long chk_dfd = args[0];
      if (ctx->mount.active_ns) {
        if (ayana_mount_resolve_at(&ctx->mount, args[0], sc->tmp, sc, &cm,
                                   t->ops->gate, &g_mnt_nrs) > 0) {
          chk_p = sc->real;
          chk_dfd = AT_FDCWD_VAL;
          creat_resolved = 1;
          creat_is_ss = (cm.flags & AYANA_MNT_F_SHARED_STORAGE) ? 1 : 0;
        }
      }
      if (!creat_is_ss && (!ctx->mount.active_ns || creat_resolved)) {
        uint8_t *st_pre = (uint8_t *)sc->cwd;
        if (t->ops->gate(NR_NEWFSTATAT, chk_dfd, (long)(uintptr_t)chk_p,
                         (long)(uintptr_t)st_pre, AT_SYMLINK_NOFOLLOW, 0, 0) == 0) {
          creat_existed = 1;
        }
      }
    }

    long fd = ayana_mount_open(&ctx->mount, args[0], sc->tmp, oflags, (uint64_t)disk_mode,
                               sc, t->ops->gate, &g_mnt_nrs);
    if (fd >= 0 && (oflags & (uint64_t)O_CREAT_VAL) != 0ULL &&
        !creat_is_ss && !creat_existed &&
        (need_xattr_mode || ctx->creds.fsuid != 0u || ctx->creds.fsgid != 0u)) {
      struct ayana_xattr_meta meta;
      ayana_memset(&meta, 0, sizeof(meta));
      if (ctx->creds.fsuid != 0u) { meta.uid = ctx->creds.fsuid; meta.flags |= AYANA_META_F_HAS_UID; }
      if (ctx->creds.fsgid != 0u) { meta.gid = ctx->creds.fsgid; meta.flags |= AYANA_META_F_HAS_GID; }
      if (need_xattr_mode) { meta.mode = (uint32_t)omode & 07777u; meta.flags |= AYANA_META_F_HAS_MODE; }
      if (meta.flags != 0u) {
        long mr = ayana_meta_set_fd(t->ops->gate, NR_FSETXATTR, (int)fd, &meta);
        if (mr < 0) {
          t->ops->gate(NR_CLOSE, fd, 0, 0, 0, 0, 0);
          if (!ctx->mount.active_ns) {
            t->ops->gate(NR_UNLINKAT, args[0], (long)(uintptr_t)sc->tmp, 0, 0, 0, 0);
          } else {
            struct ayana_mount_match um;
            /* Only unlink when the path resolved cleanly: on a refine error we
             * would otherwise unlink whatever sc->real currently holds (e.g. the
             * loop symlink itself). Leaving the created file is the safe outcome. */
            if (ayana_mount_resolve_at(&ctx->mount, args[0], sc->tmp, sc, &um,
                                       t->ops->gate, &g_mnt_nrs) > 0 &&
                ayana_mount_refine_real(&ctx->mount, &um, 1, sc, t->ops->gate, &g_mnt_nrs) >= 0) {
              t->ops->gate(NR_UNLINKAT, AT_FDCWD_VAL, (long)(uintptr_t)sc->real, 0, 0, 0, 0);
            }
          }
          ayana_arena_free(ar, sc, sizeof(*sc));
          return mr;
        }
      }
    }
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
  if ((nr == NR_FCHOWNAT && (args[4] & AT_EMPTY_PATH_BIT) != 0) ||
      (nr == NR_FCHMODAT2 && (args[3] & AT_EMPTY_PATH_BIT) != 0)) {
    long pr = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[1], sizeof(sc->tmp));
    if (pr < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return pr; }
    if (sc->tmp[0] == '\0') {
      ayana_arena_free(ar, sc, sizeof(*sc));
      if (nr == NR_FCHOWNAT) {
        long fargs[6] = { args[0], args[2], args[3], 0, 0, 0 };
        return handle_fd_meta(t, ctx, NR_FCHOWN, fargs);
      }
      long fargs[6] = { args[0], args[2], 0, 0, 0, 0 };
      return handle_fd_meta(t, ctx, NR_FCHMOD, fargs);
    }
  }
  if ((nr == NR_NEWFSTATAT && (args[3] & AT_EMPTY_PATH_BIT) != 0) ||
      (nr == NR_STATX && (args[2] & AT_EMPTY_PATH_BIT) != 0)) {
    long pr = t->ops->copy_str_from_user(sc->tmp, (const char *)(uintptr_t)args[1], sizeof(sc->tmp));
    if (pr < 0) { ayana_arena_free(ar, sc, sizeof(*sc)); return pr; }
    if (sc->tmp[0] == '\0') {
      if (nr == NR_NEWFSTATAT) {
        ayana_arena_free(ar, sc, sizeof(*sc));
        long fargs[6] = { args[0], args[2], 0, 0, 0, 0 };
        return handle_fd_meta(t, ctx, NR_FSTAT, fargs);
      }
      uint8_t *sx = (uint8_t *)sc->real;
      long r = t->ops->gate(NR_STATX, args[0], args[1], args[2], args[3], (long)(uintptr_t)sx, 0);
      if (r == 0) {
        struct ayana_xattr_meta meta;
        int hm = ayana_meta_get_fd(t->ops->gate, NR_FGETXATTR, (int)args[0], &meta);
        ayana_statx_patch(sx, ctx->creds.real_uid, ctx->creds.real_gid, hm ? &meta : NULL, 0);
        long cr = t->ops->copy_to_user((void *)(uintptr_t)args[4], sx, STATX_SIZE_BYTES);
        if (cr < 0) r = cr;
      }
      ayana_arena_free(ar, sc, sizeof(*sc));
      return r;
    }
  }

  /* Translate up to 2 path arguments via mount table. */
  struct ayana_mount_scratch *sc2 = NULL;
  struct ayana_mount_match m[2];
  ayana_memset(m, 0, sizeof(m));

  for (int i = 0; i < 2; i++) {
    int pa = d->path_arg[i];
    if (pa < 0) continue;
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
      long dfd = (da >= 0) ? (long)(int32_t)args[da] : AT_FDCWD_VAL;
      int rc = ayana_mount_resolve_at(&ctx->mount, dfd, cur->tmp, cur, &m[i],
                                      t->ops->gate, &g_mnt_nrs);
      if (rc < 0) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return rc;
      }

      if ((nr == NR_UNLINKAT || nr == NR_RENAMEAT || nr == NR_RENAMEAT2) &&
          ayana_mount_is_mountpoint(&ctx->mount, cur->virt)) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return -E_BUSY;
      }
      if ((m[i].flags & AYANA_MNT_F_SHARED_STORAGE) != 0u && nr == NR_SYMLINKAT) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return -E_PERM;
      }
      if ((m[i].flags & AYANA_MNT_F_RDONLY) != 0u && (d->flags & AYANA_SCF_DISK_MOD) != 0u) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return -E_ROFS;
      }

      int nf = 1;
      if (nr == NR_NEWFSTATAT || nr == NR_STATX || nr == NR_FACCESSAT ||
          nr == NR_FACCESSAT2 || nr == NR_FCHMODAT || nr == NR_FCHMODAT2 ||
          nr == NR_FCHOWNAT || nr == NR_UTIMENSAT || nr == NR_CHDIR ||
          nr == NR_TRUNCATE) {
        nf = 0;
        if ((nr == NR_NEWFSTATAT && (args[3] & AT_SYMLINK_NOFOLLOW) != 0) ||
            (nr == NR_STATX && (args[2] & AT_SYMLINK_NOFOLLOW) != 0) ||
            (nr == NR_FCHOWNAT && (args[4] & AT_SYMLINK_NOFOLLOW) != 0) ||
            (nr == NR_UTIMENSAT && (args[3] & AT_SYMLINK_NOFOLLOW) != 0) ||
            ((nr == NR_FCHMODAT || nr == NR_FCHMODAT2) && (args[3] & AT_SYMLINK_NOFOLLOW) != 0)) {
          nf = 1;
        }
      }
      if (i == 0 && (nr == NR_NEWFSTATAT || nr == NR_STATX ||
                     nr == NR_FACCESSAT || nr == NR_FACCESSAT2) &&
          m[0].kind == AYANA_MNT_DIR && m[0].is_root && m[0].dir_fd >= 0 &&
          !ctx->mount.has_runtime_mounts) {
        int handled = 0;
        long fr = try_stat_or_access_opath(t, ctx, nr, &m[0], nf, cur, args, &handled);
        if (handled) {
          ayana_arena_free(ar, sc, sizeof(*sc));
          return fr;
        }
      }
      int rrc = ayana_mount_refine_real(&ctx->mount, &m[i], nf, cur, t->ops->gate, &g_mnt_nrs);
      if (rrc < 0) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return rrc;
      }
      if ((m[i].flags & AYANA_MNT_F_RDONLY) != 0u && (d->flags & AYANA_SCF_DISK_MOD) != 0u) {
        if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
        ayana_arena_free(ar, sc, sizeof(*sc));
        return -E_ROFS;
      }
      x[pa] = (long)(uintptr_t)cur->real;
      if (da >= 0) x[da] = AT_FDCWD_VAL;
    } else {
      x[pa] = (long)(uintptr_t)cur->tmp;
    }
  }

  const char *p0 = (const char *)(uintptr_t)x[d->path_arg[0]];
  int ss0 = (m[0].flags & AYANA_MNT_F_SHARED_STORAGE) ? 1 : 0;
  long r;

  if (nr == NR_FCHMODAT || nr == NR_FCHMODAT2 || nr == NR_FCHOWNAT ||
      nr == NR_MKNODAT || nr == NR_MKDIRAT || nr == NR_FACCESSAT || nr == NR_FACCESSAT2) {
    r = handle_path_meta_ops(t, ctx, nr, p0, ss0, args);
  } else if (nr == NR_NEWFSTATAT || nr == NR_STATX) {
    r = handle_stat_path(t, ctx, nr, p0, ss0, args);
  } else {
    r = t->ops->gate(nr, x[0], x[1], x[2], x[3], x[4], x[5]);
    if (nr == NR_LINKAT && (r == -E_ACCES || r == -E_PERM)) {
      const char *old_p = (const char *)(uintptr_t)x[1];
      const char *new_p = (const char *)(uintptr_t)x[3];
      r = emu_hardlink_copy(t, sc, old_p, new_p, x[4]);
    }
  }

  if (sc2) ayana_arena_free(ar, sc2, sizeof(*sc2));
  ayana_arena_free(ar, sc, sizeof(*sc));
  return r;
}


static __attribute__((noinline))
long handle_vfd_io(struct ayana_thread *t, struct ayana_min_ctx *ctx,
                   long nr, const long args[6], int *handled) {
  *handled = 0;
  if (!t->keeper_conn || ((struct ayana_keeper_conn *)t->keeper_conn)->fd < 0 || !ctx->shstate.base) {
    return 0;
  }
  int fd = (int)args[0];
  struct ayana_sh_vfd vfd;
  if (!ayana_vfd_lookup(&ctx->shstate, fd, &vfd, t->ops->gate, NR_GETSOCKOPT, NR_FSTAT)) {
    return 0;
  }
  *handled = 1;
  struct ayana_keeper_conn *kc = (struct ayana_keeper_conn *)t->keeper_conn;
  if (nr == NR_LSEEK) {
    return ayana_vfd_lseek(kc, vfd.cookie, (int64_t)args[1], (int)args[2],
                           t->ops->gate, &g_vfd_nrs);
  }
  if (nr == NR_READ || nr == NR_PREAD64) {
    uint64_t want = (uint64_t)args[2];
    if (want == 0u) return 0;
    if (want > AYANA_KEEPER_MAX_IO) want = AYANA_KEEPER_MAX_IO;
    struct ayana_arena *ar = thread_arena(t, ctx);
    if (!ar) return -E_NOMEM;
    void *kbuf = ayana_arena_alloc(ar, (size_t)want);
    if (!kbuf) return -E_NOMEM;
    long n = ayana_vfd_read(kc, vfd.cookie, kbuf, (uint32_t)want,
                            (nr == NR_PREAD64) ? 1 : 0, (uint64_t)args[3],
                            t->ops->gate, &g_vfd_nrs);
    if (n > 0) {
      long cr = t->ops->copy_to_user((void *)(uintptr_t)args[1], kbuf, (uint64_t)n);
      if (cr < 0) n = cr;
    }
    ayana_arena_free(ar, kbuf, (size_t)want);
    return n;
  }
  return -E_INVAL;
}


static __attribute__((noinline))
void sync_reaped_child(struct ayana_thread *t, struct ayana_min_ctx *ctx, uint32_t child_rpid) {
  ayana_pid_forget_local_child(&ctx->pid_ns, child_rpid);
  if (ctx->shstate.base && t->keeper_conn &&
      ((struct ayana_keeper_conn *)t->keeper_conn)->fd >= 0) {
    struct ayana_sh_proc sp;
    if (ayana_shstate_find_proc_by_rpid(&ctx->shstate, child_rpid, &sp) &&
        (sp.flags & AYANA_SHPROC_F_NEEDS_CLEANUP) != 0u &&
        (sp.flags & AYANA_SHPROC_F_CLEANED) == 0u) {
      struct ayana_keeper_req req;
      struct ayana_keeper_rep rep;
      ayana_memset(&req, 0, sizeof(req));
      ayana_memset(&rep, 0, sizeof(rep));
      req.op = AYANA_KOP_WAIT_CLEANUP;
      req.pid_real = ctx->pid_ns.pid_real;
      req.pid_virt = ctx->pid_ns.pid_virt;
      req.arg0 = (uint64_t)child_rpid;
      struct ayana_keeper_msg_syscalls mnrs = { NR_SENDMSG, NR_RECVMSG };
      ayana_keeper_conn_rpc_io((struct ayana_keeper_conn *)t->keeper_conn,
                               &req, NULL, 0u, &rep, NULL, 0u, NULL, NULL,
                               t->ops->gate, &mnrs);
    }
  }
}

static __attribute__((noinline))
long handle_waitid(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
  int32_t idtype = (int32_t)args[0];
  int32_t id32 = (int32_t)args[1];
  int32_t opts = (int32_t)args[3];
  long id_in = (long)id32;
  if (idtype == 1 /* P_PID */ && id32 > 0) {
    uint32_t rpid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, (uint32_t)id32);
    if (rpid != 0u) id_in = (long)rpid;
  } else if (idtype == 2 /* P_PGID */) {
    uint32_t vpgid = (id32 <= 0) ? ctx->pid_ns.pgid_virt : (uint32_t)id32;
    uint32_t rpgid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, vpgid);
    if (rpgid == 0u) return -E_CHILD;
    id_in = (long)rpgid;
  }
  long r = t->ops->gate(NR_WAITID, (long)idtype, id_in, args[2], (long)opts, args[4], 0);
  if (r == 0 && args[2] != 0) {
    int32_t reaped_pid = 0;
    uint8_t *infop = (uint8_t *)(uintptr_t)args[2];
    if (t->ops->copy_from_user(&reaped_pid, infop + 16u, sizeof(reaped_pid)) == 0 && reaped_pid > 0) {
      /* WNOWAIT leaves the child waitable; do not forget it until actually reaped. */
      if (((long)opts & WNOWAIT_VAL) == 0L) {
        sync_reaped_child(t, ctx, (uint32_t)reaped_pid);
      }
      if (ctx->shstate.base) {
        int32_t vpid = (int32_t)ayana_pid_r2v(&ctx->pid_ns, &ctx->shstate, (uint32_t)reaped_pid);
        if (vpid != reaped_pid) {
          t->ops->copy_to_user(infop + 16u, &vpid, sizeof(vpid));
        }
      }
    }
  }
  return r;
}

static __attribute__((noinline))
long handle_wait4(struct ayana_thread *t, struct ayana_min_ctx *ctx, const long args[6]) {
  int32_t pid32 = (int32_t)args[0];
  long pid_in = (long)pid32;
  if (pid32 > 0) {
    uint32_t rpid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, (uint32_t)pid32);
    if (rpid != 0u) pid_in = (long)rpid;
  } else if (pid32 == 0 && (ctx->pid_ns.is_translated || ctx->shstate.base != NULL)) {
    uint32_t rpgid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, ctx->pid_ns.pgid_virt);
    if (rpgid == 0u) return -E_CHILD;
    pid_in = -(long)rpgid;
  } else if (pid32 < -1) {
    uint32_t vpgid = (uint32_t)(-(int64_t)pid32);
    uint32_t rpgid = ayana_pid_v2r(&ctx->pid_ns, &ctx->shstate, vpgid);
    if (rpgid == 0u) return -E_CHILD;
    pid_in = -(long)rpgid;
  }
  long r = t->ops->gate(NR_WAIT4, pid_in, args[1], args[2], args[3], 0, 0);
  if (r > 0) {
    sync_reaped_child(t, ctx, (uint32_t)r);
    if (ctx->shstate.base) {
      return (long)ayana_pid_r2v(&ctx->pid_ns, &ctx->shstate, (uint32_t)r);
    }
  }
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

  /* Virtual descriptor I/O (4.9) when AYANA_COND_VFD is active. */
  if (ctx && (t->cond_flags & AYANA_COND_VFD) != 0u &&
      (nr == NR_READ || nr == NR_PREAD64 || nr == NR_LSEEK)) {
    int vh = 0;
    long vr = handle_vfd_io(t, ctx, nr, args, &vh);
    if (vh) return vr;
  }

  if (ctx && nr == NR_WAIT4) {
    return handle_wait4(t, ctx, args);
  }
  if (ctx && nr == NR_WAITID) {
    return handle_waitid(t, ctx, args);
  }

  /* Continuity across execve / execveat (4.5, B10, B16). */
  if ((nr == NR_EXECVE || nr == NR_EXECVEAT) && ctx) {
    return handle_execve(t, ctx, nr, args);
  }

  /* User and PID namespace syscalls (3.2, 3.3). */
  if (ctx) {
    int handled = 0;
    long ur = handle_user_ns_syscalls(t, ctx, nr, args, &handled);
    if (handled) return ur;
    long pr = handle_pid_ns_syscalls(t, ctx, nr, args, &handled);
    if (handled) return pr;
  }

  /* Mount namespace operations & reverse path translations (3.1, 4.6). */
  if (ctx) {
    if (nr == NR_GETCWD) return handle_getcwd(t, ctx, args);
    if (nr == NR_READLINKAT) return handle_readlinkat(t, ctx, args);
    if (nr == NR_MOUNT || nr == NR_UMOUNT2) return handle_mount_umount(t, ctx, nr, args);
    if (nr == NR_CHROOT) return handle_chroot(t, ctx, args);
    if (nr == NR_UNSHARE) return handle_unshare(ctx, (uint64_t)args[0]);
    if (nr == NR_FSTAT || nr == NR_FCHMOD || nr == NR_FCHOWN) {
      return handle_fd_meta(t, ctx, nr, args);
    }
  }

  /* Virtual UTS and Time namespaces (3.4) -- gated by real virtual capabilities. */
  if (nr == NR_UNAME) {
    return handle_uname(t, ctx, (void *)(uintptr_t)args[0]);
  }
  if (ctx) {
    if (nr == NR_SETHOSTNAME) {
      return ayana_uts_sethostname(&ctx->uts, t, (const void *)(uintptr_t)args[0], args[1],
                                   ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_ADMIN));
    }
    if (nr == NR_SETDOMAINNAME) {
      return ayana_uts_setdomainname(&ctx->uts, t, (const void *)(uintptr_t)args[0], args[1],
                                     ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_ADMIN));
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
                                         (const void *)(uintptr_t)args[1],
                                         ayana_creds_has_cap(&ctx->creds, AYANA_CAP_SYS_TIME),
                                         NR_CLOCK_GETTIME);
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
      return ayana_sig_rt_sigaction(t, &ctx->sig_table, (int)args[0],
                                    (const void *)(uintptr_t)args[1],
                                    (void *)(uintptr_t)args[2],
                                    (uint64_t)args[3],
                                    ctx->sig_trampoline_addr, NR_RT_SIGACTION);
    }
    if (nr == NR_RT_SIGSUSPEND) {
      return ayana_sig_rt_sigsuspend(t, ts, (const void *)(uintptr_t)args[0],
                                     (uint64_t)args[1], NR_RT_SIGSUSPEND);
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
      if (ayana_fd_is_reserved(&ctx->fd_policy, (long)(int32_t)args[0])) return -E_BADF;
    } else if (nr == NR_CLOSE_RANGE) {
      uint32_t clamped = 0u;
      int rc = ayana_fd_clamp_close_range(&ctx->fd_policy,
                                          (uint32_t)args[0], (uint32_t)args[1], &clamped);
      if (rc < 0) return rc;
      if (rc == 0) return 0;
      return t->ops->gate(NR_CLOSE_RANGE, args[0], (long)clamped, args[2], 0, 0, 0);
    } else if (nr == NR_DUP) {
      long fd0 = (long)(int32_t)args[0];
      if (ayana_fd_is_reserved(&ctx->fd_policy, fd0)) return -E_BADF;
      long nfd = t->ops->gate(NR_DUP, fd0, 0, 0, 0, 0, 0);
      if (nfd >= 0 && ayana_fd_check_new(&ctx->fd_policy, nfd) < 0) {
        t->ops->gate(NR_CLOSE, nfd, 0, 0, 0, 0, 0);
        return -E_MFILE;
      }
      return nfd;
    } else if (nr == NR_DUP3) {
      if (ayana_fd_is_reserved(&ctx->fd_policy, (long)(int32_t)args[0])) return -E_BADF;
      long dc = ayana_fd_check_dup_target(&ctx->fd_policy, (long)(int32_t)args[1]);
      if (dc < 0) return dc;
    } else if (nr == NR_FCNTL) {
      long fd0 = (long)(int32_t)args[0];
      long cmd = (long)(int32_t)args[1];
      if (ayana_fd_is_reserved(&ctx->fd_policy, fd0)) return -E_BADF;
      if (cmd == F_DUPFD_CMD || cmd == F_DUPFD_CLOEXEC_CMD) {
        long min_fd = (long)(int32_t)args[2];
        long fc = ayana_fd_check_fcntl_dup_arg(&ctx->fd_policy, min_fd);
        if (fc < 0) return fc;
        long nfd = t->ops->gate(NR_FCNTL, fd0, cmd, min_fd, 0, 0, 0);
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
