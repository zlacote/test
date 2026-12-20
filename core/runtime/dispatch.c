/*
 * Freestanding per-process dispatch table computation (execution-model 4.8, 4.9).
 *
 * Driven solely by the generated syscall description table, process condition
 * flags, and per-device platform census bitmap (principle 7).
 */
#include "ayana/dispatch.h"
#include "syscall_table_gen.h"

enum ayana_dispatch_kind ayana_dispatch_base_route(
    uint32_t nr, uint32_t cond_flags,
    const struct ayana_syscall_mask *platform_blocked) {
  if (nr >= AYANA_MAX_SYSCALL_NR) return AYANA_DISP_DIRECT;

  /* Never forward a platform-killed syscall straight to the kernel gate;
   * Android's seccomp filter kills blocked syscalls regardless of IP. */
  if (platform_blocked && ayana_mask_test(platform_blocked, nr)) {
    return AYANA_DISP_ENGINE;
  }

  const struct ayana_syscall_desc *d = &ayana_syscalls_aarch64[nr];
  if (!d->valid) return AYANA_DISP_DIRECT;

  uint32_t f = d->flags;

  if (d->sc_class == AYANA_SC_UNTRAPPED) {
    if ((f & AYANA_SCF_TIME_ONLY) && (cond_flags & AYANA_COND_TIME_OFFSET)) {
      return AYANA_DISP_ENGINE;
    }
    return AYANA_DISP_DIRECT;
  }

  if (d->sc_class == AYANA_SC_ENGINE) {
    if (f & AYANA_SCF_TIME_ONLY) {
      return (cond_flags & AYANA_COND_TIME_OFFSET) ? AYANA_DISP_ENGINE : AYANA_DISP_DIRECT;
    }
    if (f & AYANA_SCF_WAIT_ONLY) {
      if (cond_flags & AYANA_COND_STOPPABLE) return AYANA_DISP_ENGINE;
      if ((f & AYANA_SCF_PI_FUTEX) && (cond_flags & AYANA_COND_PID_TRANS)) {
        return AYANA_DISP_ENGINE;
      }
      if ((d->out_trans & AYANA_OUT_TIME) && (cond_flags & AYANA_COND_TIME_OFFSET)) {
        return AYANA_DISP_ENGINE;
      }
      return AYANA_DISP_DIRECT;
    }
    return AYANA_DISP_ENGINE;
  }

  /* AYANA_SC_DESC: descriptor syscall. */
  if (cond_flags & AYANA_COND_VFD) return AYANA_DISP_ENGINE;

  if (f & AYANA_SCF_VFD_POLL) {
    return (cond_flags & AYANA_COND_STOPPABLE) ? AYANA_DISP_ENGINE : AYANA_DISP_DIRECT;
  }

  if (f & AYANA_SCF_DESC_MGMT) {
    if (cond_flags & AYANA_COND_TRACKED_FD) return AYANA_DISP_ENGINE;
    if ((d->out_trans & AYANA_OUT_PID) && (cond_flags & AYANA_COND_PID_TRANS)) {
      return AYANA_DISP_ENGINE;
    }
    return AYANA_DISP_DESC_MGMT;
  }

  if (f & AYANA_SCF_IOCTL) {
    if ((d->out_trans & AYANA_OUT_PID) && (cond_flags & AYANA_COND_PID_TRANS)) {
      return AYANA_DISP_ENGINE;
    }
    return AYANA_DISP_DIRECT;
  }

  if (f & AYANA_SCF_PURE_IO) {
    if ((f & AYANA_SCF_TIME_ONLY) && (cond_flags & AYANA_COND_TIME_OFFSET)) {
      return AYANA_DISP_ENGINE;
    }
    return AYANA_DISP_DIRECT;
  }

  if (f & AYANA_SCF_SOCK_ADDR_OPT) return AYANA_DISP_SOCK_FAST;

  if (d->fd_out_kind == AYANA_FDOUT_RET && d->out_trans == 0u &&
      d->path_arg[0] < 0 && d->pid_arg_mask == 0u) {
    return (cond_flags & AYANA_COND_NOFILE_LIMIT) ? AYANA_DISP_DESC_LIMIT : AYANA_DISP_DIRECT;
  }

  return AYANA_DISP_ENGINE;
}

enum ayana_dispatch_kind ayana_dispatch_route(
    uint32_t nr, uint32_t cond_flags,
    const struct ayana_syscall_mask *platform_blocked) {
  enum ayana_dispatch_kind base = ayana_dispatch_base_route(nr, cond_flags, platform_blocked);
  if (cond_flags & AYANA_COND_PROG_FILTER) {
    if (nr >= AYANA_MAX_SYSCALL_NR) return AYANA_DISP_PROG_SECCOMP;
    if (platform_blocked && ayana_mask_test(platform_blocked, nr)) {
      return AYANA_DISP_PROG_SECCOMP;
    }
    const struct ayana_syscall_desc *d = &ayana_syscalls_aarch64[nr];
    if (!d->valid || d->sc_class != AYANA_SC_UNTRAPPED) {
      return AYANA_DISP_PROG_SECCOMP;
    }
  }
  return base;
}

uint64_t ayana_dispatch_target_addr(enum ayana_dispatch_kind kind,
                                    const struct ayana_dispatch_targets *targets) {
  if (!targets) return 0u;
  switch (kind) {
    case AYANA_DISP_DIRECT:       return targets->direct;
    case AYANA_DISP_DESC_LIMIT:   return targets->desc_limit;
    case AYANA_DISP_DESC_MGMT:    return targets->desc_mgmt;
    case AYANA_DISP_SOCK_FAST:    return targets->sock_fast;
    case AYANA_DISP_ENGINE:       return targets->engine;
    case AYANA_DISP_PROG_SECCOMP: return targets->prog_seccomp;
    default:                      return targets->engine;
  }
}

void ayana_dispatch_fill(uint64_t table[AYANA_MAX_SYSCALL_NR],
                         uint32_t cond_flags,
                         const struct ayana_syscall_mask *platform_blocked,
                         const struct ayana_dispatch_targets *targets) {
  if (!table || !targets) return;
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    enum ayana_dispatch_kind kind = ayana_dispatch_route(nr, cond_flags, platform_blocked);
    uint64_t addr = ayana_dispatch_target_addr(kind, targets);
    __atomic_store_n(&table[nr], addr, __ATOMIC_RELEASE);
  }
}

void ayana_dispatch_update(uint64_t table[AYANA_MAX_SYSCALL_NR],
                           uint32_t old_cond,
                           uint32_t new_cond,
                           const struct ayana_syscall_mask *platform_blocked,
                           const struct ayana_dispatch_targets *targets) {
  if (!table || !targets || old_cond == new_cond) return;
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    enum ayana_dispatch_kind old_k = ayana_dispatch_route(nr, old_cond, platform_blocked);
    enum ayana_dispatch_kind new_k = ayana_dispatch_route(nr, new_cond, platform_blocked);
    if (old_k != new_k) {
      uint64_t addr = ayana_dispatch_target_addr(new_k, targets);
      __atomic_store_n(&table[nr], addr, __ATOMIC_RELEASE);
    }
  }
}

void ayana_dispatch_fill_doorbell(uint64_t table[AYANA_MAX_SYSCALL_NR],
                                  uint64_t doorbell_entry) {
  if (!table) return;
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    __atomic_store_n(&table[nr], doorbell_entry, __ATOMIC_RELEASE);
  }
}
