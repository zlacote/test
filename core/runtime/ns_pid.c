/*
 * Virtual PID namespace & container-scoped kill() (execution-model 3.3).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/ns_pid.h"
#include "ayana/util.h"

#define E_PERM  1
#define E_SRCH  3
#define E_INVAL 22

#define PR_SET_CHILD_SUBREAPER_OP 36L

void ayana_pid_init(struct ayana_pid_state *ps,
                    uint32_t pid_real,
                    uint32_t pid_virt,
                    uint32_t ppid_virt,
                    uint32_t pgid_virt,
                    uint32_t sid_virt) {
  if (!ps) return;
  ayana_memset(ps, 0, sizeof(*ps));
  ps->ns_id = 1u;
  ps->pid_real = pid_real;
  ps->pid_virt = (pid_virt != 0u) ? pid_virt : pid_real;
  ps->ppid_virt = ppid_virt;
  ps->pgid_virt = (pgid_virt != 0u) ? pgid_virt : ps->pid_virt;
  ps->sid_virt = (sid_virt != 0u) ? sid_virt : ps->pid_virt;
  ps->is_init = (ps->pid_virt == 1u) ? 1u : 0u;
  ps->is_translated = (ps->pid_virt != ps->pid_real) ? 1u : 0u;
}

void ayana_pid_post_fork(struct ayana_pid_state *ps,
                         uint32_t new_pid_real,
                         uint32_t new_pid_virt) {
  if (!ps) return;
  __atomic_store_n(&ps->lock, 0u, __ATOMIC_RELEASE);
  ps->ppid_virt = ps->pid_virt;
  ps->pid_real = new_pid_real;
  ps->pid_virt = (new_pid_virt != 0u) ? new_pid_virt : new_pid_real;
  ps->is_init = (ps->pid_virt == 1u) ? 1u : 0u;
  ps->is_translated = (ps->pid_virt != ps->pid_real) ? 1u : 0u;
}

long ayana_pid_enable_subreaper(ayana_gate_fn gate, long nr_prctl) {
  if (!gate) return -E_INVAL;
  return gate(nr_prctl, PR_SET_CHILD_SUBREAPER_OP, 1, 0, 0, 0, 0);
}

uint32_t ayana_pid_v2r(const struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t vpid) {
  if (vpid == 0u) return ps ? ps->pid_real : 0u;
  if (ps && vpid == ps->pid_virt) return ps->pid_real;
  if (sh && sh->base) {
    struct ayana_sh_proc p;
    if (ayana_shstate_find_proc_by_vpid(sh, vpid, &p)) {
      if (!ps || p.ns_pid == ps->ns_id) return p.pid_real;
      return 0u;
    }
  }
  return vpid;
}

uint32_t ayana_pid_r2v(const struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t rpid) {
  if (rpid == 0u) return 0u;
  if (ps && rpid == ps->pid_real) return ps->pid_virt;
  if (sh && sh->base) {
    struct ayana_sh_proc p;
    if (ayana_shstate_find_proc_by_rpid(sh, rpid, &p)) {
      return p.pid_virt;
    }
  }
  return rpid;
}

long ayana_pid_getpgid(const struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t vpid,
                       ayana_gate_fn gate,
                       long nr_getpgid) {
  if (!ps) return -E_INVAL;
  if (vpid == 0u || vpid == ps->pid_virt) return (long)ps->pgid_virt;
  if (sh && sh->base) {
    struct ayana_sh_proc p;
    if (ayana_shstate_find_proc_by_vpid(sh, vpid, &p) && p.ns_pid == ps->ns_id) {
      return (long)p.pgid_virt;
    }
    return -E_SRCH;
  }
  if (!gate) return -E_SRCH;
  long r = gate(nr_getpgid, (long)ayana_pid_v2r(ps, sh, vpid), 0, 0, 0, 0, 0);
  return (r > 0) ? (long)ayana_pid_r2v(ps, sh, (uint32_t)r) : r;
}

long ayana_pid_setpgid(struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t vpid, uint32_t vpgid,
                       ayana_gate_fn gate,
                       long nr_setpgid) {
  if (!ps) return -E_INVAL;
  uint32_t target = (vpid == 0u) ? ps->pid_virt : vpid;
  uint32_t new_pg = (vpgid == 0u) ? target : vpgid;
  if (target == ps->pid_virt) {
    if (ps->sid_virt == ps->pid_virt && new_pg != ps->pid_virt) return -E_PERM;
    ps->pgid_virt = new_pg;
    if (gate && !ps->is_translated) {
      gate(nr_setpgid, 0, (long)ayana_pid_v2r(ps, sh, new_pg), 0, 0, 0, 0);
    }
    return 0;
  }
  if (!gate) return -E_SRCH;
  uint32_t rpid = ayana_pid_v2r(ps, sh, target);
  uint32_t rpgid = ayana_pid_v2r(ps, sh, new_pg);
  if (rpid == 0u) return -E_SRCH;
  return gate(nr_setpgid, (long)rpid, (long)rpgid, 0, 0, 0, 0);
}

long ayana_pid_getsid(const struct ayana_pid_state *ps,
                      const struct ayana_shstate_view *sh,
                      uint32_t vpid,
                      ayana_gate_fn gate,
                      long nr_getsid) {
  if (!ps) return -E_INVAL;
  if (vpid == 0u || vpid == ps->pid_virt) return (long)ps->sid_virt;
  if (sh && sh->base) {
    struct ayana_sh_proc p;
    if (ayana_shstate_find_proc_by_vpid(sh, vpid, &p) && p.ns_pid == ps->ns_id) {
      return (long)p.sid_virt;
    }
    return -E_SRCH;
  }
  if (!gate) return -E_SRCH;
  long r = gate(nr_getsid, (long)ayana_pid_v2r(ps, sh, vpid), 0, 0, 0, 0, 0);
  return (r > 0) ? (long)ayana_pid_r2v(ps, sh, (uint32_t)r) : r;
}

long ayana_pid_setsid(struct ayana_pid_state *ps,
                      ayana_gate_fn gate,
                      long nr_setsid) {
  if (!ps) return -E_INVAL;
  if (gate) {
    long kr = gate(nr_setsid, 0, 0, 0, 0, 0, 0);
    if (kr < 0) return kr;
  }
  ps->pgid_virt = ps->pid_virt;
  ps->sid_virt = ps->pid_virt;
  return (long)ps->sid_virt;
}

long ayana_pid_kill(struct ayana_thread *t,
                    const struct ayana_pid_state *ps,
                    const struct ayana_shstate_view *sh,
                    int32_t pid_arg, int sig,
                    uint32_t caller_uid, int has_cap_kill,
                    long nr_kill) {
  if (!t || !ps || !t->ops || !t->ops->gate) return -E_INVAL;
  if (sig < 0 || sig > 64) return -E_INVAL;

  /* Single target (pid > 0). */
  if (pid_arg > 0) {
    uint32_t vpid = (uint32_t)pid_arg;
    if (vpid == ps->pid_virt) {
      return t->ops->gate(nr_kill, (long)ps->pid_real, sig, 0, 0, 0, 0);
    }
    if (sh && sh->base) {
      struct ayana_sh_proc p;
      if (!ayana_shstate_find_proc_by_vpid(sh, vpid, &p) || p.ns_pid != ps->ns_id) {
        return -E_SRCH;
      }
      if (!has_cap_kill && caller_uid != p.uid) return -E_PERM;
      return t->ops->gate(nr_kill, (long)p.pid_real, sig, 0, 0, 0, 0);
    }
    return t->ops->gate(nr_kill, (long)vpid, sig, 0, 0, 0, 0);
  }

  /* Multi-process forms: pid == -1, pid == 0, pid < -1.
   * NEVER pass raw -1/0/-pgid to the real Android kernel (execution-model 3.3). */
  int is_all = (pid_arg == -1);
  uint32_t want_pgid = (pid_arg == 0) ? ps->pgid_virt : (uint32_t)(-(int64_t)pid_arg);

  if (sh && sh->base) {
    int matched = 0;
    int permitted = 0;
    long last_err = 0;
    for (uint32_t idx = 0; idx < 4096u; idx++) {
      struct ayana_sh_proc p;
      int rc = ayana_shstate_read_cell(sh, AYANA_TBL_PROCS, idx, &p, sizeof(p));
      if (rc <= 0) break;
      if ((p.flags & AYANA_SHPROC_F_ALIVE) == 0u) continue;
      if (p.ns_pid != ps->ns_id) continue;
      if (is_all) {
        if (p.pid_virt == 1u || p.pid_virt == ps->pid_virt) continue;
      } else {
        if (p.pgid_virt != want_pgid) continue;
      }
      matched++;
      if (!has_cap_kill && caller_uid != p.uid) {
        last_err = -E_PERM;
        continue;
      }
      permitted++;
      long kr = t->ops->gate(nr_kill, (long)p.pid_real, sig, 0, 0, 0, 0);
      if (kr < 0) last_err = kr;
    }
    if (matched == 0) return -E_SRCH;
    return (permitted > 0) ? 0 : (last_err ? last_err : -E_PERM);
  }

  /* No shared-state table attached (single-process mode):
   * - kill(-1) has no other non-init container processes -> -ESRCH (never touches Android app!)
   * - kill(0) / kill(-self_pgid) signals only self safely. */
  if (is_all) return -E_SRCH;
  if (want_pgid == ps->pgid_virt) {
    return t->ops->gate(nr_kill, (long)ps->pid_real, sig, 0, 0, 0, 0);
  }
  return -E_SRCH;
}
