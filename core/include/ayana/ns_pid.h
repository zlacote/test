/*
 * Virtual PID namespace: identity mapping by default, translated PIDs for
 * init (pid 1) and restored processes, real child subreaper for pid 1, and
 * container-scoped multi-process signals (execution-model 3.3).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#ifndef AYANA_NS_PID_H
#define AYANA_NS_PID_H

#include <stdint.h>
#include "ayana/brk.h"
#include "ayana/engine.h"
#include "ayana/shared_state.h"

struct ayana_pid_state {
  uint32_t lock;
  uint32_t ns_id;
  uint32_t is_translated;
  uint32_t is_init;
  uint32_t pid_real;
  uint32_t pid_virt;
  uint32_t ppid_virt;
  uint32_t pgid_virt;
  uint32_t sid_virt;
};

void ayana_pid_init(struct ayana_pid_state *ps,
                    uint32_t pid_real,
                    uint32_t pid_virt,
                    uint32_t ppid_virt,
                    uint32_t pgid_virt,
                    uint32_t sid_virt);

void ayana_pid_post_fork(struct ayana_pid_state *ps,
                         uint32_t new_pid_real,
                         uint32_t new_pid_virt);

/* Make pid 1 a real kernel child subreaper so orphans reparent to it (3.3). */
long ayana_pid_enable_subreaper(ayana_gate_fn gate, long nr_prctl);

/* Translate virtual <-> real PID using local state + shared-state process table. */
uint32_t ayana_pid_v2r(const struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t vpid);

uint32_t ayana_pid_r2v(const struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t rpid);

long ayana_pid_getpgid(const struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t vpid,
                       ayana_gate_fn gate,
                       long nr_getpgid);

long ayana_pid_setpgid(struct ayana_pid_state *ps,
                       const struct ayana_shstate_view *sh,
                       uint32_t vpid, uint32_t vpgid,
                       ayana_gate_fn gate,
                       long nr_setpgid);

long ayana_pid_getsid(const struct ayana_pid_state *ps,
                      const struct ayana_shstate_view *sh,
                      uint32_t vpid,
                      ayana_gate_fn gate,
                      long nr_getsid);

long ayana_pid_setsid(struct ayana_pid_state *ps,
                      ayana_gate_fn gate,
                      long nr_setsid);

/* Container-scoped kill(pid, sig) (execution-model 3.3):
 * - pid > 0: translate vpid -> rpid, verify namespace membership if shared state active.
 * - pid == -1 / pid == 0 / pid < -1: NEVER forward raw -1/0/-pgid to Android kernel;
 *   walk container process table, skip init & self for -1, apply virtual uid/cap rules,
 *   and signal each matching target individually. */
long ayana_pid_kill(struct ayana_thread *t,
                    const struct ayana_pid_state *ps,
                    const struct ayana_shstate_view *sh,
                    int32_t pid_arg, int sig,
                    uint32_t caller_uid, int has_cap_kill,
                    long nr_kill);

#endif /* AYANA_NS_PID_H */
