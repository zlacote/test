/*
 * Internal runtime-to-engine glue interface for libayanart.so.
 */
#ifndef AYANA_ENGINE_MIN_H
#define AYANA_ENGINE_MIN_H

#include <stdint.h>
#include "ayana/alloc.h"
#include "ayana/dispatch.h"
#include "ayana/engine.h"
#include "ayana/prog_seccomp.h"
#include "ayana/signals.h"

struct ayana_min_setup_cfg {
  struct ayana_alloc_pool *pool;
  struct ayana_arena *arena;
  uint64_t brk_base;
  uint64_t real_nofile_max;
  uint64_t init_nofile_cur;
  uint64_t init_nofile_max;
  uint64_t gate64_lo;
  uint64_t gate64_hi;
  uint64_t sig_trampoline_addr;
  uint64_t sig_return_stub_addr;
  struct ayana_dispatch_targets disp_targets;
  const char *self_rt_path;
  const char *vexec_path;
  const char *root_real;
  const char *root_kreal;
  const char *chroot_prefix;
  int32_t  root_fd;
  const char *uts_nodename;
  const char *uts_domainname;
  int64_t  time_mono_off_ns;
  int64_t  time_boot_off_ns;
  int64_t  time_real_off_ns;
  uint32_t real_uid;
  uint32_t real_gid;
  uint32_t has_tok_creds;
  uint32_t ruid, euid, suid, fsuid;
  uint32_t rgid, egid, sgid, fsgid;
  uint64_t cap_eff, cap_prm, cap_inh;
  uint32_t ppid_virt;
  uint32_t pgid_virt;
  uint32_t sid_virt;
  const char *keeper_sock_path;
  uint32_t keeper_sock_len;
  int32_t  shstate_fd;
  uint32_t init_no_new_privs;
  uint32_t init_dumpable;
  uint32_t generation;
};

void ayana_min_engine_setup(struct ayana_thread *t, const struct ayana_min_setup_cfg *scfg);
void ayana_min_post_fork(struct ayana_thread *t, uint32_t child_tid);
void ayana_min_record_child(struct ayana_thread *t, uint32_t child_pid);
void ayana_min_update_pid_virt(struct ayana_thread *t, uint32_t new_pid_virt);
void ayana_min_set_vfd_active(struct ayana_thread *t);
void ayana_min_sync_vfd_cond(struct ayana_thread *t);
void ayana_min_init_vfork_shadow(struct ayana_thread *t, struct ayana_vfork_shadow *out);
int  ayana_min_attach_shstate(struct ayana_thread *t, int fd, uint64_t initial_size);
struct ayana_sig_table *ayana_min_get_sig_table(struct ayana_thread *t);
const struct ayana_prog_seccomp_state *ayana_min_get_prog_seccomp(struct ayana_thread *t);

#endif /* AYANA_ENGINE_MIN_H */
