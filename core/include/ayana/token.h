/*
 * Continuity state token passed across execve on a reserved descriptor
 * (execution-model 4.5, decisions B10, B16).
 *
 * Fixed-width ABI with no pointers or C `long`, shared across 64-bit and
 * 32-bit runtimes. Never appears in argv, environment, or auxv.
 */
#ifndef AYANA_TOKEN_H
#define AYANA_TOKEN_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/abi.h"
#include "ayana/brk.h"

#define AYANA_TOKEN_MAGIC      0x4159544bu /* "AYTK" */
#define AYANA_TOKEN_VERSION    1u

#define AYANA_TOKEN_PATH_MAX   256u
#define AYANA_TOKEN_SOCK_MAX   108u
#define AYANA_TOKEN_MAX_VFDS   16u

/* Reserved descriptor offsets relative to reserved_floor (4.5, B10, B13). */
#define AYANA_RFD_TOKEN        0u  /* memfd carrying ayana_state_token across execve */
#define AYANA_RFD_TARGET       1u  /* opened target ELF descriptor across execve */
#define AYANA_RFD_INTERP       2u  /* optional opened PT_INTERP ELF descriptor */
#define AYANA_RFD_STATE        3u  /* read-only container shared-state file fd */
#define AYANA_RFD_ROOT         4u  /* O_PATH|O_DIRECTORY fd of container rootfs */
#define AYANA_RFD_KEEPER_BASE  8u  /* per-thread keeper request sockets [8..63] */

/* Token flags. */
#define AYANA_TOK_F_FILTER_INSTALLED (1u << 0) /* runtime seccomp filter inherited */
#define AYANA_TOK_F_HAS_INTERP       (1u << 1) /* AYANA_RFD_INTERP carries PT_INTERP */
#define AYANA_TOK_F_HAS_STATE        (1u << 2) /* AYANA_RFD_STATE carries shared state */
#define AYANA_TOK_F_HAS_KEEPER       (1u << 3) /* keeper_sock_path is valid */
#define AYANA_TOK_F_SET_SECURE       (1u << 4) /* set AT_SECURE=1 in child auxv */
#define AYANA_TOK_F_HAS_ROOT         (1u << 5) /* root_real & AYANA_RFD_ROOT active */

struct ayana_token_vfd {
  int32_t  fd;
  uint32_t kind;
  uint64_t cookie;
  uint32_t flags;
  uint32_t pad;
};

struct ayana_state_token {
  uint32_t magic;
  uint32_t version;
  uint32_t flags;
  uint32_t generation;
  uint64_t container_id;

  uint32_t pid_virt;
  uint32_t ppid_virt;
  uint32_t pgid_virt;
  uint32_t sid_virt;

  uint32_t ns_mnt;
  uint32_t ns_user;
  uint32_t ns_pid;
  uint32_t ns_uts;
  uint32_t ns_ipc;
  uint32_t ns_net;
  uint32_t ns_time;
  uint32_t ns_cgroup;

  uint32_t ruid;
  uint32_t euid;
  uint32_t suid;
  uint32_t fsuid;
  uint32_t rgid;
  uint32_t egid;
  uint32_t sgid;
  uint32_t fsgid;
  uint64_t cap_eff;
  uint64_t cap_prm;
  uint64_t cap_inh;

  uint32_t virt_no_new_privs;
  uint32_t virt_dumpable;
  uint64_t rlimit_nofile_cur;
  uint64_t rlimit_nofile_max;

  struct ayana_syscall_mask platform_blocked;

  char self_rt_path[AYANA_TOKEN_PATH_MAX];
  char vexec_path[AYANA_TOKEN_PATH_MAX];
  char root_real[AYANA_TOKEN_PATH_MAX];
  char root_kreal[AYANA_TOKEN_PATH_MAX];
  char chroot_prefix[128];
  char uts_nodename[68];
  char uts_domainname[68];
  int64_t time_mono_off_ns;
  int64_t time_boot_off_ns;
  int64_t time_real_off_ns;
  char keeper_sock_path[AYANA_TOKEN_SOCK_MAX];
  uint32_t keeper_sock_len;

  uint32_t vfd_count;
  struct ayana_token_vfd vfds[AYANA_TOKEN_MAX_VFDS];
};

struct ayana_token_syscalls {
  long nr_memfd_create;
  long nr_write;
  long nr_pread64;
  long nr_dup3;
  long nr_close;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_token_vfd) == 24, "token_vfd size");
_Static_assert(offsetof(struct ayana_state_token, magic) == 0, "token magic offset");
_Static_assert(offsetof(struct ayana_state_token, version) == 4, "token version offset");
#endif

void ayana_token_init(struct ayana_state_token *tok);
int  ayana_token_validate(const struct ayana_state_token *tok);

long ayana_token_stage_fd(const struct ayana_state_token *tok,
                          uint64_t reserved_floor,
                          ayana_gate_fn gate,
                          const struct ayana_token_syscalls *nrs);

int  ayana_token_consume_fd(struct ayana_state_token *out_tok,
                            uint64_t reserved_floor,
                            ayana_gate_fn gate,
                            const struct ayana_token_syscalls *nrs);

#endif /* AYANA_TOKEN_H */
