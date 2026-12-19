/*
 * Syscall metadata table types and per-process dispatch table routing.
 *
 * Every syscall's interception class, argument roles, outward translations,
 * and routing rules are derived from one architecture table plus the
 * per-device census bitmap (principle 7).
 */
#ifndef AYANA_DISPATCH_H
#define AYANA_DISPATCH_H

#include <stdint.h>
#include "ayana/abi.h"

enum ayana_sc_class {
  AYANA_SC_UNTRAPPED = 0,
  AYANA_SC_ENGINE    = 1,
  AYANA_SC_DESC      = 2
};

enum ayana_bpf_rule {
  AYANA_BPF_NONE  = 0,
  AYANA_BPF_MMAP  = 1,
  AYANA_BPF_FUTEX = 2
};

enum ayana_fd_out_kind {
  AYANA_FDOUT_NONE      = 0,
  AYANA_FDOUT_RET       = 1,
  AYANA_FDOUT_RET_FIXED = 2,
  AYANA_FDOUT_PAIR0     = 3,
  AYANA_FDOUT_PAIR3     = 4,
  AYANA_FDOUT_FCNTL     = 5,
  AYANA_FDOUT_RECVMSG   = 6
};

enum ayana_addr_kind {
  AYANA_ADDR_NONE   = 0,
  AYANA_ADDR_A0L1   = 1,
  AYANA_ADDR_MREMAP = 2,
  AYANA_ADDR_BRK    = 3,
  AYANA_ADDR_IOV    = 4
};

#define AYANA_OUT_PATH     (1u << 0)
#define AYANA_OUT_STAT     (1u << 1)
#define AYANA_OUT_DIRENT   (1u << 2)
#define AYANA_OUT_UID      (1u << 3)
#define AYANA_OUT_PID      (1u << 4)
#define AYANA_OUT_SOCKADDR (1u << 5)
#define AYANA_OUT_SIG      (1u << 6)
#define AYANA_OUT_RLIMIT   (1u << 7)
#define AYANA_OUT_UTS      (1u << 8)
#define AYANA_OUT_TIME     (1u << 9)
#define AYANA_OUT_XATTR    (1u << 10)

#define AYANA_SCF_PURE_IO        (1u << 0)
#define AYANA_SCF_DESC_MGMT      (1u << 1)
#define AYANA_SCF_SOCK_ADDR_OPT  (1u << 2)
#define AYANA_SCF_IOCTL          (1u << 3)
#define AYANA_SCF_BLOCK          (1u << 4)
#define AYANA_SCF_WAIT           (1u << 5)
#define AYANA_SCF_WAIT_ONLY      (1u << 6)
#define AYANA_SCF_VFD_POLL       (1u << 7)
#define AYANA_SCF_DISK_MOD       (1u << 8)
#define AYANA_SCF_PROC_CREATE    (1u << 9)
#define AYANA_SCF_EXEC           (1u << 10)
#define AYANA_SCF_EXIT           (1u << 11)
#define AYANA_SCF_ENOSYS         (1u << 12)
#define AYANA_SCF_PLATFORM_EMU   (1u << 13)
#define AYANA_SCF_PI_FUTEX       (1u << 14)
#define AYANA_SCF_MULTI_PROC     (1u << 15)
#define AYANA_SCF_SHARED_MEM     (1u << 16)
#define AYANA_SCF_NO_PATCH       (1u << 17)
#define AYANA_SCF_TIME_ONLY      (1u << 18)

#define AYANA_COND_VFD            (1u << 0)
#define AYANA_COND_TRACKED_FD     (1u << 1)
#define AYANA_COND_PROG_FILTER    (1u << 2)
#define AYANA_COND_NOFILE_LIMIT   (1u << 3)
#define AYANA_COND_PID_TRANS      (1u << 4)
#define AYANA_COND_STOPPABLE      (1u << 5)
#define AYANA_COND_TIME_OFFSET    (1u << 6)
#define AYANA_COND_SNAPSHOT_WATCH (1u << 7)

enum ayana_dispatch_kind {
  AYANA_DISP_DIRECT       = 0,
  AYANA_DISP_DESC_LIMIT   = 1,
  AYANA_DISP_DESC_MGMT    = 2,
  AYANA_DISP_SOCK_FAST    = 3,
  AYANA_DISP_ENGINE       = 4,
  AYANA_DISP_PROG_SECCOMP = 5
};

struct ayana_dispatch_targets {
  uint64_t direct;
  uint64_t desc_limit;
  uint64_t desc_mgmt;
  uint64_t sock_fast;
  uint64_t engine;
  uint64_t prog_seccomp;
};

struct ayana_syscall_desc {
  uint16_t nr;
  uint8_t  valid;
  uint8_t  sc_class;
  uint8_t  bpf_rule;
  uint8_t  fd_out_kind;
  uint8_t  addr_kind;
  uint8_t  fd_in_mask;
  uint8_t  pid_arg_mask;
  int8_t   path_arg[2];
  int8_t   dirfd_arg[2];
  uint16_t out_trans;
  uint32_t flags;
  const char *name;
};

extern const struct ayana_syscall_desc ayana_syscalls_aarch64[AYANA_MAX_SYSCALL_NR];

/* Compute the base dispatch kind (ignoring AYANA_COND_PROG_FILTER).
 * Any syscall marked in platform_blocked (nullable) always routes to ENGINE
 * so the runtime never forwards a platform-killed syscall to the gate. */
enum ayana_dispatch_kind ayana_dispatch_base_route(
    uint32_t nr, uint32_t cond_flags,
    const struct ayana_syscall_mask *platform_blocked);

/* Compute the effective dispatch kind for syscall `nr`. */
enum ayana_dispatch_kind ayana_dispatch_route(
    uint32_t nr, uint32_t cond_flags,
    const struct ayana_syscall_mask *platform_blocked);

uint64_t ayana_dispatch_target_addr(enum ayana_dispatch_kind kind,
                                    const struct ayana_dispatch_targets *targets);

void ayana_dispatch_fill(uint64_t table[AYANA_MAX_SYSCALL_NR],
                         uint32_t cond_flags,
                         const struct ayana_syscall_mask *platform_blocked,
                         const struct ayana_dispatch_targets *targets);

void ayana_dispatch_update(uint64_t table[AYANA_MAX_SYSCALL_NR],
                           uint32_t old_cond,
                           uint32_t new_cond,
                           const struct ayana_syscall_mask *platform_blocked,
                           const struct ayana_dispatch_targets *targets);

void ayana_dispatch_fill_doorbell(uint64_t table[AYANA_MAX_SYSCALL_NR],
                                  uint64_t doorbell_entry);

#endif /* AYANA_DISPATCH_H */
