/*
 * Syscall metadata table types and per-process dispatch table routing.
 *
 * Every syscall's interception class, argument roles, outward translations,
 * and routing rules are derived from one architecture table (principle 7).
 */
#ifndef AYANA_DISPATCH_H
#define AYANA_DISPATCH_H

#include <stdint.h>
#include "ayana/abi.h"

/* Primary interception class in the syscall description table (section 4.2). */
enum ayana_sc_class {
  AYANA_SC_UNTRAPPED = 0, /* never trapped by the BPF filter */
  AYANA_SC_ENGINE    = 1, /* trapped with AYANA_TAG_ENGINE */
  AYANA_SC_DESC      = 2  /* trapped with AYANA_TAG_DESC */
};

/* Special argument-checking rules emitted into the BPF filter (section 4.2). */
enum ayana_bpf_rule {
  AYANA_BPF_NONE  = 0, /* unconditional according to class */
  AYANA_BPF_MMAP  = 1, /* allow private non-fixed anon mmap; trap otherwise */
  AYANA_BPF_FUTEX = 2  /* allow wake/requeue ops; trap wait & PI ops */
};

/* How a syscall produces new file descriptors (for RLIMIT_NOFILE, 4.5). */
enum ayana_fd_out_kind {
  AYANA_FDOUT_NONE      = 0,
  AYANA_FDOUT_RET       = 1, /* return value is a single new fd */
  AYANA_FDOUT_RET_FIXED = 2, /* target fd in arg1 (dup3: EBADF if >= limit) */
  AYANA_FDOUT_PAIR0     = 3, /* int[2] written to arg0 (pipe2) */
  AYANA_FDOUT_PAIR3     = 4, /* int[2] written to arg3 (socketpair) */
  AYANA_FDOUT_FCNTL     = 5, /* fcntl F_DUPFD / F_DUPFD_CLOEXEC */
  AYANA_FDOUT_RECVMSG   = 6  /* SCM_RIGHTS control message */
};

/* Address-range argument layouts that can touch runtime memory (4.2, 4.8). */
enum ayana_addr_kind {
  AYANA_ADDR_NONE   = 0,
  AYANA_ADDR_A0L1   = 1, /* addr in arg0, len in arg1 */
  AYANA_ADDR_MREMAP = 2, /* old_addr=arg0, old_len=arg1, new_len=arg2, flags=arg3, new_addr=arg4 */
  AYANA_ADDR_BRK    = 3, /* brk addr in arg0 */
  AYANA_ADDR_IOV    = 4  /* remote iovec in arg3 (process_vm_readv/writev) */
};

/* Outward translation bitmask (principle 5). */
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

/* Syscall semantic flags driving dispatch table computation and engine rules. */
#define AYANA_SCF_PURE_IO        (1u << 0)  /* pure byte-transfer descriptor I/O */
#define AYANA_SCF_DESC_MGMT      (1u << 1)  /* close/dup/fcntl descriptor mgmt */
#define AYANA_SCF_SOCK_ADDR_OPT  (1u << 2)  /* direct when addr arg is NULL */
#define AYANA_SCF_IOCTL          (1u << 3)  /* direct unless VFD or PID_TRANS */
#define AYANA_SCF_BLOCK          (1u << 4)  /* may block; hold no lock across */
#define AYANA_SCF_WAIT           (1u << 5)  /* deadline wait; engine if STOPPABLE */
#define AYANA_SCF_WAIT_ONLY      (1u << 6)  /* engine only when STOPPABLE/PID_TRANS/TIME */
#define AYANA_SCF_VFD_POLL       (1u << 7)  /* poll/select/epoll_pwait: engine if VFD or STOPPABLE */
#define AYANA_SCF_DISK_MOD       (1u << 8)  /* modifies disk; marks snapshot gen */
#define AYANA_SCF_PROC_CREATE    (1u << 9)  /* clone/fork: child starts in runtime */
#define AYANA_SCF_EXEC           (1u << 10) /* execve/execveat */
#define AYANA_SCF_EXIT           (1u << 11) /* exit/exit_group */
#define AYANA_SCF_ENOSYS         (1u << 12) /* platform fallback: returns -ENOSYS */
#define AYANA_SCF_PLATFORM_EMU   (1u << 13) /* platform-blocked, emulated */
#define AYANA_SCF_PI_FUTEX       (1u << 14) /* futex PI ops need engine if PID_TRANS */
#define AYANA_SCF_MULTI_PROC     (1u << 15) /* may target process groups / all */
#define AYANA_SCF_SHARED_MEM     (1u << 16) /* may attach cross-proc shared memory */
#define AYANA_SCF_NO_PATCH       (1u << 17) /* never patch (rt_sigreturn) */
#define AYANA_SCF_TIME_ONLY      (1u << 18) /* engine only when TIME_OFFSET != 0 */

/* Per-process condition flags that dynamically shape the dispatch table (4.8). */
#define AYANA_COND_VFD            (1u << 0) /* process holds >= 1 virtual fd */
#define AYANA_COND_TRACKED_FD     (1u << 1) /* holds hard-link named or O_TMPFILE fd */
#define AYANA_COND_PROG_FILTER    (1u << 2) /* program installed a seccomp filter */
#define AYANA_COND_NOFILE_LIMIT   (1u << 3) /* virtual RLIMIT_NOFILE < real limit */
#define AYANA_COND_PID_TRANS      (1u << 4) /* PIDs translated in this namespace */
#define AYANA_COND_STOPPABLE      (1u << 5) /* snapshots or cgroup freeze/cpu.max */
#define AYANA_COND_TIME_OFFSET    (1u << 6) /* non-zero time namespace offset */
#define AYANA_COND_SNAPSHOT_WATCH (1u << 7) /* snapshots active: record DISK_MOD */

/* Logical dispatch target for a syscall slot. */
enum ayana_dispatch_kind {
  AYANA_DISP_DIRECT       = 0, /* straight to kernel gate */
  AYANA_DISP_DESC_LIMIT   = 1, /* gate + single nofile soft-limit check */
  AYANA_DISP_DESC_MGMT    = 2, /* reserved-fd protection + limit check */
  AYANA_DISP_SOCK_FAST    = 3, /* direct if addr arg == NULL, else engine */
  AYANA_DISP_ENGINE       = 4, /* full ayana_engine_syscall */
  AYANA_DISP_PROG_SECCOMP = 5  /* run program BPF filter, then base route */
};

/* Concrete entry addresses written into the process's dispatch table. */
struct ayana_dispatch_targets {
  uint64_t direct;
  uint64_t desc_limit;
  uint64_t desc_mgmt;
  uint64_t sock_fast;
  uint64_t engine;
  uint64_t prog_seccomp;
};

/* Compact static description of one syscall (generated from *.tbl). */
struct ayana_syscall_desc {
  uint16_t nr;
  uint8_t  valid;         /* 1 if defined in architecture table */
  uint8_t  sc_class;      /* enum ayana_sc_class */
  uint8_t  bpf_rule;      /* enum ayana_bpf_rule */
  uint8_t  fd_out_kind;   /* enum ayana_fd_out_kind */
  uint8_t  addr_kind;     /* enum ayana_addr_kind */
  uint8_t  fd_in_mask;    /* bitmask of args 0..5 carrying input fds */
  uint8_t  pid_arg_mask;  /* bitmask of args 0..5 carrying PID/TID/PGID */
  int8_t   path_arg[2];   /* arg index of path 0/1, or -1 */
  int8_t   dirfd_arg[2];  /* paired dirfd arg index, or -1 (AT_FDCWD/none) */
  uint16_t out_trans;     /* AYANA_OUT_* bitmask */
  uint32_t flags;         /* AYANA_SCF_* bitmask */
  const char *name;
};

/* Generated table for aarch64 (defined in build/gen/syscall_table_gen.h). */
extern const struct ayana_syscall_desc ayana_syscalls_aarch64[AYANA_MAX_SYSCALL_NR];

/* Compute the base dispatch kind (ignoring AYANA_COND_PROG_FILTER). */
enum ayana_dispatch_kind ayana_dispatch_base_route(uint32_t nr, uint32_t cond_flags);

/* Compute the effective dispatch kind for syscall `nr` under `cond_flags`. */
enum ayana_dispatch_kind ayana_dispatch_route(uint32_t nr, uint32_t cond_flags);

/* Map a dispatch kind to its target entry address. */
uint64_t ayana_dispatch_target_addr(enum ayana_dispatch_kind kind,
                                    const struct ayana_dispatch_targets *targets);

/* Populate every slot of a 512-entry dispatch table from scratch. */
void ayana_dispatch_fill(uint64_t table[AYANA_MAX_SYSCALL_NR],
                         uint32_t cond_flags,
                         const struct ayana_dispatch_targets *targets);

/* Atomically update only the entries whose route changed from old_cond to new_cond. */
void ayana_dispatch_update(uint64_t table[AYANA_MAX_SYSCALL_NR],
                           uint32_t old_cond,
                           uint32_t new_cond,
                           const struct ayana_dispatch_targets *targets);

/* Populate the fixed doorbell table so every slot enters doorbell_entry. */
void ayana_dispatch_fill_doorbell(uint64_t table[AYANA_MAX_SYSCALL_NR],
                                  uint64_t doorbell_entry);

#endif /* AYANA_DISPATCH_H */
