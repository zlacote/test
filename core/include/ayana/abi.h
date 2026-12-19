/*
 * Ayana runtime and shared-state ABI definitions.
 *
 * Fixed-width types and layout constants shared between 64-bit and 32-bit
 * container runtimes and the 64-bit keeper. No C `long` or raw pointers
 * appear in cross-process structures or in the fixed header page.
 */
#ifndef AYANA_ABI_H
#define AYANA_ABI_H

#include <stddef.h>
#include <stdint.h>

/* Fixed runtime address windows (execution-model 4.5). */
#define AYANA_WINDOW_BASE_64     0x7f00000000ULL
#define AYANA_WINDOW_SIZE_64     0x40000000ULL   /* 1 GB */
#define AYANA_WINDOW_BASE_32     0xe0000000U
#define AYANA_WINDOW_SIZE_32     0x04000000U     /* 64 MB */

/* Maximum syscall table slots (power of two; 512 * 8 B = 4 KB page). */
#define AYANA_MAX_SYSCALL_NR     512u

/* Seccomp trap tags carried in SECCOMP_RET_DATA (16 bits).
 * Untagged SIGSYS (data == 0 or outside AYANA_TAG_MASK) belongs to the
 * program's own seccomp filter. */
#define AYANA_TAG_MASK           0xfff0u
#define AYANA_TAG_BASE           0x3a70u
#define AYANA_TAG_ENGINE         0x3a71u  /* engine syscall trap */
#define AYANA_TAG_DESC           0x3a72u  /* descriptor syscall trap */
#define AYANA_TAG_PLATFORM       0x3a73u  /* census platform-blocked syscall */
#define AYANA_TAG_ARCH32         0x3a74u  /* 32-bit arch trap before arm32 tbl */

static inline int ayana_is_runtime_tag(uint32_t data) {
  return (data & AYANA_TAG_MASK) == AYANA_TAG_BASE;
}

/* Header page magic and layout version (execution-model 4.8).
 * Stubs in the persistent code cache read only fixed offsets from this page,
 * so offsets never change across app versions. */
#define AYANA_HEADER_MAGIC       0x41594e41u  /* "AYNA" */
#define AYANA_HEADER_VERSION     1u

/* Doorbell work bits (execution-model 4.8, 9). */
#define AYANA_DOORBELL_PAGEOUT   (1ULL << 0)

/* Pending exit-work bits checked in one load on runtime exit (4.4, 9). */
#define AYANA_EXIT_DEFERRED_SIG  (1ULL << 0)
#define AYANA_EXIT_STOP_BOUNDARY (1ULL << 1)
#define AYANA_EXIT_DOORBELL      (1ULL << 2)

struct ayana_header_page {
  uint32_t magic;              /* offset 0x00 */
  uint32_t version;            /* offset 0x04 */
  uint64_t dispatch_table;     /* offset 0x08: active table (doorbell switches) */
  uint64_t own_dispatch_table; /* offset 0x10: process's own dispatch table */
  uint64_t doorbell_work;      /* offset 0x18: atomic work mask for doorbell */
  uint64_t pending_exit_work;  /* offset 0x20: non-zero if any thread has work */
  uint64_t retired_blocks;     /* offset 0x28: non-zero if stub block retired */
  uint64_t gate_entry;         /* offset 0x30: syscall gate address */
  uint64_t engine_entry;       /* offset 0x38: engine syscall entry stub */
  uint64_t desc_limit_entry;   /* offset 0x40: gate + nofile soft-limit check */
  uint64_t desc_mgmt_entry;    /* offset 0x48: reserved-fd + limit check */
  uint64_t sock_fast_entry;    /* offset 0x50: fast NULL-addr sock I/O check */
  uint64_t prog_seccomp_entry; /* offset 0x58: program BPF filter runner */
  uint64_t doorbell_entry;     /* offset 0x60: doorbell table target */
  uint64_t nofile_soft_limit;  /* offset 0x68: virtual RLIMIT_NOFILE soft */
  uint64_t reserved_fd_floor;  /* offset 0x70: lowest runtime-reserved fd */
  uint64_t proc_state_seq;     /* offset 0x78: seq counter for vm_readv */
  uint64_t disk_change_gen;    /* offset 0x80: last snapshot gen with disk mod */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(struct ayana_header_page, magic) == 0x00, "header magic offset");
_Static_assert(offsetof(struct ayana_header_page, dispatch_table) == 0x08, "dispatch_table offset");
_Static_assert(offsetof(struct ayana_header_page, own_dispatch_table) == 0x10, "own_dispatch_table offset");
_Static_assert(offsetof(struct ayana_header_page, doorbell_work) == 0x18, "doorbell_work offset");
_Static_assert(offsetof(struct ayana_header_page, pending_exit_work) == 0x20, "pending_exit_work offset");
_Static_assert(offsetof(struct ayana_header_page, retired_blocks) == 0x28, "retired_blocks offset");
_Static_assert(offsetof(struct ayana_header_page, gate_entry) == 0x30, "gate_entry offset");
_Static_assert(offsetof(struct ayana_header_page, engine_entry) == 0x38, "engine_entry offset");
_Static_assert(offsetof(struct ayana_header_page, desc_limit_entry) == 0x40, "desc_limit_entry offset");
_Static_assert(offsetof(struct ayana_header_page, desc_mgmt_entry) == 0x48, "desc_mgmt_entry offset");
_Static_assert(offsetof(struct ayana_header_page, sock_fast_entry) == 0x50, "sock_fast_entry offset");
_Static_assert(offsetof(struct ayana_header_page, prog_seccomp_entry) == 0x58, "prog_seccomp_entry offset");
_Static_assert(offsetof(struct ayana_header_page, doorbell_entry) == 0x60, "doorbell_entry offset");
_Static_assert(offsetof(struct ayana_header_page, nofile_soft_limit) == 0x68, "nofile_soft_limit offset");
_Static_assert(offsetof(struct ayana_header_page, reserved_fd_floor) == 0x70, "reserved_fd_floor offset");
_Static_assert(offsetof(struct ayana_header_page, proc_state_seq) == 0x78, "proc_state_seq offset");
_Static_assert(offsetof(struct ayana_header_page, disk_change_gen) == 0x80, "disk_change_gen offset");
#endif

/* Linux audit architecture constants (fixed values across headers). */
#define AYANA_AUDIT_ARCH_AARCH64 0xc00000b7u
#define AYANA_AUDIT_ARCH_ARM     0x40000028u
#define AYANA_AUDIT_ARCH_X86_64  0xc000003eu

#endif /* AYANA_ABI_H */
