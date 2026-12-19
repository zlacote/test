/*
 * Freestanding BPF seccomp filter definitions and runtime assembler.
 *
 * Avoids pulling system libc headers into the freestanding runtime while
 * staying ABI-identical to Linux's struct sock_filter and struct seccomp_data.
 */
#ifndef AYANA_FILTER_H
#define AYANA_FILTER_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/abi.h"

/* Linux BPF instruction format (matches struct sock_filter). */
struct ayana_sock_filter {
  uint16_t code;
  uint8_t  jt;
  uint8_t  jf;
  uint32_t k;
};

struct ayana_sock_fprog {
  uint16_t len;
  struct ayana_sock_filter *filter;
};

/* Linux seccomp_data layout (little-endian). */
struct ayana_seccomp_data {
  int32_t  nr;
  uint32_t arch;
  uint64_t instruction_pointer;
  uint64_t args[6];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_sock_filter) == 8, "sock_filter size");
_Static_assert(sizeof(struct ayana_seccomp_data) == 64, "seccomp_data size");
_Static_assert(offsetof(struct ayana_seccomp_data, nr) == 0, "seccomp nr offset");
_Static_assert(offsetof(struct ayana_seccomp_data, arch) == 4, "seccomp arch offset");
_Static_assert(offsetof(struct ayana_seccomp_data, instruction_pointer) == 8, "seccomp ip offset");
_Static_assert(offsetof(struct ayana_seccomp_data, args) == 16, "seccomp args offset");
#endif

/* BPF opcodes (matches <linux/bpf_common.h>). */
#define AYANA_BPF_LD   0x00u
#define AYANA_BPF_ALU  0x04u
#define AYANA_BPF_JMP  0x05u
#define AYANA_BPF_RET  0x06u
#define AYANA_BPF_W    0x00u
#define AYANA_BPF_ABS  0x20u
#define AYANA_BPF_K    0x00u
#define AYANA_BPF_AND  0x50u
#define AYANA_BPF_JA   0x00u
#define AYANA_BPF_JEQ  0x10u
#define AYANA_BPF_JGT  0x20u
#define AYANA_BPF_JGE  0x30u
#define AYANA_BPF_JSET 0x40u

/* Seccomp return values (matches <linux/seccomp.h>). */
#define AYANA_SECCOMP_RET_KILL_PROCESS 0x80000000u
#define AYANA_SECCOMP_RET_KILL_THREAD  0x00000000u
#define AYANA_SECCOMP_RET_TRAP         0x00030000u
#define AYANA_SECCOMP_RET_ERRNO        0x00050000u
#define AYANA_SECCOMP_RET_USER_NOTIF   0x7fc00000u
#define AYANA_SECCOMP_RET_TRACE        0x7ff00000u
#define AYANA_SECCOMP_RET_LOG          0x7ffc0000u
#define AYANA_SECCOMP_RET_ALLOW        0x7fff0000u
#define AYANA_SECCOMP_RET_ACTION_FULL  0xffff0000u
#define AYANA_SECCOMP_RET_DATA         0x0000ffffu

#define AYANA_BPF_MAXINSNS 4096u

/* Configuration for assembling the complete seccomp BPF program at start. */
struct ayana_filter_config {
  /* Allowed syscall gate address range [gate64_lo, gate64_hi) for aarch64. */
  uint64_t gate64_lo;
  uint64_t gate64_hi;
  /* Allowed syscall gate address range [gate32_lo, gate32_hi) for 32-bit arm.
   * Set both to 0 when no 32-bit gate is active. */
  uint32_t gate32_lo;
  uint32_t gate32_hi;
  /* Extra platform-blocked aarch64 syscall numbers discovered by the device
   * census (execution-model 4.4, 7). Syscalls already unconditionally trapped
   * by the static table are skipped automatically. */
  const uint16_t *extra_blocked64;
  uint32_t extra_blocked64_count;
};

/* Assemble the complete seccomp BPF filter into `out_buf` (capacity `max_insns`).
 * Returns instruction count (> 0) on success, or a negative errno (-EINVAL, -ENOMEM). */
int ayana_filter_build(const struct ayana_filter_config *cfg,
                       struct ayana_sock_filter *out_buf,
                       uint32_t max_insns);

#endif /* AYANA_FILTER_H */
