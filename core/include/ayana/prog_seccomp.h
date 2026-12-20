/*
 * Program seccomp-BPF filter storage, verification, kernel-prefixing,
 * and freestanding runtime evaluation (execution-model 4.2, decision B9).
 *
 * A program's seccomp filter is applied twice:
 *   1. Installed in the kernel with an 8-instruction gate-allow prefix so
 *      untrapped syscalls are enforced natively without killing the runtime.
 *   2. Evaluated in the runtime for every syscall reaching the runtime
 *      (traps and patched sites), taking the strongest action across all
 *      stacked filters with exact Linux seccomp_data.
 */
#ifndef AYANA_PROG_SECCOMP_H
#define AYANA_PROG_SECCOMP_H

#include <stdint.h>
#include "ayana/filter.h"

#define AYANA_PROG_SECCOMP_MAX_FILTERS 32u
#define AYANA_PROG_SECCOMP_PREFIX_LEN  8u
#define AYANA_PROG_SECCOMP_MAX_INSNS   (AYANA_BPF_MAXINSNS - AYANA_PROG_SECCOMP_PREFIX_LEN)

struct ayana_prog_filter_node {
  struct ayana_sock_filter *insns;
  uint16_t len;
  uint16_t flags;
};

struct ayana_prog_seccomp_state {
  uint32_t mode;   /* 0 = disabled, 2 = SECCOMP_MODE_FILTER */
  uint32_t count;  /* number of installed filters (0..AYANA_PROG_SECCOMP_MAX_FILTERS) */
  uint32_t lock;
  struct ayana_prog_filter_node filters[AYANA_PROG_SECCOMP_MAX_FILTERS];
};

void ayana_prog_seccomp_init(struct ayana_prog_seccomp_state *st);

/* Validate classic BPF program for Linux seccomp rules (bounded jumps,
 * valid opcodes, valid seccomp_data offsets, terminates in RET, no div-by-0).
 * Returns 0 on success or -EINVAL (-22). */
int ayana_prog_seccomp_validate(const struct ayana_sock_filter *insns, uint32_t len);

/* Build kernel-installable filter into `out_buf` (capacity `max_insns`) by
 * prepending the gate64-allow rule before `prog_insns[0..prog_len)`.
 * Returns total instruction count (> 0) or negative errno (-EINVAL, -ENOMEM). */
int ayana_prog_seccomp_wrap_kernel(uint64_t gate64_lo, uint64_t gate64_hi,
                                   const struct ayana_sock_filter *prog_insns,
                                   uint32_t prog_len,
                                   struct ayana_sock_filter *out_buf,
                                   uint32_t max_insns);

/* Append a validated filter (caller owns backing storage `insns_copy`).
 * Returns 0 on success or negative errno (-EINVAL, -ENOMEM). */
int ayana_prog_seccomp_append(struct ayana_prog_seccomp_state *st,
                              struct ayana_sock_filter *insns_copy,
                              uint16_t len, uint16_t flags);

/* Evaluate one validated classic BPF filter on `data`. */
uint32_t ayana_prog_seccomp_run_one(const struct ayana_sock_filter *insns,
                                    uint32_t len,
                                    const struct ayana_seccomp_data *data);

/* Evaluate all stacked filters in `st` (newest-to-oldest, matching Linux
 * precedence where smaller action value wins and newest wins ties).
 * Returns AYANA_SECCOMP_RET_ALLOW if no filters are installed. */
uint32_t ayana_prog_seccomp_eval(const struct ayana_prog_seccomp_state *st,
                                 const struct ayana_seccomp_data *data);

#endif /* AYANA_PROG_SECCOMP_H */
