/*
 * Program seccomp-BPF filter storage, verification, kernel-prefixing,
 * and freestanding runtime evaluation (execution-model 4.2, decision B9).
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
  uint32_t mode;
  uint32_t count;
  uint32_t lock;
  struct ayana_prog_filter_node filters[AYANA_PROG_SECCOMP_MAX_FILTERS];
};

void ayana_prog_seccomp_init(struct ayana_prog_seccomp_state *st);
int  ayana_prog_seccomp_validate(const struct ayana_sock_filter *insns, uint32_t len);
int  ayana_prog_seccomp_wrap_kernel(uint64_t gate64_lo, uint64_t gate64_hi,
                                    const struct ayana_sock_filter *prog_insns,
                                    uint32_t prog_len,
                                    struct ayana_sock_filter *out_buf,
                                    uint32_t max_insns);
int  ayana_prog_seccomp_append(struct ayana_prog_seccomp_state *st,
                               struct ayana_sock_filter *insns_copy,
                               uint16_t len, uint16_t flags);
uint32_t ayana_prog_seccomp_run_one(const struct ayana_sock_filter *insns,
                                    uint32_t len,
                                    const struct ayana_seccomp_data *data);
uint32_t ayana_prog_seccomp_eval(const struct ayana_prog_seccomp_state *st,
                                 const struct ayana_seccomp_data *data);

#endif /* AYANA_PROG_SECCOMP_H */
