/*
 * Virtual descriptors backed by socketpair placeholders and SO_COOKIE lookup
 * (execution-model 4.9).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#ifndef AYANA_VFD_H
#define AYANA_VFD_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/brk.h"
#include "ayana/keeper_ipc.h"
#include "ayana/shared_state.h"

struct ayana_vfd_syscalls {
  long nr_getsockopt;
  long nr_fstat;
  long nr_sendmsg;
  long nr_recvmsg;
};

int ayana_vfd_is_generated_path(const char *norm_vpath);

uint64_t ayana_vfd_query_cookie(int fd, ayana_gate_fn gate,
                                long nr_getsockopt, long nr_fstat);

int ayana_vfd_lookup(const struct ayana_shstate_view *sh, int fd,
                     struct ayana_sh_vfd *out, ayana_gate_fn gate,
                     long nr_getsockopt, long nr_fstat);

long ayana_vfd_open(struct ayana_keeper_conn *kc, uint32_t pid_real, uint32_t pid_virt,
                    const char *norm_vpath, uint64_t open_flags,
                    ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs);

long ayana_vfd_read(struct ayana_keeper_conn *kc, uint64_t cookie,
                    void *dst_buf, uint32_t len, int use_offset, uint64_t offset,
                    ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs);

long ayana_vfd_lseek(struct ayana_keeper_conn *kc, uint64_t cookie,
                     int64_t offset, int whence,
                     ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs);

long ayana_vfd_stat_meta(struct ayana_keeper_conn *kc, uint64_t cookie,
                         uint64_t *out_size, uint32_t *out_mode,
                         ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs);

#endif /* AYANA_VFD_H */
