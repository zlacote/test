/*
 * Per-thread keeper request channel (execution-model 2.2, 3.6, 4.5, 4.9).
 *
 * Each thread holds its own AF_UNIX SOCK_SEQPACKET connection so replies can
 * never cross between threads or forked children. Supports payload data and
 * SCM_RIGHTS descriptor passing (for virtual descriptor placeholders).
 */
#ifndef AYANA_KEEPER_IPC_H
#define AYANA_KEEPER_IPC_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/brk.h"

#define AYANA_KEEPER_MAGIC      0x41594b50u /* "AYKP" */
#define AYANA_KEEPER_VERSION    1u
#define AYANA_KEEPER_MAX_IO     4096u

enum ayana_keeper_op {
  AYANA_KOP_PING         = 1,
  AYANA_KOP_PROC_FORK    = 2,
  AYANA_KOP_PROC_EXEC    = 3,
  AYANA_KOP_PROC_EXIT    = 4,
  AYANA_KOP_PROC_SETPGID = 5,
  AYANA_KOP_PROC_SETSID  = 6,
  AYANA_KOP_ATTACH_TRACE = 7,
  AYANA_KOP_WAIT_CLEANUP = 8,
  AYANA_KOP_VFD_OPEN     = 9,
  AYANA_KOP_VFD_READ     = 10,
  AYANA_KOP_VFD_LSEEK    = 11,
  AYANA_KOP_VFD_STAT     = 12,
  AYANA_KOP_VFD_CLOSE    = 13,
};

struct ayana_keeper_req {
  uint32_t magic;
  uint32_t version;
  uint32_t op;
  uint32_t seq;
  uint32_t pid_real;
  uint32_t tid_real;
  uint32_t pid_virt;
  uint32_t flags;
  uint64_t arg0;
  uint64_t arg1;
  uint64_t arg2;
  uint64_t arg3;
};

struct ayana_keeper_rep {
  uint32_t magic;
  uint32_t version;
  uint32_t seq;
  int32_t  status;
  uint64_t val0;
  uint64_t val1;
  uint64_t shstate_seq;
};

struct ayana_keeper_conn {
  int32_t  fd;
  uint32_t next_seq;
};

struct ayana_keeper_syscalls {
  long nr_socket;
  long nr_connect;
  long nr_sendto;
  long nr_recvfrom;
  long nr_close;
};

struct ayana_keeper_msg_syscalls {
  long nr_sendmsg;
  long nr_recvmsg;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_keeper_req) == 64, "keeper_req size");
_Static_assert(sizeof(struct ayana_keeper_rep) == 40, "keeper_rep size");
#endif

void ayana_keeper_conn_init(struct ayana_keeper_conn *c);

long ayana_keeper_conn_connect(struct ayana_keeper_conn *c,
                               const char *sock_path, uint32_t sock_len,
                               ayana_gate_fn gate,
                               const struct ayana_keeper_syscalls *nrs);

void ayana_keeper_conn_close(struct ayana_keeper_conn *c,
                             ayana_gate_fn gate, long nr_close);

long ayana_keeper_conn_rpc(struct ayana_keeper_conn *c,
                           const struct ayana_keeper_req *req,
                           struct ayana_keeper_rep *rep,
                           ayana_gate_fn gate,
                           const struct ayana_keeper_syscalls *nrs);

long ayana_keeper_conn_rpc_io(struct ayana_keeper_conn *c,
                              const struct ayana_keeper_req *req,
                              const void *send_buf, uint32_t send_len,
                              struct ayana_keeper_rep *rep,
                              void *recv_buf, uint32_t recv_cap,
                              uint32_t *out_recv_len,
                              int32_t *out_fd,
                              ayana_gate_fn gate,
                              const struct ayana_keeper_msg_syscalls *mnrs);

#endif /* AYANA_KEEPER_IPC_H */
