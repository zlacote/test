/*
 * Freestanding per-thread keeper request channel (2.2, 3.6, 4.5, 4.9).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/keeper_ipc.h"
#include "ayana/util.h"

#define AF_UNIX_VAL         1L
#define SOL_SOCKET_VAL      1
#define SCM_RIGHTS_VAL      1
#define SOCK_SEQPACKET_VAL  5L
#define SOCK_CLOEXEC_VAL    02000000L
#define MSG_NOSIGNAL_VAL    0x4000L
#define MSG_CMSG_CLOEXEC_V  0x40000000L

#define E_INTR              4
#define E_IO                5
#define E_BADF              9
#define E_INVAL             22
#define E_PIPE              32

struct ayana_sockaddr_un {
  uint16_t sun_family;
  char     sun_path[108];
};

struct ayana_iovec {
  void  *iov_base;
  size_t iov_len;
};

struct ayana_msghdr {
  void              *msg_name;
  uint32_t           msg_namelen;
  uint32_t           pad0;
  struct ayana_iovec *msg_iov;
  size_t             msg_iovlen;
  void              *msg_control;
  size_t             msg_controllen;
  int32_t            msg_flags;
  uint32_t           pad1;
};

struct ayana_cmsghdr {
  size_t  cmsg_len;
  int32_t cmsg_level;
  int32_t cmsg_type;
};

void ayana_keeper_conn_init(struct ayana_keeper_conn *c) {
  if (!c) return;
  c->fd = -1;
  c->next_seq = 1u;
}

long ayana_keeper_conn_connect(struct ayana_keeper_conn *c,
                               const char *sock_path, uint32_t sock_len,
                               ayana_gate_fn gate,
                               const struct ayana_keeper_syscalls *nrs) {
  if (!c || !sock_path || sock_len == 0u || sock_len > 108u || !gate || !nrs) {
    return -E_INVAL;
  }
  if (c->fd >= 0) {
    gate(nrs->nr_close, c->fd, 0, 0, 0, 0, 0);
    c->fd = -1;
  }
  long s = gate(nrs->nr_socket, AF_UNIX_VAL, SOCK_SEQPACKET_VAL | SOCK_CLOEXEC_VAL, 0, 0, 0, 0);
  if (s < 0) return s;

  struct ayana_sockaddr_un sa;
  ayana_memset(&sa, 0, sizeof(sa));
  sa.sun_family = (uint16_t)AF_UNIX_VAL;
  ayana_memcpy(sa.sun_path, sock_path, sock_len);
  uint32_t addr_len = 2u + sock_len;

  long cr;
  do {
    cr = gate(nrs->nr_connect, s, (long)(uintptr_t)&sa, (long)addr_len, 0, 0, 0);
  } while (cr == -E_INTR);
  if (cr < 0) {
    gate(nrs->nr_close, s, 0, 0, 0, 0, 0);
    return cr;
  }
  c->fd = (int32_t)s;
  return 0;
}

void ayana_keeper_conn_close(struct ayana_keeper_conn *c,
                             ayana_gate_fn gate, long nr_close) {
  if (!c || c->fd < 0) return;
  if (gate) gate(nr_close, c->fd, 0, 0, 0, 0, 0);
  c->fd = -1;
}

long ayana_keeper_conn_rpc(struct ayana_keeper_conn *c,
                           const struct ayana_keeper_req *req,
                           struct ayana_keeper_rep *rep,
                           ayana_gate_fn gate,
                           const struct ayana_keeper_syscalls *nrs) {
  if (!c || c->fd < 0 || !req || !rep || !gate || !nrs) return -E_BADF;
  struct ayana_keeper_req wire = *req;
  wire.magic = AYANA_KEEPER_MAGIC;
  wire.version = AYANA_KEEPER_VERSION;
  uint32_t seq = c->next_seq++;
  if (c->next_seq == 0u) c->next_seq = 1u;
  wire.seq = seq;

  long sr;
  do {
    sr = gate(nrs->nr_sendto, c->fd, (long)(uintptr_t)&wire, (long)sizeof(wire),
              MSG_NOSIGNAL_VAL, 0, 0);
  } while (sr == -E_INTR);
  if (sr != (long)sizeof(wire)) return (sr < 0) ? sr : -E_PIPE;

  long rr;
  do {
    rr = gate(nrs->nr_recvfrom, c->fd, (long)(uintptr_t)rep, (long)sizeof(*rep), 0, 0, 0);
  } while (rr == -E_INTR);
  if (rr != (long)sizeof(*rep)) return (rr < 0) ? rr : -E_IO;

  if (rep->magic != AYANA_KEEPER_MAGIC || rep->version != AYANA_KEEPER_VERSION ||
      rep->seq != seq) {
    return -E_IO;
  }
  return rep->status;
}

static __attribute__((noinline))
long rpc_send_part(int32_t fd, const struct ayana_keeper_req *wire,
                   const void *send_buf, uint32_t send_len,
                   ayana_gate_fn gate, long nr_sendmsg) {
  struct ayana_iovec siov[2];
  siov[0].iov_base = (void *)(uintptr_t)wire;
  siov[0].iov_len = sizeof(*wire);
  size_t s_cnt = 1u;
  if (send_buf && send_len > 0u) {
    siov[1].iov_base = (void *)(uintptr_t)send_buf;
    siov[1].iov_len = send_len;
    s_cnt = 2u;
  }
  struct ayana_msghdr smsg;
  ayana_memset(&smsg, 0, sizeof(smsg));
  smsg.msg_iov = siov;
  smsg.msg_iovlen = s_cnt;

  long sr;
  do {
    sr = gate(nr_sendmsg, fd, (long)(uintptr_t)&smsg, MSG_NOSIGNAL_VAL, 0, 0, 0);
  } while (sr == -E_INTR);
  long expect = (long)(sizeof(*wire) + (s_cnt == 2u ? send_len : 0u));
  if (sr != expect) return (sr < 0) ? sr : -E_PIPE;
  return 0;
}

static __attribute__((noinline))
long rpc_recv_part(int32_t fd, struct ayana_keeper_rep *rep,
                   void *recv_buf, uint32_t recv_cap,
                   uint32_t *out_recv_len, int32_t *out_fd,
                   ayana_gate_fn gate, long nr_recvmsg) {
  struct ayana_iovec riov[2];
  riov[0].iov_base = rep;
  riov[0].iov_len = sizeof(*rep);
  size_t r_cnt = 1u;
  if (recv_buf && recv_cap > 0u) {
    riov[1].iov_base = recv_buf;
    riov[1].iov_len = recv_cap;
    r_cnt = 2u;
  }
  uint64_t cbuf[6];
  ayana_memset(cbuf, 0, sizeof(cbuf));

  struct ayana_msghdr rmsg;
  ayana_memset(&rmsg, 0, sizeof(rmsg));
  rmsg.msg_iov = riov;
  rmsg.msg_iovlen = r_cnt;
  if (out_fd) {
    rmsg.msg_control = cbuf;
    rmsg.msg_controllen = sizeof(cbuf);
  }

  long rr;
  do {
    rr = gate(nr_recvmsg, fd, (long)(uintptr_t)&rmsg,
              out_fd ? MSG_CMSG_CLOEXEC_V : 0L, 0, 0, 0);
  } while (rr == -E_INTR);
  if (rr < (long)sizeof(*rep)) return (rr < 0) ? rr : -E_IO;

  if (out_recv_len) *out_recv_len = (uint32_t)(rr - (long)sizeof(*rep));

  if (out_fd && rmsg.msg_controllen >= sizeof(struct ayana_cmsghdr) + sizeof(int32_t)) {
    struct ayana_cmsghdr ch;
    ayana_memcpy(&ch, cbuf, sizeof(ch));
    if (ch.cmsg_level == SOL_SOCKET_VAL && ch.cmsg_type == SCM_RIGHTS_VAL &&
        ch.cmsg_len >= sizeof(struct ayana_cmsghdr) + sizeof(int32_t)) {
      int32_t fd_val = -1;
      ayana_memcpy(&fd_val, (const uint8_t *)cbuf + sizeof(struct ayana_cmsghdr), sizeof(fd_val));
      *out_fd = fd_val;
    }
  }
  return 0;
}

long ayana_keeper_conn_rpc_io(struct ayana_keeper_conn *c,
                              const struct ayana_keeper_req *req,
                              const void *send_buf, uint32_t send_len,
                              struct ayana_keeper_rep *rep,
                              void *recv_buf, uint32_t recv_cap,
                              uint32_t *out_recv_len,
                              int32_t *out_fd,
                              ayana_gate_fn gate,
                              const struct ayana_keeper_msg_syscalls *mnrs) {
  if (out_recv_len) *out_recv_len = 0u;
  if (out_fd) *out_fd = -1;
  if (!c || c->fd < 0 || !req || !rep || !gate || !mnrs) return -E_BADF;

  struct ayana_keeper_req wire = *req;
  wire.magic = AYANA_KEEPER_MAGIC;
  wire.version = AYANA_KEEPER_VERSION;
  uint32_t seq = c->next_seq++;
  if (c->next_seq == 0u) c->next_seq = 1u;
  wire.seq = seq;

  long sr = rpc_send_part(c->fd, &wire, send_buf, send_len, gate, mnrs->nr_sendmsg);
  if (sr < 0) return sr;

  long rr = rpc_recv_part(c->fd, rep, recv_buf, recv_cap, out_recv_len, out_fd, gate, mnrs->nr_recvmsg);
  if (rr < 0) return rr;

  if (rep->magic != AYANA_KEEPER_MAGIC || rep->version != AYANA_KEEPER_VERSION ||
      rep->seq != seq) {
    return -E_IO;
  }
  return rep->status;
}
