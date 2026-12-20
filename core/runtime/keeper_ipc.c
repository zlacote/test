/*
 * Freestanding per-thread keeper request channel (2.2, 4.5, B19, D5, D9).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/keeper_ipc.h"
#include "ayana/util.h"

#define AF_UNIX_VAL         1L
#define SOCK_SEQPACKET_VAL  5L
#define SOCK_CLOEXEC_VAL    02000000L
#define MSG_NOSIGNAL_VAL    0x4000L

#define E_INTR   4
#define E_IO     5
#define E_BADF   9
#define E_INVAL  22
#define E_PIPE   32

struct ayana_sockaddr_un {
  uint16_t sun_family;
  char     sun_path[108];
};

void ayana_keeper_conn_init(struct ayana_keeper_conn *c) {
  if (!c) return;
  c->fd = -1;
  c->next_seq = 1u;
}

long ayana_keeper_conn_connect(struct ayana_keeper_conn *c,
                               const char *sock_path,
                               uint32_t sock_len,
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
                             ayana_gate_fn gate,
                             long nr_close) {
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
