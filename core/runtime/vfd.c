/*
 * Virtual descriptors backed by socketpair placeholders and SO_COOKIE lookup
 * (execution-model 4.9).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/vfd.h"
#include "ayana/util.h"

#define SOL_SOCKET_V   1L
#define SO_COOKIE_V    57L
#define E_NOENT        2
#define E_BADF         9
#define E_INVAL        22
#define E_NOPROTOOPT   92

#if defined(__aarch64__)
#define FSTAT_DEV_OFF  0u
#define FSTAT_INO_OFF  8u
#define FSTAT_MODE_OFF 16u
#else
#define FSTAT_DEV_OFF  0u
#define FSTAT_INO_OFF  8u
#define FSTAT_MODE_OFF 24u
#endif

int ayana_vfd_is_generated_path(const char *p) {
  if (!p || p[0] != '/') return 0;
  if (ayana_strcmp(p, "/proc/uptime") == 0) return 1;
  if (ayana_strcmp(p, "/proc/loadavg") == 0) return 1;
  if (ayana_strcmp(p, "/proc/stat") == 0) return 1;
  if (ayana_strcmp(p, "/proc/mounts") == 0) return 1;
  if (ayana_strcmp(p, "/proc/self/mounts") == 0) return 1;
  if (ayana_strcmp(p, "/proc/self/status") == 0) return 1;
  if (ayana_strcmp(p, "/proc/self/cmdline") == 0) return 1;
  if (ayana_strncmp(p, "/proc/", 6u) == 0) {
    const char *q = p + 6;
    if (*q < '0' || *q > '9') return 0;
    while (*q >= '0' && *q <= '9') q++;
    if (ayana_strcmp(q, "/status") == 0 || ayana_strcmp(q, "/cmdline") == 0) {
      return 1;
    }
  }
  return 0;
}

uint64_t ayana_vfd_query_cookie(int fd, ayana_gate_fn gate,
                                long nr_getsockopt, long nr_fstat) {
  if (fd < 0 || !gate) return 0ULL;
  uint64_t ck = 0ULL;
  uint32_t len = (uint32_t)sizeof(ck);
  long r = gate(nr_getsockopt, fd, SOL_SOCKET_V, SO_COOKIE_V,
                (long)(uintptr_t)&ck, (long)(uintptr_t)&len, 0);
  if (r == 0 && ck != 0ULL) return ck;
  if (r != -E_NOPROTOOPT) return 0ULL;

  uint8_t st[160];
  if (gate(nr_fstat, fd, (long)(uintptr_t)st, 0, 0, 0, 0) != 0) return 0ULL;
  uint32_t mode = 0u;
  ayana_memcpy(&mode, st + FSTAT_MODE_OFF, 4u);
  if ((mode & 0170000u) != 0140000u /* S_IFSOCK */) return 0ULL;
  uint64_t dev = 0ULL, ino = 0ULL;
  ayana_memcpy(&dev, st + FSTAT_DEV_OFF, 8u);
  ayana_memcpy(&ino, st + FSTAT_INO_OFF, 8u);
  return 0x8000000000000000ULL | ((dev & 0xffffULL) << 40) | (ino & 0xffffffffffULL);
}

int ayana_vfd_lookup(const struct ayana_shstate_view *sh, int fd,
                     struct ayana_sh_vfd *out, ayana_gate_fn gate,
                     long nr_getsockopt, long nr_fstat) {
  if (!sh || !sh->base || fd < 0) return 0;
  uint64_t ck = ayana_vfd_query_cookie(fd, gate, nr_getsockopt, nr_fstat);
  if (ck == 0ULL) return 0;
  for (uint32_t i = 0; i < 256u; i++) {
    struct ayana_sh_vfd cell;
    int rc = ayana_shstate_read_cell(sh, AYANA_TBL_VFDS, i, &cell, sizeof(cell));
    if (rc <= 0) break;
    if (cell.cookie == ck) {
      if (out) *out = cell;
      return 1;
    }
  }
  return 0;
}

long ayana_vfd_open(struct ayana_keeper_conn *kc, uint32_t pid_real, uint32_t pid_virt,
                    const char *norm_vpath, uint64_t open_flags,
                    ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs) {
  if (!kc || kc->fd < 0 || !norm_vpath || !gate || !nrs) return -E_INVAL;
  size_t plen = ayana_strnlen(norm_vpath, 255u);
  if (plen == 0u) return -E_NOENT;

  struct ayana_keeper_req req;
  struct ayana_keeper_rep rep;
  ayana_memset(&req, 0, sizeof(req));
  ayana_memset(&rep, 0, sizeof(rep));
  req.op = AYANA_KOP_VFD_OPEN;
  req.pid_real = pid_real;
  req.pid_virt = pid_virt;
  req.arg0 = open_flags;

  int32_t fd = -1;
  struct ayana_keeper_msg_syscalls mnrs = { nrs->nr_sendmsg, nrs->nr_recvmsg };
  long sr = ayana_keeper_conn_rpc_io(kc, &req, norm_vpath, (uint32_t)(plen + 1u),
                                     &rep, NULL, 0u, NULL, &fd, gate, &mnrs);
  if (sr < 0) return sr;
  return (fd >= 0) ? (long)fd : -E_BADF;
}

long ayana_vfd_read(struct ayana_keeper_conn *kc, uint64_t cookie,
                    void *dst_buf, uint32_t len, int use_offset, uint64_t offset,
                    ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs) {
  if (!kc || kc->fd < 0 || !dst_buf || !gate || !nrs) return -E_INVAL;
  if (len == 0u) return 0;
  if (len > AYANA_KEEPER_MAX_IO) len = AYANA_KEEPER_MAX_IO;

  struct ayana_keeper_req req;
  struct ayana_keeper_rep rep;
  ayana_memset(&req, 0, sizeof(req));
  ayana_memset(&rep, 0, sizeof(rep));
  req.op = AYANA_KOP_VFD_READ;
  req.flags = use_offset ? 1u : 0u;
  req.arg0 = cookie;
  req.arg1 = offset;
  req.arg2 = len;

  uint32_t got = 0u;
  struct ayana_keeper_msg_syscalls mnrs = { nrs->nr_sendmsg, nrs->nr_recvmsg };
  long sr = ayana_keeper_conn_rpc_io(kc, &req, NULL, 0u, &rep,
                                     dst_buf, len, &got, NULL, gate, &mnrs);
  if (sr < 0) return sr;
  return (long)got;
}

long ayana_vfd_lseek(struct ayana_keeper_conn *kc, uint64_t cookie,
                     int64_t offset, int whence,
                     ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs) {
  if (!kc || kc->fd < 0 || !gate || !nrs) return -E_INVAL;
  struct ayana_keeper_req req;
  struct ayana_keeper_rep rep;
  ayana_memset(&req, 0, sizeof(req));
  ayana_memset(&rep, 0, sizeof(rep));
  req.op = AYANA_KOP_VFD_LSEEK;
  req.arg0 = cookie;
  req.arg1 = (uint64_t)offset;
  req.arg2 = (uint64_t)(uint32_t)whence;

  struct ayana_keeper_msg_syscalls mnrs = { nrs->nr_sendmsg, nrs->nr_recvmsg };
  long sr = ayana_keeper_conn_rpc_io(kc, &req, NULL, 0u, &rep,
                                     NULL, 0u, NULL, NULL, gate, &mnrs);
  if (sr < 0) return sr;
  return (long)rep.val0;
}

long ayana_vfd_stat_meta(struct ayana_keeper_conn *kc, uint64_t cookie,
                         uint64_t *out_size, uint32_t *out_mode,
                         ayana_gate_fn gate, const struct ayana_vfd_syscalls *nrs) {
  if (!kc || kc->fd < 0 || !gate || !nrs) return -E_INVAL;
  struct ayana_keeper_req req;
  struct ayana_keeper_rep rep;
  ayana_memset(&req, 0, sizeof(req));
  ayana_memset(&rep, 0, sizeof(rep));
  req.op = AYANA_KOP_VFD_STAT;
  req.arg0 = cookie;

  struct ayana_keeper_msg_syscalls mnrs = { nrs->nr_sendmsg, nrs->nr_recvmsg };
  long sr = ayana_keeper_conn_rpc_io(kc, &req, NULL, 0u, &rep,
                                     NULL, 0u, NULL, NULL, gate, &mnrs);
  if (sr < 0) return sr;
  if (out_size) *out_size = rep.val0;
  if (out_mode) *out_mode = (uint32_t)rep.val1;
  return 0;
}
