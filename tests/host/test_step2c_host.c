/*
 * Host unit tests for Milestone 1, Step 2c:
 *   1. Continuity state token: validation, memfd staging onto reserved_floor,
 *      consume round-trip, absent fd -> 0, corrupt token rejection.
 *   2. Shared state file (active/draft): read-only mmap attach, lock-free reads,
 *      draft edits + atomic commit, simulated keeper crash mid-draft leaving
 *      active intact, lookup by virtual/real PID, and file growth + remap.
 *   3. Keeper request channel: live AF_UNIX SOCK_SEQPACKET server thread,
 *      per-thread RPC round trips (PING, PROC_FORK), sequence checks, and close.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>

#include "ayana/keeper_ipc.h"
#include "ayana/shared_state.h"
#include "ayana/token.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(const char *label, int cond) {
  g_checks++;
  if (!cond) {
    if (g_failures < 25) fprintf(stderr, "  FAIL %s\n", label);
    g_failures++;
  }
}

static long host_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  long r = syscall(nr, a0, a1, a2, a3, a4, a5);
  return (r == -1) ? -errno : r;
}

static void test_token(void) {
  struct rlimit rl;
  getrlimit(RLIMIT_NOFILE, &rl);
  uint64_t ceil = rl.rlim_cur;
  if (ceil > 4096u) ceil = 4096u;
  uint64_t floor = ceil - 64u;

  struct ayana_token_syscalls tnrs = {
      __NR_memfd_create, __NR_write, __NR_pread64, __NR_dup3, __NR_close,
  };

  struct ayana_state_token out;
  memset(&out, 0, sizeof(out));
  close((int)(floor + AYANA_RFD_TOKEN));
  check("token: absent returns 0", ayana_token_consume_fd(&out, floor, host_gate, &tnrs) == 0);

  struct ayana_state_token in;
  ayana_token_init(&in);
  in.flags = AYANA_TOK_F_FILTER_INSTALLED | AYANA_TOK_F_HAS_STATE;
  in.generation = 7u;
  in.container_id = 0x1122334455667788ULL;
  in.pid_virt = 1u;
  in.virt_no_new_privs = 1u;
  in.rlimit_nofile_cur = 256u;
  in.rlimit_nofile_max = 512u;
  ayana_mask_set(&in.platform_blocked, 289u);
  ayana_mask_set(&in.platform_blocked, 451u);
  strcpy(in.self_rt_path, "/lib/libayanart.so");
  strcpy(in.vexec_path, "/usr/bin/bash");

  check("token: validate ok", ayana_token_validate(&in) == 0);
  check("token: stage onto reserved_floor", ayana_token_stage_fd(&in, floor, host_gate, &tnrs) == 0);
  check("token: consume returns 1", ayana_token_consume_fd(&out, floor, host_gate, &tnrs) == 1);
  check("token: fields round-trip exact",
        out.magic == AYANA_TOKEN_MAGIC &&
        out.generation == 7u &&
        out.container_id == 0x1122334455667788ULL &&
        out.pid_virt == 1u &&
        out.virt_no_new_privs == 1u &&
        out.rlimit_nofile_cur == 256u &&
        ayana_mask_test(&out.platform_blocked, 289u) == 1 &&
        ayana_mask_test(&out.platform_blocked, 451u) == 1 &&
        strcmp(out.vexec_path, "/usr/bin/bash") == 0);
  check("token: consumed fd closed automatically",
        ayana_token_consume_fd(&out, floor, host_gate, &tnrs) == 0);

  /* Corrupt token rejected. */
  in.magic = 0xdeadbeefu;
  check("token: invalid magic rejected", ayana_token_validate(&in) == -EINVAL);
  check("token: stage rejects invalid", ayana_token_stage_fd(&in, floor, host_gate, &tnrs) == -EINVAL);
}

static void test_shared_state(void) {
  int fd = (int)syscall(__NR_memfd_create, "ayana-shstate-test", 0);
  check("shstate: memfd", fd >= 0);
  uint64_t init_sz = 16384u;
  check("shstate: ftruncate 16K", ftruncate(fd, (off_t)init_sz) == 0);

  uint8_t *rw = (uint8_t *)mmap(NULL, init_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  check("shstate: writer mmap", rw != MAP_FAILED);

  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)rw;
  ayana_shstate_writer_init(hdr, 0xabcdu, init_sz);
  /* Table 0 (PROCS): copy 0 at 4096 (cap 32 * 64B = 2048B), copy 1 at 8192. */
  ayana_shstate_writer_config_table(hdr, AYANA_TBL_PROCS,
                                    (uint32_t)sizeof(struct ayana_sh_proc), 32u,
                                    4096u, 8192u);

  struct ayana_shstate_syscalls snrs = { __NR_mmap, __NR_munmap };
  struct ayana_shstate_view view;
  memset(&view, 0, sizeof(view));
  check("shstate: reader attach", ayana_shstate_attach(&view, fd, 4096u, host_gate, &snrs) == 0);
  check("shstate: auto-remapped to 16K", view.mapped_size == init_sz);

  /* Publish 2 processes via active/draft commit. */
  uint32_t drf = 0;
  struct ayana_sh_proc *cells = (struct ayana_sh_proc *)ayana_shstate_writer_begin_draft(
      rw, init_sz, AYANA_TBL_PROCS, &drf);
  check("shstate: begin_draft ok", cells != NULL && drf == 1u);
  memset(cells, 0, 2u * sizeof(*cells));
  cells[0].pid_virt = 1u;   cells[0].pid_real = 4200u; cells[0].flags = AYANA_SHPROC_F_ALIVE | AYANA_SHPROC_F_TRANSLATED;
  cells[1].pid_virt = 4201u; cells[1].pid_real = 4201u; cells[1].flags = AYANA_SHPROC_F_ALIVE;
  ayana_shstate_writer_commit_draft(hdr, AYANA_TBL_PROCS, drf, 2u);

  struct ayana_sh_proc found;
  check("shstate: find by vpid 1", ayana_shstate_find_proc_by_vpid(&view, 1u, &found) == 1 && found.pid_real == 4200u);
  check("shstate: find by rpid 4201", ayana_shstate_find_proc_by_rpid(&view, 4201u, &found) == 1 && found.pid_virt == 4201u);
  check("shstate: read_cell oob -> 0", ayana_shstate_read_cell(&view, AYANA_TBL_PROCS, 2u, &found, sizeof(found)) == 0);

  /* Simulate keeper crash mid-draft: corrupt draft without committing -> active stays intact! */
  struct ayana_sh_proc *aborted = (struct ayana_sh_proc *)ayana_shstate_writer_begin_draft(
      rw, init_sz, AYANA_TBL_PROCS, &drf);
  check("shstate: second draft is copy 0", aborted != NULL && drf == 0u);
  aborted[0].pid_real = 999999u; /* never committed! */
  check("shstate: aborted draft invisible to reader",
        ayana_shstate_find_proc_by_vpid(&view, 1u, &found) == 1 && found.pid_real == 4200u);

  /* Simulate table growth beyond 16K -> 32K + reader remap. */
  uint64_t big_sz = 32768u;
  check("shstate: grow file to 32K", ftruncate(fd, (off_t)big_sz) == 0);
  munmap(rw, init_sz);
  rw = (uint8_t *)mmap(NULL, big_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  hdr = (struct ayana_shstate_header *)rw;
  /* Place table 1 (MOUNTS) at 16384..24576 and publish file_size = 32K. */
  ayana_shstate_writer_config_table(hdr, AYANA_TBL_MOUNTS,
                                    (uint32_t)sizeof(struct ayana_sh_mount), 8u,
                                    16384u, 24576u);
  __atomic_store_n(&hdr->file_size, big_sz, __ATOMIC_RELEASE);
  struct ayana_sh_mount *mcells = (struct ayana_sh_mount *)ayana_shstate_writer_begin_draft(
      rw, big_sz, AYANA_TBL_MOUNTS, &drf);
  memset(&mcells[0], 0, sizeof(mcells[0]));
  mcells[0].ns_mnt = 1u;
  strcpy(mcells[0].vprefix, "/");
  strcpy(mcells[0].real_path, "/data/rootfs");
  ayana_shstate_writer_commit_draft(hdr, AYANA_TBL_MOUNTS, drf, 1u);

  check("shstate: check_remap detects growth", ayana_shstate_check_remap(&view, host_gate, &snrs) == 1);
  check("shstate: remapped_size == 32K", view.mapped_size == big_sz);
  struct ayana_sh_mount mout;
  check("shstate: read grown mount table",
        ayana_shstate_read_cell(&view, AYANA_TBL_MOUNTS, 0u, &mout, sizeof(mout)) == 1 &&
        strcmp(mout.real_path, "/data/rootfs") == 0);

  ayana_shstate_detach(&view, host_gate, &snrs);
  munmap(rw, big_sz);
  close(fd);
}

struct mock_keeper_args {
  int listen_fd;
  int requests_to_serve;
};

static void *mock_keeper_thread(void *arg) {
  struct mock_keeper_args *a = (struct mock_keeper_args *)arg;
  int cfd = accept4(a->listen_fd, NULL, NULL, SOCK_CLOEXEC);
  if (cfd < 0) return NULL;
  for (int i = 0; i < a->requests_to_serve; i++) {
    struct ayana_keeper_req req;
    ssize_t n = recv(cfd, &req, sizeof(req), 0);
    if (n != (ssize_t)sizeof(req)) break;
    struct ayana_keeper_rep rep;
    memset(&rep, 0, sizeof(rep));
    rep.magic = AYANA_KEEPER_MAGIC;
    rep.version = AYANA_KEEPER_VERSION;
    rep.seq = req.seq;
    rep.status = 0;
    if (req.op == AYANA_KOP_PING) {
      rep.val0 = req.arg0 ^ 0x55aaULL;
    } else if (req.op == AYANA_KOP_PROC_FORK) {
      rep.val0 = req.arg0 + 1000ULL; /* assigned virtual pid */
      rep.shstate_seq = 42ULL;
    } else {
      rep.status = -ENOSYS;
    }
    send(cfd, &rep, sizeof(rep), MSG_NOSIGNAL);
  }
  close(cfd);
  return NULL;
}

static void test_keeper_ipc(void) {
  int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  check("keeper: listen socket", lfd >= 0);

  struct sockaddr_un sa;
  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  char name[64];
  int nlen = snprintf(name + 1, sizeof(name) - 1, "ayana-test-keeper-%d", (int)getpid());
  name[0] = '\0'; /* abstract unix socket */
  uint32_t slen = (uint32_t)(nlen + 1);
  memcpy(sa.sun_path, name, slen);

  check("keeper: bind abstract", bind(lfd, (struct sockaddr *)&sa, (socklen_t)(2u + slen)) == 0);
  check("keeper: listen", listen(lfd, 4) == 0);

  struct mock_keeper_args ka = { lfd, 2 };
  pthread_t th;
  check("keeper: spawn mock thread", pthread_create(&th, NULL, mock_keeper_thread, &ka) == 0);

  struct ayana_keeper_syscalls knrs = {
      __NR_socket, __NR_connect, __NR_sendto, __NR_recvfrom, __NR_close,
  };
  struct ayana_keeper_conn conn;
  ayana_keeper_conn_init(&conn);
  check("keeper: client connect", ayana_keeper_conn_connect(&conn, name, slen, host_gate, &knrs) == 0);

  struct ayana_keeper_req req;
  struct ayana_keeper_rep rep;
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_PING;
  req.arg0 = 0x1234ULL;
  check("keeper: PING rpc ok",
        ayana_keeper_conn_rpc(&conn, &req, &rep, host_gate, &knrs) == 0 &&
        rep.val0 == (0x1234ULL ^ 0x55aaULL));

  req.op = AYANA_KOP_PROC_FORK;
  req.arg0 = 55u;
  check("keeper: PROC_FORK rpc ok",
        ayana_keeper_conn_rpc(&conn, &req, &rep, host_gate, &knrs) == 0 &&
        rep.val0 == 1055u && rep.shstate_seq == 42u);

  ayana_keeper_conn_close(&conn, host_gate, __NR_close);
  pthread_join(th, NULL);
  close(lfd);
}

int main(void) {
  test_token();
  test_shared_state();
  test_keeper_ipc();
  printf("  step2c_host: %d checks, %d failures\n", g_checks, g_failures);
  printf("test_step2c_host: %s\n", g_failures == 0 ? "OK" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
