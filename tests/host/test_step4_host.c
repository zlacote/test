/*
 * Host end-to-end tests for Milestone 1, Step 4 (native keeper + runtime VFD/IPC):
 *   1. Keeper flock election, nonblock contention, and instant standby takeover
 *      after SIGKILL of active keeper (generation increments, state preserved).
 *   2. Single-writer active/draft shared state: PROC_FORK registration +
 *      pidfd automatic death detection -> ZOMBIE | CLEANED.
 *   3. Dedicated ptrace tracer thread (PTRACE_SEIZE + PTRACE_O_TRACEEXIT):
 *      robust mutex in shared memory marked FUTEX_OWNER_DIED on SIGKILL +
 *      WAIT_CLEANUP synchronisation.
 *   4. Generated /proc virtual descriptors (4.9): VFD_OPEN via SCM_RIGHTS,
 *      SO_COOKIE lookup in AYANA_TBL_VFDS, VFD_READ / VFD_LSEEK(0) refresh /
 *      VFD_STAT, dup() lifetime preservation, and EPOLLHUP release on last close.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>

#include "ayana/keeper_ipc.h"
#include "ayana/shared_state.h"
#include "ayana/vfd.h"

#ifndef FUTEX_OWNER_DIED
#define FUTEX_OWNER_DIED 0x40000000u
#endif
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

static int read_yama_ptrace_scope(void) {
  int fd = open("/proc/sys/kernel/yama/ptrace_scope", O_RDONLY);
  if (fd < 0) return 0;
  char b[16] = {0};
  ssize_t n = read(fd, b, sizeof(b) - 1u);
  close(fd);
  return (n > 0) ? atoi(b) : 0;
}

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

static pid_t spawn_keeper(const char *bin, const char *lock_p, const char *state_p,
                          const char *sock_p, int nonblock) {
  pid_t p = fork();
  if (p == 0) {
    const char *argv[9];
    int k = 0;
    argv[k++] = bin;
    argv[k++] = "--lock";  argv[k++] = lock_p;
    argv[k++] = "--state"; argv[k++] = state_p;
    argv[k++] = "--sock";  argv[k++] = sock_p;
    if (nonblock) argv[k++] = "--nonblock";
    argv[k] = NULL;
    execv(bin, (char *const *)argv);
    _exit(127);
  }
  return p;
}

static int connect_with_retry(struct ayana_keeper_conn *c, const char *sock_abs, uint32_t slen,
                              const struct ayana_keeper_syscalls *knrs, int tries) {
  for (int i = 0; i < tries; i++) {
    if (ayana_keeper_conn_connect(c, sock_abs, slen, host_gate, knrs) == 0) return 0;
    struct timespec nap = { 0, 20000000 }; /* 20 ms */
    nanosleep(&nap, NULL);
  }
  return -1;
}

struct shared_robust_box {
  uint32_t futex_word;
  uint32_t pad;
  uint64_t next_ptr;
  uint64_t head_list_next;
  int64_t  head_futex_off;
  uint64_t head_pending;
};

int main(void) {
  alarm(30);
  const char *kbin = "./build/bin/ayana-keeper";
  char tmpdir[] = "/tmp/ayana-step4-XXXXXX";
  check("step4: mkdtemp", mkdtemp(tmpdir) != NULL);

  char lock_p[256], state_p[256], sock_arg[100], sock_wire[100];
  snprintf(lock_p, sizeof(lock_p), "%s/keeper.lock", tmpdir);
  snprintf(state_p, sizeof(state_p), "%s/state", tmpdir);
  int sl = snprintf(sock_arg, sizeof(sock_arg), "@ayana-ktest-%d", (int)getpid());
  sock_wire[0] = '\0';
  memcpy(sock_wire + 1, sock_arg + 1, (size_t)(sl - 1));
  uint32_t sock_len = (uint32_t)sl;

  struct ayana_keeper_syscalls knrs = {
      __NR_socket, __NR_connect, __NR_sendto, __NR_recvfrom, __NR_close,
  };
  struct ayana_shstate_syscalls snrs = { __NR_mmap, __NR_munmap };
  struct ayana_vfd_syscalls vnrs = {
      __NR_getsockopt, __NR_fstat, __NR_sendmsg, __NR_recvmsg,
  };

  /* 1. Start active keeper #1 and verify nonblock contender fails immediately. */
  pid_t k1 = spawn_keeper(kbin, lock_p, state_p, sock_arg, 0);
  check("keeper: spawn k1", k1 > 0);

  struct ayana_keeper_conn kc;
  ayana_keeper_conn_init(&kc);
  check("keeper: connect to k1", connect_with_retry(&kc, sock_wire, sock_len, &knrs, 50) == 0);

  struct ayana_keeper_req req;
  struct ayana_keeper_rep rep;
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_PING;
  req.arg0 = 0x1111ULL;
  check("keeper: PING k1 returns k1 pid",
        ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0 &&
        rep.val0 == (0x1111ULL ^ 0x55aaULL) && rep.val1 == (uint64_t)k1);

  pid_t k_nb = spawn_keeper(kbin, lock_p, state_p, sock_arg, 1);
  int st_nb = 0;
  waitpid(k_nb, &st_nb, 0);
  check("keeper: nonblock contender refused while k1 holds flock",
        WIFEXITED(st_nb) && WEXITSTATUS(st_nb) != 0);

  /* Attach read-only shared-state view. */
  int sfd = open(state_p, O_RDONLY | O_CLOEXEC);
  check("shstate: open state file", sfd >= 0);
  struct ayana_shstate_view view;
  memset(&view, 0, sizeof(view));
  check("shstate: attach view", ayana_shstate_attach(&view, sfd, 4096u, host_gate, &snrs) == 0);

  /* 2. Spawn standby keeper #2 waiting on flock, register self, SIGKILL k1 -> k2 takes over! */
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_PROC_FORK;
  req.pid_real = (uint32_t)getpid();
  req.pid_virt = 1u;
  check("keeper: register self as vpid 1",
        ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0 && rep.val0 == 1u);

  struct ayana_sh_proc sp;
  check("shstate: self visible as vpid 1",
        ayana_shstate_find_proc_by_vpid(&view, 1u, &sp) == 1 && sp.pid_real == (uint32_t)getpid());

  pid_t k2 = spawn_keeper(kbin, lock_p, state_p, sock_arg, 0);
  check("keeper: spawn standby k2", k2 > 0);
  struct timespec nap50 = { 0, 50000000 };
  nanosleep(&nap50, NULL);
  ayana_keeper_conn_close(&kc, host_gate, __NR_close);

  kill(k1, SIGKILL);
  int st_k1 = 0;
  waitpid(k1, &st_k1, 0);
  check("keeper: k1 SIGKILLed", WIFSIGNALED(st_k1) && WTERMSIG(st_k1) == SIGKILL);

  check("keeper: reconnect to k2 after takeover",
        connect_with_retry(&kc, sock_wire, sock_len, &knrs, 80) == 0);
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_PING;
  req.arg0 = 0x2222ULL;
  check("keeper: PING k2 returns k2 pid",
        ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0 && rep.val1 == (uint64_t)k2);

  const struct ayana_shstate_header *hdr = (const struct ayana_shstate_header *)view.base;
  check("keeper: generation incremented & vpid 1 survived takeover",
        hdr->generation >= 1u &&
        ayana_shstate_find_proc_by_vpid(&view, 1u, &sp) == 1 && sp.pid_real == (uint32_t)getpid());

  /* 3. pidfd death watcher: spawn a short-lived child, register, kill -> ZOMBIE | CLEANED. */
  pid_t ch = fork();
  if (ch == 0) { sleep(5); _exit(0); }
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_PROC_FORK;
  req.pid_real = (uint32_t)ch;
  req.pid_virt = (uint32_t)ch;
  check("pidfd: register child", ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0);
  kill(ch, SIGKILL);
  waitpid(ch, NULL, 0);
  int cleaned_ok = 0;
  for (int i = 0; i < 40; i++) {
    if (ayana_shstate_find_proc_by_rpid(&view, (uint32_t)ch, &sp) == 1 &&
        (sp.flags & AYANA_SHPROC_F_CLEANED) != 0u &&
        (sp.flags & AYANA_SHPROC_F_ALIVE) == 0u) {
      cleaned_ok = 1;
      break;
    }
    struct timespec nap20 = { 0, 20000000 };
    nanosleep(&nap20, NULL);
  }
  check("pidfd: dead child automatically marked ZOMBIE|CLEANED", cleaned_ok);

  /* 4a. Failed ATTACH_TRACE on dead/nonexistent pid must return error & never hang WAIT_CLEANUP. */
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_ATTACH_TRACE;
  req.pid_real = 999999u;
  req.pid_virt = 999999u;
  check("tracer: ATTACH_TRACE nonexistent pid fails cleanly",
        ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) < 0);
  memset(&req, 0, sizeof(req));
  req.op = AYANA_KOP_WAIT_CLEANUP;
  req.arg0 = 999999u;
  check("tracer: WAIT_CLEANUP after failed attach returns immediately",
        ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0);

  /* 4b. PTRACE_SEIZE + PTRACE_EVENT_EXIT robust mutex death cleanup (3.6). */
  struct timespec nap40 = { 0, 40000000 };
  int yama_scope = read_yama_ptrace_scope();
  if (yama_scope >= 2 && geteuid() != 0) {
    printf("  step4_host: SKIP robust-mutex ptrace check (yama ptrace_scope=%d, non-root)\n", yama_scope);
  } else {
    struct shared_robust_box *box = (struct shared_robust_box *)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    check("tracer: shared box mmap", box != MAP_FAILED);
    memset(box, 0, sizeof(*box));

    int rpipe[2];
    check("tracer: pipe", pipe(rpipe) == 0);
    pid_t trc = fork();
    if (trc == 0) {
      close(rpipe[0]);
      /* Permit sibling keeper k2 to attach under Linux Yama ptrace_scope=1 (CI runners). */
      (void)prctl(PR_SET_PTRACER, (unsigned long)k2, 0, 0, 0);
      box->futex_word = (uint32_t)getpid();
      box->next_ptr = (uint64_t)(uintptr_t)&box->head_list_next;
      box->head_list_next = (uint64_t)(uintptr_t)&box->next_ptr;
      box->head_futex_off = (int64_t)((intptr_t)&box->futex_word - (intptr_t)&box->next_ptr);
      box->head_pending = 0ULL;
      char go = '1';
      ssize_t w = write(rpipe[1], &go, 1);
      (void)w;
      close(rpipe[1]);
      sleep(10);
      _exit(0);
    }
    close(rpipe[1]);
    char ch_ready = 0;
    ssize_t rr = read(rpipe[0], &ch_ready, 1);
    (void)rr;
    close(rpipe[0]);

    memset(&req, 0, sizeof(req));
    req.op = AYANA_KOP_ATTACH_TRACE;
    req.pid_real = (uint32_t)trc;
    req.pid_virt = (uint32_t)trc;
    req.arg0 = (uint64_t)(uintptr_t)&box->head_list_next;
    check("tracer: ATTACH_TRACE rpc ok (synchronous PTRACE_SEIZE)",
          ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0);

    kill(trc, SIGKILL);
    memset(&req, 0, sizeof(req));
    req.op = AYANA_KOP_WAIT_CLEANUP;
    req.arg0 = (uint64_t)(uint32_t)trc;
    check("tracer: WAIT_CLEANUP rpc ok", ayana_keeper_conn_rpc(&kc, &req, &rep, host_gate, &knrs) == 0);
    waitpid(trc, NULL, 0);
    check("tracer: FUTEX_OWNER_DIED set on shared futex after SIGKILL",
          (box->futex_word & FUTEX_OWNER_DIED) != 0u &&
          (box->futex_word & 0x3fffffffu) == 0u);
    munmap(box, 4096);
  }

  /* 5. Generated /proc virtual descriptors (4.9): VFD_OPEN, cookie lookup, read, lseek, dup, EPOLLHUP. */
  long vfd = ayana_vfd_open(&kc, (uint32_t)getpid(), 1u, "/proc/uptime", O_RDONLY, host_gate, &vnrs);
  check("vfd: open /proc/uptime returns placeholder fd", vfd >= 0);

  struct ayana_sh_vfd vcell;
  check("vfd: lookup by SO_COOKIE in shared state",
        vfd >= 0 && ayana_vfd_lookup(&view, (int)vfd, &vcell, host_gate, __NR_getsockopt, __NR_fstat) == 1 &&
        strcmp(vcell.path, "/proc/uptime") == 0);

  char rbuf[128];
  memset(rbuf, 0, sizeof(rbuf));
  long n1 = ayana_vfd_read(&kc, vcell.cookie, rbuf, sizeof(rbuf) - 1u, 0, 0, host_gate, &vnrs);
  check("vfd: read /proc/uptime returns content", n1 > 4 && strchr(rbuf, '.') != NULL);
  long n_eof = ayana_vfd_read(&kc, vcell.cookie, rbuf, sizeof(rbuf) - 1u, 0, 0, host_gate, &vnrs);
  check("vfd: second read at EOF returns 0", n_eof == 0);
  check("vfd: lseek(0, SEEK_SET) == 0", ayana_vfd_lseek(&kc, vcell.cookie, 0, SEEK_SET, host_gate, &vnrs) == 0);
  long n2 = ayana_vfd_read(&kc, vcell.cookie, rbuf, sizeof(rbuf) - 1u, 0, 0, host_gate, &vnrs);
  check("vfd: re-read after lseek(0) refreshes content", n2 > 4);

  uint64_t vsz = 0; uint32_t vmod = 0;
  check("vfd: stat returns size > 0 and S_IFREG",
        ayana_vfd_stat_meta(&kc, vcell.cookie, &vsz, &vmod, host_gate, &vnrs) == 0 &&
        vsz > 4u && (vmod & 0170000u) == 0100000u);

  /* dup() keeps the placeholder alive after closing original vfd! */
  int vfd_dup = dup((int)vfd);
  close((int)vfd);
  nanosleep(&nap40, NULL);
  check("vfd: dup keeps VFD alive after closing original",
        ayana_vfd_lookup(&view, vfd_dup, &vcell, host_gate, __NR_getsockopt, __NR_fstat) == 1);

  /* Closing the last copy triggers EPOLLHUP in keeper -> removes entry from AYANA_TBL_VFDS! */
  close(vfd_dup);
  int released = 0;
  for (int i = 0; i < 40; i++) {
    struct ayana_sh_vfd dummy;
    if (ayana_shstate_read_cell(&view, AYANA_TBL_VFDS, 0u, &dummy, sizeof(dummy)) == 0) {
      released = 1;
      break;
    }
    struct timespec nap20 = { 0, 20000000 };
    nanosleep(&nap20, NULL);
  }
  check("vfd: last close triggers EPOLLHUP release in keeper", released);

  /* Clean shutdown of keeper #2. */
  ayana_keeper_conn_close(&kc, host_gate, __NR_close);
  ayana_shstate_detach(&view, host_gate, &snrs);
  close(sfd);
  kill(k2, SIGTERM);
  waitpid(k2, NULL, 0);
  unlink(lock_p);
  unlink(state_p);
  rmdir(tmpdir);

  printf("  step4_host: %d checks, %d failures\n", g_checks, g_failures);
  printf("test_step4_host: %s\n", g_failures == 0 ? "OK" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
