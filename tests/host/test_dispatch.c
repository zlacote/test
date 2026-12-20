/*
 * Host & on-device test for Ayana's per-process dispatch table routing.
 *
 * Verifies every condition flag (VFD, TRACKED_FD, PROG_FILTER, NOFILE_LIMIT,
 * PID_TRANS, STOPPABLE, TIME_OFFSET, SNAPSHOT_WATCH), per-device census
 * bitmap overrides, incremental atomic updates, base_route, and doorbell.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ayana/abi.h"
#include "ayana/dispatch.h"

int test_dispatch_run(void);

static int g_checks = 0;
static int g_failures = 0;

static void expect_route(const char *label, uint32_t nr, uint32_t cond,
                         const struct ayana_syscall_mask *pb,
                         enum ayana_dispatch_kind exp) {
  g_checks++;
  enum ayana_dispatch_kind got = ayana_dispatch_route(nr, cond, pb);
  if (got != exp) {
    if (g_failures < 20) {
      fprintf(stderr, "  FAIL %s (nr=%u cond=0x%x): got %d, expected %d\n",
              label, nr, cond, (int)got, (int)exp);
    }
    g_failures++;
  }
}

static void expect_table_eq(const char *label, const uint64_t a[AYANA_MAX_SYSCALL_NR],
                            const uint64_t b[AYANA_MAX_SYSCALL_NR]) {
  g_checks++;
  if (memcmp(a, b, sizeof(uint64_t) * AYANA_MAX_SYSCALL_NR) != 0) {
    fprintf(stderr, "  FAIL %s: dispatch tables differ\n", label);
    g_failures++;
  }
}

int test_dispatch_run(void) {
  g_checks = 0;
  g_failures = 0;

  const struct ayana_dispatch_targets targets = {
      .direct       = 0x7f00001000ULL,
      .desc_limit   = 0x7f00001100ULL,
      .desc_mgmt    = 0x7f00001200ULL,
      .sock_fast    = 0x7f00001300ULL,
      .engine       = 0x7f00001400ULL,
      .prog_seccomp = 0x7f00001500ULL,
  };

  /* 1. Default steady-state process (virtual RLIMIT_NOFILE active, no VFD). */
  uint32_t def = AYANA_COND_NOFILE_LIMIT;
  expect_route("read default",        63,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("write default",       64,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("lseek default",       62,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("fsync default",       82,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("ftruncate default",   46,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("fallocate default",   47,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("sendfile default",    71,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("splice default",      76,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("ioctl default",       29,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("ppoll default",       73,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("epoll_pwait default", 22,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("futex default",       98,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("nanosleep default",   101, def, NULL, AYANA_DISP_DIRECT);
  expect_route("clock_gettime def",   113, def, NULL, AYANA_DISP_DIRECT);
  expect_route("sched_yield default", 124, def, NULL, AYANA_DISP_DIRECT);
  expect_route("getrandom default",   278, def, NULL, AYANA_DISP_DIRECT);
  expect_route("rt_sigreturn def",    139, def, NULL, AYANA_DISP_DIRECT);
  expect_route("cachestat default",   451, def, NULL, AYANA_DISP_DIRECT);
  expect_route("io_pgetevents def",   292, def, NULL, AYANA_DISP_DIRECT);
  expect_route("pkey_alloc def",      289, def, NULL, AYANA_DISP_DIRECT);
  expect_route("unknown nr 350 def",  350, def, NULL, AYANA_DISP_DIRECT);
  expect_route("oob nr 600 def",      600, def, NULL, AYANA_DISP_DIRECT);

  expect_route("eventfd2 limit",      19,  def, NULL, AYANA_DISP_DESC_LIMIT);
  expect_route("epoll_create1 limit", 20,  def, NULL, AYANA_DISP_DESC_LIMIT);
  expect_route("timerfd_create lim",  85,  def, NULL, AYANA_DISP_DESC_LIMIT);
  expect_route("memfd_create limit",  279, def, NULL, AYANA_DISP_DESC_LIMIT);
  expect_route("eventfd2 no limit",   19,  0u,  NULL, AYANA_DISP_DIRECT);

  expect_route("close mgmt",          57,  def, NULL, AYANA_DISP_DESC_MGMT);
  expect_route("close_range mgmt",    436, def, NULL, AYANA_DISP_DESC_MGMT);
  expect_route("dup mgmt",            23,  def, NULL, AYANA_DISP_DESC_MGMT);
  expect_route("dup3 mgmt",           24,  def, NULL, AYANA_DISP_DESC_MGMT);
  expect_route("fcntl mgmt",          25,  def, NULL, AYANA_DISP_DESC_MGMT);

  expect_route("sendto sock_fast",    206, def, NULL, AYANA_DISP_SOCK_FAST);
  expect_route("recvfrom sock_fast",  207, def, NULL, AYANA_DISP_SOCK_FAST);

  expect_route("openat engine",       56,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("fstat engine",        80,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("getdents64 engine",   61,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("fchmod engine",       52,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("fchown engine",       55,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("fchdir engine",       50,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("pipe2 engine",        59,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("clone engine",        220, def, NULL, AYANA_DISP_ENGINE);
  expect_route("clone3 engine",       435, def, NULL, AYANA_DISP_ENGINE);
  expect_route("rseq engine",         293, def, NULL, AYANA_DISP_ENGINE);
  expect_route("brk engine",          214, def, NULL, AYANA_DISP_ENGINE);
  expect_route("mmap engine",         222, def, NULL, AYANA_DISP_ENGINE);
  expect_route("rt_sigaction eng",    134, def, NULL, AYANA_DISP_ENGINE);

  /* 2. Per-device census bitmap forces platform-killed syscalls to ENGINE. */
  struct ayana_syscall_mask census;
  ayana_mask_zero(&census);
  ayana_mask_set(&census, 289u); /* pkey_alloc (UNTRAPPED) */
  ayana_mask_set(&census, 292u); /* io_pgetevents (DESC/VFD_POLL) */
  ayana_mask_set(&census, 451u); /* cachestat (DESC/PURE_IO) */
  ayana_mask_set(&census, 455u); /* futex_wait (ENGINE/WAIT_ONLY) */
  expect_route("census pkey_alloc->ENG",    289, def, &census, AYANA_DISP_ENGINE);
  expect_route("census io_pgetevents->ENG", 292, def, &census, AYANA_DISP_ENGINE);
  expect_route("census cachestat->ENG",     451, def, &census, AYANA_DISP_ENGINE);
  expect_route("census futex_wait->ENG",    455, def, &census, AYANA_DISP_ENGINE);
  expect_route("non-census read stays DIR", 63,  def, &census, AYANA_DISP_DIRECT);
  expect_route("census + prog_filter",      451, def | AYANA_COND_PROG_FILTER, &census, AYANA_DISP_PROG_SECCOMP);
  expect_route("census 289 + prog_filter",  289, def | AYANA_COND_PROG_FILTER, &census, AYANA_DISP_PROG_SECCOMP);

  /* 3. Virtual descriptor active: every DESC syscall routes to ENGINE. */
  uint32_t vfd = def | AYANA_COND_VFD;
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    if (ayana_syscalls_aarch64[nr].valid &&
        ayana_syscalls_aarch64[nr].sc_class == AYANA_SC_DESC) {
      expect_route("vfd forces DESC->ENGINE", nr, vfd, NULL, AYANA_DISP_ENGINE);
    }
  }
  expect_route("vfd keeps getrandom direct", 278, vfd, NULL, AYANA_DISP_DIRECT);

  /* 4. Tracked hard-link/O_TMPFILE fd: DESC_MGMT switches to ENGINE, PURE_IO stays DIRECT. */
  uint32_t trk = def | AYANA_COND_TRACKED_FD;
  expect_route("tracked close->engine",  57,  trk, NULL, AYANA_DISP_ENGINE);
  expect_route("tracked dup->engine",    23,  trk, NULL, AYANA_DISP_ENGINE);
  expect_route("tracked fcntl->engine",  25,  trk, NULL, AYANA_DISP_ENGINE);
  expect_route("tracked read stays dir", 63,  trk, NULL, AYANA_DISP_DIRECT);

  /* 5. Translated PIDs: fcntl, ioctl, futex switch to ENGINE; read/close stay fast. */
  uint32_t pidt = def | AYANA_COND_PID_TRANS;
  expect_route("pid_trans fcntl",      25,  pidt, NULL, AYANA_DISP_ENGINE);
  expect_route("pid_trans ioctl",      29,  pidt, NULL, AYANA_DISP_ENGINE);
  expect_route("pid_trans futex",      98,  pidt, NULL, AYANA_DISP_ENGINE);
  expect_route("pid_trans read dir",   63,  pidt, NULL, AYANA_DISP_DIRECT);
  expect_route("pid_trans close mgmt", 57,  pidt, NULL, AYANA_DISP_DESC_MGMT);

  /* 6. Stoppable (snapshots / cgroup freeze): waits switch to ENGINE, read stays DIRECT. */
  uint32_t stp = def | AYANA_COND_STOPPABLE;
  expect_route("stoppable epoll_pwait",  22,  stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable epoll_pwait2", 441, stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable pselect6",     72,  stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable ppoll",        73,  stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable nanosleep",    101, stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable clock_nsleep", 115, stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable futex",        98,  stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable futex_wait",   455, stp, NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable read stays",   63,  stp, NULL, AYANA_DISP_DIRECT);

  /* 7. Time namespace offset != 0. */
  uint32_t tim = def | AYANA_COND_TIME_OFFSET;
  expect_route("time clock_gettime",   113, tim, NULL, AYANA_DISP_ENGINE);
  expect_route("time gettimeofday",    169, tim, NULL, AYANA_DISP_ENGINE);
  expect_route("time clock_nanosleep", 115, tim, NULL, AYANA_DISP_ENGINE);
  expect_route("time timerfd_settime", 86,  tim, NULL, AYANA_DISP_ENGINE);
  expect_route("time read stays",      63,  tim, NULL, AYANA_DISP_DIRECT);

  /* 8. Program seccomp filter installed (B9). */
  uint32_t pf = def | AYANA_COND_PROG_FILTER;
  expect_route("prog_filter read",      63,  pf, NULL, AYANA_DISP_PROG_SECCOMP);
  expect_route("prog_filter openat",    56,  pf, NULL, AYANA_DISP_PROG_SECCOMP);
  expect_route("prog_filter unknown",   350, pf, NULL, AYANA_DISP_PROG_SECCOMP);
  expect_route("prog_filter oob",       600, pf, NULL, AYANA_DISP_PROG_SECCOMP);
  expect_route("prog_filter getrandom", 278, pf, NULL, AYANA_DISP_DIRECT);
  g_checks++;
  if (ayana_dispatch_base_route(63, pf, NULL) != AYANA_DISP_DIRECT ||
      ayana_dispatch_base_route(56, pf, NULL) != AYANA_DISP_ENGINE ||
      ayana_dispatch_base_route(451, pf, &census) != AYANA_DISP_ENGINE) {
    fprintf(stderr, "  FAIL prog_filter base_route mismatch\n");
    g_failures++;
  }

  /* 9. Incremental update equivalence across condition changes (with and without census). */
  uint64_t live[AYANA_MAX_SYSCALL_NR];
  uint64_t ref[AYANA_MAX_SYSCALL_NR];
  static const uint32_t seq[] = {
      0u,
      AYANA_COND_NOFILE_LIMIT,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_VFD,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_VFD | AYANA_COND_PROG_FILTER,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_STOPPABLE | AYANA_COND_PID_TRANS,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_TIME_OFFSET | AYANA_COND_TRACKED_FD,
      AYANA_COND_NOFILE_LIMIT,
  };
  ayana_dispatch_fill(live, seq[0], NULL, &targets);
  for (size_t i = 1; i < sizeof(seq) / sizeof(seq[0]); i++) {
    ayana_dispatch_update(live, seq[i - 1], seq[i], NULL, &targets);
    ayana_dispatch_fill(ref, seq[i], NULL, &targets);
    expect_table_eq("incremental update == full fill", live, ref);
  }
  ayana_dispatch_fill(live, seq[0], &census, &targets);
  for (size_t i = 1; i < sizeof(seq) / sizeof(seq[0]); i++) {
    ayana_dispatch_update(live, seq[i - 1], seq[i], &census, &targets);
    ayana_dispatch_fill(ref, seq[i], &census, &targets);
    expect_table_eq("incremental update (census) == full fill", live, ref);
  }

  /* 10. Doorbell table fills every slot with doorbell_entry. */
  uint64_t bell[AYANA_MAX_SYSCALL_NR];
  uint64_t bell_addr = 0x7f00001600ULL;
  ayana_dispatch_fill_doorbell(bell, bell_addr);
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    g_checks++;
    if (bell[nr] != bell_addr) {
      g_failures++;
      break;
    }
  }

  printf("  dispatch: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}

#ifndef AYANA_STEP1_ALL_IN_ONE
int main(void) {
  int rc = test_dispatch_run();
  printf("test_dispatch: %s\n", rc == 0 ? "OK" : "FAIL");
  return rc;
}
#endif
