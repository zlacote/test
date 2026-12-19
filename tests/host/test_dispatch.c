/*
 * Host & on-device test for Ayana's per-process dispatch table routing,
 * including per-device census bitmap override (principle 7).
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

  uint32_t def = AYANA_COND_NOFILE_LIMIT;
  expect_route("read default",        63,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("write default",       64,  def, NULL, AYANA_DISP_DIRECT);
  expect_route("cachestat default",   451, def, NULL, AYANA_DISP_DIRECT);
  expect_route("io_pgetevents def",   292, def, NULL, AYANA_DISP_DIRECT);
  expect_route("pkey_alloc def",      289, def, NULL, AYANA_DISP_DIRECT);
  expect_route("eventfd2 limit",      19,  def, NULL, AYANA_DISP_DESC_LIMIT);
  expect_route("close mgmt",          57,  def, NULL, AYANA_DISP_DESC_MGMT);
  expect_route("sendto sock_fast",    206, def, NULL, AYANA_DISP_SOCK_FAST);
  expect_route("openat engine",       56,  def, NULL, AYANA_DISP_ENGINE);
  expect_route("brk engine",          214, def, NULL, AYANA_DISP_ENGINE);

  /* Per-device census bitmap forces platform-killed syscalls to ENGINE even
   * when they are DESC/PURE_IO or UNTRAPPED in the static Linux table. */
  struct ayana_syscall_mask census;
  ayana_mask_zero(&census);
  ayana_mask_set(&census, 289u); /* pkey_alloc (UNTRAPPED) */
  ayana_mask_set(&census, 292u); /* io_pgetevents (DESC/VFD_POLL) */
  ayana_mask_set(&census, 451u); /* cachestat (DESC/PURE_IO) */
  ayana_mask_set(&census, 455u); /* futex_wait (ENGINE/WAIT_ONLY) */
  expect_route("census pkey_alloc->ENG",   289, def, &census, AYANA_DISP_ENGINE);
  expect_route("census io_pgetevents->ENG",292, def, &census, AYANA_DISP_ENGINE);
  expect_route("census cachestat->ENG",    451, def, &census, AYANA_DISP_ENGINE);
  expect_route("census futex_wait->ENG",   455, def, &census, AYANA_DISP_ENGINE);
  expect_route("non-census read stays DIR",63,  def, &census, AYANA_DISP_DIRECT);
  expect_route("census + prog_filter",     451, def | AYANA_COND_PROG_FILTER, &census, AYANA_DISP_PROG_SECCOMP);
  expect_route("census 289 + prog_filter", 289, def | AYANA_COND_PROG_FILTER, &census, AYANA_DISP_PROG_SECCOMP);

  /* VFD / TRACKED_FD / PID_TRANS / STOPPABLE / TIME_OFFSET / PROG_FILTER. */
  uint32_t vfd = def | AYANA_COND_VFD;
  for (uint32_t nr = 0; nr < AYANA_MAX_SYSCALL_NR; nr++) {
    if (ayana_syscalls_aarch64[nr].valid && ayana_syscalls_aarch64[nr].sc_class == AYANA_SC_DESC) {
      expect_route("vfd DESC->ENGINE", nr, vfd, NULL, AYANA_DISP_ENGINE);
    }
  }
  expect_route("tracked close->ENG",   57,  def | AYANA_COND_TRACKED_FD, NULL, AYANA_DISP_ENGINE);
  expect_route("pid_trans ioctl->ENG", 29,  def | AYANA_COND_PID_TRANS,  NULL, AYANA_DISP_ENGINE);
  expect_route("stoppable ppoll->ENG", 73,  def | AYANA_COND_STOPPABLE,  NULL, AYANA_DISP_ENGINE);
  expect_route("time clock_gt->ENG",   113, def | AYANA_COND_TIME_OFFSET,NULL, AYANA_DISP_ENGINE);

  /* Incremental update equivalence with census bitmap active. */
  uint64_t live[AYANA_MAX_SYSCALL_NR], ref[AYANA_MAX_SYSCALL_NR];
  static const uint32_t seq[] = {
      0u,
      AYANA_COND_NOFILE_LIMIT,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_VFD,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_VFD | AYANA_COND_PROG_FILTER,
      AYANA_COND_NOFILE_LIMIT | AYANA_COND_STOPPABLE | AYANA_COND_PID_TRANS,
      AYANA_COND_NOFILE_LIMIT,
  };
  ayana_dispatch_fill(live, seq[0], &census, &targets);
  for (size_t i = 1; i < sizeof(seq) / sizeof(seq[0]); i++) {
    ayana_dispatch_update(live, seq[i - 1], seq[i], &census, &targets);
    ayana_dispatch_fill(ref, seq[i], &census, &targets);
    g_checks++;
    if (memcmp(live, ref, sizeof(live)) != 0) g_failures++;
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
