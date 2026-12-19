/*
 * Conformance & live seccomp harness for Milestone 1, Step 1.
 *
 * On aarch64 Linux (including the reference Android device via the test app),
 * installs the real BPF filter built by ayana_filter_build(), wires a real
 * SIGSYS handler and syscall gate to a minimal ayana_engine_syscall()
 * implementing core/include/ayana/engine.h, and compares behaviour against
 * unfiltered Linux.
 *
 * When compiled with -DAYANA_STEP1_ALL_IN_ONE, also runs test_bpf_sim_run()
 * and test_dispatch_run() so one binary validates all of Step 1 on-device.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>

#include "ayana/abi.h"
#include "ayana/dispatch.h"
#include "ayana/engine.h"
#include "ayana/filter.h"

#ifdef AYANA_STEP1_ALL_IN_ONE
int test_bpf_sim_run(void);
int test_dispatch_run(void);
#endif

#if defined(__aarch64__)

#include <sys/ucontext.h>

extern char ayana_test_gate_start[];
extern char ayana_test_gate_end[];
long ayana_test_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
long ayana_test_rawsvc(long nr, long a0, long a1, long a2, long a3, long a4, long a5);

__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl ayana_test_gate_start\n"
    ".globl ayana_test_gate_end\n"
    ".globl ayana_test_gate\n"
    "ayana_test_gate_start:\n"
    "ayana_test_gate:\n"
    "  mov x8, x0\n"
    "  mov x0, x1\n"
    "  mov x1, x2\n"
    "  mov x2, x3\n"
    "  mov x3, x4\n"
    "  mov x4, x5\n"
    "  mov x5, x6\n"
    "  svc #0\n"
    "  ret\n"
    "ayana_test_gate_end:\n"
    ".balign 16\n"
    ".globl ayana_test_rawsvc\n"
    "ayana_test_rawsvc:\n"
    "  mov x8, x0\n"
    "  mov x0, x1\n"
    "  mov x1, x2\n"
    "  mov x2, x3\n"
    "  mov x3, x4\n"
    "  mov x4, x5\n"
    "  mov x5, x6\n"
    "  svc #0\n"
    "  ret\n"
);

static long test_copy_from_user(void *dst, const void *src, uint64_t len) {
  if (!dst || (!src && len > 0)) return -EFAULT;
  memcpy(dst, src, (size_t)len);
  return 0;
}
static long test_copy_to_user(void *dst, const void *src, uint64_t len) {
  if (!dst || (!src && len > 0)) return -EFAULT;
  memcpy(dst, src, (size_t)len);
  return 0;
}
static long test_copy_str(char *dst, const char *src, uint64_t max_len) {
  if (!dst || !src || max_len == 0) return -EFAULT;
  size_t n = strnlen(src, (size_t)max_len);
  if (n >= max_len) return -ENAMETOOLONG;
  memcpy(dst, src, n + 1);
  return (long)n;
}

static const struct ayana_runtime_ops g_ops = {
    .gate = ayana_test_gate,
    .copy_from_user = test_copy_from_user,
    .copy_to_user = test_copy_to_user,
    .copy_str_from_user = test_copy_str,
};

struct trap_stats {
  uint32_t total;
  uint32_t tag_engine;
  uint32_t tag_desc;
  uint32_t tag_platform;
  uint32_t tag_untagged;
  uint32_t engine_calls;
  uint32_t direct_dispatches;
  long     last_nr;
  uint32_t last_tag;
};

static struct trap_stats g_stats;
static struct ayana_header_page g_hdr;
static uint64_t g_dispatch[AYANA_MAX_SYSCALL_NR];
static struct ayana_thread g_thread;

long ayana_engine_syscall(struct ayana_thread *t, long nr, long args[6], unsigned long site) {
  (void)site;
  g_stats.engine_calls++;
  if (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR) {
    const struct ayana_syscall_desc *d = &ayana_syscalls_aarch64[nr];
    if (d->valid && (d->flags & (AYANA_SCF_ENOSYS | AYANA_SCF_PLATFORM_EMU))) {
      if (d->flags & AYANA_SCF_ENOSYS) return -ENOSYS;
      if (nr == 99 /* set_robust_list */) return -ENOSYS;
    }
  }
  return t->ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
}

void ayana_engine_init(struct ayana_thread *t, int token_fd) {
  (void)token_fd;
  t->ops = &g_ops;
  t->header = &g_hdr;
  t->dispatch_table = g_dispatch;
  t->cond_flags = AYANA_COND_NOFILE_LIMIT;
}

void ayana_engine_signal(struct ayana_thread *t, int sig, siginfo_t *si, void *uctx) {
  (void)t; (void)sig; (void)si; (void)uctx;
}

long ayana_engine_restore(struct ayana_thread *t, int reader_fd) {
  (void)t; (void)reader_fd;
  return -ENOSYS;
}

static void sigsys_handler(int sig, siginfo_t *si, void *uctx_v) {
  (void)sig;
  ucontext_t *uc = (ucontext_t *)uctx_v;
  long nr = (long)si->si_syscall;
  uint32_t tag = (uint32_t)si->si_errno;
  long args[6];
  for (int i = 0; i < 6; i++) args[i] = (long)uc->uc_mcontext.regs[i];
  unsigned long site = (unsigned long)uc->uc_mcontext.pc - 4UL;

  g_stats.total++;
  g_stats.last_nr = nr;
  g_stats.last_tag = tag;

  if (!ayana_is_runtime_tag(tag)) {
    g_stats.tag_untagged++;
    uc->uc_mcontext.regs[0] = (uint64_t)(long)(-EPERM);
    return;
  }

  if (tag == AYANA_TAG_ENGINE) g_stats.tag_engine++;
  else if (tag == AYANA_TAG_DESC) g_stats.tag_desc++;
  else if (tag == AYANA_TAG_PLATFORM) g_stats.tag_platform++;

  uint64_t target = (nr >= 0 && nr < (long)AYANA_MAX_SYSCALL_NR)
                        ? g_dispatch[nr]
                        : g_hdr.gate_entry;
  long ret;
  if (target == g_hdr.gate_entry) {
    g_stats.direct_dispatches++;
    ret = g_thread.ops->gate(nr, args[0], args[1], args[2], args[3], args[4], args[5]);
  } else {
    ret = ayana_engine_syscall(&g_thread, nr, args, site);
  }
  uc->uc_mcontext.regs[0] = (uint64_t)ret;
}

static int install_runtime_filter(const uint16_t *extras, uint32_t extra_count) {
  static struct ayana_sock_filter fbuf[512];
  struct ayana_filter_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.gate64_lo = (uint64_t)(uintptr_t)ayana_test_gate_start;
  cfg.gate64_hi = (uint64_t)(uintptr_t)ayana_test_gate_end;
  cfg.extra_blocked64 = extras;
  cfg.extra_blocked64_count = extra_count;

  int n = ayana_filter_build(&cfg, fbuf, 512);
  if (n <= 0) return n;

  memset(&g_stats, 0, sizeof(g_stats));
  memset(&g_hdr, 0, sizeof(g_hdr));
  g_hdr.magic = AYANA_HEADER_MAGIC;
  g_hdr.version = AYANA_HEADER_VERSION;
  g_hdr.gate_entry = 1u;
  g_hdr.desc_limit_entry = 2u;
  g_hdr.desc_mgmt_entry = 3u;
  g_hdr.sock_fast_entry = 4u;
  g_hdr.engine_entry = 5u;
  g_hdr.prog_seccomp_entry = 6u;

  struct ayana_dispatch_targets dt = {
      .direct       = g_hdr.gate_entry,
      .desc_limit   = g_hdr.desc_limit_entry,
      .desc_mgmt    = g_hdr.desc_mgmt_entry,
      .sock_fast    = g_hdr.sock_fast_entry,
      .engine       = g_hdr.engine_entry,
      .prog_seccomp = g_hdr.prog_seccomp_entry,
  };
  ayana_engine_init(&g_thread, -1);
  ayana_dispatch_fill(g_dispatch, g_thread.cond_flags, &dt);

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = sigsys_handler;
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  if (sigaction(SIGSYS, &sa, NULL) != 0) return -errno;

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -errno;
  struct sock_fprog prog = {
      .len = (unsigned short)n,
      .filter = (struct sock_filter *)(void *)fbuf,
  };
  if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) return -errno;
  return 0;
}

static int run_child_case(const char *name, int (*fn)(void)) {
  fflush(stdout);
  pid_t p = fork();
  if (p < 0) {
    printf("  FAIL %-24s fork errno=%d\n", name, errno);
    return 1;
  }
  if (p == 0) {
    alarm(5);
    _exit(fn() & 0xff);
  }
  int st = 0;
  waitpid(p, &st, 0);
  if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
    printf("  OK   %s\n", name);
    return 0;
  }
  if (WIFEXITED(st)) {
    printf("  FAIL %-24s rc=%d\n", name, WEXITSTATUS(st));
  } else {
    printf("  FAIL %-24s signal=%d\n", name, WTERMSIG(st));
  }
  return 1;
}

static int case_untrapped(void) {
  uint64_t rnd_base = 0, rnd_filt = 0;
  long r0 = ayana_test_rawsvc(278, (long)&rnd_base, sizeof(rnd_base), 0, 0, 0, 0);
  if (r0 != (long)sizeof(rnd_base)) return 10;

  if (install_runtime_filter(NULL, 0) != 0) return 11;
  uint32_t before = g_stats.total;

  if (ayana_test_rawsvc(124, 0, 0, 0, 0, 0, 0) != 0) return 12;
  if (ayana_test_rawsvc(278, (long)&rnd_filt, sizeof(rnd_filt), 0, 0, 0, 0) != (long)sizeof(rnd_filt)) return 13;
  long mp = ayana_test_rawsvc(222, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mp < 0 && mp > -4096) return 14;
  uint32_t fword = 0;
  if (ayana_test_rawsvc(98, (long)&fword, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0) != 0) return 15;

  if (g_stats.total != before) return 16;
  if (ayana_test_rawsvc(215, mp, 4096, 0, 0, 0, 0) != 0) return 17;
  if (g_stats.tag_engine != 1u) return 18;
  return 0;
}

static int case_engine_conformance(void) {
  long pid_ref = ayana_test_rawsvc(172, 0, 0, 0, 0, 0, 0);
  long uid_ref = ayana_test_rawsvc(174, 0, 0, 0, 0, 0, 0);
  struct utsname u_ref, u_filt;
  memset(&u_ref, 0, sizeof(u_ref));
  memset(&u_filt, 0, sizeof(u_filt));
  if (ayana_test_rawsvc(160, (long)&u_ref, 0, 0, 0, 0, 0) != 0) return 20;

  if (install_runtime_filter(NULL, 0) != 0) return 21;

  long pid_f = ayana_test_rawsvc(172, 0, 0, 0, 0, 0, 0);
  long uid_f = ayana_test_rawsvc(174, 0, 0, 0, 0, 0, 0);
  if (ayana_test_rawsvc(160, (long)&u_filt, 0, 0, 0, 0, 0) != 0) return 22;

  if (pid_f != pid_ref) return 23;
  if (uid_f != uid_ref) return 24;
  if (memcmp(&u_ref, &u_filt, sizeof(u_ref)) != 0) return 25;

  long mp = ayana_test_rawsvc(222, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (mp < 0 && mp > -4096) return 26;
  ayana_test_rawsvc(215, mp, 4096, 0, 0, 0, 0);

  if (g_stats.tag_engine < 5u || g_stats.engine_calls < 5u) return 27;
  return 0;
}

static int case_desc_and_dispatch(void) {
  if (install_runtime_filter(NULL, 0) != 0) return 30;

  int pfd[2] = {-1, -1};
  if (ayana_test_rawsvc(59, (long)pfd, 0, 0, 0, 0, 0) != 0) return 31;
  const char msg[] = "ayana-step1";
  char buf[32];
  memset(buf, 0, sizeof(buf));
  if (ayana_test_rawsvc(64, pfd[1], (long)msg, (long)(sizeof(msg) - 1), 0, 0, 0) != (long)(sizeof(msg) - 1)) return 32;
  if (ayana_test_rawsvc(63, pfd[0], (long)buf, (long)(sizeof(msg) - 1), 0, 0, 0) != (long)(sizeof(msg) - 1)) return 33;
  if (memcmp(buf, msg, sizeof(msg) - 1) != 0) return 34;

  ayana_test_rawsvc(57, pfd[0], 0, 0, 0, 0, 0);
  ayana_test_rawsvc(57, pfd[1], 0, 0, 0, 0, 0);

  if (g_stats.tag_desc < 5u) return 35;
  if (g_stats.direct_dispatches < 2u) return 36;
  return 0;
}

static int case_platform_override(void) {
  if (install_runtime_filter(NULL, 0) != 0) return 40;

  if (ayana_test_rawsvc(435, 0, 0, 0, 0, 0, 0) != -ENOSYS) return 41;
  if (g_stats.last_tag != AYANA_TAG_ENGINE) return 42;
  if (ayana_test_rawsvc(293, 0, 0, 0, 0, 0, 0) != -ENOSYS) return 43;
  if (g_stats.last_tag != AYANA_TAG_ENGINE) return 44;
  if (ayana_test_rawsvc(99, 0, 0, 0, 0, 0, 0) != -ENOSYS) return 45;
  if (g_stats.last_tag != AYANA_TAG_ENGINE) return 46;
  return 0;
}

static int case_census_and_untagged(void) {
  uint16_t extra[1] = {278u};
  if (install_runtime_filter(extra, 1u) != 0) return 50;

  uint64_t val = 0;
  if (ayana_test_rawsvc(278, (long)&val, sizeof(val), 0, 0, 0, 0) != (long)sizeof(val)) return 51;
  if (g_stats.tag_platform != 1u || g_stats.last_tag != AYANA_TAG_PLATFORM) return 52;

  struct sock_filter pf[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 124, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog pprog = { .len = 4, .filter = pf };
  if (ayana_test_gate(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&pprog, 0, 0, 0) != 0) return 53;

  long r = ayana_test_rawsvc(124, 0, 0, 0, 0, 0, 0);
  if (r != -EPERM) return 54;
  if (g_stats.tag_untagged != 1u || g_stats.last_tag != 0u) return 55;
  return 0;
}

static int run_live_conformance(void) {
  int fail = 0;
  printf("live aarch64 seccomp + engine boundary conformance:\n");
  fail |= run_child_case("untrapped_syscalls",     case_untrapped);
  fail |= run_child_case("engine_conformance",     case_engine_conformance);
  fail |= run_child_case("desc_and_dispatch",      case_desc_and_dispatch);
  fail |= run_child_case("platform_tag_override",  case_platform_override);
  fail |= run_child_case("census_and_untagged",    case_census_and_untagged);
  return fail;
}

#else

static int run_live_conformance(void) {
  printf("live aarch64 seccomp conformance: SKIP (host is not aarch64; run on arm64 CI or device)\n");
  return 0;
}

#endif /* __aarch64__ */

int main(void) {
  int fail = 0;
#ifdef AYANA_STEP1_ALL_IN_ONE
  printf("milestone 1 step 1 verification:\n");
  fail |= test_bpf_sim_run();
  fail |= test_dispatch_run();
#endif
  fail |= run_live_conformance();
  printf("step1 result: %s\n", fail == 0 ? "OK" : "FAIL");
  return fail;
}
