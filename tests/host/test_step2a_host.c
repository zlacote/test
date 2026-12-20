/*
 * Host unit tests for Milestone 1, Step 2a runtime core modules:
 *   1. Guarded user memory copy (real SIGSEGV -> -EFAULT recovery on x86_64)
 *   2. Nested SIGSEGV inside an SA_ONSTACK signal handler on ayana_stack_pool
 *      (regression test ensuring on_sig_stack(sp) prevents frame clobbering)
 *   3. Engine allocator (per-thread arena, reuse, cache lock + post-fork drop)
 *   4. Lock-free stack pool (256 KB slots, O(1) slot_from_sp, PROT_NONE guards)
 *   5. Virtual RLIMIT_NOFILE & reserved descriptor policy
 *   6. Virtual brk emulation (grow, shrink, zero-on-regrow, window protection)
 *   7. Freestanding ELF64 loader (synthetic ET_DYN loaded from memfd + stack)
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>

#include "ayana/abi.h"
#include "ayana/alloc.h"
#include "ayana/brk.h"
#include "ayana/elf_load.h"
#include "ayana/fd_policy.h"
#include "ayana/stacks.h"
#include "ayana/uaccess.h"
#include "ayana/util.h"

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

static long host_mprotect(void *addr, uint64_t len, int prot) {
  return mprotect(addr, (size_t)len, prot) == 0 ? 0 : -errno;
}

#if defined(__x86_64__)
static volatile long g_nested_rc = 0;
static volatile int g_nested_hits = 0;
static struct ayana_stack_pool *g_nested_sp = NULL;
static struct ayana_thread_slot *g_nested_expected_slot = NULL;
static volatile int g_nested_slot_ok = 0;

static void host_segv_handler(int sig, siginfo_t *si, void *uctx_v) {
  (void)sig; (void)si;
  ucontext_t *uc = (ucontext_t *)uctx_v;
  uint64_t pc = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
  if (ayana_uaccess_recover(&pc)) {
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)pc;
    return;
  }
  _exit(99);
}

static void host_outer_sig_handler(int sig, siginfo_t *si, void *uctx_v) {
  (void)sig; (void)si; (void)uctx_v;
  int local_anchor = 0;
  struct ayana_thread_slot *found = ayana_stacks_from_sp(g_nested_sp, (uint64_t)(uintptr_t)&local_anchor);
  g_nested_slot_ok = (found == g_nested_expected_slot);
  char tmp[16];
  /* Trigger nested SIGSEGV with SA_ONSTACK while already inside SA_ONSTACK handler. */
  g_nested_rc = ayana_uaccess_copy_from_user(tmp, NULL, sizeof(tmp));
  g_nested_hits++;
}

static void test_uaccess_and_nested_altstack(void) {
  struct sigaction sa, old_segv, old_bus, old_usr1;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = host_segv_handler;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
  sigaction(SIGSEGV, &sa, &old_segv);
  sigaction(SIGBUS, &sa, &old_bus);

  char src[32] = "hello-ayana-uaccess";
  char dst[32] = {0};
  check("uaccess valid copy_from", ayana_uaccess_copy_from_user(dst, src, sizeof(src)) == 0);
  check("uaccess valid bytes", memcmp(dst, src, sizeof(src)) == 0);
  check("uaccess NULL src -> -EFAULT", ayana_uaccess_copy_from_user(dst, NULL, 16) == -EFAULT);
  check("uaccess NULL dst -> -EFAULT", ayana_uaccess_copy_to_user(NULL, src, 16) == -EFAULT);
  check("uaccess zero len OK", ayana_uaccess_copy_from_user(NULL, NULL, 0) == 0);

  void *no_access = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check("uaccess PROT_NONE read -> -EFAULT", ayana_uaccess_copy_from_user(dst, no_access, 8) == -EFAULT);
  check("uaccess PROT_NONE write -> -EFAULT", ayana_uaccess_copy_to_user(no_access, src, 8) == -EFAULT);
  check("uaccess str valid", ayana_uaccess_copy_str_from_user(dst, src, sizeof(dst)) == (long)strlen(src));
  check("uaccess str too long", ayana_uaccess_copy_str_from_user(dst, src, 5) == -ENAMETOOLONG);
  check("uaccess str NULL -> -EFAULT", ayana_uaccess_copy_str_from_user(dst, NULL, 16) == -EFAULT);
  check("uaccess str PROT_NONE -> -EFAULT", ayana_uaccess_copy_str_from_user(dst, (const char *)no_access, 16) == -EFAULT);
  munmap(no_access, 4096);

  /* Regression test: nested SIGSEGV inside an SA_ONSTACK handler on a 128 KB
   * ayana_stack_pool slot must NOT overwrite the outer signal frame or loop. */
  size_t raw_sz = 4u << 20;
  void *raw = mmap(NULL, raw_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint64_t base = ayana_align_up((uint64_t)(uintptr_t)raw, AYANA_SLOT_STRIDE);
  struct ayana_alloc_pool apool;
  ayana_alloc_pool_init(&apool, (void *)(uintptr_t)(base + (1u << 20)), 1u << 20);
  struct ayana_stack_pool sp;
  check("nested stacks init", ayana_stacks_init(&sp, base, 1u << 20, host_mprotect, &apool) == 0);
  struct ayana_thread_slot *s0 = ayana_stacks_alloc(&sp);
  check("nested slot alloc", s0 != NULL);

  stack_t ss, old_ss;
  ss.ss_sp = (void *)(uintptr_t)s0->alt_stack_base;
  ss.ss_flags = 0;
  ss.ss_size = (size_t)s0->alt_stack_size;
  check("nested sigaltstack", sigaltstack(&ss, &old_ss) == 0);

  g_nested_sp = &sp;
  g_nested_expected_slot = s0;
  g_nested_hits = 0;
  g_nested_rc = 0;
  g_nested_slot_ok = 0;

  struct sigaction sa_usr1;
  memset(&sa_usr1, 0, sizeof(sa_usr1));
  sa_usr1.sa_sigaction = host_outer_sig_handler;
  sa_usr1.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
  sigaction(SIGUSR1, &sa_usr1, &old_usr1);

  raise(SIGUSR1);
  check("nested SIGSEGV returned -EFAULT", g_nested_rc == -EFAULT);
  check("nested outer handler ran exactly once", g_nested_hits == 1);
  check("nested slot_from_sp matched s0", g_nested_slot_ok == 1);

  sigaction(SIGUSR1, &old_usr1, NULL);
  sigaltstack(&old_ss, NULL);
  munmap(raw, raw_sz);

  sigaction(SIGSEGV, &old_segv, NULL);
  sigaction(SIGBUS, &old_bus, NULL);
}
#else
static void test_uaccess_and_nested_altstack(void) {}
#endif

static void test_alloc(void) {
  size_t pool_sz = 2u << 20;
  void *mem = mmap(NULL, pool_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check("alloc backing mmap", mem != MAP_FAILED);

  struct ayana_alloc_pool pool;
  ayana_alloc_pool_init(&pool, mem, pool_sz);

  struct ayana_arena a;
  ayana_arena_init(&a, &pool);
  void *p1 = ayana_arena_alloc(&a, 24);
  void *p2 = ayana_arena_alloc(&a, 24);
  check("arena distinct ptrs", p1 && p2 && p1 != p2);
  ayana_arena_free(&a, p1, 24);
  void *p3 = ayana_arena_alloc(&a, 24);
  check("arena bin reuse", p3 == p1);

  void *big = ayana_arena_alloc(&a, 8192);
  check("arena large alloc", big != NULL);

  struct ayana_cache_arena ca;
  ayana_cache_arena_init(&ca, &pool);
  uint32_t lock_depth = 0;
  void *c1 = ayana_cache_alloc(&ca, 100, &lock_depth, 128);
  check("cache alloc ok + depth 0", c1 != NULL && lock_depth == 0);
  ayana_cache_free(&ca, 100, &lock_depth, c1, 128);
  check("cache free depth 0", lock_depth == 0);

  ca.lock = 1u;
  ca.owner_tid = 200u;
  ayana_cache_post_fork(&ca, 100u);
  check("cache post_fork dropped + unlocked", ca.lock == 0u && ca.dropped_count == 1u);
  void *c2 = ayana_cache_alloc(&ca, 100, &lock_depth, 64);
  check("cache usable after post_fork", c2 != NULL);

  munmap(mem, pool_sz);
}

static void test_stacks(void) {
  size_t raw_sz = 4u << 20;
  void *raw = mmap(NULL, raw_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check("stacks raw mmap", raw != MAP_FAILED);
  uint64_t base = ayana_align_up((uint64_t)(uintptr_t)raw, AYANA_SLOT_STRIDE);

  struct ayana_alloc_pool apool;
  ayana_alloc_pool_init(&apool, (void *)(uintptr_t)(base + (1u << 20)), 1u << 20);

  struct ayana_stack_pool sp;
  check("stacks init ok", ayana_stacks_init(&sp, base, 1u << 20, host_mprotect, &apool) == 0);
  check("stacks capacity == 4", sp.capacity == 4u);

  struct ayana_thread_slot *s0 = ayana_stacks_alloc(&sp);
  struct ayana_thread_slot *s1 = ayana_stacks_alloc(&sp);
  check("stacks alloc s0, s1", s0 && s1 && s0 != s1);
  check("stacks 128KB alt_stack", s0->alt_stack_size == AYANA_SLOT_ALT_SIZE && AYANA_SLOT_ALT_SIZE == 0x20000ULL);
  check("slot_from_sp alt", ayana_stacks_from_sp(&sp, s0->alt_stack_base + 1024) == s0);
  check("slot_from_sp rt",  ayana_stacks_from_sp(&sp, s1->rt_stack_top - 64) == s1);
  check("slot_from_sp out", ayana_stacks_from_sp(&sp, base - 4096) == NULL);

  ayana_stacks_free(&sp, s0);
  struct ayana_thread_slot *s0_again = ayana_stacks_alloc(&sp);
  check("stacks lock-free reuse", s0_again == s0 && sp.carved == 2u);

  ayana_stacks_post_fork(&sp, s0_again);
  check("post_fork s1 reclaimed", s1->in_use == 0u && s0_again->in_use == 1u);

  munmap(raw, raw_sz);
}

static void test_fd_policy(void) {
  struct ayana_fd_policy p;
  ayana_fd_policy_init(&p, 524288u, 1024u);
  check("fd floor == max-64", p.reserved_floor == 524224u);
  check("fd virt_cur == 1024", p.virt_cur == 1024u);
  check("fd is_reserved", ayana_fd_is_reserved(&p, 524224) == 1 && ayana_fd_is_reserved(&p, 524223) == 0);

  check("setrlimit lower cur/max", ayana_fd_policy_setrlimit(&p, 16, 32, 0) == 0);
  check("setrlimit cur > max -> EINVAL", ayana_fd_policy_setrlimit(&p, 40, 32, 0) == -EINVAL);
  check("setrlimit raise max non-root -> EPERM", ayana_fd_policy_setrlimit(&p, 16, 64, 0) == -EPERM);
  check("setrlimit raise max root capped", ayana_fd_policy_setrlimit(&p, 16, 999999, 1) == 0 && p.virt_max == p.reserved_floor);

  check("check_new < cur ok", ayana_fd_check_new(&p, 15) == 0);
  check("check_new == cur -> EMFILE", ayana_fd_check_new(&p, 16) == -EMFILE);
  check("check_pair over -> EMFILE", ayana_fd_check_pair(&p, 15, 16) == -EMFILE);
  check("dup_target over -> EBADF", ayana_fd_check_dup_target(&p, 16) == -EBADF);
  check("fcntl dup over -> EINVAL", ayana_fd_check_fcntl_dup_arg(&p, 16) == -EINVAL);

  uint32_t clamped = 0;
  check("close_range clamps at floor-1",
        ayana_fd_clamp_close_range(&p, 3, ~0u, &clamped) == 1 && clamped == p.reserved_floor - 1u);
  check("close_range entirely reserved -> noop",
        ayana_fd_clamp_close_range(&p, (uint32_t)p.reserved_floor, ~0u, &clamped) == 0);
  check("close_range inverted -> EINVAL",
        ayana_fd_clamp_close_range(&p, 10, 5, &clamped) == -EINVAL);
}

static void test_brk(void) {
  void *hole = mmap(NULL, 256 * 1024, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check("brk hole", hole != MAP_FAILED);
  uint64_t base = (uint64_t)(uintptr_t)hole;
  munmap(hole, 256 * 1024);

  struct ayana_brk_state b;
  ayana_brk_init(&b, base, 4096u, base + 65536u, 65536u);
  check("brk(0) == base", ayana_brk_set(&b, 0, host_gate, __NR_mmap, __NR_munmap) == base);

  uint64_t g1 = ayana_brk_set(&b, base + 5000u, host_gate, __NR_mmap, __NR_munmap);
  check("brk grow 5000", g1 == base + 5000u && b.mapped_end == base + 8192u);
  memset((void *)(uintptr_t)base, 0x5a, 5000u);

  uint64_t s1 = ayana_brk_set(&b, base + 1000u, host_gate, __NR_mmap, __NR_munmap);
  check("brk shrink 1000", s1 == base + 1000u && b.mapped_end == base + 4096u);
  uint64_t g2 = ayana_brk_set(&b, base + 3000u, host_gate, __NR_mmap, __NR_munmap);
  check("brk regrow zeroed", g2 == base + 3000u && ((uint8_t *)(uintptr_t)base)[1500] == 0);

  uint64_t fail_w = ayana_brk_set(&b, base + 70000u, host_gate, __NR_mmap, __NR_munmap);
  check("brk rejects window overlap", fail_w == base + 3000u);

  ayana_brk_set(&b, base, host_gate, __NR_mmap, __NR_munmap);
  check("brk reset to base", b.mapped_end == base);
}

static void test_elf_load(void) {
  int fd = (int)syscall(__NR_memfd_create, "ayana-elf-test", 0);
  check("elf memfd", fd >= 0);

  uint8_t img[8192];
  memset(img, 0, sizeof(img));
  Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
  memcpy(eh->e_ident, "\x7f""ELF", 4);
  eh->e_ident[EI_CLASS] = ELFCLASS64;
  eh->e_ident[EI_DATA] = ELFDATA2LSB;
  eh->e_ident[EI_VERSION] = 1;
  eh->e_type = ET_DYN;
  eh->e_machine = EM_AARCH64;
  eh->e_version = 1;
  eh->e_entry = 0x1000;
  eh->e_phoff = sizeof(Elf64_Ehdr);
  eh->e_ehsize = sizeof(Elf64_Ehdr);
  eh->e_phentsize = sizeof(Elf64_Phdr);
  eh->e_phnum = 2;

  Elf64_Phdr *ph = (Elf64_Phdr *)(img + sizeof(Elf64_Ehdr));
  ph[0].p_type = PT_LOAD; ph[0].p_flags = PF_R; ph[0].p_offset = 0; ph[0].p_vaddr = 0;
  ph[0].p_filesz = 4096; ph[0].p_memsz = 4096; ph[0].p_align = 4096;
  ph[1].p_type = PT_LOAD; ph[1].p_flags = PF_R | PF_W; ph[1].p_offset = 4096; ph[1].p_vaddr = 4096;
  ph[1].p_filesz = 128; ph[1].p_memsz = 8192; ph[1].p_align = 4096;
  memcpy(img + 4096, "AYANA_DATA", 10);

  check("elf write", write(fd, img, sizeof(img)) == (ssize_t)sizeof(img));

  struct ayana_elf_syscalls nrs = { __NR_pread64, __NR_mmap, __NR_munmap };
  struct ayana_elf_info info;
  memset(&info, 0, sizeof(info));
  long lr = ayana_elf_load_fd(fd, 4096u, 0x7f00000000ULL, 0x40000000ULL, host_gate, &nrs, &info);
  check("elf load ok", lr == 0);
  if (lr == 0) {
    check("elf entry relocated", info.entry == info.load_bias + 0x1000);
    check("elf data mapped", memcmp((void *)(uintptr_t)(info.load_bias + 4096), "AYANA_DATA", 10) == 0);
    check("elf bss zeroed", ((uint8_t *)(uintptr_t)(info.load_bias + 4096 + 4096))[0] == 0);
    check("elf brk_base == end", info.brk_base == info.load_bias + 12288u);

    uint8_t stack_buf[4096];
    char *argv[] = {"prog", "--arg", NULL};
    char *envp[] = {"HOME=/root", "LD_PRELOAD=/bad.so", "PATH=/bin", NULL};
    uint64_t auxv[] = {AT_PAGESZ, 4096, AT_ENTRY, 0xdead, AT_NULL, 0};
    uint64_t *sp = (uint64_t *)ayana_elf_build_stack(stack_buf, sizeof(stack_buf),
                                                     2, argv, envp, auxv, &info, 0, 1, 1);
    check("elf stack 16B aligned", sp && (((uintptr_t)sp & 15u) == 0u));
    if (sp) {
      check("elf stack argc == 2", sp[0] == 2u);
      check("elf stack LD_PRELOAD stripped",
            sp[4] == (uint64_t)(uintptr_t)envp[0] &&
            sp[5] == (uint64_t)(uintptr_t)envp[2] &&
            sp[6] == 0u);
    }
    munmap((void *)(uintptr_t)info.load_bias, 12288u);
  }
  close(fd);
}

int main(void) {
  test_uaccess_and_nested_altstack();
  test_alloc();
  test_stacks();
  test_fd_policy();
  test_brk();
  test_elf_load();
  printf("  step2a_host: %d checks, %d failures\n", g_checks, g_failures);
  printf("test_step2a_host: %s\n", g_failures == 0 ? "OK" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
