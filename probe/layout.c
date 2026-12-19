/*
 * Address space probe for a fixed runtime address: prints where the kernel
 * puts the stack, the vDSO and ordinary mappings, and tries a fixed mapping
 * (without replacing anything) at each candidate address, then reserves the
 * runtime's window and uses a page in it. Built for 32-bit ARM.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/auxv.h>
#include <sys/mman.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

int main(void) {
  int local;
  void *m = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  printf("pointer size %u; stack near %p; vDSO %p; mmap near %p; program near %p\n", (unsigned)sizeof(void *),
         (void *)&local, (void *)getauxval(AT_SYSINFO_EHDR), m, (void *)&main);
  uintptr_t cand[] = {0x10000000u, 0x40000000u, 0x80000000u, 0xc0000000u, 0xe0000000u, 0xf0000000u, 0xfe000000u};
  for (unsigned i = 0; i < sizeof cand / sizeof cand[0]; i++) {
    void *r = mmap((void *)cand[i], 1 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    int ok = r == (void *)cand[i];
    printf("  1 MB fixed at %#lx: %s\n", (unsigned long)cand[i], ok ? "ok" : r == MAP_FAILED ? strerror(errno) : "placed elsewhere");
    if (r != MAP_FAILED) munmap(r, 1 << 20);
  }
  /* The runtime's whole window in a 32-bit process: reserve, then use a
   * page inside it. */
  void *w = mmap((void *)0xe0000000u, 64u << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (w != (void *)0xe0000000u) {
    printf("  64 MB window at 0xe0000000: %s\n", strerror(errno));
    return 0;
  }
  char *pg = (char *)w + (63u << 20);
  int e = mprotect(pg, 4096, PROT_READ | PROT_WRITE) ? errno : 0;
  if (!e) pg[0] = 1;
  printf("  64 MB window at 0xe0000000: reserved; page inside: %s\n", e ? strerror(e) : "ok");
  return 0;
}
