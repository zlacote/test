/*
 * Virtual brk emulation (execution-model 4.2, decision B25).
 *
 * The kernel places its own brk right after the runtime executable (0x7f...),
 * far from the loaded program. The engine maintains the program's break right
 * after the program's highest PT_LOAD segment using anonymous fixed mappings.
 */
#ifndef AYANA_BRK_H
#define AYANA_BRK_H

#include <stdint.h>

typedef long (*ayana_gate_fn)(long nr, long a0, long a1, long a2,
                              long a3, long a4, long a5);

struct ayana_brk_state {
  uint64_t base;       /* initial program break (page-aligned) */
  uint64_t cur;        /* current program break */
  uint64_t mapped_end; /* page-aligned end of mapped brk region */
  uint64_t page_size;
  uint64_t win_base;   /* runtime window base to protect */
  uint64_t win_size;   /* runtime window size */
  uint32_t lock;       /* spinlock guarding concurrent brk calls */
};

void ayana_brk_init(struct ayana_brk_state *b,
                    uint64_t initial_brk,
                    uint64_t page_size,
                    uint64_t win_base,
                    uint64_t win_size);

/* Perform brk(addr) via `gate` (using mmap/munmap syscalls).
 * Returns new break on success or unchanged cur on failure (Linux semantics). */
uint64_t ayana_brk_set(struct ayana_brk_state *b,
                       uint64_t addr,
                       ayana_gate_fn gate,
                       long nr_mmap,
                       long nr_munmap);

#endif /* AYANA_BRK_H */
