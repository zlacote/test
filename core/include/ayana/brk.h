/*
 * Virtual brk emulation (execution-model 4.2, decision B25).
 */
#ifndef AYANA_BRK_H
#define AYANA_BRK_H

#include <stdint.h>

typedef long (*ayana_gate_fn)(long nr, long a0, long a1, long a2,
                              long a3, long a4, long a5);

struct ayana_brk_state {
  uint64_t base;
  uint64_t cur;
  uint64_t mapped_end;
  uint64_t page_size;
  uint64_t win_base;
  uint64_t win_size;
  uint32_t lock;
};

void ayana_brk_init(struct ayana_brk_state *b,
                    uint64_t initial_brk,
                    uint64_t page_size,
                    uint64_t win_base,
                    uint64_t win_size);

uint64_t ayana_brk_set(struct ayana_brk_state *b,
                       uint64_t addr,
                       ayana_gate_fn gate,
                       long nr_mmap,
                       long nr_munmap);

#endif /* AYANA_BRK_H */
