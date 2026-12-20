/*
 * Lock-free runtime stack and alternate signal stack pool (4.3, 4.5, B6, B26).
 *
 * Each thread slot occupies one 256 KB-aligned slice of the stack pool:
 *   [+0x00000, +0x04000)  16 KB lower guard page (PROT_NONE)
 *   [+0x04000, +0x24000)  128 KB thread runtime & alternate signal stack
 *   [+0x24000, +0x28000)  16 KB upper guard page (PROT_NONE)
 *   [+0x28000, +0x2c000)  16 KB thread slot metadata (struct ayana_thread_slot)
 *   [+0x2c000, +0x40000)  reserved padding to 256 KB power-of-two boundary
 *
 * Keeping the trap handler on this registered 128 KB sigaltstack ensures
 * Linux's on_sig_stack(sp) stays true throughout SIGSYS handling, so nested
 * signals (SIGSEGV/SIGBUS inside guarded copies, or async signals) push
 * their frames below current sp instead of resetting sp to the top and
 * clobbering the active SIGSYS rt_sigframe.
 *
 * Given any sp inside a slot, slot_base = sp & ~(AYANA_SLOT_STRIDE - 1),
 * giving O(1) thread identification with zero syscalls and zero locks.
 */
#ifndef AYANA_STACKS_H
#define AYANA_STACKS_H

#include <stdint.h>
#include "ayana/alloc.h"
#include "ayana/engine.h"

#define AYANA_SLOT_SHIFT       18u
#define AYANA_SLOT_STRIDE      (1ULL << AYANA_SLOT_SHIFT)  /* 256 KB */
#define AYANA_SLOT_GUARD_SIZE  0x04000ULL                  /* 16 KB (4K & 16K safe) */
#define AYANA_SLOT_ALT_OFF     0x04000ULL
#define AYANA_SLOT_ALT_SIZE    0x20000ULL                  /* 128 KB */
#define AYANA_SLOT_GUARD2_OFF  0x24000ULL
#define AYANA_SLOT_META_OFF    0x28000ULL

#define AYANA_SLOT_MAGIC       0x534c4f54u                 /* "SLOT" */
#define AYANA_SLOT_NONE        0xffffffffu

typedef long (*ayana_mprotect_fn)(void *addr, uint64_t len, int prot);

struct ayana_thread_slot {
  uint32_t magic;
  uint32_t index;
  uint32_t next_free;       /* freelist link when unused */
  uint32_t in_use;          /* 1 = allocated, 0 = free */
  uint64_t slot_base;
  uint64_t alt_stack_base;
  uint64_t alt_stack_size;
  uint64_t rt_stack_top;    /* highest usable aligned sp of the 128 KB stack */
  struct ayana_thread thread;
  struct ayana_arena arena;
  uint64_t saved_ret_pc;
  uint64_t saved_ret_sp;
};

struct ayana_stack_pool {
  uint64_t base;
  uint64_t size;
  uint32_t capacity;
  uint32_t carved;          /* atomic high-water mark of lazily carved slots */
  uint64_t free_head;       /* ABA-tagged: (gen << 32) | index */
  ayana_mprotect_fn mprotect_cb;
  struct ayana_alloc_pool *alloc_pool;
};

int ayana_stacks_init(struct ayana_stack_pool *sp,
                      uint64_t base, uint64_t size,
                      ayana_mprotect_fn mprotect_cb,
                      struct ayana_alloc_pool *alloc_pool);

struct ayana_thread_slot *ayana_stacks_alloc(struct ayana_stack_pool *sp);

void ayana_stacks_free(struct ayana_stack_pool *sp, struct ayana_thread_slot *slot);

struct ayana_thread_slot *ayana_stacks_from_sp(const struct ayana_stack_pool *sp,
                                               uint64_t ptr);

void ayana_stacks_post_fork(struct ayana_stack_pool *sp,
                            struct ayana_thread_slot *keep_slot);

#endif /* AYANA_STACKS_H */
