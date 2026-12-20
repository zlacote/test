/*
 * Lock-free runtime stack and alternate signal stack pool (4.3, 4.5, B6, B26).
 */
#ifndef AYANA_STACKS_H
#define AYANA_STACKS_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/alloc.h"
#include "ayana/engine.h"
#include "ayana/signals.h"

#define AYANA_SLOT_SHIFT       18u
#define AYANA_SLOT_STRIDE      (1ULL << AYANA_SLOT_SHIFT)
#define AYANA_SLOT_GUARD_SIZE  0x04000ULL
#define AYANA_SLOT_ALT_OFF     0x04000ULL
#define AYANA_SLOT_ALT_SIZE    0x20000ULL
#define AYANA_SLOT_GUARD2_OFF  0x24000ULL
#define AYANA_SLOT_META_OFF    0x28000ULL

#define AYANA_SLOT_MAGIC       0x534c4f54u
#define AYANA_SLOT_NONE        0xffffffffu

typedef long (*ayana_mprotect_fn)(void *addr, uint64_t len, int prot);

struct ayana_thread_slot {
  uint32_t magic;
  uint32_t index;
  uint32_t next_free;
  uint32_t in_use;
  uint64_t slot_base;
  uint64_t alt_stack_base;
  uint64_t alt_stack_size;
  uint64_t rt_stack_top;
  struct ayana_thread_sig_state sig;
  struct ayana_thread thread;
  struct ayana_arena arena;
  uint64_t saved_ret_pc;
  uint64_t saved_ret_sp;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(struct ayana_thread_slot, alt_stack_base) == 0x18, "slot alt_stack_base offset");
_Static_assert(offsetof(struct ayana_thread_slot, alt_stack_size) == 0x20, "slot alt_stack_size offset");
_Static_assert(offsetof(struct ayana_thread_slot, sig) == 0x30, "slot sig offset");
_Static_assert(offsetof(struct ayana_thread_sig_state, virt_mask) == 0x00, "sig virt_mask offset");
_Static_assert(sizeof(struct ayana_thread_slot) <= 0x4000u, "slot fits in 16 KB metadata page");
#endif

struct ayana_stack_pool {
  uint64_t base;
  uint64_t size;
  uint32_t capacity;
  uint32_t carved;
  uint64_t free_head;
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
