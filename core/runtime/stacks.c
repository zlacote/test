/*
 * Lock-free runtime stack and alternate signal stack pool (4.3, 4.5, B6, B26).
 */
#include "ayana/stacks.h"
#include "ayana/util.h"

#define E_INVAL 22

static inline struct ayana_thread_slot *slot_at_index(const struct ayana_stack_pool *sp,
                                                      uint32_t idx) {
  uint64_t slot_base = sp->base + ((uint64_t)idx << AYANA_SLOT_SHIFT);
  return (struct ayana_thread_slot *)(uintptr_t)(slot_base + AYANA_SLOT_META_OFF);
}

int ayana_stacks_init(struct ayana_stack_pool *sp,
                      uint64_t base, uint64_t size,
                      ayana_mprotect_fn mprotect_cb,
                      struct ayana_alloc_pool *alloc_pool) {
  if (!sp || (base & (AYANA_SLOT_STRIDE - 1ULL)) != 0u || size < AYANA_SLOT_STRIDE) {
    return -E_INVAL;
  }
  sp->base = base;
  sp->size = size;
  sp->capacity = (uint32_t)(size >> AYANA_SLOT_SHIFT);
  __atomic_store_n(&sp->carved, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&sp->free_head, (uint64_t)AYANA_SLOT_NONE, __ATOMIC_RELEASE);
  sp->mprotect_cb = mprotect_cb;
  sp->alloc_pool = alloc_pool;
  return 0;
}

struct ayana_thread_slot *ayana_stacks_alloc(struct ayana_stack_pool *sp) {
  if (!sp) return NULL;

  /* 1. Try lock-free freelist pop (ABA-safe tagged head). */
  uint64_t head = __atomic_load_n(&sp->free_head, __ATOMIC_ACQUIRE);
  while ((uint32_t)head != AYANA_SLOT_NONE) {
    uint32_t idx = (uint32_t)head;
    uint64_t gen = head >> 32;
    struct ayana_thread_slot *slot = slot_at_index(sp, idx);
    uint32_t next = __atomic_load_n(&slot->next_free, __ATOMIC_RELAXED);
    uint64_t desired = ((gen + 1ULL) << 32) | (uint64_t)next;
    if (__atomic_compare_exchange_n(&sp->free_head, &head, desired, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      __atomic_store_n(&slot->in_use, 1u, __ATOMIC_RELEASE);
      ayana_arena_reset(&slot->arena);
      slot->thread.lock_depth = 0u;
      return slot;
    }
  }

  /* 2. Lazily carve a fresh slot and establish its 3 guard pages (PROT_NONE). */
  uint32_t idx = __atomic_load_n(&sp->carved, __ATOMIC_RELAXED);
  for (;;) {
    if (idx >= sp->capacity) return NULL;
    if (__atomic_compare_exchange_n(&sp->carved, &idx, idx + 1u, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      break;
    }
  }

  uint64_t sbase = sp->base + ((uint64_t)idx << AYANA_SLOT_SHIFT);
  if (sp->mprotect_cb) {
    /* PROT_NONE == 0 on Linux. */
    if (sp->mprotect_cb((void *)(uintptr_t)sbase, AYANA_SLOT_GUARD_SIZE, 0) != 0 ||
        sp->mprotect_cb((void *)(uintptr_t)(sbase + AYANA_SLOT_GUARD2_OFF), AYANA_SLOT_GUARD_SIZE, 0) != 0 ||
        sp->mprotect_cb((void *)(uintptr_t)(sbase + AYANA_SLOT_GUARD3_OFF), AYANA_SLOT_GUARD_SIZE, 0) != 0) {
      return NULL;
    }
  }

  struct ayana_thread_slot *slot = slot_at_index(sp, idx);
  ayana_memset(slot, 0, sizeof(*slot));
  slot->magic = AYANA_SLOT_MAGIC;
  slot->index = idx;
  slot->next_free = AYANA_SLOT_NONE;
  slot->slot_base = sbase;
  slot->alt_stack_base = sbase + AYANA_SLOT_ALT_OFF;
  slot->alt_stack_size = AYANA_SLOT_ALT_SIZE;
  slot->rt_stack_top = (sbase + AYANA_SLOT_RT_OFF + AYANA_SLOT_RT_SIZE) & ~15ULL;
  ayana_arena_init(&slot->arena, sp->alloc_pool);
  __atomic_store_n(&slot->in_use, 1u, __ATOMIC_RELEASE);
  return slot;
}

void ayana_stacks_free(struct ayana_stack_pool *sp, struct ayana_thread_slot *slot) {
  if (!sp || !slot || slot->magic != AYANA_SLOT_MAGIC) return;
  __atomic_store_n(&slot->in_use, 0u, __ATOMIC_RELEASE);

  uint64_t head = __atomic_load_n(&sp->free_head, __ATOMIC_ACQUIRE);
  for (;;) {
    uint32_t old_idx = (uint32_t)head;
    uint64_t gen = head >> 32;
    __atomic_store_n(&slot->next_free, old_idx, __ATOMIC_RELAXED);
    uint64_t desired = ((gen + 1ULL) << 32) | (uint64_t)slot->index;
    if (__atomic_compare_exchange_n(&sp->free_head, &head, desired, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      return;
    }
  }
}

struct ayana_thread_slot *ayana_stacks_from_sp(const struct ayana_stack_pool *sp,
                                               uint64_t ptr) {
  if (!sp || ptr < sp->base || ptr >= sp->base + sp->size) return NULL;
  uint32_t idx = (uint32_t)((ptr - sp->base) >> AYANA_SLOT_SHIFT);
  uint32_t carved = __atomic_load_n(&sp->carved, __ATOMIC_ACQUIRE);
  if (idx >= carved) return NULL;
  struct ayana_thread_slot *slot = slot_at_index(sp, idx);
  return (slot->magic == AYANA_SLOT_MAGIC) ? slot : NULL;
}

void ayana_stacks_post_fork(struct ayana_stack_pool *sp,
                            struct ayana_thread_slot *keep_slot) {
  if (!sp) return;
  uint32_t carved = __atomic_load_n(&sp->carved, __ATOMIC_RELAXED);
  uint32_t head_idx = AYANA_SLOT_NONE;
  for (uint32_t i = 0; i < carved; i++) {
    struct ayana_thread_slot *s = slot_at_index(sp, i);
    if (s == keep_slot) continue;
    s->in_use = 0u;
    ayana_arena_reset(&s->arena);
    s->next_free = head_idx;
    head_idx = i;
  }
  __atomic_store_n(&sp->free_head, (uint64_t)head_idx, __ATOMIC_RELEASE);
}
