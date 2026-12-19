/*
 * Freestanding engine allocator (execution-model section 5, decision G15).
 *
 * Carves fixed slabs from the runtime window's arena region:
 *   - Per-thread arenas (lock-free, fast bump + reset/free-list) for per-call
 *     and per-thread engine work.
 *   - One process-wide cache arena behind an atomic spinlock that records its
 *     owner tid, dropped cleanly after fork if a vanished thread held it.
 *
 * Tracks lock_depth on the current thread so blocking syscalls can assert
 * that no runtime lock is held across them (section 5).
 */
#ifndef AYANA_ALLOC_H
#define AYANA_ALLOC_H

#include <stddef.h>
#include <stdint.h>

#define AYANA_ALLOC_SLAB_SIZE   65536u  /* 64 KB slab */
#define AYANA_ALLOC_CLASSES     8u      /* 32, 64, 128, 256, 512, 1024, 2048, 4096 */
#define AYANA_ALLOC_MIN_SHIFT   5u      /* 32 B minimum block */
#define AYANA_ALLOC_MAX_CLASS   4096u

struct ayana_alloc_free_node {
  struct ayana_alloc_free_node *next;
};

struct ayana_alloc_pool {
  uint8_t *base;
  uint64_t size;
  uint64_t bump; /* atomic byte offset into [base, base + size) */
};

struct ayana_arena {
  struct ayana_alloc_pool *pool;
  uint8_t *cur_slab;
  uint32_t cur_off;
  uint32_t cur_cap;
  struct ayana_alloc_free_node *bins[AYANA_ALLOC_CLASSES];
  uint64_t bytes_live;
};

struct ayana_cache_arena {
  uint32_t lock;      /* 0 = unlocked, 1 = locked */
  uint32_t owner_tid; /* tid of lock holder (0 if unlocked) */
  uint32_t dropped_count;
  struct ayana_arena arena;
};

/* Initialise backing pool over a contiguous window region (64 KB aligned). */
void ayana_alloc_pool_init(struct ayana_alloc_pool *pool, void *base, uint64_t size);

/* Carve `bytes` (rounded up to 16 B) atomically from the pool; NULL if full. */
void *ayana_alloc_pool_carve(struct ayana_alloc_pool *pool, uint64_t bytes);

/* Per-thread arena operations (no lock needed). */
void  ayana_arena_init(struct ayana_arena *a, struct ayana_alloc_pool *pool);
void *ayana_arena_alloc(struct ayana_arena *a, size_t size);
void  ayana_arena_free(struct ayana_arena *a, void *ptr, size_t size);
void  ayana_arena_reset(struct ayana_arena *a);

/* Process-wide cache arena operations (locked; updates *lock_depth if non-NULL). */
void  ayana_cache_arena_init(struct ayana_cache_arena *ca, struct ayana_alloc_pool *pool);
void *ayana_cache_alloc(struct ayana_cache_arena *ca, uint32_t tid,
                        uint32_t *lock_depth, size_t size);
void  ayana_cache_free(struct ayana_cache_arena *ca, uint32_t tid,
                       uint32_t *lock_depth, void *ptr, size_t size);

/* Called in the child right after fork(): if a vanished thread held the cache
 * lock, drops the cache arena cleanly and resets the lock (decision G15). */
void  ayana_cache_post_fork(struct ayana_cache_arena *ca, uint32_t child_tid);

#endif /* AYANA_ALLOC_H */
