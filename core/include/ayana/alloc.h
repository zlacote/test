/*
 * Freestanding engine allocator (execution-model section 5, decision G15).
 */
#ifndef AYANA_ALLOC_H
#define AYANA_ALLOC_H

#include <stddef.h>
#include <stdint.h>

#define AYANA_ALLOC_SLAB_SIZE   65536u
#define AYANA_ALLOC_CLASSES     8u
#define AYANA_ALLOC_MIN_SHIFT   5u
#define AYANA_ALLOC_MAX_CLASS   4096u

struct ayana_alloc_free_node {
  struct ayana_alloc_free_node *next;
};

struct ayana_alloc_pool {
  uint8_t *base;
  uint64_t size;
  uint64_t bump;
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
  uint32_t lock;
  uint32_t owner_tid;
  uint32_t dropped_count;
  struct ayana_arena arena;
};

void  ayana_alloc_pool_init(struct ayana_alloc_pool *pool, void *base, uint64_t size);
void *ayana_alloc_pool_carve(struct ayana_alloc_pool *pool, uint64_t bytes);

void  ayana_arena_init(struct ayana_arena *a, struct ayana_alloc_pool *pool);
void *ayana_arena_alloc(struct ayana_arena *a, size_t size);
void  ayana_arena_free(struct ayana_arena *a, void *ptr, size_t size);
void  ayana_arena_reset(struct ayana_arena *a);

void  ayana_cache_arena_init(struct ayana_cache_arena *ca, struct ayana_alloc_pool *pool);
void *ayana_cache_alloc(struct ayana_cache_arena *ca, uint32_t tid,
                        uint32_t *lock_depth, size_t size);
void  ayana_cache_free(struct ayana_cache_arena *ca, uint32_t tid,
                       uint32_t *lock_depth, void *ptr, size_t size);
void  ayana_cache_post_fork(struct ayana_cache_arena *ca, uint32_t child_tid);

#endif /* AYANA_ALLOC_H */
