/*
 * Freestanding engine allocator (section 5, decision G15).
 *
 * Uses segregated power-of-two size classes (32 B .. 4096 B) backed by
 * 64 KB slabs carved atomically from the runtime window's arena region.
 */
#include "ayana/alloc.h"
#include "ayana/util.h"

static inline uint32_t size_to_class(size_t size, size_t *out_block) {
  size_t blk = 1u << AYANA_ALLOC_MIN_SHIFT;
  for (uint32_t c = 0; c < AYANA_ALLOC_CLASSES; c++) {
    if (size <= blk) {
      if (out_block) *out_block = blk;
      return c;
    }
    blk <<= 1;
  }
  if (out_block) *out_block = 0u;
  return AYANA_ALLOC_CLASSES;
}

void ayana_alloc_pool_init(struct ayana_alloc_pool *pool, void *base, uint64_t size) {
  if (!pool) return;
  pool->base = (uint8_t *)base;
  pool->size = size;
  __atomic_store_n(&pool->bump, 0ULL, __ATOMIC_RELEASE);
}

void *ayana_alloc_pool_carve(struct ayana_alloc_pool *pool, uint64_t bytes) {
  if (!pool || !pool->base || bytes == 0u) return NULL;
  uint64_t aligned = ayana_align_up(bytes, 16ULL);
  if (aligned < bytes) return NULL;
  uint64_t cur = __atomic_load_n(&pool->bump, __ATOMIC_RELAXED);
  for (;;) {
    if (cur > pool->size || aligned > pool->size - cur) return NULL;
    uint64_t next = cur + aligned;
    if (__atomic_compare_exchange_n(&pool->bump, &cur, next, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      return pool->base + cur;
    }
  }
}

void ayana_arena_init(struct ayana_arena *a, struct ayana_alloc_pool *pool) {
  if (!a) return;
  a->pool = pool;
  a->cur_slab = NULL;
  a->cur_off = 0u;
  a->cur_cap = 0u;
  for (uint32_t i = 0; i < AYANA_ALLOC_CLASSES; i++) a->bins[i] = NULL;
  a->bytes_live = 0u;
}

void *ayana_arena_alloc(struct ayana_arena *a, size_t size) {
  if (!a || !a->pool || size == 0u) return NULL;
  size_t blk = 0;
  uint32_t cls = size_to_class(size, &blk);
  if (cls < AYANA_ALLOC_CLASSES) {
    if (a->bins[cls]) {
      struct ayana_alloc_free_node *n = a->bins[cls];
      a->bins[cls] = n->next;
      a->bytes_live += blk;
      return (void *)n;
    }
    if (!a->cur_slab || a->cur_off + blk > a->cur_cap) {
      uint8_t *slab = (uint8_t *)ayana_alloc_pool_carve(a->pool, AYANA_ALLOC_SLAB_SIZE);
      if (!slab) return NULL;
      a->cur_slab = slab;
      a->cur_off = 0u;
      a->cur_cap = AYANA_ALLOC_SLAB_SIZE;
    }
    void *p = a->cur_slab + a->cur_off;
    a->cur_off += (uint32_t)blk;
    a->bytes_live += blk;
    return p;
  }
  /* Large allocation (> 4096 B): carve directly from pool. */
  void *p = ayana_alloc_pool_carve(a->pool, (uint64_t)size);
  if (p) a->bytes_live += ayana_align_up((uint64_t)size, 16ULL);
  return p;
}

void ayana_arena_free(struct ayana_arena *a, void *ptr, size_t size) {
  if (!a || !ptr || size == 0u) return;
  size_t blk = 0;
  uint32_t cls = size_to_class(size, &blk);
  if (cls < AYANA_ALLOC_CLASSES) {
    struct ayana_alloc_free_node *n = (struct ayana_alloc_free_node *)ptr;
    n->next = a->bins[cls];
    a->bins[cls] = n;
    if (a->bytes_live >= blk) a->bytes_live -= blk;
  } else {
    uint64_t aligned = ayana_align_up((uint64_t)size, 16ULL);
    if (a->bytes_live >= aligned) a->bytes_live -= aligned;
  }
}

void ayana_arena_reset(struct ayana_arena *a) {
  if (!a) return;
  a->cur_slab = NULL;
  a->cur_off = 0u;
  a->cur_cap = 0u;
  for (uint32_t i = 0; i < AYANA_ALLOC_CLASSES; i++) a->bins[i] = NULL;
  a->bytes_live = 0u;
}

static inline void cache_lock(struct ayana_cache_arena *ca, uint32_t tid, uint32_t *lock_depth) {
  if (lock_depth) (*lock_depth)++;
  while (__atomic_exchange_n(&ca->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
  __atomic_store_n(&ca->owner_tid, tid, __ATOMIC_RELAXED);
}

static inline void cache_unlock(struct ayana_cache_arena *ca, uint32_t *lock_depth) {
  __atomic_store_n(&ca->owner_tid, 0u, __ATOMIC_RELAXED);
  __atomic_store_n(&ca->lock, 0u, __ATOMIC_RELEASE);
  if (lock_depth && *lock_depth > 0u) (*lock_depth)--;
}

void ayana_cache_arena_init(struct ayana_cache_arena *ca, struct ayana_alloc_pool *pool) {
  if (!ca) return;
  ca->lock = 0u;
  ca->owner_tid = 0u;
  ca->dropped_count = 0u;
  ayana_arena_init(&ca->arena, pool);
}

void *ayana_cache_alloc(struct ayana_cache_arena *ca, uint32_t tid,
                        uint32_t *lock_depth, size_t size) {
  if (!ca) return NULL;
  cache_lock(ca, tid, lock_depth);
  void *p = ayana_arena_alloc(&ca->arena, size);
  cache_unlock(ca, lock_depth);
  return p;
}

void ayana_cache_free(struct ayana_cache_arena *ca, uint32_t tid,
                      uint32_t *lock_depth, void *ptr, size_t size) {
  if (!ca || !ptr) return;
  cache_lock(ca, tid, lock_depth);
  ayana_arena_free(&ca->arena, ptr, size);
  cache_unlock(ca, lock_depth);
}

void ayana_cache_post_fork(struct ayana_cache_arena *ca, uint32_t child_tid) {
  if (!ca) return;
  uint32_t held = __atomic_load_n(&ca->lock, __ATOMIC_RELAXED);
  uint32_t owner = __atomic_load_n(&ca->owner_tid, __ATOMIC_RELAXED);
  if (held != 0u && owner != child_tid) {
    /* A vanished thread held the cache lock during fork(); drop the cache
     * arena as a whole (it holds only rebuildable caches, decision G15). */
    ayana_arena_reset(&ca->arena);
    ca->dropped_count++;
  }
  __atomic_store_n(&ca->owner_tid, 0u, __ATOMIC_RELAXED);
  __atomic_store_n(&ca->lock, 0u, __ATOMIC_RELEASE);
}
