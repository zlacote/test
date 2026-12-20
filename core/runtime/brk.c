/*
 * Virtual brk emulation (execution-model 4.2, decision B25).
 */
#include "ayana/brk.h"
#include "ayana/util.h"

#define AYANA_PROT_READ            0x1
#define AYANA_PROT_WRITE           0x2
#define AYANA_MAP_PRIVATE          0x02
#define AYANA_MAP_ANONYMOUS        0x20
#define AYANA_MAP_FIXED_NOREPLACE  0x100000

static inline void brk_lock(struct ayana_brk_state *b) {
  while (__atomic_exchange_n(&b->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
}

static inline void brk_unlock(struct ayana_brk_state *b) {
  __atomic_store_n(&b->lock, 0u, __ATOMIC_RELEASE);
}

void ayana_brk_init(struct ayana_brk_state *b,
                    uint64_t initial_brk,
                    uint64_t page_size,
                    uint64_t win_base,
                    uint64_t win_size) {
  if (!b) return;
  if (page_size == 0u) page_size = 4096u;
  uint64_t aligned = ayana_align_up(initial_brk, page_size);
  b->base = aligned;
  b->cur = aligned;
  b->mapped_end = aligned;
  b->page_size = page_size;
  b->win_base = win_base;
  b->win_size = win_size;
  b->lock = 0u;
}

uint64_t ayana_brk_set(struct ayana_brk_state *b,
                       uint64_t addr,
                       ayana_gate_fn gate,
                       long nr_mmap,
                       long nr_munmap) {
  if (!b || !gate) return 0u;

  brk_lock(b);
  uint64_t cur = b->cur;
  uint64_t req = ayana_strip_tag(addr);

  if (req == 0u || req == cur || req < b->base) {
    brk_unlock(b);
    return cur;
  }

  uint64_t new_page_end = ayana_align_up(req, b->page_size);
  if (new_page_end < req) {
    brk_unlock(b);
    return cur;
  }

  if (new_page_end > b->mapped_end) {
    uint64_t grow = new_page_end - b->mapped_end;
    if (ayana_overlaps_window(b->mapped_end, grow, b->win_base, b->win_size)) {
      brk_unlock(b);
      return cur;
    }
    long r = gate(nr_mmap,
                  (long)b->mapped_end,
                  (long)grow,
                  (long)(AYANA_PROT_READ | AYANA_PROT_WRITE),
                  (long)(AYANA_MAP_PRIVATE | AYANA_MAP_ANONYMOUS | AYANA_MAP_FIXED_NOREPLACE),
                  -1L, 0L);
    if ((uint64_t)r != b->mapped_end) {
      /* On older kernels without MAP_FIXED_NOREPLACE, kernel may map elsewhere. */
      if (r >= 0 || r < -4095L) {
        gate(nr_munmap, r, (long)grow, 0, 0, 0, 0);
      }
      brk_unlock(b);
      return cur;
    }
    b->mapped_end = new_page_end;
    b->cur = req;
    brk_unlock(b);
    return req;
  }

  if (req < cur) {
    /* Shrinking: unmap whole freed tail pages and zero remainder of last kept page
     * so re-expanding returns zeroed bytes as Linux guarantees. */
    if (new_page_end < b->mapped_end) {
      gate(nr_munmap, (long)new_page_end, (long)(b->mapped_end - new_page_end), 0, 0, 0, 0);
      b->mapped_end = new_page_end;
    }
    if (req < b->mapped_end) {
      uint64_t zero_end = (cur < b->mapped_end) ? cur : b->mapped_end;
      if (zero_end > req) {
        ayana_memset((void *)(uintptr_t)req, 0, (size_t)(zero_end - req));
      }
    }
  }

  b->cur = req;
  brk_unlock(b);
  return req;
}
