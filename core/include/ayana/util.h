/*
 * Freestanding memory, string, and address utilities (zero libc).
 */
#ifndef AYANA_UTIL_H
#define AYANA_UTIL_H

#include <stddef.h>
#include <stdint.h>

void *ayana_memcpy(void *dst, const void *src, size_t n);
void *ayana_memmove(void *dst, const void *src, size_t n);
void *ayana_memset(void *dst, int c, size_t n);
int   ayana_memcmp(const void *a, const void *b, size_t n);
size_t ayana_strlen(const char *s);
size_t ayana_strnlen(const char *s, size_t max_len);
int   ayana_strcmp(const char *a, const char *b);
int   ayana_strncmp(const char *a, const char *b, size_t n);

static inline uint64_t ayana_align_up(uint64_t v, uint64_t align) {
  return (v + align - 1ULL) & ~(align - 1ULL);
}

static inline uint64_t ayana_align_down(uint64_t v, uint64_t align) {
  return v & ~(align - 1ULL);
}

/* Strip arm64 top-byte-ignore tag when comparing user addresses (4.8). */
static inline uint64_t ayana_strip_tag(uint64_t addr) {
  return addr & 0x00ffffffffffffffULL;
}

/* Check whether [addr, addr + len) overlaps [win_base, win_base + win_size). */
static inline int ayana_overlaps_window(uint64_t addr, uint64_t len,
                                        uint64_t win_base, uint64_t win_size) {
  if (win_size == 0u || len == 0u) return 0;
  uint64_t a = ayana_strip_tag(addr);
  uint64_t b = a + len;
  if (b < a) return 1; /* wrap-around touches everything above a */
  uint64_t w_end = win_base + win_size;
  return (a < w_end && b > win_base) ? 1 : 0;
}

#endif /* AYANA_UTIL_H */
