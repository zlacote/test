/*
 * Freestanding memory and string primitives (zero libc).
 *
 * Uses compiler barriers inside byte loops so -O2 does not synthesize
 * calls to external libc memcpy/memset/memmove.
 */
#include "ayana/util.h"

void *ayana_memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  while (n--) {
    *d++ = *s++;
    __asm__ volatile("" ::: "memory");
  }
  return dst;
}

void *ayana_memmove(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if (d == s || n == 0u) return dst;
  if (d < s) {
    while (n--) {
      *d++ = *s++;
      __asm__ volatile("" ::: "memory");
    }
  } else {
    d += n;
    s += n;
    while (n--) {
      *--d = *--s;
      __asm__ volatile("" ::: "memory");
    }
  }
  return dst;
}

void *ayana_memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  uint8_t v = (uint8_t)c;
  while (n--) {
    *d++ = v;
    __asm__ volatile("" ::: "memory");
  }
  return dst;
}

int ayana_memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; i++) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}

size_t ayana_strlen(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}

size_t ayana_strnlen(const char *s, size_t max_len) {
  size_t n = 0;
  while (n < max_len && s[n]) n++;
  return n;
}

int ayana_strcmp(const char *a, const char *b) {
  while (*a && *a == *b) {
    a++;
    b++;
  }
  return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int ayana_strncmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (a[i] != b[i] || a[i] == '\0') {
      return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
  }
  return 0;
}
