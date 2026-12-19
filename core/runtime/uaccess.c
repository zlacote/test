/*
 * Portable fault-address check for guarded user memory copies (section 5, C22).
 */
#include "ayana/uaccess.h"

int ayana_uaccess_recover(uint64_t *pc) {
  if (!pc) return 0;
  uint64_t p = *pc;
  uint64_t lo = (uint64_t)(uintptr_t)ayana_uaccess_start;
  uint64_t hi = (uint64_t)(uintptr_t)ayana_uaccess_end;
  if (p >= lo && p < hi) {
    *pc = (uint64_t)(uintptr_t)ayana_uaccess_fault;
    return 1;
  }
  return 0;
}
