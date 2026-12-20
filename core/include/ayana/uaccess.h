/*
 * Guarded user memory copy (execution-model section 5, decision C22).
 *
 * A SIGSEGV or SIGBUS occurring inside [ayana_uaccess_start, ayana_uaccess_end)
 * is redirected by ayana_uaccess_recover() to ayana_uaccess_fault, which
 * immediately returns -EFAULT without touching any locks or crashing.
 */
#ifndef AYANA_UACCESS_H
#define AYANA_UACCESS_H

#include <stdint.h>

extern char ayana_uaccess_start[];
extern char ayana_uaccess_end[];
extern char ayana_uaccess_fault[];

/* Returns 0 on success, -EFAULT (-14) if a fault occurred. */
long ayana_uaccess_copy_from_user(void *dst, const void *src, uint64_t len);
long ayana_uaccess_copy_to_user(void *dst, const void *src, uint64_t len);

/* Copies a NUL-terminated string up to max_len bytes (including NUL).
 * Returns length excluding NUL, -ENAMETOOLONG (-36), or -EFAULT (-14). */
long ayana_uaccess_copy_str_from_user(char *dst, const char *src, uint64_t max_len);

/* If *pc lies inside the guarded copy section, rewrites *pc to
 * ayana_uaccess_fault and returns 1. Otherwise returns 0. */
int ayana_uaccess_recover(uint64_t *pc);

#endif /* AYANA_UACCESS_H */
