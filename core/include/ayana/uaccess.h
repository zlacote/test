/*
 * Guarded user memory copy (execution-model section 5, decision C22).
 */
#ifndef AYANA_UACCESS_H
#define AYANA_UACCESS_H

#include <stdint.h>

extern char ayana_uaccess_start[];
extern char ayana_uaccess_end[];
extern char ayana_uaccess_fault[];

long ayana_uaccess_copy_from_user(void *dst, const void *src, uint64_t len);
long ayana_uaccess_copy_to_user(void *dst, const void *src, uint64_t len);
long ayana_uaccess_copy_str_from_user(char *dst, const char *src, uint64_t max_len);
int  ayana_uaccess_recover(uint64_t *pc);

#endif /* AYANA_UACCESS_H */
