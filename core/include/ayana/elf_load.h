/*
 * Freestanding ELF64 loader from an open file descriptor (4.0, 4.1, B16).
 */
#ifndef AYANA_ELF_LOAD_H
#define AYANA_ELF_LOAD_H

#include <stdint.h>
#include "ayana/brk.h"

struct ayana_elf_info {
  uint64_t entry;
  uint64_t phdr;
  uint64_t phnum;
  uint64_t phent;
  uint64_t load_bias;
  uint64_t brk_base;
  uint16_t e_type;
  uint16_t e_machine;
};

struct ayana_elf_syscalls {
  long nr_pread64;
  long nr_mmap;
  long nr_munmap;
};

long ayana_elf_load_fd(int fd,
                       uint64_t page_size,
                       uint64_t win_base,
                       uint64_t win_size,
                       ayana_gate_fn gate,
                       const struct ayana_elf_syscalls *nrs,
                       struct ayana_elf_info *out);

void *ayana_elf_build_stack(void *stack_buf,
                            uint64_t stack_cap,
                            int argc,
                            char *const *argv,
                            char *const *envp,
                            const uint64_t *orig_auxv,
                            const struct ayana_elf_info *info,
                            uint64_t at_base,
                            int set_secure,
                            int strip_ld_preload);

#endif /* AYANA_ELF_LOAD_H */
