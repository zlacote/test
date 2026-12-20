/*
 * Freestanding ELF64 loader from an open descriptor (4.0, 4.1, B16).
 */
#include "ayana/elf_load.h"
#include "ayana/util.h"

#define E_NOEXEC 8
#define E_NOMEM  12
#define E_INVAL  22

#define ELFCLASS64 2u
#define ELFDATA2LSB 1u
#define ET_EXEC 2u
#define ET_DYN  3u
#define PT_LOAD 1u
#define PT_PHDR 6u
#define PF_X 0x1u
#define PF_W 0x2u
#define PF_R 0x4u

#define PROT_NONE  0x0
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4
#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_FIXED_NOREPLACE 0x100000

#define AT_NULL   0u
#define AT_PHDR   3u
#define AT_PHENT  4u
#define AT_PHNUM  5u
#define AT_BASE   7u
#define AT_ENTRY  9u
#define AT_SECURE 23u

struct elf64_ehdr {
  uint8_t  e_ident[16];
  uint16_t e_type;
  uint16_t e_machine;
  uint32_t e_version;
  uint64_t e_entry;
  uint64_t e_phoff;
  uint64_t e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize;
  uint16_t e_phentsize;
  uint16_t e_phnum;
  uint16_t e_shentsize;
  uint16_t e_shnum;
  uint16_t e_shstrndx;
};

struct elf64_phdr {
  uint32_t p_type;
  uint32_t p_flags;
  uint64_t p_offset;
  uint64_t p_vaddr;
  uint64_t p_paddr;
  uint64_t p_filesz;
  uint64_t p_memsz;
  uint64_t p_align;
};

static long pread_exact(int fd, void *buf, uint64_t len, uint64_t off,
                        ayana_gate_fn gate, long nr_pread64) {
  uint8_t *p = (uint8_t *)buf;
  uint64_t done = 0;
  while (done < len) {
    long r = gate(nr_pread64, fd, (long)(uintptr_t)(p + done),
                  (long)(len - done), (long)(off + done), 0, 0);
    if (r < 0) return r;
    if (r == 0) return -E_NOEXEC;
    done += (uint64_t)r;
  }
  return 0;
}

static inline int is_mmap_err(long r) {
  return (r < 0 && r >= -4095L);
}

long ayana_elf_load_fd(int fd,
                       uint64_t page_size,
                       uint64_t win_base,
                       uint64_t win_size,
                       ayana_gate_fn gate,
                       const struct ayana_elf_syscalls *nrs,
                       struct ayana_elf_info *out) {
  if (fd < 0 || !gate || !nrs || !out) return -E_INVAL;
  if (page_size == 0u || (page_size & (page_size - 1ULL)) != 0u) return -E_INVAL;

  struct elf64_ehdr eh;
  long r = pread_exact(fd, &eh, sizeof(eh), 0u, gate, nrs->nr_pread64);
  if (r != 0) return r;

  if (eh.e_ident[0] != 0x7fu || eh.e_ident[1] != 'E' ||
      eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
      eh.e_ident[4] != ELFCLASS64 || eh.e_ident[5] != ELFDATA2LSB ||
      eh.e_phentsize != sizeof(struct elf64_phdr) ||
      eh.e_phnum == 0u || eh.e_phnum > 64u ||
      (eh.e_type != ET_EXEC && eh.e_type != ET_DYN)) {
    return -E_NOEXEC;
  }

  /* Pass 1: find bounding span [lo, hi) of all PT_LOAD segments (no large stack array). */
  uint64_t mask = page_size - 1ULL;
  uint64_t lo = ~0ULL;
  uint64_t hi = 0ULL;
  for (uint16_t i = 0; i < eh.e_phnum; i++) {
    struct elf64_phdr ph;
    r = pread_exact(fd, &ph, sizeof(ph), eh.e_phoff + (uint64_t)i * sizeof(ph),
                    gate, nrs->nr_pread64);
    if (r != 0) return r;
    if (ph.p_type != PT_LOAD) continue;
    if (ph.p_memsz < ph.p_filesz) return -E_NOEXEC;
    if ((ph.p_vaddr & mask) != (ph.p_offset & mask)) return -E_NOEXEC;
    uint64_t seg_lo = ph.p_vaddr & ~mask;
    uint64_t seg_hi = ayana_align_up(ph.p_vaddr + ph.p_memsz, page_size);
    if (seg_hi < ph.p_vaddr) return -E_NOEXEC;
    if (seg_lo < lo) lo = seg_lo;
    if (seg_hi > hi) hi = seg_hi;
  }
  if (hi <= lo) return -E_NOEXEC;

  uint64_t span = hi - lo;
  uint64_t load_bias = 0u;
  int fixed_flag = MAP_FIXED;
  int reserved_dyn = 0;
  uint64_t dyn_base = 0u;

  if (eh.e_type == ET_DYN) {
    long m = gate(nrs->nr_mmap, 0, (long)span, PROT_NONE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L);
    if (is_mmap_err(m)) return m;
    dyn_base = (uint64_t)m;
    if (ayana_overlaps_window(dyn_base, span, win_base, win_size)) {
      gate(nrs->nr_munmap, (long)dyn_base, (long)span, 0, 0, 0, 0);
      return -E_NOMEM;
    }
    load_bias = dyn_base - lo;
    reserved_dyn = 1;
  } else {
    if (ayana_overlaps_window(lo, span, win_base, win_size)) return -E_NOMEM;
    fixed_flag = MAP_FIXED_NOREPLACE;
  }

  /* Pass 2: map each PT_LOAD segment. */
  uint64_t phdr_addr = 0u;
  for (uint16_t i = 0; i < eh.e_phnum; i++) {
    struct elf64_phdr ph;
    r = pread_exact(fd, &ph, sizeof(ph), eh.e_phoff + (uint64_t)i * sizeof(ph),
                    gate, nrs->nr_pread64);
    if (r != 0) goto fail;
    if (ph.p_type == PT_PHDR) phdr_addr = load_bias + ph.p_vaddr;
    if (ph.p_type != PT_LOAD) continue;

    int prot = ((ph.p_flags & PF_R) ? PROT_READ : 0) |
               ((ph.p_flags & PF_W) ? PROT_WRITE : 0) |
               ((ph.p_flags & PF_X) ? PROT_EXEC : 0);
    uint64_t seg_start = load_bias + (ph.p_vaddr & ~mask);
    uint64_t file_end = load_bias + ph.p_vaddr + ph.p_filesz;
    uint64_t mem_end = ayana_align_up(load_bias + ph.p_vaddr + ph.p_memsz, page_size);
    uint64_t file_page_end = ayana_align_up(file_end, page_size);

    if (ph.p_filesz > 0u) {
      long m = gate(nrs->nr_mmap, (long)seg_start, (long)(file_end - seg_start),
                    prot, MAP_PRIVATE | fixed_flag, fd, (long)(ph.p_offset & ~mask));
      if (is_mmap_err(m)) { r = m; goto fail; }
    } else {
      file_page_end = seg_start;
    }

    if (ph.p_memsz > ph.p_filesz) {
      if (ph.p_filesz > 0u && (prot & PROT_WRITE) && file_end < file_page_end) {
        ayana_memset((void *)(uintptr_t)file_end, 0, (size_t)(file_page_end - file_end));
      }
      if (mem_end > file_page_end) {
        long m = gate(nrs->nr_mmap, (long)file_page_end, (long)(mem_end - file_page_end),
                      prot, MAP_PRIVATE | MAP_ANONYMOUS | fixed_flag, -1L, 0L);
        if (is_mmap_err(m)) { r = m; goto fail; }
      }
    }

    if (phdr_addr == 0u && ph.p_offset == 0u) {
      phdr_addr = load_bias + ph.p_vaddr + eh.e_phoff;
    }
  }

  out->entry = load_bias + eh.e_entry;
  out->phdr = phdr_addr;
  out->phnum = eh.e_phnum;
  out->phent = eh.e_phentsize;
  out->load_bias = load_bias;
  out->brk_base = load_bias + hi;
  out->e_type = eh.e_type;
  out->e_machine = eh.e_machine;
  return 0;

fail:
  if (reserved_dyn) {
    gate(nrs->nr_munmap, (long)dyn_base, (long)span, 0, 0, 0, 0);
  }
  return r;
}

void *ayana_elf_build_stack(void *stack_buf,
                            uint64_t stack_cap,
                            int argc,
                            char *const *argv,
                            char *const *envp,
                            const uint64_t *orig_auxv,
                            const struct ayana_elf_info *info,
                            uint64_t at_base,
                            int set_secure,
                            int strip_ld_preload) {
  if (!stack_buf || !info || argc < 0) return NULL;
  uint64_t max_words = stack_cap / sizeof(uint64_t);
  if (max_words < 16u) return NULL;

  /* Align start of vector to 16 bytes (aarch64/x86_64 ABI requirement). */
  uint64_t start = ayana_align_up((uint64_t)(uintptr_t)stack_buf, 16ULL);
  uint64_t end = (uint64_t)(uintptr_t)stack_buf + stack_cap;
  if (start >= end) return NULL;
  uint64_t cap = (end - start) / sizeof(uint64_t);
  uint64_t *vec = (uint64_t *)(uintptr_t)start;

  uint64_t k = 0;
  if (k + (uint64_t)argc + 3u >= cap) return NULL;
  vec[k++] = (uint64_t)(uint32_t)argc;
  for (int i = 0; i < argc; i++) {
    vec[k++] = (uint64_t)(uintptr_t)argv[i];
  }
  vec[k++] = 0u;

  if (envp) {
    for (uint64_t i = 0; envp[i] != NULL; i++) {
      if (strip_ld_preload && ayana_strncmp(envp[i], "LD_PRELOAD=", 11u) == 0) {
        continue;
      }
      if (k + 4u >= cap) return NULL;
      vec[k++] = (uint64_t)(uintptr_t)envp[i];
    }
  }
  vec[k++] = 0u;

  int saw_phdr = 0, saw_phnum = 0, saw_phent = 0, saw_entry = 0, saw_base = 0, saw_secure = 0;
  if (orig_auxv) {
    for (uint64_t i = 0; ; i += 2u) {
      uint64_t tag = orig_auxv[i];
      uint64_t val = orig_auxv[i + 1u];
      if (tag == AT_NULL) break;
      if (tag == AT_PHDR)   { val = info->phdr; saw_phdr = 1; }
      else if (tag == AT_PHNUM)  { val = info->phnum; saw_phnum = 1; }
      else if (tag == AT_PHENT)  { val = info->phent; saw_phent = 1; }
      else if (tag == AT_ENTRY)  { val = info->entry; saw_entry = 1; }
      else if (tag == AT_BASE)   { val = at_base; saw_base = 1; }
      else if (tag == AT_SECURE) { val = (uint64_t)(set_secure ? 1u : 0u); saw_secure = 1; }
      if (k + 16u >= cap) return NULL;
      vec[k++] = tag;
      vec[k++] = val;
    }
  }
  if (!saw_phdr)   { vec[k++] = AT_PHDR;   vec[k++] = info->phdr; }
  if (!saw_phnum)  { vec[k++] = AT_PHNUM;  vec[k++] = info->phnum; }
  if (!saw_phent)  { vec[k++] = AT_PHENT;  vec[k++] = info->phent; }
  if (!saw_entry)  { vec[k++] = AT_ENTRY;  vec[k++] = info->entry; }
  if (!saw_base)   { vec[k++] = AT_BASE;   vec[k++] = at_base; }
  if (!saw_secure) { vec[k++] = AT_SECURE; vec[k++] = (uint64_t)(set_secure ? 1u : 0u); }
  vec[k++] = AT_NULL;
  vec[k++] = 0u;

  return (void *)vec;
}
