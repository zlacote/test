/*
 * Lock-free active/draft shared-state reader & keeper writer primitives
 * (execution-model 4.5, decisions D3, D5, D11).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/shared_state.h"
#include "ayana/util.h"

#define E_NOMEM 12
#define E_INVAL 22

#define PROT_READ_VAL  1L
#define MAP_SHARED_VAL 1L

static inline int is_mmap_err(long r) {
  return (r < 0 && r >= -4095L);
}

long ayana_shstate_attach(struct ayana_shstate_view *v,
                          int fd, uint64_t initial_size,
                          ayana_gate_fn gate,
                          const struct ayana_shstate_syscalls *nrs) {
  if (!v || fd < 0 || !gate || !nrs || initial_size < sizeof(struct ayana_shstate_header)) {
    return -E_INVAL;
  }
  long m = gate(nrs->nr_mmap, 0, (long)initial_size, PROT_READ_VAL, MAP_SHARED_VAL, fd, 0);
  if (is_mmap_err(m)) return m;

  const struct ayana_shstate_header *hdr = (const struct ayana_shstate_header *)(uintptr_t)m;
  if (hdr->magic != AYANA_SHSTATE_MAGIC || hdr->version != AYANA_SHSTATE_VERSION ||
      hdr->file_size < sizeof(struct ayana_shstate_header)) {
    gate(nrs->nr_munmap, m, (long)initial_size, 0, 0, 0, 0);
    return -E_INVAL;
  }

  v->fd = fd;
  v->base = (uint8_t *)(uintptr_t)m;
  v->mapped_size = initial_size;

  if (hdr->file_size > initial_size) {
    int rr = ayana_shstate_check_remap(v, gate, nrs);
    if (rr < 0) {
      ayana_shstate_detach(v, gate, nrs);
      return rr;
    }
  }
  return 0;
}

void ayana_shstate_detach(struct ayana_shstate_view *v,
                          ayana_gate_fn gate,
                          const struct ayana_shstate_syscalls *nrs) {
  if (!v || !v->base || !gate || !nrs) return;
  gate(nrs->nr_munmap, (long)(uintptr_t)v->base, (long)v->mapped_size, 0, 0, 0, 0);
  v->base = NULL;
  v->mapped_size = 0u;
  v->fd = -1;
}

int ayana_shstate_check_remap(struct ayana_shstate_view *v,
                              ayana_gate_fn gate,
                              const struct ayana_shstate_syscalls *nrs) {
  if (!v || !v->base || v->fd < 0 || !gate || !nrs) return -E_INVAL;
  const struct ayana_shstate_header *hdr = (const struct ayana_shstate_header *)v->base;
  uint64_t want = __atomic_load_n(&hdr->file_size, __ATOMIC_ACQUIRE);
  if (want <= v->mapped_size) return 0;

  long m = gate(nrs->nr_mmap, 0, (long)want, PROT_READ_VAL, MAP_SHARED_VAL, v->fd, 0);
  if (is_mmap_err(m)) return (int)m;

  uint8_t *old_base = v->base;
  uint64_t old_size = v->mapped_size;
  v->base = (uint8_t *)(uintptr_t)m;
  v->mapped_size = want;
  gate(nrs->nr_munmap, (long)(uintptr_t)old_base, (long)old_size, 0, 0, 0, 0);
  return 1;
}

int ayana_shstate_read_cell(const struct ayana_shstate_view *v,
                            uint32_t table_id,
                            uint32_t index,
                            void *out_buf,
                            uint32_t expected_cell_size) {
  if (!v || !v->base || !out_buf || table_id >= AYANA_SHSTATE_MAX_TABLES) return -E_INVAL;
  const struct ayana_shstate_header *hdr = (const struct ayana_shstate_header *)v->base;
  if (hdr->magic != AYANA_SHSTATE_MAGIC || table_id >= hdr->table_count) return -E_INVAL;

  const struct ayana_shstate_table_dir *dir = &hdr->tables[table_id];
  if (dir->cell_size != expected_cell_size || expected_cell_size == 0u) return -E_INVAL;

  for (uint32_t attempt = 0; attempt < 64u; attempt++) {
    uint64_t seq1 = __atomic_load_n(&dir->seq, __ATOMIC_ACQUIRE);
    uint32_t active = __atomic_load_n(&dir->active_idx, __ATOMIC_ACQUIRE) & 1u;
    uint32_t cnt = __atomic_load_n(&dir->count[active], __ATOMIC_ACQUIRE);
    uint64_t base_off = dir->offset[active];

    if (index >= cnt) {
      uint64_t seq2 = __atomic_load_n(&dir->seq, __ATOMIC_ACQUIRE);
      if (seq1 == seq2) return 0;
      continue;
    }

    uint64_t cell_off = base_off + (uint64_t)index * (uint64_t)expected_cell_size;
    if (cell_off < base_off || cell_off + expected_cell_size > v->mapped_size) {
      uint64_t seq2 = __atomic_load_n(&dir->seq, __ATOMIC_ACQUIRE);
      if (seq1 == seq2) return -E_NOMEM;
      continue;
    }

    ayana_memcpy(out_buf, v->base + cell_off, expected_cell_size);
    uint64_t seq2 = __atomic_load_n(&dir->seq, __ATOMIC_ACQUIRE);
    if (seq1 == seq2) return 1;
  }
  return -E_INVAL;
}

static int find_proc_scan(const struct ayana_shstate_view *v,
                          uint32_t key, int match_real,
                          struct ayana_sh_proc *out_proc) {
  if (!v || !v->base || !out_proc) return 0;
  const struct ayana_shstate_header *hdr = (const struct ayana_shstate_header *)v->base;
  if (hdr->magic != AYANA_SHSTATE_MAGIC || AYANA_TBL_PROCS >= hdr->table_count) return 0;
  const struct ayana_shstate_table_dir *dir = &hdr->tables[AYANA_TBL_PROCS];
  if (dir->cell_size != sizeof(struct ayana_sh_proc)) return 0;

  for (uint32_t attempt = 0; attempt < 64u; attempt++) {
    uint64_t seq1 = __atomic_load_n(&dir->seq, __ATOMIC_ACQUIRE);
    uint32_t active = __atomic_load_n(&dir->active_idx, __ATOMIC_ACQUIRE) & 1u;
    uint32_t cnt = __atomic_load_n(&dir->count[active], __ATOMIC_ACQUIRE);
    uint64_t base_off = dir->offset[active];
    int found = 0;

    if (base_off + (uint64_t)cnt * sizeof(struct ayana_sh_proc) <= v->mapped_size) {
      for (uint32_t i = 0; i < cnt; i++) {
        struct ayana_sh_proc tmp;
        ayana_memcpy(&tmp, v->base + base_off + (uint64_t)i * sizeof(tmp), sizeof(tmp));
        uint32_t k = match_real ? tmp.pid_real : tmp.pid_virt;
        if ((tmp.flags & (AYANA_SHPROC_F_ALIVE | AYANA_SHPROC_F_ZOMBIE)) != 0u && k == key) {
          *out_proc = tmp;
          found = 1;
          break;
        }
      }
    }

    uint64_t seq2 = __atomic_load_n(&dir->seq, __ATOMIC_ACQUIRE);
    if (seq1 == seq2) return found;
  }
  return 0;
}

int ayana_shstate_find_proc_by_vpid(const struct ayana_shstate_view *v,
                                    uint32_t pid_virt,
                                    struct ayana_sh_proc *out_proc) {
  return find_proc_scan(v, pid_virt, 0, out_proc);
}

int ayana_shstate_find_proc_by_rpid(const struct ayana_shstate_view *v,
                                    uint32_t pid_real,
                                    struct ayana_sh_proc *out_proc) {
  return find_proc_scan(v, pid_real, 1, out_proc);
}

void ayana_shstate_writer_init(struct ayana_shstate_header *hdr,
                               uint64_t container_id,
                               uint64_t total_size) {
  if (!hdr) return;
  ayana_memset(hdr, 0, sizeof(*hdr));
  hdr->magic = AYANA_SHSTATE_MAGIC;
  hdr->version = AYANA_SHSTATE_VERSION;
  hdr->container_id = container_id;
  hdr->file_size = total_size;
}

void ayana_shstate_writer_config_table(struct ayana_shstate_header *hdr,
                                       uint32_t table_id,
                                       uint32_t cell_size,
                                       uint32_t capacity,
                                       uint64_t off0,
                                       uint64_t off1) {
  if (!hdr || table_id >= AYANA_SHSTATE_MAX_TABLES) return;
  struct ayana_shstate_table_dir *d = &hdr->tables[table_id];
  d->active_idx = 0u;
  d->cell_size = cell_size;
  d->capacity = capacity;
  d->count[0] = 0u;
  d->count[1] = 0u;
  d->offset[0] = off0;
  d->offset[1] = off1;
  d->seq = 0u;
  if (table_id + 1u > hdr->table_count) hdr->table_count = table_id + 1u;
}

void *ayana_shstate_writer_begin_draft(uint8_t *rw_base,
                                       uint64_t rw_size,
                                       uint32_t table_id,
                                       uint32_t *out_draft_idx) {
  if (!rw_base || table_id >= AYANA_SHSTATE_MAX_TABLES) return NULL;
  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)rw_base;
  struct ayana_shstate_table_dir *d = &hdr->tables[table_id];
  uint32_t act = d->active_idx & 1u;
  uint32_t drf = act ^ 1u;
  uint64_t bytes = (uint64_t)d->count[act] * (uint64_t)d->cell_size;
  if (d->offset[act] + bytes > rw_size ||
      d->offset[drf] + (uint64_t)d->capacity * (uint64_t)d->cell_size > rw_size) {
    return NULL;
  }
  if (bytes > 0u) {
    ayana_memcpy(rw_base + d->offset[drf], rw_base + d->offset[act], (size_t)bytes);
  }
  d->count[drf] = d->count[act];
  if (out_draft_idx) *out_draft_idx = drf;
  return rw_base + d->offset[drf];
}

void ayana_shstate_writer_commit_draft(struct ayana_shstate_header *hdr,
                                       uint32_t table_id,
                                       uint32_t draft_idx,
                                       uint32_t new_count) {
  if (!hdr || table_id >= AYANA_SHSTATE_MAX_TABLES) return;
  struct ayana_shstate_table_dir *d = &hdr->tables[table_id];
  uint32_t drf = draft_idx & 1u;
  __atomic_store_n(&d->count[drf], new_count, __ATOMIC_RELEASE);
  __atomic_store_n(&d->active_idx, drf, __ATOMIC_RELEASE);
  __atomic_fetch_add(&d->seq, 1ULL, __ATOMIC_ACQ_REL);
  __atomic_fetch_add(&hdr->global_seq, 1ULL, __ATOMIC_RELEASE);
}
