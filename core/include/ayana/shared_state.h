/*
 * Container shared-state file layout and lock-free active/draft reader
 * (execution-model 4.5, decisions D3, D5, D11).
 *
 * One writer (the keeper) maps the file read-write; every container process
 * maps it read-only. Every table exists twice (active and draft) with fixed
 * cell widths and zero pointers. Readers take no lock: they read the active
 * copy and retry if the table's sequence counter changed while reading.
 * When the keeper grows a table and updates header->file_size, readers remap.
 */
#ifndef AYANA_SHARED_STATE_H
#define AYANA_SHARED_STATE_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/brk.h"

#define AYANA_SHSTATE_MAGIC       0x41595353u /* "AYSS" */
#define AYANA_SHSTATE_VERSION     1u
#define AYANA_SHSTATE_MAX_TABLES  8u

enum ayana_shstate_table_id {
  AYANA_TBL_PROCS      = 0,
  AYANA_TBL_MOUNTS     = 1,
  AYANA_TBL_NAMESPACES = 2,
  AYANA_TBL_VFDS       = 3,
};

#define AYANA_SHPROC_F_ALIVE      (1u << 0)
#define AYANA_SHPROC_F_ZOMBIE     (1u << 1)
#define AYANA_SHPROC_F_TRANSLATED (1u << 2)
#define AYANA_SHPROC_F_TRACED     (1u << 3)
#define AYANA_SHPROC_F_SUBREAPER     (1u << 4)
#define AYANA_SHPROC_F_CLEANED       (1u << 5)
#define AYANA_SHPROC_F_NEEDS_CLEANUP (1u << 6)

#define AYANA_VFD_KIND_GENERATED     1u

struct ayana_sh_proc {
  uint32_t pid_virt;
  uint32_t pid_real;
  uint32_t ppid_virt;
  uint32_t pgid_virt;
  uint32_t sid_virt;
  uint32_t uid;
  uint32_t gid;
  uint32_t flags;
  uint32_t ns_pid;
  uint32_t ns_mnt;
  uint32_t ns_user;
  uint32_t ns_uts;
  uint32_t ns_ipc;
  uint32_t ns_net;
  int32_t  exit_status;
  uint32_t pad;
};

struct ayana_sh_mount {
  uint32_t ns_mnt;
  uint32_t kind;
  uint32_t flags;
  uint32_t pad;
  char     vprefix[128];
  char     real_path[256];
};

struct ayana_sh_ns {
  uint32_t ns_id;
  uint32_t kind;
  uint32_t parent_id;
  uint32_t owner_uid;
  uint32_t flags;
  uint32_t pad;
  int64_t  time_offset_ns;
  char     uts_nodename[68];
  char     uts_domainname[68];
};

struct ayana_sh_vfd {
  uint64_t cookie;
  uint32_t kind;
  uint32_t owner_pid;
  uint32_t flags;
  uint32_t pad;
  char     path[128];
};

struct ayana_shstate_table_dir {
  uint32_t active_idx;
  uint32_t cell_size;
  uint32_t capacity;
  uint32_t count[2];
  uint64_t offset[2];
  uint64_t seq;
};

struct ayana_shstate_header {
  uint32_t magic;
  uint32_t version;
  uint32_t table_count;
  uint32_t generation;
  uint64_t container_id;
  uint64_t file_size;
  uint64_t global_seq;
  struct ayana_shstate_table_dir tables[AYANA_SHSTATE_MAX_TABLES];
};

struct ayana_shstate_view {
  int      fd;
  uint32_t pad;
  uint8_t *base;
  uint64_t mapped_size;
};

struct ayana_shstate_syscalls {
  long nr_mmap;
  long nr_munmap;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_sh_proc) == 64, "sh_proc size");
_Static_assert(sizeof(struct ayana_sh_vfd) == 152, "sh_vfd size");
_Static_assert(sizeof(struct ayana_shstate_header) <= 4096, "shstate header fits in 4K");
#endif

long ayana_shstate_attach(struct ayana_shstate_view *v,
                          int fd, uint64_t initial_size,
                          ayana_gate_fn gate,
                          const struct ayana_shstate_syscalls *nrs);

void ayana_shstate_detach(struct ayana_shstate_view *v,
                          ayana_gate_fn gate,
                          const struct ayana_shstate_syscalls *nrs);

int  ayana_shstate_check_remap(struct ayana_shstate_view *v,
                               ayana_gate_fn gate,
                               const struct ayana_shstate_syscalls *nrs);

int  ayana_shstate_read_cell(const struct ayana_shstate_view *v,
                             uint32_t table_id,
                             uint32_t index,
                             void *out_buf,
                             uint32_t expected_cell_size);

int  ayana_shstate_find_proc_by_vpid(const struct ayana_shstate_view *v,
                                     uint32_t pid_virt,
                                     struct ayana_sh_proc *out_proc);

int  ayana_shstate_find_proc_by_rpid(const struct ayana_shstate_view *v,
                                     uint32_t pid_real,
                                     struct ayana_sh_proc *out_proc);

void ayana_shstate_writer_init(struct ayana_shstate_header *hdr,
                               uint64_t container_id,
                               uint64_t total_size);

void ayana_shstate_writer_config_table(struct ayana_shstate_header *hdr,
                                       uint32_t table_id,
                                       uint32_t cell_size,
                                       uint32_t capacity,
                                       uint64_t off0,
                                       uint64_t off1);

void *ayana_shstate_writer_begin_draft(uint8_t *rw_base,
                                       uint64_t rw_size,
                                       uint32_t table_id,
                                       uint32_t *out_draft_idx);

void ayana_shstate_writer_commit_draft(struct ayana_shstate_header *hdr,
                                       uint32_t table_id,
                                       uint32_t draft_idx,
                                       uint32_t new_count);

#endif /* AYANA_SHARED_STATE_H */
