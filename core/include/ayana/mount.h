/*
 * Mount namespace table and path resolution (execution-model 3.1, 4.6).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#ifndef AYANA_MOUNT_H
#define AYANA_MOUNT_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/brk.h"

#define AYANA_MAX_MOUNTS         32u
#define AYANA_MOUNT_VPREFIX_MAX  128u
#define AYANA_MOUNT_RPATH_MAX    256u
#define AYANA_PATH_MAX           1024u

enum ayana_mount_kind {
  AYANA_MNT_DIR         = 1, /* directory in app storage (RESOLVE_IN_ROOT / BENEATH) */
  AYANA_MNT_PASSTHROUGH = 2, /* real Android path (/proc, /sys, /dev, /storage, ...) */
  AYANA_MNT_GENERATED   = 3, /* keeper-served generated tree */
};

#define AYANA_MNT_F_RDONLY         (1u << 0)
#define AYANA_MNT_F_TRIPWIRE       (1u << 1) /* fixed container mount (0000 dir on disk) */
#define AYANA_MNT_F_SHARED_STORAGE (1u << 2) /* /sdcard vfat-like semantics (3.1) */
#define AYANA_MNT_F_RUNTIME        (1u << 3) /* added at run time via mount() (4.6) */

struct ayana_mount_row {
  uint32_t active;
  uint32_t kind;
  uint32_t flags;
  int32_t  dir_fd;
  char     vprefix[AYANA_MOUNT_VPREFIX_MAX];
  char     real_path[AYANA_MOUNT_RPATH_MAX];
};

/* Compact match descriptor returned by path resolution (16 bytes, stack-friendly). */
struct ayana_mount_match {
  uint32_t kind;
  uint32_t flags;
  int32_t  dir_fd;
  uint32_t is_root;
};

/* Caller-provided scratch buffer (allocated in per-thread arena) so full
 * 1024-byte paths never bloat runtime stack frames past 512 B. */
struct ayana_mount_scratch {
  char cwd[AYANA_PATH_MAX];
  char virt[AYANA_PATH_MAX];
  char real[AYANA_PATH_MAX];
  char tmp[AYANA_PATH_MAX];
};

struct ayana_mount_table {
  uint32_t lock;
  uint32_t count;
  uint32_t active_ns;
  uint32_t has_runtime_mounts;
  int32_t  root_fd;
  uint32_t pad;
  char     root_real[AYANA_MOUNT_RPATH_MAX];
  char     root_kreal[AYANA_MOUNT_RPATH_MAX];
  char     chroot_prefix[AYANA_MOUNT_VPREFIX_MAX];
  struct ayana_mount_row rows[AYANA_MAX_MOUNTS];
};

struct ayana_mount_syscalls {
  long nr_openat;
  long nr_openat2;
  long nr_readlinkat;
  long nr_getcwd;
  long nr_close;
};

struct ayana_open_how {
  uint64_t flags;
  uint64_t mode;
  uint64_t resolve;
};

#define AYANA_RESOLVE_NO_XDEV     0x01ULL
#define AYANA_RESOLVE_NO_MAGICLNK 0x02ULL
#define AYANA_RESOLVE_NO_SYMLINKS 0x04ULL
#define AYANA_RESOLVE_BENEATH     0x08ULL
#define AYANA_RESOLVE_IN_ROOT     0x10ULL

void ayana_mount_init(struct ayana_mount_table *mt,
                      const char *root_real,
                      const char *root_kreal,
                      int32_t root_fd);

void ayana_mount_post_fork(struct ayana_mount_table *mt);

long ayana_mount_add(struct ayana_mount_table *mt,
                     const char *vprefix,
                     const char *real_path,
                     uint32_t kind,
                     uint32_t flags,
                     int32_t dir_fd);

long ayana_mount_remove(struct ayana_mount_table *mt, const char *vprefix);
long ayana_mount_remove_ex(struct ayana_mount_table *mt, const char *vprefix,
                           int32_t *out_dir_fd);

int  ayana_mount_is_mountpoint(const struct ayana_mount_table *mt, const char *norm_vpath);

long ayana_mount_normalize(const char *raw_path,
                           const char *cwd,
                           const char *chroot_prefix,
                           char *out,
                           uint32_t out_cap);

int  ayana_mount_resolve_abs(const struct ayana_mount_table *mt,
                             const char *norm_vpath,
                             char *out_real,
                             uint32_t out_cap,
                             struct ayana_mount_match *out_match);

long ayana_mount_unmap_real(const struct ayana_mount_table *mt,
                            const char *real_path,
                            uint32_t real_len,
                            char *out_virt,
                            uint32_t out_cap);

/* Resolve (dirfd, raw_path) into sc->virt and sc->real (using sc->cwd/tmp).
 * Returns 1 if mapped, 0 if mount virtualization is inactive, or negative errno. */
int  ayana_mount_resolve_at(const struct ayana_mount_table *mt,
                            long dirfd,
                            const char *raw_path,
                            struct ayana_mount_scratch *sc,
                            struct ayana_mount_match *out_match,
                            ayana_gate_fn gate,
                            const struct ayana_mount_syscalls *nrs);

/* Open a path using openat2(RESOLVE_IN_ROOT) on root DIR mounts when possible
 * (section 4.6), falling back cleanly on legacy prefixed symlinks, tripwire
 * EACCES, cross-mount EXDEV, or ENOSYS. */
/* Resolve an existing path (or its parent directory when `nofollow` is set or
 * the final leaf does not exist yet) inside root_fd using openat2(O_PATH,
 * RESOLVE_IN_ROOT) so absolute symlinks inside the container rootfs
 * (e.g. /etc/alternatives, /var/run -> /run, /etc/ssl/certs) never escape
 * to Android's root. Updates `sc->real` if resolved. */
int ayana_mount_refine_real(const struct ayana_mount_table *mt,
                            struct ayana_mount_match *m,
                            int nofollow,
                            struct ayana_mount_scratch *sc,
                            ayana_gate_fn gate,
                            const struct ayana_mount_syscalls *nrs);

/* Fast kernel RESOLVE_IN_ROOT O_PATH open inside root_fd (no readlinkat).
 * Returns >= 0 O_PATH fd, negative kernel errno (-ENOENT, -ENOTDIR, -ELOOP,
 * -EACCES tripwire, ...), or -ENOSYS if ineligible (e.g. runtime mounts). */
long ayana_mount_open_opath(const struct ayana_mount_table *mt,
                            const struct ayana_mount_match *m,
                            int nofollow,
                            const struct ayana_mount_scratch *sc,
                            ayana_gate_fn gate,
                            const struct ayana_mount_syscalls *nrs);

long ayana_mount_open(const struct ayana_mount_table *mt,
                      long dirfd,
                      const char *raw_path,
                      uint64_t flags,
                      uint64_t mode,
                      struct ayana_mount_scratch *sc,
                      ayana_gate_fn gate,
                      const struct ayana_mount_syscalls *nrs);

#endif /* AYANA_MOUNT_H */
