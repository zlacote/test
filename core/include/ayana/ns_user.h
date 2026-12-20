/*
 * Virtual User namespace: credentials, capabilities, xattr metadata
 * (user.ayana.meta), non-root DAC permission checks, and virtual setuid/mknod
 * (execution-model 3.2, decisions C21, C31).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#ifndef AYANA_NS_USER_H
#define AYANA_NS_USER_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/brk.h"
#include "ayana/engine.h"

#define AYANA_MAX_GROUPS 32u

/* Linux capability bit numbers. */
#define AYANA_CAP_CHOWN           0u
#define AYANA_CAP_DAC_OVERRIDE    1u
#define AYANA_CAP_DAC_READ_SEARCH 2u
#define AYANA_CAP_FOWNER          3u
#define AYANA_CAP_FSETID          4u
#define AYANA_CAP_KILL            5u
#define AYANA_CAP_SETGID          6u
#define AYANA_CAP_SETUID          7u
#define AYANA_CAP_SYS_CHROOT      18u
#define AYANA_CAP_SYS_ADMIN       21u
#define AYANA_CAP_SYS_RESOURCE    24u
#define AYANA_CAP_SYS_TIME        25u
#define AYANA_CAP_MKNOD           27u

#define AYANA_CAP_FULL_MASK       ((1ULL << 41) - 1ULL)

/* Linux capget/capset ABI v3 (20080522). */
#define AYANA_LINUX_CAP_VER_3     0x20080522u

struct ayana_cap_header {
  uint32_t version;
  int32_t  pid;
};

struct ayana_cap_data {
  uint32_t effective;
  uint32_t permitted;
  uint32_t inheritable;
};

/* Virtual per-file metadata stored in xattr "user.ayana.meta" (3.2). */
#define AYANA_XATTR_META_NAME     "user.ayana.meta"
#define AYANA_XATTR_META_MAGIC    0x41594d44u /* "AYMD" */

#define AYANA_META_F_HAS_UID      (1u << 0)
#define AYANA_META_F_HAS_GID      (1u << 1)
#define AYANA_META_F_HAS_MODE     (1u << 2)
#define AYANA_META_F_HAS_RDEV     (1u << 3)

struct ayana_xattr_meta {
  uint32_t magic;
  uint32_t flags;
  uint32_t uid;
  uint32_t gid;
  uint32_t mode;
  uint32_t rdev_major;
  uint32_t rdev_minor;
  uint32_t pad;
};

struct ayana_creds {
  uint32_t lock;
  uint32_t ns_id;
  uint32_t real_uid; /* Android app uid (mapped <-> virtual 0) */
  uint32_t real_gid; /* Android app gid (mapped <-> virtual 0) */
  uint32_t ruid;
  uint32_t euid;
  uint32_t suid;
  uint32_t fsuid;
  uint32_t rgid;
  uint32_t egid;
  uint32_t sgid;
  uint32_t fsgid;
  uint32_t ngroups;
  uint32_t keep_caps;
  uint32_t groups[AYANA_MAX_GROUPS];
  uint64_t cap_eff;
  uint64_t cap_prm;
  uint64_t cap_inh;
  uint64_t cap_bnd;
  uint64_t cap_amb;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_xattr_meta) == 32, "xattr_meta size");
_Static_assert(sizeof(struct ayana_cap_header) == 8, "cap_header size");
_Static_assert(sizeof(struct ayana_cap_data) == 12, "cap_data size");
#endif

void ayana_creds_init(struct ayana_creds *c,
                      uint32_t real_uid, uint32_t real_gid,
                      uint32_t virt_uid, uint32_t virt_gid);

void ayana_creds_post_fork(struct ayana_creds *c);

int  ayana_creds_has_cap(const struct ayana_creds *c, uint32_t cap);

int  ayana_creds_in_group(const struct ayana_creds *c, uint32_t gid);

long ayana_creds_setuid(struct ayana_creds *c, uint32_t uid);
long ayana_creds_setgid(struct ayana_creds *c, uint32_t gid);
long ayana_creds_setreuid(struct ayana_creds *c, uint32_t ruid, uint32_t euid);
long ayana_creds_setregid(struct ayana_creds *c, uint32_t rgid, uint32_t egid);
long ayana_creds_setresuid(struct ayana_creds *c, uint32_t ruid, uint32_t euid, uint32_t suid);
long ayana_creds_setresgid(struct ayana_creds *c, uint32_t rgid, uint32_t egid, uint32_t sgid);
long ayana_creds_setfsuid(struct ayana_creds *c, uint32_t fsuid);
long ayana_creds_setfsgid(struct ayana_creds *c, uint32_t fsgid);

long ayana_creds_getresuid(const struct ayana_creds *c, struct ayana_thread *t,
                           void *ru, void *eu, void *su);
long ayana_creds_getresgid(const struct ayana_creds *c, struct ayana_thread *t,
                           void *rg, void *eg, void *sg);

long ayana_creds_getgroups(const struct ayana_creds *c, struct ayana_thread *t,
                           long size, void *user_list);
long ayana_creds_setgroups(struct ayana_creds *c, struct ayana_thread *t,
                           long size, const void *user_list);

long ayana_creds_capget(const struct ayana_creds *c, struct ayana_thread *t,
                        void *user_hdr, void *user_data);
long ayana_creds_capset(struct ayana_creds *c, struct ayana_thread *t,
                        void *user_hdr, const void *user_data);

/* DAC permission check (want_rwx: 4=R, 2=W, 1=X). Returns 0 or -EACCES. */
int  ayana_dac_check(const struct ayana_creds *c,
                     uint32_t file_uid, uint32_t file_gid, uint32_t file_mode,
                     uint32_t want_rwx);

/* Apply virtual S_ISUID / S_ISGID bits on execve (honouring no_new_privs).
 * Writes *out_set_secure = 1 if effective credentials changed. */
void ayana_creds_apply_exec(struct ayana_creds *c,
                            uint32_t file_uid, uint32_t file_gid, uint32_t file_mode,
                            uint32_t no_new_privs, int *out_set_secure);

/* Compute real on-disk mode ensuring app retains full access (3.2: >= 0600 file,
 * >= 0700 dir). Returns 1 if virtual mode differs and must be stored in xattr. */
int  ayana_disk_mode_for_virt(uint32_t virt_mode, int is_dir, uint32_t *out_disk_mode);

/* Read/write user.ayana.meta xattr via gate (by path or fd). Returns 1 if valid
 * metadata was read, 0 if absent/unsupported, <0 on write error. */
int  ayana_meta_get_path(ayana_gate_fn gate, long nr_lgetxattr,
                         const char *real_path, struct ayana_xattr_meta *out);
int  ayana_meta_get_fd(ayana_gate_fn gate, long nr_fgetxattr,
                       int fd, struct ayana_xattr_meta *out);
long ayana_meta_set_path(ayana_gate_fn gate, long nr_lsetxattr,
                         const char *real_path, const struct ayana_xattr_meta *meta);
long ayana_meta_set_fd(ayana_gate_fn gate, long nr_fsetxattr,
                       int fd, const struct ayana_xattr_meta *meta);

/* Patch Linux aarch64 struct stat / struct statx with virtual uid/gid/mode/rdev. */
void ayana_stat_patch_aarch64(void *stat_buf, uint32_t real_uid, uint32_t real_gid,
                              const struct ayana_xattr_meta *meta_opt, int is_shared_storage);
void ayana_statx_patch(void *statx_buf, uint32_t real_uid, uint32_t real_gid,
                       const struct ayana_xattr_meta *meta_opt, int is_shared_storage);

#endif /* AYANA_NS_USER_H */
