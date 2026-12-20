/*
 * Virtual User namespace: credentials, capabilities, xattr metadata, DAC checks
 * (execution-model 3.2, decisions C21, C31).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/ns_user.h"
#include "ayana/util.h"

#define E_PERM  1
#define E_ACCES 13
#define E_FAULT 14
#define E_INVAL 22

#define NOCHANGE_ID 0xffffffffu

#define S_IFMT_V   0170000u
#define S_IFDIR_V  0040000u
#define S_IFCHR_V  0020000u
#define S_IFBLK_V  0060000u
#define S_ISUID_V  0004000u
#define S_ISGID_V  0002000u

/* Linux aarch64 struct stat offsets (asm-generic/stat.h). */
#define STAT64_MODE_OFF 16u
#define STAT64_UID_OFF  24u
#define STAT64_GID_OFF  28u
#define STAT64_RDEV_OFF 32u

/* Linux struct statx offsets (uapi/linux/stat.h). */
#define STATX_UID_OFF        20u
#define STATX_GID_OFF        24u
#define STATX_MODE_OFF       28u
#define STATX_RDEV_MAJ_OFF   128u
#define STATX_RDEV_MIN_OFF   132u

static inline void u_lock(struct ayana_creds *c) {
  while (__atomic_exchange_n(&c->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
}

static inline void u_unlock(struct ayana_creds *c) {
  __atomic_store_n(&c->lock, 0u, __ATOMIC_RELEASE);
}

void ayana_creds_init(struct ayana_creds *c,
                      uint32_t real_uid, uint32_t real_gid,
                      uint32_t virt_uid, uint32_t virt_gid) {
  if (!c) return;
  ayana_memset(c, 0, sizeof(*c));
  c->ns_id = 1u;
  c->real_uid = real_uid;
  c->real_gid = real_gid;
  c->ruid = c->euid = c->suid = c->fsuid = virt_uid;
  c->rgid = c->egid = c->sgid = c->fsgid = virt_gid;
  c->ngroups = 1u;
  c->groups[0] = virt_gid;
  c->cap_bnd = AYANA_CAP_FULL_MASK;
  if (virt_uid == 0u) {
    c->cap_eff = AYANA_CAP_FULL_MASK;
    c->cap_prm = AYANA_CAP_FULL_MASK;
  }
}

void ayana_creds_post_fork(struct ayana_creds *c) {
  if (!c) return;
  __atomic_store_n(&c->lock, 0u, __ATOMIC_RELEASE);
}

int ayana_creds_has_cap(const struct ayana_creds *c, uint32_t cap) {
  if (!c || cap >= 64u) return 0;
  return ((c->cap_eff >> cap) & 1ULL) ? 1 : 0;
}

int ayana_creds_in_group(const struct ayana_creds *c, uint32_t gid) {
  if (!c) return 0;
  if (c->egid == gid || c->fsgid == gid) return 1;
  uint32_t n = c->ngroups;
  if (n > AYANA_MAX_GROUPS) n = AYANA_MAX_GROUPS;
  for (uint32_t i = 0; i < n; i++) {
    if (c->groups[i] == gid) return 1;
  }
  return 0;
}

static void adjust_caps_on_uid_change(struct ayana_creds *c,
                                      uint32_t old_ruid, uint32_t old_euid, uint32_t old_suid) {
  int was_any_root = (old_ruid == 0u || old_euid == 0u || old_suid == 0u);
  int now_all_nonroot = (c->ruid != 0u && c->euid != 0u && c->suid != 0u);
  if (was_any_root && now_all_nonroot && !c->keep_caps) {
    c->cap_prm = 0ULL;
    c->cap_eff = 0ULL;
    c->cap_amb = 0ULL;
  } else if (old_euid == 0u && c->euid != 0u) {
    c->cap_eff = 0ULL;
  } else if (old_euid != 0u && c->euid == 0u) {
    c->cap_eff = c->cap_prm;
  }
}

long ayana_creds_setuid(struct ayana_creds *c, uint32_t uid) {
  if (!c || uid == NOCHANGE_ID) return -E_INVAL;
  u_lock(c);
  uint32_t oru = c->ruid, oeu = c->euid, osu = c->suid;
  if (ayana_creds_has_cap(c, AYANA_CAP_SETUID)) {
    c->ruid = c->euid = c->suid = c->fsuid = uid;
  } else if (uid == c->ruid || uid == c->suid) {
    c->euid = c->fsuid = uid;
  } else {
    u_unlock(c);
    return -E_PERM;
  }
  adjust_caps_on_uid_change(c, oru, oeu, osu);
  u_unlock(c);
  return 0;
}

long ayana_creds_setgid(struct ayana_creds *c, uint32_t gid) {
  if (!c || gid == NOCHANGE_ID) return -E_INVAL;
  u_lock(c);
  if (ayana_creds_has_cap(c, AYANA_CAP_SETGID)) {
    c->rgid = c->egid = c->sgid = c->fsgid = gid;
  } else if (gid == c->rgid || gid == c->sgid) {
    c->egid = c->fsgid = gid;
  } else {
    u_unlock(c);
    return -E_PERM;
  }
  u_unlock(c);
  return 0;
}

long ayana_creds_setreuid(struct ayana_creds *c, uint32_t ruid, uint32_t euid) {
  if (!c) return -E_INVAL;
  u_lock(c);
  uint32_t oru = c->ruid, oeu = c->euid, osu = c->suid;
  int priv = ayana_creds_has_cap(c, AYANA_CAP_SETUID);
  if (!priv) {
    if (ruid != NOCHANGE_ID && ruid != oru && ruid != oeu) { u_unlock(c); return -E_PERM; }
    if (euid != NOCHANGE_ID && euid != oru && euid != oeu && euid != osu) { u_unlock(c); return -E_PERM; }
  }
  if (ruid != NOCHANGE_ID) c->ruid = ruid;
  if (euid != NOCHANGE_ID) c->euid = euid;
  if (ruid != NOCHANGE_ID || (euid != NOCHANGE_ID && euid != oru)) c->suid = c->euid;
  c->fsuid = c->euid;
  adjust_caps_on_uid_change(c, oru, oeu, osu);
  u_unlock(c);
  return 0;
}

long ayana_creds_setregid(struct ayana_creds *c, uint32_t rgid, uint32_t egid) {
  if (!c) return -E_INVAL;
  u_lock(c);
  uint32_t org = c->rgid, oeg = c->egid, osg = c->sgid;
  int priv = ayana_creds_has_cap(c, AYANA_CAP_SETGID);
  if (!priv) {
    if (rgid != NOCHANGE_ID && rgid != org && rgid != oeg) { u_unlock(c); return -E_PERM; }
    if (egid != NOCHANGE_ID && egid != org && egid != oeg && egid != osg) { u_unlock(c); return -E_PERM; }
  }
  if (rgid != NOCHANGE_ID) c->rgid = rgid;
  if (egid != NOCHANGE_ID) c->egid = egid;
  if (rgid != NOCHANGE_ID || (egid != NOCHANGE_ID && egid != org)) c->sgid = c->egid;
  c->fsgid = c->egid;
  u_unlock(c);
  return 0;
}

long ayana_creds_setresuid(struct ayana_creds *c, uint32_t ruid, uint32_t euid, uint32_t suid) {
  if (!c) return -E_INVAL;
  u_lock(c);
  uint32_t oru = c->ruid, oeu = c->euid, osu = c->suid;
  if (!ayana_creds_has_cap(c, AYANA_CAP_SETUID)) {
    if (ruid != NOCHANGE_ID && ruid != oru && ruid != oeu && ruid != osu) { u_unlock(c); return -E_PERM; }
    if (euid != NOCHANGE_ID && euid != oru && euid != oeu && euid != osu) { u_unlock(c); return -E_PERM; }
    if (suid != NOCHANGE_ID && suid != oru && suid != oeu && suid != osu) { u_unlock(c); return -E_PERM; }
  }
  if (ruid != NOCHANGE_ID) c->ruid = ruid;
  if (euid != NOCHANGE_ID) c->euid = euid;
  if (suid != NOCHANGE_ID) c->suid = suid;
  c->fsuid = c->euid;
  adjust_caps_on_uid_change(c, oru, oeu, osu);
  u_unlock(c);
  return 0;
}

long ayana_creds_setresgid(struct ayana_creds *c, uint32_t rgid, uint32_t egid, uint32_t sgid) {
  if (!c) return -E_INVAL;
  u_lock(c);
  uint32_t org = c->rgid, oeg = c->egid, osg = c->sgid;
  if (!ayana_creds_has_cap(c, AYANA_CAP_SETGID)) {
    if (rgid != NOCHANGE_ID && rgid != org && rgid != oeg && rgid != osg) { u_unlock(c); return -E_PERM; }
    if (egid != NOCHANGE_ID && egid != org && egid != oeg && egid != osg) { u_unlock(c); return -E_PERM; }
    if (sgid != NOCHANGE_ID && sgid != org && sgid != oeg && sgid != osg) { u_unlock(c); return -E_PERM; }
  }
  if (rgid != NOCHANGE_ID) c->rgid = rgid;
  if (egid != NOCHANGE_ID) c->egid = egid;
  if (sgid != NOCHANGE_ID) c->sgid = sgid;
  c->fsgid = c->egid;
  u_unlock(c);
  return 0;
}

long ayana_creds_setfsuid(struct ayana_creds *c, uint32_t fsuid) {
  if (!c) return -E_INVAL;
  u_lock(c);
  uint32_t old = c->fsuid;
  if (fsuid != NOCHANGE_ID) {
    if (ayana_creds_has_cap(c, AYANA_CAP_SETUID) ||
        fsuid == c->ruid || fsuid == c->euid || fsuid == c->suid || fsuid == c->fsuid) {
      c->fsuid = fsuid;
    }
  }
  u_unlock(c);
  return (long)old;
}

long ayana_creds_setfsgid(struct ayana_creds *c, uint32_t fsgid) {
  if (!c) return -E_INVAL;
  u_lock(c);
  uint32_t old = c->fsgid;
  if (fsgid != NOCHANGE_ID) {
    if (ayana_creds_has_cap(c, AYANA_CAP_SETGID) ||
        fsgid == c->rgid || fsgid == c->egid || fsgid == c->sgid || fsgid == c->fsgid) {
      c->fsgid = fsgid;
    }
  }
  u_unlock(c);
  return (long)old;
}

long ayana_creds_getresuid(const struct ayana_creds *c, struct ayana_thread *t,
                           void *ru, void *eu, void *su) {
  if (!c || !t || !t->ops) return -E_INVAL;
  uint32_t v0 = c->ruid, v1 = c->euid, v2 = c->suid;
  if (ru && t->ops->copy_to_user(ru, &v0, 4u) < 0) return -E_FAULT;
  if (eu && t->ops->copy_to_user(eu, &v1, 4u) < 0) return -E_FAULT;
  if (su && t->ops->copy_to_user(su, &v2, 4u) < 0) return -E_FAULT;
  return 0;
}

long ayana_creds_getresgid(const struct ayana_creds *c, struct ayana_thread *t,
                           void *rg, void *eg, void *sg) {
  if (!c || !t || !t->ops) return -E_INVAL;
  uint32_t v0 = c->rgid, v1 = c->egid, v2 = c->sgid;
  if (rg && t->ops->copy_to_user(rg, &v0, 4u) < 0) return -E_FAULT;
  if (eg && t->ops->copy_to_user(eg, &v1, 4u) < 0) return -E_FAULT;
  if (sg && t->ops->copy_to_user(sg, &v2, 4u) < 0) return -E_FAULT;
  return 0;
}

long ayana_creds_getgroups(const struct ayana_creds *c, struct ayana_thread *t,
                           long size, void *user_list) {
  if (!c || !t || !t->ops || size < 0) return -E_INVAL;
  uint32_t n = c->ngroups;
  if (n > AYANA_MAX_GROUPS) n = AYANA_MAX_GROUPS;
  if (size == 0) return (long)n;
  if ((uint64_t)size < (uint64_t)n) return -E_INVAL;
  if (n > 0u) {
    long cr = t->ops->copy_to_user(user_list, c->groups, (uint64_t)n * sizeof(uint32_t));
    if (cr < 0) return cr;
  }
  return (long)n;
}

long ayana_creds_setgroups(struct ayana_creds *c, struct ayana_thread *t,
                           long size, const void *user_list) {
  if (!c || !t || !t->ops) return -E_INVAL;
  if (!ayana_creds_has_cap(c, AYANA_CAP_SETGID)) return -E_PERM;
  if (size < 0 || (uint64_t)size > AYANA_MAX_GROUPS) return -E_INVAL;
  uint32_t tmp[AYANA_MAX_GROUPS];
  if (size > 0) {
    long cr = t->ops->copy_from_user(tmp, user_list, (uint64_t)size * sizeof(uint32_t));
    if (cr < 0) return cr;
  }
  u_lock(c);
  c->ngroups = (uint32_t)size;
  if (size > 0) ayana_memcpy(c->groups, tmp, (size_t)size * sizeof(uint32_t));
  u_unlock(c);
  return 0;
}

long ayana_creds_capget(const struct ayana_creds *c, struct ayana_thread *t,
                        void *user_hdr, void *user_data) {
  if (!c || !t || !t->ops || !user_hdr) return -E_FAULT;
  struct ayana_cap_header hdr;
  long cr = t->ops->copy_from_user(&hdr, user_hdr, sizeof(hdr));
  if (cr < 0) return cr;
  if (hdr.version != AYANA_LINUX_CAP_VER_3) {
    hdr.version = AYANA_LINUX_CAP_VER_3;
    t->ops->copy_to_user(user_hdr, &hdr, sizeof(hdr));
    return user_data ? -E_INVAL : 0;
  }
  if (!user_data) return 0;
  struct ayana_cap_data out[2];
  out[0].effective   = (uint32_t)(c->cap_eff & 0xffffffffu);
  out[0].permitted   = (uint32_t)(c->cap_prm & 0xffffffffu);
  out[0].inheritable = (uint32_t)(c->cap_inh & 0xffffffffu);
  out[1].effective   = (uint32_t)(c->cap_eff >> 32);
  out[1].permitted   = (uint32_t)(c->cap_prm >> 32);
  out[1].inheritable = (uint32_t)(c->cap_inh >> 32);
  cr = t->ops->copy_to_user(user_data, out, sizeof(out));
  return cr < 0 ? cr : 0;
}

long ayana_creds_capset(struct ayana_creds *c, struct ayana_thread *t,
                        void *user_hdr, const void *user_data) {
  if (!c || !t || !t->ops || !user_hdr || !user_data) return -E_FAULT;
  struct ayana_cap_header hdr;
  long cr = t->ops->copy_from_user(&hdr, user_hdr, sizeof(hdr));
  if (cr < 0) return cr;
  if (hdr.version != AYANA_LINUX_CAP_VER_3) {
    hdr.version = AYANA_LINUX_CAP_VER_3;
    t->ops->copy_to_user(user_hdr, &hdr, sizeof(hdr));
    return -E_INVAL;
  }
  struct ayana_cap_data in[2];
  cr = t->ops->copy_from_user(in, user_data, sizeof(in));
  if (cr < 0) return cr;
  uint64_t eff = ((uint64_t)in[1].effective << 32) | (uint64_t)in[0].effective;
  uint64_t prm = ((uint64_t)in[1].permitted << 32) | (uint64_t)in[0].permitted;
  uint64_t inh = ((uint64_t)in[1].inheritable << 32) | (uint64_t)in[0].inheritable;
  eff &= AYANA_CAP_FULL_MASK;
  prm &= AYANA_CAP_FULL_MASK;
  inh &= AYANA_CAP_FULL_MASK;

  u_lock(c);
  /* Linux capset rules: new permitted <= old permitted, new effective <= new permitted,
   * and new inheritable <= old inheritable | old permitted (or bounded by cap_bnd). */
  if ((prm & ~c->cap_prm) != 0ULL || (eff & ~prm) != 0ULL ||
      (inh & ~(c->cap_inh | c->cap_prm)) != 0ULL) {
    u_unlock(c);
    return -E_PERM;
  }
  c->cap_eff = eff;
  c->cap_prm = prm;
  c->cap_inh = inh;
  c->cap_amb &= (prm & inh);
  u_unlock(c);
  return 0;
}

int ayana_dac_check(const struct ayana_creds *c,
                    uint32_t file_uid, uint32_t file_gid, uint32_t file_mode,
                    uint32_t want_rwx) {
  if (!c || (want_rwx & 7u) == 0u) return 0;
  uint32_t want = want_rwx & 7u;
  int is_dir = ((file_mode & S_IFMT_V) == S_IFDIR_V) ? 1 : 0;

  if (ayana_creds_has_cap(c, AYANA_CAP_DAC_OVERRIDE)) {
    if (is_dir || (want & 1u) == 0u || (file_mode & 0111u) != 0u) return 0;
  }
  if ((want & 2u) == 0u && ayana_creds_has_cap(c, AYANA_CAP_DAC_READ_SEARCH)) {
    if (is_dir || (want & 1u) == 0u) return 0;
  }

  uint32_t bits;
  if (c->fsuid == file_uid) {
    bits = (file_mode >> 6) & 7u;
  } else if (ayana_creds_in_group(c, file_gid)) {
    bits = (file_mode >> 3) & 7u;
  } else {
    bits = file_mode & 7u;
  }
  return ((bits & want) == want) ? 0 : -E_ACCES;
}

void ayana_creds_apply_exec(struct ayana_creds *c,
                            uint32_t file_uid, uint32_t file_gid, uint32_t file_mode,
                            uint32_t no_new_privs, int *out_set_secure) {
  if (out_set_secure) *out_set_secure = 0;
  if (!c) return;
  uint32_t new_euid = c->euid;
  uint32_t new_egid = c->egid;

  if (!no_new_privs) {
    if ((file_mode & S_ISUID_V) != 0u) new_euid = file_uid;
    if ((file_mode & S_ISGID_V) != 0u && (file_mode & 0010u) != 0u) new_egid = file_gid;
  }

  int changed = (new_euid != c->euid || new_egid != c->egid);
  c->euid = c->suid = c->fsuid = new_euid;
  c->egid = c->sgid = c->fsgid = new_egid;

  if (c->euid == 0u) {
    c->cap_prm = c->cap_bnd;
    c->cap_eff = c->cap_prm;
  } else {
    c->cap_prm = c->cap_amb;
    c->cap_eff = c->cap_amb;
  }
  if (changed && out_set_secure) *out_set_secure = 1;
}

int ayana_disk_mode_for_virt(uint32_t virt_mode, int is_dir, uint32_t *out_disk_mode) {
  uint32_t req = is_dir ? 0700u : 0600u;
  uint32_t perm = virt_mode & 07777u;
  uint32_t disk = (perm & 00777u) | req;
  if (out_disk_mode) *out_disk_mode = disk;
  return (disk != perm) ? 1 : 0;
}

int ayana_meta_get_path(ayana_gate_fn gate, long nr_lgetxattr,
                        const char *real_path, struct ayana_xattr_meta *out) {
  if (!gate || !real_path || !out) return 0;
  struct ayana_xattr_meta tmp;
  long r = gate(nr_lgetxattr, (long)(uintptr_t)real_path,
                (long)(uintptr_t)AYANA_XATTR_META_NAME,
                (long)(uintptr_t)&tmp, (long)sizeof(tmp), 0, 0);
  if (r != (long)sizeof(tmp) || tmp.magic != AYANA_XATTR_META_MAGIC) return 0;
  *out = tmp;
  return 1;
}

int ayana_meta_get_fd(ayana_gate_fn gate, long nr_fgetxattr,
                      int fd, struct ayana_xattr_meta *out) {
  if (!gate || fd < 0 || !out) return 0;
  struct ayana_xattr_meta tmp;
  long r = gate(nr_fgetxattr, fd, (long)(uintptr_t)AYANA_XATTR_META_NAME,
                (long)(uintptr_t)&tmp, (long)sizeof(tmp), 0, 0);
  if (r != (long)sizeof(tmp) || tmp.magic != AYANA_XATTR_META_MAGIC) return 0;
  *out = tmp;
  return 1;
}

long ayana_meta_set_path(ayana_gate_fn gate, long nr_lsetxattr,
                         const char *real_path, const struct ayana_xattr_meta *meta) {
  if (!gate || !real_path || !meta) return -E_INVAL;
  struct ayana_xattr_meta copy = *meta;
  copy.magic = AYANA_XATTR_META_MAGIC;
  return gate(nr_lsetxattr, (long)(uintptr_t)real_path,
              (long)(uintptr_t)AYANA_XATTR_META_NAME,
              (long)(uintptr_t)&copy, (long)sizeof(copy), 0, 0);
}

long ayana_meta_set_fd(ayana_gate_fn gate, long nr_fsetxattr,
                       int fd, const struct ayana_xattr_meta *meta) {
  if (!gate || fd < 0 || !meta) return -E_INVAL;
  struct ayana_xattr_meta copy = *meta;
  copy.magic = AYANA_XATTR_META_MAGIC;
  return gate(nr_fsetxattr, fd, (long)(uintptr_t)AYANA_XATTR_META_NAME,
              (long)(uintptr_t)&copy, (long)sizeof(copy), 0, 0);
}

static inline uint64_t make_kdev(uint32_t maj, uint32_t min) {
  return (((uint64_t)(maj & 0xfffff000u)) << 32) |
         (((uint64_t)(maj & 0x00000fffu)) << 8)  |
         (((uint64_t)(min & 0xffffff00u)) << 12) |
         ((uint64_t)(min & 0x000000ffu));
}

void ayana_stat_patch_aarch64(void *stat_buf, uint32_t real_uid, uint32_t real_gid,
                              const struct ayana_xattr_meta *meta_opt, int is_shared_storage) {
  if (!stat_buf) return;
  uint8_t *b = (uint8_t *)stat_buf;
  uint32_t uid = 0u, gid = 0u, mode = 0u;
  ayana_memcpy(&uid, b + STAT64_UID_OFF, 4u);
  ayana_memcpy(&gid, b + STAT64_GID_OFF, 4u);
  ayana_memcpy(&mode, b + STAT64_MODE_OFF, 4u);

  if (is_shared_storage) {
    uid = 0u;
    gid = 0u;
  } else {
    if (uid == real_uid) uid = 0u;
    if (gid == real_gid) gid = 0u;
    if (meta_opt && meta_opt->magic == AYANA_XATTR_META_MAGIC) {
      if (meta_opt->flags & AYANA_META_F_HAS_UID) uid = meta_opt->uid;
      if (meta_opt->flags & AYANA_META_F_HAS_GID) gid = meta_opt->gid;
      if (meta_opt->flags & AYANA_META_F_HAS_MODE) {
        if ((meta_opt->flags & AYANA_META_F_HAS_RDEV) != 0u) {
          mode = meta_opt->mode;
        } else {
          mode = (mode & S_IFMT_V) | (meta_opt->mode & 07777u);
        }
      }
      if (meta_opt->flags & AYANA_META_F_HAS_RDEV) {
        uint64_t rdev = make_kdev(meta_opt->rdev_major, meta_opt->rdev_minor);
        ayana_memcpy(b + STAT64_RDEV_OFF, &rdev, 8u);
      }
    }
  }
  ayana_memcpy(b + STAT64_UID_OFF, &uid, 4u);
  ayana_memcpy(b + STAT64_GID_OFF, &gid, 4u);
  ayana_memcpy(b + STAT64_MODE_OFF, &mode, 4u);
}

void ayana_statx_patch(void *statx_buf, uint32_t real_uid, uint32_t real_gid,
                       const struct ayana_xattr_meta *meta_opt, int is_shared_storage) {
  if (!statx_buf) return;
  uint8_t *b = (uint8_t *)statx_buf;
  uint32_t uid = 0u, gid = 0u;
  uint16_t mode = 0u;
  ayana_memcpy(&uid, b + STATX_UID_OFF, 4u);
  ayana_memcpy(&gid, b + STATX_GID_OFF, 4u);
  ayana_memcpy(&mode, b + STATX_MODE_OFF, 2u);

  if (is_shared_storage) {
    uid = 0u;
    gid = 0u;
  } else {
    if (uid == real_uid) uid = 0u;
    if (gid == real_gid) gid = 0u;
    if (meta_opt && meta_opt->magic == AYANA_XATTR_META_MAGIC) {
      if (meta_opt->flags & AYANA_META_F_HAS_UID) uid = meta_opt->uid;
      if (meta_opt->flags & AYANA_META_F_HAS_GID) gid = meta_opt->gid;
      if (meta_opt->flags & AYANA_META_F_HAS_MODE) {
        if ((meta_opt->flags & AYANA_META_F_HAS_RDEV) != 0u) {
          mode = (uint16_t)meta_opt->mode;
        } else {
          mode = (uint16_t)((mode & S_IFMT_V) | (meta_opt->mode & 07777u));
        }
      }
      if (meta_opt->flags & AYANA_META_F_HAS_RDEV) {
        uint32_t maj = meta_opt->rdev_major, min = meta_opt->rdev_minor;
        ayana_memcpy(b + STATX_RDEV_MAJ_OFF, &maj, 4u);
        ayana_memcpy(b + STATX_RDEV_MIN_OFF, &min, 4u);
      }
    }
  }
  ayana_memcpy(b + STATX_UID_OFF, &uid, 4u);
  ayana_memcpy(b + STATX_GID_OFF, &gid, 4u);
  ayana_memcpy(b + STATX_MODE_OFF, &mode, 2u);
}
