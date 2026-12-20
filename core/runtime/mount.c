/*
 * Mount namespace table and path resolution (execution-model 3.1, 4.6).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/mount.h"
#include "ayana/util.h"

#define E_NOENT       2
#define E_BADF        9
#define E_NOMEM       12
#define E_ACCES       13
#define E_BUSY        16
#define E_EXDEV       18
#define E_INVAL       22
#define E_ROFS        30
#define E_NAMETOOLONG 36
#define E_NOSYS       38
#define E_LOOP        40

#define AT_FDCWD_V     -100L
#define AT_FDCWD_I32   (-100)
#define O_WRONLY_V     1ULL
#define O_RDWR_V       2ULL
#define O_CREAT_V      0100ULL
#define O_TRUNC_V      01000ULL
/* Open-flag values follow the ABI of the architecture being built: the flags
 * reaching this file come from that ABI (guest syscall args on device, host
 * constants in tests), and openat2 rejects any unknown bit with EINVAL. */
#if defined(__x86_64__)
#define O_DIRECTORY_V  0200000ULL
#define O_NOFOLLOW_V   0400000ULL
#define O_TMPFILE_V    020200000ULL   /* __O_TMPFILE | O_DIRECTORY */
#else /* aarch64 (asm-generic fcntl layout) */
#define O_DIRECTORY_V  040000ULL
#define O_NOFOLLOW_V   0100000ULL
#define O_TMPFILE_V    020040000ULL   /* __O_TMPFILE | O_DIRECTORY */
#endif
#define O_CLOEXEC_V    02000000ULL
#define O_PATH_V       010000000ULL

static inline void mnt_lock(struct ayana_mount_table *mt) {
  while (__atomic_exchange_n(&mt->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
}

static inline void mnt_unlock(struct ayana_mount_table *mt) {
  __atomic_store_n(&mt->lock, 0u, __ATOMIC_RELEASE);
}

static size_t copy_trim_slash(char *dst, size_t cap, const char *src) {
  if (!dst || cap == 0u) return 0u;
  if (!src || src[0] == '\0') { dst[0] = '\0'; return 0u; }
  size_t n = ayana_strnlen(src, cap - 1u);
  while (n > 1u && src[n - 1u] == '/') n--;
  ayana_memcpy(dst, src, n);
  dst[n] = '\0';
  return n;
}

static int prefix_match(const char *path, const char *prefix, size_t plen) {
  if (plen == 1u && prefix[0] == '/') return path[0] == '/';
  if (ayana_strncmp(path, prefix, plen) != 0) return 0;
  return (path[plen] == '\0' || path[plen] == '/') ? 1 : 0;
}

void ayana_mount_init(struct ayana_mount_table *mt,
                      const char *root_real,
                      const char *root_kreal,
                      int32_t root_fd) {
  if (!mt) return;
  ayana_memset(mt, 0, sizeof(*mt));
  mt->root_fd = root_fd;
  mt->chroot_prefix[0] = '/';
  mt->chroot_prefix[1] = '\0';
  for (uint32_t i = 0; i < AYANA_MAX_MOUNTS; i++) mt->rows[i].dir_fd = -1;

  if (!root_real || root_real[0] == '\0') {
    mt->active_ns = 0u;
    return;
  }

  copy_trim_slash(mt->root_real, sizeof(mt->root_real), root_real);
  if (root_kreal && root_kreal[0] != '\0') {
    copy_trim_slash(mt->root_kreal, sizeof(mt->root_kreal), root_kreal);
  } else {
    copy_trim_slash(mt->root_kreal, sizeof(mt->root_kreal), mt->root_real);
  }
  mt->active_ns = 1u;

  /* Default container mount layout (execution-model 3.1, 4.6). */
  ayana_mount_add(mt, "/", mt->root_real, AYANA_MNT_DIR, 0u, root_fd);
  ayana_mount_add(mt, "/proc", "/proc", AYANA_MNT_PASSTHROUGH, AYANA_MNT_F_TRIPWIRE, -1);
  ayana_mount_add(mt, "/sys", "/sys", AYANA_MNT_PASSTHROUGH, AYANA_MNT_F_TRIPWIRE, -1);
  ayana_mount_add(mt, "/dev", "/dev", AYANA_MNT_PASSTHROUGH, AYANA_MNT_F_TRIPWIRE, -1);
  ayana_mount_add(mt, "/system", "/system", AYANA_MNT_PASSTHROUGH, 0u, -1);
  ayana_mount_add(mt, "/apex", "/apex", AYANA_MNT_PASSTHROUGH, 0u, -1);
  ayana_mount_add(mt, "/vendor", "/vendor", AYANA_MNT_PASSTHROUGH, 0u, -1);
  ayana_mount_add(mt, "/storage", "/storage", AYANA_MNT_PASSTHROUGH,
                  AYANA_MNT_F_TRIPWIRE | AYANA_MNT_F_SHARED_STORAGE, -1);
  ayana_mount_add(mt, "/sdcard", "/sdcard", AYANA_MNT_PASSTHROUGH,
                  AYANA_MNT_F_SHARED_STORAGE, -1);
  mt->has_runtime_mounts = 0u;
}

void ayana_mount_post_fork(struct ayana_mount_table *mt) {
  if (!mt) return;
  __atomic_store_n(&mt->lock, 0u, __ATOMIC_RELEASE);
}

static size_t trim_len(const char *s, size_t max_len) {
  size_t n = ayana_strnlen(s, max_len);
  while (n > 1u && s[n - 1u] == '/') n--;
  return n;
}

long ayana_mount_add(struct ayana_mount_table *mt,
                     const char *vprefix,
                     const char *real_path,
                     uint32_t kind,
                     uint32_t flags,
                     int32_t dir_fd) {
  if (!mt || !vprefix || vprefix[0] != '/' || !real_path) return -E_INVAL;
  size_t vlen = trim_len(vprefix, AYANA_MOUNT_VPREFIX_MAX - 1u);

  mnt_lock(mt);
  int slot = -1;
  for (uint32_t i = 0; i < AYANA_MAX_MOUNTS; i++) {
    if (mt->rows[i].active &&
        ayana_strlen(mt->rows[i].vprefix) == vlen &&
        ayana_memcmp(mt->rows[i].vprefix, vprefix, vlen) == 0) {
      slot = (int)i;
      break;
    }
    if (!mt->rows[i].active && slot < 0) slot = (int)i;
  }
  if (slot < 0) {
    mnt_unlock(mt);
    return -E_NOMEM;
  }
  struct ayana_mount_row *r = &mt->rows[slot];
  if (!r->active) mt->count++;
  r->active = 1u;
  r->kind = kind;
  r->flags = flags;
  r->dir_fd = dir_fd;
  copy_trim_slash(r->vprefix, sizeof(r->vprefix), vprefix);
  copy_trim_slash(r->real_path, sizeof(r->real_path), real_path);
  if ((flags & AYANA_MNT_F_RUNTIME) != 0u) mt->has_runtime_mounts = 1u;
  mnt_unlock(mt);
  return 0;
}

long ayana_mount_remove_ex(struct ayana_mount_table *mt, const char *vprefix,
                           int32_t *out_dir_fd) {
  if (out_dir_fd) *out_dir_fd = -1;
  if (!mt || !vprefix || vprefix[0] != '/') return -E_INVAL;
  size_t vlen = trim_len(vprefix, AYANA_MOUNT_VPREFIX_MAX - 1u);
  if (vlen == 1u && vprefix[0] == '/') return -E_BUSY;

  mnt_lock(mt);
  for (uint32_t i = 0; i < AYANA_MAX_MOUNTS; i++) {
    if (mt->rows[i].active &&
        ayana_strlen(mt->rows[i].vprefix) == vlen &&
        ayana_memcmp(mt->rows[i].vprefix, vprefix, vlen) == 0) {
      int32_t old_fd = mt->rows[i].dir_fd;
      mt->rows[i].active = 0u;
      mt->rows[i].dir_fd = -1;
      if (mt->count > 0u) mt->count--;
      uint32_t any_runtime = 0u;
      for (uint32_t j = 0; j < AYANA_MAX_MOUNTS; j++) {
        if (mt->rows[j].active && (mt->rows[j].flags & AYANA_MNT_F_RUNTIME) != 0u) {
          any_runtime = 1u;
          break;
        }
      }
      mt->has_runtime_mounts = any_runtime;
      mnt_unlock(mt);
      if (out_dir_fd) *out_dir_fd = old_fd;
      return 0;
    }
  }
  mnt_unlock(mt);
  return -E_INVAL;
}

long ayana_mount_remove(struct ayana_mount_table *mt, const char *vprefix) {
  return ayana_mount_remove_ex(mt, vprefix, NULL);
}

int ayana_mount_is_mountpoint(const struct ayana_mount_table *mt, const char *norm_vpath) {
  if (!mt || !mt->active_ns || !norm_vpath || norm_vpath[0] != '/') return 0;
  if (norm_vpath[1] == '\0') return 1;
  for (uint32_t i = 0; i < AYANA_MAX_MOUNTS; i++) {
    if (!mt->rows[i].active) continue;
    if (ayana_strcmp(mt->rows[i].vprefix, norm_vpath) == 0) return 1;
  }
  return 0;
}

static long append_norm_components(const char *src, char *out, uint32_t out_cap,
                                   uint32_t *pos, uint32_t min_pos) {
  const char *p = src;
  while (*p) {
    while (*p == '/') p++;
    if (!*p) break;
    const char *start = p;
    while (*p && *p != '/') p++;
    uint32_t clen = (uint32_t)(p - start);
    if (clen == 1u && start[0] == '.') {
      continue;
    }
    if (clen == 2u && start[0] == '.' && start[1] == '.') {
      if (*pos > min_pos) {
        while (*pos > min_pos && out[*pos - 1u] != '/') (*pos)--;
        if (*pos > min_pos) (*pos)--;
      }
      continue;
    }
    if (*pos + 1u + clen + 1u > out_cap) return -E_NAMETOOLONG;
    if (*pos == 0u || out[*pos - 1u] != '/') out[(*pos)++] = '/';
    ayana_memcpy(out + *pos, start, clen);
    *pos += clen;
  }
  if (*pos == 0u) {
    if (out_cap < 2u) return -E_NAMETOOLONG;
    out[(*pos)++] = '/';
  }
  out[*pos] = '\0';
  return (long)(*pos);
}

long ayana_mount_normalize(const char *raw_path,
                           const char *cwd,
                           const char *chroot_prefix,
                           char *out,
                           uint32_t out_cap) {
  if (!raw_path || !out || out_cap < 2u) return -E_INVAL;
  if (raw_path[0] == '\0') return -E_NOENT;

  uint32_t min_pos = 1u;
  uint32_t pos = 0u;
  int has_chroot = (chroot_prefix && chroot_prefix[0] == '/' && chroot_prefix[1] != '\0');
  if (has_chroot) {
    long r = append_norm_components(chroot_prefix, out, out_cap, &pos, 1u);
    if (r < 0) return r;
    min_pos = pos;
  }

  if (raw_path[0] != '/') {
    if (cwd && cwd[0] == '/') {
      long r = append_norm_components(cwd, out, out_cap, &pos, min_pos);
      if (r < 0) return r;
    } else if (pos == 0u) {
      out[pos++] = '/';
      out[pos] = '\0';
    }
  }
  return append_norm_components(raw_path, out, out_cap, &pos, min_pos);
}

int ayana_mount_resolve_abs(const struct ayana_mount_table *mt,
                            const char *norm_vpath,
                            char *out_real,
                            uint32_t out_cap,
                            struct ayana_mount_match *out_match) {
  if (!mt || !mt->active_ns) return 0;
  if (!norm_vpath || norm_vpath[0] != '/' || !out_real || out_cap < 2u) return -E_INVAL;

  int best = -1;
  size_t best_len = 0u;
  for (uint32_t i = 0; i < AYANA_MAX_MOUNTS; i++) {
    if (!mt->rows[i].active) continue;
    size_t plen = ayana_strlen(mt->rows[i].vprefix);
    if (prefix_match(norm_vpath, mt->rows[i].vprefix, plen) && plen >= best_len) {
      best = (int)i;
      best_len = plen;
    }
  }
  if (best < 0) return -E_NOENT;

  const struct ayana_mount_row *r = &mt->rows[best];
  if (out_match) {
    out_match->kind = r->kind;
    out_match->flags = r->flags;
    out_match->dir_fd = r->dir_fd;
    out_match->is_root = (best_len == 1u && r->vprefix[0] == '/') ? 1u : 0u;
  }

  const char *tail = (best_len == 1u) ? norm_vpath : (norm_vpath + best_len);
  size_t rlen = ayana_strlen(r->real_path);
  size_t tlen = ayana_strlen(tail);

  if (rlen == 1u && r->real_path[0] == '/') {
    if (tlen == 0u) {
      out_real[0] = '/';
      out_real[1] = '\0';
      return 1;
    }
    if (tlen + 1u > out_cap) return -E_NAMETOOLONG;
    ayana_memcpy(out_real, tail, tlen + 1u);
    return 1;
  }

  if (tlen == 0u || (tlen == 1u && tail[0] == '/')) {
    if (rlen + 1u > out_cap) return -E_NAMETOOLONG;
    ayana_memcpy(out_real, r->real_path, rlen + 1u);
    return 1;
  }

  if (rlen + tlen + 1u > out_cap) return -E_NAMETOOLONG;
  ayana_memcpy(out_real, r->real_path, rlen);
  ayana_memcpy(out_real + rlen, tail, tlen + 1u);
  return 1;
}

static long try_strip_prefix(const char *real_path, uint32_t real_len,
                             const char *real_prefix, const char *virt_prefix,
                             char *out_virt, uint32_t out_cap) {
  size_t rplen = ayana_strlen(real_prefix);
  if (rplen == 0u || real_len < rplen) return -1;
  if (rplen == 1u && real_prefix[0] == '/') return -1;
  if (ayana_memcmp(real_path, real_prefix, rplen) != 0) return -1;
  if (real_len > rplen && real_path[rplen] != '/') return -1;

  size_t vplen = ayana_strlen(virt_prefix);
  uint32_t tail_len = real_len - (uint32_t)rplen;
  const char *tail = real_path + rplen;

  if (vplen == 1u && virt_prefix[0] == '/') {
    if (tail_len == 0u) {
      if (out_cap < 2u) return -E_NAMETOOLONG;
      out_virt[0] = '/';
      out_virt[1] = '\0';
      return 1;
    }
    if (tail_len + 1u > out_cap) return -E_NAMETOOLONG;
    ayana_memcpy(out_virt, tail, tail_len);
    out_virt[tail_len] = '\0';
    return (long)tail_len;
  }

  if (vplen + tail_len + 1u > out_cap) return -E_NAMETOOLONG;
  ayana_memcpy(out_virt, virt_prefix, vplen);
  if (tail_len > 0u) ayana_memcpy(out_virt + vplen, tail, tail_len);
  out_virt[vplen + tail_len] = '\0';
  return (long)(vplen + tail_len);
}

long ayana_mount_unmap_real(const struct ayana_mount_table *mt,
                            const char *real_path,
                            uint32_t real_len,
                            char *out_virt,
                            uint32_t out_cap) {
  if (!real_path || !out_virt || out_cap < 2u) return -E_INVAL;
  if (!mt || !mt->active_ns) {
    if (real_len + 1u > out_cap) return -E_NAMETOOLONG;
    ayana_memcpy(out_virt, real_path, real_len);
    out_virt[real_len] = '\0';
    return (long)real_len;
  }

  int best = -1;
  size_t best_rlen = 0u;
  for (uint32_t i = 0; i < AYANA_MAX_MOUNTS; i++) {
    if (!mt->rows[i].active || mt->rows[i].kind != AYANA_MNT_DIR) continue;
    size_t rplen = ayana_strlen(mt->rows[i].real_path);
    if (rplen > best_rlen && real_len >= rplen &&
        ayana_memcmp(real_path, mt->rows[i].real_path, rplen) == 0 &&
        (real_len == rplen || real_path[rplen] == '/')) {
      best = (int)i;
      best_rlen = rplen;
    }
  }

  long res = -1;
  if (best >= 0) {
    res = try_strip_prefix(real_path, real_len, mt->rows[best].real_path,
                           mt->rows[best].vprefix, out_virt, out_cap);
  }
  if (res < 0 && mt->root_kreal[0] != '\0') {
    res = try_strip_prefix(real_path, real_len, mt->root_kreal, "/", out_virt, out_cap);
  }
  if (res < 0) {
    if (real_len + 1u > out_cap) return -E_NAMETOOLONG;
    ayana_memcpy(out_virt, real_path, real_len);
    out_virt[real_len] = '\0';
    res = (long)real_len;
  }

  if (mt->chroot_prefix[0] == '/' && mt->chroot_prefix[1] != '\0' && res > 0) {
    size_t clen = ayana_strlen(mt->chroot_prefix);
    if ((size_t)res >= clen && ayana_memcmp(out_virt, mt->chroot_prefix, clen) == 0 &&
        ((size_t)res == clen || out_virt[clen] == '/')) {
      if ((size_t)res == clen) {
        out_virt[0] = '/';
        out_virt[1] = '\0';
        return 1;
      }
      uint32_t rem = (uint32_t)((size_t)res - clen);
      ayana_memmove(out_virt, out_virt + clen, rem + 1u);
      return (long)rem;
    }
  }
  return res;
}

static void fmt_proc_self_fd(long fd, char out[32]) {
  ayana_memcpy(out, "/proc/self/fd/", 14u);
  char d[16];
  int dt = 0;
  uint64_t uv = (uint64_t)fd;
  do { d[dt++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv > 0u && dt < 15);
  int p = 14;
  while (dt > 0) out[p++] = d[--dt];
  out[p] = '\0';
}

/* Uses sc->real as scratch so raw_path (commonly aliasing sc->tmp) is never clobbered. */
static long query_dirfd_virtual(const struct ayana_mount_table *mt,
                                long dirfd,
                                struct ayana_mount_scratch *sc,
                                ayana_gate_fn gate,
                                const struct ayana_mount_syscalls *nrs) {
  /* Sign-extend 32-bit int dirfd: on aarch64, callers passing int AT_FDCWD via
   * ldr w0 leave bits 32..63 zero (0x00000000ffffff9c instead of -100L). */
  int32_t dfd = (int32_t)dirfd;
  long n = 0;
  if (dfd == AT_FDCWD_I32) {
    n = gate(nrs->nr_getcwd, (long)(uintptr_t)sc->real, (long)sizeof(sc->real), 0, 0, 0, 0);
    if (n <= 1) return -E_NOENT;
    n--;
  } else if (dfd < 0) {
    return -E_BADF;
  } else {
    char fdp[32];
    fmt_proc_self_fd((long)dfd, fdp);
    n = gate(nrs->nr_readlinkat, AT_FDCWD_V, (long)(uintptr_t)fdp,
             (long)(uintptr_t)sc->real, (long)(sizeof(sc->real) - 1u), 0, 0);
    if (n <= 0) return n < 0 ? n : -E_BADF;
    sc->real[n] = '\0';
  }
  return ayana_mount_unmap_real(mt, sc->real, (uint32_t)n, sc->cwd, sizeof(sc->cwd));
}

int ayana_mount_resolve_at(const struct ayana_mount_table *mt,
                           long dirfd,
                           const char *raw_path,
                           struct ayana_mount_scratch *sc,
                           struct ayana_mount_match *out_match,
                           ayana_gate_fn gate,
                           const struct ayana_mount_syscalls *nrs) {
  if (!mt || !mt->active_ns) return 0;
  if (!raw_path || !sc || !gate || !nrs) return -E_INVAL;

  const char *cwd = "/";
  if (raw_path[0] != '/') {
    long cr = query_dirfd_virtual(mt, dirfd, sc, gate, nrs);
    if (cr < 0) return (int)cr;
    cwd = sc->cwd;
  }
  long nr = ayana_mount_normalize(raw_path, cwd, mt->chroot_prefix, sc->virt, sizeof(sc->virt));
  if (nr < 0) return (int)nr;
  return ayana_mount_resolve_abs(mt, sc->virt, sc->real, sizeof(sc->real), out_match);
}

static long open_opath_in_root(int32_t root_fd, const char *rel,
                               uint64_t extra_flags, char *out_buf, size_t out_cap,
                               ayana_gate_fn gate,
                               const struct ayana_mount_syscalls *nrs) {
  struct ayana_open_how how;
  how.flags = O_PATH_V | O_CLOEXEC_V | extra_flags;
  how.mode = 0ULL;
  how.resolve = AYANA_RESOLVE_IN_ROOT;
  long ofd = gate(nrs->nr_openat2, (long)root_fd, (long)(uintptr_t)rel,
                  (long)(uintptr_t)&how, (long)sizeof(how), 0, 0);
  if (ofd < 0) return ofd;
  char fdp[32];
  fmt_proc_self_fd(ofd, fdp);
  long rn = gate(nrs->nr_readlinkat, AT_FDCWD_V, (long)(uintptr_t)fdp,
                 (long)(uintptr_t)out_buf, (long)(out_cap - 1u), 0, 0);
  gate(nrs->nr_close, ofd, 0, 0, 0, 0, 0);
  if (rn <= 0) return -E_NOENT;
  out_buf[rn] = '\0';
  return rn;
}

/* Component-by-component virtual symlink resolver used whenever runtime mounts
 * are active (execution-model 4.6). Resolves symlinks strictly inside the
 * container mount table (never touching sc->tmp) so absolute symlinks stay
 * confined to rootfs and symlinks crossing into/out of runtime mounts land on
 * the right mount row and inherit its flags (e.g. MS_RDONLY). */
static int refine_with_runtime_mounts(const struct ayana_mount_table *mt,
                                      struct ayana_mount_match *m,
                                      int nofollow,
                                      struct ayana_mount_scratch *sc,
                                      ayana_gate_fn gate,
                                      const struct ayana_mount_syscalls *nrs) {
  uint32_t hops = 0u;
  size_t pos = 1u;

  while (sc->virt[pos] != '\0') {
    while (sc->virt[pos] == '/') pos++;
    if (sc->virt[pos] == '\0') break;

    size_t comp_start = pos;
    while (sc->virt[pos] != '\0' && sc->virt[pos] != '/') pos++;
    size_t comp_end = pos;
    int is_last = (sc->virt[comp_end] == '\0') ? 1 : 0;

    if (is_last && nofollow) break;

    char saved = sc->virt[comp_end];
    sc->virt[comp_end] = '\0';
    struct ayana_mount_match cm;
    int rc = ayana_mount_resolve_abs(mt, sc->virt, sc->real, sizeof(sc->real), &cm);
    sc->virt[comp_end] = saved;
    if (rc <= 0) break;

    long rn = gate(nrs->nr_readlinkat, AT_FDCWD_V, (long)(uintptr_t)sc->real,
                   (long)(uintptr_t)sc->cwd, (long)(sizeof(sc->cwd) - 1u), 0, 0);
    if (rn <= 0) continue; /* not a symlink or non-existent leaf */

    if (++hops > 40u) return -E_LOOP;
    sc->cwd[rn] = '\0';

    /* Combine symlink target (in sc->cwd) + unconsumed tail (sc->virt + comp_end)
     * into sc->real, then normalize back into sc->virt without buffer aliasing. */
    size_t tail_len = ayana_strlen(sc->virt + comp_end);
    if ((size_t)rn + tail_len + 1u > sizeof(sc->real)) return -E_NAMETOOLONG;
    ayana_memcpy(sc->real, sc->cwd, (size_t)rn);
    ayana_memcpy(sc->real + rn, sc->virt + comp_end, tail_len + 1u);

    if (sc->real[0] == '/') {
      long nr = ayana_mount_normalize(sc->real, "/", mt->chroot_prefix,
                                      sc->virt, sizeof(sc->virt));
      if (nr < 0) return (int)nr;
    } else {
      size_t plen = (comp_start > 1u) ? (comp_start - 1u) : 1u;
      if (plen >= sizeof(sc->cwd)) return -E_NAMETOOLONG;
      ayana_memcpy(sc->cwd, sc->virt, plen);
      sc->cwd[plen] = '\0';
      long nr = ayana_mount_normalize(sc->real, sc->cwd, mt->chroot_prefix,
                                      sc->virt, sizeof(sc->virt));
      if (nr < 0) return (int)nr;
    }
    pos = 1u;
  }

  int frc = ayana_mount_resolve_abs(mt, sc->virt, sc->real, sizeof(sc->real), m);
  return (frc > 0) ? 1 : frc;
}

int ayana_mount_refine_real(const struct ayana_mount_table *mt,
                            struct ayana_mount_match *m,
                            int nofollow,
                            struct ayana_mount_scratch *sc,
                            ayana_gate_fn gate,
                            const struct ayana_mount_syscalls *nrs) {
  if (!mt || !mt->active_ns || !m || !sc || !gate || !nrs) return 0;

  if (mt->has_runtime_mounts) {
    return refine_with_runtime_mounts(mt, m, nofollow, sc, gate, nrs);
  }

  if (m->kind != AYANA_MNT_DIR || !m->is_root || m->dir_fd < 0 || nrs->nr_openat2 <= 0) {
    return 0;
  }
  const char *rel = sc->virt;
  while (*rel == '/') rel++;
  if (*rel == '\0') return 0; /* root itself already points to root_real */

  /* 1. Follow mode: try resolving the full path strictly inside root_fd. */
  if (!nofollow) {
    long rn = open_opath_in_root(m->dir_fd, rel, 0ULL, sc->cwd, sizeof(sc->cwd), gate, nrs);
    if (rn > 0) {
      ayana_memcpy(sc->real, sc->cwd, (size_t)rn + 1u);
      return 1;
    }
  }

  /* 2. Nofollow mode (or non-existent leaf for create/mkdir/mknod/symlink/rename):
   * resolve the parent directory strictly inside root_fd and re-attach leaf name. */
  size_t rlen = ayana_strlen(rel);
  while (rlen > 0u && rel[rlen - 1u] == '/') rlen--;
  if (rlen == 0u) return 0;

  size_t slash = rlen;
  while (slash > 0u && rel[slash - 1u] != '/') slash--;
  if (slash == 0u) return 0; /* direct child of root: parent is already root_fd */

  size_t plen = slash - 1u;
  size_t blen = rlen - slash;
  if (plen == 0u || blen == 0u || plen >= sizeof(sc->cwd)) return 0;

  /* Stage parent relative path in sc->cwd; open_opath_in_root writes resolved
   * real parent path directly into sc->real, then we append the leaf component. */
  ayana_memcpy(sc->cwd, rel, plen);
  sc->cwd[plen] = '\0';

  long prn = open_opath_in_root(m->dir_fd, sc->cwd, O_DIRECTORY_V,
                                sc->real, sizeof(sc->real), gate, nrs);
  if (prn <= 0) {
    ayana_mount_resolve_abs(mt, sc->virt, sc->real, sizeof(sc->real), NULL);
    return 0;
  }
  if ((size_t)prn + 1u + blen + 1u > sizeof(sc->real)) {
    ayana_mount_resolve_abs(mt, sc->virt, sc->real, sizeof(sc->real), NULL);
    return 0;
  }
  if (sc->real[prn - 1] != '/') sc->real[prn++] = '/';
  ayana_memcpy(sc->real + prn, rel + slash, blen);
  sc->real[prn + (long)blen] = '\0';
  return 1;
}

long ayana_mount_open_opath(const struct ayana_mount_table *mt,
                            const struct ayana_mount_match *m,
                            int nofollow,
                            const struct ayana_mount_scratch *sc,
                            ayana_gate_fn gate,
                            const struct ayana_mount_syscalls *nrs) {
  if (!mt || !mt->active_ns || !m || !sc || !gate || !nrs) return -E_NOSYS;
  if (m->kind != AYANA_MNT_DIR || !m->is_root || m->dir_fd < 0 ||
      mt->has_runtime_mounts || nrs->nr_openat2 <= 0) {
    return -E_NOSYS;
  }
  const char *rel = sc->virt;
  while (*rel == '/') rel++;
  if (*rel == '\0') rel = ".";
  struct ayana_open_how how;
  how.flags = O_PATH_V | O_CLOEXEC_V | (nofollow ? O_NOFOLLOW_V : 0ULL);
  how.mode = 0ULL;
  how.resolve = AYANA_RESOLVE_IN_ROOT;
  return gate(nrs->nr_openat2, (long)m->dir_fd, (long)(uintptr_t)rel,
              (long)(uintptr_t)&how, (long)sizeof(how), 0, 0);
}

long ayana_mount_open(const struct ayana_mount_table *mt,
                      long dirfd,
                      const char *raw_path,
                      uint64_t flags,
                      uint64_t mode,
                      struct ayana_mount_scratch *sc,
                      ayana_gate_fn gate,
                      const struct ayana_mount_syscalls *nrs) {
  long norm_dfd = (long)(int32_t)dirfd;
  if (!mt || !mt->active_ns) {
    return gate(nrs->nr_openat, norm_dfd, (long)(uintptr_t)raw_path,
                (long)flags, (long)mode, 0, 0);
  }
  if (!sc) return -E_NOMEM;

  struct ayana_mount_match m;
  int rc = ayana_mount_resolve_at(mt, norm_dfd, raw_path, sc, &m, gate, nrs);
  if (rc < 0) return rc;

  /* When runtime mounts exist, resolve symlinks across the mount table so
   * absolute symlinks cannot escape rootfs and symlinks targeting runtime mounts
   * land on the right mount row (including MS_RDONLY enforcement). */
  if (mt->has_runtime_mounts) {
    int nf = ((flags & O_NOFOLLOW_V) != 0ULL) ? 1 : 0;
    int rrc = refine_with_runtime_mounts(mt, &m, nf, sc, gate, nrs);
    if (rrc < 0) return rrc;
  }

  if ((m.flags & AYANA_MNT_F_RDONLY) != 0u &&
      (flags & (O_WRONLY_V | O_RDWR_V | O_CREAT_V | O_TRUNC_V)) != 0ULL) {
    return -E_ROFS;
  }

  /* Fast kernel RESOLVE_IN_ROOT path for root DIR mount (section 4.6, case 2). */
  if (m.kind == AYANA_MNT_DIR && m.is_root && m.dir_fd >= 0 &&
      !mt->has_runtime_mounts && nrs->nr_openat2 > 0) {
    const char *rel = sc->virt;
    while (*rel == '/') rel++;
    if (*rel == '\0') rel = ".";
    struct ayana_open_how how;
    how.flags = flags;
    how.mode = ((flags & O_CREAT_V) || (flags & O_TMPFILE_V) == O_TMPFILE_V) ? (mode & 07777ULL) : 0ULL;
    how.resolve = AYANA_RESOLVE_IN_ROOT;
    long fd = gate(nrs->nr_openat2, (long)m.dir_fd, (long)(uintptr_t)rel,
                   (long)(uintptr_t)&how, (long)sizeof(how), 0, 0);
    if (fd >= 0) return fd;
    if (fd != -E_NOSYS && fd != -E_NOENT && fd != -E_ACCES && fd != -E_EXDEV && fd != -E_INVAL) {
      return fd;
    }
  }

  return gate(nrs->nr_openat, AT_FDCWD_V, (long)(uintptr_t)sc->real,
              (long)flags, (long)mode, 0, 0);
}
