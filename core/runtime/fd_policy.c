/*
 * Virtual RLIMIT_NOFILE and reserved runtime descriptors (4.5, B13, B23).
 */
#include "ayana/fd_policy.h"

#define E_PERM  1
#define E_BADF  9
#define E_INVAL 22
#define E_MFILE 24

void ayana_fd_policy_init(struct ayana_fd_policy *p,
                          uint64_t real_rlim_max,
                          uint64_t init_virt_cur) {
  if (!p) return;
  if (real_rlim_max < 128ULL) real_rlim_max = 128ULL;
  p->real_max = real_rlim_max;
  p->reserved_floor = (real_rlim_max > AYANA_RESERVED_FD_COUNT + 32ULL)
                          ? (real_rlim_max - AYANA_RESERVED_FD_COUNT)
                          : (real_rlim_max / 2ULL);
  p->virt_max = p->reserved_floor;
  if (init_virt_cur == 0ULL) init_virt_cur = AYANA_DEFAULT_NOFILE;
  if (init_virt_cur > p->virt_max) init_virt_cur = p->virt_max;
  p->virt_cur = init_virt_cur;
}

long ayana_fd_policy_setrlimit(struct ayana_fd_policy *p,
                               uint64_t new_cur, uint64_t new_max,
                               int is_root) {
  if (!p) return -E_INVAL;
  if (new_cur > new_max) return -E_INVAL;
  if (new_max > p->virt_max) {
    if (!is_root) return -E_PERM;
    if (new_max > p->reserved_floor) new_max = p->reserved_floor;
    if (new_cur > new_max) new_cur = new_max;
  }
  p->virt_cur = new_cur;
  p->virt_max = new_max;
  return 0;
}

long ayana_fd_check_new(const struct ayana_fd_policy *p, long fd) {
  if (!p || fd < 0) return 0;
  if ((uint64_t)fd >= p->virt_cur || (uint64_t)fd >= p->reserved_floor) {
    return -E_MFILE;
  }
  return 0;
}

long ayana_fd_check_pair(const struct ayana_fd_policy *p, int fd0, int fd1) {
  if (ayana_fd_check_new(p, (long)fd0) != 0) return -E_MFILE;
  if (ayana_fd_check_new(p, (long)fd1) != 0) return -E_MFILE;
  return 0;
}

long ayana_fd_check_dup_target(const struct ayana_fd_policy *p, long newfd) {
  if (!p || newfd < 0) return -E_BADF;
  if ((uint64_t)newfd >= p->virt_cur || (uint64_t)newfd >= p->reserved_floor) {
    return -E_BADF;
  }
  return 0;
}

long ayana_fd_check_fcntl_dup_arg(const struct ayana_fd_policy *p, long min_fd) {
  if (!p || min_fd < 0) return -E_INVAL;
  if ((uint64_t)min_fd >= p->virt_cur || (uint64_t)min_fd >= p->reserved_floor) {
    return -E_INVAL;
  }
  return 0;
}

int ayana_fd_clamp_close_range(const struct ayana_fd_policy *p,
                               uint32_t first, uint32_t last,
                               uint32_t *out_last) {
  if (!p || !out_last || first > last) return -E_INVAL;
  if (p->reserved_floor == 0ULL || (uint64_t)first >= p->reserved_floor) {
    return 0; /* completely in reserved range: no-op success */
  }
  uint64_t max_user = p->reserved_floor - 1ULL;
  *out_last = ((uint64_t)last > max_user) ? (uint32_t)max_user : last;
  return 1;
}
