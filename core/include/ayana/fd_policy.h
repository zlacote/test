/*
 * Virtual RLIMIT_NOFILE and reserved runtime descriptors (4.5, B13, B23).
 */
#ifndef AYANA_FD_POLICY_H
#define AYANA_FD_POLICY_H

#include <stdint.h>

#define AYANA_RESERVED_FD_COUNT 64u
#define AYANA_DEFAULT_NOFILE    1024ULL

struct ayana_fd_policy {
  uint64_t real_max;
  uint64_t reserved_floor;
  uint64_t virt_cur;
  uint64_t virt_max;
};

void ayana_fd_policy_init(struct ayana_fd_policy *p,
                          uint64_t real_rlim_max,
                          uint64_t init_virt_cur);

long ayana_fd_policy_setrlimit(struct ayana_fd_policy *p,
                               uint64_t new_cur, uint64_t new_max,
                               int is_root);

static inline int ayana_fd_is_reserved(const struct ayana_fd_policy *p, long fd) {
  return (fd >= 0 && (uint64_t)fd >= p->reserved_floor) ? 1 : 0;
}

long ayana_fd_check_new(const struct ayana_fd_policy *p, long fd);
long ayana_fd_check_pair(const struct ayana_fd_policy *p, int fd0, int fd1);
long ayana_fd_check_dup_target(const struct ayana_fd_policy *p, long newfd);
long ayana_fd_check_fcntl_dup_arg(const struct ayana_fd_policy *p, long min_fd);
int  ayana_fd_clamp_close_range(const struct ayana_fd_policy *p,
                                uint32_t first, uint32_t last,
                                uint32_t *out_last);

#endif /* AYANA_FD_POLICY_H */
