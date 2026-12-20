/*
 * Virtual RLIMIT_NOFILE and reserved runtime descriptors (4.5, B13, B23).
 *
 * The kernel's real soft limit stays pinned to the real hard limit so the
 * runtime can always create internal descriptors in [reserved_floor, real_max).
 * Programs observe and modify only their virtual limits, enforced on new fds.
 */
#ifndef AYANA_FD_POLICY_H
#define AYANA_FD_POLICY_H

#include <stdint.h>

#define AYANA_RESERVED_FD_COUNT 64u
#define AYANA_DEFAULT_NOFILE    1024ULL

struct ayana_fd_policy {
  uint64_t real_max;       /* kernel hard limit (also pinned real soft limit) */
  uint64_t reserved_floor; /* lowest fd reserved for the runtime */
  uint64_t virt_cur;       /* program's virtual soft RLIMIT_NOFILE */
  uint64_t virt_max;       /* program's virtual hard RLIMIT_NOFILE (<= floor) */
};

/* Initialise policy given kernel's real hard limit and initial virtual soft. */
void ayana_fd_policy_init(struct ayana_fd_policy *p,
                          uint64_t real_rlim_max,
                          uint64_t init_virt_cur);

/* Virtual getrlimit / setrlimit for RLIMIT_NOFILE.
 * is_root: 1 if caller has CAP_SYS_RESOURCE (may raise virt_max up to floor).
 * Returns 0 or negative errno (-EINVAL, -EPERM). */
long ayana_fd_policy_setrlimit(struct ayana_fd_policy *p,
                               uint64_t new_cur, uint64_t new_max,
                               int is_root);

/* True if fd lies in the runtime's reserved range. */
static inline int ayana_fd_is_reserved(const struct ayana_fd_policy *p, long fd) {
  return (fd >= 0 && (uint64_t)fd >= p->reserved_floor) ? 1 : 0;
}

/* Check a newly created kernel fd against virt_cur.
 * Returns 0 if allowed, -EMFILE (-24) if fd >= virt_cur (caller must close). */
long ayana_fd_check_new(const struct ayana_fd_policy *p, long fd);

/* Check a newly created fd pair (pipe2 / socketpair) against virt_cur.
 * Returns 0 if both allowed, -EMFILE (-24) if either >= virt_cur. */
long ayana_fd_check_pair(const struct ayana_fd_policy *p, int fd0, int fd1);

/* Validate dup2/dup3 target fd against virt_cur and reserved_floor.
 * Returns 0 if valid, -EBADF (-9) otherwise (Linux dup2/dup3 semantics). */
long ayana_fd_check_dup_target(const struct ayana_fd_policy *p, long newfd);

/* Validate fcntl F_DUPFD / F_DUPFD_CLOEXEC min_fd argument.
 * Returns 0 if valid, -EINVAL (-22) if min_fd < 0 or >= virt_cur. */
long ayana_fd_check_fcntl_dup_arg(const struct ayana_fd_policy *p, long min_fd);

/* Clamp close_range(first, last) so reserved descriptors are never touched.
 * Returns 1 if there is a non-empty range left to pass to the kernel,
 * 0 if the entire requested range was above reserved_floor (succeeds as no-op),
 * or -EINVAL (-22) if first > last. */
int ayana_fd_clamp_close_range(const struct ayana_fd_policy *p,
                               uint32_t first, uint32_t last,
                               uint32_t *out_last);

#endif /* AYANA_FD_POLICY_H */
