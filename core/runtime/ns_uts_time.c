/*
 * Virtual UTS and Time namespaces (execution-model 3.4, 4.8).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/ns_uts_time.h"
#include "ayana/util.h"

#define E_PERM  1
#define E_FAULT 14
#define E_INVAL 22

#define CLOCK_REALTIME_V         0
#define CLOCK_MONOTONIC_V        1
#define CLOCK_MONOTONIC_RAW_V    4
#define CLOCK_REALTIME_COARSE_V  5
#define CLOCK_MONOTONIC_COARSE_V 6
#define CLOCK_BOOTTIME_V         7
#define TIMER_ABSTIME_V          1
#define NS_PER_SEC               1000000000LL

static inline void spin_lock(uint32_t *lk) {
  while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
}

static inline void spin_unlock(uint32_t *lk) {
  __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

void ayana_uts_init(struct ayana_uts_state *uts, const char *nodename, const char *domainname) {
  if (!uts) return;
  ayana_memset(uts, 0, sizeof(*uts));
  uts->ns_id = 1u;
  const char *nn = (nodename && nodename[0] != '\0') ? nodename : "ayana";
  const char *dn = (domainname && domainname[0] != '\0') ? domainname : "(none)";
  size_t n1 = ayana_strnlen(nn, AYANA_UTS_NAME_LEN - 1u);
  size_t n2 = ayana_strnlen(dn, AYANA_UTS_NAME_LEN - 1u);
  ayana_memcpy(uts->nodename, nn, n1);
  uts->nodename[n1] = '\0';
  ayana_memcpy(uts->domainname, dn, n2);
  uts->domainname[n2] = '\0';
}

void ayana_uts_post_fork(struct ayana_uts_state *uts) {
  if (!uts) return;
  __atomic_store_n(&uts->lock, 0u, __ATOMIC_RELEASE);
}

void ayana_uts_apply(const struct ayana_uts_state *uts, struct ayana_utsname *u) {
  if (!uts || !u) return;
  if (uts->nodename[0] != '\0') {
    ayana_memset(u->nodename, 0, sizeof(u->nodename));
    size_t n = ayana_strnlen(uts->nodename, AYANA_UTS_NAME_LEN - 1u);
    ayana_memcpy(u->nodename, uts->nodename, n);
  }
  if (uts->domainname[0] != '\0') {
    ayana_memset(u->domainname, 0, sizeof(u->domainname));
    size_t n = ayana_strnlen(uts->domainname, AYANA_UTS_NAME_LEN - 1u);
    ayana_memcpy(u->domainname, uts->domainname, n);
  }
}

static long set_uts_field(struct ayana_uts_state *uts, char *dst, struct ayana_thread *t,
                          const void *user_name, long len, int has_cap) {
  if (!uts || !t || !t->ops) return -E_INVAL;
  if (!has_cap) return -E_PERM;
  if (len < 0 || len >= (long)AYANA_UTS_NAME_LEN) return -E_INVAL;
  char tmp[AYANA_UTS_NAME_LEN];
  ayana_memset(tmp, 0, sizeof(tmp));
  if (len > 0) {
    long cr = t->ops->copy_from_user(tmp, user_name, (uint64_t)len);
    if (cr < 0) return cr;
  }
  spin_lock(&uts->lock);
  ayana_memcpy(dst, tmp, AYANA_UTS_NAME_LEN);
  spin_unlock(&uts->lock);
  return 0;
}

long ayana_uts_sethostname(struct ayana_uts_state *uts, struct ayana_thread *t,
                           const void *user_name, long len, int has_cap) {
  return set_uts_field(uts, uts ? uts->nodename : NULL, t, user_name, len, has_cap);
}

long ayana_uts_setdomainname(struct ayana_uts_state *uts, struct ayana_thread *t,
                             const void *user_name, long len, int has_cap) {
  return set_uts_field(uts, uts ? uts->domainname : NULL, t, user_name, len, has_cap);
}

void ayana_time_init(struct ayana_time_state *ts, int64_t mono_ns, int64_t boot_ns, int64_t real_ns) {
  if (!ts) return;
  ayana_memset(ts, 0, sizeof(*ts));
  ts->ns_id = 1u;
  ts->monotonic_off_ns = mono_ns;
  ts->boottime_off_ns = boot_ns;
  ts->realtime_off_ns = real_ns;
}

void ayana_time_post_fork(struct ayana_time_state *ts) {
  if (!ts) return;
  __atomic_store_n(&ts->lock, 0u, __ATOMIC_RELEASE);
}

int ayana_time_is_nonzero(const struct ayana_time_state *ts) {
  if (!ts) return 0;
  return (ts->monotonic_off_ns != 0 || ts->boottime_off_ns != 0 || ts->realtime_off_ns != 0) ? 1 : 0;
}

void ayana_timespec_add_ns(struct ayana_timespec *tp, int64_t delta_ns) {
  if (!tp || delta_ns == 0) return;
  int64_t dsec = delta_ns / NS_PER_SEC;
  int64_t dnsec = delta_ns % NS_PER_SEC;
  int64_t sec = tp->tv_sec + dsec;
  int64_t nsec = tp->tv_nsec + dnsec;
  if (nsec >= NS_PER_SEC) {
    sec += 1;
    nsec -= NS_PER_SEC;
  } else if (nsec < 0) {
    sec -= 1;
    nsec += NS_PER_SEC;
  }
  tp->tv_sec = sec;
  tp->tv_nsec = nsec;
}

static int64_t clock_offset_ns(const struct ayana_time_state *ts, int clk_id) {
  if (!ts) return 0;
  if (clk_id == CLOCK_REALTIME_V || clk_id == CLOCK_REALTIME_COARSE_V) {
    return ts->realtime_off_ns;
  }
  if (clk_id == CLOCK_MONOTONIC_V || clk_id == CLOCK_MONOTONIC_RAW_V ||
      clk_id == CLOCK_MONOTONIC_COARSE_V) {
    return ts->monotonic_off_ns;
  }
  if (clk_id == CLOCK_BOOTTIME_V) {
    return ts->boottime_off_ns;
  }
  return 0;
}

long ayana_time_clock_gettime(struct ayana_thread *t, const struct ayana_time_state *ts,
                              int clk_id, void *user_tp, long nr_clock_gettime) {
  if (!t || !t->ops || !t->ops->gate) return -E_INVAL;
  if (!user_tp) return -E_FAULT;
  struct ayana_timespec tp;
  long r = t->ops->gate(nr_clock_gettime, clk_id, (long)(uintptr_t)&tp, 0, 0, 0, 0);
  if (r < 0) return r;
  ayana_timespec_add_ns(&tp, clock_offset_ns(ts, clk_id));
  long cr = t->ops->copy_to_user(user_tp, &tp, sizeof(tp));
  return cr < 0 ? cr : 0;
}

long ayana_time_gettimeofday(struct ayana_thread *t, const struct ayana_time_state *ts,
                             void *user_tv, void *user_tz, long nr_gettimeofday) {
  if (!t || !t->ops || !t->ops->gate) return -E_INVAL;
  struct ayana_timeval tv;
  long r = t->ops->gate(nr_gettimeofday, user_tv ? (long)(uintptr_t)&tv : 0,
                        (long)(uintptr_t)user_tz, 0, 0, 0, 0);
  if (r < 0) return r;
  if (user_tv) {
    int64_t off_ns = ts ? ts->realtime_off_ns : 0;
    if (off_ns != 0) {
      struct ayana_timespec tmp = { tv.tv_sec, tv.tv_usec * 1000LL };
      ayana_timespec_add_ns(&tmp, off_ns);
      tv.tv_sec = tmp.tv_sec;
      tv.tv_usec = tmp.tv_nsec / 1000LL;
    }
    long cr = t->ops->copy_to_user(user_tv, &tv, sizeof(tv));
    if (cr < 0) return cr;
  }
  return 0;
}

long ayana_time_clock_settime(struct ayana_thread *t, struct ayana_time_state *ts,
                              int clk_id, const void *user_tp, int has_cap,
                              long nr_clock_gettime) {
  if (!t || !ts || !t->ops || !t->ops->gate) return -E_INVAL;
  if (!has_cap) return -E_PERM;
  if (clk_id != CLOCK_REALTIME_V) return -E_INVAL;

  struct ayana_timespec want;
  long cr = t->ops->copy_from_user(&want, user_tp, sizeof(want));
  if (cr < 0) return cr;
  if (want.tv_sec < 0 || want.tv_nsec < 0 || want.tv_nsec >= NS_PER_SEC) return -E_INVAL;

  struct ayana_timespec now;
  long r = t->ops->gate(nr_clock_gettime, CLOCK_REALTIME_V, (long)(uintptr_t)&now, 0, 0, 0, 0);
  if (r < 0) return r;

  int64_t diff_ns = (want.tv_sec - now.tv_sec) * NS_PER_SEC + (want.tv_nsec - now.tv_nsec);
  spin_lock(&ts->lock);
  ts->realtime_off_ns = diff_ns;
  spin_unlock(&ts->lock);
  return 0;
}

long ayana_time_clock_nanosleep(struct ayana_thread *t, const struct ayana_time_state *ts,
                                int clk_id, int flags, const void *user_req, void *user_rem,
                                long nr_clock_nanosleep) {
  if (!t || !t->ops || !t->ops->gate) return -E_INVAL;
  struct ayana_timespec req;
  long cr = t->ops->copy_from_user(&req, user_req, sizeof(req));
  if (cr < 0) return cr;
  if (req.tv_nsec < 0 || req.tv_nsec >= NS_PER_SEC) return -E_INVAL;

  if ((flags & TIMER_ABSTIME_V) != 0) {
    ayana_timespec_add_ns(&req, -clock_offset_ns(ts, clk_id));
    if (req.tv_sec < 0) { req.tv_sec = 0; req.tv_nsec = 0; }
  }

  struct ayana_timespec rem;
  long r = t->ops->gate(nr_clock_nanosleep, clk_id, flags,
                        (long)(uintptr_t)&req,
                        user_rem ? (long)(uintptr_t)&rem : 0, 0, 0);
  if (r < 0 && user_rem && (flags & TIMER_ABSTIME_V) == 0) {
    t->ops->copy_to_user(user_rem, &rem, sizeof(rem));
  }
  return r;
}
