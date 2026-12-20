/*
 * Virtual UTS and Time namespaces (execution-model 3.4, 4.8).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#ifndef AYANA_NS_UTS_TIME_H
#define AYANA_NS_UTS_TIME_H

#include <stddef.h>
#include <stdint.h>
#include "ayana/engine.h"

#define AYANA_UTS_NAME_LEN 65u

/* Exact Linux struct new_utsname (6 * 65 = 390 bytes). */
struct ayana_utsname {
  char sysname[AYANA_UTS_NAME_LEN];
  char nodename[AYANA_UTS_NAME_LEN];
  char release[AYANA_UTS_NAME_LEN];
  char version[AYANA_UTS_NAME_LEN];
  char machine[AYANA_UTS_NAME_LEN];
  char domainname[AYANA_UTS_NAME_LEN];
};

struct ayana_timespec {
  int64_t tv_sec;
  int64_t tv_nsec;
};

struct ayana_timeval {
  int64_t tv_sec;
  int64_t tv_usec;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ayana_utsname) == 390, "new_utsname size");
_Static_assert(sizeof(struct ayana_timespec) == 16, "timespec size");
_Static_assert(sizeof(struct ayana_timeval) == 16, "timeval size");
#endif

struct ayana_uts_state {
  uint32_t lock;
  uint32_t ns_id;
  char     nodename[AYANA_UTS_NAME_LEN];
  char     domainname[AYANA_UTS_NAME_LEN];
};

struct ayana_time_state {
  uint32_t lock;
  uint32_t ns_id;
  int64_t  monotonic_off_ns;
  int64_t  boottime_off_ns;
  int64_t  realtime_off_ns;
};

void ayana_uts_init(struct ayana_uts_state *uts, const char *nodename, const char *domainname);
void ayana_uts_post_fork(struct ayana_uts_state *uts);
void ayana_uts_apply(const struct ayana_uts_state *uts, struct ayana_utsname *u);

long ayana_uts_sethostname(struct ayana_uts_state *uts, struct ayana_thread *t,
                           const void *user_name, long len, int has_cap);
long ayana_uts_setdomainname(struct ayana_uts_state *uts, struct ayana_thread *t,
                             const void *user_name, long len, int has_cap);

void ayana_time_init(struct ayana_time_state *ts, int64_t mono_ns, int64_t boot_ns, int64_t real_ns);
void ayana_time_post_fork(struct ayana_time_state *ts);
int  ayana_time_is_nonzero(const struct ayana_time_state *ts);

void ayana_timespec_add_ns(struct ayana_timespec *tp, int64_t delta_ns);

long ayana_time_clock_gettime(struct ayana_thread *t, const struct ayana_time_state *ts,
                              int clk_id, void *user_tp, long nr_clock_gettime);

long ayana_time_gettimeofday(struct ayana_thread *t, const struct ayana_time_state *ts,
                             void *user_tv, void *user_tz, long nr_gettimeofday);

/* Virtual clock_settime(CLOCK_REALTIME): updates realtime_off_ns without needing
 * real kernel CAP_SYS_TIME. Returns 0 on success or negative errno. */
long ayana_time_clock_settime(struct ayana_thread *t, struct ayana_time_state *ts,
                              int clk_id, const void *user_tp, int has_cap,
                              long nr_clock_gettime);

long ayana_time_clock_nanosleep(struct ayana_thread *t, const struct ayana_time_state *ts,
                                int clk_id, int flags, const void *user_req, void *user_rem,
                                long nr_clock_nanosleep);

#endif /* AYANA_NS_UTS_TIME_H */
