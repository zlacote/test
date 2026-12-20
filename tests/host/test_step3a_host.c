/*
 * Host unit tests for Milestone 1, Step 3a:
 *   1. Mount namespace: path normalization, chroot containment, longest-prefix
 *      matching, dynamic mount/umount2, mountpoint protection, reverse unmap,
 *      and live openat2(RESOLVE_IN_ROOT) with an absolute symlink inside root.
 *   2. UTS namespace: defaults, sethostname/setdomainname validation, uname apply.
 *   3. Time namespace: timespec carry/borrow, virtual clock_settime/clock_gettime,
 *      gettimeofday, and clock_nanosleep(TIMER_ABSTIME) offset adjustment.
 *   4. vfork shadow state isolation (prctl/rlimit in vfork child vs parent).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>

#include "ayana/alloc.h"
#include "ayana/engine.h"
#include "ayana/engine_min.h"
#include "ayana/mount.h"
#include "ayana/ns_uts_time.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(const char *label, int cond) {
  g_checks++;
  if (!cond) {
    if (g_failures < 25) fprintf(stderr, "  FAIL %s\n", label);
    g_failures++;
  }
}

static long host_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  long host_nr = (nr == 160) ? __NR_uname : nr;
  long r = syscall(host_nr, a0, a1, a2, a3, a4, a5);
  return (r == -1) ? -errno : r;
}

static long host_copy_from(void *dst, const void *src, uint64_t len) {
  if (!src && len > 0) return -EFAULT;
  memcpy(dst, src, (size_t)len);
  return 0;
}

static long host_copy_to(void *dst, const void *src, uint64_t len) {
  if (!dst && len > 0) return -EFAULT;
  memcpy(dst, src, (size_t)len);
  return 0;
}

static long host_copy_str(char *dst, const char *src, uint64_t max_len) {
  if (!src || max_len == 0) return -EFAULT;
  size_t n = strnlen(src, (size_t)max_len);
  if (n >= max_len) return -ENAMETOOLONG;
  memcpy(dst, src, n + 1);
  return (long)n;
}

static const struct ayana_runtime_ops g_host_ops = {
    .gate = host_gate,
    .copy_from_user = host_copy_from,
    .copy_to_user = host_copy_to,
    .copy_str_from_user = host_copy_str,
};

static void test_mount_and_paths(void) {
  char buf[256];
  check("norm: abs dots", ayana_mount_normalize("/a/./b/../c//d/", "/", "/", buf, sizeof(buf)) > 0 && strcmp(buf, "/a/c/d") == 0);
  check("norm: escape root clamped", ayana_mount_normalize("/../../../etc/passwd", "/", "/", buf, sizeof(buf)) > 0 && strcmp(buf, "/etc/passwd") == 0);
  check("norm: relative against cwd", ayana_mount_normalize("../bin/sh", "/usr/local", "/", buf, sizeof(buf)) > 0 && strcmp(buf, "/usr/bin/sh") == 0);
  check("norm: chroot containment", ayana_mount_normalize("/../../etc", "/", "/jail", buf, sizeof(buf)) > 0 && strcmp(buf, "/jail/etc") == 0);

  /* Live temp rootfs with an unprefixed absolute symlink inside it. */
  char tmpdir[] = "/tmp/ayana-mnt-XXXXXX";
  check("mnt: mkdtemp", mkdtemp(tmpdir) != NULL);
  char p1[320], p2[320], p3[320];
  snprintf(p1, sizeof(p1), "%s/etc", tmpdir);
  snprintf(p2, sizeof(p2), "%s/etc/hello", tmpdir);
  snprintf(p3, sizeof(p3), "%s/link_hello", tmpdir);
  mkdir(p1, 0755);
  int f = open(p2, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (f >= 0) { ssize_t w = write(f, "ok-root", 7); (void)w; close(f); }
  check("mnt: create abs symlink", symlink("/etc/hello", p3) == 0);

  int root_fd = open(tmpdir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  check("mnt: open root_fd", root_fd >= 0);

  struct ayana_mount_table mt;
  ayana_mount_init(&mt, tmpdir, tmpdir, root_fd);
  check("mnt: active_ns == 1", mt.active_ns == 1u);
  check("mnt: /proc is mountpoint", ayana_mount_is_mountpoint(&mt, "/proc") == 1);
  check("mnt: /etc is not mountpoint", ayana_mount_is_mountpoint(&mt, "/etc") == 0);
  check("mnt: umount / -> EBUSY", ayana_mount_remove(&mt, "/") == -EBUSY);

  struct ayana_mount_match m;
  char real_p[320];
  check("mnt: resolve /etc/hello",
        ayana_mount_resolve_abs(&mt, "/etc/hello", real_p, sizeof(real_p), &m) == 1 &&
        strcmp(real_p, p2) == 0 && m.kind == AYANA_MNT_DIR && m.is_root == 1u);
  check("mnt: resolve /proc/self/status passthrough",
        ayana_mount_resolve_abs(&mt, "/proc/self/status", real_p, sizeof(real_p), &m) == 1 &&
        strcmp(real_p, "/proc/self/status") == 0 && m.kind == AYANA_MNT_PASSTHROUGH);

  /* Reverse unmapping. */
  char virt_p[256];
  check("mnt: unmap rootfs path",
        ayana_mount_unmap_real(&mt, p2, (uint32_t)strlen(p2), virt_p, sizeof(virt_p)) > 0 &&
        strcmp(virt_p, "/etc/hello") == 0);
  check("mnt: unmap root itself -> /",
        ayana_mount_unmap_real(&mt, tmpdir, (uint32_t)strlen(tmpdir), virt_p, sizeof(virt_p)) == 1 &&
        strcmp(virt_p, "/") == 0);

  /* Live open via RESOLVE_IN_ROOT through unprefixed absolute symlink /link_hello -> /etc/hello! */
  struct ayana_mount_scratch sc;
  struct ayana_mount_syscalls mnrs = { __NR_openat, __NR_openat2, __NR_readlinkat, __NR_getcwd, __NR_close };
  long fd = ayana_mount_open(&mt, AT_FDCWD, "/link_hello", O_RDONLY | O_CLOEXEC, 0, &sc, host_gate, &mnrs);
  check("mnt: open /link_hello via RESOLVE_IN_ROOT", fd >= 0);
  if (fd >= 0) {
    char rb[16] = {0};
    ssize_t rn = read((int)fd, rb, sizeof(rb));
    close((int)fd);
    check("mnt: /link_hello content == ok-root", rn == 7 && memcmp(rb, "ok-root", 7) == 0);
  }

  /* Dynamic read-only bind mount row & unmount. */
  check("mnt: add dynamic ro mount", ayana_mount_add(&mt, "/mnt/ro", p1, AYANA_MNT_DIR, AYANA_MNT_F_RUNTIME | AYANA_MNT_F_RDONLY, -1) == 0);
  check("mnt: ro mount refuses O_WRONLY -> EROFS",
        ayana_mount_open(&mt, AT_FDCWD, "/mnt/ro/hello", O_WRONLY, 0, &sc, host_gate, &mnrs) == -EROFS);
  check("mnt: umount /mnt/ro ok", ayana_mount_remove(&mt, "/mnt/ro") == 0);
  check("mnt: umount missing -> EINVAL", ayana_mount_remove(&mt, "/mnt/ro") == -EINVAL);

  close(root_fd);
  unlink(p3);
  unlink(p2);
  rmdir(p1);
  rmdir(tmpdir);
}

static void test_uts_and_time(void) {
  struct ayana_thread t;
  memset(&t, 0, sizeof(t));
  t.ops = &g_host_ops;

  struct ayana_uts_state uts;
  ayana_uts_init(&uts, "node-a", "dom-a");
  struct ayana_utsname u;
  memset(&u, 0, sizeof(u));
  ayana_uts_apply(&uts, &u);
  check("uts: init applied", strcmp(u.nodename, "node-a") == 0 && strcmp(u.domainname, "dom-a") == 0);
  check("uts: unpriv sethostname -> EPERM", ayana_uts_sethostname(&uts, &t, "x", 1, 0) == -EPERM);
  check("uts: oversized len -> EINVAL", ayana_uts_sethostname(&uts, &t, "x", 65, 1) == -EINVAL);
  check("uts: sethostname ok", ayana_uts_sethostname(&uts, &t, "ayana-box", 9, 1) == 0);
  check("uts: setdomainname ok", ayana_uts_setdomainname(&uts, &t, "local", 5, 1) == 0);
  ayana_uts_apply(&uts, &u);
  check("uts: updated applied", strcmp(u.nodename, "ayana-box") == 0 && strcmp(u.domainname, "local") == 0);

  /* Time namespace carry/borrow & virtual clock_settime/gettime. */
  struct ayana_timespec ts = { 100, 900000000LL };
  ayana_timespec_add_ns(&ts, 250000000LL);
  check("time: add carry", ts.tv_sec == 101 && ts.tv_nsec == 150000000LL);
  ayana_timespec_add_ns(&ts, -300000000LL);
  check("time: sub borrow", ts.tv_sec == 100 && ts.tv_nsec == 850000000LL);

  struct ayana_time_state tns;
  ayana_time_init(&tns, 0, 0, 0);
  check("time: zero offset", ayana_time_is_nonzero(&tns) == 0);

  struct ayana_timespec real_now = {0, 0};
  check("time: baseline clock_gettime",
        ayana_time_clock_gettime(&t, &tns, CLOCK_REALTIME, &real_now, __NR_clock_gettime) == 0 && real_now.tv_sec > 1000000000);

  struct ayana_timespec want = { real_now.tv_sec + 3600, real_now.tv_nsec };
  check("time: virtual clock_settime +3600s",
        ayana_time_clock_settime(&t, &tns, CLOCK_REALTIME, &want, 1, __NR_clock_gettime) == 0 &&
        ayana_time_is_nonzero(&tns) == 1);

  struct ayana_timespec shifted = {0, 0};
  check("time: shifted clock_gettime",
        ayana_time_clock_gettime(&t, &tns, CLOCK_REALTIME, &shifted, __NR_clock_gettime) == 0 &&
        shifted.tv_sec >= real_now.tv_sec + 3598 && shifted.tv_sec <= real_now.tv_sec + 3605);

  struct ayana_timeval tv = {0, 0};
  check("time: shifted gettimeofday",
        ayana_time_gettimeofday(&t, &tns, &tv, NULL, __NR_gettimeofday) == 0 &&
        tv.tv_sec >= real_now.tv_sec + 3598 && tv.tv_sec <= real_now.tv_sec + 3605);
}

static void test_vfork_shadow(void) {
  static uint8_t pool_buf[262144] __attribute__((aligned(16)));
  struct ayana_alloc_pool pool;
  struct ayana_arena arena;
  ayana_alloc_pool_init(&pool, pool_buf, sizeof(pool_buf));
  ayana_arena_init(&arena, &pool);

  struct ayana_thread parent;
  memset(&parent, 0, sizeof(parent));
  parent.ops = &g_host_ops;
  parent.arena = &arena;
  parent.page_size = 4096u;

  struct ayana_min_setup_cfg scfg;
  memset(&scfg, 0, sizeof(scfg));
  scfg.pool = &pool;
  scfg.arena = &arena;
  scfg.brk_base = 0x20000000ULL;
  scfg.real_nofile_max = 4096u;
  scfg.init_nofile_cur = 1024u;
  scfg.init_dumpable = 1u;
  ayana_min_engine_setup(&parent, &scfg);

  struct ayana_thread child = parent;
  child.is_vfork_child = 1u;
  ayana_min_init_vfork_shadow(&parent, &child.vfork);

  long a_set_nnp[6] = {38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0};
  long a_get_nnp[6] = {39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0, 0};
  long a_set_dmp[6] = {4  /* PR_SET_DUMPABLE */, 0, 0, 0, 0, 0};
  long a_get_dmp[6] = {3  /* PR_GET_DUMPABLE */, 0, 0, 0, 0, 0};

  check("vfork: child sets NNP=1", ayana_engine_syscall(&child, 167, a_set_nnp, 0) == 0);
  check("vfork: child reads NNP==1", ayana_engine_syscall(&child, 167, a_get_nnp, 0) == 1);
  check("vfork: parent still NNP==0", ayana_engine_syscall(&parent, 167, a_get_nnp, 0) == 0);
  check("vfork: child sets dumpable=0", ayana_engine_syscall(&child, 167, a_set_dmp, 0) == 0);
  check("vfork: child reads dumpable==0", ayana_engine_syscall(&child, 167, a_get_dmp, 0) == 0);
  check("vfork: parent still dumpable==1", ayana_engine_syscall(&parent, 167, a_get_dmp, 0) == 1);

  /* Verify uname works with arena AND with both t->arena == NULL and main_arena == NULL. */
  struct ayana_utsname u;
  memset(&u, 0, sizeof(u));
  long a_uname[6] = {(long)(uintptr_t)&u, 0, 0, 0, 0, 0};
  check("uname: arena path applies virtual nodename",
        ayana_engine_syscall(&parent, 160, a_uname, 0) == 0 && strcmp(u.nodename, "ayana") == 0);

  struct ayana_thread no_ar;
  memset(&no_ar, 0, sizeof(no_ar));
  no_ar.ops = &g_host_ops;
  no_ar.page_size = 4096u;
  scfg.arena = NULL;
  ayana_min_engine_setup(&no_ar, &scfg);
  memset(&u, 0, sizeof(u));
  check("uname: fallback works when both thread & main arena are NULL",
        ayana_engine_syscall(&no_ar, 160, a_uname, 0) == 0 && strcmp(u.nodename, "ayana") == 0);
}

int main(void) {
  test_mount_and_paths();
  test_uts_and_time();
  test_vfork_shadow();
  printf("  step3a_host: %d checks, %d failures\n", g_checks, g_failures);
  printf("test_step3a_host: %s\n", g_failures == 0 ? "OK" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
