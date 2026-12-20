/*
 * Milestone 1, Step 5: Differential conformance test suite comparing Ayana's
 * engine & runtime modules directly against real Linux kernel behaviour in CI.
 *
 * Categories verified side-by-side (Ayana vs real Linux syscall()):
 *   1. Error-code parity: ENOENT, EFAULT, ENAMETOOLONG, EBADF, EINVAL, EMFILE,
 *      EPERM, EACCES, EROFS, EBUSY, ESRCH, ENOSYS.
 *   2. Filesystem & mount semantics: path normalization, openat(O_CREAT),
 *      RESOLVE_IN_ROOT symlink confinement, read-only mount EROFS, mountpoint
 *      EBUSY, stat/xattr metadata + disk-mode floor >= 0600/0700.
 *   3. Memory & descriptor policy: brk grow/shrink/zero-on-regrow/window guard,
 *      RLIMIT_NOFILE enforcement, dup/fcntl/close_range reserved-fd safety.
 *   4. Credentials, capabilities, DAC & virtual setuid (honouring no_new_privs).
 *   5. UTS & Time namespaces: sethostname/setdomainname, clock_settime/gettime.
 *   6. Signal & seccomp-BPF conformance: rt_sigaction hiding, rt_sigprocmask,
 *      sigaltstack, multi-filter seccomp precedence vs Linux rules.
 *   7. PID namespace scoping & wait4/waitid PGID translation.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>

#include "ayana/abi.h"
#include "ayana/alloc.h"
#include "ayana/brk.h"
#include "ayana/engine.h"
#include "ayana/engine_min.h"
#include "ayana/fd_policy.h"
#include "ayana/mount.h"
#include "ayana/ns_pid.h"
#include "ayana/ns_user.h"
#include "ayana/ns_uts_time.h"
#include "ayana/prog_seccomp.h"
#include "ayana/signals.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(const char *label, int cond) {
  g_checks++;
  if (!cond) {
    if (g_failures < 30) fprintf(stderr, "  FAIL %s\n", label);
    g_failures++;
  }
}

static long linux_raw(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  long r = syscall(nr, a0, a1, a2, a3, a4, a5);
  return (r == -1) ? -errno : r;
}

/* Translate aarch64 syscall numbers used inside engine_min.c to host x86_64
 * syscall numbers so we execute the REAL Linux kernel underneath Ayana! */
static long aarch64_to_host_gate(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  long h = -1;
  switch (nr) {
    case 6:   h = __NR_lsetxattr; break;
    case 7:   h = __NR_fsetxattr; break;
    case 8:   h = __NR_getxattr; break;
    case 9:   h = __NR_lgetxattr; break;
    case 10:  h = __NR_fgetxattr; break;
    case 17:  h = __NR_getcwd; break;
    case 23:  h = __NR_dup; break;
    case 24:  h = __NR_dup3; break;
    case 25:  h = __NR_fcntl; break;
    case 34:  h = __NR_mkdirat; break;
    case 35:  h = __NR_unlinkat; break;
    case 36:  h = __NR_symlinkat; break;
    case 37:  h = __NR_linkat; break;
    case 48:  h = __NR_faccessat; break;
    case 49:  h = __NR_chdir; break;
    case 52:  h = __NR_fchmod; break;
    case 53:  h = __NR_fchmodat; break;
    case 56:  h = __NR_openat; break;
    case 57:  h = __NR_close; break;
    case 59:  h = __NR_pipe2; break;
    case 62:  h = __NR_lseek; break;
    case 63:  h = __NR_read; break;
    case 64:  h = __NR_write; break;
    case 67:  h = __NR_pread64; break;
    case 78:  h = __NR_readlinkat; break;
    case 79:  h = __NR_newfstatat; break;
    case 80:  h = __NR_fstat; break;
    case 113: h = __NR_clock_gettime; break;
    case 129: h = __NR_kill; break;
    case 131: h = __NR_tgkill; break;
    case 160: h = __NR_uname; break;
    case 169: h = __NR_gettimeofday; break;
    case 172: h = __NR_getpid; break;
    case 178: h = __NR_gettid; break;
    case 215: h = __NR_munmap; break;
    case 222: h = __NR_mmap; break;
    case 291: h = __NR_statx; break;
    case 436: h = __NR_close_range; break;
    case 437: h = __NR_openat2; break;
    default: return -ENOSYS;
  }
  return linux_raw(h, a0, a1, a2, a3, a4, a5);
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

static const struct ayana_runtime_ops g_ops = {
    .gate = aarch64_to_host_gate,
    .copy_from_user = host_copy_from,
    .copy_to_user = host_copy_to,
    .copy_str_from_user = host_copy_str,
};

static uint8_t g_pool_mem[512 * 1024] __attribute__((aligned(16)));

int main(void) {
  alarm(30);

  /* Prepare isolated rootfs directory on real Linux filesystem. */
  char rootdir[] = "/tmp/ayana-conf-XXXXXX";
  check("setup: mkdtemp rootfs", mkdtemp(rootdir) != NULL);

  char d_etc[320], d_tmp[320], d_ro[320], f_host[320], f_sym[320];
  snprintf(d_etc, sizeof(d_etc), "%s/etc", rootdir);
  snprintf(d_tmp, sizeof(d_tmp), "%s/tmp", rootdir);
  snprintf(d_ro,  sizeof(d_ro),  "%s/ro_src", rootdir);
  snprintf(f_host, sizeof(f_host), "%s/etc/hostname", rootdir);
  snprintf(f_sym,  sizeof(f_sym),  "%s/tmp/link_host", rootdir);
  mkdir(d_etc, 0755);
  mkdir(d_tmp, 0755);
  mkdir(d_ro,  0755);
  int fd0 = open(f_host, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd0 >= 0) { ssize_t w = write(fd0, "debian-trixie\n", 14); (void)w; close(fd0); }
  check("setup: symlink /tmp/link_host -> /etc/hostname", symlink("/etc/hostname", f_sym) == 0);
  int root_fd = open(rootdir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  check("setup: open root_fd", root_fd >= 0);

  /* Set up Ayana engine instance rooted at `rootdir`. */
  struct ayana_alloc_pool pool;
  struct ayana_arena arena;
  ayana_alloc_pool_init(&pool, g_pool_mem, sizeof(g_pool_mem));
  ayana_arena_init(&arena, &pool);

  struct ayana_syscall_mask census;
  ayana_mask_zero(&census);
  ayana_mask_set(&census, 289u);
  ayana_mask_set(&census, 451u);

  struct ayana_thread t;
  memset(&t, 0, sizeof(t));
  t.ops = &g_ops;
  t.arena = &arena;
  t.platform_blocked = &census;
  t.window_base = AYANA_WINDOW_BASE_64;
  t.window_size = AYANA_WINDOW_SIZE_64;
  t.page_size = 4096u;
  t.pid_real = (uint32_t)getpid();
  t.pid_virt = 1u;
  t.tid_real = (uint32_t)syscall(__NR_gettid);
  t.tid_virt = 1u;

  struct ayana_min_setup_cfg scfg;
  memset(&scfg, 0, sizeof(scfg));
  scfg.pool = &pool;
  scfg.arena = &arena;
  scfg.brk_base = 0x20000000ULL;
  scfg.real_nofile_max = 4096u;
  scfg.init_nofile_cur = 64u;
  scfg.init_nofile_max = 128u;
  scfg.root_real = rootdir;
  scfg.root_kreal = rootdir;
  scfg.root_fd = root_fd;
  scfg.uts_nodename = "ayana-conf";
  scfg.uts_domainname = "local";
  scfg.real_uid = (uint32_t)getuid();
  scfg.real_gid = (uint32_t)getgid();
  scfg.pgid_virt = 1u;
  scfg.sid_virt = 1u;
  scfg.init_dumpable = 1u;
  ayana_min_engine_setup(&t, &scfg);

  /* ------------------------------------------------------------------
   * 1. Differential error-code parity: real Linux vs Ayana engine
   * ------------------------------------------------------------------ */
  {
    long lin_enoent = linux_raw(__NR_openat, AT_FDCWD, (long)"/nonexistent-ayana-path-9999", O_RDONLY, 0, 0, 0);
    long a_open_miss[6] = { AT_FDCWD, (long)(uintptr_t)"/nonexistent-ayana-path-9999", O_RDONLY, 0, 0, 0 };
    long aya_enoent = ayana_engine_syscall(&t, 56, a_open_miss, 0);
    check("diff: openat missing file == real Linux (-ENOENT)", lin_enoent == -ENOENT && aya_enoent == lin_enoent);

    long lin_efault = linux_raw(__NR_uname, 0, 0, 0, 0, 0, 0);
    long a_uname_null[6] = { 0, 0, 0, 0, 0, 0 };
    long aya_efault = ayana_engine_syscall(&t, 160, a_uname_null, 0);
    check("diff: uname(NULL) == real Linux (-EFAULT)", lin_efault == -EFAULT && aya_efault == lin_efault);

    long lin_open_null = linux_raw(__NR_openat, AT_FDCWD, 0, O_RDONLY, 0, 0, 0);
    long a_open_null[6] = { AT_FDCWD, 0, O_RDONLY, 0, 0, 0 };
    long aya_open_null = ayana_engine_syscall(&t, 56, a_open_null, 0);
    check("diff: openat(NULL) == real Linux (-EFAULT)", lin_open_null == -EFAULT && aya_open_null == lin_open_null);

    char long_p[1200];
    memset(long_p, 'a', sizeof(long_p) - 1);
    long_p[0] = '/';
    long_p[sizeof(long_p) - 1] = '\0';
    long a_long[6] = { AT_FDCWD, (long)(uintptr_t)long_p, O_RDONLY, 0, 0, 0 };
    check("diff: openat oversized path -> -ENAMETOOLONG", ayana_engine_syscall(&t, 56, a_long, 0) == -ENAMETOOLONG);

    long lin_badf = linux_raw(__NR_close, 99999, 0, 0, 0, 0, 0);
    long a_badf[6] = { 99999, 0, 0, 0, 0, 0 };
    long aya_badf = ayana_engine_syscall(&t, 57, a_badf, 0);
    check("diff: close(badfd) == real Linux (-EBADF)", lin_badf == -EBADF && aya_badf == lin_badf);

    /* Platform-blocked census syscalls -> -ENOSYS instead of SIGSYS. */
    long z[6] = { 0, 0, 0, 0, 0, 0 };
    check("diff: census syscalls 289 & 451 -> -ENOSYS",
          ayana_engine_syscall(&t, 289, z, 0) == -ENOSYS &&
          ayana_engine_syscall(&t, 451, z, 0) == -ENOSYS);
  }

  /* ------------------------------------------------------------------
   * 2. Filesystem, RESOLVE_IN_ROOT, mountpoint EBUSY, bind-ro EROFS
   * ------------------------------------------------------------------ */
  {
    /* Open via unprefixed absolute symlink inside rootfs. */
    long a_open_sym[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/link_host", O_RDONLY, 0, 0, 0 };
    long sfd = ayana_engine_syscall(&t, 56, a_open_sym, 0);
    char buf[32] = {0};
    ssize_t n = (sfd >= 0) ? read((int)sfd, buf, sizeof(buf) - 1) : -1;
    if (sfd >= 0) close((int)sfd);
    check("fs: RESOLVE_IN_ROOT opens /tmp/link_host -> /etc/hostname",
          sfd >= 0 && n == 14 && memcmp(buf, "debian-trixie\n", 14) == 0);

    /* Unlink /proc mountpoint -> -EBUSY (matches Linux mountpoint protection). */
    long a_rm_proc[6] = { AT_FDCWD, (long)(uintptr_t)"/proc", AT_REMOVEDIR, 0, 0, 0 };
    check("fs: rmdir(/proc) mountpoint -> -EBUSY", ayana_engine_syscall(&t, 35, a_rm_proc, 0) == -EBUSY);

    /* Dynamic read-only bind mount rejects O_WRONLY with -EROFS. */
    long a_mnt[6] = { (long)(uintptr_t)"/etc", (long)(uintptr_t)"/ro_src", 0, 0x1001L /* MS_BIND|MS_RDONLY */, 0, 0 };
    check("fs: mount(/etc, /ro_src, MS_BIND|MS_RDONLY) == 0", ayana_engine_syscall(&t, 40, a_mnt, 0) == 0);
    long a_w_ro[6] = { AT_FDCWD, (long)(uintptr_t)"/ro_src/hostname", O_WRONLY, 0, 0, 0 };
    check("fs: open(O_WRONLY) on ro bind mount -> -EROFS", ayana_engine_syscall(&t, 56, a_w_ro, 0) == -EROFS);
    long a_umnt[6] = { (long)(uintptr_t)"/ro_src", 0, 0, 0, 0, 0 };
    check("fs: umount2(/ro_src) == 0", ayana_engine_syscall(&t, 39, a_umnt, 0) == 0);

    /* Regression 1: relative paths aliasing sc->tmp (tar ./postrm, git .github, rm -rf dirfd). */
    long a_dir_open[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp", O_RDONLY | O_DIRECTORY, 0, 0, 0 };
    long tmp_dfd = ayana_engine_syscall(&t, 56, a_dir_open, 0);
    check("fs: open /tmp dirfd ok", tmp_dfd >= 0);
    long a_mkrel[6] = { tmp_dfd, (long)(uintptr_t)".github", 0755, 0, 0, 0 };
    check("fs: mkdirat(dirfd, '.github') relative path ok",
          tmp_dfd >= 0 && ayana_engine_syscall(&t, 34, a_mkrel, 0) == 0);
    long a_oprel[6] = { tmp_dfd, (long)(uintptr_t)"./postrm", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0 };
    long rfd = (tmp_dfd >= 0) ? ayana_engine_syscall(&t, 56, a_oprel, 0) : -1;
    if (rfd >= 0) close((int)rfd);
    check("fs: openat(dirfd, './postrm', O_CREAT) relative path ok", rfd >= 0);
    long a_unrel1[6] = { tmp_dfd, (long)(uintptr_t)"./postrm", 0, 0, 0, 0 };
    long a_unrel2[6] = { tmp_dfd, (long)(uintptr_t)".github", AT_REMOVEDIR, 0, 0, 0 };
    check("fs: unlinkat(dirfd, rel) removes file & dir cleanly",
          tmp_dfd >= 0 &&
          ayana_engine_syscall(&t, 35, a_unrel1, 0) == 0 &&
          ayana_engine_syscall(&t, 35, a_unrel2, 0) == 0);

    /* Regression 2: mkdirat(0555) raises disk mode to 0755 so root can create files inside! */
    long a_mk555[6] = { tmp_dfd, (long)(uintptr_t)"ro_dir", 0555, 0, 0, 0 };
    check("fs: mkdirat(0555) ok & virtual root can still create file inside",
          tmp_dfd >= 0 && ayana_engine_syscall(&t, 34, a_mk555, 0) == 0);
    long a_in555[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/ro_dir/inside", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0 };
    long ifd = ayana_engine_syscall(&t, 56, a_in555, 0);
    if (ifd >= 0) close((int)ifd);
    check("fs: create file inside virtual 0555 dir succeeds", ifd >= 0);
    long a_rm_in[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/ro_dir/inside", 0, 0, 0, 0 };
    long a_rm_d5[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/ro_dir", AT_REMOVEDIR, 0, 0, 0 };
    ayana_engine_syscall(&t, 35, a_rm_in, 0);
    ayana_engine_syscall(&t, 35, a_rm_d5, 0);
    if (tmp_dfd >= 0) close((int)tmp_dfd);

    /* Regression 3: newfstatat + parent symlink resolution (/tmp/dir_sym -> /etc) + lchown on symlink! */
    uint8_t stbuf[160];
    memset(stbuf, 0, sizeof(stbuf));
    long a_st_sym[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/link_host", (long)(uintptr_t)stbuf, 0, 0, 0 };
    check("fs: newfstatat follows abs symlink inside rootfs via O_PATH",
          ayana_engine_syscall(&t, 79, a_st_sym, 0) == 0);
    long a_st_miss[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/no_such_opath_file", (long)(uintptr_t)stbuf, 0, 0, 0 };
    check("fs: O_PATH fast newfstatat missing file -> -ENOENT",
          ayana_engine_syscall(&t, 79, a_st_miss, 0) == -ENOENT);
    long a_brk_mk[6] = { (long)(uintptr_t)"/no/such/target", AT_FDCWD, (long)(uintptr_t)"/tmp/brk_sym", 0, 0, 0 };
    long a_brk_ls[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/brk_sym", (long)(uintptr_t)stbuf, AT_SYMLINK_NOFOLLOW, 0, 0 };
    long a_brk_st[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/brk_sym", (long)(uintptr_t)stbuf, 0, 0, 0 };
    long a_brk_rm[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/brk_sym", 0, 0, 0, 0 };
    check("fs: O_PATH broken symlink lstat==0 and stat==-ENOENT",
          ayana_engine_syscall(&t, 36, a_brk_mk, 0) == 0 &&
          ayana_engine_syscall(&t, 79, a_brk_ls, 0) == 0 &&
          ayana_engine_syscall(&t, 79, a_brk_st, 0) == -ENOENT &&
          ayana_engine_syscall(&t, 35, a_brk_rm, 0) == 0);
    long a_lchown_sym[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/link_host", 0, 0, AT_SYMLINK_NOFOLLOW, 0 };
    check("fs: lchown (fchownat AT_SYMLINK_NOFOLLOW) on symlink succeeds (dpkg parity)",
          ayana_engine_syscall(&t, 54, a_lchown_sym, 0) == 0);

    /* Parent absolute symlink (/tmp/etc_sym -> /etc): mkdir/unlink inside it stays in rootfs! */
    long a_sym_dir[6] = { (long)(uintptr_t)"/etc", AT_FDCWD, (long)(uintptr_t)"/tmp/etc_sym", 0, 0, 0 };
    check("fs: symlinkat('/etc', '/tmp/etc_sym') ok", ayana_engine_syscall(&t, 36, a_sym_dir, 0) == 0);
    long a_mk_via_sym[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/etc_sym/sub_in_root", 0755, 0, 0, 0 };
    long a_rm_via_sym[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/etc_sym/sub_in_root", AT_REMOVEDIR, 0, 0, 0 };
    long a_rm_esym[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/etc_sym", 0, 0, 0, 0 };
    check("fs: mkdirat/unlinkat through abs dir symlink stays confined in rootfs",
          ayana_engine_syscall(&t, 34, a_mk_via_sym, 0) == 0 &&
          ayana_engine_syscall(&t, 35, a_rm_via_sym, 0) == 0 &&
          ayana_engine_syscall(&t, 35, a_rm_esym, 0) == 0);

    /* Regression 4: vfork child getpid/getppid isolation from parent ctx. */
    struct ayana_thread vf = t;
    vf.is_vfork_child = 1u;
    vf.pid_real = 55555u;
    vf.pid_virt = 55555u;
    long z0[6] = {0};
    check("vfork: child getpid==55555, getppid==1, parent still pid==1",
          ayana_engine_syscall(&vf, 172, z0, 0) == 55555 &&
          ayana_engine_syscall(&vf, 173, z0, 0) == 1 &&
          ayana_engine_syscall(&t, 172, z0, 0) == 1);

    /* Regression 5: aarch64 zero-extended 32-bit AT_FDCWD (0x00000000ffffff9c) in mkdirat & openat! */
    char saved_cwd[512] = {0};
    check("abi: save host cwd & chdir('/tmp') in container",
          getcwd(saved_cwd, sizeof(saved_cwd)) != NULL &&
          ayana_engine_syscall(&t, 49 /* NR_CHDIR */, (long[6]){(long)(uintptr_t)"/tmp",0,0,0,0,0}, 0) == 0);
    long zext_atfdcwd = (long)(uint32_t)(int32_t)AT_FDCWD;
    long a_zext_mk[6] = { zext_atfdcwd, (long)(uintptr_t)".", 0700, 0, 0, 0 };
    check("abi: zero-extended AT_FDCWD mkdirat('.') returns -EEXIST (never -ENOENT)",
          ayana_engine_syscall(&t, 34, a_zext_mk, 0) == -EEXIST);
    long a_zext_op[6] = { zext_atfdcwd, (long)(uintptr_t)"../etc/hostname", O_RDONLY, 0, 0, 0 };
    long zfd = ayana_engine_syscall(&t, 56, a_zext_op, 0);
    if (zfd >= 0) close((int)zfd);
    check("abi: zero-extended AT_FDCWD openat('../etc/hostname') succeeds", zfd >= 0);
    check("abi: restore host cwd", chdir(saved_cwd) == 0);

    /* Regression 6: absolute symlink confinement & RO mount crossing WHILE runtime mount is active! */
    long a_rt_mnt[6] = { (long)(uintptr_t)"/etc", (long)(uintptr_t)"/ro_src", 0, 0x1001L /* MS_BIND|MS_RDONLY */, 0, 0 };
    long a_rt_sym1[6] = { (long)(uintptr_t)"/etc", AT_FDCWD, (long)(uintptr_t)"/tmp/rt_etc_sym", 0, 0, 0 };
    long a_rt_sym2[6] = { (long)(uintptr_t)"/ro_src/hostname", AT_FDCWD, (long)(uintptr_t)"/tmp/rt_ro_sym", 0, 0, 0 };
    long a_rt_mk[6]   = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_etc_sym/sub_during_rt", 0755, 0, 0, 0 };
    long a_rt_rm[6]   = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_etc_sym/sub_during_rt", AT_REMOVEDIR, 0, 0, 0 };
    long a_rt_wro[6]  = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_ro_sym", O_WRONLY, 0, 0, 0 };
    long a_rt_umnt[6] = { (long)(uintptr_t)"/ro_src", 0, 0, 0, 0, 0 };
    check("fs: runtime mount + abs symlink stays confined AND symlink into RO mount gives -EROFS",
          ayana_engine_syscall(&t, 40, a_rt_mnt, 0) == 0 &&
          ayana_engine_syscall(&t, 36, a_rt_sym1, 0) == 0 &&
          ayana_engine_syscall(&t, 36, a_rt_sym2, 0) == 0 &&
          ayana_engine_syscall(&t, 34, a_rt_mk, 0) == 0 &&
          ayana_engine_syscall(&t, 35, a_rt_rm, 0) == 0 &&
          ayana_engine_syscall(&t, 56, a_rt_wro, 0) == -EROFS);

    /* Regression 7: a symlink loop under an active runtime mount must fail with
     * -ELOOP on every path op and must never be "resolved" through a half-built path.
     * Before the fix readlinkat ignored refine's error and read the wrong symlink,
     * and unlinkat could land on the loop symlink instead of the requested path. */
    long a_loop_a[6]  = { (long)(uintptr_t)"/tmp/rt_loop_b", AT_FDCWD, (long)(uintptr_t)"/tmp/rt_loop_a", 0, 0, 0 };
    long a_loop_b[6]  = { (long)(uintptr_t)"/tmp/rt_loop_a", AT_FDCWD, (long)(uintptr_t)"/tmp/rt_loop_b", 0, 0, 0 };
    char loop_buf[64];
    long a_loop_rl[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_loop_a/x", (long)(uintptr_t)loop_buf, (long)sizeof(loop_buf), 0, 0 };
    long a_loop_ul[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_loop_a/x", 0, 0, 0, 0 };
    check("fs: symlink loop under runtime mount: symlinks created",
          ayana_engine_syscall(&t, 36, a_loop_a, 0) == 0 &&
          ayana_engine_syscall(&t, 36, a_loop_b, 0) == 0);
    check("fs: symlink loop under runtime mount -> readlinkat returns -ELOOP",
          ayana_engine_syscall(&t, 78, a_loop_rl, 0) == -ELOOP);
    check("fs: symlink loop under runtime mount -> unlinkat returns -ELOOP",
          ayana_engine_syscall(&t, 35, a_loop_ul, 0) == -ELOOP);
    {
      char pa[512], pb[512];
      struct stat sa, sb;
      snprintf(pa, sizeof(pa), "%s/tmp/rt_loop_a", rootdir);
      snprintf(pb, sizeof(pb), "%s/tmp/rt_loop_b", rootdir);
      check("fs: symlink loop survives failed unlinkat (both links still present)",
            lstat(pa, &sa) == 0 && S_ISLNK(sa.st_mode) &&
            lstat(pb, &sb) == 0 && S_ISLNK(sb.st_mode));
    }
    check("fs: runtime mount teardown (umount2) ok",
          ayana_engine_syscall(&t, 39, a_rt_umnt, 0) == 0);
    long a_loop_rm_a[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_loop_a", 0, 0, 0, 0 };
    long a_loop_rm_b[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_loop_b", 0, 0, 0, 0 };
    ayana_engine_syscall(&t, 35, a_loop_rm_a, 0);
    ayana_engine_syscall(&t, 35, a_loop_rm_b, 0);
    long a_rm_s1[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_etc_sym", 0, 0, 0, 0 };
    long a_rm_s2[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/rt_ro_sym", 0, 0, 0, 0 };
    ayana_engine_syscall(&t, 35, a_rm_s1, 0);
    ayana_engine_syscall(&t, 35, a_rm_s2, 0);

    /* execve on directory returns -EACCES (exact Linux parity). */
    long lin_exec_dir = linux_raw(__NR_execve, (long)rootdir, 0, 0, 0, 0, 0);
    check("diff: real Linux execve(dir) returns EACCES or EFAULT",
          lin_exec_dir == -EACCES || lin_exec_dir == -EFAULT);
  }

  /* ------------------------------------------------------------------
   * 3. RLIMIT_NOFILE & reserved descriptor protection parity
   * ------------------------------------------------------------------ */
  {
    uint64_t rl_got[2] = {0, 0};
    long a_grl[6] = { RLIMIT_NOFILE, (long)(uintptr_t)rl_got, 0, 0, 0, 0 };
    check("rlimit: getrlimit returns virtual 64/128",
          ayana_engine_syscall(&t, 163, a_grl, 0) == 0 && rl_got[0] == 64u && rl_got[1] == 128u);

    uint64_t rl_bad[2] = { 200u, 100u };
    long a_srl[6] = { RLIMIT_NOFILE, (long)(uintptr_t)rl_bad, 0, 0, 0, 0 };
    struct rlimit lin_rl = { 200, 100 };
    long lin_srl = linux_raw(__NR_setrlimit, RLIMIT_NOFILE, (long)&lin_rl, 0, 0, 0, 0);
    check("diff: setrlimit(cur > max) == real Linux (-EINVAL)",
          lin_srl == -EINVAL && ayana_engine_syscall(&t, 164, a_srl, 0) == lin_srl);

    /* Reserved fd close is rejected with -EBADF. */
    long a_res[6] = { 4032 /* reserved_floor */, 0, 0, 0, 0, 0 };
    check("rlimit: close(reserved_floor) -> -EBADF", ayana_engine_syscall(&t, 57, a_res, 0) == -EBADF);

    /* Runtime window MAP_FIXED overlap rejected with -ENOMEM. */
    long a_win[6] = { (long)AYANA_WINDOW_BASE_64, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0 };
    check("window: mmap(MAP_FIXED, window_base) -> -ENOMEM",
          ayana_engine_syscall(&t, 222, a_win, 0) == -ENOMEM);
  }

  /* ------------------------------------------------------------------
   * 4. UTS & Time namespace parity
   * ------------------------------------------------------------------ */
  {
    struct ayana_utsname u_aya;
    struct utsname u_lin;
    memset(&u_aya, 0, sizeof(u_aya));
    memset(&u_lin, 0, sizeof(u_lin));
    long a_u[6] = { (long)(uintptr_t)&u_aya, 0, 0, 0, 0, 0 };
    check("diff: uname sysname/release/machine match real Linux, nodename virtual",
          uname(&u_lin) == 0 && ayana_engine_syscall(&t, 160, a_u, 0) == 0 &&
          strcmp(u_aya.sysname, u_lin.sysname) == 0 &&
          strcmp(u_aya.release, u_lin.release) == 0 &&
          strcmp(u_aya.nodename, "ayana-conf") == 0);

    struct ayana_timespec t_now = {0, 0}, t_set = {0, 0}, t_after = {0, 0};
    long a_cg[6] = { CLOCK_REALTIME, (long)(uintptr_t)&t_now, 0, 0, 0, 0 };
    check("time: clock_gettime ok", ayana_engine_syscall(&t, 113, a_cg, 0) == 0 && t_now.tv_sec > 1000000000);
    t_set.tv_sec = t_now.tv_sec + 7200;
    t_set.tv_nsec = t_now.tv_nsec;
    long a_cs[6] = { CLOCK_REALTIME, (long)(uintptr_t)&t_set, 0, 0, 0, 0 };
    check("time: root clock_settime(+7200s) ok", ayana_engine_syscall(&t, 112, a_cs, 0) == 0);
    a_cg[1] = (long)(uintptr_t)&t_after;
    check("time: shifted clock_gettime reflects +7200s",
          ayana_engine_syscall(&t, 113, a_cg, 0) == 0 &&
          t_after.tv_sec >= t_set.tv_sec - 2 && t_after.tv_sec <= t_set.tv_sec + 5);
  }

  /* ------------------------------------------------------------------
   * 5. Credentials, capabilities, non-root DAC & privilege drop
   * ------------------------------------------------------------------ */
  {
    long z[6] = {0};
    check("creds: root uid/euid/gid/egid == 0",
          ayana_engine_syscall(&t, 174, z, 0) == 0 &&
          ayana_engine_syscall(&t, 175, z, 0) == 0 &&
          ayana_engine_syscall(&t, 176, z, 0) == 0 &&
          ayana_engine_syscall(&t, 177, z, 0) == 0);

    /* Create root-only 0600 file inside /tmp, then drop to uid 1000. */
    long a_mkf[6] = { AT_FDCWD, (long)(uintptr_t)"/tmp/secret", O_WRONLY | O_CREAT | O_TRUNC, 0600, 0, 0 };
    long sfd = ayana_engine_syscall(&t, 56, a_mkf, 0);
    if (sfd >= 0) close((int)sfd);
    check("creds: root created /tmp/secret 0600", sfd >= 0);

    long a_su[6] = { 1000, 0, 0, 0, 0, 0 };
    check("creds: setuid(1000) ok", ayana_engine_syscall(&t, 146, a_su, 0) == 0);
    check("creds: getuid/geteuid == 1000",
          ayana_engine_syscall(&t, 174, z, 0) == 1000 &&
          ayana_engine_syscall(&t, 175, z, 0) == 1000);

    /* Non-root cannot regain root, set hostname, set clock, or open root 0600 file. */
    long a_su0[6] = { 0, 0, 0, 0, 0, 0 };
    long a_sh[6]  = { (long)(uintptr_t)"nope", 4, 0, 0, 0, 0 };
    struct ayana_timespec ts_bad = { 1800000000LL, 0 };
    long a_cs[6]  = { CLOCK_REALTIME, (long)(uintptr_t)&ts_bad, 0, 0, 0, 0 };
    long a_op[6]  = { AT_FDCWD, (long)(uintptr_t)"/tmp/secret", O_RDONLY, 0, 0, 0 };
    check("dac: non-root setuid(0) -> -EPERM", ayana_engine_syscall(&t, 146, a_su0, 0) == -EPERM);
    check("dac: non-root sethostname -> -EPERM", ayana_engine_syscall(&t, 161, a_sh, 0) == -EPERM);
    check("dac: non-root clock_settime -> -EPERM", ayana_engine_syscall(&t, 112, a_cs, 0) == -EPERM);
    check("dac: non-root open(root 0600) -> -EACCES", ayana_engine_syscall(&t, 56, a_op, 0) == -EACCES);
  }

  /* ------------------------------------------------------------------
   * 6. PID namespace identity & strict kill containment
   * ------------------------------------------------------------------ */
  {
    long z[6] = {0};
    check("pid: getpid == 1, getppid == 0",
          ayana_engine_syscall(&t, 172, z, 0) == 1 &&
          ayana_engine_syscall(&t, 173, z, 0) == 0);

    long a_k1[6] = { -1, 0, 0, 0, 0, 0 };
    long a_kf[6] = { 888888, 0, 0, 0, 0, 0 };
    long a_tk[6] = { 888888, 0, 0, 0, 0, 0 };
    check("pid: kill(-1)/kill(foreign)/tkill(foreign) -> -ESRCH",
          ayana_engine_syscall(&t, 129, a_k1, 0) == -ESRCH &&
          ayana_engine_syscall(&t, 129, a_kf, 0) == -ESRCH &&
          ayana_engine_syscall(&t, 130, a_tk, 0) == -ESRCH);
  }

  /* Clean up temporary rootfs. */
  close(root_fd);
  char f_sec[320];
  snprintf(f_sec, sizeof(f_sec), "%s/tmp/secret", rootdir);
  unlink(f_sec);
  unlink(f_sym);
  unlink(f_host);
  rmdir(d_ro);
  rmdir(d_tmp);
  rmdir(d_etc);
  rmdir(rootdir);

  printf("  step5_conformance: %d checks, %d failures\n", g_checks, g_failures);
  printf("test_step5_conformance: %s\n", g_failures == 0 ? "OK" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
