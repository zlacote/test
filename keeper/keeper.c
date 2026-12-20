/*
 * Ayana native keeper daemon implementation (2.2, 3.6, 4.5, 4.9).
 * Portable across Linux glibc (x86_64/aarch64) and Android Bionic API 29+.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "ayana/keeper_ipc.h"
#include "ayana/shared_state.h"
#include "keeper.h"

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif
#ifndef PTRACE_CONT
#define PTRACE_CONT 7
#endif
#ifndef PTRACE_DETACH
#define PTRACE_DETACH 17
#endif
#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_O_TRACEFORK
#define PTRACE_O_TRACEFORK 0x00000002
#endif
#ifndef PTRACE_O_TRACEVFORK
#define PTRACE_O_TRACEVFORK 0x00000004
#endif
#ifndef PTRACE_O_TRACECLONE
#define PTRACE_O_TRACECLONE 0x00000008
#endif
#ifndef PTRACE_O_TRACEEXIT
#define PTRACE_O_TRACEEXIT 0x00000040
#endif
#ifndef PTRACE_EVENT_EXIT
#define PTRACE_EVENT_EXIT 6
#endif
#ifndef FUTEX_OWNER_DIED
#define FUTEX_OWNER_DIED 0x40000000u
#endif
#ifndef FUTEX_TID_MASK
#define FUTEX_TID_MASK 0x3fffffffu
#endif

static volatile sig_atomic_t g_stop = 0;

static void on_term_signal(int sig) {
  (void)sig;
  g_stop = 1;
}

static long raw_ptrace(long req, pid_t pid, void *addr, void *data) {
  return syscall(__NR_ptrace, req, (long)pid, (long)(uintptr_t)addr, (long)(uintptr_t)data);
}

#define OFF_PROCS_0   4096u
#define OFF_PROCS_1   12288u
#define OFF_MOUNTS_0  20480u
#define OFF_MOUNTS_1  28672u
#define OFF_NS_0      36864u
#define OFF_NS_1      40960u
#define OFF_VFDS_0    45056u
#define OFF_VFDS_1    55296u

#define EP_KIND_SHIFT 28u
#define EP_KIND_LISTEN  1u
#define EP_KIND_CLIENT  2u
#define EP_KIND_PIDFD   3u
#define EP_KIND_VFD     4u
#define EP_KIND_TDONE   5u

static inline uint64_t ep_tag(uint32_t kind, uint32_t val) {
  return ((uint64_t)kind << EP_KIND_SHIFT) | (uint64_t)(val & 0x0fffffffu);
}
static inline uint32_t ep_kind(uint64_t tag) { return (uint32_t)(tag >> EP_KIND_SHIFT); }
static inline uint32_t ep_val(uint64_t tag)  { return (uint32_t)(tag & 0x0fffffffu); }

enum trace_cmd_kind {
  TCMD_ATTACH = 1,
  TCMD_DETACH = 2,
  TCMD_QUIT   = 3,
};

struct trace_cmd {
  uint32_t kind;
  uint32_t pid_real;
  uint32_t seq;
  uint32_t pad;
  uint64_t robust_head;
};

struct trace_ack {
  uint32_t seq;
  int32_t  status;
};

struct trace_done_msg {
  uint32_t pid_real;
  uint32_t cleaned_locks;
};

struct traced_entry {
  int      active;
  uint32_t pid_real;
  uint64_t robust_head;
  uint32_t trace_reasons;
};

struct keeper_proc_slot {
  int      in_use;
  int      pidfd;
  uint32_t pid_real;
  uint32_t pid_virt;
  uint32_t ppid_virt;
  uint32_t pgid_virt;
  uint32_t sid_virt;
  uint32_t uid;
  uint32_t gid;
  uint32_t flags;
  uint32_t ns_pid;
};

struct keeper_vfd_slot {
  int      in_use;
  int      owner_end_fd;
  uint64_t cookie;
  uint32_t owner_vpid;
  uint32_t open_flags;
  uint64_t offset;
  char     path[128];
  char     content[AYANA_KEEPER_MAX_IO];
  uint32_t content_len;
};

struct cleanup_waiter {
  int      in_use;
  int      client_fd;
  uint32_t req_seq;
  uint32_t wait_pid_real;
};

struct keeper_ctx {
  int      lock_fd;
  int      state_fd;
  int      listen_fd;
  int      ep_fd;
  uint8_t *sh_rw;
  uint64_t sh_size;
  struct timespec start_ts;

  int      tcmd_pipe[2];
  int      tack_pipe[2];
  int      tdone_pipe[2];
  pthread_t tracer_th;
  int      tracer_started;
  uint32_t next_tcmd_seq;

  struct keeper_proc_slot procs[AYANA_KEEPER_MAX_PROCS];
  struct keeper_vfd_slot  vfds[AYANA_KEEPER_MAX_VFDS];
  struct cleanup_waiter   waiters[AYANA_KEEPER_MAX_WAITERS];
};

static uint64_t query_sock_cookie_host(int fd) {
  uint64_t ck = 0ULL;
  socklen_t len = sizeof(ck);
  if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &ck, &len) == 0 && ck != 0ULL) {
    return ck;
  }
  struct stat st;
  if (fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
    return 0x8000000000000000ULL |
           (((uint64_t)st.st_dev & 0xffffULL) << 40) |
           ((uint64_t)st.st_ino & 0xffffffffffULL);
  }
  return 0ULL;
}

/* -------------------------------------------------------------------------
 * Dedicated ptrace tracer thread (sections 2.2, 3.6)
 * ------------------------------------------------------------------------- */
struct linux_robust_list_head_64 {
  uint64_t list_next;
  int64_t  futex_offset;
  uint64_t list_op_pending;
};

static int vm_read_remote(pid_t pid, uint64_t addr, void *buf, size_t len) {
  struct iovec li = { buf, len };
  struct iovec ri = { (void *)(uintptr_t)addr, len };
  long n = syscall(__NR_process_vm_readv, (long)pid, &li, 1L, &ri, 1L, 0L);
  return (n == (long)len) ? 0 : -1;
}

static int vm_write_remote(pid_t pid, uint64_t addr, const void *buf, size_t len) {
  struct iovec li = { (void *)(uintptr_t)buf, len };
  struct iovec ri = { (void *)(uintptr_t)addr, len };
  long n = syscall(__NR_process_vm_writev, (long)pid, &li, 1L, &ri, 1L, 0L);
  return (n == (long)len) ? 0 : -1;
}

static uint32_t walk_and_clean_robust_list(pid_t pid, uint64_t head_addr) {
  if (head_addr == 0ULL) return 0u;
  struct linux_robust_list_head_64 head;
  if (vm_read_remote(pid, head_addr, &head, sizeof(head)) != 0) return 0u;

  uint32_t cleaned = 0u;
  uint64_t cur = head.list_next;
  for (uint32_t step = 0; step < 64u && cur != 0ULL && cur != head_addr; step++) {
    uint64_t next_ptr = 0ULL;
    if (vm_read_remote(pid, cur, &next_ptr, sizeof(next_ptr)) != 0) break;
    uint64_t futex_addr = (uint64_t)((int64_t)cur + head.futex_offset);
    uint32_t fval = 0u;
    if (vm_read_remote(pid, futex_addr, &fval, sizeof(fval)) == 0) {
      if ((fval & FUTEX_TID_MASK) == (uint32_t)pid) {
        uint32_t new_val = (fval & ~FUTEX_TID_MASK) | FUTEX_OWNER_DIED;
        if (vm_write_remote(pid, futex_addr, &new_val, sizeof(new_val)) == 0) {
          cleaned++;
        }
      }
    }
    cur = next_ptr & ~1ULL;
  }
  if (head.list_op_pending != 0ULL) {
    uint64_t futex_addr = (uint64_t)((int64_t)(head.list_op_pending & ~1ULL) + head.futex_offset);
    uint32_t fval = 0u;
    if (vm_read_remote(pid, futex_addr, &fval, sizeof(fval)) == 0 &&
        (fval & FUTEX_TID_MASK) == (uint32_t)pid) {
      uint32_t new_val = (fval & ~FUTEX_TID_MASK) | FUTEX_OWNER_DIED;
      if (vm_write_remote(pid, futex_addr, &new_val, sizeof(new_val)) == 0) {
        cleaned++;
      }
    }
  }
  return cleaned;
}

static void *tracer_thread_main(void *arg) {
  struct keeper_ctx *k = (struct keeper_ctx *)arg;
  struct traced_entry table[AYANA_KEEPER_MAX_PROCS];
  memset(table, 0, sizeof(table));

  int cmd_fd = k->tcmd_pipe[0];
  int fl = fcntl(cmd_fd, F_GETFL, 0);
  if (fl >= 0) fcntl(cmd_fd, F_SETFL, fl | O_NONBLOCK);

  int running = 1;
  while (running && !g_stop) {
    struct trace_cmd cmd;
    while (read(cmd_fd, &cmd, sizeof(cmd)) == (ssize_t)sizeof(cmd)) {
      if (cmd.kind == TCMD_QUIT) {
        running = 0;
        break;
      } else if (cmd.kind == TCMD_ATTACH) {
        int32_t ack = -EINVAL;
        if (cmd.pid_real > 0u) {
          int slot = -1;
          for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
            if (table[i].active && table[i].pid_real == cmd.pid_real) { slot = (int)i; break; }
            if (!table[i].active && slot < 0) slot = (int)i;
          }
          if (slot < 0) {
            ack = -ENOMEM;
          } else if (!table[slot].active) {
            errno = 0;
            long pr = raw_ptrace(PTRACE_SEIZE, (pid_t)cmd.pid_real, NULL,
                                 (void *)(uintptr_t)(PTRACE_O_TRACEEXIT | PTRACE_O_TRACEFORK |
                                                     PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE));
            if (pr == 0) {
              table[slot].active = 1;
              table[slot].pid_real = cmd.pid_real;
              table[slot].robust_head = cmd.robust_head;
              table[slot].trace_reasons = 1u;
              ack = 0;
            } else {
              ack = (errno != 0) ? -errno : -EPERM;
            }
          } else {
            if (cmd.robust_head != 0ULL) table[slot].robust_head = cmd.robust_head;
            ack = 0;
          }
        }
        struct trace_ack amsg = { cmd.seq, ack };
        ssize_t aw = write(k->tack_pipe[1], &amsg, sizeof(amsg));
        (void)aw;
      } else if (cmd.kind == TCMD_DETACH && cmd.pid_real > 0u) {
        for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
          if (table[i].active && table[i].pid_real == cmd.pid_real) {
            raw_ptrace(PTRACE_DETACH, (pid_t)cmd.pid_real, NULL, NULL);
            table[i].active = 0;
            break;
          }
        }
      }
    }

    int any_event = 0;
    for (;;) {
      int st = 0;
      pid_t wp = waitpid(-1, &st, __WALL | WNOHANG);
      if (wp <= 0) break;
      any_event = 1;

      int idx = -1;
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
        if (table[i].active && table[i].pid_real == (uint32_t)wp) { idx = (int)i; break; }
      }

      if (WIFSTOPPED(st)) {
        int ev = (st >> 16) & 0xff;
        int sig = WSTOPSIG(st);
        if (ev == PTRACE_EVENT_EXIT) {
          uint32_t cleaned = 0u;
          if (idx >= 0) {
            cleaned = walk_and_clean_robust_list(wp, table[idx].robust_head);
            table[idx].active = 0;
          }
          struct trace_done_msg dm = { (uint32_t)wp, cleaned };
          ssize_t wr = write(k->tdone_pipe[1], &dm, sizeof(dm));
          (void)wr;
          raw_ptrace(PTRACE_CONT, wp, NULL, NULL);
        } else if (ev != 0) {
          raw_ptrace(PTRACE_CONT, wp, NULL, NULL);
        } else {
          raw_ptrace(PTRACE_CONT, wp, NULL, (void *)(uintptr_t)(sig == SIGTRAP ? 0 : sig));
        }
      } else if (WIFEXITED(st) || WIFSIGNALED(st)) {
        if (idx >= 0) {
          table[idx].active = 0;
          struct trace_done_msg dm = { (uint32_t)wp, 0u };
          ssize_t wr = write(k->tdone_pipe[1], &dm, sizeof(dm));
          (void)wr;
        }
      }
    }

    if (!any_event && running) {
      struct pollfd pfd = { cmd_fd, POLLIN, 0 };
      poll(&pfd, 1, 5);
    }
  }

  /* Detach cleanly without killing tracees (no PTRACE_O_EXITKILL). */
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (table[i].active) raw_ptrace(PTRACE_DETACH, (pid_t)table[i].pid_real, NULL, NULL);
  }
  return NULL;
}

/* -------------------------------------------------------------------------
 * Shared-state active/draft publishers (4.5)
 * ------------------------------------------------------------------------- */
static void publish_procs_table(struct keeper_ctx *k) {
  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)k->sh_rw;
  uint32_t drf = 0u;
  struct ayana_sh_proc *cells = (struct ayana_sh_proc *)ayana_shstate_writer_begin_draft(
      k->sh_rw, k->sh_size, AYANA_TBL_PROCS, &drf);
  if (!cells) return;
  uint32_t cnt = 0u;
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (!k->procs[i].in_use) continue;
    struct ayana_sh_proc *c = &cells[cnt++];
    memset(c, 0, sizeof(*c));
    c->pid_real = k->procs[i].pid_real;
    c->pid_virt = k->procs[i].pid_virt;
    c->ppid_virt = k->procs[i].ppid_virt;
    c->pgid_virt = k->procs[i].pgid_virt;
    c->sid_virt = k->procs[i].sid_virt;
    c->uid = k->procs[i].uid;
    c->gid = k->procs[i].gid;
    c->flags = k->procs[i].flags;
    c->ns_pid = k->procs[i].ns_pid;
    c->ns_mnt = 1u;
    c->ns_user = 1u;
    c->ns_uts = 1u;
    c->ns_ipc = 1u;
    c->ns_net = 1u;
  }
  ayana_shstate_writer_commit_draft(hdr, AYANA_TBL_PROCS, drf, cnt);
}

static void publish_vfds_table(struct keeper_ctx *k) {
  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)k->sh_rw;
  uint32_t drf = 0u;
  struct ayana_sh_vfd *cells = (struct ayana_sh_vfd *)ayana_shstate_writer_begin_draft(
      k->sh_rw, k->sh_size, AYANA_TBL_VFDS, &drf);
  if (!cells) return;
  uint32_t cnt = 0u;
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_VFDS; i++) {
    if (!k->vfds[i].in_use) continue;
    struct ayana_sh_vfd *c = &cells[cnt++];
    memset(c, 0, sizeof(*c));
    c->cookie = k->vfds[i].cookie;
    c->kind = AYANA_VFD_KIND_GENERATED;
    c->owner_pid = k->vfds[i].owner_vpid;
    c->flags = k->vfds[i].open_flags;
    snprintf(c->path, sizeof(c->path), "%s", k->vfds[i].path);
  }
  ayana_shstate_writer_commit_draft(hdr, AYANA_TBL_VFDS, drf, cnt);
}

static void publish_default_mounts(struct keeper_ctx *k) {
  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)k->sh_rw;
  uint32_t drf = 0u;
  struct ayana_sh_mount *cells = (struct ayana_sh_mount *)ayana_shstate_writer_begin_draft(
      k->sh_rw, k->sh_size, AYANA_TBL_MOUNTS, &drf);
  if (!cells) return;
  memset(cells, 0, 2u * sizeof(*cells));
  cells[0].ns_mnt = 1u; cells[0].kind = 1u;
  snprintf(cells[0].vprefix, sizeof(cells[0].vprefix), "/");
  snprintf(cells[0].real_path, sizeof(cells[0].real_path), "ayana-rootfs");
  cells[1].ns_mnt = 1u; cells[1].kind = 3u;
  snprintf(cells[1].vprefix, sizeof(cells[1].vprefix), "/proc");
  snprintf(cells[1].real_path, sizeof(cells[1].real_path), "proc");
  ayana_shstate_writer_commit_draft(hdr, AYANA_TBL_MOUNTS, drf, 2u);
}

static int send_reply_io(int cfd, const struct ayana_keeper_rep *rep,
                         const void *payload, uint32_t payload_len, int send_fd) {
  struct iovec iov[2];
  iov[0].iov_base = (void *)(uintptr_t)rep;
  iov[0].iov_len = sizeof(*rep);
  size_t cnt = 1u;
  if (payload && payload_len > 0u) {
    iov[1].iov_base = (void *)(uintptr_t)payload;
    iov[1].iov_len = payload_len;
    cnt = 2u;
  }

  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } u;
  memset(&u, 0, sizeof(u));

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = iov;
  msg.msg_iovlen = cnt;
  if (send_fd >= 0) {
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
  }
  return (sendmsg(cfd, &msg, MSG_NOSIGNAL) >= (ssize_t)sizeof(*rep)) ? 0 : -1;
}

static void wake_cleanup_waiters(struct keeper_ctx *k, uint32_t pid_real) {
  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)k->sh_rw;
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_WAITERS; i++) {
    if (!k->waiters[i].in_use || k->waiters[i].wait_pid_real != pid_real) continue;
    struct ayana_keeper_rep rep;
    memset(&rep, 0, sizeof(rep));
    rep.magic = AYANA_KEEPER_MAGIC;
    rep.version = AYANA_KEEPER_VERSION;
    rep.seq = k->waiters[i].req_seq;
    rep.status = 0;
    rep.shstate_seq = hdr->global_seq;
    send_reply_io(k->waiters[i].client_fd, &rep, NULL, 0u, -1);
    k->waiters[i].in_use = 0;
  }
}

static int proc_is_gone_esrch(uint32_t pid_real) {
  if (pid_real == 0u) return 1;
  return (kill((pid_t)pid_real, 0) == -1 && errno == ESRCH) ? 1 : 0;
}

static void mark_proc_dead_and_cleaned(struct keeper_ctx *k, uint32_t pid_real, int from_tracer) {
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (!k->procs[i].in_use || k->procs[i].pid_real != pid_real) continue;
    if (k->procs[i].pidfd >= 0) {
      epoll_ctl(k->ep_fd, EPOLL_CTL_DEL, k->procs[i].pidfd, NULL);
      close(k->procs[i].pidfd);
      k->procs[i].pidfd = -1;
    }
    k->procs[i].flags &= ~AYANA_SHPROC_F_ALIVE;
    k->procs[i].flags |= AYANA_SHPROC_F_ZOMBIE;
    if (from_tracer || (k->procs[i].flags & AYANA_SHPROC_F_NEEDS_CLEANUP) == 0u) {
      k->procs[i].flags |= AYANA_SHPROC_F_CLEANED;
    }
    publish_procs_table(k);
    if ((k->procs[i].flags & AYANA_SHPROC_F_CLEANED) != 0u) {
      wake_cleanup_waiters(k, pid_real);
    }
    return;
  }
}

static int vpid_in_use(const struct keeper_ctx *k, uint32_t vpid, uint32_t ns_pid) {
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (k->procs[i].in_use && (k->procs[i].flags & AYANA_SHPROC_F_ALIVE) != 0u &&
        k->procs[i].ns_pid == ns_pid && k->procs[i].pid_virt == vpid) {
      return 1;
    }
  }
  return 0;
}

static uint32_t alloc_unique_vpid(const struct keeper_ctx *k, uint32_t want, uint32_t ns_pid) {
  if (want != 0u && !vpid_in_use(k, want, ns_pid)) return want;
  for (uint32_t cand = 2u; cand < 65536u; cand++) {
    if (!vpid_in_use(k, cand, ns_pid)) return cand;
  }
  return want ? want : 2u;
}

static int register_or_update_proc(struct keeper_ctx *k, uint32_t pid_real, uint32_t pid_virt_req,
                                   uint32_t ppid_virt, uint32_t uid, uint32_t gid) {
  int slot = -1;
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (k->procs[i].in_use && k->procs[i].pid_real == pid_real) { slot = (int)i; break; }
    if (!k->procs[i].in_use && slot < 0) slot = (int)i;
  }
  if (slot < 0) {
    for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
      if (k->procs[i].in_use && (k->procs[i].flags & AYANA_SHPROC_F_CLEANED) != 0u) {
        slot = (int)i;
        k->procs[i].in_use = 0;
        break;
      }
    }
  }
  if (slot < 0) return -ENOMEM;

  struct keeper_proc_slot *ps = &k->procs[slot];
  if (!ps->in_use) {
    uint32_t vpid = alloc_unique_vpid(k, pid_virt_req ? pid_virt_req : pid_real, 1u);
    memset(ps, 0, sizeof(*ps));
    ps->in_use = 1;
    ps->pidfd = -1;
    ps->pid_real = pid_real;
    ps->pid_virt = vpid;
    ps->ppid_virt = ppid_virt;
    ps->pgid_virt = vpid;
    ps->sid_virt = vpid;
    ps->uid = uid;
    ps->gid = gid;
    ps->ns_pid = 1u;
    ps->flags = AYANA_SHPROC_F_ALIVE | ((ps->pid_virt != ps->pid_real) ? AYANA_SHPROC_F_TRANSLATED : 0u);

    long pfd = syscall(__NR_pidfd_open, (int)pid_real, 0);
    if (pfd >= 0) {
      fcntl((int)pfd, F_SETFD, FD_CLOEXEC);
      ps->pidfd = (int)pfd;
      struct epoll_event ev;
      ev.events = EPOLLIN;
      ev.data.u64 = ep_tag(EP_KIND_PIDFD, (uint32_t)slot);
      epoll_ctl(k->ep_fd, EPOLL_CTL_ADD, ps->pidfd, &ev);
    }
  } else {
    ps->flags |= AYANA_SHPROC_F_ALIVE;
    ps->flags &= ~(AYANA_SHPROC_F_ZOMBIE | AYANA_SHPROC_F_CLEANED);
  }
  publish_procs_table(k);
  return slot;
}

static void generate_vfd_content(struct keeper_ctx *k, struct keeper_vfd_slot *vs) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  double up = (double)(now.tv_sec - k->start_ts.tv_sec) +
              (double)(now.tv_nsec - k->start_ts.tv_nsec) / 1e9;
  if (up < 0.01) up = 0.01;

  uint32_t alive = 0u;
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (k->procs[i].in_use && (k->procs[i].flags & AYANA_SHPROC_F_ALIVE)) alive++;
  }
  if (alive == 0u) alive = 1u;

  int n = 0;
  if (strcmp(vs->path, "/proc/uptime") == 0) {
    n = snprintf(vs->content, sizeof(vs->content), "%.2f %.2f\n", up, up * 2.0);
  } else if (strcmp(vs->path, "/proc/loadavg") == 0) {
    n = snprintf(vs->content, sizeof(vs->content), "0.05 0.03 0.01 1/%u %u\n", alive, vs->owner_vpid);
  } else if (strcmp(vs->path, "/proc/stat") == 0) {
    n = snprintf(vs->content, sizeof(vs->content),
                 "cpu  10 0 10 1000 0 0 0 0 0 0\n"
                 "cpu0 10 0 10 1000 0 0 0 0 0 0\n"
                 "btime %lld\n"
                 "processes %u\n"
                 "procs_running 1\n"
                 "procs_blocked 0\n",
                 (long long)time(NULL) - (long long)up, alive);
  } else if (strcmp(vs->path, "/proc/mounts") == 0 || strcmp(vs->path, "/proc/self/mounts") == 0) {
    n = snprintf(vs->content, sizeof(vs->content),
                 "ayana-rootfs / ext4 rw,relatime 0 0\n"
                 "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n");
  } else if (strstr(vs->path, "/status") != NULL) {
    uint32_t want_vpid = vs->owner_vpid;
    if (strncmp(vs->path, "/proc/", 6) == 0 && vs->path[6] >= '0' && vs->path[6] <= '9') {
      want_vpid = (uint32_t)strtoul(vs->path + 6, NULL, 10);
    }
    uint32_t ppid = 0u, uid = 0u, gid = 0u;
    for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
      if (k->procs[i].in_use && k->procs[i].pid_virt == want_vpid) {
        ppid = k->procs[i].ppid_virt;
        uid = k->procs[i].uid;
        gid = k->procs[i].gid;
        break;
      }
    }
    n = snprintf(vs->content, sizeof(vs->content),
                 "Name:\tayana-proc\n"
                 "State:\tR (running)\n"
                 "Tgid:\t%u\n"
                 "Pid:\t%u\n"
                 "PPid:\t%u\n"
                 "Uid:\t%u\t%u\t%u\t%u\n"
                 "Gid:\t%u\t%u\t%u\t%u\n"
                 "NoNewPrivs:\t0\n"
                 "Seccomp:\t0\n",
                 want_vpid, want_vpid, ppid, uid, uid, uid, uid, gid, gid, gid, gid);
  } else if (strstr(vs->path, "/cmdline") != NULL) {
    n = snprintf(vs->content, sizeof(vs->content), "ayana-proc");
    if (n >= 0 && (size_t)n + 1u < sizeof(vs->content)) n++;
  } else {
    n = 0;
  }

  vs->content_len = (n > 0) ? (uint32_t)n : 0u;
  if (vs->content_len > sizeof(vs->content)) vs->content_len = sizeof(vs->content);
}

static void release_vfd_slot(struct keeper_ctx *k, uint32_t idx) {
  if (idx >= AYANA_KEEPER_MAX_VFDS || !k->vfds[idx].in_use) return;
  if (k->vfds[idx].owner_end_fd >= 0) {
    epoll_ctl(k->ep_fd, EPOLL_CTL_DEL, k->vfds[idx].owner_end_fd, NULL);
    close(k->vfds[idx].owner_end_fd);
    k->vfds[idx].owner_end_fd = -1;
  }
  k->vfds[idx].in_use = 0;
  publish_vfds_table(k);
}

static void handle_client_msg(struct keeper_ctx *k, int cfd) {
  struct ayana_keeper_req req;
  char pay[512];
  struct iovec iov[2] = { { &req, sizeof(req) }, { pay, sizeof(pay) - 1u } };
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = iov;
  msg.msg_iovlen = 2;

  ssize_t nr = recvmsg(cfd, &msg, 0);
  if (nr <= 0) {
    for (uint32_t i = 0; i < AYANA_KEEPER_MAX_WAITERS; i++) {
      if (k->waiters[i].in_use && k->waiters[i].client_fd == cfd) {
        k->waiters[i].in_use = 0;
      }
    }
    epoll_ctl(k->ep_fd, EPOLL_CTL_DEL, cfd, NULL);
    close(cfd);
    return;
  }
  if (nr < (ssize_t)sizeof(req) || req.magic != AYANA_KEEPER_MAGIC ||
      req.version != AYANA_KEEPER_VERSION) {
    return;
  }
  size_t pay_len = (size_t)nr - sizeof(req);
  pay[pay_len] = '\0';

  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)k->sh_rw;
  struct ayana_keeper_rep rep;
  memset(&rep, 0, sizeof(rep));
  rep.magic = AYANA_KEEPER_MAGIC;
  rep.version = AYANA_KEEPER_VERSION;
  rep.seq = req.seq;
  rep.shstate_seq = hdr->global_seq;

  switch (req.op) {
    case AYANA_KOP_PING:
      rep.val0 = req.arg0 ^ 0x55aaULL;
      rep.val1 = (uint64_t)getpid();
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;

    case AYANA_KOP_PROC_FORK: {
      int s = register_or_update_proc(k, req.pid_real, req.pid_virt,
                                      (uint32_t)req.arg0, 0u, 0u);
      if (s < 0) rep.status = s;
      else rep.val0 = k->procs[s].pid_virt;
      rep.shstate_seq = hdr->global_seq;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
    }

    case AYANA_KOP_PROC_EXEC: {
      int s = register_or_update_proc(k, req.pid_real, req.pid_virt, 0u, 0u, 0u);
      if (s < 0) {
        rep.status = s;
      } else {
        rep.val0 = k->procs[s].pid_virt;
        if ((k->procs[s].flags & AYANA_SHPROC_F_TRACED) != 0u) {
          k->procs[s].flags &= ~(AYANA_SHPROC_F_TRACED | AYANA_SHPROC_F_NEEDS_CLEANUP);
          struct trace_cmd cmd = { TCMD_DETACH, req.pid_real, 0u, 0u, 0ULL };
          ssize_t w = write(k->tcmd_pipe[1], &cmd, sizeof(cmd));
          (void)w;
          publish_procs_table(k);
        }
      }
      rep.shstate_seq = hdr->global_seq;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
    }

    case AYANA_KOP_PROC_EXIT:
      mark_proc_dead_and_cleaned(k, req.pid_real, 0);
      rep.shstate_seq = hdr->global_seq;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;

    case AYANA_KOP_PROC_SETPGID:
    case AYANA_KOP_PROC_SETSID: {
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
        if (k->procs[i].in_use && k->procs[i].pid_real == req.pid_real) {
          if (req.op == AYANA_KOP_PROC_SETSID) {
            k->procs[i].pgid_virt = k->procs[i].pid_virt;
            k->procs[i].sid_virt = k->procs[i].pid_virt;
          } else {
            k->procs[i].pgid_virt = (uint32_t)req.arg0;
          }
          publish_procs_table(k);
          break;
        }
      }
      rep.shstate_seq = hdr->global_seq;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
    }

    case AYANA_KOP_ATTACH_TRACE: {
      if (!k->tracer_started) {
        rep.status = -EAGAIN;
      } else {
        int s = register_or_update_proc(k, req.pid_real, req.pid_virt, 0u, 0u, 0u);
        if (s < 0) {
          rep.status = s;
        } else {
          /* Drain any stale ack left over from an earlier timed-out attach. */
          struct trace_ack stale;
          while (read(k->tack_pipe[0], &stale, sizeof(stale)) == (ssize_t)sizeof(stale)) {}
          uint32_t my_seq = ++k->next_tcmd_seq;
          if (my_seq == 0u) my_seq = ++k->next_tcmd_seq;
          struct trace_cmd cmd = { TCMD_ATTACH, req.pid_real, my_seq, 0u, req.arg0 };
          int32_t ack = -ETIMEDOUT;
          if (write(k->tcmd_pipe[1], &cmd, sizeof(cmd)) == (ssize_t)sizeof(cmd)) {
            struct timespec t_start, t_now;
            clock_gettime(CLOCK_MONOTONIC, &t_start);
            for (;;) {
              clock_gettime(CLOCK_MONOTONIC, &t_now);
              int64_t elapsed_ms = (t_now.tv_sec - t_start.tv_sec) * 1000LL +
                                   (t_now.tv_nsec - t_start.tv_nsec) / 1000000LL;
              int rem_ms = (elapsed_ms >= 2000LL) ? 0 : (int)(2000LL - elapsed_ms);
              if (rem_ms <= 0) break;
              struct pollfd apf = { k->tack_pipe[0], POLLIN, 0 };
              int pr = poll(&apf, 1, rem_ms);
              if (pr <= 0) break;
              struct trace_ack amsg;
              ssize_t ar = read(k->tack_pipe[0], &amsg, sizeof(amsg));
              if (ar == (ssize_t)sizeof(amsg)) {
                if (amsg.seq == my_seq) { ack = amsg.status; break; }
                /* Discard stale ack from a previous seq and keep waiting. */
              }
            }
          }
          if (ack == 0) {
            k->procs[s].flags |= AYANA_SHPROC_F_TRACED | AYANA_SHPROC_F_NEEDS_CLEANUP;
            publish_procs_table(k);
            rep.status = 0;
          } else {
            k->procs[s].flags &= ~(AYANA_SHPROC_F_TRACED | AYANA_SHPROC_F_NEEDS_CLEANUP);
            if (k->procs[s].pidfd < 0 && (ack == -ESRCH || proc_is_gone_esrch(req.pid_real))) {
              mark_proc_dead_and_cleaned(k, req.pid_real, 0);
            } else {
              publish_procs_table(k);
            }
            rep.status = ack;
          }
        }
      }
      rep.shstate_seq = hdr->global_seq;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
    }

    case AYANA_KOP_WAIT_CLEANUP: {
      uint32_t target = (uint32_t)req.arg0;
      int already_clean = 1;
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
        if (k->procs[i].in_use && k->procs[i].pid_real == target) {
          if ((k->procs[i].flags & AYANA_SHPROC_F_NEEDS_CLEANUP) != 0u &&
              (k->procs[i].flags & AYANA_SHPROC_F_CLEANED) == 0u) {
            already_clean = 0;
          }
          break;
        }
      }
      if (already_clean) {
        send_reply_io(cfd, &rep, NULL, 0u, -1);
      } else {
        int parked = 0;
        for (uint32_t i = 0; i < AYANA_KEEPER_MAX_WAITERS; i++) {
          if (!k->waiters[i].in_use) {
            k->waiters[i].in_use = 1;
            k->waiters[i].client_fd = cfd;
            k->waiters[i].req_seq = req.seq;
            k->waiters[i].wait_pid_real = target;
            parked = 1;
            break;
          }
        }
        if (!parked) { rep.status = -ENOMEM; send_reply_io(cfd, &rep, NULL, 0u, -1); }
      }
      break;
    }

    case AYANA_KOP_VFD_OPEN: {
      int slot = -1;
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_VFDS; i++) {
        if (!k->vfds[i].in_use) { slot = (int)i; break; }
      }
      if (slot < 0) {
        rep.status = -EMFILE;
        send_reply_io(cfd, &rep, NULL, 0u, -1);
        break;
      }
      int sv[2] = { -1, -1 };
      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        rep.status = -errno;
        send_reply_io(cfd, &rep, NULL, 0u, -1);
        break;
      }
      uint64_t ck = query_sock_cookie_host(sv[1]);
      if (ck == 0ULL) {
        close(sv[0]); close(sv[1]);
        rep.status = -EIO;
        send_reply_io(cfd, &rep, NULL, 0u, -1);
        break;
      }
      struct keeper_vfd_slot *vs = &k->vfds[slot];
      memset(vs, 0, sizeof(*vs));
      vs->in_use = 1;
      vs->owner_end_fd = sv[0];
      vs->cookie = ck;
      vs->owner_vpid = req.pid_virt ? req.pid_virt : req.pid_real;
      vs->open_flags = (uint32_t)req.arg0;
      snprintf(vs->path, sizeof(vs->path), "%.127s", pay);
      generate_vfd_content(k, vs);

      struct epoll_event ev;
      ev.events = EPOLLHUP | EPOLLRDHUP | EPOLLERR;
      ev.data.u64 = ep_tag(EP_KIND_VFD, (uint32_t)slot);
      epoll_ctl(k->ep_fd, EPOLL_CTL_ADD, sv[0], &ev);

      publish_vfds_table(k);
      rep.val0 = ck;
      rep.shstate_seq = hdr->global_seq;
      send_reply_io(cfd, &rep, NULL, 0u, sv[1]);
      close(sv[1]);
      break;
    }

    case AYANA_KOP_VFD_READ: {
      uint64_t ck = req.arg0;
      struct keeper_vfd_slot *vs = NULL;
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_VFDS; i++) {
        if (k->vfds[i].in_use && k->vfds[i].cookie == ck) { vs = &k->vfds[i]; break; }
      }
      if (!vs) {
        rep.status = -EBADF;
        send_reply_io(cfd, &rep, NULL, 0u, -1);
        break;
      }
      int use_off = (req.flags & 1u) != 0u;
      uint64_t off = use_off ? req.arg1 : vs->offset;
      if (off == 0u) generate_vfd_content(k, vs);

      uint32_t want = (uint32_t)req.arg2;
      if (want > AYANA_KEEPER_MAX_IO) want = AYANA_KEEPER_MAX_IO;
      uint32_t avail = (off < vs->content_len) ? (vs->content_len - (uint32_t)off) : 0u;
      uint32_t send_n = (want < avail) ? want : avail;
      if (!use_off) vs->offset = off + send_n;
      rep.val0 = send_n;
      send_reply_io(cfd, &rep, send_n ? (vs->content + off) : NULL, send_n, -1);
      break;
    }

    case AYANA_KOP_VFD_LSEEK: {
      uint64_t ck = req.arg0;
      struct keeper_vfd_slot *vs = NULL;
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_VFDS; i++) {
        if (k->vfds[i].in_use && k->vfds[i].cookie == ck) { vs = &k->vfds[i]; break; }
      }
      if (!vs) { rep.status = -EBADF; send_reply_io(cfd, &rep, NULL, 0u, -1); break; }
      int64_t off = (int64_t)req.arg1;
      int whence = (int)req.arg2;
      int64_t next = -1;
      if (whence == SEEK_SET) next = off;
      else if (whence == SEEK_CUR) next = (int64_t)vs->offset + off;
      else if (whence == SEEK_END) next = (int64_t)vs->content_len + off;
      if (next < 0) rep.status = -EINVAL;
      else { vs->offset = (uint64_t)next; rep.val0 = (uint64_t)next; }
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
    }

    case AYANA_KOP_VFD_STAT: {
      uint64_t ck = req.arg0;
      struct keeper_vfd_slot *vs = NULL;
      for (uint32_t i = 0; i < AYANA_KEEPER_MAX_VFDS; i++) {
        if (k->vfds[i].in_use && k->vfds[i].cookie == ck) { vs = &k->vfds[i]; break; }
      }
      if (!vs) { rep.status = -EBADF; send_reply_io(cfd, &rep, NULL, 0u, -1); break; }
      generate_vfd_content(k, vs);
      rep.val0 = vs->content_len;
      rep.val1 = 0100444u;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
    }

    default:
      rep.status = -ENOSYS;
      send_reply_io(cfd, &rep, NULL, 0u, -1);
      break;
  }
}

static int init_or_recover_shstate(struct keeper_ctx *k, const struct ayana_keeper_cfg *cfg) {
  k->state_fd = open(cfg->state_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (k->state_fd < 0) return -errno;

  struct stat st;
  if (fstat(k->state_fd, &st) != 0) return -errno;
  int existing = (st.st_size >= (off_t)AYANA_KEEPER_STATE_SIZE);
  if (!existing) {
    if (ftruncate(k->state_fd, (off_t)AYANA_KEEPER_STATE_SIZE) != 0) return -errno;
  }

  k->sh_size = AYANA_KEEPER_STATE_SIZE;
  k->sh_rw = (uint8_t *)mmap(NULL, k->sh_size, PROT_READ | PROT_WRITE, MAP_SHARED, k->state_fd, 0);
  if (k->sh_rw == MAP_FAILED) { k->sh_rw = NULL; return -errno; }

  struct ayana_shstate_header *hdr = (struct ayana_shstate_header *)k->sh_rw;
  if (existing && hdr->magic == AYANA_SHSTATE_MAGIC && hdr->version == AYANA_SHSTATE_VERSION) {
    __atomic_fetch_add(&hdr->generation, 1u, __ATOMIC_ACQ_REL);
    struct ayana_shstate_view view = { k->state_fd, 0, k->sh_rw, k->sh_size };
    for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
      struct ayana_sh_proc cell;
      if (ayana_shstate_read_cell(&view, AYANA_TBL_PROCS, i, &cell, sizeof(cell)) <= 0) break;
      if ((cell.flags & AYANA_SHPROC_F_ALIVE) == 0u) continue;
      int s = register_or_update_proc(k, cell.pid_real, cell.pid_virt, cell.ppid_virt, cell.uid, cell.gid);
      if (s >= 0 && k->procs[s].pidfd < 0 && proc_is_gone_esrch(cell.pid_real)) {
        mark_proc_dead_and_cleaned(k, cell.pid_real, 1);
      }
    }
    publish_vfds_table(k);
  } else {
    ayana_shstate_writer_init(hdr, cfg->container_id ? cfg->container_id : 1ULL, k->sh_size);
    ayana_shstate_writer_config_table(hdr, AYANA_TBL_PROCS, sizeof(struct ayana_sh_proc),
                                      AYANA_KEEPER_MAX_PROCS, OFF_PROCS_0, OFF_PROCS_1);
    ayana_shstate_writer_config_table(hdr, AYANA_TBL_MOUNTS, sizeof(struct ayana_sh_mount),
                                      16u, OFF_MOUNTS_0, OFF_MOUNTS_1);
    ayana_shstate_writer_config_table(hdr, AYANA_TBL_NAMESPACES, sizeof(struct ayana_sh_ns),
                                      16u, OFF_NS_0, OFF_NS_1);
    ayana_shstate_writer_config_table(hdr, AYANA_TBL_VFDS, sizeof(struct ayana_sh_vfd),
                                      AYANA_KEEPER_MAX_VFDS, OFF_VFDS_0, OFF_VFDS_1);
    publish_default_mounts(k);
    publish_procs_table(k);
    publish_vfds_table(k);
  }
  return 0;
}

static int bind_keeper_socket(const char *sock_path) {
  int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) return -errno;

  struct sockaddr_un sa;
  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  size_t slen = strlen(sock_path);
  if (slen == 0u || slen >= sizeof(sa.sun_path)) { close(fd); return -EINVAL; }

  socklen_t addr_len;
  if (sock_path[0] == '@') {
    sa.sun_path[0] = '\0';
    memcpy(sa.sun_path + 1, sock_path + 1, slen - 1u);
    addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen);
  } else {
    unlink(sock_path);
    memcpy(sa.sun_path, sock_path, slen + 1u);
    addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen + 1u);
  }

  int bound = 0;
  for (int attempt = 0; attempt < 20; attempt++) {
    if (bind(fd, (struct sockaddr *)&sa, addr_len) == 0) { bound = 1; break; }
    if (errno != EADDRINUSE) break;
    struct timespec nap = { 0, 10000000 };
    nanosleep(&nap, NULL);
  }
  if (!bound || listen(fd, 64) != 0) {
    int err = -errno;
    close(fd);
    return err;
  }
  return fd;
}

int ayana_keeper_run(const struct ayana_keeper_cfg *cfg) {
  if (!cfg || !cfg->lock_path || !cfg->state_path || !cfg->sock_path) return -EINVAL;

  g_stop = 0;
  signal(SIGPIPE, SIG_IGN);
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_term_signal;
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);

  struct keeper_ctx k;
  memset(&k, 0, sizeof(k));
  k.lock_fd = k.state_fd = k.listen_fd = k.ep_fd = -1;
  k.tcmd_pipe[0] = k.tcmd_pipe[1] = k.tack_pipe[0] = k.tack_pipe[1] = -1;
  k.tdone_pipe[0] = k.tdone_pipe[1] = -1;
  clock_gettime(CLOCK_MONOTONIC, &k.start_ts);

  k.lock_fd = open(cfg->lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (k.lock_fd < 0) return -errno;

  int fl_op = LOCK_EX | (cfg->nonblock_lock ? LOCK_NB : 0);
  while (flock(k.lock_fd, fl_op) != 0) {
    if (errno == EINTR && !g_stop) continue;
    int err = -errno;
    close(k.lock_fd);
    return err;
  }
  if (g_stop) { close(k.lock_fd); return 0; }

  if (ftruncate(k.lock_fd, 0) == 0) {
    char pbuf[32];
    int pn = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)getpid());
    if (pn > 0) { ssize_t w = pwrite(k.lock_fd, pbuf, (size_t)pn, 0); (void)w; }
  }

  k.ep_fd = epoll_create1(EPOLL_CLOEXEC);
  if (k.ep_fd < 0) { close(k.lock_fd); return -errno; }

  int rc = init_or_recover_shstate(&k, cfg);
  if (rc < 0) goto out;

  k.listen_fd = bind_keeper_socket(cfg->sock_path);
  if (k.listen_fd < 0) { rc = k.listen_fd; goto out; }

  if (pipe2(k.tcmd_pipe, O_CLOEXEC) != 0 || pipe2(k.tack_pipe, O_CLOEXEC | O_NONBLOCK) != 0 ||
      pipe2(k.tdone_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
    rc = -errno;
    goto out;
  }

  if (pthread_create(&k.tracer_th, NULL, tracer_thread_main, &k) == 0) {
    k.tracer_started = 1;
  }

  struct epoll_event ev;
  ev.events = EPOLLIN;
  ev.data.u64 = ep_tag(EP_KIND_LISTEN, (uint32_t)k.listen_fd);
  epoll_ctl(k.ep_fd, EPOLL_CTL_ADD, k.listen_fd, &ev);

  ev.events = EPOLLIN;
  ev.data.u64 = ep_tag(EP_KIND_TDONE, (uint32_t)k.tdone_pipe[0]);
  epoll_ctl(k.ep_fd, EPOLL_CTL_ADD, k.tdone_pipe[0], &ev);

  struct epoll_event events[32];
  while (!g_stop) {
    int n = epoll_wait(k.ep_fd, events, 32, 200);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; i++) {
      uint32_t kind = ep_kind(events[i].data.u64);
      uint32_t val = ep_val(events[i].data.u64);
      if (kind == EP_KIND_LISTEN) {
        for (;;) {
          int cfd = accept4(k.listen_fd, NULL, NULL, SOCK_CLOEXEC);
          if (cfd < 0) break;
          struct epoll_event cev;
          cev.events = EPOLLIN;
          cev.data.u64 = ep_tag(EP_KIND_CLIENT, (uint32_t)cfd);
          epoll_ctl(k.ep_fd, EPOLL_CTL_ADD, cfd, &cev);
        }
      } else if (kind == EP_KIND_CLIENT) {
        handle_client_msg(&k, (int)val);
      } else if (kind == EP_KIND_PIDFD) {
        if (val < AYANA_KEEPER_MAX_PROCS && k.procs[val].in_use) {
          mark_proc_dead_and_cleaned(&k, k.procs[val].pid_real, 0);
        }
      } else if (kind == EP_KIND_VFD) {
        release_vfd_slot(&k, val);
      } else if (kind == EP_KIND_TDONE) {
        struct trace_done_msg dm;
        while (read(k.tdone_pipe[0], &dm, sizeof(dm)) == (ssize_t)sizeof(dm)) {
          mark_proc_dead_and_cleaned(&k, dm.pid_real, 1);
        }
      }
    }
  }
  rc = 0;

out:
  if (k.tracer_started) {
    struct trace_cmd q = { TCMD_QUIT, 0u, 0u, 0u, 0ULL };
    ssize_t w = write(k.tcmd_pipe[1], &q, sizeof(q));
    (void)w;
    pthread_join(k.tracer_th, NULL);
  }
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_PROCS; i++) {
    if (k.procs[i].in_use && k.procs[i].pidfd >= 0) close(k.procs[i].pidfd);
  }
  for (uint32_t i = 0; i < AYANA_KEEPER_MAX_VFDS; i++) {
    if (k.vfds[i].in_use && k.vfds[i].owner_end_fd >= 0) close(k.vfds[i].owner_end_fd);
  }
  if (k.tcmd_pipe[0] >= 0) close(k.tcmd_pipe[0]);
  if (k.tcmd_pipe[1] >= 0) close(k.tcmd_pipe[1]);
  if (k.tack_pipe[0] >= 0) close(k.tack_pipe[0]);
  if (k.tack_pipe[1] >= 0) close(k.tack_pipe[1]);
  if (k.tdone_pipe[0] >= 0) close(k.tdone_pipe[0]);
  if (k.tdone_pipe[1] >= 0) close(k.tdone_pipe[1]);
  if (k.listen_fd >= 0) close(k.listen_fd);
  if (k.ep_fd >= 0) close(k.ep_fd);
  if (k.sh_rw) munmap(k.sh_rw, k.sh_size);
  if (k.state_fd >= 0) close(k.state_fd);
  if (k.lock_fd >= 0) close(k.lock_fd);
  return rc;
}
