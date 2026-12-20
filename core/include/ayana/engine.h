/*
 * Ayana engine boundary (execution-model section 5).
 *
 * Fixed C ABI separating the runtime shell / keeper host from the engine
 * logic, so the engine can be implemented in C now and later rewritten in
 * another language compiling to freestanding machine code without changing
 * the surrounding runtime or keeper.
 */
#ifndef AYANA_ENGINE_H
#define AYANA_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#if !defined(AYANA_NO_SIGNAL_H) && \
    (defined(_POSIX_C_SOURCE) || defined(_GNU_SOURCE) || defined(__ANDROID__))
#include <signal.h>
#else
struct ayana_siginfo_opaque;
typedef struct ayana_siginfo_opaque siginfo_t;
#endif

#include "ayana/abi.h"

struct ayana_thread;
struct ayana_state;
struct ayana_mem;

struct ayana_runtime_ops {
  long (*gate)(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
  long (*copy_from_user)(void *dst, const void *src, uint64_t len);
  long (*copy_to_user)(void *dst, const void *src, uint64_t len);
  long (*copy_str_from_user)(char *dst, const char *src, uint64_t max_len);
};

/* Per-vfork-child shadow state kept separate from parent until exec (4.5). */
struct ayana_vfork_shadow {
  uint32_t virt_no_new_privs;
  uint32_t virt_dumpable;
  uint64_t rlimit_nofile_cur;
  uint64_t rlimit_nofile_max;
};

struct ayana_thread {
  const struct ayana_runtime_ops *ops;
  struct ayana_header_page *header;
  struct ayana_proc_public *pub_state;
  const struct ayana_syscall_mask *platform_blocked;
  uint64_t *dispatch_table;
  uint64_t window_base;
  uint64_t window_size;
  uint64_t user_sp;
  void *sig_state;
  void *arena;
  void *keeper_conn;
  uint32_t cond_flags;
  uint32_t tid_real;
  uint32_t tid_virt;
  uint32_t pid_real;
  uint32_t pid_virt;
  uint32_t page_size;
  uint32_t lock_depth;
  uint32_t is_vfork_child;
  struct ayana_vfork_shadow vfork;
  void *engine_ctx;
};

struct ayana_mem {
  uint32_t pid_real;
  uint32_t pid_virt;
  long (*read_mem)(struct ayana_mem *m, uint64_t remote_addr, void *buf, uint64_t len);
  long (*write_mem)(struct ayana_mem *m, uint64_t remote_addr, const void *buf, uint64_t len);
  long (*read_regs)(struct ayana_mem *m, uint32_t tid_real, void *regs_buf, uint64_t len);
  long (*get_fd)(struct ayana_mem *m, int remote_fd);
  void *opaque;
};

long ayana_engine_syscall(struct ayana_thread *t, long nr, long args[6], unsigned long site);
void ayana_engine_init(struct ayana_thread *t, int token_fd);
void ayana_engine_signal(struct ayana_thread *t, int sig, siginfo_t *si, void *uctx);
long ayana_engine_restore(struct ayana_thread *t, int reader_fd);

long ayana_keeper_request(struct ayana_state *s, const void *req, void *reply);
void ayana_keeper_cleanup(struct ayana_state *s, struct ayana_mem *mem);
long ayana_keeper_save(struct ayana_state *s, struct ayana_mem *mem, int writer_fd, int incremental);

#endif /* AYANA_ENGINE_H */
