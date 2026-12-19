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

/* Services provided by the runtime shell to the engine (section 5).
 * Kernel access goes exclusively through gate; program memory is accessed
 * exclusively through guarded copy_from_user / copy_to_user. */
struct ayana_runtime_ops {
  long (*gate)(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
  /* Returns 0 on success, -EFAULT if a fault occurred inside the copy. */
  long (*copy_from_user)(void *dst, const void *src, uint64_t len);
  long (*copy_to_user)(void *dst, const void *src, uint64_t len);
  /* Copies a NUL-terminated string up to max_len bytes (including NUL).
   * Returns length excluding NUL, -ENAMETOOLONG, or -EFAULT. */
  long (*copy_str_from_user)(char *dst, const char *src, uint64_t max_len);
};

/* Per-thread context handed across the runtime/engine boundary.
 * Runtime-owned fields sit at the front; engine-private storage hangs off
 * engine_ctx inside the runtime window. */
struct ayana_thread {
  const struct ayana_runtime_ops *ops;
  struct ayana_header_page *header;
  struct ayana_proc_public *pub_state;
  const struct ayana_syscall_mask *platform_blocked;
  uint64_t *dispatch_table;
  uint64_t window_base;
  uint64_t window_size;
  uint32_t cond_flags;
  uint32_t tid_real;
  uint32_t tid_virt;
  uint32_t pid_real;
  uint32_t pid_virt;
  uint32_t page_size;
  uint32_t lock_depth;
  void *engine_ctx;
};

/* Memory and register access interface passed to keeper engine hooks
 * (cleanup at exit stop, snapshot save). */
struct ayana_mem {
  uint32_t pid_real;
  uint32_t pid_virt;
  long (*read_mem)(struct ayana_mem *m, uint64_t remote_addr, void *buf, uint64_t len);
  long (*write_mem)(struct ayana_mem *m, uint64_t remote_addr, const void *buf, uint64_t len);
  long (*read_regs)(struct ayana_mem *m, uint32_t tid_real, void *regs_buf, uint64_t len);
  long (*get_fd)(struct ayana_mem *m, int remote_fd);
  void *opaque;
};

/* --- In every container process (the runtime) --- */

/* Handle one syscall of the current thread, from a trap or a dispatch entry.
 * site: address of the program's syscall instruction (used for signal frames,
 * seccomp_data, and restarts). Process/thread creation, exec, and exit are
 * syscalls too: the engine performs them, and children start in the runtime. */
long ayana_engine_syscall(struct ayana_thread *t, long nr, long args[6], unsigned long site);

/* Initialise engine state at program start after exec; token_fd carries the
 * container, namespaces, credentials, and inherited virtual descriptors. */
void ayana_engine_init(struct ayana_thread *t, int token_fd);

/* Deliver a signal for the program: virtual disposition and frame building. */
void ayana_engine_signal(struct ayana_thread *t, int sig, siginfo_t *si, void *uctx);

/* Restore a process from a snapshot stream inside the restored process. */
long ayana_engine_restore(struct ayana_thread *t, int reader_fd);

/* --- In the keeper --- */

/* Apply one state-change request from a container process (section 4.5). */
long ayana_keeper_request(struct ayana_state *s, const void *req, void *reply);

/* Run kernel-equivalent death cleanup at the exit stop of a traced process. */
void ayana_keeper_cleanup(struct ayana_state *s, struct ayana_mem *mem);

/* Save one frozen process into writer_fd (full or incremental snapshot). */
long ayana_keeper_save(struct ayana_state *s, struct ayana_mem *mem, int writer_fd, int incremental);

#endif /* AYANA_ENGINE_H */
