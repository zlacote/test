/*
 * Ayana native keeper daemon (execution-model 2.2, 3.6, 4.5, 4.9).
 *
 * Runs as a standalone native binary on both Android (libayanakeeper.so) and
 * Linux hosts (ayana-keeper) for testing. Responsibilities:
 *   1. Keeper role ownership via exclusive flock(keeper.lock) + instant
 *      standby takeover on active keeper death (2.2).
 *   2. Single-writer active/draft shared-state manager (4.5).
 *   3. Dedicated ptrace tracer thread (PTRACE_SEIZE + PTRACE_O_TRACEEXIT,
 *      without PTRACE_O_EXITKILL) for robust-mutex death cleanup (3.6).
 *   4. pidfd death watcher for non-traced processes (3.6).
 *   5. Generated /proc file server + virtual descriptor placeholders with
 *      SO_COOKIE identity and EPOLLHUP last-close cleanup (4.9).
 */
#ifndef AYANA_KEEPER_H
#define AYANA_KEEPER_H

#include <stdint.h>

#define AYANA_KEEPER_STATE_SIZE  65536u
#define AYANA_KEEPER_MAX_PROCS   128u
#define AYANA_KEEPER_MAX_VFDS    64u
#define AYANA_KEEPER_MAX_CLIENTS 128u
#define AYANA_KEEPER_MAX_WAITERS 32u

struct ayana_keeper_cfg {
  const char *lock_path;
  const char *state_path;
  const char *sock_path;
  uint64_t    container_id;
  int         nonblock_lock;
};

int ayana_keeper_run(const struct ayana_keeper_cfg *cfg);

#endif /* AYANA_KEEPER_H */
