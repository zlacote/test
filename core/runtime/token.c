/*
 * Continuity state token serialization over a reserved memfd (4.5, B10, B16).
 *
 * Built freestanding with zero libc, zero external symbols, stack <= 512 B.
 */
#include "ayana/token.h"
#include "ayana/util.h"

#define E_IO    5
#define E_BADF  9
#define E_INVAL 22

void ayana_token_init(struct ayana_state_token *tok) {
  if (!tok) return;
  ayana_memset(tok, 0, sizeof(*tok));
  tok->magic = AYANA_TOKEN_MAGIC;
  tok->version = AYANA_TOKEN_VERSION;
  tok->virt_dumpable = 1u;
  tok->rlimit_nofile_cur = 1024ULL;
  tok->rlimit_nofile_max = 1024ULL;
}

int ayana_token_validate(const struct ayana_state_token *tok) {
  if (!tok) return -E_INVAL;
  if (tok->magic != AYANA_TOKEN_MAGIC || tok->version != AYANA_TOKEN_VERSION) {
    return -E_INVAL;
  }
  if (tok->vfd_count > AYANA_TOKEN_MAX_VFDS) return -E_INVAL;
  if (tok->keeper_sock_len > AYANA_TOKEN_SOCK_MAX) return -E_INVAL;
  return 0;
}

long ayana_token_stage_fd(const struct ayana_state_token *tok,
                          uint64_t reserved_floor,
                          ayana_gate_fn gate,
                          const struct ayana_token_syscalls *nrs) {
  if (!tok || !gate || !nrs || ayana_token_validate(tok) != 0) return -E_INVAL;

  long mfd = gate(nrs->nr_memfd_create, (long)(uintptr_t)"ayana-tok", 0, 0, 0, 0, 0);
  if (mfd < 0) return mfd;

  const uint8_t *p = (const uint8_t *)tok;
  uint64_t total = sizeof(*tok);
  uint64_t done = 0;
  while (done < total) {
    long w = gate(nrs->nr_write, mfd, (long)(uintptr_t)(p + done), (long)(total - done), 0, 0, 0);
    if (w <= 0) {
      gate(nrs->nr_close, mfd, 0, 0, 0, 0, 0);
      return (w < 0) ? w : -E_IO;
    }
    done += (uint64_t)w;
  }

  long dst_fd = (long)(reserved_floor + AYANA_RFD_TOKEN);
  if (mfd != dst_fd) {
    long dr = gate(nrs->nr_dup3, mfd, dst_fd, 0, 0, 0, 0);
    gate(nrs->nr_close, mfd, 0, 0, 0, 0, 0);
    if (dr < 0) return dr;
  }
  return 0;
}

int ayana_token_consume_fd(struct ayana_state_token *out_tok,
                           uint64_t reserved_floor,
                           ayana_gate_fn gate,
                           const struct ayana_token_syscalls *nrs) {
  if (!out_tok || !gate || !nrs) return -E_INVAL;

  long tok_fd = (long)(reserved_floor + AYANA_RFD_TOKEN);
  uint8_t *p = (uint8_t *)out_tok;
  uint64_t total = sizeof(*out_tok);
  uint64_t done = 0;

  while (done < total) {
    long r = gate(nrs->nr_pread64, tok_fd, (long)(uintptr_t)(p + done),
                  (long)(total - done), (long)done, 0, 0);
    if (r == -E_BADF && done == 0) return 0;
    if (r <= 0) {
      gate(nrs->nr_close, tok_fd, 0, 0, 0, 0, 0);
      return (r < 0) ? (int)r : -E_IO;
    }
    done += (uint64_t)r;
  }

  gate(nrs->nr_close, tok_fd, 0, 0, 0, 0, 0);
  if (ayana_token_validate(out_tok) != 0) return -E_INVAL;
  return 1;
}
