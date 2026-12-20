/*
 * Freestanding seccomp BPF filter builder (execution-model 4.2, 4.4, 4.5).
 *
 * Uses one per-device census bitmap (platform_blocked64) as data (principle 7):
 * any syscall killed by the platform that is not already unconditionally
 * trapped by the static table gets trapped with AYANA_TAG_PLATFORM so our
 * newest filter always overrides the platform kill.
 */
#include "ayana/filter.h"
#include "ayana/dispatch.h"
#include "bpf_filter_gen.h"

#define E_INVAL 22
#define E_NOMEM 12

#define DATA_NR    ((uint32_t)offsetof(struct ayana_seccomp_data, nr))
#define DATA_ARCH  ((uint32_t)offsetof(struct ayana_seccomp_data, arch))
#define DATA_IP_LO ((uint32_t)offsetof(struct ayana_seccomp_data, instruction_pointer))
#define DATA_IP_HI ((uint32_t)offsetof(struct ayana_seccomp_data, instruction_pointer) + 4u)

static inline void emit_insn(struct ayana_sock_filter *buf, uint32_t *pos,
                             uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
  struct ayana_sock_filter *dst = &buf[*pos];
  dst->code = code;
  dst->jt = jt;
  dst->jf = jf;
  dst->k = k;
  (*pos)++;
}

static inline int is_already_unconditionally_trapped64(uint32_t nr) {
  if (nr >= AYANA_MAX_SYSCALL_NR) return 0;
  const struct ayana_syscall_desc *d = &ayana_syscalls_aarch64[nr];
  if (!d->valid) return 0;
  if (d->bpf_rule != AYANA_BPF_NONE) return 0;
  return d->sc_class == AYANA_SC_ENGINE || d->sc_class == AYANA_SC_DESC;
}

int ayana_filter_build(const struct ayana_filter_config *cfg,
                       struct ayana_sock_filter *out_buf,
                       uint32_t max_insns) {
  if (!cfg || !out_buf) return -E_INVAL;
  if (cfg->gate64_lo >= cfg->gate64_hi) return -E_INVAL;
  if ((cfg->gate64_lo >> 32) != ((cfg->gate64_hi - 1ULL) >> 32)) return -E_INVAL;
  if (cfg->gate32_lo > cfg->gate32_hi) return -E_INVAL;

  /* Count extra census syscalls not already trapped unconditionally.
   * Group contiguous runs into [lo, hi] range checks so even 100+ unused
   * platform-blocked numbers (e.g. 295..423 on Android) take only 3 insns. */
  uint32_t extra_insns = 0;
  if (cfg->platform_blocked64) {
    uint32_t nr = 0;
    while (nr < AYANA_MAX_SYSCALL_NR) {
      if (!ayana_mask_test(cfg->platform_blocked64, nr) ||
          is_already_unconditionally_trapped64(nr)) {
        nr++;
        continue;
      }
      uint32_t run_end = nr;
      while (run_end + 1u < AYANA_MAX_SYSCALL_NR &&
             ayana_mask_test(cfg->platform_blocked64, run_end + 1u) &&
             !is_already_unconditionally_trapped64(run_end + 1u)) {
        run_end++;
      }
      extra_insns += (run_end == nr) ? 2u : 3u;
      nr = run_end + 1u;
    }
  }

  uint32_t has_gate32 = (cfg->gate32_lo < cfg->gate32_hi) ? 1u : 0u;
  uint32_t arm32_len = has_gate32 ? 5u : 1u;
  uint32_t total = 4u + arm32_len + 6u + 1u + extra_insns + AYANA_BPF_AARCH64_BODY_LEN;

  if (total > max_insns || total > AYANA_BPF_MAXINSNS) return -E_NOMEM;

  uint32_t n = 0;

  /* 1. Architecture dispatch. */
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_LD | AYANA_BPF_W | AYANA_BPF_ABS), 0, 0, DATA_ARCH);
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JEQ | AYANA_BPF_K),
            (uint8_t)(arm32_len + 2u), 0, AYANA_AUDIT_ARCH_AARCH64);
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JEQ | AYANA_BPF_K),
            1u, 0, AYANA_AUDIT_ARCH_ARM);
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_RET | AYANA_BPF_K), 0, 0,
            AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ENGINE);

  /* 2. 32-bit ARM path. */
  if (has_gate32) {
    emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_LD | AYANA_BPF_W | AYANA_BPF_ABS), 0, 0, DATA_IP_LO);
    emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JGE | AYANA_BPF_K), 0, 2, cfg->gate32_lo);
    emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JGE | AYANA_BPF_K), 1, 0, cfg->gate32_hi);
    emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_RET | AYANA_BPF_K), 0, 0, AYANA_SECCOMP_RET_ALLOW);
  }
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_RET | AYANA_BPF_K), 0, 0,
            AYANA_SECCOMP_RET_TRAP | AYANA_TAG_ARCH32);

  /* 3. aarch64 gate IP check. */
  uint32_t lo_hi = (uint32_t)(cfg->gate64_lo >> 32);
  uint32_t lo_lo = (uint32_t)(cfg->gate64_lo & 0xffffffffu);
  uint32_t hi_lo = (uint32_t)(cfg->gate64_hi & 0xffffffffu);

  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_LD | AYANA_BPF_W | AYANA_BPF_ABS), 0, 0, DATA_IP_HI);
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JEQ | AYANA_BPF_K), 0, 4, lo_hi);
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_LD | AYANA_BPF_W | AYANA_BPF_ABS), 0, 0, DATA_IP_LO);
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JGE | AYANA_BPF_K), 0, 2, lo_lo);
  if (hi_lo == 0u && cfg->gate64_hi > cfg->gate64_lo) {
    emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JA), 0, 0, 0);
  } else {
    emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JGE | AYANA_BPF_K), 1, 0, hi_lo);
  }
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_RET | AYANA_BPF_K), 0, 0, AYANA_SECCOMP_RET_ALLOW);

  /* 4. Load syscall number once. */
  emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_LD | AYANA_BPF_W | AYANA_BPF_ABS), 0, 0, DATA_NR);

  /* 5. Dynamic census platform-blocked syscalls (coalesced into ranges). */
  if (cfg->platform_blocked64) {
    uint32_t nr = 0;
    while (nr < AYANA_MAX_SYSCALL_NR) {
      if (!ayana_mask_test(cfg->platform_blocked64, nr) ||
          is_already_unconditionally_trapped64(nr)) {
        nr++;
        continue;
      }
      uint32_t run_end = nr;
      while (run_end + 1u < AYANA_MAX_SYSCALL_NR &&
             ayana_mask_test(cfg->platform_blocked64, run_end + 1u) &&
             !is_already_unconditionally_trapped64(run_end + 1u)) {
        run_end++;
      }
      if (run_end == nr) {
        emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JEQ | AYANA_BPF_K), 0, 1, nr);
        emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_RET | AYANA_BPF_K), 0, 0,
                  AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
      } else {
        /* If nr <= A <= run_end -> TRAP | AYANA_TAG_PLATFORM. */
        emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JGE | AYANA_BPF_K), 0, 2, nr);
        emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_JMP | AYANA_BPF_JGT | AYANA_BPF_K), 1, 0, run_end);
        emit_insn(out_buf, &n, (uint16_t)(AYANA_BPF_RET | AYANA_BPF_K), 0, 0,
                  AYANA_SECCOMP_RET_TRAP | AYANA_TAG_PLATFORM);
      }
      nr = run_end + 1u;
    }
  }

  /* 6. Copy generated aarch64 BST body field-by-field (no implicit memcpy). */
  for (uint32_t i = 0; i < AYANA_BPF_AARCH64_BODY_LEN; i++) {
    const struct ayana_sock_filter *src = &ayana_bpf_aarch64_body[i];
    emit_insn(out_buf, &n, src->code, src->jt, src->jf, src->k);
  }

  return (int)n;
}
