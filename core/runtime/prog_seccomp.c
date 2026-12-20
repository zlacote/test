/*
 * Program seccomp-BPF verifier, kernel-prefix wrapper, and runtime evaluator
 * (execution-model 4.2, decision B9).
 *
 * Built freestanding with zero libc and zero external symbols.
 */
#include "ayana/prog_seccomp.h"
#include "ayana/util.h"

#define E_INVAL 22
#define E_NOMEM 12

/* Classic BPF instruction classes and fields (<linux/bpf_common.h>). */
#define BPF_CLASS(code) ((code) & 0x07u)
#define BPF_SIZE(code)  ((code) & 0x18u)
#define BPF_MODE(code)  ((code) & 0xe0u)
#define BPF_OP(code)    ((code) & 0xf0u)
#define BPF_SRC(code)   ((code) & 0x08u)
#define BPF_RVAL(code)  ((code) & 0x18u)

#define CLS_LD   0x00u
#define CLS_LDX  0x01u
#define CLS_ST   0x02u
#define CLS_STX  0x03u
#define CLS_ALU  0x04u
#define CLS_JMP  0x05u
#define CLS_RET  0x06u
#define CLS_MISC 0x07u

#define SZ_W     0x00u
#define MODE_IMM 0x00u
#define MODE_ABS 0x20u
#define MODE_MEM 0x60u
#define MODE_LEN 0x80u

#define SRC_K    0x00u
#define SRC_X    0x08u
#define RVAL_K   0x00u
#define RVAL_A   0x10u

#define ALU_ADD  0x00u
#define ALU_SUB  0x10u
#define ALU_MUL  0x20u
#define ALU_DIV  0x30u
#define ALU_OR   0x40u
#define ALU_AND  0x50u
#define ALU_LSH  0x60u
#define ALU_RSH  0x70u
#define ALU_NEG  0x80u
#define ALU_MOD  0x90u
#define ALU_XOR  0xa0u

#define JMP_JA   0x00u
#define JMP_JEQ  0x10u
#define JMP_JGT  0x20u
#define JMP_JGE  0x30u
#define JMP_JSET 0x40u

#define MISC_TAX 0x00u
#define MISC_TXA 0x80u

#define DATA_ARCH  ((uint32_t)offsetof(struct ayana_seccomp_data, arch))
#define DATA_IP_LO ((uint32_t)offsetof(struct ayana_seccomp_data, instruction_pointer))
#define DATA_IP_HI ((uint32_t)offsetof(struct ayana_seccomp_data, instruction_pointer) + 4u)

static inline void ps_lock(struct ayana_prog_seccomp_state *st) {
  while (__atomic_exchange_n(&st->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
}

static inline void ps_unlock(struct ayana_prog_seccomp_state *st) {
  __atomic_store_n(&st->lock, 0u, __ATOMIC_RELEASE);
}

void ayana_prog_seccomp_init(struct ayana_prog_seccomp_state *st) {
  if (!st) return;
  ayana_memset(st, 0, sizeof(*st));
}

int ayana_prog_seccomp_validate(const struct ayana_sock_filter *insns, uint32_t len) {
  if (!insns || len == 0u || len > AYANA_PROG_SECCOMP_MAX_INSNS) return -E_INVAL;

  /* Final instruction must be a RET (classic BPF cannot fall off the end). */
  if (BPF_CLASS(insns[len - 1u].code) != CLS_RET) return -E_INVAL;

  for (uint32_t i = 0; i < len; i++) {
    uint16_t code = insns[i].code;
    uint32_t k = insns[i].k;
    uint16_t cls = BPF_CLASS(code);

    switch (cls) {
      case CLS_LD:
        if (code == (CLS_LD | SZ_W | MODE_ABS)) {
          if (k >= sizeof(struct ayana_seccomp_data) || (k & 3u) != 0u) return -E_INVAL;
        } else if (code == (CLS_LD | SZ_W | MODE_LEN) ||
                   code == (CLS_LD | MODE_IMM)) {
          /* valid */
        } else if (code == (CLS_LD | MODE_MEM)) {
          if (k >= 16u) return -E_INVAL;
        } else {
          return -E_INVAL;
        }
        break;

      case CLS_LDX:
        if (code == (CLS_LDX | SZ_W | MODE_LEN) ||
            code == (CLS_LDX | MODE_IMM)) {
          /* valid */
        } else if (code == (CLS_LDX | MODE_MEM)) {
          if (k >= 16u) return -E_INVAL;
        } else {
          return -E_INVAL;
        }
        break;

      case CLS_ST:
      case CLS_STX:
        if (code != cls || k >= 16u) return -E_INVAL;
        break;

      case CLS_ALU: {
        uint16_t op = BPF_OP(code);
        uint16_t src = BPF_SRC(code);
        if (op == ALU_NEG) {
          if (src != SRC_K) return -E_INVAL;
        } else if (op == ALU_ADD || op == ALU_SUB || op == ALU_MUL ||
                   op == ALU_OR  || op == ALU_AND || op == ALU_LSH ||
                   op == ALU_RSH || op == ALU_XOR) {
          /* valid */
        } else if (op == ALU_DIV || op == ALU_MOD) {
          if (src == SRC_K && k == 0u) return -E_INVAL;
        } else {
          return -E_INVAL;
        }
        break;
      }

      case CLS_JMP: {
        uint16_t op = BPF_OP(code);
        if (op == JMP_JA) {
          if (BPF_SRC(code) != SRC_K) return -E_INVAL;
          if (k >= len - 1u - i) return -E_INVAL;
        } else if (op == JMP_JEQ || op == JMP_JGT || op == JMP_JGE || op == JMP_JSET) {
          if ((uint32_t)insns[i].jt >= len - 1u - i) return -E_INVAL;
          if ((uint32_t)insns[i].jf >= len - 1u - i) return -E_INVAL;
        } else {
          return -E_INVAL;
        }
        break;
      }

      case CLS_RET:
        if (code != (CLS_RET | RVAL_K) && code != (CLS_RET | RVAL_A)) return -E_INVAL;
        break;

      case CLS_MISC:
        if (code != (CLS_MISC | MISC_TAX) && code != (CLS_MISC | MISC_TXA)) return -E_INVAL;
        break;

      default:
        return -E_INVAL;
    }
  }
  return 0;
}

static inline void emit(struct ayana_sock_filter *buf, uint32_t *pos,
                        uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
  buf[*pos].code = code;
  buf[*pos].jt = jt;
  buf[*pos].jf = jf;
  buf[*pos].k = k;
  (*pos)++;
}

int ayana_prog_seccomp_wrap_kernel(uint64_t gate64_lo, uint64_t gate64_hi,
                                   const struct ayana_sock_filter *prog_insns,
                                   uint32_t prog_len,
                                   struct ayana_sock_filter *out_buf,
                                   uint32_t max_insns) {
  if (!prog_insns || !out_buf || gate64_lo >= gate64_hi) return -E_INVAL;
  if ((gate64_lo >> 32) != ((gate64_hi - 1ULL) >> 32)) return -E_INVAL;
  if (ayana_prog_seccomp_validate(prog_insns, prog_len) != 0) return -E_INVAL;

  uint32_t total = AYANA_PROG_SECCOMP_PREFIX_LEN + prog_len;
  if (total > max_insns || total > AYANA_BPF_MAXINSNS) return -E_NOMEM;

  uint32_t lo_hi = (uint32_t)(gate64_lo >> 32);
  uint32_t lo_lo = (uint32_t)(gate64_lo & 0xffffffffu);
  uint32_t hi_lo = (uint32_t)(gate64_hi & 0xffffffffu);
  uint32_t n = 0;

  /* 8-instruction gate64-allow prefix; non-gate calls fall through to insn 8. */
  emit(out_buf, &n, (uint16_t)(CLS_LD | SZ_W | MODE_ABS), 0, 0, DATA_ARCH);
  emit(out_buf, &n, (uint16_t)(CLS_JMP | JMP_JEQ | SRC_K), 0, 6, AYANA_AUDIT_ARCH_AARCH64);
  emit(out_buf, &n, (uint16_t)(CLS_LD | SZ_W | MODE_ABS), 0, 0, DATA_IP_HI);
  emit(out_buf, &n, (uint16_t)(CLS_JMP | JMP_JEQ | SRC_K), 0, 4, lo_hi);
  emit(out_buf, &n, (uint16_t)(CLS_LD | SZ_W | MODE_ABS), 0, 0, DATA_IP_LO);
  emit(out_buf, &n, (uint16_t)(CLS_JMP | JMP_JGE | SRC_K), 0, 2, lo_lo);
  if (hi_lo == 0u && gate64_hi > gate64_lo) {
    emit(out_buf, &n, (uint16_t)(CLS_JMP | JMP_JA), 0, 0, 0);
  } else {
    emit(out_buf, &n, (uint16_t)(CLS_JMP | JMP_JGE | SRC_K), 1, 0, hi_lo);
  }
  emit(out_buf, &n, (uint16_t)(CLS_RET | RVAL_K), 0, 0, AYANA_SECCOMP_RET_ALLOW);

  for (uint32_t i = 0; i < prog_len; i++) {
    emit(out_buf, &n, prog_insns[i].code, prog_insns[i].jt, prog_insns[i].jf, prog_insns[i].k);
  }
  return (int)n;
}

int ayana_prog_seccomp_append(struct ayana_prog_seccomp_state *st,
                              struct ayana_sock_filter *insns_copy,
                              uint16_t len, uint16_t flags) {
  if (!st || !insns_copy || len == 0u) return -E_INVAL;
  ps_lock(st);
  if (st->count >= AYANA_PROG_SECCOMP_MAX_FILTERS) {
    ps_unlock(st);
    return -E_NOMEM;
  }
  uint32_t idx = st->count;
  st->filters[idx].insns = insns_copy;
  st->filters[idx].len = len;
  st->filters[idx].flags = flags;
  __atomic_store_n(&st->count, idx + 1u, __ATOMIC_RELEASE);
  __atomic_store_n(&st->mode, 2u, __ATOMIC_RELEASE);
  ps_unlock(st);
  return 0;
}

static inline uint32_t load_seccomp_word(const struct ayana_seccomp_data *d, uint32_t off) {
  const uint8_t *p = (const uint8_t *)d;
  if (off + 4u > sizeof(*d) || (off & 3u) != 0u) return 0u;
  return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) |
         ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24);
}

uint32_t ayana_prog_seccomp_run_one(const struct ayana_sock_filter *insns,
                                    uint32_t len,
                                    const struct ayana_seccomp_data *data) {
  uint32_t A = 0u;
  uint32_t X = 0u;
  uint32_t M[16];
  for (uint32_t i = 0; i < 16u; i++) M[i] = 0u;

  uint32_t pc = 0u;
  while (pc < len) {
    const struct ayana_sock_filter *in = &insns[pc];
    uint16_t code = in->code;
    uint32_t k = in->k;
    uint16_t cls = BPF_CLASS(code);

    switch (cls) {
      case CLS_LD:
        if (code == (CLS_LD | SZ_W | MODE_ABS)) A = load_seccomp_word(data, k);
        else if (code == (CLS_LD | SZ_W | MODE_LEN)) A = (uint32_t)sizeof(*data);
        else if (code == (CLS_LD | MODE_IMM)) A = k;
        else if (code == (CLS_LD | MODE_MEM)) A = M[k & 15u];
        pc++;
        break;

      case CLS_LDX:
        if (code == (CLS_LDX | SZ_W | MODE_LEN)) X = (uint32_t)sizeof(*data);
        else if (code == (CLS_LDX | MODE_IMM)) X = k;
        else if (code == (CLS_LDX | MODE_MEM)) X = M[k & 15u];
        pc++;
        break;

      case CLS_ST:
        M[k & 15u] = A;
        pc++;
        break;

      case CLS_STX:
        M[k & 15u] = X;
        pc++;
        break;

      case CLS_ALU: {
        uint32_t rhs = (BPF_SRC(code) == SRC_X) ? X : k;
        switch (BPF_OP(code)) {
          case ALU_ADD: A += rhs; break;
          case ALU_SUB: A -= rhs; break;
          case ALU_MUL: A *= rhs; break;
          case ALU_DIV:
            if (rhs == 0u) return AYANA_SECCOMP_RET_KILL_THREAD;
            A /= rhs;
            break;
          case ALU_MOD:
            if (rhs == 0u) return AYANA_SECCOMP_RET_KILL_THREAD;
            A %= rhs;
            break;
          case ALU_OR:  A |= rhs; break;
          case ALU_AND: A &= rhs; break;
          case ALU_XOR: A ^= rhs; break;
          case ALU_LSH: A = (rhs < 32u) ? (A << rhs) : 0u; break;
          case ALU_RSH: A = (rhs < 32u) ? (A >> rhs) : 0u; break;
          case ALU_NEG: A = (uint32_t)(-(int32_t)A); break;
          default: return AYANA_SECCOMP_RET_KILL_THREAD;
        }
        pc++;
        break;
      }

      case CLS_JMP: {
        uint16_t op = BPF_OP(code);
        if (op == JMP_JA) {
          pc += 1u + k;
        } else {
          uint32_t rhs = (BPF_SRC(code) == SRC_X) ? X : k;
          int cond = 0;
          if (op == JMP_JEQ) cond = (A == rhs);
          else if (op == JMP_JGT) cond = (A > rhs);
          else if (op == JMP_JGE) cond = (A >= rhs);
          else if (op == JMP_JSET) cond = ((A & rhs) != 0u);
          pc += 1u + (cond ? (uint32_t)in->jt : (uint32_t)in->jf);
        }
        break;
      }

      case CLS_RET:
        return (BPF_RVAL(code) == RVAL_A) ? A : k;

      case CLS_MISC:
        if (code == (CLS_MISC | MISC_TAX)) X = A;
        else if (code == (CLS_MISC | MISC_TXA)) A = X;
        pc++;
        break;

      default:
        return AYANA_SECCOMP_RET_KILL_THREAD;
    }
  }
  return AYANA_SECCOMP_RET_KILL_THREAD;
}

/* Linux seccomp action precedence: KILL_PROCESS is strongest (rank 0),
 * followed by smaller action codes (KILL_THREAD < TRAP < ERRNO < ... < ALLOW). */
static inline uint64_t action_rank(uint32_t ret) {
  uint32_t act = ret & AYANA_SECCOMP_RET_ACTION_FULL;
  if (act == AYANA_SECCOMP_RET_KILL_PROCESS) return 0ULL;
  return 1ULL + (uint64_t)act;
}

uint32_t ayana_prog_seccomp_eval(const struct ayana_prog_seccomp_state *st,
                                 const struct ayana_seccomp_data *data) {
  if (!st || !data) return AYANA_SECCOMP_RET_ALLOW;
  uint32_t cnt = __atomic_load_n(&st->count, __ATOMIC_ACQUIRE);
  if (cnt == 0u) return AYANA_SECCOMP_RET_ALLOW;

  uint32_t best = AYANA_SECCOMP_RET_ALLOW;
  uint64_t best_rank = action_rank(best);

  /* Evaluate newest-to-oldest: strictly lower rank wins; ties keep newest. */
  for (uint32_t i = cnt; i > 0u; i--) {
    const struct ayana_prog_filter_node *f = &st->filters[i - 1u];
    uint32_t r = ayana_prog_seccomp_run_one(f->insns, f->len, data);
    uint64_t rr = action_rank(r);
    if (rr < best_rank) {
      best = r;
      best_rank = rr;
      if (best_rank == 0ULL) break;
    }
  }
  return best;
}
