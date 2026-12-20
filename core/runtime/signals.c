/*
 * Freestanding signal virtualization (execution-model 4.4, B4, B6, B24, F3-F6).
 *
 * Built with zero libc, zero external symbols, and stack frames <= 512 B.
 */
#include "ayana/signals.h"
#include "ayana/util.h"

#define E_PERM  1
#define E_INTR  4
#define E_NOMEM 12
#define E_FAULT 14
#define E_INVAL 22

static inline void sig_lock(struct ayana_sig_table *tbl) {
  while (__atomic_exchange_n(&tbl->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#endif
  }
}

static inline void sig_unlock(struct ayana_sig_table *tbl) {
  __atomic_store_n(&tbl->lock, 0u, __ATOMIC_RELEASE);
}

void ayana_sig_table_init(struct ayana_sig_table *tbl) {
  if (!tbl) return;
  ayana_memset(tbl, 0, sizeof(*tbl));
}

void ayana_sig_thread_init(struct ayana_thread_sig_state *ts) {
  if (!ts) return;
  ayana_memset(ts, 0, sizeof(*ts));
  ts->virt_altstack.ss_flags = AYANA_SS_DISABLE;
}

int ayana_sig_default_ignored(int sig) {
  return (sig == AYANA_SIGCHLD || sig == AYANA_SIGURG ||
          sig == AYANA_SIGWINCH || sig == AYANA_SIGCONT) ? 1 : 0;
}

static inline int is_protected_sig(int sig) {
  return (sig == AYANA_SIGSYS || sig == AYANA_SIGSEGV || sig == AYANA_SIGBUS) ? 1 : 0;
}

static void sync_pub_signals(struct ayana_thread *t,
                             const struct ayana_sig_table *tbl,
                             const struct ayana_thread_sig_state *ts) {
  if (!t || !t->pub_state) return;
  struct ayana_proc_public *p = t->pub_state;
  __atomic_fetch_add(&p->seq, 1ULL, __ATOMIC_ACQ_REL);
  if (ts) {
    p->sig_mask = ts->virt_mask;
  }
  if (tbl) {
    uint64_t caught = 0ULL, ignored = 0ULL;
    for (uint32_t i = 0; i < AYANA_NSIG; i++) {
      uint64_t h = tbl->actions[i].handler;
      if (h == AYANA_SIG_IGN) ignored |= (1ULL << i);
      else if (h != AYANA_SIG_DFL) caught |= (1ULL << i);
    }
    p->sig_caught = caught;
    p->sig_ignored = ignored;
  }
  __atomic_fetch_add(&p->seq, 1ULL, __ATOMIC_RELEASE);
}

long ayana_sig_rt_sigaction(struct ayana_thread *t,
                            struct ayana_sig_table *tbl,
                            int sig,
                            const void *user_act,
                            void *user_oact,
                            uint64_t sigsetsize,
                            uint64_t trampoline_addr,
                            long nr_rt_sigaction) {
  if (!t || !tbl || sigsetsize != 8ULL) return -E_INVAL;
  if (sig < 1 || sig > (int)AYANA_NSIG) return -E_INVAL;
  if (user_act && (sig == AYANA_SIGKILL || sig == AYANA_SIGSTOP)) return -E_INVAL;

  struct ayana_ksigaction new_act;
  if (user_act) {
    long cr = t->ops->copy_from_user(&new_act, user_act, sizeof(new_act));
    if (cr < 0) return cr;
    new_act.mask &= ~AYANA_SIG_UNCATCHABLE_MASK;
  }

  struct ayana_ksigaction old_act;
  sig_lock(tbl);
  old_act = tbl->actions[sig - 1];
  if (user_act && !t->is_vfork_child) {
    tbl->actions[sig - 1] = new_act;
  }
  sig_unlock(tbl);

  if (user_oact) {
    long cr = t->ops->copy_to_user(user_oact, &old_act, sizeof(old_act));
    if (cr < 0) {
      if (user_act && !t->is_vfork_child) {
        sig_lock(tbl);
        tbl->actions[sig - 1] = old_act;
        sig_unlock(tbl);
      }
      return cr;
    }
  }

  if (user_act) {
    if (!t->is_vfork_child) {
      sync_pub_signals(t, tbl, NULL);
    }
    /* Protected signals stay owned by the runtime in the real kernel (4.4, F3). */
    if (!is_protected_sig(sig) && t->ops && t->ops->gate) {
      struct ayana_ksigaction real_act;
      ayana_memset(&real_act, 0, sizeof(real_act));
      if (new_act.handler == AYANA_SIG_DFL || new_act.handler == AYANA_SIG_IGN) {
        real_act.handler = new_act.handler;
        real_act.flags = new_act.flags & (AYANA_SA_NOCLDSTOP | AYANA_SA_NOCLDWAIT);
      } else if (t->is_vfork_child) {
        /* A vfork child shares VM with parent; do not install a caught handler. */
        return 0;
      } else {
        /* Install runtime trampoline on our 128 KB sigaltstack without SA_RESTART
         * so blocking gate syscalls wake with -EINTR and we apply virtual restart.
         * Mask all non-protected async signals during the trampoline itself so no
         * second async signal can nest on top of our runtime stack; rt_sigreturn
         * atomically applies the program's virtual mask (incl. SA_NODEFER). */
        real_act.handler = trampoline_addr;
        real_act.flags = AYANA_SA_SIGINFO | AYANA_SA_ONSTACK |
                         (new_act.flags & (AYANA_SA_NOCLDSTOP | AYANA_SA_NOCLDWAIT));
        real_act.mask = (~AYANA_SIG_PROTECTED_MASK) & (~AYANA_SIG_UNCATCHABLE_MASK);
      }
      long kr = t->ops->gate(nr_rt_sigaction, sig, (long)(uintptr_t)&real_act, 0, 8, 0, 0);
      if (kr < 0) return kr;
    }
  }
  return 0;
}

long ayana_sig_rt_sigprocmask(struct ayana_thread *t,
                              struct ayana_thread_sig_state *ts,
                              int how,
                              const void *user_set,
                              void *user_oset,
                              uint64_t sigsetsize,
                              long nr_rt_sigprocmask) {
  if (!t || !ts || sigsetsize != 8ULL) return -E_INVAL;

  uint64_t new_in = 0ULL;
  if (user_set) {
    if (how != AYANA_SIG_BLOCK && how != AYANA_SIG_UNBLOCK && how != AYANA_SIG_SETMASK) {
      return -E_INVAL;
    }
    long cr = t->ops->copy_from_user(&new_in, user_set, sizeof(new_in));
    if (cr < 0) return cr;
  }

  uint64_t old_mask = ts->virt_mask;
  if (user_oset) {
    long cr = t->ops->copy_to_user(user_oset, &old_mask, sizeof(old_mask));
    if (cr < 0) return cr;
  }

  if (user_set) {
    uint64_t next = old_mask;
    if (how == AYANA_SIG_BLOCK) next |= new_in;
    else if (how == AYANA_SIG_UNBLOCK) next &= ~new_in;
    else next = new_in;
    next &= ~AYANA_SIG_UNCATCHABLE_MASK;
    ts->virt_mask = next;
    sync_pub_signals(t, NULL, ts);

    if (t->ops && t->ops->gate) {
      uint64_t real_mask = next & ~AYANA_SIG_PROTECTED_MASK;
      long kr = t->ops->gate(nr_rt_sigprocmask, AYANA_SIG_SETMASK,
                             (long)(uintptr_t)&real_mask, 0, 8, 0, 0);
      if (kr < 0) return kr;
    }
  }
  return 0;
}

long ayana_sig_rt_sigpending(struct ayana_thread *t,
                             const struct ayana_thread_sig_state *ts,
                             void *user_set,
                             uint64_t sigsetsize,
                             long nr_rt_sigpending) {
  if (!t || !ts || sigsetsize != 8ULL) return -E_INVAL;
  uint64_t pend = 0ULL;
  if (t->ops && t->ops->gate) {
    long kr = t->ops->gate(nr_rt_sigpending, (long)(uintptr_t)&pend, 8, 0, 0, 0, 0);
    if (kr < 0) return kr;
  }
  for (uint32_t i = 0; i < ts->deferred_count; i++) {
    uint32_t idx = (ts->deferred_head + i) % AYANA_DEFERRED_CAP;
    pend |= ayana_sig_bit(ts->deferred[idx].sig);
  }
  return t->ops->copy_to_user(user_set, &pend, sizeof(pend));
}

long ayana_sig_rt_sigsuspend(struct ayana_thread *t,
                             struct ayana_thread_sig_state *ts,
                             const void *user_set,
                             uint64_t sigsetsize,
                             long nr_rt_sigsuspend) {
  if (!t || !ts || !t->ops || !t->ops->gate || sigsetsize != 8ULL) return -E_INVAL;
  uint64_t mask = 0ULL;
  long cr = t->ops->copy_from_user(&mask, user_set, sizeof(mask));
  if (cr < 0) return cr;

  uint64_t temp_virt = mask & ~AYANA_SIG_UNCATCHABLE_MASK;
  ts->saved_virt_mask = ts->virt_mask;
  ts->has_saved_mask = 1u;
  ts->virt_mask = temp_virt;
  sync_pub_signals(t, NULL, ts);

  /* If a previously deferred signal is already unblocked under temp_virt,
   * wake immediately with -EINTR so the exit path delivers it without hanging. */
  for (uint32_t i = 0; i < ts->deferred_count; i++) {
    uint32_t idx = (ts->deferred_head + i) % AYANA_DEFERRED_CAP;
    if ((temp_virt & ayana_sig_bit(ts->deferred[idx].sig)) == 0ULL) {
      return -E_INTR;
    }
  }

  uint64_t real_mask = temp_virt & ~AYANA_SIG_PROTECTED_MASK;
  return t->ops->gate(nr_rt_sigsuspend, (long)(uintptr_t)&real_mask, 8, 0, 0, 0, 0);
}

int ayana_sig_finish_saved_mask(struct ayana_thread *t,
                                struct ayana_thread_sig_state *ts) {
  if (!ts || !ts->has_saved_mask) return 0;
  ts->virt_mask = ts->saved_virt_mask;
  ts->saved_virt_mask = 0ULL;
  ts->has_saved_mask = 0u;
  sync_pub_signals(t, NULL, ts);
  return 1;
}

void ayana_sig_sync_inherited_ign(struct ayana_thread *t,
                                  struct ayana_sig_table *tbl,
                                  long nr_rt_sigaction) {
  if (!t || !tbl || !t->ops || !t->ops->gate) return;
  int changed = 0;
  for (int s = 1; s <= (int)AYANA_NSIG; s++) {
    if (s == AYANA_SIGKILL || s == AYANA_SIGSTOP || is_protected_sig(s)) continue;
    struct ayana_ksigaction cur;
    ayana_memset(&cur, 0, sizeof(cur));
    if (t->ops->gate(nr_rt_sigaction, s, 0, (long)(uintptr_t)&cur, 8, 0, 0) == 0 &&
        cur.handler == AYANA_SIG_IGN) {
      tbl->actions[s - 1].handler = AYANA_SIG_IGN;
      changed = 1;
    }
  }
  if (changed) sync_pub_signals(t, tbl, NULL);
}

static inline int sp_on_virt_altstack(const struct ayana_stack_t *as, uint64_t sp) {
  if ((as->ss_flags & AYANA_SS_DISABLE) != 0 || as->ss_size == 0u) return 0;
  return (sp >= as->ss_sp && sp < as->ss_sp + as->ss_size) ? 1 : 0;
}

long ayana_sig_sigaltstack(struct ayana_thread *t,
                           struct ayana_thread_sig_state *ts,
                           const void *user_ss,
                           void *user_oss,
                           uint64_t user_sp) {
  if (!t || !ts) return -E_INVAL;
  int on_alt = sp_on_virt_altstack(&ts->virt_altstack, user_sp);

  struct ayana_stack_t new_ss;
  if (user_ss) {
    long cr = t->ops->copy_from_user(&new_ss, user_ss, sizeof(new_ss));
    if (cr < 0) return cr;
    if (on_alt) return -E_PERM;
    int flags = new_ss.ss_flags & ~0x80000000; /* ignore SS_AUTODISARM bit if set */
    if (flags != 0 && flags != AYANA_SS_DISABLE) return -E_INVAL;
    if (flags == 0 && new_ss.ss_size < AYANA_MINSIGSTKSZ) return -E_NOMEM;
  }

  if (user_oss) {
    struct ayana_stack_t old_ss = ts->virt_altstack;
    if (on_alt) old_ss.ss_flags |= AYANA_SS_ONSTACK;
    long cr = t->ops->copy_to_user(user_oss, &old_ss, sizeof(old_ss));
    if (cr < 0) return cr;
  }

  if (user_ss) {
    if (new_ss.ss_flags & AYANA_SS_DISABLE) {
      ts->virt_altstack.ss_sp = 0u;
      ts->virt_altstack.ss_size = 0u;
      ts->virt_altstack.ss_flags = AYANA_SS_DISABLE;
    } else {
      ts->virt_altstack.ss_sp = new_ss.ss_sp;
      ts->virt_altstack.ss_size = new_ss.ss_size;
      ts->virt_altstack.ss_flags = 0;
    }
  }
  return 0;
}

int ayana_sig_defer_push(struct ayana_thread_sig_state *ts,
                         struct ayana_header_page *hdr,
                         int sig,
                         const struct ayana_siginfo_raw *info) {
  if (!ts || sig < 1 || sig > (int)AYANA_NSIG) return 0;
  if (ts->deferred_count >= AYANA_DEFERRED_CAP) return 0;
  struct ayana_deferred_sig *slot = &ts->deferred[ts->deferred_tail];
  slot->sig = sig;
  slot->pad = 0u;
  if (info) ayana_memcpy(&slot->info, info, sizeof(*info));
  else {
    ayana_memset(&slot->info, 0, sizeof(slot->info));
    slot->info.si_signo = sig;
  }
  ts->deferred_tail = (ts->deferred_tail + 1u) % AYANA_DEFERRED_CAP;
  ts->deferred_count++;
  if (hdr) __atomic_fetch_add(&hdr->pending_exit_work, 1ULL, __ATOMIC_RELEASE);
  return 1;
}

int ayana_sig_defer_pop_unblocked(struct ayana_thread_sig_state *ts,
                                  struct ayana_header_page *hdr,
                                  struct ayana_deferred_sig *out) {
  if (!ts || !out || ts->deferred_count == 0u) return 0;
  uint32_t cnt = ts->deferred_count;
  for (uint32_t i = 0; i < cnt; i++) {
    uint32_t idx = (ts->deferred_head + i) % AYANA_DEFERRED_CAP;
    int sig = ts->deferred[idx].sig;
    if ((ts->virt_mask & ayana_sig_bit(sig)) == 0ULL) {
      *out = ts->deferred[idx];
      /* Compact queue preserving arrival order. */
      for (uint32_t j = i; j + 1u < cnt; j++) {
        uint32_t cur = (ts->deferred_head + j) % AYANA_DEFERRED_CAP;
        uint32_t nxt = (ts->deferred_head + j + 1u) % AYANA_DEFERRED_CAP;
        ts->deferred[cur] = ts->deferred[nxt];
      }
      ts->deferred_tail = (ts->deferred_tail + AYANA_DEFERRED_CAP - 1u) % AYANA_DEFERRED_CAP;
      ts->deferred_count--;
      if (hdr) __atomic_fetch_sub(&hdr->pending_exit_work, 1ULL, __ATOMIC_ACQ_REL);
      return 1;
    }
  }
  return 0;
}

void ayana_sig_fill_seccomp_siginfo(struct ayana_siginfo_raw *out,
                                    int32_t syscall_nr,
                                    uint32_t arch,
                                    uint64_t call_addr,
                                    uint32_t trap_data) {
  if (!out) return;
  ayana_memset(out, 0, sizeof(*out));
  out->si_signo = AYANA_SIGSYS;
  out->si_errno = (int32_t)trap_data;
  out->si_code = 1; /* SYS_SECCOMP */
  /* Linux aarch64 _sigsys union starts at offset 16 (fields[0]):
   *   void    *_call_addr;  // offset 0..7
   *   int      _syscall;    // offset 8..11
   *   unsigned _arch;       // offset 12..15 */
  ayana_memcpy(&out->fields[0], &call_addr, sizeof(call_addr));
  ayana_memcpy(&out->fields[8], &syscall_nr, sizeof(syscall_nr));
  ayana_memcpy(&out->fields[12], &arch, sizeof(arch));
}

static inline uint64_t read_u64_at(const void *base, uint32_t off) {
  uint64_t v = 0;
  ayana_memcpy(&v, (const uint8_t *)base + off, sizeof(v));
  return v;
}

static inline void write_u64_at(void *base, uint32_t off, uint64_t v) {
  ayana_memcpy((uint8_t *)base + off, &v, sizeof(v));
}

int ayana_sig_deliver_aarch64(struct ayana_thread *t,
                              struct ayana_sig_table *tbl,
                              struct ayana_thread_sig_state *ts,
                              void *slot_ptr,
                              int sig,
                              const struct ayana_siginfo_raw *info,
                              void *kernel_uc,
                              uint64_t return_stub_addr,
                              long nr_rt_sigaction) {
  if (!t || !tbl || !ts || !kernel_uc || sig < 1 || sig > (int)AYANA_NSIG) return -1;

  struct ayana_ksigaction act;
  sig_lock(tbl);
  act = tbl->actions[sig - 1];
  if (act.handler != AYANA_SIG_DFL && act.handler != AYANA_SIG_IGN &&
      (act.flags & AYANA_SA_RESETHAND) != 0ULL) {
    tbl->actions[sig - 1].handler = AYANA_SIG_DFL;
    tbl->actions[sig - 1].flags &= ~AYANA_SA_RESETHAND;
  }
  sig_unlock(tbl);

  if (act.handler == AYANA_SIG_IGN) return 0;
  if (act.handler == AYANA_SIG_DFL) {
    return ayana_sig_default_ignored(sig) ? 0 : -1;
  }

  if ((act.flags & AYANA_SA_RESETHAND) != 0ULL && !is_protected_sig(sig) && t->ops && t->ops->gate) {
    struct ayana_ksigaction dfl;
    ayana_memset(&dfl, 0, sizeof(dfl));
    t->ops->gate(nr_rt_sigaction, sig, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
  }

  /* Choose destination stack: program's virtual altstack if requested & active,
   * otherwise below the program's interrupted sp (decision B24). */
  uint64_t user_sp = read_u64_at(kernel_uc, AYANA_AARCH64_UC_SP_OFF);
  int on_alt = sp_on_virt_altstack(&ts->virt_altstack, user_sp);
  uint64_t dst_top = user_sp;
  if ((act.flags & AYANA_SA_ONSTACK) != 0ULL &&
      (ts->virt_altstack.ss_flags & AYANA_SS_DISABLE) == 0 &&
      ts->virt_altstack.ss_size > 0u && !on_alt) {
    dst_top = ts->virt_altstack.ss_sp + ts->virt_altstack.ss_size;
  }

  uint64_t frame_addr = (dst_top - AYANA_AARCH64_PROG_FRAME_SIZE) & ~15ULL;
  if (frame_addr >= dst_top ||
      ayana_overlaps_window(frame_addr, AYANA_AARCH64_PROG_FRAME_SIZE,
                            t->window_base, t->window_size)) {
    return -2; /* stack overflow or overlap with runtime window -> fatal SIGSEGV */
  }

  uint64_t info_addr = frame_addr;
  uint64_t uc_addr = frame_addr + 128ULL;

  /* Build siginfo_t + full ucontext_t (incl. FPSIMD/SVE __reserved) via guarded
   * copy_to_user so an unusable program stack cleanly kills with SIGSEGV. */
  struct ayana_siginfo_raw local_si;
  if (info) {
    local_si = *info;
  } else {
    ayana_memset(&local_si, 0, sizeof(local_si));
    local_si.si_signo = sig;
  }
  if (t->ops->copy_to_user((void *)(uintptr_t)info_addr, &local_si, sizeof(local_si)) < 0) {
    return -2;
  }
  if (t->ops->copy_to_user((void *)(uintptr_t)uc_addr, kernel_uc, AYANA_AARCH64_UC_SIZE) < 0) {
    return -2;
  }

  /* Patch virtual uc_stack and virtual uc_sigmask into the program's frame. */
  struct ayana_stack_t virt_ss = ts->virt_altstack;
  if (on_alt) virt_ss.ss_flags |= AYANA_SS_ONSTACK;
  if (t->ops->copy_to_user((void *)(uintptr_t)(uc_addr + AYANA_AARCH64_UC_STACK_OFF),
                           &virt_ss, sizeof(virt_ss)) < 0) {
    return -2;
  }
  uint64_t cur_virt_mask = ts->virt_mask;
  /* When delivering on exit from rt_sigsuspend, Linux saves the pre-suspend
   * mask (saved_sigmask) in the signal frame so rt_sigreturn restores it, while
   * computing the handler's active mask from the suspend mask (cur_virt_mask). */
  uint64_t frame_virt_mask = ts->has_saved_mask ? ts->saved_virt_mask : cur_virt_mask;
  if (t->ops->copy_to_user((void *)(uintptr_t)(uc_addr + AYANA_AARCH64_UC_SIGMASK_OFF),
                           &frame_virt_mask, sizeof(frame_virt_mask)) < 0) {
    return -2;
  }

  /* Write 16-byte trailer for ayana_sig_return_stub right after rt_sigframe. */
  uint64_t trailer[2] = { AYANA_SIGFRAME_MAGIC, (uint64_t)(uintptr_t)slot_ptr };
  if (t->ops->copy_to_user((void *)(uintptr_t)(frame_addr + AYANA_AARCH64_RT_SIGFRAME_SIZE),
                           trailer, sizeof(trailer)) < 0) {
    return -2;
  }

  /* Update virtual signal mask for handler execution and consume any saved mask. */
  uint64_t new_virt_mask = cur_virt_mask | act.mask;
  if ((act.flags & AYANA_SA_NODEFER) == 0ULL) {
    new_virt_mask |= ayana_sig_bit(sig);
  }
  new_virt_mask &= ~AYANA_SIG_UNCATCHABLE_MASK;
  ts->virt_mask = new_virt_mask;
  ts->has_saved_mask = 0u;
  ts->saved_virt_mask = 0ULL;
  sync_pub_signals(t, NULL, ts);

  /* Rewrite kernel_uc in place so returning from our signal handler completely
   * unwinds our 128 KB runtime stack and enters the program's handler (F6). */
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_REGS_OFF + 0u * 8u, (uint64_t)(uint32_t)sig);
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_REGS_OFF + 1u * 8u, info_addr);
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_REGS_OFF + 2u * 8u, uc_addr);
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_REGS_OFF + 30u * 8u, return_stub_addr);
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_SP_OFF, frame_addr);
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_PC_OFF, act.handler);
  write_u64_at(kernel_uc, AYANA_AARCH64_UC_SIGMASK_OFF, new_virt_mask & ~AYANA_SIG_PROTECTED_MASK);
  return 1;
}
