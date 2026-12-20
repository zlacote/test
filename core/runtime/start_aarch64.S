/*
 * Ayana aarch64 freestanding runtime shell assembly (sections 4.2-4.4, 4.8, 5).
 *
 * Provides:
 *   - _start entry into ayana_rt_main(orig_sp)
 *   - ayana_gate & ayana_sigreturn_gate: sole svc instructions allowed by filter
 *   - ayana_uaccess_*: guarded copy_from_user / copy_to_user / copy_str
 *   - ayana_sigsys_entry: O(1) slot lookup -> ayana_sigsys_c
 *   - ayana_sigfault_entry: O(1) slot lookup -> ayana_sigfault_c
 *   - ayana_sig_trampoline_entry: O(1) slot lookup -> ayana_sig_trampoline_c
 *   - ayana_sig_return_stub: syncs edited uc_sigmask & restores real 128 KB
 *     sigaltstack before branching to ayana_sigreturn_gate
 *   - ayana_jump_to_program: clean register handoff to loaded ELF
 *
 * Built with BTI landing pads (hint #34 = bti c) and GNU BTI property note,
 * and without PAC return-address signing (decision B26, section 4.3).
 */

.section .note.gnu.property,"a",%note
.balign 8
  .long 4                 /* n_namesz */
  .long 16                /* n_descsz */
  .long 5                 /* NT_GNU_PROPERTY_TYPE_0 */
  .asciz "GNU"
  .balign 8
  .long 0xc0000000        /* GNU_PROPERTY_AARCH64_FEATURE_1_AND */
  .long 4                 /* pr_datasz */
  .long 1                 /* GNU_PROPERTY_AARCH64_FEATURE_1_BTI */
  .long 0                 /* padding */

/* Syscall gate section: [ayana_gate_start, ayana_gate_end) is allowed by
 * both our seccomp filter and every gate-prefixed program seccomp filter. */
.section .text.ayana_gate,"ax",%progbits
.balign 16
.globl ayana_gate_start
.globl ayana_gate_end
.globl ayana_gate
.globl ayana_sigreturn_gate
.type ayana_gate, %function
.type ayana_sigreturn_gate, %function
ayana_gate_start:
ayana_gate:
  hint #34                /* bti c */
  mov x8, x0
  mov x0, x1
  mov x1, x2
  mov x2, x3
  mov x3, x4
  mov x4, x5
  mov x5, x6
  svc #0
  ret

.balign 16
ayana_sigreturn_gate:
  hint #34                /* bti c */
  mov x8, #139            /* __NR_rt_sigreturn */
  svc #0
  brk #0
ayana_gate_end:

.text
.balign 16
.globl _start
.type _start, %function
_start:
  mov x0, sp
  bl ayana_rt_main
  brk #0

/* Guarded user memory copy leaf functions (touch no stack). */
.balign 16
.globl ayana_uaccess_start
.globl ayana_uaccess_end
.globl ayana_uaccess_fault
.globl ayana_uaccess_copy_from_user
.globl ayana_uaccess_copy_to_user
.globl ayana_uaccess_copy_str_from_user
.type ayana_uaccess_copy_from_user, %function
.type ayana_uaccess_copy_to_user, %function
.type ayana_uaccess_copy_str_from_user, %function

ayana_uaccess_start:

ayana_uaccess_copy_from_user:
ayana_uaccess_copy_to_user:
  hint #34                /* bti c */
  cbz x2, 2f
  mov x3, xzr
1:
  ldrb w4, [x1, x3]
  strb w4, [x0, x3]
  add x3, x3, #1
  cmp x3, x2
  b.lo 1b
2:
  mov x0, xzr
  ret

ayana_uaccess_copy_str_from_user:
  hint #34                /* bti c */
  cbz x2, 3f
  mov x3, xzr
1:
  ldrb w4, [x1, x3]
  strb w4, [x0, x3]
  cbz w4, 2f
  add x3, x3, #1
  cmp x3, x2
  b.lo 1b
3:
  mov x0, #-36            /* -ENAMETOOLONG */
  ret
2:
  mov x0, x3
  ret

ayana_uaccess_end:

ayana_uaccess_fault:
  hint #38                /* bti jc */
  mov x0, #-14            /* -EFAULT */
  ret

/* SIGSYS entry: passes struct ayana_thread_slot * (slot_base + 0x28000) in x3. */
.balign 16
.globl ayana_sigsys_entry
.type ayana_sigsys_entry, %function
ayana_sigsys_entry:
  hint #34                    /* bti c */
  mov x9, sp
  bic x10, x9, #0x3ffff
  add x3, x10, #0x28, lsl #12
  stp x29, x30, [sp, #-16]!
  bl ayana_sigsys_c
  ldp x29, x30, [sp], #16
  ret

/* SIGSEGV / SIGBUS entry: passes struct ayana_thread_slot * in x3. */
.balign 16
.globl ayana_sigfault_entry
.type ayana_sigfault_entry, %function
ayana_sigfault_entry:
  hint #34                    /* bti c */
  mov x9, sp
  bic x10, x9, #0x3ffff
  add x3, x10, #0x28, lsl #12
  stp x29, x30, [sp, #-16]!
  bl ayana_sigfault_c
  ldp x29, x30, [sp], #16
  ret

/* Runtime trampoline for all program-installed signal handlers. */
.balign 16
.globl ayana_sig_trampoline_entry
.type ayana_sig_trampoline_entry, %function
ayana_sig_trampoline_entry:
  hint #34                    /* bti c */
  mov x9, sp
  bic x10, x9, #0x3ffff
  add x3, x10, #0x28, lsl #12
  stp x29, x30, [sp, #-16]!
  bl ayana_sig_trampoline_c
  ldp x29, x30, [sp], #16
  ret

/*
 * Return stub placed in x30 (LR) when entering a program signal handler.
 * On return, sp points to struct rt_sigframe (4688 B) followed by our 16 B
 * trailer { AYANA_SIGFRAME_MAGIC, slot_ptr } at sp + 0x1250.
 *
 * Updates slot->sig.virt_mask from uc.uc_sigmask (honouring handler edits),
 * strips protected signals from uc.uc_sigmask, restores the thread's real
 * 128 KB sigaltstack into uc.uc_stack so kernel restore_altstack() never
 * disables it, and jumps to ayana_sigreturn_gate (rt_sigreturn).
 */
.balign 16
.globl ayana_sig_return_stub
.type ayana_sig_return_stub, %function
ayana_sig_return_stub:
  hint #34                    /* bti c */
  add x9, sp, #0x1, lsl #12
  add x9, x9, #0x250
  ldp x10, x11, [x9]          /* x10 = magic, x11 = slot */
  movz x12, #0x4d45
  movk x12, #0x5241, lsl #16
  movk x12, #0x5346, lsl #32
  movk x12, #0x4159, lsl #48
  cmp x10, x12
  b.ne ayana_sigreturn_gate

  /* Sync virtual signal mask from program's edited ucontext.uc_sigmask (+0xa8). */
  ldr x12, [sp, #0xa8]
  movz x13, #0x0100           /* bit 8: SIGKILL */
  movk x13, #0x0004, lsl #16  /* bit 18: SIGSTOP */
  bic x12, x12, x13
  str x12, [x11, #0x30]       /* slot->sig.virt_mask */

  /* Never let kernel rt_sigreturn block SIGBUS (6), SIGSEGV (10), SIGSYS (30). */
  movz x13, #0x0440
  movk x13, #0x4000, lsl #16
  bic x12, x12, x13
  str x12, [sp, #0xa8]

  /* Keep real 128 KB runtime sigaltstack intact across kernel restore_altstack(). */
  ldr x14, [x11, #0x18]       /* slot->alt_stack_base */
  ldr x15, [x11, #0x20]       /* slot->alt_stack_size */
  str x14, [sp, #0x90]        /* uc.uc_stack.ss_sp */
  str xzr, [sp, #0x98]        /* uc.uc_stack.ss_flags = 0 */
  str x15, [sp, #0xa0]        /* uc.uc_stack.ss_size */
  b ayana_sigreturn_gate

.balign 16
.globl ayana_jump_to_program
.type ayana_jump_to_program, %function
ayana_jump_to_program:
  hint #34                /* bti c */
  mov sp, x0
  mov x17, x1
  mov x0, xzr
  mov x1, xzr
  mov x2, xzr
  mov x29, xzr
  mov x30, xzr
  br x17
