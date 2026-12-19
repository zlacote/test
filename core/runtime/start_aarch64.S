/*
 * Ayana aarch64 freestanding runtime shell assembly (sections 4.2, 4.3, 4.8, 5).
 *
 * Provides:
 *   - _start entry into ayana_rt_main(orig_sp)
 *   - ayana_gate: the sole syscall instruction allowed by our seccomp filter
 *   - ayana_uaccess_*: guarded copy_from_user / copy_to_user / copy_str
 *   - ayana_sigsys_entry: switches from thread alt stack to runtime stack (O(1))
 *   - ayana_jump_to_program: clean register handoff to loaded ELF
 *
 * Built with BTI landing pads (hint #34 = bti c) and GNU BTI property note,
 * and without PAC return-address signing (decision B26, section 4.3).
 */

/* ELF note declaring BTI support so the kernel enables PROT_BTI cleanly. */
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

/* Syscall gate in its own section so [ayana_gate_start, ayana_gate_end) is exact. */
.section .text.ayana_gate,"ax",%progbits
.balign 16
.globl ayana_gate_start
.globl ayana_gate_end
.globl ayana_gate
.type ayana_gate, %function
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

/* long ayana_uaccess_copy_from_user(void *dst, const void *src, uint64_t len) */
/* long ayana_uaccess_copy_to_user(void *dst, const void *src, uint64_t len) */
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

/* long ayana_uaccess_copy_str_from_user(char *dst, const char *src, uint64_t max_len) */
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
  mov x0, #-14            /* -EFAULT */
  ret

/*
 * SIGSYS entry trampoline (section 4.3):
 * Runs on the thread's 256 KB-aligned alternate signal stack; switches to the
 * thread's 64 KB runtime stack (slot_base + 0x28000) unless already on it
 * (nested trap), passing slot pointer (slot_base + 0x2c000) in x3.
 */
.balign 16
.globl ayana_sigsys_entry
.type ayana_sigsys_entry, %function
ayana_sigsys_entry:
  hint #34                /* bti c */
  mov x9, sp
  bic x10, x9, #0x3ffff   /* x10 = 256 KB-aligned slot_base */
  sub x11, x9, x10        /* x11 = offset inside slot */
  add x3, x10, #0x2c, lsl #12  /* x3 = struct ayana_thread_slot * */
  cmp x11, #0x18, lsl #12      /* offset >= AYANA_SLOT_RT_OFF? */
  b.hs 1f
  /* On alt stack: switch to top of runtime stack. */
  add x12, x10, #0x28, lsl #12
  sub x12, x12, #32
  stp x29, x30, [x12]
  str x9, [x12, #16]
  mov sp, x12
  bl ayana_sigsys_c
  ldr x9, [sp, #16]
  ldp x29, x30, [sp]
  mov sp, x9
  ret
1:
  stp x29, x30, [sp, #-16]!
  bl ayana_sigsys_c
  ldp x29, x30, [sp], #16
  ret

/* Clean handoff to loaded ELF entry point (br x17 is BTI-compatible). */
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
