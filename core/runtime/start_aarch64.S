/*
 * Ayana aarch64 freestanding runtime shell assembly (sections 4.2-4.4, 4.8, 5).
 */
.section .note.gnu.property,"a",%note
.balign 8
  .long 4
  .long 16
  .long 5
  .asciz "GNU"
  .balign 8
  .long 0xc0000000
  .long 4
  .long 1
  .long 0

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
  hint #34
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
  hint #34
  mov x8, #139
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
  hint #34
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
  hint #34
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
  mov x0, #-36
  ret
2:
  mov x0, x3
  ret
ayana_uaccess_end:

ayana_uaccess_fault:
  hint #38
  mov x0, #-14
  ret

.balign 16
.globl ayana_sigsys_entry
.type ayana_sigsys_entry, %function
ayana_sigsys_entry:
  hint #34
  mov x9, sp
  bic x10, x9, #0x3ffff
  add x3, x10, #0x28, lsl #12
  stp x29, x30, [sp, #-16]!
  bl ayana_sigsys_c
  ldp x29, x30, [sp], #16
  ret

.balign 16
.globl ayana_sigfault_entry
.type ayana_sigfault_entry, %function
ayana_sigfault_entry:
  hint #34
  mov x9, sp
  bic x10, x9, #0x3ffff
  add x3, x10, #0x28, lsl #12
  stp x29, x30, [sp, #-16]!
  bl ayana_sigfault_c
  ldp x29, x30, [sp], #16
  ret

.balign 16
.globl ayana_sig_trampoline_entry
.type ayana_sig_trampoline_entry, %function
ayana_sig_trampoline_entry:
  hint #34
  mov x9, sp
  bic x10, x9, #0x3ffff
  add x3, x10, #0x28, lsl #12
  stp x29, x30, [sp, #-16]!
  bl ayana_sig_trampoline_c
  ldp x29, x30, [sp], #16
  ret

.balign 16
.globl ayana_sig_return_stub
.type ayana_sig_return_stub, %function
ayana_sig_return_stub:
  hint #34
  add x9, sp, #0x1, lsl #12
  add x9, x9, #0x250
  ldp x10, x11, [x9]
  movz x12, #0x4d45
  movk x12, #0x5241, lsl #16
  movk x12, #0x5346, lsl #32
  movk x12, #0x4159, lsl #48
  cmp x10, x12
  b.ne ayana_sigreturn_gate

  ldr x12, [sp, #0xa8]
  movz x13, #0x0100
  movk x13, #0x0004, lsl #16
  bic x12, x12, x13
  str x12, [x11, #0x30]

  movz x13, #0x0440
  movk x13, #0x4000, lsl #16
  bic x12, x12, x13
  str x12, [sp, #0xa8]

  ldr x14, [x11, #0x18]
  ldr x15, [x11, #0x20]
  str x14, [sp, #0x90]
  str xzr, [sp, #0x98]
  str x15, [sp, #0xa0]
  b ayana_sigreturn_gate

.balign 16
.globl ayana_jump_to_program
.type ayana_jump_to_program, %function
ayana_jump_to_program:
  hint #34
  mov sp, x0
  mov x17, x1
  mov x0, xzr
  mov x1, xzr
  mov x2, xzr
  mov x29, xzr
  mov x30, xzr
  br x17
