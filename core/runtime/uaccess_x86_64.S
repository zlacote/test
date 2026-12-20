/*
 * Guarded user memory copy for x86_64 host tests (section 5, C22).
 */
.text
.balign 16
.globl ayana_uaccess_start
.globl ayana_uaccess_end
.globl ayana_uaccess_fault
.globl ayana_uaccess_copy_from_user
.globl ayana_uaccess_copy_to_user
.globl ayana_uaccess_copy_str_from_user

ayana_uaccess_start:
ayana_uaccess_copy_from_user:
ayana_uaccess_copy_to_user:
  xorl %eax, %eax
  testq %rdx, %rdx
  jz 2f
  xorq %rcx, %rcx
1:
  movb (%rsi,%rcx,1), %r8b
  movb %r8b, (%rdi,%rcx,1)
  incq %rcx
  cmpq %rdx, %rcx
  jb 1b
2:
  ret

ayana_uaccess_copy_str_from_user:
  testq %rdx, %rdx
  jz 3f
  xorq %rcx, %rcx
1:
  movb (%rsi,%rcx,1), %r8b
  movb %r8b, (%rdi,%rcx,1)
  testb %r8b, %r8b
  jz 2f
  incq %rcx
  cmpq %rdx, %rcx
  jb 1b
3:
  movq $-36, %rax
  ret
2:
  movq %rcx, %rax
  ret

ayana_uaccess_end:
ayana_uaccess_fault:
  movq $-14, %rax
  ret

.section .note.GNU-stack,"",@progbits
