/*
 * Freestanding program linked at a fixed high address (the runtime's
 * proposed home in a 64-bit process). It prints one line and exits; running
 * it from the app proves the kernel loads a fixed-address executable there.
 */
static long sys3(long nr, long a, long b, long c) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
}

void _start(void) {
  static const char msg[] = "fixed-address executable ran at 0x7f00000000\n";
  sys3(64, 1, (long)msg, sizeof msg - 1);
  sys3(94, 0, 0, 0);
  for (;;) {}
}
