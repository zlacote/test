/*
 * Freestanding program linked at a fixed high address (the runtime's
 * proposed home in a 64-bit process). It carries the runtime's whole
 * reserved window (1 GB) as zero-initialised data, so the kernel maps the
 * window at exec, before the vDSO or anything else can land in it. It
 * touches the first and last page of the window, checks in
 * /proc/self/maps that no other mapping lies inside it, prints one line
 * (with where the kernel put the program break, which follows the
 * executable the kernel ran, i.e. the runtime) and exits with 0 only if
 * everything held.
 */
#define WINDOW (1UL << 30)

static char window[WINDOW] __attribute__((aligned(16384)));
static char buf[65536];
extern char _end[];

static long sys4(long nr, long a, long b, long c, long d) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
  return x0;
}

static unsigned long hex(const char **p) {
  unsigned long v = 0;
  for (;; (*p)++) {
    char c = **p;
    if (c >= '0' && c <= '9') v = v * 16 + (unsigned long)(c - '0');
    else if (c >= 'a' && c <= 'f') v = v * 16 + (unsigned long)(c - 'a' + 10);
    else return v;
  }
}

static long put(char *o, const char *s) {
  long n = 0;
  while (s[n]) { o[n] = s[n]; n++; }
  return n;
}

void _start(void) {
  unsigned long lo = (unsigned long)window, hi = lo + WINDOW, end = (unsigned long)_end;
  window[0] = 1;
  window[WINDOW - 1] = 1;
  long fd = sys4(56, -100, (long)"/proc/self/maps", 0, 0);
  long n = 0, r;
  while (fd >= 0 && n < (long)sizeof buf - 1 && (r = sys4(63, fd, (long)(buf + n), (long)sizeof buf - 1 - n, 0)) > 0) n += r;
  buf[n] = 0;
  int intruders = 0;
  for (const char *p = buf; *p;) {
    unsigned long a = hex(&p);
    p++;
    unsigned long b = hex(&p);
    /* a mapping overlapping the window that is not part of the program's
     * own image (0x7f00000000 up to _end) is an intruder */
    if (a < hi && b > lo && !(a >= 0x7f00000000UL && b <= ((end + 16383) & ~16383UL))) intruders++;
    while (*p && *p != '\n') p++;
    if (*p) p++;
  }
  static char out[200];
  long k = put(out, "fixed-address executable ran at 0x7f00000000; 1 GB window mapped with the image: ");
  k += put(out + k, fd < 0 ? "maps unreadable" : intruders ? "OTHER MAPPING INSIDE" : "ok");
  /* where the kernel starts the program break for this executable */
  unsigned long brk0 = (unsigned long)sys4(214, 0, 0, 0, 0);
  k += put(out + k, "; kernel's brk starts at 0x");
  char hx[17];
  for (int i = 15; i >= 0; i--, brk0 >>= 4) hx[i] = "0123456789abcdef"[brk0 & 15];
  hx[16] = 0;
  k += put(out + k, hx);
  k += put(out + k, "\n");
  sys4(64, 1, (long)out, k, 0);
  sys4(94, fd < 0 || intruders, 0, 0, 0);
  for (;;) {}
}
