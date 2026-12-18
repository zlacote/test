# Ayana - Decisions and Rejected Alternatives

What Ayana does is in `execution-model.md`. This file records **why**, and
**why not the alternatives**. Every entry is a decision taken in the design
discussion, with the facts it rests on. A rejected idea comes back only
with new facts that remove the stated reason for rejecting it.

Format: **Decision.** Why. *Rejected:* alternative - reason.

Section numbers in brackets point into `execution-model.md`.

--------------------------------------------------------------------------
## A. Goal and stance

**A1. Run unmodified distributions natively, with no per-package patches.**
The project exists to replace the Termux model, where every package is
patched and rebuilt for Android by hand. *Rejected:* a Termux-style
package repository - manual work per package, forever behind upstream.

**A2. No refusal category; only cost differs [principle 2].** The author's
principle: inside the container everything must work. Every "unsupported"
answer was reworked into an emulation with a price. *Rejected:* answering
"not supported" for a launch mode or a kernel feature; treating systemd as
a "conscious limitation".

**A3. Compatibility, not security [principle 3].** The Android app sandbox
is the real boundary and Ayana never grants more than the app has.
Fighting programs costs speed and still fails. *Rejected:* an engine that
defends itself against hostile programs.

**A4. The whole design is decided before building; nothing is deferred
[13].** The author's rule: doing one part, then another, then reworking the
first to fit the second costs more time and more errors. "Later" items were
either designed now or removed. *Rejected:* interim stand-ins (a
`systemctl` shim before real systemd, a translator-only release before the
accelerator interface exists, "full network stack later").

**A5. Every kernel assumption gets a device probe before code relies on
it [12a].** Several assumptions were wrong when measured (cache directory
cleared, soft-dirty absent, 32-bit present). *Rejected:* building on
documentation or on host behaviour alone.

**A6. The runtime's invariants are enforced by the build [12a].** Code
written with AI help can quietly break async-signal-safety (a hidden lock,
thread-local storage, a large stack frame). The runtime binary must have
no external symbols and bounded stack frames, checked on every build.

--------------------------------------------------------------------------
## B. Execution mechanism

**B1. Interception inside the process with an own seccomp filter and a
SIGSYS handler [4.2, 4.3].** It is the only interception available to an
app without root, and a trap costs ~0.7 us only for listed syscalls.
*Rejected:* proot / a ptrace supervisor - every traced signal costs ~24 us
instead of ~1.3 us (measured), and every trap is a signal; user namespaces
- disabled for apps (EINVAL); LD_PRELOAD wrappers - miss static binaries,
Go and raw syscalls; rewriting program binaries - violates A1.

**B2. Start programs by mapping them from a loader in the APK native
library directory [4.1].** Files in app data cannot be executed
(`execute_no_trans`), but unmodified files can be mapped executable; the
native library directory is the only executable location. *Rejected:*
running through `/system/bin/linker64` - it is the bionic linker, not
glibc's; copying binaries into the library directory - impossible at run
time.

**B3. One engine, two entry points: the translator (seccomp) and the
accelerator (patched libc) [principle 9].** The author judged a
translator-only base too slow; the accelerator removes traps for programs
using the accelerated libc, while the translator stays the reference and
covers everything else (static binaries, Go, which makes raw syscalls,
other libcs). Both call the same engine, so there is one truth. The
accelerator is built automatically and changes no distribution package; its
version is never older than the image's libc. *Rejected:* translator only -
slow; accelerator only, or patched packages - back to A1's problem.

**B4. SIGSYS is never blocked; the handler uses `SA_NODEFER`;
`rt_sigprocmask`/`rt_sigaction` are trapped [4.5].** glibc's fork blocks all
signals and then calls `set_robust_list`, which the platform kills: forked
children died (status 159) until SIGSYS could not be blocked.

**B5. `clone3` answers ENOSYS [4.5].** `posix_spawn` used `clone3` with
`CLONE_CLEAR_SIGHAND`, which dropped the runtime's handler and broke apt
("Sub-process returned an error code"). glibc falls back to `clone` for
free. *Rejected:* emulating `clone3` - more code for nothing a program can
observe.

**B6. Handler on the alternate stack, then a per-thread runtime stack
[4.3].** A trap on a 2 KB thread stack crashes without it (measured); Go
threads have small stacks and their own alternate stacks.

**B7. Platform-killed syscalls with a program-side fallback answer ENOSYS;
the rest are emulated [11].** `set_robust_list` and `rseq` are pure
optimisations for libc; everything else a program relies on is emulated
per A2.

**B8. Two runtime builds (64-bit and 32-bit) and a filter for both
architectures [4.2].** 32-bit programs run on the reference device; without
the arm table their syscalls would pass untranslated (wrong paths, wrong
identities). *Rejected:* ignoring 32-bit.

**B9. Program seccomp filters are patched to let the gate through [4.2].**
Otherwise a browser sandbox or a systemd service filter would kill the
runtime's own emulation work.

**B10. Every exec goes through the runtime; the state token travels on a
reserved descriptor [4.5].** A program not loaded by the runtime inherits
the filter without the handler and dies. *Rejected:* the token in argv or
the environment - visible to programs (principle 11) and broken by tools
that parse NAME=VALUE: the native library path contains '=' and made `env`
fail in testing.

**B11. The native library path is never stored or passed through the
environment [2.3].** It contains '=' and changes on every app update.

**B12. The filter inspects arguments for hot syscalls [4.2].** `close`,
`dup2`, `mmap`, `futex` are too frequent to trap always; only calls that
touch the runtime's descriptors, address range or the futex operations the
engine must see are trapped.

**B13. Reserved descriptors and a reserved address range [4.5].** Daemons
close every descriptor at start (`closefrom`), and programs can map at
fixed addresses; either would destroy the runtime.

**B15. The runtime is linked at a fixed address (64-bit 0x7f00000000)
[4.5].** After exec the inherited filter allows syscalls only from the
gate's address, and the kernel resets the SIGSYS handler; a runtime loaded
at a new address would be killed on its first syscall. With a fixed link
address the kernel itself places the runtime, gate included, where the
filter expects it, before any runtime code runs. An earlier version of the
design said the range was "chosen at container start", which would have
had exactly that failure (found in an outside review). The address is
below every stack position of a 39-bit address space and is checked by the
census. *Rejected:* a dynamic address with a filter exception for the
first mapping - more rules in the filter for no gain; running new programs
without the kernel's execve (loading them inside the same process) - see
B16.

**B16. New programs are started with the kernel's execve, always.**
*Rejected:* emulating execve inside the process (unmap the old program, map
the new one, jump), proposed for speed - `vfork` and `posix_spawn` (the
usual way apt, python and shells start programs) share the parent's memory,
which only the kernel's exec releases; exec must also destroy the other
threads, reset signal handlers, close close-on-exec descriptors and more,
each of which would become an emulation that must be exact. The ~1.5 ms
start cost is mostly loading libraries, which in-process exec would not
save.

**B14. Page size read at start [4.0].** 4 KB and 16 KB devices both exist;
Debian arm64 binaries are 64 KB aligned and work on both.

--------------------------------------------------------------------------
## C. The model

**C1. The model is Linux's namespaces, reproduced in user space
[principle 6, 3].** Earlier rules felt to the author like a pile of narrow
fixes. Borrowing the kernel's own categories gives complete coverage and a
place for every case. Nested namespaces (bubblewrap, podman, browser
sandboxes, systemd services) then use the same machinery; the container is
just the first namespace set. *Rejected:* an ad hoc list of path and
identity fixes.

**C2. Truth lives where it is exact and cheap [principle 4].** Records kept
by the runtime need bookkeeping on hot syscalls and drift out of sync; the
kernel's answer, where exact, costs nothing. *Rejected:* tracking the
current directory and descriptors in runtime records.

**C3. Translate every virtual value in both directions, with a complete
list of crossing points [principle 5].** Bugs in the prototype came from
missing outbound translations (readlink truncated to "/us", getcwd without
terminator, pwd showing `/data/data/...`).

**C4. Paths: `openat2(RESOLVE_IN_ROOT)` for absolute paths; relative paths
first with `RESOLVE_BENEATH`, falling back only on EXDEV [4.6].** The
kernel resolves inside the root exactly, absolute symlinks stay as shipped,
and it measured faster than opening the long real path. *Rejected:* the
prototype's scheme of prefixing absolute symlinks at extraction - modifies
the image, needs reverse translation of every readlink, breaks if the root
moves; resolving path components in user space - slow and racy; a record of
the current directory - C2.

**C5. File metadata in `user.ayana.*` xattrs, cached by (dev, inode,
ctime) [3.2].** A kernel facility that travels with the file through
renames and survives crashes. getxattr costs more than stat, hence the
cache. *Rejected:* a side database - goes out of sync on rename, delete,
crash; in-memory fakeroot state - lost between processes.

**C6. Hard links: content in a hidden store, every name a symlink
presented as a regular file with the right link count [11].** Hard links
are denied in app storage, dpkg needs them. The first link converts the
file with one atomic name exchange, so the file never vanishes for a
moment; opens with `O_NOFOLLOW` (used by dpkg, tar, ssh) and every other
"do not follow" operation treat store links as the files they stand for;
link counts that a kill can leave too high are recounted, and orphans
removed, before any program runs. *Rejected:* copying on link (the
prototype's emulation) - writes through one name would not appear under the
other; converting in two steps (move, then symlink) - the file is missing
in between.

**C17. Owners of symlinks, FIFOs and socket files in an inode-keyed table
[3.2].** These objects cannot carry `user.*` xattrs; they must stay real
objects for path resolution. Almost all are owned by root, which needs no
record. Inode numbers survive renames; the recorded ctime rules out a
reused number. *Rejected:* storing them as regular files - breaks in-root
resolution; a table keyed by path - goes stale on every rename.

**C18. Shared storage behaves like a Linux FAT mount with `quiet` [3.1].**
On Android it is FUSE without xattrs, symlinks or permissions. chmod and
chown succeed without effect, as Linux does on such filesystems, so tar,
cp -a, rsync and git work there; stat tells the truth (fixed modes).
*Rejected:* returning errors - breaks common tools for no benefit, and is
not what Linux does with the same kind of filesystem.

**C7. Default user uid 1000 with passwordless sudo; root via `sudo -i`; a
password can be set [7].** The author's choice: safer against accidents,
and most people do not work as root. No password by default because the
Android sandbox is the real boundary. *Rejected:* root by default.

**C8. Permission checks emulated for non-root users; shared storage
appears owned by the default user [3.2].** The real kernel sees one owner
and would allow everything; the user must still edit their own photos
without sudo.

**C9. Process numbers: virtual equals real by default; translated only for
a namespace's pid 1 and for restored processes [3.3].** The kernel writes
thread ids into program memory (futex owners, `CLONE_*_SETTID`); with
different numbers PI and robust futexes break and every crossing costs.
Restore needs old numbers kept, and a container needs its own pid 1.
*Rejected:* always-virtual numbers - breaks kernel futex semantics, costs
everywhere; no virtualization - restored programs get new numbers and
pidfiles, waiting parents and saved numbers break.

**C10. Every namespace kind, including cgroup v2 with enforced limits
[3.4].** Container engines and systemd need cgroups; accepting limits
without enforcing them would be a silent refusal.

**C11. Time offset through a runtime vDSO, only when the offset is not
zero [3.4].** The vDSO reads the clock without a syscall, so trapping alone
cannot shift time. *Rejected:* hiding the vDSO always - every clock read
would become a trap.

**C12. Network: the first namespace shares the app's network; nested
namespaces are emulated at socket level; a userspace TCP/IP stack only for
packet-level interfaces [3.5].** Sharing is fast and what most programs
need; socket-level emulation is far simpler than packets. *Rejected:*
Android `VpnService` for a full own stack - only one VPN per device
(conflicts with the user's VPN) and slows all traffic; refusing nested
namespaces - A2.

**C13. Open ports are reachable from other apps through localhost; Ayana
shows them [3.5].** Same as any Android app. *Rejected:* hiding them -
would require emulating the default namespace's sockets, slowing everything.

**C14. Raw ICMP through ICMP datagram sockets [3.5].** Raw sockets are
denied, datagram ICMP is allowed, and ping needs nothing more.

**C15. systemd runs unmodified as an optional pid 1 on the emulated
interfaces [5a].** A4 and A2. *Rejected:* a compatible `systemctl` first -
would be thrown away; leaving systemd out.

**C16. binfmt_misc as an exec rules table [11].** Lets x86 programs run
through qemu-user/box64/wine the Linux way. *Rejected:* refusing foreign
architectures.

--------------------------------------------------------------------------
## D. Death and robustness

**D1. The runtime gets control on every kind of death, and runs the
cleanup the kernel would run for emulated objects [3.6].** The "SIGKILL
gap" was found to be wider: every death by a default-action signal
(Ctrl-C, crash, closed terminal) also skipped cleanup. Default-action
signals get a runtime handler that cleans up and re-raises (verified:
parent sees "killed by signal"). Kills from inside become a reserved signal
on which the target cleans up and kills itself. `PR_SET_PDEATHSIG`,
`RLIMIT_CPU` and cgroup OOM are emulated so they take the same path.
*Rejected:* a ptrace supervisor catching exits - B1's cost; cleaning up from
outside for every kill - reading another engine's processes may be denied;
a keeper process alone - cannot read the dead process's memory.

**D2. Robust mutexes in accelerated programs are PI futexes; late lockers
are completed by trapping `FUTEX_LOCK_PI` [3.6].** For PI futexes the
kernel itself marks owner-died and hands the lock to waiters when the owner
is killed (verified on device); `FUTEX_LOCK_PI` identifies the word as a PI
mutex without doubt. *Rejected:* guessing dead owners from `FUTEX_WAIT`
values - a condition variable counter can equal a dead thread id, and
setting the owner-died bit there would corrupt it. Remaining case listed in
execution-model 10.

**D3. The shared state of a container is a file, mapped by every process,
with crash-safe updates [4.5].** It must survive the death of any process
and any engine, and be reachable from several Android processes.
*Rejected:* a memfd - dies with its holders and must be passed between
processes.

**D5. Shared state protocol: fixed cells, single-writer rows, active and
draft copies with a PI lock [4.5].** A writer can be killed at any
instruction. With one copy, a half-written table would need an undo log,
which is more complex and error-prone than two copies; without a lock,
only single words can be updated. The PI lock is handed over by the kernel
with owner-died when its holder is killed (verified), and the next writer
discards the draft. Internal locks use real thread ids so the kernel can
always interpret them. *Rejected:* an ordinary lock - a killed holder
blocks the container forever; pointers between structures - a torn pointer
corrupts everything reachable from it.

**D6. fork in a multithreaded program: the child treats the vanished
threads as dead [4.5].** The runtime lives inside the process, so another
thread may be inside the runtime when one thread forks; that thread does
not exist in the child. Per-thread data plus active/draft copies make this
the same case as D5: the child frees their slots, discards drafts and
resets internal locks. *Rejected:* making fork wait until no other thread
is inside the runtime - a thread can stay inside for a long blocking
syscall, so fork would stall or deadlock (the author rejected "wait a
microsecond" as fragile).

**D4. Nothing important in the cache directory [principle 10].** Android
cleared it during a test at 94% storage use, deleting a launcher link
mid-run. Cache quota is therefore useless to Ayana (the author agreed).

--------------------------------------------------------------------------
## E. Survival on Android

**E1. Death is not loss: failure domains, death cleanup, snapshots
[principle 12, 9].** Android can kill the app even with a foreground
service; no app can prevent that. The goal changed from "not being killed"
to "being killed loses little", the way databases survive crashes instead
of avoiding them. *Rejected:* accepting the kill as "the one limit".

**E2. UI process separate from engine processes [2.2].** Android kills a
dying app process together with its child processes; container processes
must not be children of the UI. No downside found.

**E3. Engine grouping is a user setting: one per session (default) or
shared (with a warning) [2.2].** The author asked for a choice. The default
was first "shared", on a guess of 10-20 MB per engine; the measurement gave
~3 MB private (~4 MB proportional), so separate engines cost almost nothing
and became the default. Engines are kept lean (no UI, no extra libraries).

**E4. Snapshots: the engine freezes its processes with ptrace for the
duration of the snapshot and reads them from outside [9].** The earlier
design stopped processes with a catchable runtime signal; a handler
running in the program makes sleeping calls return EINTR, which breaks
exactness (found in an outside review; the author: exactness must be
absolute). A ptrace stop runs no program code. It is not completely
invisible either: measured on a host, `epoll_wait` returns EINTR and
`select` overruns by the stop's length (Linux documents the same for stop
signals), while `nanosleep` and `poll` continue exactly. So blocking waits
are performed by the engine, which knows their deadlines and continues
them after its own stops, and after a restore. B1 does not apply: the
tracer is attached only for the milliseconds of a snapshot. *Rejected:* a
catchable signal; a ptrace stop alone, claimed to be invisible (the
measurement shows otherwise); trapping every read and write to cover
sockets with timeouts - the cost lands on the hottest calls (remaining
seam listed instead).

**E5. Snapshots by activity: after a wave of activity settles, at once
when the app goes to the background, on memory pressure, and by a safety
period during long uninterrupted work (user setting from seconds to hours
or off; default 5 minutes) [9].** The author's idea ("by actions, not by
time"). An idle container costs nothing; quiet moments are when most files
are closed, so most processes resume rather than restart; the background
trigger beats Android's killer, which memory polling often does not.
*Rejected:* a plain timer - wakes an idle container for nothing and fires
at arbitrary moments, often in the middle of file writes; a snapshot on
every action - hundreds per second during a build.

**E6. Changed pages found by hashing pages during the stop [9].**
*Rejected:* soft-dirty bits - absent on the device; userfaultfd
write-protect - not offered on the device; write-protecting pages
(mprotect + SIGSEGV) - visible in `maps`, breaks programs that use SIGSEGV
themselves (JVMs, JITs), ~8 us per first write.

**E7. The disk is never rolled back; a process resumes only if none of
the files it wrote changed, with one exact exception for append-only files
[9].** On Linux a process never forgets its own writes; a restored process
whose files moved on would (a database is the dangerous case). Opens are
trapped, so the set of files each process writes is known exactly. Changes
made by other processes are allowed (on Linux the world can change at any
time). Append-mode files written only by processes that all resume are
truncated back to their snapshot size: that undoes exactly what will be
redone, so loggers and shell history do not force restarts. Everything else
restarts as after a crash. *Rejected:* the first version (restart on any
change of an open file) - every daemon with a log file would restart; a
"time machine" rolling the container's disk back with the memory - files
already open keep writing past any redirection, so the snapshot would have
to copy them whole (no copy-on-write files for apps on Android), and the
user's saved work could vanish; classifying files by guesswork - not exact.

**E10. Automatic wake lock while the container works [9].** Android lets
the CPU sleep with the screen off even with a foreground service, which
pauses builds and servers. The activity detector of E5 holds the lock only
while there is work, so a forgotten lock cannot drain the battery overnight.
*Rejected:* a manual lock button only (the Termux way) - easy to forget in
either direction.

**E11. No "sacrificial" raising of process kill priorities.** Android's
low-memory killer chooses among processes the system registered, and the
system rewrites their scores itself; an engine's children are not
candidates. *Rejected:* raising `oom_score_adj` of the UI or idle sessions
to protect the active one (proposed in an outside review) - it would not
reach the killer's choice.

**E8. Memory pressure from `ActivityManager.MemoryInfo` polling and
`/proc/meminfo` [6].** `/proc/pressure/memory` is denied; on recent Android
the "running low" trim callbacks are not delivered to apps.

**E9. Onboarding guides to the battery exemption and "Disable child
process restrictions" [6].** Prevention still matters; the phantom process
limit applies on some Android versions (40 of 40 children survived on the
reference device).

--------------------------------------------------------------------------
## F. Observation

**F1. Ayana is invisible to observers inside the container [principle 11,
8].** The author did not accept strace and gdb showing Ayana's internals.
Every observation surface is listed and answered virtually.

**F2. Debuggers get a filtered view through virtual ptrace [4.7].** Real
ptrace runs underneath; the stop stream is rewritten (verified what a
tracer sees of a trap on device). Costs only while debugging. *Rejected:*
leaving the seam (an earlier claim that a fix needs "emulating debugging
itself" was wrong); a permanent tracer - B1's cost.

**F3. Signal dispositions are virtual [4.4].** The runtime owns SIGSYS and
installs handlers for default-death signals; programs (seccomp users,
systemd) still need their own SIGSYS and must see `SIG_DFL` where they set
it.

**F4. Timing is not virtualized [execution-model 10].** No correct
emulation exists; it is the one way a program can tell.

**F5. Signal frames are built as the kernel would build them; every
handler goes through a runtime trampoline [4.4].** A signal can arrive
while a thread is inside the runtime (during a blocking syscall the engine
performs). The handler must then see the program's registers and its own
syscall address, run on the program's stack, and the syscall must restart
or fail by the kernel's rules. glibc's thread cancellation depends on that
address. Found while checking an outside review's proposal; it applies to
the current design as well. *Rejected:* installing program handlers
directly - they would see runtime frames and run on the runtime stack.

--------------------------------------------------------------------------
## G. Android side and product

**G1. Bridge in Kotlin, only for what needs Android APIs [6].** The
existing shell is Kotlin and Compose. The test app is Java only because it
is a throwaway harness compiled against stubs. *Rejected:* putting logic in
the bridge that the runtime can do natively.

**G2. Runtime shell in C; engine written in C first, behind a C ABI so it
can be rewritten in Reca later [2.1, 5].** Decided by the author: C first.
The engine runs in the most hostile environment (signal handlers, no heap,
raw registers, shared memory under SIGKILL); debugging it together with a
young compiler would make every failure ambiguous. The conformance tests
against real Linux then make the rewrite in Reca safe. The shell must be
tiny and run before anything else, so it stays C in any case.

**G3. Images downloaded from an OCI registry on first start; Debian stable
by default [7].** Debian was suggested in an outside review and agreed; the
APK stays small and any image works. The test app bundles a rootfs only for
testing.

**G4. Android 12+ with kernel 5.10+ [7].** `openat2`, seccomp tags and
`clone3` semantics are required. *Rejected:* fallback code for old kernels
- a second implementation of the core.

**G5. Platform census on first start and when the build fingerprint
changes [7].** The blocked-syscall list, address layout and GPU path differ
per device.

**G6. DNS from the active network via the bridge [6].** A hardcoded
8.8.8.8 failed on the test network.

**G7. Storage: one number for the user; an apt hook checks space before
installs [6].** The author asked how to detect lack of space; apt already
knows the size it needs. *Rejected:* several confusing numbers; relying on
cache quota (D4).

**G8. Shared storage through the optional "all files access" permission
as one mount row [6].** The author found per-folder access ("each program
its own") inconvenient. *Rejected:* storage access framework per folder as
the default (it stays available as the `bridge` backend).

**G9. Display: Wayland compositor with Xwayland; GPU through Vulkan
forwarding to Android's driver everywhere and native Mesa where the kernel
node is reachable (Adreno `/dev/kgsl-3d0` opens); audio through a helper
to AAudio [6].** Forwarding works on every device; native is faster where
possible; DRI nodes are denied.

**G10. App updates: the periodic snapshot survives the update; restore
afterwards [7, 9].** Android stops all app processes on update and gives
the app no notice beforehand (store auto-updates included). *Rejected:*
"snapshot just before the update" and "warn before updating" - impossible
without notice (an earlier version of the design claimed both).

**G12. Snapshot format is versioned; the runtime range is never saved as
memory; the engine ABI only grows [5, 9].** A snapshot taken before an app
update is restored by a newer runtime, and an accelerator inside the saved
program may be older than the engine. *Rejected:* saving whole process
memory including the runtime - the old runtime's file is gone after the
update and its state layout may differ.

**G13. Snapshot pause, size and space [9].** Hashing measured at ~6 ms per
100 MB on the device, so the stop is short. Zero pages skipped, pages
compressed, free space checked first: the reference device had ~1.2 GB
free. Changed pages are copied to a buffer during the stop and written
after resuming, so the stop lasts only milliseconds; under memory pressure
there is no memory for the buffer, so only then is writing done during the
stop. A stop of milliseconds does not reduce exactness: Linux never
promises a program when it runs, and the scheduler takes the CPU away for
such times constantly; deadlines are kept because the engine performs the
waits (E4). *Rejected:* always writing during the stop (first version) -
longer pauses for no reason when memory is available.

**G14. Foreground service type `specialUse`; notification permission asked
at onboarding [7].** A terminal running user programs fits no specific
type; `dataSync` has a daily time limit. Restores start at once only where
Android allows starting a foreground service; otherwise when the user next
opens Ayana.

**G11. LGPL: the patched glibc source is published [7].**

--------------------------------------------------------------------------
## H. Open

- Store-policy acceptance of `specialUse` for distribution through Google
  Play is unknown until submission; other stores have no such review.

--------------------------------------------------------------------------
## I. Proposed, waiting for measurements and the author's decision

These change foundation decisions, so they are recorded here and not in
the model until the data and the author's answer are in.

**P1. Accelerator by patching syscall instructions in memory, instead of a
rebuilt libc.** On arm64 every instruction is 4 bytes and a syscall is one
fixed instruction (`svc #0`). When the runtime maps executable code from a
file (the program, ld.so, every library, static binaries, Go binaries), it
replaces each `svc #0` with a branch to a small per-site stub that calls
the engine on the runtime stack and branches back. Patched code is cached
as a file per library version and shared by all processes. Gains: no build
infrastructure, no delay after a distribution updates its libc, works
offline and for every distribution and every static binary, no LGPL
obligations; every syscall in file-backed code reaches the engine for ~tens
of nanoseconds instead of a 0.7 us trap, which also closes E4's remaining
seam. Open points:
- survey of the Debian 13 image (CI, `tools/svc-scan.py`): of 655 aarch64
  ELF files only 4 contain `svc #0` in code sections (libc 411 sites, ld.so
  52, the static `ldconfig` 122, `sqv` 1), so patching is essentially libc
  and ld.so. Six `svc`-like words exist in executable segments outside code
  sections (read-only data sharing the segment, in libstdc++, libapt-pkg,
  sqv): sites must be taken from code sections (section headers are present
  in every file), never from whole segments, or data would be corrupted.
  Sites without a visible syscall-number load just before them were checked
  on a host's libc: real code, the number is set further back;
- stubs must lie within branch range (128 MB) of their sites: placed next
  to each library mapping, which the runtime maps itself;
- the branch must not clobber registers (a plain branch, not a call);
- the original bytes are what debuggers and `/proc/<pid>/mem` readers are
  shown; a program reading its own code with ordinary loads would see the
  patch (a remaining seam, rare: self-checking code);
- only sites whose syscall the engine needs are patched; a site with a
  fixed syscall number that the engine never needs (most `read`/`write`
  wrappers) stays untouched and costs nothing; sites with a number known
  only at run time (the generic `syscall()` function) get a stub;
- consequence: the libc's own mutex code is no longer changed, so D2 (PI
  futexes for robust mutexes) no longer holds; P2 covers that case for all
  programs.
- *Considered and rejected:* combining P1 with a rebuilt glibc to keep D2.
  Speed comes from avoiding the 0.7 us trap, which both achieve; a rebuilt
  glibc calling the engine directly saves at most a few nanoseconds over a
  stub. glibc otherwise talks to the kernel only through syscalls (and the
  vDSO, handled separately), so a rebuilt glibc removes no other class of
  errors. Which libc an image has does not change the speed. D2's benefit
  is covered more widely by P2 (every program, every libc, static binaries
  too). The rebuild would bring back everything P1 removes: a build per
  distribution and version, the window after each libc update, a libc on
  disk that differs from the package (`dpkg --verify` reports it, against
  A1), no help for static binaries, LGPL obligations. Nothing about it would
  be per phone: phone differences are handled by the engine's tables.
The author raised the inconsistency of the rebuilt-libc approach ("why can
one part update while the other does not, if they must go together"); P1
removes it.

**P2. The engine traces the processes that need death cleanup, and only
them.** Death cleanup matters only for state shared between processes:
robust mutexes live in shared writable memory, and SysV semaphores with
undo, shared memory attachments and message queue notifications are all
emulated by Ayana. A process acquires such state only through calls the
engine sees (with P1 cheaply): mapping writable memory shared with other
processes, `semop` with undo, `shmat`, `mq_notify`. At that moment the
engine attaches to it as a ptrace tracer (children inherit tracing). For a
traced process every death, including SIGKILL from outside, gives the
engine an exit stop with memory still readable (verified on the device), so
its cleanup is exactly the kernel's. A process without such state needs no
cleanup, so it is never traced and pays nothing. This replaces all four
mechanisms of 3.6 (default-death handlers, reserved kill signal,
parent-death emulation, remaining robust-mutex seam) and does not depend on
D2.
Measured on the device: under a tracer a caught signal costs ~49 us instead
of ~9 us and a fork+exit+wait ~1.67 ms instead of ~1.50 ms; these costs
apply only to traced processes and only per signal and per process start,
never per ordinary syscall or computation. *Rejected:* tracing every
process (first version of this proposal) - every process start would pay
~11% for a cleanup most processes never need.
