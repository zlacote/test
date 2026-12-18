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
fixed addresses; either would destroy the runtime. The range lies between
the mmap area and the stack, where the kernel never places mappings on its
own (measured: 39-bit address space, a fixed map at 0x7f00000000 works).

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
are denied in app storage, dpkg needs them. *Rejected:* copying on link
(the prototype's emulation) - writes through one name would not appear
under the other.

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

**E4. Snapshots written by each process's own runtime after a
container-wide stop [9].** Consistent across processes, no ptrace (B1).

**E5. Snapshot period is any value from seconds to hours, or off; default
5 minutes; extra snapshots on memory pressure, before updates and when the
app goes to the background [9].** The author wants the user to choose; the
default balances lost work against flash wear, and the dangerous moments
are covered by the triggers anyway. The cost of the chosen period is shown.

**E6. Changed pages found by hashing pages during the stop [9].**
*Rejected:* soft-dirty bits - absent on the device; userfaultfd
write-protect - not offered on the device; write-protecting pages
(mprotect + SIGSEGV) - visible in `maps`, breaks programs that use SIGSEGV
themselves (JVMs, JITs), ~8 us per first write.

**E7. A process whose writable files changed after the snapshot is
restarted, not restored [9].** Restoring older memory against newer files
corrupts databases. Restart is the crash case programs already handle; the
user is told. *Rejected:* restoring everything; copying files on write
after each snapshot - expensive for large files.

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

--------------------------------------------------------------------------
## G. Android side and product

**G1. Bridge in Kotlin, only for what needs Android APIs [6].** The
existing shell is Kotlin and Compose. The test app is Java only because it
is a throwaway harness compiled against stubs. *Rejected:* putting logic in
the bridge that the runtime can do natively.

**G2. Runtime shell in C; engine behind a C ABI so it can be written in
Reca [2.1, 5].** The engine is the large logical part and the natural
first use of Reca's core; the shell must be tiny and run before anything
else, so it stays C.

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
free. Writing happens during the stop because memory pressure, the main
trigger, leaves no memory to copy into. *Rejected:* copying changed pages
to memory and writing after resuming - needs memory exactly when there is
none.

**G14. Foreground service type `specialUse`; notification permission asked
at onboarding [7].** A terminal running user programs fits no specific
type; `dataSync` has a daily time limit. Restores start at once only where
Android allows starting a foreground service; otherwise when the user next
opens Ayana.

**G11. LGPL: the patched glibc source is published [7].**

--------------------------------------------------------------------------
## H. Open

- Whether the engine is written in C now or directly in Reca: waiting for
  the author.
- Store-policy acceptance of `specialUse` for distribution through Google
  Play is unknown until submission; other stores have no such review.
