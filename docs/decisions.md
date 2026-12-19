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
*Rejected:* proot / a ptrace supervisor of every process - every traced
signal costs ~24 us instead of ~1.3 us (host; ~49 vs ~9 us on the device),
and in a trap-based design every trap is a signal (ptrace is still used,
selectively, see D1); user namespaces
- disabled for apps (EINVAL); LD_PRELOAD wrappers - miss static binaries,
Go and raw syscalls; rewriting program files on disk - violates A1 (code is
patched only in memory, B3).

**B2. Start programs by mapping them from a loader in the APK native
library directory [4.1].** Files in app data cannot be executed
(`execute_no_trans`), but unmodified files can be mapped executable; the
native library directory is the only executable location. *Rejected:*
running through `/system/bin/linker64` - it is the bionic linker, not
glibc's; copying binaries into the library directory - impossible at run
time.

**B3. One engine, two entry points: the translator (seccomp) and patched
syscall sites in memory (the accelerator) [principle 9, 4.8].** The author
judged a translator-only base too slow. Each site of a syscall the engine
handles is replaced by a branch to a stub, so the syscall reaches the
engine for tens of nanoseconds instead of a 0.7 us trap; sites of
descriptor syscalls get stubs that call through a switchable pointer
(B18); sites of all other syscalls are never touched (they are not
trapped at all, B12). The
translator stays the reference and covers what cannot be patched (32-bit
Thumb code, code generated at run time). Both call the same
engine, so there is one truth. Proposed in an outside review; the author
had asked why one part (a rebuilt libc) could update while the other (the
image's libc) had not, though they must go together - patching in memory
removes that question.
Facts it rests on: survey of the Debian 13 image (`tools/svc-scan.py` in
CI): of 655 aarch64 ELF files only 4 contain `svc #0` in code (libc 411
sites, ld.so 52, static `ldconfig` 122, `sqv` 1); six `svc`-like data words
sit in executable segments outside code sections (libstdc++, libapt-pkg,
sqv). Since a code section can also hold constants (hand-written
assembly), sites are never guessed from the file: a site is patched only
after it has executed, which the trap proves with its exact address
(learned patching). Every site of a trapped syscall is learned the first
time it runs (once per container) and included in the read-only cache
file that later processes map. In the running process the page is
replaced without disturbing threads that execute it: the patched copy is
prepared and made executable at another address (an anonymous page may
become executable after writing; a written file-backed page may not,
verified), then moved over the original in one `mremap` (verified on a
host with a second thread executing the page during 2000 swaps). Stubs
are part of the cache file, after the library's code, so the branch
distance is the same in every process; for executables fixed at a low
address they sit just below them. The stub moves the stack pointer down 32
bytes (arm64 has no red zone), saves the three registers it needs, calls
the engine and restores them; the trampoline (4.4) can undo it for a
signal arriving inside the stub, and a broken stack pointer falls back to
the trap path.
*Rejected:* a rebuilt glibc calling the engine (the earlier accelerator) -
needs a build per distribution and version, has a window after every libc
update, leaves a libc on disk that differs from its package (`dpkg
--verify`, against A1), does not help static binaries, brings LGPL
obligations; combining both to keep D2 - speed comes from avoiding the
trap, which patching achieves; a rebuilt glibc saves only nanoseconds more,
removes no other class of errors (glibc reaches the kernel only through
syscalls and the vDSO), and D2's benefit is covered more widely by D1;
which libc an image has does not change the speed, and nothing would be
per phone; patching every syscall site with pass-through stubs for the
syscalls the engine does not handle (the previous version) - they existed
only to cover socket timeouts around snapshots, needed register juggling
and a freeze counter on every read and write, and B12 covers that case
exactly; replacing a live page by mapping an empty page first and filling
it (the previous wording) - another thread executing that page would
crash in between; placing all patched libraries in one window next to the
runtime so stubs are unnecessary (proposed and then withdrawn in an
outside review) - fixed-address executables such as static Go programs
cannot move there, and a shared cache file would need a permanent slot per
library build in a window that can fill up; patching 32-bit Thumb
code - its 2-byte branch cannot reach a stub; finding sites by scanning
files (the first version of this decision, even restricted to code
sections) - a constant in code that equals `svc #0` would be corrupted, so
it is exact only by luck; patching the cache file in place while processes
map it - other cores would need synchronization the runtime cannot impose
on them.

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

**B12. The filter is generated from the syscall table and traps two
classes: engine syscalls and descriptor syscalls; everything else runs
untrapped [4.2].** Descriptor syscalls (every call that takes or produces
a descriptor) must be visible because a descriptor may be virtual (B18).
After their first trap their sites are patched and go through a pointer
that, without virtual descriptors, leads straight to the kernel: a few
nanoseconds. Not a hand-written list: the table that describes syscall
arguments (needed in any design) decides.
History: (1) a selective list with argument checks; (2) "trap everything,
patch everything" for 64-bit with the list left for 32-bit, which the
author rightly called a hole; (3) "trap everything" everywhere, with
pass-through stubs for read/write; (4) back to engine syscalls only, plus
a per-process extra filter (TSYNC) for sockets with timeouts. An outside
review then showed two faults in (4): read and write also need the engine
for writable generated files, files of external owners and nested-network
sockets, which (4) never saw at all; and a seccomp filter can never be
removed and is inherited by every descendant, so one timed HTTP request in
python, or systemd (pid 1) writing a cgroup file, would have put every
later program under the extra filter, and their learned sites would have
leaked into the shared code cache.
*Rejected:* trapping only engine syscalls - misses virtual descriptors;
TSYNC extra filters - irremovable and inherited; giving virtual
descriptors numbers from a reserved range the filter can test - bash
moves them to 0, 1, 2 with `dup2` on the first redirection; restarting an
interrupted timed socket call - the kernel restarts the timeout from zero.

**B18. Virtual descriptors: kernel-held placeholders, a per-process table
and two switchable pointers in the patched stubs [4.9].** One concept
covers what were four separate problems (writable generated files, files
of external owners, nested-network sockets, sockets with timeouts; plus
`signalfd` with translated numbers). The pointers are switched when the
first virtual descriptor appears and back when the last goes, so the hot
path has no test (the kernel's "static key" technique); management calls
(close, dup, fcntl) go through the engine while the pointers are switched,
so the table never drifts from the kernel's. Proposed in an outside review
in stages (a count, then a pointer). *Rejected:* testing a counter in
every stub - a branch on every call for a rare condition; ptrace syscall
interception while virtual descriptors exist - tens of microseconds per
call; the kernel's syscall user dispatch (made for Wine) - per thread, not
per process, traps every syscall once switched on, and absent on the
device's kernel (verified: EINVAL). The stub with the indirect call costs
nothing measurable on the device (within noise of a direct syscall).

**B19. Placeholder kinds [4.9].** A descriptor with an owner process is
one end of a socket to the owner: the kernel counts its copies across
fork, dup, passing and death, and the owner reads end-of-file at the last
close (verified on the device), so release on last close is
exact without any tracking or tracing (an addition here; the review used
an empty `O_PATH` for these). Readiness is native, so `epoll` (edge
triggered, nested) is the kernel's own. A descriptor served by the runtime
alone is an `O_PATH`, on which a stray kernel read or write fails with
EBADF. *Rejected:* `/dev/null` as placeholder - a stray write would
silently succeed; `O_PATH` for pollable objects - the kernel refuses it in
`epoll`, and Ayana would have to reimplement `epoll`; tracking last close
in shared state - a SIGKILLed holder never decrements, so it would need
the keeper.

**B17. 32-bit ARM sites are patched where the instruction set allows it
[4.8].** The trap reports whether a `svc` ran in A32 or Thumb state. A32
sites are 4 bytes and are patched like arm64. Thumb sites of engine
syscalls keep trapping; their other syscalls are untrapped (B12). *Rejected:* patching Thumb
sites by widening the 2-byte `svc` into a 4-byte branch - it overwrites the
neighbouring instruction, and a branch elsewhere may target it, which a
trap cannot rule out.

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
save. The runtime passes the target as an opened descriptor, not a path:
no rename can swap the program between check and start, and `fexecve` and
`execveat` (a program in a memfd, or already deleted) work the same way
(suggested in an outside review).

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
without enforcing them would be a silent refusal. Limits on memory and CPU
are enforced by the keeper from outside: a busy loop or a program filling
memory it already has makes no syscalls, so the in-process runtime would
never get control (found in an outside review). CPU throttling uses the
same invisible freeze as snapshots. *Rejected:* enforcement by the runtime
inside the process; throttling with SIGSTOP/SIGCONT - visible (EINTR, job
control state).

**C19. The container's fixed mount points are permission tripwires; mounts
made at run time are handled by resolution in the namespaces that hold
them [4.6].** A path can reach a mount through a symlink (`/etc/mtab ->
/proc/self/mounts`), `..` or a relative path; checking only the first
component of absolute paths (the earlier rule) would let the kernel
resolve into the empty directory under the mount. For the fixed mount
points (empty, never unmounted) a mode-0000 directory stops every route
with EACCES (verified on the device); real modes elsewhere always give the
app full access, so EACCES means a tripwire. Mounts made at run time lie
over live directories that other namespaces and open descriptors still
use, so the disk is left alone: only processes of a namespace holding such
a mount resolve with `RESOLVE_NO_SYMLINKS` (a symlink anywhere fails with
ELOOP), falling back to a component walk that hands any subtree without
mounts back to the kernel with `RESOLVE_BENEATH`. rmdir, rename and unlink
of mount points answer EBUSY from the mount table. Proposed in an outside
review, which first suggested tripwires for every mount and then found
the flaw itself. *Rejected:* tripwires on run-time mounts - lock out other
namespaces and open descriptors; a prefix check of the path string - a
symlink elsewhere can point into the mount; resolving every path
component by component for everyone - slow, and needed only in the rare
namespaces with run-time mounts.

**C20. Four backend kinds: dir, passthrough, generated, external (FUSE
protocol) [3.1].** Eight kinds had duplicates: root filesystem and tmpfs
are the same thing (a directory resolved in-root), and image, FUSE and
storage-framework mounts are all "a filesystem served by another process".
Why a separate process: a filesystem whose structures many processes
change (an image's block maps and journal, an overlay's copy-up of a file
that two processes open for writing at once) needs one owner, which on
Linux is the kernel; a driver inside every program's process would give
each its own view, and two would corrupt the image or lose a write. This is
the Linux model, not a different one: on Linux, programs also do not write
to a filesystem themselves; each write is a syscall, a request carried
into the single kernel, which owns the filesystem. Ayana cannot add code
to the phone's kernel, so the owner is an ordinary process and a request
travels between processes (tens of microseconds instead of a fraction of
one); only the transport differs. The
first version of this entry gave "the engine has no heap" as the reason;
the author questioned that constraint, rightly (G15). Proposed in an
outside review; moving overlay too is an addition here. *Rejected:*
drivers inside the runtime - no single owner; filesystem metadata kept in
shared crash-safe cells for all processes - that would be writing a
journaling filesystem's concurrency inside every process; one-off
protocols per kind - FUSE already exists and programs inside the container
speak it.
Where the owner's files are real files (overlay layers, storage-framework
folders), it decides only names and hands the program a real descriptor,
so reading and mapping run natively (suggested in an outside review).

**C23. A file of an external owner is mapped through one memfd per open
file, shared by every process that maps it [4.9].** Executing and mapping
need kernel memory behind the file. The review proposed a memfd per
mapping process, written back at `msync`, unmap and exit, with a seam for
two processes mapping one file. One shared memfd held by the owner removes
the seam: mappings see each other's writes at once, as through Linux's page
cache, and write-back timing is the same as FUSE's. The remaining cost is
memory for very large mapped files (execution-model 10).

**C25. Generated files whose content changes are virtual descriptors,
produced anew on every read from the start [4.9].** `top`, `ps` and `free`
keep `/proc/stat`, `/proc/meminfo` and the like open and read them again
at offset 0; Linux regenerates the content each time. The earlier design
produced read-only generated files once at open into a real file, which
would freeze such monitors on their first sample. Found in this review
(not in the outside one). *Rejected:* a copy at open - stale; regenerating
into the real file on every `lseek` - lseek and pread are descriptor
syscalls anyway, so the virtual descriptor is the simpler, exact form.

**C26. Files that containers usually mount one by one (`/etc/resolv.conf`,
`/etc/hosts`, `/etc/hostname`, `/etc/localtime`) are real files written by
the bridge [4.6].** Their content changes only on events (network, time
zone), so they need no mount; that removed the only reason for a second
kind of tripwire (a symlink to a mode-0000 directory for single files).
Like Docker, a program's own edits last until the next such event.
*Rejected:* generated mounts for them - an extra mechanism for files that
change a few times a day.

**C24. inotify and fanotify on `generated` and `external` files are served
by their owners [4.9].** The kernel sees no change there, so watches would
never fire; systemd watches `cgroup.events` this way. Not covered by the
outside review; found while checking which kernel services a virtual file
bypasses (also: copy calls between a virtual and a real descriptor, and
`ioctl` on a virtual descriptor, both answered by the engine).

**C11. Time offset through a runtime vDSO, only when the offset is not
zero [3.4].** The vDSO reads the clock without a syscall, so trapping alone
cannot shift time. *Rejected:* hiding the vDSO always - every clock read
would become a trap.

**C12. Network: the first namespace shares the app's network; every nested
namespace is owned by one network helper with a userspace TCP/IP stack
[3.5].** Sharing is fast and what most programs need. The earlier design
had two network engines for nested namespaces (socket-level emulation in
the runtime, plus a helper for packet-level interfaces); routing, NAT,
bridges and connection tracking are state many processes change, so they
need one owner, as filesystems do (C20). Found in an outside review. The
review suggested that loopback-only namespaces could use plain local
sockets; they cannot, because their ports must not collide with the first
namespace's, so the helper serves them too. Nested sockets are virtual
descriptors whose placeholders are connected to the helper, so readiness
and blocking are the kernel's own. *Rejected:* Android `VpnService` for a
full own stack - only one VPN per device (conflicts with the user's VPN)
and slows all traffic; refusing nested namespaces - A2; socket emulation
inside each process - no single owner.

**C13. Open ports are reachable from other apps through localhost; Ayana
shows them [3.5].** Same as any Android app. *Rejected:* hiding them -
would require emulating the default namespace's sockets, slowing everything.

**C14. Raw ICMP through ICMP datagram sockets [3.5].** Raw sockets are
denied, datagram ICMP is allowed, and ping needs nothing more.

**C15. systemd runs unmodified as an optional pid 1 on the emulated
interfaces [5a].** A4 and A2. It also needs `/dev/kmsg`, `/dev/console`
and a device-event netlink socket, or it waits for devices that never
appear (found in an outside review). A pid 1 is made a real child
subreaper, so the kernel itself hands it the orphans of its namespace
(verified on the device); that requires the namespace in one
real process tree, hence one engine for such a container (E3). *Rejected:*
a compatible `systemctl` first - would be thrown away; leaving systemd
out; emulating reparenting across engines - possible, but more code for
nothing: on Linux the death of pid 1 ends the container anyway, so
separate engines would not protect its sessions.

**C21. The "dumpable" flag is virtual [3.2].** ssh-agent, gpg-agent,
sudo, dbus and browsers clear it at start; in the real kernel that stops
other processes of the app from tracing or reading them, which would
silently disable death cleanup, snapshots and debuggers for exactly those
programs. Found in an outside review; verified on the device: a
non-dumpable process cannot be seized, read or have a descriptor taken,
even by its own parent.
*Rejected:* passing it through - breaks D1, E4 and F2 for security-minded
programs.

**C22. Program memory is accessed only through two guarded copy functions;
a fault in them answers EFAULT [5].** Linux answers a bad pointer in a
syscall argument with EFAULT, and configure scripts and test suites rely
on it; the engine reading such a pointer directly would crash the program.
The kernel's own `copy_from_user`/`copy_to_user` technique: the runtime
keeps real SIGSEGV and SIGBUS handlers and turns a fault inside the copy
functions into EFAULT, before any lock is taken. Found in an outside
review. *Rejected:* checking every pointer with a syscall before use - a
cost on every call and still racy against another thread unmapping the
memory.

**C16. binfmt_misc as an exec rules table [11].** Lets x86 programs run
through qemu-user/box64/wine the Linux way. *Rejected:* refusing foreign
architectures.

--------------------------------------------------------------------------
## D. Death and robustness

**D1. Death cleanup through selective tracing: a process is traced by its
engine from the moment it acquires state shared with other processes, and
the engine cleans up at its exit stop [3.6].** Only cross-process state
survives a death: robust mutexes (meaningful only in shared memory), SysV
semaphores with undo, SysV shm attachments, message queue notifications.
A process acquires them only through calls the engine sees (shared
writable mappings, `semop` with undo, `shmat`, `mq_notify`); the engine
attaches then, and children of a traced process are traced from birth. Any
death of a traced process, SIGKILL from outside included, stops at exit
with memory readable (verified on the device), so the cleanup is exactly
the kernel's. Processes without such state are never traced, need no
cleanup, and pay nothing; for traced ones the cost is per signal (~40 us)
and per process start (~0.17 ms), never per syscall (device). The tracer
is a separate keeper process, the only real tracer (debuggers and
snapshots go through it): if Android kills an engine, its traced processes
die with it, and only a tracer outside that engine still receives their
exit stops and can clean up for processes in other engines that shared
state with them (separate engines per session are the default, E3). The
attach is eager, at the first shared writable mapping: a robust mutex in a
file outlives its holder, and Linux marks it at the holder's death even if
nobody else has the file open yet. Tracing ends at exec unless the
process holds semaphore undo values: exec releases every shared mapping,
attachment and queue registration (Linux walks the robust list at exec,
and so does the runtime). Without this, one shared mapping in a package
manager or an init would put every program it starts under tracing (found
in an outside review). Non-descendant tracing between the
app's processes was verified on the device. Tracing is attached without
`PTRACE_O_EXITKILL`, so the keeper's own death kills nothing; engines watch
it and one of them takes over at once. *Rejected:* tracing by each engine
- an engine's death would take the tracer with it; attaching only when a
second process maps the same object - misses the file case above; a keeper
for the keeper (asked by the author) - a process can have only one tracer,
so a standby cannot be attached in advance; the remaining window, the
milliseconds of a takeover coinciding with an outside kill, is listed in
execution-model 10.
History: the first design ran cleanup in the process itself on every kind
of death: default-action signals got a runtime handler that cleaned up and
re-raised (verified), kills from inside became a reserved signal,
`PR_SET_PDEATHSIG` and `RLIMIT_CPU` were emulated, and SIGKILL from outside
remained a seam for robust mutexes outside the rebuilt libc. Selective
tracing replaces all four mechanisms with one and closes the seam.
*Rejected:* the four mechanisms above - more code, still a seam; tracing
every process - ~11% on every process start for cleanup most processes
never need; a keeper process watching deaths - cannot read the dead
process's memory; guessing dead owners from `FUTEX_WAIT` values - a
condition variable counter can equal a dead thread id, and marking it
owner-died would corrupt it.

**D2. (Superseded by D1.)** Robust mutexes as PI futexes inside a rebuilt
libc, so the kernel hands locks over when the owner is killed (verified on
the device). No longer possible once the libc is not rebuilt (B3), and no
longer needed: D1 covers every program.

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
shared (with a warning) [2.2]; engines are a fixed pool of 32 declared
slots.** The author asked for a choice. The default was first "shared", on
a guess of 10-20 MB per engine; the measurement gave ~3 MB private (~4 MB
proportional), so separate engines cost almost nothing and became the
default. Engines are kept lean (no UI, no extra libraries). Android
processes of an app must be declared in its manifest, so the pool is fixed;
unused slots cost nothing, and a session beyond the pool shares the least
loaded engine. *Rejected:* a downloadable extension for more slots (asked
by the author) - another APK gets another uid, so it could not reach the
container's files or be traced by the keeper, and shared uids are no
longer allowed for new apps; a fixed pool declared in one APK costs only a
few lines of manifest.

**E4. Snapshots: the keeper freezes the processes with ptrace for the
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
tracer is attached only for the milliseconds of a snapshot (or is the
keeper already, D1). Reads and writes without a timeout continue
transparently after a stop (verified on a host); sockets with timeouts are
handled by the engine through a per-process extra filter (B12).
*Rejected:* a catchable signal; a ptrace stop alone, claimed to be
invisible (the measurement shows otherwise); repeating an interrupted
timed socket call - restarts the kernel's timeout from zero.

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

**E7. The disk is never rolled back; a process resumes only if it changed
nothing on disk after the snapshot and none of the files it held for
writing changed, with one exact exception for append-only files [9].** On
Linux a process never forgets what it did; a restored process whose own
changes are on disk would (a database is the dangerous case). Two records:
ctime and size of files open for writing or mapped shared and writable at
the snapshot, and one bit per process set by the first disk-changing path
operation after it (opens for writing, create, remove, rename, link,
modes, owners, times), all of which are engine syscalls. Changes made by
other processes are allowed (on Linux the world can change at any time).
Append-mode files open at the snapshot and written only by processes that
all resume are truncated back to their snapshot size. Everything else
restarts as after a crash; an unnecessary restart is allowed, an unsafe
resume never.
History: the first version restarted on any change of an open file (every
daemon with a log file would restart); the second listed every file opened
for writing after the snapshot, which an outside review showed missed
removals, renames and directories, and writes through shared mappings
whose descriptor was already closed (LMDB, SQLite), and needed growing
lists; the review proposed the single bit.
*Rejected:* a "time machine" rolling the container's disk back with the
memory - files already open keep writing past any redirection, so the
snapshot would have to copy them whole (no copy-on-write files for apps on
Android), and the user's saved work could vanish; classifying files by
guesswork - not exact; per-process lists of files - growing state, and
they still missed non-open changes.

**E12. Restore order, and what is restarted instead of resumed [9].**
Helpers first (network helper, owners of external mounts), then container
processes with their virtual descriptors re-opened through the owners.
Processes holding a connection to the display, audio or the GPU device are
restarted: GPU state lives in the phone's kernel, and the display and
audio servers restart with the app. Found in an outside review.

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

**F2. Debuggers get a filtered view through virtual ptrace [4.7].** The
keeper, the only real tracer (D1), runs ptrace underneath and rewrites the
stop stream (verified what a tracer sees of a trap on device). While a
debugger is attached the process runs its original unpatched code (patched
mappings are swapped for the file's pages at the same addresses), so the
debugger sees exactly the program's own instructions. Costs only while
debugging. *Rejected:* leaving the seam (an earlier claim that a fix needs
"emulating debugging itself" was wrong); a flag checked on every patched
call to fall back while debugged - a cost on every call for a rare case.

**F3. Signal dispositions are virtual [4.4].** The runtime owns SIGSYS and
wraps every program handler in a trampoline; programs (seccomp users,
systemd) still need their own SIGSYS and must see exactly the dispositions
they set.

**F4. Timing is not virtualized [execution-model 10].** No correct
emulation exists; it is the one way a program can tell.

**F6. The runtime is left completely before a program's signal handler
runs [4.4].** Handlers may jump out instead of returning (bash and python
on Ctrl-C, glibc thread cancellation). If the runtime kept state on its
stack across the handler, each such jump would leak it until the runtime
stack overflowed. Restart data lives in a per-thread slot that the next
entry overwrites. Found in an outside review.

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
The engine runs in the most hostile environment (signal handlers, raw
registers, faulting user pointers, shared memory under SIGKILL); debugging it together with a
young compiler would make every failure ambiguous. The conformance tests
against real Linux then make the rewrite in Reca safe. The shell must be
tiny and run before anything else, so it stays C in any case.

**G3. Images downloaded from an OCI registry on first start; Debian stable
by default [7].** Debian was suggested in an outside review and agreed; the
APK stays small and any image works. The test app bundles a rootfs only for
testing.

**G4. Android 12+ with kernel 5.10+ [7].** `openat2`, seccomp tags and
`clone3` semantics are required. What matters to the core is the kernel,
not the Android version: the reference device runs Android 17 on kernel
5.15, and phones keep the kernel they shipped with across Android updates.
The author asked whether to target only the newest Android and leave older
versions to the community; that would gain nothing in the core and leave
most phones (and potential contributors) unable to run Ayana at all; the
Android-version differences live in a few lines of the bridge.
*Rejected:* fallback code for old kernels - a second implementation of the
core; Android 17 only - no architectural gain.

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
the default (it stays available as an `external` mount served by the
bridge).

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

**G15. The engine has its own allocator; asynchronous signals are
deferred while it works [5, 4.4].** "No heap" was an early rule, taken
over without proof. Its real basis was the fear that the engine could be
interrupted and re-entered at any point. That fear is unfounded for traps
(a trap comes only from a program syscall; the runtime's own syscalls go
through the gate and never trap) and can be removed for asynchronous
signals by deferring them to the moment the runtime hands control back
(microseconds later, like any kernel work), with blocking syscalls as the
only interruption points, where the engine holds no lock. Then a normal
allocator is safe: per-thread arenas, plus a locked process-wide arena that
holds only caches, dropped by a forked child if a vanished thread held its
lock. The author challenged the constraint ("why does it work without a
heap?"). *Rejected:* keeping "no heap" - every variable-size structure
(directory merging, generated files, path buffers) would need a fixed
upper bound or a workaround; using the program's malloc - not safe in a
signal context and may be mid-operation.

**G12. Snapshot format is versioned; neither the runtime range nor patched
code is saved as memory [5, 9].** A snapshot taken before an app update is
restored by a newer runtime, which maps its own patched code at the same
addresses (patches change instructions in place). A thread caught inside
the runtime is saved at its syscall site: blocking engine operations as
"about to perform", anything else is let run to the boundary first, so no
half-done runtime operation is ever saved. The engine ABI is internal and
carries no compatibility promise (the rebuilt-libc design needed one).
*Rejected:* saving whole process memory including the runtime - the old
runtime's file is gone after the update and its state layout may differ.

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

**G11. (Superseded.)** Publishing patched glibc sources was needed only
for the rebuilt libc (B3, rejected); no library is rebuilt or distributed.

--------------------------------------------------------------------------
## H. Open

- Store-policy acceptance of `specialUse` for distribution through Google
  Play is unknown until submission; other stores have no such review.
- Whether snapshots (9) ship in the first release. The author is unsure:
  the feature is unique and very useful, and it is the most complex part.
  The design keeps it (its foundation costs on steps 1-9 are only engine-
  performed waits and the record of files opened for writing); the decision
  is taken once steps 1-8 run on the phone and real kill rates are known.
