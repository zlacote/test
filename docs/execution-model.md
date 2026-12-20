# Ayana - Execution Model (v7)

Status: design complete, foundation verified on device, implementation not
started (the code in `launcher/` and `probe/` is a prototype and a test
harness, not the product). This document supersedes the v1 "Full Execution
Model". It is the single source of truth for how Ayana runs Linux programs.
The reasons behind every decision, and the alternatives that were
considered and rejected, are in `decisions.md`; read it before proposing a
change, so a rejected idea is not brought back without new facts.

The whole design is decided up front. Section 13 is the order of building,
not a list of postponed decisions: no part is a temporary stand-in that a
later part replaces, and every interface a later part needs exists from the
start.

Reference device for all measurements: Samsung SM-S911B (Galaxy S23),
Android 17 (SDK 37), kernel 5.15, page size 4 KB, app targetSdk 35
(SELinux domain `untrusted_app_34`).

--------------------------------------------------------------------------
## 0. What Ayana is

Ayana is a container runtime for Android that works without kernel
container support. Android disables user namespaces for apps
(`unshare(CLONE_NEWUSER)` -> EINVAL), so the isolation a Linux kernel
normally gives with one call is built in user space instead.

One sentence: **Ayana holds the virtual truth about the program's world;
the kernel holds the real storage.** Everything else is the work of keeping
the two consistent.

--------------------------------------------------------------------------
## 1. Principles

1. **Native execution.** Programs run their own unmodified code on the CPU.
   Interception happens inside the process: a syscall the engine needs
   reaches it through a patched syscall site (tens of nanoseconds) or, in
   code that cannot be patched, through one trap (~0.7 us). No supervisor
   sits on the hot path; the keeper traces only processes that need it
   (3.6), paying per signal and per process start, never per syscall.
2. **No refusal category.** Inside the container everything is made to work;
   the only question is the cost of the emulation. The real limits are
   outside the container: the phone itself, Android's process lifecycle, and
   hardware that Android exposes through no API. Each remaining seam is
   listed in 10 with its exact extent.
3. **Compatibility, not security.** The security boundary is the Android app
   sandbox, enforced by Android. Ayana never grants more than the app has.
   Separation between containers protects against accidents, not against a
   hostile program. The engine therefore never fights programs.
4. **Truth lives where it is exact and cheap.** Where the kernel holds the
   exact answer (locations, directory descriptors, process numbers while
   they are equal to the real ones), Ayana keeps no record. Values the
   kernel cannot hold (virtual identities, file metadata, program names,
   `/proc/self/exe`, numbers that differ from the real ones) are kept by
   Ayana and answered from its record. Records need bookkeeping on hot
   syscalls, which is both slower and a source of bugs.
5. **Both directions.** Every virtualized value is translated wherever it
   crosses the program/kernel boundary, inbound and outbound. A value kind
   is not "supported" until every crossing point is listed.
6. **Borrowed model.** The model is Linux's own: namespaces (mount, user,
   pid, ipc, uts, net, cgroup, time) plus emulation of what the Android
   kernel lacks. Ayana does not invent categories.
7. **Specifics are data.** Which syscall carries a path or a process number
   in which argument, which syscalls the platform blocks, what a
   distribution needs, which GPU path a device has: tables and profiles,
   not code branches. Adding a case is adding a row.
8. **Use the kernel's own mechanisms.** What the kernel will not store in the
   needed form, Ayana stores with kernel facilities (xattrs, symlink
   indirection, in-root resolution, PI futexes), not in side databases.
9. **One engine, two entry points.** The seccomp translator is the reference
   implementation and catches everything. Patched syscall sites (the
   accelerator, 4.8) call the same engine without a trap and must give
   byte-identical results. Files on disk are never modified; only their
   mapped code in memory is.
10. **Nothing important in the cache directory.** Android may clear it under
    storage pressure (observed on device).
11. **Invisible to observers.** Everything a program can observe about
    itself or another process (proc files, ptrace, signal state, memory
    maps, descriptor lists, limits) shows the virtual world. The list of
    observation surfaces (8) is kept complete like the list of crossing
    points.
12. **Death is not loss.** Android can kill the app; the design does not
    pretend otherwise. Processes are split into failure domains where the
    boundary is natural and cheap, every death runs the cleanup the kernel
    would run, and running programs can be saved and restored (9).

--------------------------------------------------------------------------
## 2. Architecture

```
  IMAGE + PROFILE        data: OCI image (Debian by default) + distro profile
        |
  RUNTIME                one native binary, resident in every container
  (C; engine may be      process: loader, interception, engine, continuity,
   Reca behind 5)        restore
        |
  ACCELERATOR            part of the runtime: patches syscall
                         instructions of mapped program code in memory
                         to call the engine (4.8); no libc is rebuilt
        |
  BRIDGE                 Kotlin, part of the Android app: only what needs
                         Android APIs (DNS, network changes, storage,
                         memory pressure, foreground service, settings,
                         file access, display, audio, clipboard, intents)
        |
  HELPERS                separate native processes started on demand, one
                         per job: image manager, owners of image mounts,
                         userspace network stack, display and audio
                         servers, GPU forwarding
```

The Android app never knows the container's file layout. The resident
runtime stays small and freestanding: anything that needs TLS, large
libraries or Android APIs is a helper or the bridge, not the runtime.

### 2.1 Components and languages
| Component | Language | Why |
|---|---|---|
| Engine (5): all emulation logic, namespaces, tables, death cleanup, snapshot format | C now; Reca when its core is ready | the large, logic-heavy part; behind a fixed C ABI, so it can be rewritten without touching anything else |
| Runtime shell: ELF loader, gate, SIGSYS entry and stack switch, filter installation | C and a few lines of assembly | runs before anything else exists, must be tiny and freestanding; stays C whatever the engine is written in |
| Accelerator (site patcher and stubs) | C and assembly, part of the runtime | works on any program's machine code in memory; no separate build |
| Bridge | Kotlin | part of the existing Kotlin/Compose shell; needs Android APIs |
| Helpers (image manager, network stack, display, audio, GPU forwarding) | native, any language without a heavy runtime | separate processes, not resident in programs |

### 2.2 Android processes (failure domains)
- **UI process**: the shell interface. Holds no container process; Android
  may kill it freely.
- **Engine processes**: each runs a foreground service and is the parent
  and child subreaper of the container processes it starts. Android
  processes of an app must be declared in its manifest in advance, so the
  engines are a fixed pool of declared slots (32; an unused slot costs
  nothing); a session beyond the pool shares the least loaded engine.
  Device probe K runs eight at once. Engine processes
  are kept lean (no UI, no libraries beyond the service), so their real
  cost is the private memory of an idle Android process: ~3 MB private,
  ~4 MB proportional (measured; the rest is shared with every app). The
  grouping is a user setting:
  - *shared*: one engine for all sessions; cheapest; the user is told that
    Android killing it ends every session at once;
  - *separate*: one engine per terminal session; a session killed by
    Android does not take the others with it; the setting shows the measured
    cost per session.
  The default is *separate*: at ~4 MB per session the protection costs
  almost nothing. An engine lives as long as any process it started
  lives, not as long as its terminal tab: closing a tab ends nothing that
  Linux would keep running (a job started with `&`, `nohup`, `tmux`, an
  agent); its foreground service ends when its last process is gone. A container that runs its own init (systemd) lives in
  one engine with all its sessions: its pid 1 must be a real ancestor of
  every process in it so that the kernel hands it orphans (3.3), and on
  Linux its death ends the whole container anyway. Different containers
  still run in different engines.
- **Keeper process**: one per app, lean like an engine, with a foreground
  service. It is to the containers what a kernel is to processes for
  everything they share: the one writer of shared state, the one tracer,
  the server of generated files, and the owner of shared objects. What a
  process does alone (its own syscalls, its memory, its descriptors)
  never goes through it. Two of its roles are of the kind that must have
  exactly one holder:
  - the only real ptrace tracer of container processes: death cleanup
    (3.6), snapshot freezes (9), cgroup freezes (3.4), debuggers (4.7);
  - the only writer of the shared state (4.5): processes read it directly
    and send every change to the keeper as a request.
  It is a separate failure domain on purpose: when Android kills an
  engine, the keeper still receives the exit stops of that engine's traced
  processes and cleans up for the processes in other engines that shared
  state with them. Tracing is attached without `PTRACE_O_EXITKILL`, so if
  the keeper itself is killed its tracees just lose their tracer and run
  on.
- **The keeper's work is split over threads by what must not wait for
  what.** ptrace belongs to a thread, not a process: only the thread that
  attached may stop, read, resume and wait for a tracee, so one tracer
  thread does all tracing (freezes, cleanup, debuggers, cgroup freezes).
  One writer thread applies all state changes in order, so a fork's
  registration never waits behind slower work. Worker threads serve
  generated files, DNS answers (Android's resolver can take tens of
  milliseconds) and snapshot writing. An engine that takes the role over
  (below) starts the same threads.
- **Who is keeper is decided by a lock, not by watching.** The keeper role
  belongs to whoever holds an exclusive `flock` on a lock file; the kernel
  releases it the moment its holder dies, SIGKILL included (device probe
  M). Every engine waits for the lock in the background; when the keeper
  dies, exactly one engine gets it and takes over all of the keeper's
  work at once. The role is not handed back: the engine keeps it until it
  ends (when its last process is gone) and releases the lock by ending; a
  new keeper process, started when Android allows it (an app may not
  always start a foreground service from the background), simply waits
  for the lock like every engine. No hand-over protocol exists, and two
  keepers can never act at the same time, whatever the timing. The new
  holder rebuilds what lived only in the old holder's memory from the
  shared state: it reopens pidfds (3.6), binds the DNS proxy's real port
  anew and updates the port table (3.5), and attaches as tracer. A keeper of the keeper would not help: a process can have only
  one tracer, so a standby cannot be attached in advance (the remaining
  window is in 10). The keeper is the least likely victim: tiny, with a
  foreground service. Tracing processes that are not its descendants is
  allowed between processes of the same app (verified on the device: a
  child of the engine process was seized, stopped and detached by an
  unrelated process).
- **Helpers** (2) are separate processes, one per job, started by the
  keeper when needed: the network helper for nested namespaces (3.5), one
  owner per image mount or overlay (3.1), the display, audio and GPU
  servers. Each is its own failure domain: a crashed image owner does not
  take the network with it. Ready-made FUSE servers (`fuse2fs`,
  `squashfuse`, `fuse-overlayfs`) are owners like any other.
- The UI process is frozen by Android when it is in the background (cached
  app freezer); engines and the keeper are not, because they run foreground
  services. All of Ayana's foreground services share one notification.
- Container state is never owned by an engine process: it lives in a shared
  state file (4.5) written by the keeper, so any engine can serve any
  container and a dead engine loses only its own processes.
- Terminal scrollback and session metadata are kept by the bridge on disk,
  so a restored session shows its history.

### 2.3 On disk
```
files/
  containers/<name>/rootfs/        image content, symlinks exactly as shipped
  containers/<name>/rootfs/.ayana/ hidden: hard link store
  containers/<name>/state          shared state file (written by the keeper,
                                   mapped read-only by every process)
  containers/<name>/snapshots/     last complete snapshot + one in progress
  code/                            patched code cache, one read-only file per
                                   library build (outside every rootfs),
                                   written only by the keeper
  keeper.lock                      whoever holds it is the keeper (2.2)
  images/                          downloaded layers (deleted after extraction)
```
Nothing lives in the cache directory. The native library directory path
changes on every app update and contains '=' characters: it is never stored
on disk and never passed through tools that parse NAME=VALUE (env).

--------------------------------------------------------------------------
## 3. The model (what a program sees)

Every namespace kind is a virtual object; each process points to one object
of each kind. A container is simply the first set. `unshare`, `clone` flags
and `setns` inside the container create and join further objects exactly as
on Linux, so nested sandboxes (bubblewrap, flatpak, rootless podman,
systemd service sandboxing, browser sandboxes) use the same machinery as
the container itself.

### 3.1 Mount namespace
One table of `virtual prefix -> backend` per mount namespace. Four kinds
of backend:
- `dir`: a directory in app storage, resolved inside it by the kernel,
  with virtual metadata in xattrs (3.2). The image's root filesystem is
  one; so are tmpfs mounts, `/dev/shm` and POSIX message queues (the
  kernel objects they stand for are emulated over their files). Absolute
  symlinks stay exactly as the image has them. Only the namespace's root
  is resolved with `RESOLVE_IN_ROOT`, which reads an absolute symlink from
  that directory; any other `dir` mount is resolved with
  `RESOLVE_BENEATH`, because an absolute symlink in `/tmp`
  (`/tmp/sh -> /usr/bin/sh`) means the container's `/usr`, not
  `/tmp/usr`: the kernel answers EXDEV for it and for `..` above the
  mount, and the engine continues from the virtual path (4.6, case 3).
- `passthrough`: a real Android path (`/proc` parts that are allowed, `/dev`
  nodes, `/storage`, `/system`, `/apex`, `/vendor`), with per-row behaviour
  flags (below for shared storage).
- `generated`: content produced by the runtime (`/proc` views, `/sys` views,
  cgroup files, the few device nodes the container needs such as
  `/dev/kmsg` and `/dev/console`). Its content is computed from the
  container's state, whose one writer is the keeper (2.2); so the keeper
  serves these files: it produces what a read returns, reports changes
  to programs that wait on a file, and emits inotify events (4.9). Files
  that change only on events are kept by the keeper as real files and
  opened directly (4.9).
- `external`: a filesystem served by another process over the FUSE
  protocol. Ayana emulates `/dev/fuse`, so a FUSE server inside the
  container works as on Linux; the same protocol serves image mounts
  (ext4, squashfs, loop devices) and overlays through FUSE servers run as
  separate processes, and folders reached through Android's storage access
  framework, served by the bridge. Where the owner's files are real files
  (an overlay's layers, a folder reached through the storage access
  framework), the owner decides only names (open, create, rename, copy-up)
  and hands the program a real kernel descriptor of the file
  (`SCM_RIGHTS`); reading, writing and mapping then run at native speed.
  Files that exist only inside the owner (an ext4 or squashfs image) are
  virtual descriptors (4.9). Requests to an owner (read, write, getattr)
  travel over a private connection of the requesting thread, never over a
  descriptor that other threads or forked processes share, so replies
  cannot be taken by the wrong caller. The reason for an owner is
  ownership, not memory: a
  filesystem whose structures many processes change (an image's block
  maps and journal, an overlay's copy-up decisions) needs exactly one
  owner, as the kernel is on Linux. A driver inside every program's
  process would give each process its own private view of the same image,
  and two of them would corrupt it.

Shared storage (`/sdcard`) is a FUSE filesystem on Android: no xattrs, no
symlinks, no real permissions, case-insensitive names. Its `passthrough`
row therefore behaves exactly like Linux mounting such a filesystem (vfat
with the `quiet` option): chmod and chown succeed without effect, stat shows
the default user as owner with fixed modes, symlink creation fails with
EPERM, names that differ only in case are the same file. No `user.ayana.*`
is written there.

`mount`, `umount2` and the new mount API add and remove rows; mount
propagation flags are honoured between namespaces. Rows can change at run
time and are shared through the shared state file.

### 3.2 User namespace (identity)
- Map `app uid <-> 0` (same meaning as Linux `uid_map` "0 <app uid> 1").
  Nested user namespaces get their own maps.
- Per-process credentials (real, effective, saved, fs; groups;
  capabilities: permitted, effective, inheritable, bounding, ambient),
  inherited across fork and exec, changed by the setuid family, setgroups,
  capset and prctl.
- The "dumpable" flag is virtual. ssh-agent, gpg-agent, sudo, dbus and
  browsers declare themselves non-dumpable at start; passed to the real
  kernel, that would stop the keeper from tracing, freezing and reading
  them (device probe L), breaking death cleanup, snapshots and debuggers.
  The runtime records the flag, returns it to `PR_GET_DUMPABLE`, shows it in
  `/proc`, and applies it in virtual ptrace exactly as Linux applies it to
  the container's users (root may still attach).
- exec honours virtual setuid/setgid bits and file capabilities (sudo, su,
  passwd, ping work as on Linux), and then sets `AT_SECURE` in the
  auxiliary vector the runtime builds, as the kernel does, so glibc
  ignores `LD_PRELOAD` and similar variables for the privileged program.
- **The no-new-privileges flag is virtual.** The runtime must set the real
  flag before it installs its own seccomp filter (an app has no
  `CAP_SYS_ADMIN`; device probe S), so the real flag is always 1, while
  Linux programs start with 0 and sudo, su and polkit check it (sudo
  refuses to run with it set). `PR_SET_NO_NEW_PRIVS`,
  `PR_GET_NO_NEW_PRIVS` and `NoNewPrivs` in `/proc/<pid>/status` use the
  virtual flag, which is inherited across fork and exec, and a set flag
  disables virtual setuid, setgid and file capabilities at exec, as on
  Linux.
- Permission checks are emulated for non-root virtual users, because the
  real kernel sees one owner (the app) for every file and would allow
  everything. Checked: the object and its parent directory for every
  operation (open modes, create, unlink, rename, chmod, chown, exec, access);
  search permission along the path only for directories whose mode is
  restrictive, which are kept in a small container-wide table of resolved
  paths (no walk of every component). The table lives in the shared state:
  a rename of a directory that is, or contains, a listed one updates the
  listed paths in the same request. Root bypasses checks, as on Linux, and pays nothing.
  This protects against accidents (principle 3), not against hostile code.
- Files reached through `passthrough` rows (shared storage) appear owned by
  the default user, so the user's own photos and downloads are editable
  without sudo.
- **Device nodes made with `mknod`** (debootstrap and podman make `/dev`
  inside their trees) are files on disk whose device numbers are virtual.
  Opening one opens what Linux would: the device numbers are looked up in
  a table, the common devices (`/dev/null`, `zero`, `full`, `random`,
  `urandom`, `tty`, `ptmx`) open the phone's real nodes, Ayana's emulated
  ones (`/dev/kmsg`, `/dev/console`, `/dev/fuse`) open those, and any other
  number fails with ENXIO, as a device without a driver does. Device
  nodes and hard-link names (11) are the files whose real type differs
  from their virtual one; the keeper keeps their inode numbers in a table
  in the shared state, so `getdents64` corrects their type with one
  lookup per entry instead of reading every file's xattrs.
- Per-file virtual metadata (owner, group, mode bits including setuid,
  device numbers, file capabilities, other `security.*`/`trusted.*`
  attributes) in xattr `user.ayana.*` on the file itself. Image extraction
  writes it from the tar headers. Absent xattr means "owned by root, real
  mode". Reads are cached by the runtime keyed by (dev, inode, ctime),
  because one getxattr costs more than a stat (2.5 us vs 2.0 us on device).
- **The real mode on disk always gives the app full access**: at least
  0600 for files and 0700 for directories. A program's mode that lacks
  these bits (`/etc/sudoers` 0440, a 0555 directory, a 0000 file) is
  written to disk with them added, and the program's own mode goes to the
  xattr; any other mode is written to disk as it is and needs no xattr.
  So root inside the container is never refused by the real kernel where
  Linux would let it through (appending to a 0440 file, creating a file in
  a 0555 directory), and a real mode-0000 directory can only be a mount
  tripwire (4.6). Image extraction and chmod follow the same rule.
- Symlinks, FIFOs and socket files cannot carry `user.*` xattrs (verified
  for symlinks, FIFOs and socket files on the device). They
  stay real kernel objects (path resolution depends on that). The few that
  are not owned by root (in /home, /tmp, /run) get their metadata in a
  table in `/.ayana` keyed by inode number, which survives renames; each
  entry also records the object's ctime, so an inode number reused after a
  deletion is never matched. The table is written only by the keeper (on
  request, like the shared state), which removes the entry on unlink; the
  start-of-container check (11, hard links) drops stale ones.
- The runtime's caches are only caches: they are dropped or revalidated
  after fork and never trusted across processes.

### 3.3 PID namespace
- **Virtual numbers equal the real ones by default.** Translation is the
  identity, costs nothing, and the kernel stays exact for everything that
  stores numbers itself (futex owner words, `CLONE_*_SETTID`, wait).
- A number differs from the real one only where reality forces it: the
  first process of a pid namespace sees itself as 1, and a process restored
  from a snapshot keeps its old number while its real one is new. Such
  processes are marked "translated" in the shared state; only they pay.
- **Signals and priorities addressed to many processes stay inside the
  container.** All of the app's processes (the UI, the keeper, every
  engine and helper, every container) run under one Android uid, so the
  kernel would let `kill(-1, SIGTERM)` (systemd's and `killall5`'s way of
  shutting a system down) reach the whole app. `kill` and the other calls
  that name processes are engine syscalls; for every "many processes"
  form (`kill(-1)`, `kill(0)`, `kill(-pgid)`, `setpriority` and
  `ioprio_set` for a process group or a user) the engine walks the
  process table of the caller's pid namespace, applies Linux's rules
  (never the namespace's init, never the caller for -1, virtual
  permissions) and signals each target by its own number. The first
  process of every container starts a session of its own, so no real
  process group or session spans a container and an Ayana process.
- **A new real number can collide with a kept virtual one.** After a
  restore the kernel hands out real numbers without knowing the virtual
  ones in use, so a new process may get real number 4242 while a restored
  process is virtual 4242. Every new process is registered with the keeper
  (fork and clone are engine syscalls); if its real number is a virtual
  number already used in its namespace, it gets a free virtual number and
  becomes translated too. A virtual number is never given twice.
- The process table (virtual number, real number, parent, process group,
  session, namespace, liveness generation) lives in the shared state file.
  It is also the authority for "is this number alive", so a reused real
  number is never mistaken for a dead process.
- Crossing points (all translated for marked processes): return values of
  getpid, gettid, getppid, getpgid, getsid, set_tid_address, fork/clone;
  arguments of kill, tkill, tgkill, rt_sigqueueinfo, rt_tgsigqueueinfo,
  pidfd_open, pidfd_send_signal, wait4, waitid, setpgid, getpgid, getsid,
  sched_*, ioprio_*, prlimit64, process_vm_readv/writev, ptrace,
  get_robust_list, `F_SETOWN`/`F_GETOWN`, `F_GETLK` (`l_pid`),
  `TIOCGPGRP`/`TIOCSPGRP`/`TIOCGSID`; `si_pid` in delivered and waited
  siginfo; `ssi_pid` read from a `signalfd` (4.9); `SCM_CREDENTIALS` and
  `SO_PEERCRED` (which also carry the real uid, translated to the virtual
  one, 3.2); kernel-written thread ids
  in memory (`CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`); `/proc/<pid>`
  path names and every number inside `/proc` files.
- **Orphans go to their namespace's pid 1 by the kernel itself.** A process
  that is pid 1 of a namespace (systemd, or any program started as init)
  is made a real child subreaper, so when a process in that namespace loses
  its parent the kernel hands it to that pid 1 (verified on the device),
  and its `wait` sees it as Linux would. This needs the whole namespace in
  one real process tree, which is why such a container lives in one engine
  (2.2). If that pid 1 dies, Linux kills every process of the namespace;
  the keeper does the same.
- Futex words that carry an owner id (PI mutexes) hold virtual numbers in
  translated processes; the kernel cannot interpret them, so for those
  processes the PI futex operations are carried out by the engine.
- `si_pid` in signals delivered to translated processes is rewritten by the
  runtime's handler trampoline (4.4) before the program's handler runs.

### 3.4 IPC, UTS, time, cgroup
- SysV shared memory, semaphores (with `SEM_UNDO`) and message queues are
  objects of the keeper, as they are objects of the kernel on Linux: the
  `*get`, `semop`, `msgsnd`/`msgrcv` and `shmctl` calls are requests to
  it (a waiting `semop` or `msgrcv` waits in the keeper, and is cancelled
  as Linux does when a signal arrives); undo values are kept by the
  keeper per process. SysV shared memory segments are files in the
  `/dev/shm` directory backend that `shmat` maps, so the memory itself is
  shared directly. POSIX semaphores and shared memory need nothing:
  glibc builds them over files in `/dev/shm` and futexes (verified).
  POSIX message queues are keeper objects like SysV queues. Cost: one
  round trip (~16 us) per semaphore operation, which only old software
  still uses in hot paths (PostgreSQL, for one, uses POSIX semaphores).
  So no lock in Ayana is shared between processes and needs recovery
  when its holder is killed.
  Their cleanup at death is part of 3.6.
- Hostname and domain name: virtual, per UTS namespace.
- Time namespace and clock changes: a virtual clock offset. The vDSO reads
  the clock without a syscall, so a namespace with a non-zero offset gets a
  runtime-supplied vDSO image that calls the real one and adds the offset;
  with offset zero the real vDSO is used (zero cost).
- cgroup v2: a generated filesystem with the full interface. Membership is
  virtual. `pids.max` is enforced by the runtime at fork. Everything that
  must act on a process that makes no syscalls (a busy loop, a program
  filling memory it already has) is enforced from outside by the keeper
  (2.2): `memory.max` by watching the members' resident memory and
  emulating the cgroup OOM kill, `cpu.max` by freezing members for the
  rest of each period with the same invisible ptrace freeze as snapshots
  (9), `cpu.weight` through priorities, `cgroup.freeze` and `cgroup.kill`
  directly.

### 3.5 Network namespace
- The first namespace shares the app's network (as Docker's host network):
  its sockets are real kernel sockets at native speed. Interface listing
  (`RTM_GETLINK` is denied) is synthesized from permitted queries
  (`RTM_GETADDR`, ioctls). DNS goes through Android's resolver (below).
- **Every further namespace** (created by `unshare`/`clone` inside the
  container: podman networks, systemd `PrivateNetwork=`, browser
  sandboxes) **is owned by one network helper**, a separate process with a
  userspace TCP/IP stack. It holds the interfaces, routes, bridges, veth
  pairs, connection tracking and netfilter rules of all nested namespaces,
  and reaches the outside through real sockets of the first namespace
  (address translation, as a NAT router would). It also answers DNS at the
  same address as the first namespace's proxy (below), inside each nested
  namespace that has a route out; an isolated one (systemd's
  `PrivateNetwork=`, `--network=none`) gets no answer, as on Linux. This includes namespaces
  that only have a loopback interface: their ports must not collide with
  the first namespace's, so they cannot simply use real loopback sockets.
  Sockets of such namespaces are virtual descriptors (4.9) backed by a
  connection to the helper, so blocking, `poll` and `epoll` work natively
  in the kernel. One owner for all network state, as one kernel on Linux.
- Netfilter (iptables, nftables over netlink): rules of nested namespaces
  act with full semantics in the helper. Rules of the first namespace are
  enforced where the engine sees traffic decisions (connect, bind, accept,
  sendto); packet-level rules there (rate limits, packet mangling) do not
  apply (10).
- Raw ICMP sockets (denied) are served by ICMP datagram sockets (allowed),
  which is what ping needs.
- Ports opened in the first namespace are reachable from other apps on the
  phone through localhost, as for any Android app; Ayana shows which ports
  are open.
- **Ports the platform refuses are remapped.** On the reference device
  every UDP port below 1024 and TCP port 53 are refused with EACCES, on
  any address; other TCP ports below 1024 (22, 80) and every port above
  bind (device probe O). So a DNS server in the container
  (dnsmasq, bind9, systemd-resolved's stub on 127.0.0.53:53) would fail
  where Linux lets it run. When the kernel refuses a bind with EACCES,
  the engine binds a free high port instead and records the pair in a
  container-wide table (virtual address and port to real port). The
  table works in both directions, because both ends of a local
  connection are inside the container: `bind`, `connect`, `sendto` and
  `sendmsg` to a remapped local address go to the real port, and
  `getsockname`, `getpeername`, `accept` and `recvfrom` report the
  virtual one (all of these are engine syscalls, 4.9). A destination is
  matched the way the kernel delivers: an entry bound to the wildcard
  address (`0.0.0.0`, or `::` without `IPV6_V6ONLY`, which also takes
  IPv4) matches every local address of the container (loopback, the
  phone's own addresses), and an entry bound to a specific address takes
  precedence for that address, as the kernel's lookup does. Only other
  apps and other devices see the real port.
- **Unix sockets.** Abstract names (`@/tmp/.X11-unix/X0`, D-Bus, systemd)
  belong on Linux to a network namespace; on the phone the first
  namespace is the one all apps share, so two containers (or a sandbox
  with its own namespace) would collide, and another app could hold a
  name. The port table above carries them too: (namespace, the program's
  name, up to the full 107 bytes) maps to a short real name the engine
  chose, in both directions (`bind`, `connect`, `sendto`; `getsockname`,
  `getpeername`, `accept`, `recvfrom`, `/proc/net/unix`). Path sockets
  live in the container's files, so they are separate anyway, but the
  kernel limits a socket path to 108 bytes and the real path starts with
  the app's directory: the engine binds and connects through the parent
  directory's descriptor (`/proc/self/fd/<dir>/<name>`, ~20 bytes plus
  the name; device probe S), the way systemd and QEMU reach long paths,
  and reports the program's own path back. A name too long even for that
  (over ~85 bytes in a single component) is bound by the keeper on a
  copy of the socket from a thread whose working directory is the
  socket's directory (a thread can have its own; a socket bound once is
  bound for every copy).
- **DNS goes through Android's own resolver.** `/etc/resolv.conf` names a
  DNS proxy on a loopback address that no Linux software claims
  (127.0.0.35; not 127.0.0.53, which systemd-resolved takes if the user
  installs it), port 53, which reaches the keeper's real port through the
  port table above whether or not the platform allows port 53. The
  keeper answers it, over UDP and TCP, by passing each
  query unchanged to `DnsResolver.rawQuery` of the active network. The
  container thereby follows everything the phone's DNS follows: Private
  DNS (encrypted DNS and the user's blocking provider), a VPN, a change of
  network, without rewriting `resolv.conf` on every change. Copying the
  network's server addresses into `resolv.conf` (the previous design)
  bypassed Private DNS and went stale between a network change and the
  rewrite. Verified on the device: `rawQuery` answers A, AAAA and TXT
  queries for the active network (24-83 ms each).

### 3.6 Death: the kernel's cleanup for emulated objects
When a process dies, Linux cleans up after it: robust mutexes are marked
owner-died, `SEM_UNDO` adjustments are applied, message queue notifications
and SysV attach counts are released, tracees are detached, the parent gets
SIGCHLD. For everything Ayana emulates, Ayana must do the same, on every
kind of death, including SIGKILL from outside (Android, the kernel's OOM
killer), when no code of the victim runs.

- **Only cross-process state needs cleanup.** A process's private state
  dies with it. What survives it and must be cleaned is state shared with
  other processes: robust mutexes (they only matter in memory shared
  between processes), SysV semaphores with undo, SysV shared memory
  attachments, message queue notifications. Thread exits (not process
  deaths) are ordinary exit syscalls that the runtime sees; it walks the
  thread's robust list then.
- **Cleanup that needs only the process number: by pidfd.** Undo values,
  attach counts and queue registrations are kept by the keeper, which
  owns these objects (3.4), as Linux keeps them in the kernel. The
  keeper holds a pidfd of every process that has any; when the pidfd
  reports the death, it applies the undo values, drops the attachments
  and registrations, and marks the process's row cleaned. No tracing. A
  keeper that takes the role over (2.2) opens pidfds for all rows anew
  and checks each process's start time against its row, so a death during
  the takeover is still found and a reused number is never mistaken for
  the dead process.
- **Cleanup that needs the dead process's memory: by tracing.** A robust
  mutex list lives in the program's own memory (the platform forbids
  `set_robust_list`, so the kernel cannot walk it). A process is traced
  from the moment it maps memory that is or can become writable and is
  shared with other processes (`MAP_SHARED` of a file, memfd or shm opened
  for writing; shared anonymous memory before a fork): before completing
  such a call, the runtime asks the keeper (2.2) to attach as a ptrace
  tracer with exit, fork, vfork and clone events; children of a traced
  process are traced from birth (they inherit its shared mappings). The
  rule is eager on purpose: a robust mutex in a shared file outlives its
  holder, and Linux marks it owner-died at the holder's death even if no
  other process has the file open yet.
- **Tracing ends at exec.** `execve` releases every shared mapping. Linux
  also walks the robust list at exec, and so does the runtime (every exec
  goes through it) before the new program starts. Without this rule one
  shared mapping in a long-lived parent (a package manager, an init) would
  trace every program it starts, for nothing.
- **Every death of a traced process stops at exit with its memory still
  readable**, SIGKILL included (verified on the device), also when the
  engine that started it was killed with it. The keeper walks
  the robust lists of all its threads exactly as the kernel would (marks
  owner-died, wakes waiters), closes the process table entry, and lets it
  go.
- **The parent learns of a death only after its cleanup**, as on Linux
  (the kernel applies undo values and walks robust lists before it
  notifies the parent). Waits for a child are engine syscalls (9): a wait
  that finds a dead child whose row needs cleanup and is not yet marked
  cleaned waits for the keeper's mark.
- **The keeper keeps, per thread, the set of reasons it traces it and the
  set of reasons it holds it stopped**: death cleanup, a debugger (4.7), a
  snapshot (9), a cgroup freeze or `cpu.max` (3.4), and a stop the program
  is in by itself (job control, a stop the virtual debugger reported). It
  detaches only when no reason to trace is left and resumes only when no
  reason to stop is left, so a snapshot never wakes a process stopped by
  Ctrl-Z or by a debugger, and a debugger detaching never drops the
  cleanup tracing.
- **Processes without such state are never traced** and need no cleanup;
  their process table entries are closed by the keeper when their engine
  (the subreaper) reaps them and reports it, or through pidfd if that
  engine died. Kills sent inside the container, `PR_SET_PDEATHSIG` and
  `RLIMIT_CPU` therefore work natively; the cgroup OOM kill is a plain
  SIGKILL sent by the engine.
- **Cost**, only for traced processes: ~40 us per delivered signal and
  ~0.17 ms per process start (measured on the device: ~49 vs ~9 us, ~1.67 vs
  ~1.50 ms). Ordinary syscalls and computation are unaffected. Programs
  that typically qualify: databases, programs using shared memory with
  helpers (multiprocessing pools, graphical clients), JVMs (their
  performance-data file is a shared mapping).
- **Tracing is invisible**: signals are passed on unchanged, and job
  control stops (Ctrl-Z) are handled with `PTRACE_LISTEN`, so stopping and
  continuing behave exactly as without a tracer; `TracerPid` reads 0 (8).
- **One real tracer**: the keeper is the only real ptrace tracer.
  Debuggers (4.7) and snapshot freezes (9) go through it, so the roles
  never conflict, and a debugger can attach to any process of the container
  regardless of who started it.

--------------------------------------------------------------------------
## 4. The mechanism (how)

### 4.0 Page size
The page size is read at start (`AT_PAGESZ`); 4 KB and 16 KB devices are
both supported. Debian arm64 binaries are aligned for 64 KB and map on both.

### 4.1 Start without exec
Files in app data cannot be executed (`execute_no_trans`), but they can be
mapped executable when unmodified (verified). The runtime binary is shipped
as `lib*.so` in the APK native library directory (the only executable
location, `extractNativeLibs` / legacy packaging). It maps the program's
ELF interpreter (`ld.so`) or a static ELF into memory and jumps to it. The
program's argv, environment and auxiliary vector are exactly what the exec
caller passed and what the kernel would build; the runtime's own state
token never appears in them (4.5).

### 4.2 Interception
- An own seccomp filter, inherited by all children, traps the syscalls that
  need the engine. Traps carry a tag in `SECCOMP_RET_DATA`; the newest
  filter's data wins (verified), so the runtime's tags are reliable even for
  syscalls the platform also traps.
- **The filter is generated from the syscall description table** (the
  table that says which argument of which syscall is a path, a process
  number, a descriptor; principle 7), the same for every process and
  architecture. It traps two classes and nothing else:
  - **engine syscalls**: paths, identities, process numbers, waits,
    signals, process creation, `sendmsg`/`recvmsg` (they carry credentials
    and descriptors), `epoll_ctl`, every file-backed mapping (ld.so
    reserves a library's whole span with a read-only mapping first, and
    the engine must extend that reservation, 4.8), and every call that
    changes the mappings at an address the caller names (`mmap` with
    `MAP_FIXED`, `munmap`, `mremap`, `mprotect`, `madvise`), because such
    a call may reach memory the runtime owns (4.5, 4.8) and must then be
    answered as Linux would answer for the program's own view of its
    address space;
  - **descriptor syscalls**: every syscall that takes or produces a file
    descriptor (read, write and their variants, lseek, ioctl, fcntl,
    close, dup, poll and select, the copy calls, socket I/O). Most of the
    time the kernel does all of their work, but a descriptor may be
    virtual (4.9), and only these syscalls can touch one.
  `brk` is an engine syscall too: the kernel places the program break
  after the executable it ran, which is the runtime (verified: right
  after its window), so the engine keeps the program's break itself,
  after the program's own data and with the same randomisation, growing
  it with fixed mappings and failing it where Linux would. glibc calls it
  rarely (it grows the heap in large steps).
  Everything else (private anonymous mmap at an address the kernel
  chooses, futex wakes, sched_yield, getrandom) is never trapped; the
  filter tells these apart by arguments (`MAP_FIXED`, a descriptor).
  There is no hand-written list: adding a syscall is adding a table row.
- A trap is dispatched through the same dispatch table as a patched site
  (4.8): there is one place that decides where a syscall goes, so virtual
  descriptors, a program's filter, the doorbell (4.8) and everything else
  behave the same on code that is patched, cannot be patched (Thumb,
  JIT), or is not patched yet. Patching only removes the trap's cost; no
  part of Ayana depends on it.
- Each trap teaches the engine a syscall site, which is then patched
  (4.8). A patched site calls through the process's dispatch table (4.8):
  engine syscalls reach the engine without a trap; a descriptor syscall
  whose work is pure byte transfer leads, in a process without virtual
  descriptors, straight back to the kernel (4.9). So in the steady state a
  64-bit program pays a few nanoseconds per such syscall and nothing else. Code that cannot be patched (32-bit Thumb
  code, JIT output) traps on both classes: correct, slower.
- The runtime's own syscalls go through one **gate** in the runtime's
  address range; the filter allows syscalls whose instruction pointer is
  the gate.
- The filter covers every architecture the CPU runs: aarch64 and, because
  32-bit programs run on this device (verified), arm. Nothing passes
  untranslated. A 32-bit program lives in a 32-bit process, so the runtime
  exists twice: a 64-bit and a 32-bit build (both in the APK), sharing the
  engine source and differing in the syscall table. The filter, inherited
  across exec between the two, knows both gate addresses and both tables.
- **A program's own seccomp filter** (browser sandboxes, minijail, systemd
  `SystemCallFilter=`, flatpak) must decide every syscall of that process,
  as on Linux. In the kernel it cannot: the runtime's TRAP outranks the
  program's ERRNO, USER_NOTIF and TRACE results (the kernel takes the
  strongest action of all filters), and a patched site reaches the kernel
  only through the gate, which the program's filter must allow or the
  runtime itself would die. So the filter is applied twice:
  - it is installed in the kernel with one first rule added (allow the
    gate); there it decides every syscall that reaches the kernel without
    the runtime: untrapped syscalls from unpatched code, natively;
  - the runtime runs the same BPF program itself for every syscall that
    reaches it (traps and patched sites; a process with a filter gets the
    checked entries in its dispatch table, 4.8), with the `seccomp_data`
    the kernel would build (number, architecture, the site's address as
    the instruction pointer, arguments), and applies the strongest result
    of all the program's filters exactly: ERRNO returns the error, TRAP
    delivers the program's SIGSYS, KILL kills, TRACE goes to the virtual
    ptrace (4.7), USER_NOTIF to an emulated notification descriptor, LOG
    and ALLOW proceed.
  A filter's own TRAP for a syscall the runtime also traps arrives with
  the program's data (the newest filter's data wins, verified) and is
  delivered to the program, which is what Linux does. Cost: one BPF run
  (~100 ns) per syscall, only in processes that installed a filter.

### 4.3 The SIGSYS handler
- **The real alternate signal stack of every thread is the runtime's.**
  A trap needs room for the kernel's signal frame (one to several KB with
  the vector registers), which a syscall never needs; a thread near the
  end of a small stack (a fresh thread before its runtime set up its own
  alternate stack, a program that disabled its alternate stack, deep
  recursion) would crash on a trap where Linux would just perform the
  syscall. So the runtime gives every thread its own alternate stack at
  birth (threads are created by the engine, 4.8; the first thread at
  exec), the handlers of all signals the runtime holds (SIGSYS, SIGSEGV,
  SIGBUS) are registered with `SA_ONSTACK`, and the program's
  `sigaltstack` is virtual: recorded, returned by queries, and used by the
  trampoline when it builds the program's frames (4.4). Verified: a trap
  on a 2 KB stack crashes without an alternate stack and works with one.
- The first instructions switch to a **runtime stack**. Both stacks come
  from the runtime's window (4.5). Nested traps continue on the same
  runtime stack.
- **Finding the thread without a syscall.** A trap arrives on the
  thread's own alternate stack, whose address identifies the thread. A
  patched site arrives on the program's stack, and the thread register
  belongs to the program, so the engine takes any free runtime stack from
  a lock-free pool there, and learns which thread it serves only when the
  call needs per-thread state (the signal mask, for instance): in a
  process with one thread (the runtime creates every thread, so it
  knows) at once, otherwise with `gettid` (~0.2 us).
- **A thread that exits gives its stacks back without standing on them.**
  It blocks all signals (so no signal frame can be written to its
  alternate stack any more), marks both stacks free, switches back to
  the program's own stack, which stays valid until the kernel has
  finished the exit, and makes the exit syscall from there.
- The runtime's own code is built with branch-target protection but
  without return-address signing: it switches the signing keys off at
  exec in containers with snapshots (9), and a function that signed its
  return address before that could not return.

### 4.4 Signal virtualization
- The real SIGSYS belongs to the runtime. The program sees a complete
  virtual SIGSYS: its handler, mask and pending state are recorded; a trap
  without a runtime tag is delivered to the program's handler exactly as the
  kernel would. The runtime's filter tags every platform-blocked syscall, so
  an untagged SIGSYS always belongs to the program.
- The runtime always holds the real handlers for SIGSYS, SIGSEGV and
  SIGBUS (the last two for faults in its guarded copies, 5); the program's
  dispositions for them are virtual and are applied exactly by the
  trampoline.
- Every program handler is installed through a runtime trampoline
  (rt_sigaction is trapped anyway); the trampoline costs one function call
  per delivered signal, not a trap.
- **The program's handler gets exactly the frame Linux would build, and
  its changes to the frame take effect.** The kernel delivers every signal
  on the runtime's alternate stack (4.3); the trampoline builds the
  program's frame (siginfo and ucontext: registers, vector state, signal
  mask, alternate stack) where Linux would have put it: on the program's
  virtual alternate stack if its handler asked for one and it is set,
  otherwise below the interrupted stack pointer. When the handler returns,
  the trampoline takes the frame back as it is (a JVM, V8, Go, Wine or a
  debugger runtime may have changed the address to resume at, registers or
  the mask) and resumes the thread with it through `rt_sigreturn`. If the
  frame cannot be written (the stack overflowed, which is the classic
  reason for an alternate stack), the process dies of SIGSEGV, as the
  kernel would kill it.
- **Signals that arrive while a thread is inside the runtime** (for example
  during a blocking syscall the engine performs for the program): Linux
  would show the program's handler a frame at the program's own syscall
  instruction, with the kernel's restart rules applied. The trampoline
  builds exactly that frame: the handler runs on the program's stack (or
  its alternate stack), sees the program's registers and the address of its
  syscall instruction, and afterwards the syscall is restarted or returns
  EINTR as the kernel would decide (by `SA_RESTART` and by the syscall's
  restart class). Without this, glibc's thread cancellation (which checks
  that the interrupted address lies in its own syscall code) would miss
  cancellations, and handlers would see the runtime.
- **Asynchronous signals arriving while the runtime works are deferred.**
  If a signal (a timer, Ctrl-C, another thread's `kill`) arrives while a
  thread executes runtime code outside a blocking syscall, the trampoline
  only records it and returns; the runtime delivers it, as the kernel
  would, at the moment it hands control back to the program. Runtime work
  outside blocking syscalls is short, so delivery is delayed by
  microseconds, as with any kernel work. Blocking syscalls performed for
  the program are interrupted at once, as the kernel would interrupt them.
- **Leaving the runtime costs one load.** Every exit from the runtime
  must see deferred signals (above), a "stop at the boundary" request
  (9) and the doorbell's work (4.8). A thread that came in through a
  patched site does not know its own slot without a `gettid` (4.3), so
  each process has one counter of pending exit work, raised by whoever
  leaves work for any of its threads; at zero (nearly always) the exit
  reads that one word and returns; above zero the thread identifies
  itself and checks its own slot.
- **The runtime is left completely before a program handler runs.** A
  handler may never return: bash, python, perl and glibc's thread
  cancellation jump out of handlers (`siglongjmp`, unwinding). So the
  trampoline unwinds the runtime's stack and clears every "inside the
  runtime" mark first; the program's handler runs as if the signal had
  arrived at the syscall instruction. What a restart needs (the original
  arguments and, for waits, the deadline) is kept in the thread's slot and
  is simply overwritten by the next entry; if the handler returns, the
  syscall is restarted from there, and if it jumps away, nothing is left
  behind.
- The program's view of every signal disposition is virtual: the runtime's
  SIGSYS handler and the trampolines are invisible to `rt_sigaction`
  queries, to `sigaltstack` queries and to `/proc/<pid>/status` (SigCgt,
  SigBlk).

### 4.5 Continuity (the runtime stays in every process)
- SIGSYS is never really blocked or replaced; the program's view is virtual.
- `clone3` -> ENOSYS (glibc falls back to `clone`); avoids
  `CLONE_CLEAR_SIGHAND` dropping the runtime.
- `execve` of `/proc/self/exe` means "the current program" (from the
  record), not the runtime binary.
- Every `execve` goes through the runtime, whatever the target (glibc,
  static, bionic `/system/bin/*`, 32-bit, a binfmt_misc rule): the runtime
  re-executes itself with the target and one state token (container,
  namespaces, credentials, generation, inherited virtual descriptors). The
  target is passed as an already opened descriptor, not as a path, so a
  rename between the check and the start cannot swap the program, and
  `fexecve` and `execveat` (programs in a memfd or already deleted) work
  the same way. The token travels on a reserved descriptor, never in argv,
  environment or auxv. A program the runtime did not load would inherit the
  filter without the handler and die.
- **Shared state file**: container-wide state that changes at run time
  (namespace objects, mount rows, process table, the directory of SysV
  objects, cgroup tree, the restrictive-directory table) lives in one file
  per container. Because it is a file, not anonymous memory, it survives
  the death of any process and of any engine. **It has one writer, the
  keeper** (2.2); every process maps it read-only and sends each change
  (fork, exit, setpgid, setsid, mount, unshare, cgroup moves, `*get` of a
  SysV object) to the keeper as a request over its thread's connection,
  waiting for the reply. One writer is how the kernel itself keeps such
  state consistent, and it removes the hard part of many writers: a
  writer killed in the middle of a change while holding a lock other
  processes wait on. What a change costs is one round trip between
  processes (device probe M measures it; ~20 us on a host); the changes
  are rare next to the work they describe (a fork itself costs ~1.5 ms).
  The keeper can still be killed at any instruction, and processes read
  at any moment, so the file has a fixed layout and one update protocol:
  - no pointers: every structure is an array of fixed-size cells;
  - every table exists twice (active and draft) with one word naming the
    active copy. Readers take no lock: they read the active copy and retry
    if the word changed while they read. The keeper copies active to
    draft, edits the draft and switches the word in one atomic store. A
    keeper killed in the middle leaves an intact active copy; whoever
    takes the role next (2.2) discards the draft.
  Every table can grow: a table that fills is written anew, larger, by
  the keeper, and readers that see the new size in the header remap it,
  so there is no fixed limit on processes, mounts or objects. Every field
  has a fixed width (no `long`, no pointers), so 64-bit and 32-bit
  processes, and the 64-bit keeper reading a 32-bit process's records
  (below), see one layout.
- **The runtime's state inside one process** (virtual credentials, signal
  dispositions, descriptor records) follows the same rules: per-thread data
  is touched only by its own thread; process-wide data uses an active and a
  draft copy. `fork` in a multithreaded program keeps only the calling
  thread, which for the child is the same as every other thread dying at
  once: the child marks the other threads' slots free, discards any draft
  and resets the runtime's process-internal locks. Nothing waits before
  fork.
- **What others read about a process lives at a fixed place in its
  window.** Records that change rarely and that other processes act on
  (credentials, process group and session, names) are shared state,
  changed through the keeper. Records that change often (the virtual
  signal mask and pending signals, the program's limits, the names of
  hard-linked open files, its stub blocks) stay in the process's own
  runtime memory, where updating them costs nothing; they sit at a fixed
  offset of its window under a sequence counter, and whoever needs them
  (the keeper generating `/proc/<pid>/status` or `maps`, an engine
  checking a signal) reads them with `process_vm_readv` without stopping
  the process, retrying while the counter shows a change in progress.
- **Reserved descriptors**: the runtime's descriptors (root directory,
  shared state, token, the threads' connections) sit at the top of the
  descriptor range; `close_range`, `closefrom`-style loops, `dup2` onto
  them and `F_DUPFD` above them are handled so the program gets Linux
  behaviour and the runtime keeps its descriptors.
- **`RLIMIT_NOFILE` is virtual, both limits.** The kernel refuses new
  descriptors at or above the real soft limit, so the runtime, which
  creates descriptors at the top of the range at any time, keeps the real
  soft limit at the real hard limit, and never lets the program lower
  either (a program that lowers its hard limit, as hardening code and some
  daemons do, would otherwise lock the runtime out of its own range). The
  program's limits are recorded, returned by getrlimit and
  `/proc/<pid>/limits`, and inherited. The soft limit is enforced exactly
  and cheaply: Linux gives the lowest free number, so a new descriptor at
  or above the program's soft limit means Linux would have refused with
  EMFILE. The dispatch entries of syscalls that produce descriptors (open,
  socket, pipe, accept, dup, eventfd and the others the table marks)
  compare the result with the limit after the kernel's work and, if it is
  over, close it and return EMFILE (two descriptors, as from `pipe`,
  together); `dup2` and `dup3` onto a number at or above it return EBADF
  and `F_DUPFD` EINVAL, as Linux does. Cost: one comparison.
- **Fixed runtime address and window**: the runtime binary is linked at a
  fixed address (64-bit: 0x7f00000000; 32-bit: 0xe0000000, inside the
  top-down mapping area and far from the program and its heap, which start
  near the bottom; both verified free on the device). This
  is what makes the gate's address the same in every process and after
  every exec: the kernel itself maps the runtime there when executing it,
  before any of the runtime's code runs, and the inherited filter already
  allows that address. A runtime placed at a dynamic address would be
  killed by its own inherited filter on its first syscall after exec. The
  address lies below every possible stack position (stack randomization on
  a 39-bit address space stays above ~0x7fc0000000) and inside every
  Android arm64 address space (39 bits or more).
- **All of the runtime's memory lies in one window** that starts at that
  address: 1 GB in a 64-bit process (2 GB below the lowest possible
  stack, which leaves Linux's room for a large stack limit), 64 MB in a
  32-bit one. It holds the
  runtime's code and data, the header page (4.8), the engine's heap (5),
  and per thread a runtime stack and an alternate signal stack (64 KB
  each with guard pages in a 64-bit process; the alternate stack is sized
  from the kernel's `AT_MINSIGSTKSZ`; about eight thousand threads fit). One window is what makes the runtime invisible and
  separable: `/proc/<pid>/maps` leaves it out (8), snapshots skip it (9),
  and the filter can test "inside the runtime" with two comparisons. The
  window is part of the runtime's own image (zero-initialised data), so
  the kernel maps all of it at exec, before the vDSO and the first
  top-down mapping are placed; a window mapped by the runtime afterwards
  could find the vDSO already inside it, because the start of the
  top-down area is randomised over tens of gigabytes on a 39-bit address
  space (on the device one run placed the vDSO at 0x75b9801000, far below
  the runtime, another near it). Untouched pages cost no memory. Verified
  on the device: an executable carrying a 2 GB window in its image ran 20
  of 20 times with nothing else inside the window (the probe now carries
  the 1 GB window); a 32-bit process reserves the 64 MB window at
  0xe0000000. A thread that cannot
  get its stacks (the window is full) is refused at creation with EAGAIN,
  as Linux refuses threads at its own limit. Fixed mappings into the
  window are refused (10).
- `vfork` children share the parent's memory: they must not modify the
  runtime's per-process records (credentials, virtual signal state); their
  changes are kept separate until exec. The engine runs the child on its
  own runtime stack and alternate stack, never on the parent's, and keeps
  the parent's return state in the parent's thread slot (4.8).

### 4.6 Path resolution
All cases are resolved by the kernel; the runtime only steps in when the
kernel says the path leaves its start point or enters another backend.

**The container's fixed mount points are tripwires.** The mounts every
container starts with (`/proc`, `/sys`, `/dev`, `/sdcard` and the like)
must be noticed however a path reaches them: absolute, relative, through
`..`, or through a symlink such as `/etc/mtab -> /proc/self/mounts`. Their
mount points are empty directories that never hold files of their own and
are never unmounted, so each is made a real directory with mode 0000.
Single files that Linux containers usually mount (`/etc/resolv.conf`,
`/etc/hosts`, `/etc/hostname`, `/etc/localtime`) are not mounts at all
here: they have fixed content that changes only on events, so the keeper
writes them as real files in the container when the time zone changes
(the bridge reports the event; it never learns the container's layout),
the way a Linux system's own network and time services write them.
`/etc/localtime` is a symlink into `/usr/share/zoneinfo`, as Debian keeps
it. A file the container has replaced by its own (a symlink to
systemd-resolved's file, a hand-written `resolv.conf`) is left alone:
the keeper marks what it wrote and rewrites only that. A mode-0000
directory is never anything else than a tripwire, because real modes on
disk always give the app full access (3.2). The app has no capability that
overrides permissions, so the kernel stops any resolution there with
EACCES (verified on the device through a symlink and by absolute path).
Ordinary directories and files never cause EACCES: their real mode always
gives the app full access (the program's modes live in xattrs, 3.2). On
EACCES the runtime finds the tripwire and continues in the mounted backend.
A stat or lstat of the mount point itself is recognised by its tripwire
form and answered by the backend; rmdir, rename and unlink of a mount point
are refused with EBUSY from the mount table, as Linux does. Resolution
through ordinary paths costs nothing extra.

**Mounts made at run time are not tripwires.** A mount a program makes
(`mount`, a bind mount, a tmpfs, a mount inside a nested namespace for a
sandboxed service or a container) usually lies over a live directory that
other namespaces, and descriptors already open, still use; changing its
permissions on disk would lock them out. Such a mount changes nothing on
disk. The namespace that holds it is marked, and only processes of marked
namespaces resolve paths differently:
- a path without `..` that matches no run-time mount is resolved by the
  kernel with `RESOLVE_NO_SYMLINKS` (verified on the device: a symlink
  anywhere on the way fails with ELOOP); success proves no symlink could
  have led into a mount;
- otherwise (`..`, or ELOOP) the runtime walks the path itself, component
  by component without following, checking the namespace's mount table at
  each step; as soon as it enters a subtree with no run-time mount below
  it (`/usr` while a mount sits on `/var/tmp`), it hands the rest to the
  kernel with `RESOLVE_BENEATH`, which follows the symlinks inside the
  subtree and reports with EXDEV any that would leave it.
Processes in namespaces without run-time mounts (almost all) resolve as
before, at the kernel's speed.

1. Absolute path, first component matches a row of another backend than the root `dir` -> that backend.
2. Other absolute path -> `openat2(rootfd, path, RESOLVE_IN_ROOT)` for the
   parent (or the object itself), then the `*at()` operation on the last
   component.
3. Relative path (to the current directory or to a dirfd) -> first the
   kernel with `RESOLVE_BENEATH`. It succeeds for ordinary paths and returns
   EXDEV exactly when the path would leave the start directory (`..` above
   it, or an absolute symlink). Only then: real path of the start directory
   (`/proc/self/fd/N` or getcwd) -> virtual path -> case 1 or 2.
   (Verified on a host: plain path opened directly; absolute symlink and
   `..` both EXDEV.)
4. A final component that is an absolute symlink, for operations that follow
   it (stat, open), is resolved the same way.
5. Outbound paths: `getcwd`, `/proc/self/fd/*`, `mountinfo` by exact reverse
   translation; `/proc/self/exe` and `/proc/<pid>/cmdline` from the runtime's
   record (the real ones show the runtime binary).
6. A current directory inside a `generated` or `external` backend has no
   real directory behind it; the runtime records it (the one case where
   the current directory is a record, not the kernel's).
Measured: in-root resolution is not slower than opening the long real path
(4.5 us vs 4.7 us on device).

### 4.7 Debuggers (virtual ptrace)
ptrace from inside the container is trapped and forwarded to the keeper,
the only real tracer (2.2, 3.6); it filters what the debugger receives. Under real
ptrace a trapped syscall shows as: the program's syscall entry and a fake
exit, a SIGSYS stop, the runtime's own syscalls from the gate, and
`rt_sigreturn` (verified on device). The virtual ptrace turns that into what
Linux would show:
- the program's syscall entry stop is kept; the fake exit, the SIGSYS stop,
  the gate syscalls and `rt_sigreturn` are hidden; one exit stop with the
  real result is synthesized when the handler returns;
- registers and memory read through the debugger show the program at the
  original syscall instruction; paths in arguments are the program's own;
- a single step over a trapped syscall runs the whole emulation as one step;
- memory in the runtime's window and stub blocks reads as unmapped;
  breakpoints cannot land there;
- `TracerPid`, `PTRACE_TRACEME` conflicts, `PTRACE_O_TRACESECCOMP` and the
  program filters' `RET_TRACE` are all virtual;
- while a debugger is attached, the process runs its original, unpatched
  code: the keeper stops it, replaces its patched code mappings with the
  original file's pages at the same addresses (the patch changes only
  4-byte instructions in place), and the translator handles its syscalls.
  The debugger therefore reads, steps and sets breakpoints in exactly the
  program's own code. A breakpoint is a write into file-backed code, which
  the kernel turns into a private copy of that page for the process; that
  the copy stays executable on Android (the refusal of written file pages
  applies to `mprotect`, not to the debugger's write) is checked by device
  probe M. On detach the patched mappings are restored.
The cost exists only while a process is being debugged.

### 4.8 Patched syscall sites (the accelerator)
On arm64 every instruction is 4 bytes and a syscall is one fixed
instruction (`svc #0`). A site of a trapped syscall (4.2) is replaced by a
plain branch to a small stub, so the syscall no longer traps. Sites of
syscalls the filter never traps are never touched.

**Only sites proven to be code are patched (learned patching).** A word
equal to `svc #0` inside a code section is not necessarily an instruction:
hand-written assembly can keep constants in code (the Debian survey found
six such words in executable segments, outside code sections). So sites
are never guessed from the file. A trap reports the exact address of an
executed `svc`, which proves it is code. The engine then:
- records the site for that library build in Ayana's code cache (a build is
  identified by a hash of its content, looked up by the file's device,
  inode, ctime and size, so a library replaced by apt is never confused
  with the old one);
- patches it in the running process without disturbing other threads that
  may be executing the same page: a patched copy of the page is prepared
  at another address, made executable there (an anonymous page may become
  executable after writing; a written file-backed page may not, verified),
  the instruction cache is synchronised, and only then is the copy moved
  over the original page in one call (`mremap` with `MREMAP_FIXED`).
  Verified on the device with a second thread executing the page
  throughout 2000 swaps.
Processes started later map the library from a read-only cache file in
which all learned sites are already patched; it is shared by all
processes and costs no memory per process. Engines report learned sites
to the keeper, which alone writes cache files (a new version is written
beside the old one and renamed over it, so processes mapping the old one
are undisturbed and two learners never race). Each site traps once per
container, then never again. Files on disk stay byte-identical to their
packages.

**One dispatch table per process decides where a syscall goes.** Many
sites do not carry one fixed syscall: glibc 2.41 (Debian 13) sends every
cancellable syscall (read, write, openat, close, ppoll and the rest)
through one shared function whose single `svc` takes the number from a
register (verified in CI by disassembling Debian's libc: `read`, `openat`,
`close` and `ppoll` all branch to the same function; libc has 411 sites
against 517 in glibc 2.39). A stub chosen by the syscall a site first
carried would send a later `openat` through that site the way of a
`read`. So all stubs are alike: the stub looks up the syscall number the
program put in x8 in the process's **dispatch table**, one entry per
syscall number of the architecture (a few KB), and calls that entry. An
entry is one of: straight to the kernel through the gate; the kernel plus
a check of the result (the descriptor limit, 4.5); the program's seccomp
filter first (4.2); the engine. The table is filled from the syscall
description table and the process's conditions (virtual descriptors
present, 4.9; a program filter installed; translated numbers in its pid
namespace, 3.3) and an entry is rewritten, in one atomic store, when a
condition changes: the kernel's "static key" technique, no test on the
hot path. Numbers outside the table go to the kernel, which answers
ENOSYS as Linux does.

**The header page.** The first page of the runtime's window (4.5), at a
fixed address, holds the address of the process's dispatch table and the
runtime's entry points, at offsets that never change between app
versions. Stubs read only from there, so a cache file written by one
version of Ayana serves the next one; the cache files carry a format
number, and a file with another number is regenerated from its list of
learned sites (the sites themselves stay learned).

**The doorbell.** The table's address is one word, and nothing but the
doorbell ever changes it (conditions change entries inside the table).
So the keeper can ask a process to do something in its own context (page
memory out, 9) without running anything inside it: while the process is
stopped anyway (at the end of a snapshot's freeze, so no thread races the
write), it leaves the work in the process's records and writes the word
to point at a fixed second table, every entry of which leads to one
function. The first syscall of any thread after the resume sets the word
back to the process's own table, takes the work with one atomic exchange
(so exactly one thread does it) and then continues with its own syscall
through the own table. Trapped and patched syscalls both pass through
the table (4.2), so it works on every kind of code.

**Where stubs live.** A branch stores a distance, not an address, so for
one cache file to serve every process the distance from each site to its
stub must be the same everywhere. The stubs are therefore part of the
cache file, and are mapped at a fixed distance from the library: ld.so
first reserves the library's whole span with one read-only mapping of
the file and then maps the segments into it; that first mapping is an
engine syscall (4.2), and the engine enlarges the reservation by a stub
block after the span (after the zero-filled data at its end) and, for a
span larger than a branch's reach (128 MB: large libraries such as
libLLVM, Firefox's libxul or Chromium), by a second block before it.
Each site uses the nearer block; a site out of reach of both (only in
code over 256 MB long) is left to trap. Programs and ld.so that the
runtime maps itself (4.1) get their block before their span, because
their heap grows after it; an executable linked at a fixed low address
(static Go programs and other non-PIE binaries at 0x400000) gets its
block just below it (device probe K checks that this space is free). A
stub block is the runtime's memory: it is hidden from `maps` (8), and
when the library's span is unmapped (`munmap` is an engine syscall, 4.2)
its blocks go with it, so repeated `dlopen` and `dlclose` leave nothing
behind.

**When the program reaches into a stub block.** The program cannot see a
stub block, so to it that range is free. Every call that changes mappings
at an address the program names is an engine syscall (4.2), and the
engine answers it for the program's view: `munmap`, `madvise` and
`mprotect` leave the block alone and answer as for an unmapped range; a
fixed mapping over a block first returns the sites that use the block to
their original code (the page swap above, in reverse) and lets the
mapping take the range, after which those sites trap. The program gets
exactly what Linux would give it; only the speed of those sites changes.
Another thread may be inside the block at that moment, so the range is
handed over only when no thread can still execute there:
- after the sites are returned to their original code, no thread can
  enter the block any more;
- a thread that is in the runtime (in the engine, or asleep in the kernel
  through the gate) would come back to the block's last three
  instructions. The gate and the engine's exit check one word after
  every return from the kernel (non-zero only while a retired block
  exists, so it costs one load); a thread whose return address lies in a
  retired block resumes instead through `rt_sigreturn` with a frame the
  runtime builds, the only way to set every register and the address at
  once without passing through the block. Its site's address comes from
  the runtime's own record of the block, not from the block;
- a thread executing the block's few instructions itself cannot be seen
  without stopping it: the kernel shows the user address of a sleeping
  or stopped thread, but only "running" for one that runs or waits for a
  CPU (device probes R and S). So the keeper briefly stops only the
  threads that are not asleep (their state is readable), moves any of
  them that is inside the block to the equivalent state at its site
  (the stub's saved registers taken back, the address set to the site,
  whose original instruction then traps), and resumes them. A thread
  that is not asleep is not inside a sleeping syscall, so the stop
  interrupts nothing; the one exception is listed in 10.
Then the mapping is made. The program's mapping call takes a little
longer, once.

**The stub contract.** A syscall may change no register except x0, and
the runtime is billions of bytes away, beyond a branch's reach (128 MB),
so the stub needs a few registers to get there. Linux on arm64 has no red
zone below the stack pointer, so the stub moves the stack pointer down by
32 bytes, stores x16, x17 and x30 there, loads the dispatch table's
address from the header page, calls the entry for x8, restores the three
registers and the stack pointer, and branches back to the instruction
after the site. The engine switches to the runtime stack at once. The
trampoline (4.4) knows the stub's layout: a signal that arrives inside a
stub is shown at the site with the program's registers taken back from
the 32 bytes. If the stack pointer is unusable (a program entering a
syscall with a broken stack), the store faults inside the stub; the
runtime recognises the address and performs the syscall through the trap
path, so the program sees exactly what a real syscall would do.

**Syscalls that do not return the ordinary way.** The stub's return path
assumes the syscall returns once, on the same stack. Process and thread
creation break that, so the engine creates processes and threads itself
(they are engine syscalls) and never lets a child leave through the
stub:
- a new thread (`clone` with a new stack) starts in the runtime on its
  own fresh runtime stack, gets its alternate signal stack (4.3), and then
  jumps to the instruction after the site with exactly the registers and
  stack pointer the program asked for;
- a `vfork` child shares the parent's memory and stack. The engine keeps
  the parent's return state (the program's registers, the three saved
  ones included) in the parent's thread slot, starts the child on a
  separate runtime stack and alternate stack, and the child jumps to the
  program as above. Whatever the child then writes on the shared program
  stack, as Linux allows until it calls exec, cannot reach the parent's
  saved state, and the parent returns from its slot, not from the stack;
- `fork` copies the memory, so both sides could return through the stub;
  they return the same direct way, so there is one rule;
- `rt_sigreturn` is never trapped and never patched.

Rules:
- A thread inside a stub is inside the runtime: signal frames (4.4),
  snapshots (9) and debuggers (4.7) see it at its site. glibc's thread
  cancellation depends on this: its handler acts only if the interrupted
  address lies inside the shared cancellable function.
- Reads of code through ptrace or `/proc/<pid>/mem` show the original
  bytes. A program that reads its own code with ordinary loads sees the
  patch (10).
- **A patched page keeps every protection bit of the original.** Debian
  builds arm64 code with branch protection, and ld.so marks such code
  pages with `PROT_BTI` (the reference CPU supports it), under which an
  indirect branch must land on a marked instruction. The anonymous copy
  that replaces a page gets exactly the original's protection, `PROT_BTI`
  included, so the program stays protected as on Linux; the patch adds
  only direct branches, which BTI does not restrict, and the stub reaches
  the runtime with an indirect call whose targets in the runtime start
  with landing marks. `mprotect` is an engine syscall, so the engine
  knows each page's current bits.
- **Addresses in arguments are compared the way the kernel compares
  them.** A program may carry a tag in the top byte of its pointers (arm64
  top-byte-ignore; HWASan, Chrome) after enabling the tagged address ABI;
  the kernel then strips the tag before using an address. The engine does
  the same before testing an address against the runtime's window or a
  stub block.
- **Code that has been written is never executed from its file pages.**
  A library with text relocations (`DT_TEXTREL`, rare and mostly 32-bit)
  is written by ld.so and then made executable again; the kernel refuses
  that for a written file page (verified). `mprotect` adding `PROT_EXEC`
  is an engine syscall, so the engine moves the written pages into an
  anonymous copy at the same address (allowed, verified) and makes that
  executable: what ld.so asked for, done the only allowed way.
- 32-bit ARM code: the trap tells in which instruction set the `svc` ran.
  Sites in ARM (A32) code are 4-byte instructions and are patched the same
  way, with the 32-bit conventions: the syscall number is in r7, the
  stub keeps the stack 8-byte aligned, and a branch reaches 32 MB. Sites in Thumb code are not: a Thumb `svc`
  is 2 bytes and a branch that reaches a stub is 4, and widening it would
  overwrite the neighbouring instruction, which another branch may target.
  Thumb sites trap every time for every trapped syscall, descriptor
  syscalls included (~1 us each).
- Code with no file behind it (JIT output) and the vDSO's rare fallback
  syscalls are not patched; their trapped syscalls trap each time.
Survey of the Debian 13 image: only 4 of 655 aarch64 ELF files contain
syscall instructions in code (libc 411 sites, ld.so 52, static `ldconfig`
122, `sqv` 1); everything else calls libc.

### 4.9 Virtual descriptors
A **virtual descriptor** is a descriptor whose reads, writes and other
operations Ayana must perform because the kernel cannot:
- a generated file whose content changes while the container runs
  (`/proc/<pid>/*`, `/proc/stat`, `/proc/uptime`, cgroup files,
  `/proc/sys` settings) or which can be written. On Linux such a file is
  produced anew whenever it is read from the start: `top` and `ps` keep
  `/proc/stat` open and read it again at offset 0 every second. A copy
  made at open would go stale. The keeper produces the content on the
  first read and on each read from the start, as the kernel's `seq_file`
  does; directories of these backends (`/proc` listings) are virtual
  descriptors too;
- a file that exists only inside an external owner (a file in an ext4 or
  squashfs image, a file of a FUSE server in the container);
- a socket of a nested network namespace (3.5);
- a socket with a receive or send timeout (`SO_RCVTIMEO`/`SO_SNDTIMEO`),
  only in a process that Ayana may stop where Linux would not (9): the
  kernel would restart the timeout after such a stop or return EINTR
  (verified on the device), so the engine keeps the timeout and performs
  the blocking call itself with the remaining time;
- a `signalfd` in a process whose signals carry translated process
  numbers (3.3), so that what it reads is translated.
Generated files whose content changes only on events are not virtual
either: they are real files, written by the keeper when the container
starts and again when the event happens, and opened directly at the
kernel's speed. That covers `/etc/resolv.conf` and `/etc/localtime`
(4.6) and the generated files that most programs read when they start:
`/proc/cpuinfo`, `/proc/version`, `/proc/filesystems`,
`/sys/devices/system/cpu/online` and its neighbours (glibc reads it to
count processors), the read-only `/proc/sys/kernel` values. Files that
Android lets apps read and that show what Linux would show
(`/proc/meminfo`) are passthrough rows. Files of an overlay or of a
storage-framework folder are not virtual either: their owner hands over a
real descriptor (3.1).

**The number belongs to the kernel too.** When the engine creates a
virtual descriptor, the number it returns is held in the kernel by a
placeholder, so the kernel never gives that number to another file and a
program's `dup2(5, 1)` or fork copies it like any descriptor:
- **every placeholder is one end of a socket connected to the
  descriptor's owner**: the owner process of an external file or a nested
  network socket, and the keeper for a generated file (it writes the
  state these files show, 4.5). One kind of placeholder for everything.
  The kernel counts its copies across fork, dup, descriptor passing,
  `pidfd_getfd` and death; when the last copy is gone, whatever the cause,
  SIGKILL included, the owner reads end-of-file and releases the object
  (as FUSE's release on last close; verified on the device). A stray raw
  read or write cannot reach it: the dispatch entries of a process with
  virtual descriptors lead to the engine (below);
- **the placeholder carries only lifetime and readiness**; requests and
  replies travel over the calling thread's own connection to the owner
  (3.1), naming the open file, whose offset the owner keeps, so every
  process holding the description shares the offset, as Linux's open
  file description does. A read of a generated file costs one round trip
  (~16 us on the device) for the first read and for each read from the
  start; the reply carries the whole content, which later reads in the
  same pass take locally. Giving the whole content at once is one of the
  results Linux itself can give (as for a read with a large enough
  buffer);
- **a process knows a virtual descriptor it receives by the socket's
  cookie**, a 64-bit number the kernel gives each socket and never reuses
  (`SO_COOKIE`; device probe R checks that a copy shows the same cookie).
  The shared state maps placeholder cookies to owner and open file, so a
  descriptor arriving by `SCM_RIGHTS`, `pidfd_getfd` or exec inheritance
  is recognised with one `getsockopt` and one lookup, with no table passed
  alongside and nothing done by the process that gave it;
- **readiness is native.** For a socket or a FUSE file that supports
  polling, the owner makes its end readable when data or a connection is
  waiting, so `poll`, `select` and `epoll` work in the kernel,
  edge-triggered and nested `epoll` included. For a regular file the
  owner keeps its end permanently ready, because Linux reports a regular
  file ready for reading and writing at once, and `epoll_ctl` on it
  returns EPERM as Linux does (`epoll_ctl` is an engine syscall). For the
  generated files that Linux lets programs wait on (every `/sys` and
  cgroup file, which report a change as POLLPRI and POLLERR;
  `/proc/<pid>/mounts` and `mountinfo`; `/proc/sys` settings; systemd
  waits on `mountinfo` and `cgroup.events`), the keeper makes the
  placeholder readable when what the file shows changes, and a read from
  the start consumes it. The kernel reports such a placeholder as
  readable, Linux as POLLPRI and POLLERR, so in a process with virtual
  descriptors `poll`, `ppoll`, `select`, `pselect` and `epoll_wait` go
  through the engine, which reports the bits Linux would set (an epoll
  set registers the placeholder for reading in the kernel; nested epoll
  sees "readable" in both);
- **when the keeper dies, its placeholders are reconnected where they
  are used.** The open files they stand for are records in the shared
  state (owner, path, offset, cookie), so nothing about them is lost;
  only the keeper's socket ends close, and the placeholders report a
  hang-up (device probe S: the cookie stays the same). Reads and seeks
  never touch the placeholder, so they simply go to the new keeper over
  the thread's connection. A process that waits on the placeholder sees
  the hang-up in the engine (its waits pass through the engine), asks
  the new keeper for a fresh socket for the same open file, puts it under
  the same number (`dup3`, its own descriptor, in its own context) and
  goes on waiting; a process that receives such a placeholder recognises
  it by its unchanged cookie and does the same. A record whose holders
  have all died is removed when the keeper learns of their deaths (3.6).
  The old keeper dying costs, at most, these reconnections; Ayana keeps
  no store of descriptors (an earlier design kept the keeper's ends in a
  socket queue, from which a closed one can never be removed);
- a socket with a timeout and a `signalfd` stay real kernel objects; only
  their timed calls and their reads pass through the engine.

**Dispatch entries instead of a check.** Each process (precisely: each
address space) keeps its table of virtual descriptors in the runtime's
memory, and its dispatch table (4.8) decides per syscall where a call
goes. Only syscalls whose whole work is moving bytes through a
descriptor can go straight to the kernel: read, write, pread, pwrite and
their vector forms, lseek, fsync, fdatasync, ftruncate, fallocate, the
copy calls (`sendfile`, `splice`, `tee`, `copy_file_range`), and
`sendto`/`recvfrom` without an address. Every other syscall that takes a
descriptor returns or changes something Ayana keeps virtual and always
goes to the engine, decided by the columns of the syscall description
table, not by a list: `fstat`, `statx` and `fstatfs` (identities, modes,
link counts), `getdents64` (the hidden store, 11), `fchmod`, `fchown`,
the xattr calls, `fchdir`, `getsockopt` (`SO_PEERCRED` carries the peer's
process number and identity), `accept`, `getsockname` and `getpeername`
(socket paths inside the container), `recvfrom` with an address, and the
requests of `fcntl` and `ioctl` that carry process numbers (`F_GETLK`,
`F_SETOWN`, `TIOCGPGRP` and the like) while numbers are translated in the
process's namespace (3.3); other `ioctl` requests, the GPU driver's
included, stay direct.
With no virtual descriptor, the byte-transfer entries lead straight to
the gate and the kernel, and descriptor management (close, close_range,
dup, dup2, dup3, fcntl) through a short check that protects only the
runtime's reserved descriptors and the descriptor limit (4.5). When the
first virtual descriptor appears, the engine rewrites these entries to
itself before the program can see the number; when the last one goes, it
rewrites them back. No test runs on the hot path; this is what the kernel
calls a static key. With the entries switched, the engine looks the
descriptor up in its table and sends real ones straight on; it sees
every `dup` and `close`, so the table always matches the kernel's, and
FUSE's flush on every close is sent. Device probe L measured the indirect
call on the phone: within noise of a direct syscall.

Rules:
- Calls that create descriptors from other processes' descriptors
  (`recvmsg` with `SCM_RIGHTS`, `pidfd_getfd`, `accept` on a nested
  socket) are engine syscalls, so a virtual descriptor arriving in a
  process without virtual descriptors switches its entries first.
- **Opening `/proc/<pid>/fd/N` (and `/dev/fd/N`, `/dev/stdin`) reopens
  the object behind the descriptor**, as Linux does, never a file found
  by the text of its name: bash's `<(command)` hands a program
  `/dev/fd/63`, a pipe, and a deleted file has no name at all. For a real
  descriptor the engine opens the real `/proc/<real pid>/fd/N`, which the
  kernel reopens (a pipe and a deleted file: device probe R); for a
  virtual one the owner opens a new description of the same object.
- A virtual descriptor that survives `execve` is listed in the token
  (4.5) by number and cookie, so
  `echo 100M > memory.max` (bash moves the cgroup file to descriptor 1 and
  starts `echo`) writes through the engine in the new program. A program
  that inherits none starts with the fast entries.
- A `vfork` child shares its parent's memory but not its descriptor table;
  the entries are recomputed for the parent when the `vfork` returns. A
  process created with shared memory but separate descriptor tables keeps
  the entries switched while any of those tables holds a virtual
  descriptor.
- Copying between a virtual and a real descriptor (`sendfile`, `splice`,
  `copy_file_range`, `tee`) is performed by the engine with reads and
  writes; `ioctl` on a virtual descriptor answers as the kernel would for
  that kind of file (ENOTTY for terminal requests on a regular file).
- Mapping a file of an external owner: the owner keeps one memfd per file
  (per inode, not per open: two programs that open the same file
  separately and map it must see each other's writes, because Linux's
  page cache belongs to the inode), filled from its storage and shared by
  every process that maps the file, so mappings in different processes
  see each other's writes at once, as a page cache does. While the memfd
  exists it is the file's content: the owner serves `read` and `write` of
  that file through it too, so a write through a descriptor and a mapping
  never disagree. Written pages go back to the owner's storage at
  `msync`, unmapping and last close, as FUSE's writeback does. Executing a
  program or library from such a file maps the same memfd (executing from
  a memfd is allowed, verified). The memory cost of mapping a very large
  file is listed in 10.
- inotify and fanotify watches on files of `external` backends are served
  by their owner, and on files of `generated` backends by the keeper, the
  writer of the state they show (3.1); each emits the events the kernel
  would. An inotify descriptor with such a watch is a virtual descriptor
  served by the keeper, which also holds a real inotify descriptor for the
  same program's watches on real files and merges the two streams in
  order.

--------------------------------------------------------------------------
## 5. Engine boundary

The engine is one component with a fixed interface, so it can be written in
any language that compiles to machine code without a runtime (C now, Reca
possible). It is built into two places: the runtime, where it serves the
program's own syscalls from both entry points (trap and dispatch table),
and the keeper, where it does the work that is done from outside a
process (state writes, death cleanup, snapshots).

```
/* In every container process (the runtime). */
/* One syscall of the current thread, from a trap or a dispatch entry.
 * site: address of the program's syscall instruction (signal frames,
 * seccomp_data, restarts). Process and thread creation, exec and exit
 * are syscalls too: the engine performs them, and children start in the
 * runtime, never returning through the caller (4.8). */
long ayana_engine_syscall(struct ayana_thread *t, long nr, long args[6], unsigned long site);
/* Start of a program after exec: the token descriptor names container,
 * namespaces, credentials and inherited virtual descriptors (4.5). */
void ayana_engine_init(struct ayana_thread *t, int token_fd);
/* A signal for the program: virtual disposition, frame building (4.4). */
void ayana_engine_signal(struct ayana_thread *t, int sig, siginfo_t *si, void *uctx);
/* Restore of a process from a snapshot (9), in the restored process. */
long ayana_engine_restore(struct ayana_thread *t, int reader_fd);

/* In the keeper. */
/* One request to change the shared state (4.5), from any process. */
long ayana_keeper_request(struct ayana_state *s, const void *req, void *reply);
/* Cleanup at the exit stop of a traced process (3.6); mem reads its memory. */
void ayana_keeper_cleanup(struct ayana_state *s, struct ayana_mem *mem);
/* Save one frozen process (9); mem reads its memory and runtime records. */
long ayana_keeper_save(struct ayana_state *s, struct ayana_mem *mem, int writer_fd, int incremental);
```

The interface is internal (patched sites reach the engine through stubs
and the header page that the runtime generates itself, 4.8), so it
carries no compatibility promise. What must stay readable across app
versions is the snapshot format (9) and the header page layout (4.8).
The keeper reads a frozen process's runtime records with the same code
that wrote them, because the keeper and the runtime always come from the
same app version.

Constraints on the engine, and why:
- **No libc and no program memory.** The engine runs inside every kind of
  program: many have no malloc at all (static Go programs, programs without
  libc), others use a different one, and a trapped syscall can come from
  inside the program's own allocator while it holds its lock, so calling it
  again from the same thread would deadlock. The engine brings its own.
- **Its own allocator, which is safe because nothing re-enters it.** A trap
  happens only when the program makes a syscall, and the runtime's own
  syscalls go through the gate and never trap, so no trap can arrive while
  the engine is working. Asynchronous signals that arrive while the engine
  is working are deferred (4.4) and delivered when it leaves. So the engine
  can allocate freely: per-thread arenas for per-call work, a
  process-wide arena behind a lock for caches. After `fork` the child
  keeps only the forking thread's arena; a process-wide arena whose lock a
  vanished thread held is dropped as a whole (it holds only caches, which
  are rebuilt). Earlier versions of this design forbade any heap; that rule
  came from assuming the engine could be interrupted and re-entered at any
  point, which the deferral rule removes.
- **Never hold a lock across a blocking syscall.** Blocking syscalls are the
  only points where the engine can be interrupted by a program signal
  (4.4); holding nothing there makes leaving the runtime at that point
  always safe. This is the Linux kernel's own discipline (kernel code may
  not sleep while holding a spinlock, and signals interrupt only sleeping
  syscalls), not an extra rule; the engine's lock functions check it in
  test builds, so a violation fails the tests instead of relying on care.
- **Deferral is what the kernel does too**: a signal that arrives while the
  kernel works on a syscall is delivered when the syscall returns. Without
  a pending signal the cost is one flag check at the runtime's exit.
- **Program memory is touched only through two guarded copy functions**
  (reading arguments such as paths, writing results such as `stat`
  structures), as the kernel's `copy_from_user`/`copy_to_user`. A program
  may pass a bad pointer (`stat(NULL, ...)`, configure tests do it on
  purpose); Linux answers EFAULT and the program goes on. The runtime keeps
  real handlers for SIGSEGV and SIGBUS (the program's own dispositions for
  them are virtual, 4.4); a fault whose address lies inside the two copy
  functions makes the copy return EFAULT and the syscall fail with EFAULT,
  at no cost when nothing faults. All copying happens before the engine
  takes any lock. Any other fault is the program's and gets the program's
  disposition (its handler, or death by the signal).
- **State shared between processes stays in fixed cells** (4.5), not in an
  allocator, and is written only by the keeper: that is required by crash
  safety across processes, not by memory management.
- Runs on the runtime stack (per thread, with a guard page); its heap and
  stacks lie in the runtime's window (4.5).
- Kernel access only through the gate function it is given.
- Behaviour defined by tables (syscall descriptions, mount table, profile).

--------------------------------------------------------------------------
## 5a. Distribution profile

What a distribution needs beyond the image, as data:
- user database entries so names resolve (root, the default user);
- `/etc/resolv.conf` (the DNS proxy, 3.5), `/etc/hosts`, `/etc/hostname`,
  `/etc/localtime` (following the Android time zone), written by the
  keeper as real files (4.6);
- the init choice: none (sessions only) or a real init as virtual pid 1
  (systemd runs unmodified on the emulated cgroup, mount, pid and notify
  interfaces, plus `/dev/kmsg`, `/dev/console` and an empty device-event
  netlink socket, without which it waits for devices that never appear);
- environment defaults (PATH, LANG, TERM, `DEBIAN_FRONTEND` for
  non-interactive runs); the Android environment is never passed through;
- the default user: a normal user with sudo (see 7);
- the apt hook for the storage check (6).

--------------------------------------------------------------------------
## 6. Bridge (Android side, Kotlin) and helpers

- Events and data from Android APIs go to the keeper, never into the
  container's files directly (the app does not know the container's
  layout): the time zone, network changes, and DNS answers through
  `DnsResolver.rawQuery` for the keeper's DNS proxy (3.5; the keeper
  process runs the Android runtime for its foreground service anyway).
- Storage: one number shown to the user (available space). Before package
  installs an apt hook compares apt's own size estimate with the space
  Android can provide and stops with a notice in Ayana if it does not fit; a
  watcher warns when space runs low.
- Memory pressure: the bridge polls available memory against Android's
  low-memory threshold (`ActivityManager.MemoryInfo`; `/proc/meminfo` is
  readable, the kernel's pressure file is not) and triggers snapshots (9)
  when it approaches the threshold. It also shows the container's memory
  use.
- Lifecycle: foreground service in each engine process; automatic wake lock
  while the container works (9); first-run guide to
  the notification permission, the battery optimization exemption and the
  developer option "Disable child process restrictions".
- Files: optional "all files access" permission; when granted, shared storage
  is a `passthrough` row (default `/sdcard`). Which folders appear is decided
  by the mount table.
- Display: a Wayland compositor in the app (X programs through Xwayland).
  GPU: Vulkan calls forwarded to Android's own Vulkan driver by a helper
  (works on every device; OpenGL on top through Zink); where the device's
  GPU kernel driver is reachable from the app and Mesa supports it, Mesa
  drives it natively (a profile row per GPU family). On the reference device
  (Adreno) `/dev/kgsl-3d0` opens from the app, which is the device node
  Mesa's Adreno Vulkan driver uses; DRI nodes are denied. Both drivers are
  supplied by Ayana, not by the distribution (the distribution's own Mesa
  stays untouched, A1): their manifests sit in `/etc/vulkan/icd.d`, which
  the Vulkan loader reads before the distribution's directory. A driver is
  loaded by the container's own loader, so it must be built for the
  image's C library (glibc for Debian, musl for Alpine; a library built
  for Android's own C library cannot be loaded there). The forwarding
  driver is small and ships in the app, one build per C library. Mesa's
  Adreno driver is large and useful only on Adreno phones, so it is
  downloaded on first use, built for the image's C library, into the
  app's files and mapped from there (mapping a file written whole and
  then left unmodified as executable is allowed, device probe 3; Ayana's
  code cache relies on the same). Both reach the container through a
  fixed mount row. No environment variable selects them (`VK_DRIVER_FILES` would
  hide drivers the user installs, such as lavapipe). How the native
  driver's frames reach the screen (imported into an Android buffer, or
  copied once per frame) was measured by device probe N: a display
  buffer's memory (two dma-buf descriptors) is accepted by the Adreno
  driver the way Mesa imports memory, so Mesa renders straight into the
  buffers the screen shows, without a copy.
- Audio: a PulseAudio/PipeWire-compatible server in a helper, output and
  input through AAudio.
- Desktop integration: clipboard, opening URLs and files (`xdg-open` ->
  Android intent), notifications (`notify-send` -> Android notification).
- The bridge's sockets live in app-private storage; no other app can reach
  them.
- Image download: the bridge fetches layers from the OCI registry (Android's
  HTTPS stack); the image manager helper extracts them, applying OCI
  whiteouts and writing ownership into xattrs.

--------------------------------------------------------------------------
## 7. Product decisions

- Supported devices: Android 12+ with kernel 5.10+ (needed: `openat2`,
  seccomp tags, `clone3` semantics). No fallback code for older kernels.
- Images are downloaded on first start from an OCI registry; Debian stable
  is the default. Any image works, whatever its libc (4.8).
- An app update stops all container processes (Android behaviour). An app
  gets no notice before an update (store auto-updates included), so no
  snapshot can be taken at that moment: the periodic snapshot is what
  survives, and sessions are restored after the update (9). Onboarding
  mentions that auto-update can be turned off for Ayana.
- **Session restore** works on every device, with or without snapshots
  (9): after the app was killed or updated, Ayana reopens the terminals
  with their scrollback and working directories, starts each container's
  init again (systemd brings its services back up, as after a reboot of
  a Linux machine) and reruns what the user marked to start with the
  container. What lived only in memory is lost there, as on a Linux
  machine that lost power; tools built for that keep their own journals
  (vim's swap files, dpkg's journal, build caches).
- Foreground service type: `specialUse` (a terminal running user programs
  fits no other type; it has no daily time limit, unlike `dataSync`).
  Android 13+ asks for the notification permission; onboarding asks for it.
- The platform's blocked-syscall list differs per device; it is measured on
  first start (~1 s) and again whenever the Android build fingerprint
  changes. The same pass measures the address space layout (4.5) and the
  GPU path (6).
- Default user in a container: a normal user (uid 1000) with sudo, as on a
  desktop Linux; root is one `sudo -i` away. sudo asks no password by
  default (the Android sandbox is the real boundary); a password can be set.
- No distribution package is rebuilt or modified; patched code exists only
  in memory and in Ayana's cache (4.8).

--------------------------------------------------------------------------
## 8. Observation surfaces

What a program can inspect, and where each answer comes from. All are
virtual (principle 11); nothing shows the runtime.

| Surface | Answer |
|---|---|
| `/proc/<pid>/maps`, `smaps`, `numa_maps`, `map_files` | generated: the runtime's window and the stub blocks removed, runtime-mapped program files under their virtual paths, a mapped hard-linked file under the name it was opened by (below) |
| `/proc/<pid>/status`, `stat` | generated: virtual numbers, `Seccomp`/`Seccomp_filters` as the program set them, `TracerPid` virtual, signal masks virtual, `NSpid` |
| `/proc/<pid>/exe`, `cmdline`, `environ`, `comm`, `auxv` | from the runtime's record of the program |
| `/proc/<pid>/fd`, `fdinfo` | reserved descriptors removed; virtual descriptors shown as the files they stand for; paths reverse-translated; a hard-linked file (11) under the name it was opened by, not its hidden store entry: the engine records the name at open and at mapping, and keeps the process's descriptor-management entries switched (4.9) while it holds such a descriptor, so the name follows every `dup` and `close` |
| `/proc/<pid>/limits`, getrlimit | the program's own `RLIMIT_NOFILE` (4.5) and `RLIMIT_CPU` |
| `/proc/<pid>/mountinfo`, `mounts`, `cgroup`, `ns/*`, `root`, `cwd` | from the namespace objects |
| `/proc/<pid>/task/` | the program's threads (the runtime has none of its own) |
| `/proc` system files (`stat`, `uptime`, `loadavg`, `meminfo`, `cpuinfo`, `version`, `net/*`, `sys/*`) | generated or passthrough per row |
| rt_sigaction, sigprocmask, sigpending, sigaltstack | virtual signal state (4.4) |
| the frame a signal handler receives (ucontext: registers, interrupted address) | built by the trampoline as the kernel would build it (4.4) |
| being frozen for a snapshot | nothing: no program code runs, and interrupted waits continue (9) |
| ptrace (strace, gdb, ltrace) | virtual ptrace (4.7) |
| process_vm_readv of another process | real memory; the runtime's window and stub blocks read as unmapped |
| program code bytes (ptrace, `/proc/<pid>/mem`) | the original instructions; patched sites are shown unpatched (4.8) |
| getauxval, vDSO | as the kernel would give; virtual vDSO only with a clock offset |
| `uname`, hostname | UTS namespace |
| Timing | not virtualized: a trapped syscall is measurably slower (10) |

--------------------------------------------------------------------------
## 9. Survival: snapshots and restore

Like a saved game: Ayana periodically writes the state of every running
container process to disk and, after Android has killed the app, loads the
last save.

**Snapshots are a separable layer.** Nothing else in Ayana depends on
them: a container works the same with them off, and a container with
them off pays nothing for them. They are switched per container, and they
exist only on devices where the platform census finds what restore needs
(pointer authentication switched off, below); elsewhere, and with them
off, Ayana restores the session instead (7): terminals and their history,
working directories, services started again. What the layer switches on
in a container that uses it is named where it applies: waits performed by
the engine (below), sockets with timeouts as virtual descriptors (4.9),
the record of disk changes (below).

**Linux stops a process only where Linux would.** Ayana stops processes
for its own reasons in two places: snapshots, and the cgroup freeze and
`cpu.max` it emulates (3.4). Only processes subject to one of them get
the engine-performed waits described below (their dispatch entries are
switched, 4.8); every other process waits in the kernel directly. A
debugger's stops need nothing: Linux shows the same effects under a real
debugger.

- **Freezing**: the keeper stops every thread of the container's processes
  with `PTRACE_INTERRUPT` (after `PTRACE_SEIZE` for processes it does not
  already trace, 3.6), reads registers and memory from outside (`process_vm_readv`,
  `pidfd_getfd` for descriptors) and resumes them (detaching from those it
  attached only for the snapshot). Its per-thread reason sets (3.6) keep a
  thread that was stopped before the freeze (Ctrl-Z, a debugger) stopped
  after it. One tracer stops all of them, so the
  snapshot is consistent across the whole container and all its engines.
  A catchable signal is not used: a handler running in the program makes
  `poll`, `select`, `epoll_wait`, `nanosleep` and others return EINTR,
  which the program would see.
- **Exactness of a stop**: a ptrace stop runs no program code, and most
  sleeping syscalls continue transparently afterwards (`nanosleep`,
  verified on the device). Some do not: `epoll_wait` returns EINTR, and
  `poll` and `select` extend their timeouts by the length of the stop
  (device; on the host `poll` was exact, so this also differs by kernel;
  Linux documents the same for stop signals). Therefore, in processes
  that Ayana may stop, **blocking waits are carried out by the engine**: `epoll_wait`/`pwait`,
  `select`/`pselect`, `ppoll`, `poll` with a non-zero timeout, `nanosleep`,
  `clock_nanosleep`, futex waits, `sigtimedwait`. The engine knows their
  original arguments and deadline; when its own stop interrupted one, it
  continues with the remaining time, invisibly; when a program signal did,
  the kernel's rules apply (4.4). The same knowledge makes a wait exact
  after a restore. Waits reach the engine through patched sites (4.8)
  without a trap. Reads and writes without a timeout continue
  transparently after a stop (pipes and sockets, verified on a host);
  sockets with a timeout are virtual descriptors handled by the engine (4.9).
- **What is saved**, per process: memory (private mappings by content,
  shared and file mappings by their backing objects, unlinked files by
  content), registers of every thread, descriptor table (files by virtual
  path, offset and flags; pipes, socket pairs and unix sockets between
  container processes with their unread data; ptys with their terminal
  session; epoll, inotify, signalfd, timerfd, eventfd sets; listening
  sockets), signal state, credentials, namespaces, cwd, root, timers,
  virtual numbers. The shared state file is already on disk.
- **Incremental**: after the first full snapshot only pages changed since
  the last one are written. Changes are found by hashing every page while
  the container is stopped and comparing with the hashes stored in the
  previous snapshot. This touches nothing in the running program. Kernel
  change tracking is not available to apps on the reference device
  (soft-dirty bits absent, userfaultfd without write-protect), and tracking
  by write-protecting pages was rejected: it is visible (page permissions in
  `maps`), collides with programs that use SIGSEGV themselves (JVMs, JITs)
  and costs ~8 us on the first write to each page.
- **When** (by activity, not by a clock): the engine knows when the
  container is active (processes starting and ending, terminal input, CPU
  time of its processes). A snapshot is taken when a wave of activity has
  settled (a few seconds of quiet) and enough time has passed since the
  last one; immediately when the app goes to the background (the moment
  before Android usually kills, and the most reliable trigger: polling
  memory often loses the race with Android's killer); on memory pressure;
  and by a safety period while the container works without pause (a user
  setting from a few seconds to several hours, or off; default 5 minutes).
  An idle container takes no snapshots and costs nothing. Snapshots taken
  at quiet moments find most files closed, so most processes resume
  instead of restarting. The bridge shows the cost (size, pause, data
  written per hour, which matters for flash wear).
- **Pause**: the container stays stopped only while pages are hashed (~5-6
  ms per 100 MB on the device) and the changed ones are copied to a buffer;
  they are written to disk after the container runs again. Only under
  memory pressure, when there is no memory for a buffer, is writing done
  during the stop. To the programs a pause of a few milliseconds is
  indistinguishable from the scheduler giving the CPU to another process,
  which happens all the time on any Linux: waits keep their deadlines (the
  engine performs them) and at most wake a few milliseconds late. The
  pause is shown to the user.
- **Memory Android has swapped out.** Android compresses idle memory
  into RAM-backed swap all the time (an idle engine process: 34 MB
  swapped of 60 MB). Reading a swapped page brings it back: 128 MB took
  136 ms on the device against 17 ms resident (probe O), so a container
  with swapped memory would stay stopped many times longer, and the
  snapshot would raise memory use, possibly at the very moment memory
  runs short. The page map only says that a page is swapped, not which
  slot holds it (device: the location is hidden from apps), so an
  unchanged swapped page cannot be recognised without reading it. Hence:
  before freezing, the keeper brings the swapped pages of the container's
  processes back by reading them from outside (`process_vm_readv`) while
  the processes still run; during the freeze it hashes them at memory
  speed (pages swapped out again in between are still read, only slower,
  so nothing is ever skipped); and at the end of the freeze it rings
  each process's doorbell (4.8) with the ranges to give back, so that
  after the resume the process itself pages them out (`MADV_PAGEOUT`) and
  memory use returns to where Android had put it. Asking the kernel
  directly (`process_madvise` from the keeper) is refused to apps (device
  probe P: EPERM). Reading from outside brings pages back (device probe Q:
  16 MB in 21-28 ms). Running `madvise` inside a stopped thread through
  ptrace worked in probe Q and is not used: a thread stopped inside a
  sleeping syscall has a restart pending, which replaced registers would
  disturb. When memory is short the keeper does not bring pages back
  before the freeze at all; it reads them during the freeze, and the
  doorbell gives them back right after.
- **Storage**: zero pages are not written; other pages are compressed with
  a fast compressor. The last complete snapshot plus one in progress; the
  switch is atomic, so a kill during writing leaves the previous one
  intact. Before writing, the expected size is checked against free space;
  if it does not fit, the snapshot is skipped and the user is warned
  (phones often have little free space: ~1.2 GB on the reference device).
- **Format across app versions**: a snapshot must restore after an app
  update, and the update replaces the runtime. So neither the runtime's
  range nor patched code and stubs are saved as memory: the runtime's state
  (virtual credentials, signal dispositions, descriptor records,
  namespaces) is written in a versioned format that newer runtimes read,
  and at restore the new runtime maps its own patched code at the same
  addresses (the patch changes instructions only in place).
- **Threads inside the runtime**: a frozen thread may be inside the runtime
  (a stub or the engine). A thread in a blocking operation the engine
  performs (a wait, a blocking open, connect, lock or wait for a child) is
  saved as "about to perform this syscall at its site", with its deadline;
  at restore it performs it again with the remaining time. Any other
  runtime work is short and never waits, so the freeze lets such a thread
  run to the boundary first: the keeper sets a "stop at the boundary" bit
  in the word every runtime exit already checks for deferred signals
  (4.4), and releases all threads that were caught inside the runtime at
  once (one of them may hold a runtime lock another needs; runtime locks
  are never held across waits, so together they always finish). Each
  stops itself at its exit, before returning to the program, by sending
  itself a stop that the keeper, as tracer, receives and holds. The snapshot never contains a half-done
  runtime operation; shared tables are taken from their active copies.
- **Restore**: an engine recreates the process tree in order (parents before
  children, sessions and process groups), maps memory, recreates
  descriptors and threads, and resumes. Real numbers are new; virtual ones
  are kept (3.3). A process group or session whose leader is already gone
  still has to exist in the kernel for job control (the terminal's
  foreground group, `kill(-pgid)`), and the kernel creates a group or
  session only around a process that leads it. So restore starts a
  short-lived stand-in process for each missing leader: it creates the
  session or group, the members are created inside it, and the stand-in
  exits, leaving the group as Linux would have it after its leader's
  death. Its real number is the group's real id; the virtual id is the
  saved one.
- **What a new exec gives a restored process that the old one did not
  have**, and how restore undoes it. The restore code runs from the
  runtime's window, which lies at the same address in every process (4.5),
  so it can clear the new process's own stack and mappings away before
  laying the saved memory out at its old addresses.
  - **Pointer-authentication keys.** Debian builds arm64 code with return
    address signing, and the reference CPU checks it: every saved stack
    holds return addresses signed with the old process's secret keys, a
    new exec gets new random keys, and a value signed in one exec kills
    the process that checks it in another (device probe P). The kernel
    lets no app read or set another process's keys (the ptrace interface
    for that exists only in kernels built for checkpointing: EINVAL on
    the device). So in a container with snapshots the keys are never
    used: the runtime switches them off at every exec before the program
    starts (`PR_PAC_SET_ENABLED_KEYS`; the kernel switches them on again at
    each exec), and the signing instructions then leave addresses
    unchanged. Verified on the device (probe R, after a bug in probe Q
    was fixed): switching the keys off is accepted, a pointer signed with
    them off stays unchanged, and it is valid in a new exec. The kernel
    refuses the call only on a CPU without pointer authentication or for
    a 32-bit thread (its source), where there is nothing to switch off. The container's CPU accordingly has no
    pointer authentication: the capability bits in the auxiliary vector,
    `/proc/cpuinfo` and the `PR_PAC_*` requests say so, as on any arm64 CPU
    without it, where Debian's code runs the same way. The one place the
    real CPU shows through is listed in 10. Containers without snapshots
    keep the keys, as on Linux.
  - **The vDSO's address.** glibc keeps the addresses of the vDSO's
    functions, and a thread may be frozen inside the vDSO, so the
    restored process needs the vDSO where the old one had it. The new
    process's vDSO and its data page are moved there (`mremap`; verified
    on the device: the moved vDSO answers `clock_gettime`). If the kernel changed since the snapshot (a system update),
    the functions may sit at other offsets, so the runtime's own vDSO
    image (3.4) is placed there instead, with the old entry points calling
    the new vDSO.
  Android does not let an app start a foreground service
  from the background, so restore starts at once where Android allows it
  (the app visible, a sticky service restart) and otherwise when the user
  next opens Ayana.
- **Consistency with files**: the disk is never rolled back; whatever was
  saved stays saved. A restored process must not disagree with its own
  writes: on Linux a process never forgets what it did. Two records cover
  everything a process can do to files:
  - files it holds open for writing, or mapped shared and writable, at the
    moment of the snapshot: their ctime and size are saved with it (a
    database writing through a shared mapping after closing its descriptor
    is covered by the mapping);
  - one number per process, in its own runtime memory: the generation of
    the last snapshot after which the process changed the disk through a
    path (opening a file for writing, not append-only; creating, removing,
    renaming, linking, changing modes, owners or times). The engine sees
    all of these (they are engine syscalls) and, at the first of them
    after a snapshot, copies the current snapshot generation from the
    shared state into it. The keeper reads it during the freeze, as it
    reads the rest of the process: equal to the generation being saved
    means "changed the disk since the last snapshot". Nothing is cleared
    or written by anyone else; no lists, no allocation.
  Two kernel details decide whether the first record is exact:
  - **a write through a page that is already dirty does not change the
    file's ctime** (device probe M; on a host: no change; a write after
    the page was written back changes it), because the kernel updates the
    time only when a clean page is first written. So for files mapped
    shared and writable, the snapshot also keeps a hash of every page of
    the mapping that is in memory, and the restore compares them with the
    file: any difference means the file changed. Pages not in memory at
    the snapshot can only be changed afterwards through a fault, which
    does update ctime;
  - **file times have the coarse clock's resolution** (a few
    milliseconds), so a write in the same tick as the recorded ctime would
    leave it unchanged. The keeper resumes the container no earlier than
    the next tick of that clock after the freeze began (usually already
    past, since the freeze takes about as long); every later write then
    sets a later time than any recorded one.
  At restore, for each process:
  - it did not change the disk and none of its saved files changed: it
    resumes exactly (changes by other processes are the world moving on,
    which Linux allows at any time);
  - it did not change the disk and only append-mode files changed, and
    every process that wrote them resumes too: they are truncated back to
    their snapshot size, which undoes exactly the appends that the resumed
    processes will redo;
  - otherwise it is restarted as after a crash (the state every program
    already handles), its files stay as they are, and the user is told.
    Restarting where resuming would have been safe (a file opened for
    writing but not written) is allowed; resuming where it is not, never.
  Processes linked by pipes or sockets to a restarted one see it end, as
  they would on Linux.
- **Restore order**: Ayana's own helpers first (network helper, FUSE owners
  of active external mounts), mounts re-established, then container
  processes, parents before children, with virtual descriptors re-opened
  through their owners by virtual path.
- **Connections to the outside are not restored**: sockets to the network,
  and also a process's connection to the display, audio or the GPU device.
  GPU memory and driver state live in the phone's kernel and cannot be
  saved, and Ayana's display and audio servers restart with the app.
  Programs holding such a connection are restarted instead of resumed (10).
- **What cannot come back**: network connections to the outside world
  (closed, as after a network loss; programs reconnect).
- **Wake lock**: Android lets the CPU sleep with the screen off even with a
  foreground service, which pauses long builds and servers. The same
  activity detector holds a partial wake lock while the container works and
  releases it, after a final snapshot, when the container is quiet. A
  setting chooses automatic (default), always or never.

--------------------------------------------------------------------------
## 10. Remaining seams

Exact extent of everything that still differs from Linux. Each is outside
the container's control or has no emulation that would be correct.

- Android killing the whole app, or an app update, loses the work since the
  last snapshot.
- A process restored from a snapshot is restarted instead when it changed
  files after the snapshot, or when it held a connection to the display,
  audio, the GPU device or the network outside (9).
- A fixed mapping requested inside the runtime's window (4.5) fails with
  ENOMEM. Over a stub block it succeeds; the sites that used the block
  then trap (4.8). To hand the block over, the keeper briefly stops the
  process's threads that are not asleep; a thread that enters a sleeping
  syscall in that very instant sees what a stop does to it (an EINTR from
  `epoll_wait`, a slightly longer `select`), once.
- A program's own seccomp sandbox (4.2) does not hold against code that
  jumps into the runtime's gate on purpose, because the gate must be
  allowed for Ayana to work; an exploit inside a sandboxed renderer could
  use it. Ayana's protections are against accidents, not attacks (A3).
- If Android kills the keeper and, in the same moment, a process that
  holds a robust mutex in memory shared with others dies from outside (or
  the keeper dies together with an engine), its robust list is not walked:
  only a tracer can read a dead process's memory, a process can have only
  one tracer, so no second keeper can stand by; the window is the
  milliseconds until an engine takes over (2.2). Semaphore undo values,
  attachments and queue registrations are not affected: they are in the
  shared state, and the next keeper finds every death (3.6).
- A program that reads the CPU's identification registers itself (the
  kernel answers those instructions directly) sees pointer authentication,
  which the container's CPU otherwise does not offer (9).
- A program that reads its own machine code with ordinary memory loads sees
  the patched syscall sites (4.8); debuggers and `/proc/<pid>/mem` see the
  original.
- Timing: trapped syscalls are slower, which a program can measure.
- A remapped port (3.5) is seen with its real number by other apps and
  other devices: a client that binds a privileged source port for a
  remote server that checks it (NFS's "secure" ports, rsh) is seen
  with a high port there.
- Packet-level netfilter rules in the container's first network namespace
  (rate limits, packet mangling) do not apply: its sockets are the app's
  real sockets, whose packets Ayana never sees. Rules that decide
  connections are enforced (3.5); nested namespaces have full semantics.
- Mapping a very large file of an external owner (an ext4 or squashfs
  image) holds it in memory while it is mapped (4.9).
- Hardware Android does not give apps (`/dev/kvm`, raw USB without the
  Android permission flow, kernel modules with real effect) is absent;
  modules load with virtual success and no effect.

--------------------------------------------------------------------------
## 11. Emulation of what the kernel lacks

| Missing | Emulation |
|---|---|
| `chroot` (killed by platform) | per-process root: the in-root base of the process changes |
| `unshare`, `setns`, namespace clone flags (user namespaces EINVAL) | virtual namespace objects (3) |
| robust futex list (`set_robust_list`, killed) | recorded per thread; walked at thread exit and, for processes with shared state, at every death (3.6) |
| `rseq` (killed) | ENOSYS: pure optimisation, libcs run without it |
| uid/gid/capability changes (setuid family, setgroups: killed or EPERM) | virtual credentials (3.2) |
| SysV IPC, POSIX message queues (killed) | keeper objects; SysV shared memory as files mapped directly (3.4) |
| `accept` (killed) | `accept4` with flags 0 |
| `sethostname`, `setdomainname` | UTS namespace |
| `clock_settime`, `settimeofday`, `adjtimex` (killed) | virtual clock offset and vDSO (3.4) |
| `mount`, `umount2`, new mount API (killed) | mount table rows (3.1) |
| cgroup filesystem | generated cgroup v2 with enforced limits (3.4) |
| `syslog` (dmesg) | generated, Ayana's own log |
| kernel modules, kexec, swap, reboot, acct, quotas (killed) | virtual success; reboot/poweroff restart or stop the container |
| `io_uring_*` (killed) | ENOSYS: libraries fall back to ordinary I/O |
| `futex_waitv` (killed) | emulated over ordinary futexes |
| memory policy (`mbind` family), `kcmp`, fanotify, keyrings, `memfd_secret` (killed) | emulated where a program can observe a difference (keyrings, kcmp, fanotify over inotify); neutral success for pure placement hints (mbind) |
| Hard links (EACCES in app storage) | content stored once in the hidden store (`/.ayana`); every name is a symlink to it, presented as a regular file with the right link count in every operation (stat, lstat, readlink, readdir `d_type`, opens with `O_NOFOLLOW`, `RESOLVE_NO_SYMLINKS`, `AT_SYMLINK_NOFOLLOW` calls); the store is hidden from listings. The first link turns a file into a store entry in one atomic step: a symlink to itself is prepared at the store name and the two names are exchanged (`renameat2` `RENAME_EXCHANGE`; verified on the device), so the file never disappears. The link count lives on the store entry; a kill between steps can only leave it too high, and the start-of-container check recounts store links (one pass over symlinks into `/.ayana`) and removes orphans before any program runs. Link counts and store removals are changed only by the keeper, on request, so two processes linking and unlinking the same file at once (pnpm, cargo, git) cannot lose an update. Every store link's target begins with the container's store prefix, which carries a random per-container token; the engine recognises a store link by that prefix wherever it meets one and opens the entry through its descriptor of the container's store, so names keep working inside a chroot (debootstrap, podman), where the kernel would read the absolute target inside the chroot. `O_TMPFILE` (an unnamed file that `linkat` may give a name later; git, dpkg and systemd use it) is a hidden file in the store from the start: `linkat` names it like any store entry, and if no name is ever given it is removed when its last descriptor is closed: a process holding one has its descriptor-management entries switched (as for hard-link names, 8), so every `close`, `dup` and inheritance is seen, and the keeper counts the holders, also learning of deaths (3.6); the start-of-container check removes leftovers |
| Syscalls the platform kills (SIGSYS) | per the syscall table: emulated, or ENOSYS where every program has a fallback |
| `clone3` | ENOSYS (4.5) |
| `/proc` entries denied | `generated` backend (8) |
| `PR_SET_DUMPABLE` (passing 0 would lock out the keeper) | virtual flag (3.2) |
| `/dev/kmsg`, `/dev/console`, device-event netlink (systemd waits for them) | generated: the container's log, the session's terminal, a socket that reports no devices |
| user memory faults in syscall arguments | guarded copies answer EFAULT (5) |
| binfmt_misc | exec rules table: registered interpreters (qemu-user, box64, wine) are run by the runtime's exec path |
| FUSE, loop and image mounts | `external` backend: the FUSE protocol, served by FUSE servers in the container or shipped with Ayana (3.1) |
| netlink route/link, netfilter | synthesized and per-namespace rules (3.5) |
| raw ICMP | ICMP datagram sockets (3.5) |

--------------------------------------------------------------------------
## 12. Verified on device

| Fact | Result |
|---|---|
| exec from app data | denied; from native lib dir: allowed |
| mmap PROT_EXEC of unmodified data file | allowed; of a written private mapping: denied |
| anonymous RWX / memfd exec (JIT) | allowed |
| user namespaces | unavailable (EINVAL) |
| own seccomp filter | installable, inherited |
| trap data with stacked filters | newest filter wins; own data over platform |
| `openat2 RESOLVE_IN_ROOT` | works, `..` cannot leave root |
| xattr `user.*` on files and directories | works (up to 4 KB values); not on symlinks |
| hard links | denied |
| SysV shm | killed by platform filter |
| pty with controlling terminal | works |
| unix sockets (path, abstract) | work |
| shared futex across processes | works |
| inotify, O_TMPFILE, child subreaper | work |
| ptrace of own child, process_vm_readv | work |
| PI futex owner killed by SIGKILL | waiter gets the lock with owner-died set |
| pidfd_open | reports death |
| ptrace exit event after SIGKILL | stops, memory readable |
| what a tracer sees of a trap | entry, fake exit, SIGSYS, `rt_sigreturn`, gate syscall |
| raising own `oom_score_adj` | allowed |
| catchable parent-death signal | delivered |
| cleanup in a handler, then default death | parent sees "killed by signal" |
| soft-dirty bits | absent |
| userfaultfd | available, without write-protect |
| first write to a write-protected page (SIGSEGV + mprotect) | ~7.9 us |
| `/proc/pressure/memory` | denied |
| address space | 39-bit; region between mmap area and stack free |
| GPU nodes | `/dev/kgsl-3d0` opens; `/dev/dri/*` denied |
| 32-bit ARM programs | run |
| netlink: bind, RTM_GETLINK | denied; RTM_GETADDR allowed |
| /proc/stat, /proc/uptime, /proc/net/* | denied; /proc/meminfo readable |
| ICMP datagram socket | allowed; raw: denied |
| Debian 13 with the prototype | bash, perl, python3 (threads), git over HTTPS, apt update, apt install of 52 packages, dpkg reinstall, ldconfig (static) |

Fourth review, verified on the device: `O_PATH` descriptors refuse read and
write with EBADF; the owner's end of a socket pair reads end-of-file
exactly when the last copy of the other end is gone, also when its last
holder is SIGKILLed; `RESOLVE_NO_SYMLINKS` fails with ELOOP through a
symlink; descriptors and credentials pass through
`SCM_RIGHTS`/`SCM_CREDENTIALS` (the credentials carry the real uid,
10515); `signalfd` reports the sender; a real subreaper receives the
orphans of its subtree; a process that declares itself non-dumpable
cannot be seized, read or have a descriptor taken even by its parent, so
the virtual flag (3.2) is required; syscall user dispatch is absent
(EINVAL); a stub with an indirect call to the gate costs nothing
measurable (199 ns direct, 180 ns through the stub: within noise).

Seventh review, verified on the device (probe S): a socket keeps its
cookie after its peer's owner is killed, and polling it shows a hang-up;
a unix socket binds through `/proc/self/fd/<dir>/<name>` (the file is
created in that directory, a client connects by the real path, and the
socket reports the `/proc/self/fd` form as its name); an app cannot
install its own seccomp filter without the no-new-privileges flag
(EACCES), and with it the flag stays 1; a thread that runs or waits for a
CPU is shown only as "running" in `/proc/<tid>/syscall`, even when it
shares one CPU with the reader; for an executable at 0x7f00000000 with a
1 GB window the kernel starts the program break at 0x7f75b94000, just
above the window.

Sixth review, verified on the device (probe R): pointer-authentication
keys switched off at exec leave signed pointers unchanged and valid in a
new exec; another thread's syscall and user address are readable from
`/proc/self/task/<tid>/syscall` without stopping it ("running" while it
runs); a pipe and a deleted file reopen through `/proc/self/fd/N`; a
socket's cookie is the same on a copy and differs between the two ends;
1000 descriptors parked in a socket queue (250 per message) come back;
one word written into another process's memory is seen by it.

Fifth review, verified in CI on Debian 13's libc (glibc 2.41): `read`,
`openat`, `close` and `ppoll` contain no syscall instruction of their own
but branch to one shared cancellable-syscall function, whose `svc` takes
its number from a register; libc has 411 sites (517 in glibc 2.39).
Verified on the device (probes M and N): a second write through an
already dirty shared page leaves the file's ctime unchanged, a write after
`msync` changes it; a `flock` is released ~1.3 ms after its holder is
SIGKILLed; a breakpoint written with `PTRACE_POKETEXT` into a child's
file-backed code page runs (the kernel copies the page for that
process); a round trip between two processes costs ~18-21 us (socket or
shared memory with futex alike); TCP ports 22 and 80 bind, UDP port 53 on
127.0.0.53 is refused with EACCES; `DnsResolver.rawQuery` answers; an
`AHardwareBuffer`'s dma-buf memory is imported by the Adreno driver; the
2 GB window in the runtime's image held in 20 of 20 starts.

Second review, verified on the device: user xattrs refused on FIFOs and
socket files; atomic name exchange into a link works; all threads of a
grandchild can be seized, interrupted and detached (no Yama restriction
present), after which `nanosleep` continues exactly, `epoll_wait` returns
EINTR, `poll` and `select` overrun by the stop's length; under a tracer a
caught signal costs ~49 us instead of ~9 us and fork+exit+wait ~1.67 ms
instead of ~1.50 ms; `pidfd_getfd` works; an executable linked at
0x7f00000000 ran 20 of 20 times; in a 32-bit process every candidate fixed
address is free (stack near 0xffb0..., mappings below 0xf780...).

Third review, verified on the device: a code page replaced 2000 times by
`mremap` while another thread executes it (no crash, the thread sees the
patched code); a filter added to all threads at once (TSYNC); under a
ptrace freeze, pipe and socket reads without a timeout continue, a socket
read with `SO_RCVTIMEO` returns EINTR; the space below 0x400000 is free;
a mode-0000 directory stops resolution with EACCES both through a symlink
(`/etc/mtab -> /proc/...`) and by absolute path (relative paths that leave
their directory reach the same check through the absolute fallback of
4.6); eight engine processes run at once, each as a foreground service,
sharing one notification.

Learned patching and the keeper, verified on the device: a page of
file-backed code replaced at the same address by a patched anonymous copy
runs the patched code; a process of another Android process of the app
can be seized, stopped and detached.

Measured for snapshots and engines: page hashing 15.6 GB/s (~6 ms per
100 MB); an idle engine process ~3 MB private, ~4 MB proportional memory.

Costs on device: plain syscall 0.21-0.27 us, trapped 0.92-0.96 us; getxattr
2.5-3.7 us; stat 1.7-2.0 us; process start through the runtime ~1.5 ms.

Milestone 1 verified on the reference Galaxy S23 (traps only, libayanart.so
plus libayanakeeper.so running unmodified Debian 13 arm64): untrapped
getrandom 0.44 us/op; trapped getpid 1.33 us/op; trapped openat+close inside
rootfs 8.81 us/op; keeper-served /proc VFD open+read+close 76.2 us/op; 10x
/usr/bin/true 36-66 ms; ls -lR /usr/share/ 391 ms (before O_PATH stat fast
path); full apt-get update, apt-get install (python3, git, ca-certificates,
gcc, libc6-dev, libcrypt-dev; 14 278 files installed), multithreaded
python3 3.13.5 (73 ms), native gcc -O2 compile+run (242 ms), and HTTPS
git clone --depth 1 (1.2 s) all exited with rc=0.

--------------------------------------------------------------------------
## 12a. Diagnostics and testing

- Trace mode (environment switch, not visible to programs) reports every
  emulated or platform-blocked syscall once per process.
- Build checks guard the runtime's invariants, because ordinary-looking C
  can break them (a hidden lock, thread-local storage, a large stack frame):
  the runtime binary may reference no external symbol (checked with the
  symbol table on every build), stack frames have a hard size limit
  (`-Wframe-larger-than`), and the device probes run on every change of an
  assumption.
- Conformance: the same command list runs on a real Linux (CI) and in Ayana;
  outputs are compared, every difference is a model gap or a seam listed in
  10.
- The device test app (`android/`, `probe/`) stays: every new kernel
  assumption gets a probe before code depends on it.

--------------------------------------------------------------------------
## 13. Build order

Every step builds on the complete design above; nothing built early is
replaced later. Steps are grouped into milestones, so that a working
product exists early and the expensive layers are built on measured
facts. Rule for every step: no part depends on a later layer (the
accelerator, snapshots, virtual ptrace, the network helper, graphics);
each of those only adds itself through the mechanisms the core already
has (dispatch entries, the keeper, the shared state).

**Milestone 1: Debian in a terminal, traps only.**
1. Engine boundary (5) and the syscall description tables (paths, process
   numbers, descriptors, address ranges, outward values, per
   architecture), from which the filter and the dispatch tables are
   generated.
2. Runtime core: interception through traps, the gate, the dispatch
   table and the header page, runtime stacks and thread identity, signal
   virtualization (deferred asynchronous signals; leaving the runtime
   before handlers, tested with `siglongjmp` and thread cancellation;
   exact handler frames), the engine's own allocator, the runtime window,
   continuity (token descriptor, reserved descriptors, the virtual
   descriptor limit, the shared state's read side and the request
   connection to the keeper), process and thread creation by the engine,
   `brk`, program seccomp filters run by the runtime.
3. Namespaces: mount (dir, passthrough and generated backends; the
   fixed-mount tripwires and the resolution for run-time mounts), user
   with xattr metadata, capabilities and the virtual no-new-privileges
   flag, pid (identity mapping, process table, pid 1 as real subreaper,
   signals to many processes), UTS, time, IPC (keeper objects).
4. Keeper and engine processes (their native parts also run as plain
   programs on a Linux host, for tests): the keeper lock and takeover,
   the state writer, the tracer thread, death cleanup (3.6), generated
   files served by the keeper, virtual descriptors (4.9).
5. Conformance testing in CI against real Linux, and measurements on the
   phone of real work (apt, git, gcc, python) at trap cost.

**Milestone 2: the Android app.**
6. Bridge and Android engine processes: foreground services, onboarding,
   session restore, DNS proxy and port table, storage, memory pressure,
   wake lock, image download and image manager.
7. Hard link store, the rest of generated `/proc` and `/sys`,
   observation surfaces (8), unix socket names and long paths.

**Milestone 3: speed.**
8. Patched syscall sites (4.8): learned patching, the code cache, stub
   blocks and their retirement, the doorbell.

**Milestone 4: the layers.**
9. 32-bit (arm) build.
10. Snapshots and restore (9).
11. Virtual ptrace (4.7).
12. cgroup v2, the network helper for nested namespaces, overlay, image
    and FUSE owners; systemd as init.
13. Display, GPU forwarding and Mesa, audio, desktop integration.
