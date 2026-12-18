# Ayana - Execution Model (v2)

Status: design agreed, foundation verified on device, implementation not
started (the code in `launcher/` and `probe/` is a prototype and a test
harness, not the product). This document supersedes the v1 "Full Execution
Model". It is the single source of truth for how Ayana runs Linux programs.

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
   There is no external supervisor (no ptrace). Interception happens inside
   the process and costs one trap (~0.6 us) only where needed.
2. **No refusal category.** Inside the container everything is made to work;
   the only question is the cost of the emulation. The real limits are
   outside the container: the phone itself, Android's process lifecycle, and
   hardware that Android exposes through no API.
3. **Compatibility, not security.** The security boundary is the Android app
   sandbox, enforced by Android. Ayana never grants more than the app has.
   Separation between containers protects against accidents, not against a
   hostile program. The engine therefore never fights programs.
4. **Virtual truth first.** Values Ayana virtualizes (paths, user ids, file
   metadata, process names) are answered from Ayana's own record. Reverse
   translation of kernel output is only a fallback for when the record is
   unknown (for example right after exec).
5. **Both directions.** Every virtualized value is translated wherever it
   crosses the program/kernel boundary, inbound and outbound. A value kind
   is not "supported" until every crossing point is listed.
6. **Borrowed model.** The model is Linux's own: namespaces (mount, user,
   ipc, uts, net) plus emulation of what the Android kernel lacks. Ayana
   does not invent categories.
7. **Specifics are data.** Which syscall carries a path in which argument,
   which syscalls the platform blocks, what a distribution needs: tables and
   profiles, not code branches. Adding a case is adding a row.
8. **Use the kernel's own mechanisms.** What the kernel will not store in the
   needed form, Ayana stores with kernel facilities (xattrs, symlink
   indirection, in-root resolution), not in side databases.
9. **One engine, two entry points.** The seccomp translator is the reference
   implementation. A patched glibc is a later accelerator that calls the same
   engine and must give byte-identical results.
10. **Nothing important in the cache directory.** Android may clear it under
    storage pressure (observed on device).

--------------------------------------------------------------------------
## 2. Architecture

```
  IMAGE + PROFILE        data: OCI image (Debian by default) + distro profile
        |
  RUNTIME                one native binary, resident in every process:
  (C, later Reca core)   loader, interception, engine, continuity
        |
  BRIDGE                 Kotlin, part of the Android app: only what needs
                         Android APIs (DNS, network changes, storage,
                         foreground service, settings, file access, display)
        |
  ACCELERATOR (later)    patched glibc calling the engine directly
```

The Android app (Kotlin, the existing shell UI) never knows the container's
file layout. Image download and extraction belong to the runtime.

--------------------------------------------------------------------------
## 3. The model (what a program sees)

### 3.1 Mount table (mount namespace)
One table of `virtual prefix -> backend`. Backends:
- `rootfs`: the image directory; paths resolve **inside** it by the kernel
  (`openat2(RESOLVE_IN_ROOT)`), so absolute symlinks stay correct and are
  stored on disk exactly as the image has them.
- `passthrough`: a real Android path (`/proc`, `/dev`, `/sys`, `/storage`,
  `/data`, `/system`, `/apex`, `/vendor`).
- `generated`: content produced by Ayana (`/proc/stat`, `/proc/uptime`,
  `/proc/<pid>/cmdline`, `/proc/self/exe`, `/etc/resolv.conf` from the
  bridge).
- `directory`: a plain directory standing in for a kernel object
  (`/dev/shm`).
- `bridge` (later): a folder served through Android APIs.

User `mount` (bind, tmpfs, image) adds rows. Rows can be added at run time
and are shared by all processes of a container.

### 3.2 Identity (user namespace)
- Map `app uid <-> 0` (same meaning as Linux `uid_map` "0 <app uid> 1").
- Per-process credentials (real, effective, saved, fs; groups), inherited
  across fork and exec. setuid/setgid/setgroups change them virtually.
- Per-file virtual metadata (owner, group, mode bits including setuid,
  device numbers) in xattr `user.ayana.*` on the file itself. Absent xattr
  means "owned by root, real mode". Reads are cached by the runtime keyed by
  (dev, inode, ctime), because one getxattr costs more than a stat
  (2.0 us vs 1.4 us on device).

### 3.3 IPC, UTS, network view
- SysV shared memory, semaphores, message queues and POSIX shm: emulated over
  files in the `/dev/shm` directory backend plus shared futexes (verified).
- Hostname: virtual.
- Network: the container shares the app's network. Interface listing
  (`RTM_GETLINK` is denied) is synthesized from permitted queries
  (`RTM_GETADDR`, ioctls). DNS comes from the active Android network via the
  bridge. A full own network stack (own IPs, firewall) is possible later
  through Android `VpnService`.

### 3.4 Emulation of what the kernel lacks
| Missing | Emulation |
|---|---|
| Hard links (EACCES in app storage) | content stored once in a hidden store inside the rootfs; every name is a symlink to it, presented to programs as a regular file with the right link count |
| Syscalls the platform kills (SIGSYS) | `ENOSYS` where the program has a fallback (set_robust_list, rseq); otherwise emulated |
| `clone3` | answered `ENOSYS` (glibc falls back to `clone`); avoids `CLONE_CLEAR_SIGHAND` dropping the runtime |
| `/proc` entries denied | `generated` backend |
| Time changes | virtual clock offset (time namespace) |
| systemd | first: compatible `systemctl` reading unit files; later: full emulation (PID 1, cgroup view) |
| mount of images, FUSE | runtime acts as the filesystem driver |
| Kernel modules | virtual success |

--------------------------------------------------------------------------
## 4. The mechanism (how)

### 4.1 Start without exec
Files in app data cannot be executed (`execute_no_trans`), but they can be
mapped executable when unmodified (verified). The runtime binary is shipped
as `lib*.so` in the APK native library directory (the only executable
location, `extractNativeLibs` / legacy packaging). It maps the program's
ELF interpreter (`ld.so`) or a static ELF into memory and jumps to it.

### 4.2 Interception
- An own seccomp filter, inherited by all children, traps the syscalls that
  need the engine. Traps carry a tag in `SECCOMP_RET_DATA`; the newest
  filter's data wins (verified), so the runtime's tags are reliable even for
  syscalls the platform also traps.
- The runtime's own syscalls go through one **gate** at a fixed address that
  the filter allows.
- The filter covers every architecture the CPU runs: aarch64 and, because
  32-bit programs run on this device (verified), arm (compat syscall table).
  Nothing passes untranslated.

### 4.3 The SIGSYS handler
- Registered with `SA_ONSTACK`: the kernel frame goes to the thread's
  alternate stack when the program set one (Go does on every thread).
- The first instructions switch to a **runtime stack** owned per thread
  (pool keyed by thread id, reclaimed when the thread is gone). Nested
  traps continue on the same runtime stack. Programs with tiny stacks are
  therefore safe (verified: 2 KB stack crashes without alt stack, works
  with it).

### 4.4 SIGSYS virtualization
The real SIGSYS belongs to the runtime. The program sees a complete virtual
SIGSYS: its handler, mask and pending state are recorded; a trap without a
runtime tag is delivered to the program's handler exactly as the kernel
would. The runtime's filter tags every platform-blocked syscall, so an
untagged SIGSYS always belongs to the program.

### 4.5 Continuity (the runtime stays in every process)
- SIGSYS is never really blocked or replaced; the program's view is virtual.
- `clone3` -> ENOSYS (see 3.4).
- `execve` is re-routed: the runtime re-executes itself with the target and
  one state token (container, credentials, generation). One token, not a set
  of flags.
- `vfork` children share the parent's memory: they must not modify the
  runtime's records; their changes are kept separate until exec.

### 4.6 Path resolution
1. First component matches a `passthrough`/`generated`/`directory` row ->
   that backend.
2. Otherwise resolve in-root: `openat2(rootfd, virtual_path, RESOLVE_IN_ROOT)`
   for the parent (or the object itself), then the `*at()` operation on the
   last component.
3. Relative paths and `dirfd`-relative paths are turned into virtual absolute
   paths first. The runtime records the virtual path of the current
   directory and of every directory descriptor; unknown ones (inherited
   across exec) are recovered once from `/proc/self/fd` by reverse
   translation.
4. Outbound paths (`getcwd`, `/proc/self/fd/*`, `/proc/self/exe`,
   `mountinfo`) are answered from the record.
Measured: in-root resolution is not slower than opening the long real path
(3.3 us vs 4.2 us).

--------------------------------------------------------------------------
## 5. Engine boundary

The engine is one component with a fixed interface, so it can be written in
any language that compiles to machine code without a runtime (C now, Reca
later) and be called from both entry points.

```
/* Handle one syscall of the current process.
 * Returns 1 if handled (result in *ret), 0 to let the caller perform it. */
int ayana_engine_syscall(struct ayana_proc *p, long nr, long args[6], long *ret);
/* Process lifecycle hooks. */
void ayana_engine_init(struct ayana_proc *p, const char *state_token);
void ayana_engine_fork(struct ayana_proc *p, int is_vfork);
long ayana_engine_exec(struct ayana_proc *p, const char *path, char *const argv[], char *const envp[]);
```

Constraints on the engine:
- callable from a signal handler: async-signal-safe, reentrant, any thread;
- no heap allocation; memory only from preallocated arenas;
- bounded stack (runs on the runtime stack);
- kernel access only through the gate function it is given;
- behaviour defined by tables (syscall descriptions, mount table, profile).

--------------------------------------------------------------------------
## 6. Bridge (Android side, Kotlin)

- DNS servers of the active network -> generated `/etc/resolv.conf`, updated
  on network change.
- Storage: one number shown to the user (available space). Before package
  installs an apt hook compares apt's own size estimate with the space
  Android can provide and stops with a notice in Ayana if it does not fit; a
  watcher warns when space runs low.
- Lifecycle: foreground service; first-run guide to the battery optimization
  exemption and to the developer option "Disable child process restrictions".
- Files: optional "all files access" permission; when granted, shared storage
  is a `passthrough` row (default `/sdcard`). Which folders appear is decided
  by the mount table.
- Display: graphical programs are in scope (display server in the app, GPU
  later).
- The bridge's sockets live in app-private storage; no other app can reach
  them.

--------------------------------------------------------------------------
## 7. Product decisions

- Supported devices: Android 12+ with kernel 5.10+ (needed: `openat2`,
  seccomp tags, `clone3` semantics). No fallback code for older kernels.
- Images are downloaded on first start from an OCI registry; Debian stable
  is the default. Any glibc image works on the fast path; musl images work
  through the translator.
- An app update stops all container processes (Android behaviour); the user
  is warned before updating.
- The platform's blocked-syscall list differs per device; the runtime
  measures it on first start (~1 s) and stores it.
- glibc is LGPL: the patched glibc's source is published with the project.

--------------------------------------------------------------------------
## 8. Verified on device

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
| 32-bit ARM programs | run |
| netlink: bind, RTM_GETLINK | denied; RTM_GETADDR allowed |
| /proc/stat, /proc/uptime, /proc/net/* | denied |
| ICMP datagram socket | allowed; raw: denied |
| Debian 13 with the prototype | bash, perl, python3 (threads), git over HTTPS, apt update, apt install of 52 packages, dpkg reinstall, ldconfig (static) |

Costs: plain syscall 0.22 us, trapped 0.82 us; getxattr 2.0 us; stat
1.4 us; process start through the runtime ~1.5 ms.

--------------------------------------------------------------------------
## 9. Build order

1. Engine boundary and syscall description tables.
2. Runtime on the new model (translator entry point): mount table with
   in-root resolution, cwd/fd records, identity with xattr metadata,
   continuity rules, SIGSYS virtualization, runtime stacks.
3. Conformance testing in CI: the same commands on real Linux and in Ayana,
   outputs compared.
4. Hard link store, generated `/proc`, `/dev/shm` and SysV, network view.
5. 32-bit (arm) syscall table.
6. Bridge in the Kotlin shell; image download; storage checks; onboarding.
7. glibc accelerator.
8. `systemctl` compatibility; later full systemd emulation.
9. Graphics.
