# Ayana

Ayana is an Android app that runs unmodified Linux distributions (Debian
by default; Alpine and others the same way) natively and fast: real
distribution packages, no per-package patches, no proot, no root. It is a
Termux alternative whose container behaves as exactly like a Linux
machine as the phone allows. Where the phone forbids something, Ayana
emulates it; the only differences that remain are listed, with reasons,
in `docs/execution-model.md` section 10.

This file is the entry point for anyone (person or AI) continuing the
work. Read it first, then the two design documents.

## Status

- **Design: complete (v7).** Seven outside review rounds and device probes
  A-S on the reference phone. Further paper reviews now find only edge
  cases; the next step is code.
- **Implementation: milestone 1 complete (steps 1-5 verified on Galaxy S23).** `core/` (freestanding fixed-address runtime `libayanart.so` + syscall/BPF generator) and `keeper/` (`libayanakeeper.so`) pass all host, CI differential conformance, and on-device checks, running unmodified Debian 13 (`apt-get`, `dpkg`, `python3`, `gcc`, `git`) at trap cost.
  that proved the idea (it ran Debian 13 with apt, dpkg, git, python under
  a SIGSYS handler); `probe/`, `android/` and `tests/` are the test
  harness. None of it is the product.
- **Next: milestone 2, step 6** (Android bridge and engine foreground services, onboarding, session restore, DNS proxy, storage, memory pressure, wake lock, image manager).

## Reading order

1. `README.md` (this file): context, how to work, repository, loop.
2. `docs/execution-model.md` (v7): what Ayana does, the single source of
   truth. Sections: 0-2 principles, components, processes and files;
   3 namespaces; 4 interception, signals, continuity, mounts, debugging,
   patched sites, virtual descriptors; 5 engine boundary; 5a distribution
   profile; 6 Android bridge; 7 product; 8 what programs can observe;
   9 survival (session restore, snapshots); 10 remaining differences from
   Linux; 11 emulation table; 12 verified facts; 12a diagnostics; 13 build
   order in milestones.
3. `docs/decisions.md`: why each decision was taken and which
   alternatives were rejected and why (sections A-H). Read the entry
   before proposing to change a decision; a rejected idea comes back only
   with new facts.

## The author and how to work with him

- The author holds the project's vision and decides foundation questions.
  He is not a programmer: explain in plain, abstract terms with examples,
  without talking down. Not understanding something does not mean he
  wants you to decide for him; he wants it explained so he can decide.
- Talk to him in **Russian**. Everything in files (code, comments,
  documents, commit messages) is in **English**, with no Cyrillic.
- No names of the AI assistants used in the work, or of their makers,
  anywhere in the project.
- His design values, in his words and in practice:
  - **Absolute precision.** Behave as Linux behaves. Restarting instead of
    an unsafe resume is allowed; inexactness is not.
  - **No refusal category.** Something the phone forbids is emulated;
    only the cost differs.
  - **No unnecessary entities, no duplicates, no false premises, no
    crutches.** Fix root causes. Check premises.
  - **Everything designed up front;** nothing deferred as "later". The
    build order is an order of building, not of deciding.
  - **Record why and why not the alternatives** (`decisions.md`).
  - Prefers user-choosable settings where a trade-off is a matter of
    taste (snapshot period, engine grouping).
  - Separate things where it is cheap (failure domains).
- Working rules he set: work on a copy of the project; do not rush; check
  what exists before creating anything; patch files, never replace them
  with "new_*" copies; commit locally; make ZIP checkpoints of the project
  (without `dist/` and build output) and send them; after each task
  report: what was done, open questions, issues found but not addressed.
  Unanswered points mean agreement; do not drop them.
- Ask him only what is truly his to decide (foundation, product). Admit
  your own mistakes plainly: twice in this design a probe of ours was
  wrong (a probe bug made pointer authentication look impossible; a
  claim about reading a running thread's address was wrong), and saying
  so quickly saved the design.

## The review loop

The author alternates design reviews between two AIs and brings the other
one's answers (as text files) for checking. Treat every claim as a
hypothesis: verify it against the documents, the kernel's behaviour, the
probes and, for facts about the world, a web search. In seven rounds the
other reviewer found many real problems (the shared cancellable-syscall
site in glibc 2.41, sudo and the no-new-privileges flag, `kill(-1)`,
`brk`, the descriptor-store leak, stale text) and also made wrong or
unverified claims (that Android refuses all ports below 1024; that new
phones refuse to switch pointer authentication off; that native Mesa
cannot be zero-copy). Accept what is true, say what is not and why, and
record both in `decisions.md` ("found in an outside review").

## Reference device

Samsung Galaxy S23 (Snapdragon, Adreno GPU), Android with SDK level 37,
kernel 5.15 (GKI android13), 4 KB pages, 39-bit user address space,
7 GB RAM with compressed swap, app uid 10515, SELinux domain
`untrusted_app_34`. Target support: Android 12+ with kernel 5.10+.
Facts measured on it are in `docs/execution-model.md` section 12; each
also says which probe established it.

## Repository

| Path | What it is |
|---|---|
| `docs/execution-model.md` | the design (v7) |
| `docs/decisions.md` | reasons and rejected alternatives |
| `probe/foundation.c` | the main device probe, sections A-S; each section tests the facts one design round depended on (A in-root resolution ... S unix sockets through a directory descriptor, no-new-privileges, running threads) |
| `probe/layout.c` | 32-bit address space probe (runtime window at 0xe0000000) |
| `probe/probe.c` | first native probe: executable memory, namespaces, network, seccomp census of the platform filter |
| `probe/*.sh.in`, `tools/bundle.sh` | early Termux-based probe scripts (historical) |
| `android/native/high.c` | freestanding executable linked at 0x7f00000000 carrying the 1 GB runtime window in its image; also prints where the kernel starts `brk` |
| `android/native/true.c` | minimal program used to test exec rules |
| `android/native.sh` | builds all native probes with the NDK as `lib*.so` executables into the app's native library directory (the only place an app may exec from) |
| `android/app/...` | the test app: `MainActivity` runs `assets/apptest.sh`, collects Android-side facts (DNS through `DnsResolver.rawQuery`, memory, 8 foreground-service engine slots), and saves `Download/ayana-apk-report-HHMMSS.txt` |
| `android/app/src/main/assets/apptest.sh` | the device test script; the second argument of `run` is a line limit for the output (raise it when a probe grows; section M was once cut off this way) |
| `launcher/ayana-run.c` | the prototype in-process launcher (maps ld.so itself, SIGSYS handler, path mapping, fake root); proved feasibility; not the product |
| `tests/` | small host tests (glibc fork pattern, a simulator of the platform's seccomp filter); `tests/android-stubs/` lets the Java code be compile-checked with plain `javac` |
| `tools/svc-scan.py` | survey of syscall instruction sites in the Debian image (run in CI) |
| `.github/workflows/apk.yml` | CI: builds the Debian trixie arm64 rootfs, surveys it, builds the native probes and the APK, publishes to the `ci-out` branch |

## The build-and-device loop

1. Change code; compile-check on the host (`gcc` for the probes;
   `aarch64-linux-gnu-gcc -static` for arm64; `javac` against
   `tests/android-stubs` for Java). The host runs as root and has no
   swap, so permission and memory results there differ from the phone.
2. Commit with `git -c user.name=ayana -c user.email=ayana@local commit`
   and push with `git -c push.negotiate=true push origin main`. Pushes
   that touch only `docs/` do not start CI; changes under `probe/`,
   `tools/`, `android/` do.
3. CI builds the APK (about 3-5 minutes; a newer push cancels an older
   run) and force-pushes it with `build.log` and `BUILD_INFO` to the
   `ci-out` branch. Fetch it with
   `git fetch --depth 1 origin ci-out`, check the files out into a
   temporary directory, copy `ayana-test.apk` to `dist/`, then clean up
   with `git update-ref -d FETCH_HEAD; git reflog expire --expire=now
   --all; git gc -q --prune=now`.
4. Send the APK to the author; he installs it, presses the test button
   and uploads the report file. Read every line: a probe printing "OK"
   only means it did not crash; the facts are in the indented lines.
5. Record verified facts in section 12 and wherever the design relies on
   them; record the decision in `decisions.md`.
6. Make a ZIP checkpoint of the repository (excluding `dist/` and build
   output) and send it.

## Next step: milestone 1, step 1

From section 13: the engine boundary (section 5) and the syscall
description tables, from which the seccomp filter and the dispatch tables
are generated. Concretely:

- One table per architecture (arm64 first, then 32-bit arm) describing
  every syscall: number, name, which arguments are paths (with their
  directory descriptor), process numbers, descriptors taken or produced,
  addresses that may touch the runtime's memory, outward values the
  engine must translate (identities, socket addresses, process numbers),
  whether it may block, and its class (engine, descriptor, untrapped).
  Adding a syscall means adding a row; nothing else lists syscalls.
- A generator that produces from it: the BPF filter (two trapped
  classes, argument tests such as `MAP_FIXED`), the default dispatch
  table, and the per-condition entry variants (virtual descriptors,
  program filter, descriptor limit, translated numbers, waits in
  processes Ayana may stop).
- The C interface of section 5 (`ayana_engine_*`, `ayana_keeper_*`) as a
  header, and a host test harness that runs the generated filter and a
  minimal engine on an arm64 Linux host (an arm64 CI runner, or qemu) and compares
  results with real Linux (step 5's conformance tests start here).
- Code is C now; the engine may later be rewritten in Reca (the author's
  language) behind the same boundary.

## Decisions the author took explicitly

- C first, Reca later, behind the engine boundary.
- Android 12+ / kernel 5.10+.
- sudo with an option to be root (virtual credentials).
- Snapshots stay, as a separable layer built last, offered where the
  device allows switching pointer authentication off (the S23 does).
- Mesa for Adreno stays (zero-copy verified), downloaded per C library.
- Helpers are separate processes; the keeper is a separate process that
  an engine takes over if it dies.
- Engine grouping and snapshot frequency are user settings.
