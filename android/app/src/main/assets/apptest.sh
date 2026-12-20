# Ayana in-app test, run by the test app with /system/bin/sh (mksh).
# Environment from the app: LIB (native library dir), R (Debian rootfs),
# TMPDIR (cache dir), HOME (files dir).

RUN="$LIB/libayanarun.so"
PROBE="$LIB/libayanaprobe.so"
TRUEBIN="$LIB/libayanatrue.so"
FOUND="$LIB/libayanafound.so"
TRUE32="$LIB/libayanatrue32.so"
HIGH="$LIB/libayanahigh.so"
LAYOUT32="$LIB/libayanalayout32.so"
STEP1="$LIB/libayanastep1.so"
RT="$LIB/libayanart.so"
STEP2A="$LIB/libayanastep2a.so"
STEP2B="$LIB/libayanastep2b.so"
STEP2C="$LIB/libayanastep2c.so"
STEP3A="$LIB/libayanastep3a.so"
STEP3B="$LIB/libayanastep3b.so"
STEP4="$LIB/libayanastep4.so"
STEP5="$LIB/libayanastep5.so"
KEEPER="$LIB/libayanakeeper.so"
LD="$R/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
LP="$R/usr/lib/aarch64-linux-gnu"
# The lib dir path contains "=" (/data/app/~~xxx==/...), which env(1) would
# read as a variable assignment. A symlink gives the launcher a clean name;
# exec through it is still an exec of the file in the lib dir.
RUNL="$HOME/ayana-run"
ln -sf "$RUN" "$RUNL"
RTL="$HOME/ayana-rt"
ln -sf "$RT" "$RTL"
AYANA_ENGINE_CHILD_PIDFILE="$HOME/engine-child.pid"
export RUN RUNL RTL PROBE TRUEBIN TRUE32 HIGH LAYOUT32 STEP1 RT STEP2A STEP2B STEP2C STEP3A STEP3B STEP4 STEP5 KEEPER FOUND LD LP R AYANA_ENGINE_CHILD_PIDFILE

sec() { echo; echo "=== $1 ==="; }
run() {  # run "<shell command>" [max_lines]
  echo "\$ $1"
  _o=$(sh -c "$1" 2>&1)
  _rc=$?
  printf '%s\n' "$_o" | head -n "${2:-25}"
  echo "[rc=$_rc]"
}

# A: handler only, real paths.  B: handler + path mapping, Debian sees its own /.
A='"$RUN" "$LD" --library-path "$LP"'
BENV='env -i HOME=/root TERM=dumb LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
B="$BENV"' "$RUNL" --root "$R" /lib/ld-linux-aarch64.so.1 /usr/bin/bash -c'
BF="$BENV"' "$RUNL" --root "$R" --fakeroot /lib/ld-linux-aarch64.so.1 /usr/bin/bash -c'
BT="$BENV"' AYANA_TRACE=1 "$RUNL" --root "$R" /lib/ld-linux-aarch64.so.1 /usr/bin/bash -c'

TO=""; command -v timeout >/dev/null 2>&1 && TO="timeout 15"; export TO

sec "0b. milestone 1 step 1 (boundary, table, BPF, dispatch)"
run '"$STEP1"' 80

sec "0c. milestone 1 step 2a (runtime base, 1GB window, uaccess, brk, nofile, ELF)"
run '$TO "$RT" --census 289,290,292,451 "$STEP2A"' 40
run '$TO "$RT" "$LD" --library-path "$LP" "$R/usr/bin/true"; echo "rt debian true rc=$?"'
run '$TO "$RT" "$LD" --library-path "$LP" "$R/usr/bin/uname" -a'

sec "0d. milestone 1 step 2b (signals, altstack, siglongjmp, deferred, prog seccomp)"
run '$TO "$RT" --census 289,290,292,451 "$STEP2B"' 40

sec "0e. milestone 1 step 2c (token, execve/vfork/memfd, shared state, clone threads)"
run '$TO "$RT" --census 289,290,292,451 "$STEP2C"' 40

sec "0f. milestone 1 step 3a (mount, path resolution, UTS, time, Debian bash in new runtime)"
cp "$STEP3A" "$R/tmp/step3a" && chmod 755 "$R/tmp/step3a"
run '$TO "$RTL" --root "$R" --hostname ayana-box --census 289,290,292,451 /tmp/step3a' 40
run '$TO env -i HOME=/root TERM=dumb LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$RTL" --root "$R" --hostname ayana-s23 --census 289,290,292,451 /usr/bin/bash -c "cat /etc/os-release | head -n 2; cd /etc && pwd; uname -n; id; whoami; sh -c \"echo nested-exec-ok\""' 25

sec "0g. milestone 1 step 3b (user ns, caps, xattr meta, DAC, pid 1, scoped kill)"
cp "$STEP3B" "$R/tmp/step3b" && chmod 755 "$R/tmp/step3b"
run '$TO "$RTL" --root "$R" --pid1 --census 289,290,292,451 /tmp/step3b' 40

sec "0h. milestone 1 step 4 (keeper daemon, shared state, generated /proc VFDs)"
cp "$STEP4" "$R/tmp/step4" && chmod 755 "$R/tmp/step4"
KDIR="$HOME/keeper-test"; mkdir -p "$KDIR"; rm -f "$KDIR/keeper.lock" "$KDIR/state"
KSOCK="@ayana-dev-keeper-$$"
"$KEEPER" --lock "$KDIR/keeper.lock" --state "$KDIR/state" --sock "$KSOCK" &
KPID=$!
i=0; while [ $i -lt 40 ] && [ ! -s "$KDIR/state" ]; do sleep 0.05; i=$((i+1)); done
export KDIR KSOCK
run '$TO "$RTL" --root "$R" --pid1 --state "$KDIR/state" --keeper "$KSOCK" --census 289,290,292,451 /tmp/step4' 40
run '$TO env -i HOME=/root TERM=dumb LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$RTL" --root "$R" --pid1 --state "$KDIR/state" --keeper "$KSOCK" --hostname ayana-s23 --census 289,290,292,451 /usr/bin/bash -c "cat /proc/uptime; cat /proc/loadavg; head -n 3 /proc/self/status"' 25
sec "0i. milestone 1 step 5 (conformance, trap-cost measurements, real Debian work)"
cp "$STEP5" "$R/tmp/step5" && chmod 755 "$R/tmp/step5"
run '$TO "$RTL" --root "$R" --pid1 --state "$KDIR/state" --keeper "$KSOCK" --census 289,290,292,451 /tmp/step5' 40
cat > "$R/tmp/bench_step5.sh" <<'BEOF'
#!/bin/bash
set -u
ms() { date +%s%3N 2>/dev/null || echo $(( $(date +%s) * 1000 )); }

t0=$(ms)
for i in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/true; done
t1=$(ms)
echo "BENCH 10x_true: $((t1 - t0)) ms"

t0=$(ms)
ls -lR /usr/share/ >/dev/null 2>&1
t1=$(ms)
echo "BENCH ls_lR_usr_share: $((t1 - t0)) ms"

chown _apt:root /var/lib/apt/lists/partial /var/cache/apt/archives/partial 2>/dev/null || true
t0=$(date +%s)
apt-get update 2>&1 | tail -n 6
rc=${PIPESTATUS[0]}
t1=$(date +%s)
echo "WORK apt_update: rc=$rc elapsed=$((t1 - t0))s"

dpkg --configure -a 2>&1 | tail -n 5 || true
t0=$(date +%s)
apt-get install -y --no-install-recommends python3 git ca-certificates gcc libc6-dev 2>&1 \
  | grep -vE '^(Get|Selecting|Preparing|Unpacking|Setting up|Processing)' | tail -n 15
rc=${PIPESTATUS[0]}
t1=$(date +%s)
echo "WORK apt_install: rc=$rc elapsed=$((t1 - t0))s"

t0=$(ms)
python3 -c 'import sys, threading; out=[]; t=threading.Thread(target=lambda: out.append("py-thread-ok")); t.start(); t.join(); print(out[0], sys.version.split()[0])'
rc=$?
t1=$(ms)
echo "WORK python3: rc=$rc elapsed=$((t1 - t0)) ms"

cat > /tmp/hello_s5.c <<'CEOF'
#include <stdio.h>
int main(void) { printf("gcc-run-ok %d\n", 6 * 7); return 0; }
CEOF
t0=$(ms)
gcc -O2 /tmp/hello_s5.c -o /tmp/hello_s5 && /tmp/hello_s5
rc=$?
t1=$(ms)
rm -f /tmp/hello_s5.c /tmp/hello_s5
echo "WORK gcc_compile_and_run: rc=$rc elapsed=$((t1 - t0)) ms"

t0=$(ms)
rm -rf /tmp/git_s5
git clone -q --depth 1 https://github.com/zlacote/test /tmp/git_s5 \
  && git -C /tmp/git_s5 log --oneline -n 1 \
  && git -C /tmp/git_s5 status --short | head -n 3
rc=$?
t1=$(ms)
rm -rf /tmp/git_s5
echo "WORK git_clone: rc=$rc elapsed=$((t1 - t0)) ms"

apt-get clean >/dev/null 2>&1 || true
BEOF
chmod 755 "$R/tmp/bench_step5.sh"
run 'timeout 720 env -i HOME=/root TERM=dumb LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$RTL" --root "$R" --pid1 --state "$KDIR/state" --keeper "$KSOCK" --hostname ayana-s23 --census 289,290,292,451 /bin/bash /tmp/bench_step5.sh' 60
kill "$KPID" 2>/dev/null; wait "$KPID" 2>/dev/null || true

if [ "${RUN_LEGACY:-0}" = "1" ]; then

sec "0. foundation (engine design checks)"
mkdir -p "$HOME/found"
run '"$FOUND" "$HOME/found"' 400
run 'getprop ro.product.cpu.abilist32; "$TRUE32"; echo "32-bit program rc=$?"'
run 'n=0; i=0; while [ $i -lt 20 ]; do "$HIGH" >/dev/null && n=$((n+1)); i=$((i+1)); done; "$HIGH"; echo "fixed-address runs ok: $n of 20"'
run '"$LAYOUT32"'

sec "1. app sandbox"
run 'id; cat /proc/self/attr/current; echo'
run 'getprop ro.build.version.sdk; uname -r; echo "LIB=$LIB"'
run 'grep -E "^(Seccomp|Seccomp_filters|NoNewPrivs)" /proc/self/status'

sec "2. exec rules"
run '"$TRUEBIN"; echo "exec from lib dir rc=$?"'
run 'cp "$TRUEBIN" "$TMPDIR/t" && chmod 700 "$TMPDIR/t"; "$TMPDIR/t"; echo "exec from data dir rc=$?"'
run '/system/bin/linker64 "$TMPDIR/t"; echo "exec via system linker rc=$?"'

sec "3. native probe"
run '"$PROBE"' 80

sec "4. Debian mode A (no path mapping)"
run "AYANA_TRACE=1 $A \"\$R/usr/bin/true\"; echo \"true rc=\$?\""
run "$A \"\$R/usr/bin/uname\" -a"
run "$A \"\$R/usr/bin/cat\" \"\$R/etc/os-release\"" 3

sec "5. Debian mode B (Debian sees its own root)"
run "$BT 'ls /bin/true >/dev/null; echo forked child rc=\$?'"
run "$B 'cat /etc/os-release | head -n 2'"
run "$B 'ls /; ls /usr/bin | wc -l'" 30
run "$B 'grep -i seccomp /proc/self/status'"
run "$B 'id; whoami'"
run "$B 'sh -c \"sh -c \\\"echo nested exec ok\\\"\"'"
run "$B 'mkdir -p /tmp/ayana-t && echo hi > /tmp/ayana-t/a && mv /tmp/ayana-t/a /tmp/ayana-t/b && cat /tmp/ayana-t/b && rm -r /tmp/ayana-t'"
run "$B 'awk \"BEGIN{print 42}\"; ls -l /usr/bin/awk /etc/alternatives/awk'"
run "$B 'cat /etc/resolv.conf; getent hosts deb.debian.org'"
run "$B 'perl -e \"print qq(perl ok\\n)\"'"
run "$B 'dpkg-query -W | wc -l; apt-get --version | head -n 1'"
run "$B 'timeout 120 apt-get update 2>&1 | tail -n 8'" 12
run "$B 'timeout 120 apt-get -o APT::Sandbox::User=root update 2>&1 | tail -n 4'" 8

sec "6. speed"
run "$B 'time ls -lR /usr/share/ >/dev/null'"
run "time $A \"\$R/usr/bin/ls\" -lR \"\$R/usr/share/\" >/dev/null"
run "$B 'time (for i in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/true; done)'"

sec "7. fake root, links, cwd"
run "$BF 'id; whoami; ls -ld /etc /root /tmp'"
run "$BF 'readlink /usr/bin/awk /etc/alternatives/awk; awk \"BEGIN{print 42}\"'"
run "$BF 'cd /etc && pwd && /bin/pwd; cd / && /bin/pwd'"
run "$BF 'ln -sf /usr/bin/mawk /tmp/l && readlink /tmp/l && /tmp/l \"BEGIN{print 7}\"; rm /tmp/l'"
run "$BF 'touch /tmp/o && chown 42:42 /tmp/o && echo chown ok && stat -c \"%U %G\" /tmp/o; rm /tmp/o'"

sec "8. apt and real packages"
run "$BF 'cat /etc/resolv.conf; getent hosts deb.debian.org; echo dns rc=\$?'"
run "$BF 'dpkg --configure -a 2>&1 | tail -n 5; echo dpkg-configure rc=\${PIPESTATUS[0]}'"
run "$BF 'echo old > /tmp/h1 && ln -f /tmp/h1 /tmp/h2 && cat /tmp/h2 && echo hardlink emulation ok'"
run "$BF 'timeout 180 apt-get -o Debug::RunScripts=true update 2>&1 | tail -n 15; echo apt-update rc=\${PIPESTATUS[0]}'" 20
run "$BF 'time timeout 900 apt-get install -y --no-install-recommends file procps python3 git ca-certificates hostname 2>&1 | grep -vE \"^(Get|Selecting|Preparing|Unpacking|Setting up|Processing)\" | tail -n 25; echo apt-install rc=\${PIPESTATUS[0]}'" 40
run "$BF 'dpkg -l file procps python3 git ca-certificates hostname 2>&1 | tail -n 6'"
run "$BF 'file /bin/bash'"
run "$BF 'ps aux | head -n 5; free -m; uptime'"
run "$BF 'hostname; hostname -I'"
run "$BF 'python3 -c \"import sys,threading; t=threading.Thread(target=print,args=(1,)); t.start(); t.join(); print(sys.version.split()[0])\"'"
run "$BF 'python3 -c \"import multiprocessing as m; print(m.Pool(2).map(abs,[-1,-2]))\" 2>&1 | tail -n 3'"
run "$BF 'ls /etc/ssl/certs | wc -l; cd /tmp && rm -rf t && timeout 120 git clone -q --depth 1 https://github.com/zlacote/test t && cd t && git log --oneline | head -n 1 && git status --short | head -n 3; echo git rc=\$?'"
run "$BF 'timeout 180 apt-get install -y --reinstall hostname 2>&1 | tail -n 6'"
run "$BF 'ldconfig; echo ldconfig rc=\$?; ldconfig -p | head -n 2'"

sec "9. background process limit"
run 'pids=""; i=0; while [ $i -lt 40 ]; do /system/bin/sleep 120 >/dev/null 2>&1 & pids="$pids $!"; i=$((i+1)); done; sleep 25; n=0; for p in $pids; do kill -0 $p 2>/dev/null && n=$((n+1)); done; echo "alive after 25s: $n of 40"; kill $pids 2>/dev/null; true'

fi

sec "done"
