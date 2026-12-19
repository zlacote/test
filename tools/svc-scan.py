#!/usr/bin/env python3
"""Survey syscall instruction sites in aarch64 ELF files.

Data for the design question: can every `svc #0` in a distribution's
executable code be found and replaced safely?

For each 64-bit little-endian aarch64 ELF given (files or directories):
  - aligned words equal to `svc #0` inside executable sections (.text etc.);
  - such words inside executable segments but outside executable sections
    (data that shares an executable segment: a naive segment scan would
    take these for instructions);
  - sites where none of the 8 preceding instructions writes x8/w8 (the
    syscall number register), found with objdump: candidates for data
    misread as code, or unusual code;
  - for libc and ld.so: sites whose syscall number comes from a register
    or memory instead of an immediate, i.e. one instruction serving many
    syscalls (generic wrappers, glibc's cancellation bridge), with the
    function that contains each.

Usage: svc-scan.py OBJDUMP PATH...
"""
import os
import re
import struct
import subprocess
import sys

SVC0 = 0xD4000001
X8_WRITE = re.compile(r"\t(mov|movz|movk|ldr|add|sub|orr|ldrsw)\s+[wx]8,")
X8_IMM = re.compile(r"\t(mov|movz)\s+[wx]8,\s*#")
LABEL = re.compile(r"^[0-9a-f]+ <([^>]+)>:")


def elf_info(data):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        return None
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
    segs = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", data, e_phoff + i * e_phentsize)
        if p_type == 1 and p_flags & 1:
            segs.append((p_offset, p_filesz))
    secs = []
    if e_shoff and e_shnum:
        hdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        stroff = hdrs[e_shstrndx][4] if e_shstrndx < len(hdrs) else 0
        for h in hdrs:
            name_off, sh_type, sh_flags, _, sh_offset, sh_size = h[:6]
            if sh_type != 8 and sh_flags & 4:  # SHF_EXECINSTR, not NOBITS
                end = data.index(b"\0", stroff + name_off)
                secs.append((data[stroff + name_off:end].decode(), sh_offset, sh_size))
    return segs, secs


def words(data, off, size):
    off4 = (off + 3) & ~3
    for o in range(off4, off + size - 3, 4):
        if struct.unpack_from("<I", data, o)[0] == SVC0:
            yield o


def scan(objdump, path, totals):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return
    info = elf_info(data)
    if not info:
        return
    segs, secs = info
    in_secs = set()
    for _, off, size in secs:
        in_secs.update(words(data, off, size))
    in_segs = set()
    for off, size in segs:
        in_segs.update(words(data, off, size))
    outside = in_segs - in_secs
    suspicious = 0
    if in_secs:
        out = subprocess.run([objdump, "-d", "--no-show-raw-insn", path], capture_output=True, text=True).stdout
        recent = []
        func = "?"
        variable = {}
        for line in out.splitlines():
            m = LABEL.match(line)
            if m:
                func = m.group(1)
            if "\t" not in line:
                recent = []
                continue
            if re.search(r"\tsvc\s+#0x0\b", line):
                if not any(X8_WRITE.search(r) for r in recent[-8:]):
                    suspicious += 1
                last = next((r for r in reversed(recent[-8:]) if X8_WRITE.search(r)), None)
                if last is None or not X8_IMM.search(last):
                    variable[func] = variable.get(func, 0) + 1
            recent.append(line)
        if os.path.basename(path).startswith(("libc.so", "ld-linux")) and variable:
            print(f"{path}: sites whose syscall number is not a constant: {sum(variable.values())} in "
                  + ", ".join(f"{k} ({v})" for k, v in sorted(variable.items())))
    totals["files"] += 1
    if in_secs:
        totals["with_svc"] += 1
    totals["sites"] += len(in_secs)
    totals["outside"] += len(outside)
    totals["suspicious"] += suspicious
    if outside or suspicious or os.path.basename(path).startswith(("libc.so", "ld-linux")):
        print(f"{path}: sites {len(in_secs)}, svc-like data words outside code sections {len(outside)}, "
              f"sites without x8 set nearby {suspicious}, no section headers {not secs}")


def main():
    objdump = sys.argv[1]
    totals = dict(files=0, with_svc=0, sites=0, outside=0, suspicious=0)
    for p in sys.argv[2:]:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for n in files:
                    fp = os.path.join(root, n)
                    if os.path.isfile(fp) and not os.path.islink(fp):
                        scan(objdump, fp, totals)
        else:
            scan(objdump, p, totals)
    print("total: aarch64 ELF files {files}, with svc {with_svc}, sites {sites}, "
          "svc-like data words outside code sections {outside}, sites without x8 set nearby {suspicious}".format(**totals))


if __name__ == "__main__":
    main()
