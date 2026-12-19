#!/usr/bin/env python3
"""
Ayana syscall table and seccomp BPF filter generator.

Reads core/syscalls/<arch>.tbl (the single source of truth for syscall
metadata) and emits C headers into --out-dir:
  - syscall_table_gen.h : static struct ayana_syscall_desc table
  - bpf_filter_gen.h    : balanced-BST BPF bytecode for syscall classification

Verifies the generated BPF program against every syscall number and
argument-rule case before writing output.
"""

import argparse
import os
import re

MAX_SYSCALL_NR = 512

BPF_LD = 0x00
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_RET = 0x06
BPF_W = 0x00
BPF_ABS = 0x20
BPF_K = 0x00
BPF_AND = 0x50
BPF_JA = 0x00
BPF_JEQ = 0x10
BPF_JGT = 0x20
BPF_JGE = 0x30
BPF_JSET = 0x40

SECCOMP_RET_ALLOW = 0x7fff0000
SECCOMP_RET_TRAP = 0x00030000

TAG_ENGINE = 0x3a71
TAG_DESC = 0x3a72

DATA_ARG_LO = lambda idx: 16 + idx * 8

MAP_SHARED = 0x01
MAP_FIXED = 0x10
MAP_ANONYMOUS = 0x20
MAP_FIXED_NOREPLACE = 0x100000
MMAP_TRAP_MASK = MAP_SHARED | MAP_FIXED | MAP_FIXED_NOREPLACE

FUTEX_CMD_MASK = 0xfffffe7f
FUTEX_ALLOW_OPS = (1, 10, 3, 4, 5)

VALID_CLASSES = {
    "UNTRAPPED": "AYANA_SC_UNTRAPPED",
    "ENGINE": "AYANA_SC_ENGINE",
    "DESC": "AYANA_SC_DESC",
}

VALID_BPF_RULES = {
    "-": "AYANA_BPF_NONE",
    "MMAP": "AYANA_BPF_MMAP",
    "FUTEX": "AYANA_BPF_FUTEX",
}

VALID_FD_OUT = {
    "-": "AYANA_FDOUT_NONE",
    "RET": "AYANA_FDOUT_RET",
    "RET_FIXED": "AYANA_FDOUT_RET_FIXED",
    "PAIR0": "AYANA_FDOUT_PAIR0",
    "PAIR3": "AYANA_FDOUT_PAIR3",
    "FCNTL": "AYANA_FDOUT_FCNTL",
    "RECVMSG": "AYANA_FDOUT_RECVMSG",
}

VALID_ADDR = {
    "-": "AYANA_ADDR_NONE",
    "A0L1": "AYANA_ADDR_A0L1",
    "MREMAP": "AYANA_ADDR_MREMAP",
    "BRK": "AYANA_ADDR_BRK",
    "IOV": "AYANA_ADDR_IOV",
}

VALID_OUT_TRANS = {
    "PATH": "AYANA_OUT_PATH",
    "STAT": "AYANA_OUT_STAT",
    "DIRENT": "AYANA_OUT_DIRENT",
    "UID": "AYANA_OUT_UID",
    "PID": "AYANA_OUT_PID",
    "SOCKADDR": "AYANA_OUT_SOCKADDR",
    "SIG": "AYANA_OUT_SIG",
    "RLIMIT": "AYANA_OUT_RLIMIT",
    "UTS": "AYANA_OUT_UTS",
    "TIME": "AYANA_OUT_TIME",
    "XATTR": "AYANA_OUT_XATTR",
}

VALID_FLAGS = {
    "PURE_IO": "AYANA_SCF_PURE_IO",
    "DESC_MGMT": "AYANA_SCF_DESC_MGMT",
    "SOCK_ADDR_OPT": "AYANA_SCF_SOCK_ADDR_OPT",
    "IOCTL": "AYANA_SCF_IOCTL",
    "BLOCK": "AYANA_SCF_BLOCK",
    "WAIT": "AYANA_SCF_WAIT",
    "WAIT_ONLY": "AYANA_SCF_WAIT_ONLY",
    "VFD_POLL": "AYANA_SCF_VFD_POLL",
    "DISK_MOD": "AYANA_SCF_DISK_MOD",
    "PROC_CREATE": "AYANA_SCF_PROC_CREATE",
    "EXEC": "AYANA_SCF_EXEC",
    "EXIT": "AYANA_SCF_EXIT",
    "ENOSYS": "AYANA_SCF_ENOSYS",
    "PLATFORM_EMU": "AYANA_SCF_PLATFORM_EMU",
    "PI_FUTEX": "AYANA_SCF_PI_FUTEX",
    "MULTI_PROC": "AYANA_SCF_MULTI_PROC",
    "SHARED_MEM": "AYANA_SCF_SHARED_MEM",
    "NO_PATCH": "AYANA_SCF_NO_PATCH",
    "TIME_ONLY": "AYANA_SCF_TIME_ONLY",
}


def parse_path_args(spec, lineno):
    path_arg = [-1, -1]
    dirfd_arg = [-1, -1]
    if spec == "-":
        return path_arg, dirfd_arg
    parts = spec.split(",")
    if len(parts) > 2:
        raise ValueError(f"line {lineno}: too many path_args: {spec}")
    for i, part in enumerate(parts):
        m = re.fullmatch(r"(?:D([0-5]))?P([0-5])", part)
        if not m:
            raise ValueError(f"line {lineno}: invalid path_arg '{part}'")
        dirfd_arg[i] = int(m.group(1)) if m.group(1) is not None else -1
        path_arg[i] = int(m.group(2))
    return path_arg, dirfd_arg


def parse_arg_mask(spec, prefix, lineno):
    if spec == "-":
        return 0
    mask = 0
    for part in spec.split(","):
        if prefix:
            if not part.startswith(prefix):
                raise ValueError(f"line {lineno}: expected '{prefix}<0-5>', got '{part}'")
            part = part[len(prefix):]
        if not re.fullmatch(r"[0-5]", part):
            raise ValueError(f"line {lineno}: invalid arg index '{part}'")
        mask |= 1 << int(part)
    return mask


def parse_bitmask(spec, valid_map, lineno, col_name):
    if spec == "-":
        return []
    out = []
    for tok in spec.split(","):
        if tok not in valid_map:
            raise ValueError(f"line {lineno}: unknown {col_name} token '{tok}'")
        out.append(valid_map[tok])
    return out


def parse_table(path):
    entries = {}
    with open(path, "r", encoding="ascii") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            cols = line.split()
            if len(cols) != 11:
                raise ValueError(f"line {lineno}: expected 11 columns, got {len(cols)}: {line}")
            nr_s, name, sc_cls, bpf_rule, path_s, pid_s, fdin_s, fdout_s, addr_s, out_s, flags_s = cols
            nr = int(nr_s, 10)
            if nr < 0 or nr >= MAX_SYSCALL_NR:
                raise ValueError(f"line {lineno}: nr {nr} out of range 0..{MAX_SYSCALL_NR - 1}")
            if nr in entries:
                raise ValueError(f"line {lineno}: duplicate syscall nr {nr}")
            if sc_cls not in VALID_CLASSES:
                raise ValueError(f"line {lineno}: invalid class '{sc_cls}'")
            if bpf_rule not in VALID_BPF_RULES:
                raise ValueError(f"line {lineno}: invalid bpf_rule '{bpf_rule}'")
            if fdout_s not in VALID_FD_OUT:
                raise ValueError(f"line {lineno}: invalid fd_out '{fdout_s}'")
            if addr_s not in VALID_ADDR:
                raise ValueError(f"line {lineno}: invalid addr_args '{addr_s}'")

            path_arg, dirfd_arg = parse_path_args(path_s, lineno)
            pid_mask = parse_arg_mask(pid_s, "A", lineno)
            fdin_mask = parse_arg_mask(fdin_s, "", lineno)
            out_trans = parse_bitmask(out_s, VALID_OUT_TRANS, lineno, "out_trans")
            flags = parse_bitmask(flags_s, VALID_FLAGS, lineno, "flags")

            if name == "rt_sigreturn" and (sc_cls != "UNTRAPPED" or "AYANA_SCF_NO_PATCH" not in flags):
                raise ValueError(f"line {lineno}: rt_sigreturn must be UNTRAPPED with NO_PATCH")

            entries[nr] = {
                "nr": nr,
                "name": name,
                "class": sc_cls,
                "class_c": VALID_CLASSES[sc_cls],
                "bpf_rule": bpf_rule,
                "bpf_rule_c": VALID_BPF_RULES[bpf_rule],
                "path_arg": path_arg,
                "dirfd_arg": dirfd_arg,
                "pid_mask": pid_mask,
                "fdin_mask": fdin_mask,
                "fdout_c": VALID_FD_OUT[fdout_s],
                "addr_c": VALID_ADDR[addr_s],
                "out_trans": out_trans,
                "flags": flags,
            }
    return entries


def insn(code, jt, jf, k):
    assert 0 <= jt <= 255, f"jt out of range: {jt}"
    assert 0 <= jf <= 255, f"jf out of range: {jf}"
    return (code, jt, jf, k & 0xffffffff)


def action_for_nr(entries, nr):
    e = entries.get(nr)
    if e is None:
        return "ALLOW"
    if e["bpf_rule"] == "MMAP":
        return "RULE_MMAP"
    if e["bpf_rule"] == "FUTEX":
        return "RULE_FUTEX"
    if e["class"] == "UNTRAPPED":
        return "ALLOW"
    if e["class"] == "ENGINE":
        return "TRAP_ENGINE"
    if e["class"] == "DESC":
        return "TRAP_DESC"
    raise ValueError(f"unexpected class for {nr}")


def emit_leaf(action):
    if action == "ALLOW":
        return [insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW)]
    if action == "TRAP_ENGINE":
        return [insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP | TAG_ENGINE)]
    if action == "TRAP_DESC":
        return [insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP | TAG_DESC)]
    if action == "RULE_MMAP":
        return [
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, DATA_ARG_LO(3)),
            insn(BPF_JMP | BPF_JSET | BPF_K, 2, 0, MMAP_TRAP_MASK),
            insn(BPF_JMP | BPF_JSET | BPF_K, 0, 1, MAP_ANONYMOUS),
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP | TAG_ENGINE),
        ]
    if action == "RULE_FUTEX":
        code = [
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, DATA_ARG_LO(1)),
            insn(BPF_ALU | BPF_AND | BPF_K, 0, 0, FUTEX_CMD_MASK),
        ]
        n = len(FUTEX_ALLOW_OPS)
        for idx, op in enumerate(FUTEX_ALLOW_OPS):
            rem = n - 1 - idx
            code.append(insn(BPF_JMP | BPF_JEQ | BPF_K, rem + 1, 0, op))
        code.append(insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP | TAG_ENGINE))
        code.append(insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
        return code
    raise ValueError(f"unknown leaf action {action}")


def build_bst(intervals):
    if len(intervals) == 1:
        return emit_leaf(intervals[0][2])
    mid = len(intervals) // 2
    split_nr = intervals[mid][0]
    left_code = build_bst(intervals[:mid])
    right_code = build_bst(intervals[mid:])
    if len(left_code) <= 255:
        head = [insn(BPF_JMP | BPF_JGE | BPF_K, len(left_code), 0, split_nr)]
    else:
        head = [
            insn(BPF_JMP | BPF_JGE | BPF_K, 0, 1, split_nr),
            insn(BPF_JMP | BPF_JA, 0, 0, len(left_code)),
        ]
    return head + left_code + right_code


def build_bpf_body(entries):
    intervals = []
    cur_lo = 0
    cur_act = action_for_nr(entries, 0)
    for nr in range(1, MAX_SYSCALL_NR):
        act = action_for_nr(entries, nr)
        if act != cur_act:
            intervals.append((cur_lo, nr - 1, cur_act))
            cur_lo = nr
            cur_act = act
    intervals.append((cur_lo, MAX_SYSCALL_NR - 1, cur_act))

    bst = build_bst(intervals)
    if len(bst) <= 254:
        prog = [
            insn(BPF_JMP | BPF_JGE | BPF_K, len(bst), 0, MAX_SYSCALL_NR),
        ] + bst + [
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ]
    else:
        prog = [
            insn(BPF_JMP | BPF_JGE | BPF_K, 0, 1, MAX_SYSCALL_NR),
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ] + bst
    return prog, len(intervals)


def eval_bpf_body(prog, nr, args):
    a = nr & 0xffffffff
    pc = 0
    steps = 0
    while pc < len(prog):
        steps += 1
        assert steps <= len(prog) + 1, "infinite loop in BPF"
        code, jt, jf, k = prog[pc]
        cls = code & 0x07
        if cls == BPF_RET:
            return k
        if cls == BPF_LD:
            assert code == (BPF_LD | BPF_W | BPF_ABS)
            if k == 0:
                a = nr & 0xffffffff
            else:
                assert 16 <= k < 64 and (k % 4) == 0
                idx = (k - 16) // 8
                word = (k - 16) % 8
                val = args[idx]
                a = (val & 0xffffffff) if word == 0 else ((val >> 32) & 0xffffffff)
            pc += 1
        elif cls == BPF_ALU:
            assert code == (BPF_ALU | BPF_AND | BPF_K)
            a &= k
            pc += 1
        elif cls == BPF_JMP:
            op = code & 0xf0
            if op == BPF_JA:
                pc += 1 + k
            elif op == BPF_JEQ:
                pc += 1 + (jt if a == k else jf)
            elif op == BPF_JGT:
                pc += 1 + (jt if a > k else jf)
            elif op == BPF_JGE:
                pc += 1 + (jt if a >= k else jf)
            elif op == BPF_JSET:
                pc += 1 + (jt if (a & k) != 0 else jf)
            else:
                raise AssertionError(f"unsupported jmp op {op:#x}")
        else:
            raise AssertionError(f"unsupported bpf class {cls:#x}")
    raise AssertionError("BPF fell off end without RET")


def verify_bpf_body(entries, prog):
    zeros = [0] * 6
    for nr in list(range(MAX_SYSCALL_NR)) + [-1, MAX_SYSCALL_NR, MAX_SYSCALL_NR + 1, 99999]:
        act = action_for_nr(entries, nr) if 0 <= nr < MAX_SYSCALL_NR else "ALLOW"
        if act == "ALLOW":
            got = eval_bpf_body(prog, nr, zeros)
            assert got == SECCOMP_RET_ALLOW, f"nr={nr}: expected ALLOW, got {got:#x}"
        elif act == "TRAP_ENGINE":
            got = eval_bpf_body(prog, nr, zeros)
            assert got == (SECCOMP_RET_TRAP | TAG_ENGINE), f"nr={nr}: expected TRAP_ENGINE, got {got:#x}"
        elif act == "TRAP_DESC":
            got = eval_bpf_body(prog, nr, zeros)
            assert got == (SECCOMP_RET_TRAP | TAG_DESC), f"nr={nr}: expected TRAP_DESC, got {got:#x}"
        elif act == "RULE_MMAP":
            cases = [
                (0x02 | MAP_ANONYMOUS, SECCOMP_RET_ALLOW),
                (0x02, SECCOMP_RET_TRAP | TAG_ENGINE),
                (MAP_SHARED | MAP_ANONYMOUS, SECCOMP_RET_TRAP | TAG_ENGINE),
                (0x03 | MAP_ANONYMOUS, SECCOMP_RET_TRAP | TAG_ENGINE),
                (0x02 | MAP_ANONYMOUS | MAP_FIXED, SECCOMP_RET_TRAP | TAG_ENGINE),
                (0x02 | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, SECCOMP_RET_TRAP | TAG_ENGINE),
                (MAP_SHARED, SECCOMP_RET_TRAP | TAG_ENGINE),
            ]
            for flags, exp in cases:
                got = eval_bpf_body(prog, nr, [0, 4096, 3, flags, 0xffffffff, 0])
                assert got == exp, f"mmap flags={flags:#x}: expected {exp:#x}, got {got:#x}"
        elif act == "RULE_FUTEX":
            for op in range(16):
                for mod in (0, 0x80, 0x100, 0x180):
                    exp = SECCOMP_RET_ALLOW if op in FUTEX_ALLOW_OPS else (SECCOMP_RET_TRAP | TAG_ENGINE)
                    got = eval_bpf_body(prog, nr, [0, op | mod, 0, 0, 0, 0])
                    assert got == exp, f"futex op={op | mod:#x}: expected {exp:#x}, got {got:#x}"


def write_syscall_table_h(out_path, arch, entries):
    lines = [
        "/* Auto-generated by tools/gen-syscalls.py -- DO NOT EDIT. */",
        f"#ifndef AYANA_SYSCALL_TABLE_GEN_{arch.upper()}_H",
        f"#define AYANA_SYSCALL_TABLE_GEN_{arch.upper()}_H",
        "",
        '#include "ayana/dispatch.h"',
        "",
        f"const struct ayana_syscall_desc ayana_syscalls_{arch}[AYANA_MAX_SYSCALL_NR] = {{",
    ]
    for nr in sorted(entries.keys()):
        e = entries[nr]
        out_expr = " | ".join(e["out_trans"]) if e["out_trans"] else "0u"
        flg_expr = " | ".join(e["flags"]) if e["flags"] else "0u"
        lines.append(
            f"  [{nr}] = {{ {nr}u, 1u, {e['class_c']}, {e['bpf_rule_c']}, "
            f"{e['fdout_c']}, {e['addr_c']}, 0x{e['fdin_mask']:02x}u, 0x{e['pid_mask']:02x}u, "
            f"{{{e['path_arg'][0]}, {e['path_arg'][1]}}}, "
            f"{{{e['dirfd_arg'][0]}, {e['dirfd_arg'][1]}}}, "
            f"({out_expr}), ({flg_expr}), \"{e['name']}\" }},"
        )
    lines += [
        "};",
        "",
        f"#endif /* AYANA_SYSCALL_TABLE_GEN_{arch.upper()}_H */",
        "",
    ]
    with open(out_path, "w", encoding="ascii") as f:
        f.write("\n".join(lines))


def write_bpf_filter_h(out_path, arch, prog, interval_count):
    lines = [
        "/* Auto-generated by tools/gen-syscalls.py -- DO NOT EDIT. */",
        f"#ifndef AYANA_BPF_FILTER_GEN_{arch.upper()}_H",
        f"#define AYANA_BPF_FILTER_GEN_{arch.upper()}_H",
        "",
        '#include "ayana/filter.h"',
        "",
        f"/* Balanced interval BST ({interval_count} merged intervals, {len(prog)} insns). */",
        f"#define AYANA_BPF_{arch.upper()}_BODY_LEN {len(prog)}u",
        "",
        f"static const struct ayana_sock_filter ayana_bpf_{arch}_body[{len(prog)}] = {{",
    ]
    for code, jt, jf, k in prog:
        lines.append(f"  {{ 0x{code:04x}u, {jt:3d}u, {jf:3d}u, 0x{k:08x}u }},")
    lines += [
        "};",
        "",
        f"#endif /* AYANA_BPF_FILTER_GEN_{arch.upper()}_H */",
        "",
    ]
    with open(out_path, "w", encoding="ascii") as f:
        f.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="aarch64", choices=["aarch64"])
    ap.add_argument("--table", default=None)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tbl_path = args.table or os.path.join(root, "core", "syscalls", f"{args.arch}.tbl")
    entries = parse_table(tbl_path)
    prog, intervals = build_bpf_body(entries)
    verify_bpf_body(entries, prog)

    os.makedirs(args.out_dir, exist_ok=True)
    write_syscall_table_h(os.path.join(args.out_dir, "syscall_table_gen.h"), args.arch, entries)
    write_bpf_filter_h(os.path.join(args.out_dir, "bpf_filter_gen.h"), args.arch, prog, intervals)

    n_untrapped = sum(1 for e in entries.values() if e["class"] == "UNTRAPPED")
    n_engine = sum(1 for e in entries.values() if e["class"] == "ENGINE")
    n_desc = sum(1 for e in entries.values() if e["class"] == "DESC")
    print(
        f"gen-syscalls [{args.arch}]: {len(entries)} syscalls "
        f"(engine={n_engine}, desc={n_desc}, untrapped={n_untrapped}), "
        f"{intervals} intervals, {len(prog)} BPF insns (verified)."
    )


if __name__ == "__main__":
    main()
