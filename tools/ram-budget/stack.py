#!/usr/bin/env python3
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
"""The deepest stack of a bare-metal image, read in its ELF file.

  stack.py <elf> <root> [--table=<function>,<function>...]
                        [--not-table=<function>]...
                        [--outside=<prefix>]...

The image is an ARMv6-M (Thumb) one, built with `-Z emit-stack-sizes` and
`-C symbol-mangling-version=v0`. Nothing is run.

- The frame of a function is the one the compiler recorded in the section
  `.stack_sizes` (llvm-readobj). A function without a record, which is one
  of the precompiled runtime, counts for what its code takes: the
  registers it pushes and what it subtracts from the stack pointer.
- The calls are read in the disassembly (llvm-objdump): `bl`, and the
  branches that leave a function, which are tail calls. A call through a
  register goes to every function whose address is in the literal pool of
  the caller. If there is none, the call is the one through the table of
  system calls, and goes to each function of `--table`, unless the caller
  is named by `--not-table`. A function is taken to have calls of one of
  the two kinds only: every function with a call through a register is
  printed, with how its calls were read, to be checked by eye.
- The depth of a function is the sum of the frames from `<root>` to it,
  its own included, on the deepest path. A function whose name starts
  with a prefix of `--outside` is left out: its frame is not counted and
  its calls are not followed, and the stack in use when it is called is
  printed.

Names are demangled (llvm-cxxfilt). `<root>`, `--table` and `--not-table`
name a function by a part of its name, which only one function may have.
A recursion ends the program with an error: there is no bound to give.
"""
import re
import subprocess
import sys

if len(sys.argv) < 3:
    raise SystemExit(__doc__)
elf, root_pattern = sys.argv[1], sys.argv[2]
table, not_table, outside = [], [], []
for arg in sys.argv[3:]:
    key, _, value = arg.partition("=")
    if key == "--table":
        table += value.split(",")
    elif key == "--not-table":
        not_table.append(value)
    elif key == "--outside":
        outside.append(value)
    else:
        raise SystemExit(__doc__)


def run(*cmd, text=None):
    done = subprocess.run(cmd, check=True, capture_output=True, text=True, input=text)
    return done.stdout


# The frames, by mangled name.
frames = {}
listing = run("llvm-readobj", "--stack-sizes", elf)
for m in re.finditer(r"Functions: \[([^\]]*)\]\s*Size: (0x[0-9A-Fa-f]+)", listing):
    for name in m.group(1).split(","):
        frames[name.strip()] = int(m.group(2), 16)
if not frames:
    raise SystemExit(f"{elf}: no frame is recorded (-Z emit-stack-sizes)")

# Where each function ends: what follows is padding, not code.
ends = {}
for line in run("llvm-nm", "--print-size", "--defined-only", elf).splitlines():
    parts = line.split()
    if len(parts) == 4 and parts[2] in "tTwW":
        ends[parts[3]] = (int(parts[0], 16) & ~1) + int(parts[1], 16)

# The calls, tail calls included, and what the code of each function takes
# of the stack: the registers of its first push, and every constant that it
# subtracts from the stack pointer.
BRANCHES = {"bl", "b", "beq", "bne", "bhs", "blo", "bmi", "bpl", "bvs", "bvc",
            "bhi", "bls", "bge", "blt", "bgt", "ble"}
calls, indirect, pushes, lowered, words, starts = {}, {}, {}, {}, {}, {}
current = None
for line in run("llvm-objdump", "-d", "--no-show-raw-insn", elf).splitlines():
    m = re.match(r"^([0-9a-f]+) <(.+)>:$", line)
    if m:
        current = m.group(2)
        starts[int(m.group(1), 16)] = current
        calls.setdefault(current, set())
        continue
    m = re.match(r"^\s*[0-9a-f]+:.*\.word\s+0x([0-9a-f]+)", line)
    if current is not None and m:
        words.setdefault(current, set()).add(int(m.group(1), 16))
        continue
    m = re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$", line)
    if current is None or not m:
        continue
    if current in ends and int(m.group(1), 16) >= ends[current]:
        continue
    op, args = m.group(2), m.group(3)
    if op in BRANCHES:
        target = re.search(r"<([^>+]+)(\+0x[0-9a-f]+)?>", args)
        if target and target.group(1) != current:
            calls[current].add(target.group(1))
    elif op in ("blx", "bx") and "lr" not in args:
        indirect[current] = indirect.get(current, 0) + 1
    elif op == "push" and current not in pushes:
        pushes[current] = 4 * len([r for r in args.strip("{} ").split(",") if r.strip()])
    elif op == "sub" and re.match(r"sp,\s*#", args):
        lowered[current] = lowered.get(current, 0) + int(args.split("#")[1], 0)

# A call through a register, to a constant of the caller.
resolved = set()
for name in indirect:
    for word in words.get(name, ()):
        if word & 1 and (word & ~1) in starts:
            calls[name].add(starts[word & ~1])
            resolved.add(name)

names = sorted(calls)
shown = dict(zip(names, run("llvm-cxxfilt", text="\n".join(names)).splitlines()))


def find(pattern):
    hits = [n for n in names if pattern in shown[n]]
    if len(hits) != 1:
        some = ", ".join(shown[h] for h in hits[:4])
        raise SystemExit(f"{pattern!r} names {len(hits)} functions {some}")
    return hits[0]


# The call through the table of system calls.
handlers = [find(pattern) for pattern in table]
skipped = [find(pattern) for pattern in not_table]
through_table = [n for n in indirect if n not in resolved and n not in skipped]
for caller in through_table:
    calls[caller].update(handlers)


def is_outside(name):
    return any(shown[name].startswith(prefix) for prefix in outside)


def taken(name):
    return pushes.get(name, 0) + lowered.get(name, 0)


def frame(name):
    return frames.get(name, taken(name))


# The stack in use when each function is entered, and how it is reached.
above, path, walking = {}, {}, []


def walk(name, depth, trail):
    if name in walking:
        raise SystemExit("recursion: " + " > ".join(shown[n] for n in walking + [name]))
    if above.get(name, -1) >= depth:
        return
    above[name], path[name] = depth, trail
    if is_outside(name):
        return
    walking.append(name)
    for callee in sorted(calls.get(name, ())):
        walk(callee, depth + frame(name), trail + [name])
    walking.pop()


def short(name):
    return re.sub(r"::<.*$", "", shown[name])


walk(find(root_pattern), 0, [])

inside = [n for n in above if not is_outside(n)]
deepest = max(inside, key=lambda n: above[n] + frame(n))
print(f"deepest stack: {above[deepest] + frame(deepest)} bytes")
for name in path[deepest] + [deepest]:
    note = "" if name in frames else "  (no record: read in its code)"
    print(f"  {frame(name):6}  {shown[name]}{note}")

print("\nstack in use when a function left out is called:")
for name in sorted((n for n in above if is_outside(n)), key=lambda n: (-above[n], shown[n])):
    print(f"  {above[name]:6}  {shown[name]}")
    print("          " + " > ".join(short(n) for n in path[name]))

# How far the reading of the code can be trusted: the functions that have
# a record, read the same way.
recorded = [n for n in inside if n in frames]
same = sum(1 for n in recorded if taken(n) == frames[n])
print(f"\nfunctions without a record of their frame, read in their code "
      f"(the same reading gives the record for {same} of the {len(recorded)} "
      f"functions that have one):")
for name in sorted((n for n in inside if n not in frames), key=lambda n: shown[n]):
    print(f"  {taken(name):6}  {shown[name]}")

print("\ncalls through a register:")
for name in sorted((n for n in inside if n in indirect), key=lambda n: shown[n]):
    if name in resolved:
        how = "to the constants of the function"
    elif name in skipped:
        how = "not followed"
    else:
        how = "to the table"
    print(f"  {indirect[name]}  {shown[name]}: {how}")
