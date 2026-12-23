#!/usr/bin/env python3
# From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/tools/thumb_unicorn.py: unchanged
# Copyright the glitchshield (Rust) contributors.
# SPDX-License-Identifier: Apache-2.0
"""Cross-check of the ARMv6-M Thumb simulator against Unicorn (QEMU).

Not needed to build or to run the campaign: this is how the known-answer
vectors of `src/thumb_vectors.txt` were produced and how the fault-free
runs of the firmware were compared with an independent emulator. Needs
the `unicorn` Python package (2.1.x: `pip install unicorn`).

  thumb_unicorn.py vectors [--per-insn N] [--seed S] [--sample K] > FILE
      One instruction executed from a pseudo-random machine state, for
      EVERY 16-bit encoding and for the 32-bit ones, N states each;
      prints what Unicorn did. `cargo test` replays the file kept in
      src/thumb_vectors.txt; `THUMB_VECTORS=FILE cargo test -- --ignored
      thumb_vectors_from_file` replays any other one. --sample K keeps
      about one vector in K (stratified by instruction class) to make
      the file that is kept in the repository.

  thumb_unicorn.py trace ELF [--input HEX16] < TRACE
      TRACE is the output of `glitchshield-campaign --trace ELF
      --trace-input HEX16`. Runs the same image under Unicorn and
      compares pc, the registers and the flags before every instruction,
      then the end of the run and the words written to the debug port.

Where the simulator deliberately does not follow Unicorn (see the list in
`campaign/README.md`), the vectors are not generated:
  * `cbz`/`cbnz` and `it`: QEMU executes them on a Cortex-M0, the
    architecture (and LLVM) say they are undefined on ARMv6-M;
  * `setend`, `cps` with other flags than `i`, `msr`/`mrs` with `sp` or `pc`: QEMU
    executes them, the simulator treats them as undefined;
  * `wfi`/`wfe`: QEMU goes on, the simulator waits forever; `yield` is an
    exception for Unicorn and a `nop` for the simulator;
  * a write of an unaligned value to SP: this QEMU keeps bits 0 and 1.
"""
import struct
import sys

from unicorn import (UC_ARCH_ARM, UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_WRITE,
                     UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
                     Uc, UcError)
from unicorn import arm_const as A

FLASH_BASE, FLASH_SIZE = 0x2000_0000, 0x1_0000
RAM_BASE, RAM_SIZE = 0x8000_0000, 0x2000
M32 = 0xFFFF_FFFF
FETCH_ERRORS = (UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_PROT)
REGS = [A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3,
        A.UC_ARM_REG_R4, A.UC_ARM_REG_R5, A.UC_ARM_REG_R6, A.UC_ARM_REG_R7,
        A.UC_ARM_REG_R8, A.UC_ARM_REG_R9, A.UC_ARM_REG_R10, A.UC_ARM_REG_R11,
        A.UC_ARM_REG_R12, A.UC_ARM_REG_SP, A.UC_ARM_REG_LR]


def new_core():
    # UC_MODE_MCLASS would override the CPU model: Thumb mode plus the
    # Cortex-M0 model is what gives an ARMv6-M core.
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M0)
    uc.mem_map(FLASH_BASE, FLASH_SIZE, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_map(RAM_BASE, RAM_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    return uc


# --- the pseudo-random machine state; the same code is in tests_thumb.rs ---

class Rng:
    def __init__(self, seed):
        self.s = ((seed * 0x9E3779B1 + 0x7F4A7C15) & M32) | 1

    def next(self):
        x = self.s
        x ^= (x << 13) & M32
        x ^= x >> 17
        x ^= (x << 5) & M32
        self.s = x
        return x


EDGE = [0, 1, 2, 31, 32, 33, 255, 0x100, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0xFFFF_FF80]
CODE_OFFSET = 0x1000


def pick(rng):
    kind = rng.next() % 8
    v = rng.next()
    if kind <= 1:
        return v
    if kind == 2:
        return EDGE[v % 12]
    if kind == 3:
        return v % 64
    if kind <= 5:
        return RAM_BASE + 0x800 + ((v % 0x400) & ~3)
    if kind == 6:
        return RAM_BASE + 0x800 + v % 0x400
    return FLASH_BASE + CODE_OFFSET + v % 0x400


def state(seed):
    """(r0..r12, sp, lr), flags, pc for `seed`."""
    rng = Rng(seed)
    regs = [pick(rng) for _ in range(13)]
    regs.append(RAM_BASE + 0x1000 + 4 * (rng.next() % 0x100))
    regs.append(pick(rng))
    flags = rng.next() & 0xF000_0000
    pc = FLASH_BASE + CODE_OFFSET + 2 * (rng.next() & 1)
    return regs, flags, pc


def flash_image():
    return b"".join(struct.pack("<I", ((k * 0x9E3779B1) ^ 0xA5A5_A5A5) & M32)
                    for k in range(FLASH_SIZE // 4))


def ram_image():
    return b"".join(struct.pack("<I", ((k * 0x85EB_CA6B) ^ 0x5A5A_5A5A) & M32)
                    for k in range(RAM_SIZE // 4))


def device_address(value):
    """The simulated device has registers where Unicorn has nothing."""
    return 0x0FFF_F000 <= value < 0x1000_2000 or 0x1800_2000 <= value < 0x1800_5000


def insn_len(h):
    return 4 if h >> 11 >= 0x1D else 2


def skipped(raw):
    h1, h2 = raw & 0xFFFF, raw >> 16
    if h1 & 0xFFF0 == 0xF380 and h1 & 15 in (13, 15) and h2 & 0xFF00 == 0x8800:  # msr from sp, pc
        return True
    if h1 == 0xF3EF and h2 & 0xFD00 == 0x8D00:  # mrs to sp, pc
        return True
    if h1 & 0xF500 == 0xB100:          # cbz, cbnz
        return True
    if h1 & 0xFF00 == 0xBF00 and h1 & 0xF:  # it
        return True
    if h1 & 0xFFE0 == 0xB660 and h1 not in (0xB662, 0xB672):  # cps, not  alone
        return True
    if h1 & 0xFFF0 == 0xB650:          # setend
        return True
    return h1 in (0xBF10, 0xBF20, 0xBF30)  # yield, wfe, wfi


def klass(raw):
    """Instruction class, to sample the kept vectors evenly."""
    h = raw & 0xFFFF
    if insn_len(h) == 4:
        return 0x1000 | (h >> 11 << 4) | ((raw >> 28) & 0xD)
    if h >> 12 == 4 and h & 0x0C00 == 0:
        return 0x100 | (h >> 6)
    if h >> 12 == 4 and h & 0x0800 == 0:
        return 0x200 | (h >> 7)
    if h >> 12 == 11:
        return 0x300 | (h >> 6 & 0x3F)
    if h >> 12 == 13:
        return 0x400 | (h >> 8 & 0xF)
    return h >> 9


def vectors(per_insn, seed0, sample):
    flash0 = bytearray(flash_image())
    ram0 = ram_image()
    encodings = [h for h in range(0xE800) if not skipped(h)]
    # 32-bit: bl with every bit of the offset, every msr / mrs / barrier
    # with every register and SYSm that exists, should-be bits flipped,
    # undefined encodings of ARMv7-M.
    wide = []
    for bit in range(11):
        for s in (0, 1):
            for j in (0, 1, 2, 3):
                wide.append((0xF000 | s << 10 | 1 << bit >> 1, 0xD000 | (j & 1) << 11 | (j >> 1) << 13 | 1 << bit))
                wide.append((0xF000 | s << 10 | (1 << bit) & 0x3FF, 0xD000 | (j & 1) << 11 | (j >> 1) << 13))
    for reg in range(16):
        for sysm in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17, 20):
            wide.append((0xF380 | reg, 0x8800 | sysm))
            wide.append((0xF3EF, 0x8000 | reg << 8 | sysm))
    for option in range(16):
        for op in range(16):
            wide.append((0xF3BF, 0x8F00 | op << 4 | option))
    wide += [(0xF7F0, 0xA000), (0xF7FF, 0xAFFF), (0xF240, 0x0001), (0xFB90, 0xF0F1),
             (0xF000, 0xB800), (0xF000, 0x8000), (0xE92D, 0x4010), (0xF8DF, 0x0004),
             (0xEA40, 0x0001), (0xF3EF, 0x9000), (0xF390, 0x8800), (0xF380, 0x8900),
             (0xF3AF, 0x8000), (0xF000, 0xC000), (0xF000, 0xE800), (0xFFFF, 0xFFFF)]
    rng = Rng(seed0 ^ 0x1234_5678)
    for _ in range(400):
        wide.append((0xE800 + rng.next() % 0x1800, rng.next() & 0xFFFF))
    encodings += [h1 | h2 << 16 for h1, h2 in wide if not skipped(h1 | h2 << 16)]

    print("# One Thumb instruction executed by Unicorn (QEMU) as a Cortex-M0.")
    print("# Generated by tools/thumb_unicorn.py, do not edit. Format:")
    print("#   <instruction> <state seed> <outcome> [<pc> <flags> <changes>...]")
    print("# The state before is derived from the seed (tests_thumb.rs). After an")
    print("# `ok` come the new pc, the flags and whatever else changed: rN=value,")
    print("# mADDR=byte. The other outcomes are `exit` (svc) and `crash`.")
    uc = None
    seed = seed0
    unaligned_sp = 0
    kept = {}
    for raw in encodings:
        done = 0
        while done < per_insn:
            seed = (seed + 1) & M32
            regs, flags, pc = state(seed)
            if any(device_address(value) for value in regs):
                continue
            done += 1
            if uc is None:
                uc = new_core()
                uc.hook_add(UC_HOOK_INTR, lambda u, intno, events: (events.append(intno), u.emu_stop()), events := [])
                uc.mem_write(FLASH_BASE, bytes(flash0))
            length = insn_len(raw & 0xFFFF)
            # restore the previous instruction, write this one
            uc.mem_write(FLASH_BASE + CODE_OFFSET, bytes(flash0[CODE_OFFSET:CODE_OFFSET + 8]))
            uc.mem_write(pc, struct.pack("<I", raw)[:length])
            # Unicorn keeps the translation of what was there before
            uc.ctl_remove_cache(FLASH_BASE + CODE_OFFSET, FLASH_BASE + CODE_OFFSET + 8)
            uc.mem_write(RAM_BASE, ram0)
            for reg, value in zip(REGS, regs):
                uc.reg_write(reg, value)
            uc.reg_write(A.UC_ARM_REG_XPSR, flags | 0x0100_0000)
            del events[:]
            try:
                uc.emu_start(pc | 1, 0, count=1)
                error = None
            except UcError as e:
                error = e
            new_pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
            thumb = uc.reg_read(A.UC_ARM_REG_XPSR) & 0x0100_0000
            if error is not None and error.errno in FETCH_ERRORS and thumb and not events:
                # The instruction was executed: it is a branch, and what
                # Unicorn could not do is fetch at its target.
                error = None
            after = [uc.reg_read(reg) for reg in REGS]
            if error is None and not events and after[13] & 3:
                # QEMU 5.0 keeps bits 0 and 1 of SP; on ARMv6-M they are
                # RAZ/WI (the simulator has a unit test for that).
                unaligned_sp += 1
                uc = None
                continue
            if error is not None or (events and events[0] != 2) or not thumb:
                # a cleared Thumb bit is the INVSTATE fault of the next
                # instruction
                outcome = "crash"
            elif events:
                outcome = "exit"
            else:
                changes = ["r%d=%08x" % (n, b) for n, (a, b) in enumerate(zip(regs, after)) if a != b]
                ram = uc.mem_read(RAM_BASE, RAM_SIZE)
                if ram != ram0:
                    changes += ["m%08x=%02x" % (RAM_BASE + n, ram[n])
                                for n in range(RAM_SIZE) if ram[n] != ram0[n]]
                outcome = "ok %08x %x %s" % (new_pc, uc.reg_read(A.UC_ARM_REG_XPSR) >> 28,
                                             " ".join(changes))
            if not outcome.startswith("ok") or raw & 0xFFF0 == 0xF380 or raw in (0xB662, 0xB672):
                # an exception leaves the core in a state that is not
                # worth restoring by hand, and so do msr and cps
                uc = None
            line = ("%0*x %08x %s" % (2 * length, raw, seed, outcome)).rstrip()
            if sample <= 1:
                print(line)
            else:
                key = (klass(raw), outcome.split()[0])
                kept.setdefault(key, []).append(line)
    print("%d states skipped: Unicorn left bits 0 or 1 of SP set" % unaligned_sp, file=sys.stderr)
    for key in sorted(kept):
        lines = kept[key]
        step = max(1, min(sample, len(lines) // 6))
        for line in lines[::step][:max(6, len(lines) // sample)]:
            print(line)


# --- lockstep trace of a firmware image ---

def load_elf(path):
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF" and struct.unpack_from("<H", data, 18)[0] == 40, "not an ARM ELF"
    phoff, = struct.unpack_from("<I", data, 28)
    phentsize, phnum = struct.unpack_from("<HH", data, 42)
    segments = []
    for i in range(phnum):
        kind, offset, vaddr, _, filesz, _ = struct.unpack_from("<IIIIII", data, phoff + i * phentsize)
        if kind == 1 and filesz:
            segments.append((vaddr, data[offset:offset + filesz]))
    return segments


def trace(path, input_bytes, lines):
    uc = new_core()
    for vaddr, content in load_elf(path):
        if RAM_BASE <= vaddr < RAM_BASE + RAM_SIZE or FLASH_BASE <= vaddr < FLASH_BASE + FLASH_SIZE:
            # flash is mapped read-only for the guest, not for us
            uc.mem_write(vaddr, content)
    # the device registers, as plain memory: input, try counter, key slot
    uc.mem_map(0x1000_0000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(0x1800_3000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_write(0x1000_0000, input_bytes)
    uc.mem_write(0x1000_06F4, struct.pack("<II", 3, ~3 & M32))
    uc.mem_write(0x1000_0948, bytes([0xA5, 0x3C, 0x96, 0xC3, 0x5A, 0x69, 0x0F, 0xF1]))
    debug, events, steps = [], [], [0]
    uc.hook_add(UC_HOOK_MEM_WRITE,
                lambda u, access, address, size, value, d: debug.append(value & M32),
                begin=0x1000_0390, end=0x1000_0393)
    uc.hook_add(UC_HOOK_INTR, lambda u, intno, d: (events.append(intno), u.emu_stop()))
    expected = iter(lines)

    def on_code(u, address, size, d):
        values = [u.reg_read(reg) for reg in REGS] + [u.reg_read(A.UC_ARM_REG_XPSR) & 0xF000_0000]
        mine = "%08x " % address + " ".join("%08x" % value for value in values)
        theirs = next(expected).split()
        theirs = " ".join(theirs[:1] + theirs[2:])
        if mine != theirs:
            print("MISMATCH at instruction %d:\n  unicorn   %s\n  simulator %s" % (steps[0], mine, theirs))
            sys.exit(1)
        steps[0] += 1

    uc.hook_add(UC_HOOK_CODE, on_code)
    sp, pc = struct.unpack("<II", uc.mem_read(FLASH_BASE, 8))
    uc.reg_write(A.UC_ARM_REG_SP, sp)
    uc.reg_write(A.UC_ARM_REG_LR, 0xFFFF_FFFF)
    # the flags are UNKNOWN at reset: QEMU starts with Z set, the simulator
    # with all four clear
    uc.reg_write(A.UC_ARM_REG_XPSR, 0x0100_0000)
    try:
        uc.emu_start(pc, 0, count=60_000_000)
        end = "Exit" if events == [2] else "events %r" % events
    except UcError as e:
        end = "error %s" % e
    stop = next(expected).split()
    words = next(expected)
    mine = "debug [" + ", ".join("%08x" % word for word in debug) + "]"
    if stop[:2] != ["stop", end] or int(stop[3]) != steps[0] or words.strip() != mine:
        print("MISMATCH at the end:\n  unicorn   %s after %d, %s\n  simulator %s, %s"
              % (end, steps[0], mine, " ".join(stop), words.strip()))
        sys.exit(1)
    print("ok: %d instructions, %d debug words, same registers and flags before every instruction"
          % (steps[0], len(debug)))


def main():
    args = sys.argv[1:]

    def option(name, default):
        return args[args.index(name) + 1] if name in args else default

    if args[:1] == ["vectors"]:
        vectors(int(option("--per-insn", "4")), int(option("--seed", "1")), int(option("--sample", "1")))
    elif args[:1] == ["trace"]:
        trace(args[1], bytes.fromhex(option("--input", "00" * 8)), sys.stdin)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
