# Interpreter vectors

`vectors.txt` is what upstream's interpreter makes of 34 441 instructions:
the output of `cpu-oracle vectors`, a program that links upstream's
`vm/src/cpu.c`, unmodified, at commit
`dad78ec29935a641ffa34b2b54aa6bfd4bd82f84`. `tests/cpu_oracle.rs` runs
the same instructions through the port and compares.

The file is generated, not edited:

```sh
tools/cpu-oracle/build.sh <ph-vanadium checkout> <build directory>
<build directory>/cpu-oracle vectors > testdata/cpu/vectors.txt
```

The output does not depend on the compiler: GCC 15 at `-O0` and `-O2`,
and Clang 22, give the same file.

## What is in it

| Cases | |
|---|---|
| 4 800 | each 32-bit instruction on the 100 pairs of edge operands |
| 2 600 | each 16-bit instruction on the 100 pairs of edge operands |
| 1 844 | each 32-bit instruction with one operand bit set, and with all but one |
| 662 | words one bit away from a 32-bit instruction |
| 428 | system calls, and the instructions that stop the guest |
| 13 107 | one 16-bit encoding in five |
| 2 000 | pseudo-random words |
| 3 000 | pseudo-random words with the opcode of an instruction |
| 6 000 | instructions with pseudo-random operands |

The comparison of every 16-bit encoding, and of as many 32-bit words as
one wants, is the ignored test of `tests/cpu_oracle.rs`, which runs the
oracle itself.

## Format

A line that starts with `#` is a comment; the last one, `# end <count>`,
gives the number of cases. Any other line is a case, in seven fields
separated by one space:

```text
<inst> <seed> <name> <+ or !> <pc> <registers> <accesses>
12c5a503 10002 lw + 00000006 10:e3afe02b l4:0000012c
```

| Field | |
|---|---|
| `inst` | the instruction, in hexadecimal. If its two low bits are not `11` it is 16 bits long, and its high half is noise |
| `seed` | the seed of the state, in hexadecimal: see below |
| `name` | what upstream's `rv_cpu_decode` makes of it: a mnemonic, or `unknown` |
| `+` or `!` | whether upstream's `rv_cpu_execute` returned true |
| `pc` | the program counter after the instruction, in hexadecimal |
| `registers` | the registers `x1` to `x31` that changed, as `<number>:<value>` separated by commas, the number in decimal and the value in hexadecimal; `-` if none did |
| `accesses` | what the instruction asked of the machine, separated by commas: `l<size>:<address>` for a load, `s<size>:<address>:<value>` for a store, `e` for a system call; `-` for nothing |

## The model

The seed of a case gives the state of the processor before the
instruction, and the answers of the machine around it. The model is
written twice, in `tools/cpu-oracle/oracle.c` and in
`tests/cpu_oracle.rs`, and both must follow this description.

`mix` is the 32-bit finalizer of MurmurHash3. All arithmetic is modulo
2^32. The ten *edges* are 0, 1, 2, 31, 32, `7fffffff`, `80000000`,
`80000001`, `fffffffe` and `ffffffff`.

**State.** `x0` is 0. Register `i` (1 to 31) is `initial(seed, i)`, and
the program counter is `initial(seed, 32)` with bit 0 cleared:

* for a seed below `10000`, with `h = mix(mix(seed) + i)` and
  `v = mix(h ^ 9e3779b9)`: an edge, number `(h >> 3) % 10`, if `h & 7` is
  0; `v & 3f` if it is 1; `-(v & 3f)` if it is 2; `v` otherwise;
* for a seed from `10000`, with `pair = (seed - 10000) % 100`: the edge
  number `pair / 10` if `i` is odd, the edge number `pair % 10` if it is
  even.

**Loads.** With `h = mix(mix(seed ^ 4c4f4144) + address)`: the load is
refused if `h & 7` is 0. Otherwise it returns the low `size` bytes of
`mix(h + size)`.

**Stores.** With `h = mix(mix(seed ^ 53544f52) + address)`: the store is
refused if `h & 7` is 0.

**System calls.** With `h = mix(mix(seed ^ 4543414c) + t0)`: the call
sets `a0` to `mix(h + a0 + 3 * a1 + 5 * a2)`, sets `x0` to `h | 1` and
complements the program counter, neither of which may survive the
instruction, and fails if `h & 3` is 0.

## Where the port differs

`tests/cpu_oracle.rs` expects the port to do what the file says, with one
exception: for a `c.jr` or a `c.jalr` that completes, the port clears
bit 0 of the program counter.

Upstream only reports that an instruction failed. The port also says why,
with a `Trap`, and the test checks it against what the case shows: a
refused load, a refused store, a failed system call, `ebreak`, or an
instruction that is not executed.
