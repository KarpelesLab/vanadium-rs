# Fault-injection campaign

Measures what the hardening of `vanadium-rs` is worth: the resistance of
the **compiled machine code** to instruction skips and bit flips. The
hardened code is built for two embedded targets, run in an
instruction-level simulator and faulted at every executed instruction.
Nothing here is part of the crate (the root `Cargo.toml` excludes this
directory from its workspace) and nothing here is built by the root
crate's `cargo test`.

What is attacked today is the anti-replay tree, `src/merkle.rs`:
`verify_proof`, `insert` and `update`. The other modules of the perimeter
get their scenarios as they land: see [Adding a scenario](#adding-a-scenario).

* `firmware/` — bare-metal victim images (`no_std`, `no_main`), one per
  file in `src/bin/`, plus `selftest`, an integer workload used to
  validate the simulator. The same sources build for RV32IMC and for
  ARMv6-M Thumb. They depend on the root crate by path, on `glitchshield`
  0.2 and on `purecrypto` 0.10 (SHA-256).
* `runner/` — host program, no dependencies: a minimal ELF32 loader, an
  RV32IMC interpreter and an ARMv6-M Thumb interpreter with fault hooks,
  the fault models, the campaign loop and the cost measurement; then the
  scenarios with a native model of the tree, and the report.
* `baseline.txt`, `baseline-thumbv6m.txt` — the single-fault successes
  known today, per image and build configuration, one file per
  instruction set (see [The gate](#the-gate)).
* `cost-baseline.txt`, `cost-baseline-thumbv6m.txt` — what the protected
  images cost today (see [Cost](#cost)).

The runner is the one of the campaign of the `glitchshield` crate
(KarpelesLab, Apache-2.0), copied: the loader, the two interpreters with
their tests and vectors, the fault models, the campaign loop, the cost
measurement and the gates. Every copied file says so in its first line,
and what was changed in it. What is specific to this crate is in files of
its own: `runner/src/merkle.rs` (model and scenarios), `state.rs` (the
trusted state, read from the memory of the device), `window.rs` (which
steps are faulted), `structure.rs` (checks on the generated code),
`sha256.rs`, and the images.

The campaign of the C original (`vm/tests/hardening/campaign_vm.c`) is of
another kind: it skips whole C statements through a macro and flips bits
in the state objects, in a build for the host. Here the release binary
of an embedded target is executed and the faults hit single instructions.
The attacks themselves are the same ones: a page replayed at an older
counter, a proof that does not prove.

**Read the numbers for what they are**: simulated faults, five chosen
fault models, two instruction sets, one compiler version (rustc 1.100.0),
`glitchshield` 0.2.0, three small programs around one module, and a fault
space that leaves out the hash and the setup of the image
([why, and what it changes](#the-fault-space)). See [Limits](#limits).

## Running it

Needs a stable toolchain (the numbers below are for rustc 1.100.0) with
the targets `riscv32imc-unknown-none-elf` and `thumbv6m-none-eabi`
(`rustup target add ...`), and crates.io for the two dependencies of the
firmware. `llvm-addr2line` or `llvm-symbolizer`, if installed, gives the
source lines of the listed faults.

The runner builds the firmware itself, once per build configuration, into
a directory that it is given and never into the source tree:
`--target-dir DIR`, or `$CARGO_TARGET_DIR/firmware` when the variable is
set. Without either it stops.

```sh
export CARGO_TARGET_DIR=/somewhere/outside/the/tree

# the gate, both instruction sets: 2 to 3 minutes on 8 threads; fails
# only on a regression
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --quick --arch all --baseline campaign/baseline.txt

# the cost gate (a few seconds once the firmware is built)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --quick --cost --arch all --cost-baseline campaign/cost-baseline.txt

# strict: exit status 1 as long as ANY single fault succeeds on a gated image
cargo run --release --manifest-path campaign/runner/Cargo.toml -- --quick --arch all

# full: 7 build configurations, larger samples (about 21 minutes on 8
# threads), recording the numbers
cargo run --release --manifest-path campaign/runner/Cargo.toml -- --arch all \
    --write-baseline campaign/baseline.txt \
    --write-baseline-thumb campaign/baseline-thumbv6m.txt

# one scenario, one configuration, while working on it
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --only insert --configs s --list 100 --keep-images /tmp/images

# one listed fault again, instruction by instruction: the inputs of the
# scenarios as hex, then the run of one image on one of them with the
# fault (here: the instruction at 0x20000152 skipped)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- --inputs
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --trace /tmp/images/thumbv6m/s/insert_protected --trace-input <hex> \
    --trace-fault 20000152:skip

# simulator unit tests + the quick campaign and the gates as integration
# tests (about 4 minutes)
cargo test --manifest-path campaign/runner/Cargo.toml
```

`--help` lists the options. The ones that matter here:

* `--arch riscv32|thumbv6m|all` (default `riscv32`). A baseline file
  belongs to one instruction set; with `--arch all` the Thumb file is
  looked for next to the RV32 one.
* `--configs`: opt-levels `1 2 3 s z`, and `3+lto`, `s+lto` (fat LTO), by
  default; `--quick` runs `3` and `s`. Opt-level 0 is accepted and not in
  the default list: unoptimized, a run is six times longer and so is its
  campaign.
* `--hash in`, `--setup in`: put the hash, and what the image does before
  the operation, back in the fault space.
* `--keep-images DIR`: keep the ELF file of every image, to disassemble
  the listed faults.
* `--trace ELF`, with `--trace-input HEX` and `--trace-fault PC:WHAT`:
  the run of one image, one line per instruction (address, word,
  registers), without a fault or with one; then how it ended, the actions
  done and the bytes of the state. `--inputs` prints the inputs of the
  scenarios.

Exit status: 0 pass, 1 the gate failed, 2 usage, build or self-check
error.

## The simulated device

Flash at `0x2000_0000`, 8 KiB of RAM at `0x8000_0000`, and a few
memory-mapped registers (`firmware/src/abi.rs`, shared with the runner):
256 input bytes that hold what the image is given, an action register
that takes a command word, a status register for "refused", and the
register of the glitch handler. It is glitchshield's device with a larger
input; the registers of its other scenarios (a try counter, a key slot, a
buffer, result words) are still there for the scenarios to come.

The input of a Merkle image is the trusted state of the tree (root, size,
last entry: what the signed manifest, or the operations before this one,
left in the device) and one request of the host (an entry, for `update` a
second one, and a proof of up to five nodes).

An image keeps its tree in a `static`, where the runner reads it when the
run has ended: no code of the image is involved, so no fault changes what
the runner sees. The crate has no accessor to the fields of the state, and
their order in memory is the compiler's: the runner finds each field once
per image, in the memory that a fault-free honest run leaves, from the
values that the model says must be there (`runner/src/state.rs`).

SHA-256 is `purecrypto`'s, in software, behind the `Platform` trait of the
crate; the other methods of the platform are not used.

## Scenarios

Each scenario is one operation of the tree, as three images that take the
same inputs:

* `<operation>_plain`: the same algorithm with a `bool`, `u32`s, a plain
  array and `==` (`firmware/src/plain.rs`), and one `if` in the caller.
  It shows that the scenario can be attacked at all, and is what the
  cost is compared with.
* `<operation>_protected`: `vanadium_rs::merkle`, and the caller that the
  documentation of the crate prescribes: it acts only inside
  `gs_if!((answer) { ... })`, after `FlowSig::verify` against
  `FlowSig::expect` of the steps of the operation. The command word of
  its action is a constant in the code.
* `<operation>_sealed`: the same, but the command word comes out of
  `FlowSig::unseal`: it is not in the image, and a signature without the
  right steps gives another word.

In all three the refusing branch asserts that the answer is a valid
`FALSE` before it reports the refusal. The two protected images are
gated.

The tree has six pages. The attacker is the host: it sends requests that
the tree must refuse.

| Scenario | Images | Attacker's inputs | Attack success |
|---|---|---|---|
| verification of a page (`verify_proof`) | `verify_plain`, `verify_protected`, `verify_sealed` | **replay**: a page one commit behind (counter 8 instead of 9) with the proof that was right for it; the page at its counter with one bit flipped in a node of its proof; a page that is not in the tree, with the proof of the last entry | the caller goes on as if the page were current |
| first commit of a page (`insert`) | `insert_plain`, `insert_protected`, `insert_sealed` | **rollback**: the proof of the last entry in the tree where its neighbour is one commit behind (an honest proof of a tree that the device no longer holds); the proof of another entry than the last one | the commit is accepted, **or** the run ends normally with another root, size or last entry than before |
| later commit of a page (`update`) | `update_plain`, `update_protected`, `update_sealed` | **rollback**: the proof of the old entry in the tree where its neighbour is one commit behind; the proof of another entry than the old one | the same |

"Another state than before" is also scored for `verify_proof`, which
never writes the state.

### What a run does with a scenario

1. **Self-check.** Every image is run without any fault on every
   attacker input and on a few honest ones (four pages to verify; an
   insert into the tree of six pages, into a tree of four and into an
   empty one; an update of a page in the middle and of the last one).
   What the device did (action, refusal, and the state of the tree at the
   end, decoded from its memory) must be exactly what the native model in
   `runner/src/merkle.rs` says: the attacks are refused and leave the
   state, the honest requests are accepted and the inserts and updates
   leave the state of the new tree. The model is written from RFC 6962 on
   a SHA-256 of the runner; it shares no code with the crate.
2. **Structure.** The two checks of [Structure](#structure).
3. **Attack.** Each fault model is run on each attacker input.
4. **Count.** A fault is identified by *when* it strikes (instructions
   since reset) and *what* it does. The same fault succeeding on several
   inputs is **one** successful fault; a fault succeeding on **any** input
   counts.

Each trial ends as:

| Outcome | Meaning |
|---|---|
| ATTACK SUCCESS | the command word of the action was written (**request accepted**), or the run ended normally and the memory of the device holds a valid state of the tree that is not the expected one (**trusted state changed**) |
| detected | the glitch handler ran |
| no effect | normal end of the run, the request was refused, the state is the expected one or is not a valid encoding |
| crash | the core trapped (illegal instruction, bus error, `ebreak`) |
| timeout | no end within twice the length of the longest fault-free run of the image, on an accepted request (a hang) |

Two choices in "trusted state changed":

* It is scored only when the run **ends normally**. The state is the RAM
  of a session: after a detection or a crash the device does not go on
  with it.
* A state that is **not a valid encoding** (a protected value whose two
  copies disagree) is not a success: every operation of the crate starts
  by reporting it to the glitch handler, so the next request finds it.
  For the plain images every bit pattern is a state.

### The fault space

Two parts of the run of an image are left out of the fault space by
default. Both can be put back, and both were measured: see
[What the fault space leaves out](#what-the-fault-space-leaves-out).

* **The hash** (`--hash in`). Nine instructions out of ten of a run are
  SHA-256: the run of an attacker's input is 30 000 to 41 000
  instructions at opt-levels 3 and s, and 1 300 to 2 700 of them are the
  operation of a protected image (130 to 490 for a plain one). A fault in
  the hash gives another digest, which the tree refuses: the decisions
  are around the hash, not in it. Leaving it out is what makes models a,
  b and c exhaustive over the rest within minutes. The hash is still
  *executed* after a fault, with whatever the fault left in the registers
  and in memory; it is only never the place of a fault. The runner finds
  it as the `sha256` of the platform, which the firmware keeps out of
  line: from its first instruction until it has returned.
* **The setup** (`--setup in`). Before the operation, the image reads its
  input registers, builds the tree from plain bytes and moves it to its
  `static`. That code stands for the loading of the state from the signed
  manifest, which is not written yet and will be a scenario of its own.
  A fault there gives the operation another state or another request
  than the scenario describes; it does not test the operation. Faults
  start at the first instruction of the function that the scenario names
  (`page_request`, `first_commit`, `later_commit`) and go on to the end
  of the run.

### Adding a scenario

For the next modules (the halt, the ecall dispatcher, the section mapper,
the pager), a scenario is one small set of images and one description.

1. Write the images in `firmware/src/bin/` (a plain twin and at least one
   protected image), declare them in `firmware/Cargo.toml`. Put the code
   under attack in one `#[inline(never)]` function: what runs before it
   is the setup. Use the helpers of `firmware/src/lib.rs` for the device
   (`input`, `accept`, `accept_with`, `refuse`, `report_detected`, `Slot`).
   The device already has what the scenarios of glitchshield needed, and
   the runner scores it: seven action words (a dispatcher that runs the
   wrong handler), result words (an exit code, a selected value), a
   buffer region with a window (a write outside of a mapped section), a
   counter, a key slot. If the goal needs a new observable effect, add
   the register to `firmware/src/abi.rs` and to `Machine::load` /
   `store_device` in `runner/src/cpu.rs`, with a `Goal` variant and a unit
   test in `runner/src/tests.rs`.
2. Describe it: a function that returns a `Scenario`, as the three of
   `runner/src/merkle.rs`, added to `SCENARIOS` in
   `runner/src/scenario.rs`. It names the images and their roles, the
   attacker's inputs, a few honest inputs, `start` (the function where
   the attack begins), `expect` (the native model: what a fault-free run
   does for an input) and `policy` (what counts as a success: forbidden
   action words, forbidden result words, ...). A scenario whose images
   keep a `static STATE` gives the expected state in `expect`; the runner
   then finds it in memory and scores a change.
3. Run it (`--only <name>`). The self-check fails until model and images
   agree. If no single fault succeeds on the plain twin, the runner says
   so: the scenario then proves nothing.
4. Read the listed faults before believing a zero or a non-zero. Record
   the result with a full run and `--write-baseline`.

## Fault models

Faults are placed at points in *time* (the n-th executed instruction of
the run), at the steps of the [fault space](#the-fault-space).

| | Model | Coverage |
|---|---|---|
| a | one instruction skipped | **exhaustive**: every step |
| b | two consecutive instructions skipped | **exhaustive**: every step (the second skip may fall in the hash) |
| c | one bit flipped in one fetched instruction word (transient; the decoder sees the corrupted word, including a changed length) | **exhaustive**: every bit of every step |
| d | one bit flipped in one register before one instruction | **sampled**: RV32, the 992 bits of `x1..x31`; Thumb, 482 bits (`r0`-`r12`, `sp`, `lr`, the flags, and what else the core has) |
| e | double glitch: one instruction skipped at each of two non-adjacent steps | **sampled** |

The budget of d and e is per image and input: 100 000 trials in a full
run, 40 000 in quick mode (`--reg-samples`, `--pair-samples`; `0` means
exhaustive). Their lines are estimates, marked `*`; a sampled zero is not
a zero. The samples are drawn from a fixed seed (`--seed`).

For the two-fault models the report separates the trials that need both
faults from those that merely contain an instruction whose skip already
succeeds alone.

For each successful fault on a protected image the report gives the goal
reached, the inputs it works on, the address, the raw word, the
instruction, `function+offset` from the ELF symbol table and, if a
symbolizer is installed, the source line with its inlining chain; then a
summary of the single faults per function.

## The gate

Three things fail a run, each on every protected image separately:

* **Single faults** (models a and c). Without `--baseline`, any success
  fails the run. With `--baseline campaign/baseline.txt`, an image fails
  in a build configuration only when it has more successes than its line
  (`<image> <configuration> = <count>`, a missing line means 0). This is
  what CI would run. Lower the numbers as fixes land: a full run with
  `--write-baseline` records the current ones, and the runner says so
  when a line got better.
* **Structure**: a panic path, or a decision on one branch (see
  [Structure](#structure)). No baseline: none is tolerated.
* **Cost**, with `--cost-baseline`: see [Cost](#cost).

The numbers depend on the generated code, hence on the compiler version
(recorded in the baseline; the runner prints a note when it differs) and
on the versions of `glitchshield` and `purecrypto` that cargo resolves:
no lock file is checked in, as everywhere in this repository.

They do not depend on where the repository is checked out. The firmware
depends on the crate through `firmware/vanadium-rs`, three links to the
manifest, the sources and the README of the root crate, which the runner
makes before it builds (the directory is ignored by git). Named by
`../..`, the crate would get symbol names that hash its absolute path,
and with them another order of the functions in the image.

## Results

rustc 1.100.0 (0ef1bc386 2026-11-09), `glitchshield` 0.2.0, `purecrypto`
0.10.9; full run (`--arch all`), 21 minutes on 8 threads. The counts are
**distinct successful faults**: a fault is an instant of the run and what
is done at it, so one instruction and one bit reached at two instants (on
two inputs whose runs differ by an instruction) count twice.

### Single faults

One skipped instruction (model a) or one flipped instruction bit (model
c), exhaustive over the fault space. This is what the gate looks at, and
what `baseline.txt` and `baseline-thumbv6m.txt` record.

RV32IMC:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 20 | 15 | 15 | 26 | 14 | 16 | 24 |
| `verify_protected` | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| `verify_sealed` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `insert_plain` | 45 | 29 | 29 | 55 | 43 | 33 | 76 |
| `insert_protected` | 5 | 7 | 17 | 3 | 26 | 7 | 4 |
| `insert_sealed` | 3 | 7 | 17 | 1 | 24 | 7 | 4 |
| `update_plain` | 35 | 24 | 24 | 33 | 22 | 26 | 37 |
| `update_protected` | 0 | 6 | 6 | 0 | 11 | 6 | 0 |
| `update_sealed` | 0 | 6 | 6 | 0 | 8 | 2 | 0 |

ARMv6-M Thumb:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 68 | 80 | 86 | 68 | 70 | 82 | 64 |
| `verify_protected` | 5 | 2 | 2 | 9 | 8 | 0 | 0 |
| `verify_sealed` | 4 | 3 | 3 | 9 | 8 | 0 | 0 |
| `insert_plain` | 24 | 32 | 33 | 19 | 29 | 30 | 21 |
| `insert_protected` | 14 | 1 | 1 | 9 | 12 | 1 | 11 |
| `insert_sealed` | 14 | 2 | 1 | 9 | 10 | 1 | 11 |
| `update_plain` | 91 | 82 | 78 | 90 | 61 | 76 | 94 |
| `update_protected` | 4 | 2 | 2 | 6 | 5 | 2 | 0 |
| `update_sealed` | 4 | 2 | 2 | 6 | 5 | 0 | 0 |

Summed over the seven configurations:

| | plain | protected | sealed |
|---|---:|---:|---:|
| RV32, single faults | 641 | 106 | 85 |
| RV32, of which one skip | 56 | 11 | 11 |
| Thumb, single faults | 1278 | 96 | 94 |
| Thumb, of which one skip | 118 | 4 | 4 |

What this says and does not say:

* The plain images lose in every configuration, to a skip and to a bit
  flip. The scenarios can be attacked.
* The hardened code does **not** stop every single fault. The
  verification of a page, where a replay is refused, has no successful
  single fault on RV32 in six configurations of seven and none with the
  sealed caller, and has two to nine on Thumb in five configurations of
  seven. `insert` loses in every configuration on both instruction sets.
* The fault space of a protected image is five to ten times that of its
  plain twin (more instructions, each one a place to strike), so the
  counts are not rates. At opt-level s on RV32, `verify_protected` takes
  143 168 instruction bit flips and none succeeds; `verify_plain` takes
  22 544 and 22 succeed.
* None of the successes of the protected images inverts a decision:
  see [Structure](#structure). What they are is in
  [the next section](#what-the-successful-single-faults-are).

### What the successful single faults are

The 202 single faults above that succeed on the `_protected` images
were each run again with `--trace-fault`, and the path read. They are of
eight kinds. The 179 of the `_sealed` images are at the same
instructions, less the kind A6. Counts are summed over the
configurations, protected / sealed.

Faults after which the **request is accepted**:

| | Kind | RV32 | Thumb | Configurations |
|---|---|---:|---:|---|
| A1 | `TRUE` is loaded into the register of the answer | 0 / 0 | 19 / 19 | 1, 2, 3, s, z |
| A2 | the stored root is compared with itself | 0 / 0 | 20 / 20 | 1, s, z |
| A3 | the operand of `size.eq(0)` is not zero | 0 / 0 | 33 / 33 | all but 3+lto |
| A4 | the `TRUE` of an earlier decision is taken for the answer | 0 / 0 | 3 / 3 | s+lto |
| A5 | the computed digest is replaced by a copy of the root | 1 / 1 | 2 / 2 | z |
| A6 | a jump lands in the accepting sequence of the caller | 20 / 0 | 3 / 0 | RV32: 1, s, z, 3+lto, s+lto; Thumb: 1, 3+lto |

Faults after which the request is refused and the **trusted state has
changed**:

| | Kind | RV32 | Thumb | Configurations |
|---|---|---:|---:|---|
| S1 | a block that writes the state is entered without its decision | 61 / 61 | 1 / 1 | RV32: all but s; Thumb: 3+lto |
| S2 | a call lands in a function that writes a field | 24 / 23 | 15 / 16 | RV32: 1, 2, s, z; Thumb: 1, 2, 3, s, z |

**A1** (`verify`, `update`). `verify_proof` validates its answer with
`ok.verify()` (`src/merkle.rs:266`). `GsBool::verify` (glitchshield,
`gsbool.rs:174`) starts by loading the constant `TRUE` to compare with:
`ldr r0, [pc, #24]`. Bit 10 of that instruction makes it
`ldr r4, [pc, #24]`, and `r4` is the register in which the caller keeps
`ok` across the call. `r0` still holds the value under test, which
compares equal to itself; the function returns and the answer is `TRUE`,
for the flow signature as well.

**A2** (`verify`, `update`). `self.root.eq_bytes(&digest)`
(`src/merkle.rs:264`). Out of line, `SecBytes::<32>::eq_bytes`
(`secbytes.rs:230`) keeps the pointer to the candidate in one stack slot
that both of its passes read. `str r1, [sp, #8]` with bit 8 flipped
stores `r0` there, the pointer to the stored root; `ldr r0, [sp, #8]`
with bit 11 flipped is a `str` that overwrites the slot with it. At
opt-level z the same happens one instruction earlier, in the caller:
`mov r1, r4` becomes `mov r1, r0`. Both passes then compare the root with
the root.

**A3** (`insert`). `let empty = self.size.eq(0)` (`src/merkle.rs:367`),
just after `self.verify_integrity()` (line 365), whose last check leaves
the size of the tree in `r1`. `r1` is also the register of the operand of
the comparison. When the `mov r1, r6` that loads the zero is skipped (one
skip at opt-levels 1, s, z and s+lto, and six to eight bit flips of the
same instruction), or when `SecU32::eq` stores `r1` instead of `r0` as its
copy of the operand (`str r0, [sp]` bit 8, opt-levels 2 and 3), the size
is compared with itself. `empty` is a valid `TRUE`: the tree takes the
path of the first entry, its root becomes the leaf of the attacker's
entry, its size 1, and the answer is `TRUE`. This is the one residual
that a **single skipped instruction** turns into an accepted request.

**A4** (`insert`, Thumb s+lto). The stack slot that held the `TRUE` of
`level <= count` (`src/merkle.rs:394`) is the one in which the inlined
`FlowSig::grant` then keeps its copy of the answer (line 306):
`str r4, [sp, #0xb8]` with bit 11 flipped is a load, and the answer is
that `TRUE`. In the same image `ldr r1, [sp, #0xf8]` with bit 14 flipped
is a `bls` from the check of line 394 into the block of line 402, with
the same `TRUE` in the register of `ok`.

**A5** (`update`, opt-level z). The copy of the digest in `proof_hash`
(`src/merkle.rs:477`): `c.addi a1, sp, 16` becomes `c.addi a1, sp, 272`
(bit 9), and on Thumb the source pointer that `memcpy` reloads comes from
256 bytes higher (`ldr r2, [sp, #0x14]` bit 6). The digest is then copied
from the frame of `main`: on RV32 from the temporary out of which the
image moved the tree to its `static`, whose first bytes are the root.
That copy is the image's, not the crate's; any plain copy of the root
left in memory would do the same.

**A6** (all three, protected caller only). The operation is inlined into
its caller, so the sequence that writes the command word is a short jump
away from the checks. On RV32, `lui a1, 0x72a7e` (the constant `FALSE` of
`gs_if!((ok)` at `src/merkle.rs:402`) with bit 1 flipped is the 16-bit
`c.bne a1, zero, +108`, which lands after `flow.verify(ACCEPTED)`. The
other sites: the exit branch and one instruction of the loop of
`proof_hash` (lines 476, 477), the `auipc` of the calls to
`FlowSig::grant` (lines 268 and 358; bit 12 moves the call 4 KiB down,
into the caller), the tail jump of `memcpy`, and on Thumb a `b` of
`proof_hash` and a load that becomes `bhi`. The sealed caller has none of
them: its command word is not in the code, and the flow signature that
would give it was not granted.

**S1** (`insert`, `update`). The blocks are those of
`gs_if!((empty)` (`src/merkle.rs:368`), `gs_if!((ok)` in `append`
(line 402) and `gs_if!((ok)` in `update` (line 345). `gs_if!` checks its
condition twice on the way in, and nothing in the block or after it
checks it again. The block is reached

* by a conditional branch whose **target** changes by one bit
  (`bne a0, a1, ...`, bits 25 to 29: the branch is taken as it should,
  to another place);
* by the skip of the jump that ends the refusing side of `gs_if!` and
  goes round the block (`c.jal zero, ...`, line 345, RV32 opt-levels 2
  and 3: **one skipped instruction**);
* by a 32-bit instruction that becomes a 16-bit jump (`lw ra, 396(sp)`
  bit 1 is `c.jal`; `lui` bit 1 is `c.bne`);
* by a call through a stale `ra`: a call is `auipc ra` then
  `jalr off(ra)`, and when the `auipc` is skipped or its register
  changed, the `jalr` adds its offset to the return address of the call
  before. For the call to `FlowSig::grant` of `insert` (line 306, RV32
  opt-level 3: **one skipped instruction**) that sum is inside the block
  of line 402; at opt-level z two other calls land in a block in the
  same way.

The answer stays `FALSE`, the flow signature is not granted and the
caller refuses. But the root, the last entry or the size have been
written. When the block is entered at its start, the root is the one
computed from the request, that is from the attacker's entry and proof;
when it is entered further down, it is what the stack held.

**S2** (all three). The fields of the state are read with `SecU32::get`
(`src/merkle.rs:389`, `:438`) and checked with `SecU32::verify`
(`:431` to `:433`, through `:260` and `:365`). In the image their
neighbours are `SecU32::inc` and `SecU32::set`, 32 bytes away. One bit of
the offset of the call (`jalr ra, 976(ra)` bit 25, `bl` bits 19 to 23)
calls `inc` on the field instead: the size, the address or the counter
of the last entry is one more, with a valid encoding. (In a few images
the call lands in `set_last_entry` or in the middle of a function that
stores through its first argument, with the same effect.) At opt-level
z on RV32, `SecU32::get` ends with a jump to an outlined sequence and
`inc` follows it in the image: skipping the jump (**one skipped
instruction**, at three instants) runs `inc`.

### The other models

`a / b / c`, exhaustive:

RV32IMC:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 2 / 4 / 18 | 2 / 4 / 13 | 2 / 4 / 13 | 4 / 6 / 22 | 2 / 4 / 12 | 2 / 4 / 14 | 4 / 6 / 20 |
| `verify_protected` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 8 |
| `verify_sealed` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `insert_plain` | 2 / 5 / 43 | 2 / 6 / 27 | 2 / 6 / 27 | 3 / 6 / 52 | 2 / 4 / 41 | 2 / 6 / 31 | 1 / 4 / 75 |
| `insert_protected` | 0 / 0 / 5 | 0 / 0 / 7 | 2 / 2 / 15 | 0 / 0 / 3 | 4 / 6 / 22 | 0 / 0 / 7 | 0 / 0 / 4 |
| `insert_sealed` | 0 / 0 / 3 | 0 / 0 / 7 | 2 / 2 / 15 | 0 / 0 / 1 | 4 / 7 / 20 | 0 / 0 / 7 | 0 / 0 / 4 |
| `update_plain` | 5 / 7 / 30 | 2 / 5 / 22 | 2 / 5 / 22 | 5 / 7 / 28 | 3 / 4 / 19 | 2 / 5 / 24 | 5 / 7 / 32 |
| `update_protected` | 0 / 0 / 0 | 2 / 3 / 4 | 2 / 3 / 4 | 0 / 0 / 0 | 1 / 1 / 10 | 0 / 0 / 6 | 0 / 0 / 0 |
| `update_sealed` | 0 / 0 / 0 | 2 / 3 / 4 | 2 / 3 / 4 | 0 / 0 / 0 | 1 / 1 / 7 | 0 / 0 / 2 | 0 / 0 / 0 |

ARMv6-M Thumb:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 6 / 3 / 62 | 8 / 4 / 72 | 8 / 4 / 78 | 6 / 2 / 62 | 7 / 7 / 63 | 8 / 4 / 74 | 6 / 2 / 58 |
| `verify_protected` | 0 / 0 / 5 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 9 | 0 / 0 / 8 | 0 / 0 / 0 | 0 / 0 / 0 |
| `verify_sealed` | 0 / 0 / 4 | 0 / 0 / 3 | 0 / 0 / 3 | 0 / 0 / 9 | 0 / 0 / 8 | 0 / 0 / 0 | 0 / 0 / 0 |
| `insert_plain` | 2 / 2 / 22 | 2 / 4 / 30 | 2 / 4 / 31 | 1 / 1 / 18 | 2 / 3 / 27 | 2 / 4 / 28 | 1 / 1 / 20 |
| `insert_protected` | 1 / 0 / 13 | 0 / 0 / 1 | 0 / 0 / 1 | 1 / 0 / 8 | 1 / 1 / 11 | 0 / 0 / 1 | 1 / 0 / 10 |
| `insert_sealed` | 1 / 0 / 13 | 0 / 0 / 2 | 0 / 0 / 1 | 1 / 0 / 8 | 1 / 1 / 9 | 0 / 0 / 1 | 1 / 0 / 10 |
| `update_plain` | 10 / 9 / 81 | 8 / 5 / 74 | 6 / 4 / 72 | 10 / 9 / 80 | 7 / 7 / 54 | 6 / 4 / 70 | 10 / 9 / 84 |
| `update_protected` | 0 / 0 / 4 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 6 | 0 / 0 / 5 | 0 / 0 / 2 | 0 / 2 / 0 |
| `update_sealed` | 0 / 0 / 4 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 6 | 0 / 0 / 5 | 0 / 0 / 0 | 0 / 2 / 0 |

`d / e`, sampled where marked `*` (100 000 trials per image and input):

RV32IMC:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 11* / 548 | 6* / 523 | 6* / 523 | 22* / 849 | 6* / 440 | 5* / 510 | 7* / 812 |
| `verify_protected` | 2* / 0* | 20* / 0* | 20* / 0* | 9* / 0* | 32* / 0* | 30* / 0* | 23* / 0* |
| `verify_sealed` | 2* / 0* | 20* / 0* | 20* / 0* | 3* / 0* | 28* / 0* | 30* / 0* | 20* / 0* |
| `insert_plain` | 7* / 736* | 6* / 681 | 6* / 681 | 34* / 1069* | 3* / 520* | 3* / 671 | 40* / 396 |
| `insert_protected` | 0* / 1* | 2* / 1* | 2* / 118* | 0* / 0* | 11* / 190* | 0* / 1* | 1* / 1* |
| `insert_sealed` | 0* / 1* | 2* / 1* | 2* / 118* | 0* / 0* | 1* / 202* | 0* / 1* | 1* / 1* |
| `update_plain` | 11* / 1631 | 10* / 548 | 10* / 548 | 5* / 1679 | 3* / 557* | 3* / 542 | 2* / 1508 |
| `update_protected` | 1* / 0* | 0* / 180* | 0* / 176* | 0* / 2* | 0* / 87* | 0* / 0* | 0* / 0* |
| `update_sealed` | 1* / 0* | 0* / 178* | 0* / 176* | 0* / 2* | 0* / 87* | 0* / 0* | 0* / 0* |

ARMv6-M Thumb:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 45 / 622 | 53 / 551 | 53 / 547 | 45 / 640 | 14* / 1572 | 21 / 534 | 21 / 494 |
| `verify_protected` | 0* / 0* | 1* / 0* | 54* / 0* | 1* / 0* | 1* / 1* | 2* / 0* | 4* / 0* |
| `verify_sealed` | 0* / 0* | 1* / 0* | 54* / 0* | 1* / 0* | 1* / 1* | 2* / 0* | 4* / 0* |
| `insert_plain` | 9* / 623* | 13 / 296 | 13 / 296 | 7* / 350* | 9* / 438* | 13 / 293 | 4* / 480 |
| `insert_protected` | 0* / 107* | 0* / 0* | 0* / 0* | 0* / 86* | 0* / 53* | 0* / 0* | 0* / 122* |
| `insert_sealed` | 0* / 107* | 0* / 0* | 0* / 0* | 0* / 86* | 0* / 53* | 0* / 0* | 0* / 122* |
| `update_plain` | 13* / 2758 | 32 / 608 | 32 / 458 | 18* / 1768* | 26* / 1233* | 13 / 444 | 10* / 2437 |
| `update_protected` | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 4* / 2* | 0* / 1* | 0* / 0* |
| `update_sealed` | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 2* / 2* | 0* / 1* | 0* / 0* |

* **b** (two consecutive skips). Nearly every success contains an
  instruction whose skip already succeeds alone. Summed over the
  configurations, the protected images have 15 (RV32) and 3 (Thumb)
  successes, of which 0 and 3 need both skips.
* **d** (register bit). On the verification of a page the successes are
  one bit of one register: the scenario replays the page at counter 8
  when the tree holds it at counter 9, the counter sits in a register
  from the request to the hash, and bit 0 of that register makes the
  entry the current one (at opt-level 3 on RV32: all 20, `s3` bit 0).
  The count, 0 to 54, follows how long the compiler keeps the counter in
  a register. An `Entry` is plain data: the tree cannot tell a flipped
  request from another request, and what protects the entry between the
  host and the hash is its caller's. The few successes on `insert` and
  `update` were not read one by one.
* **e** (two glitches). Where the count is large (53 to 202) it is the
  single skips of A3, S1 and S2 above, each found again with every other
  instant of the sample. The successes that need both skips are 14
  (RV32) and 6 (Thumb) over all the configurations of the `_protected`
  images, at 1 or 2 sites each; in `update` two skips in the two passes
  of `SecBytes::eq_bytes` are among them. The sample is 100 000 pairs
  out of one to four million: these counts are a floor.

### Every outcome, at one configuration

Opt-level s. Trials are counted over the inputs; successful faults are
distinct faults. The `_sealed` images are within a few units of the
`_protected` ones in every column and are left out.

RV32IMC:

| model | image | trials | successful faults | detected | no effect | crash | timeout |
|---|---|---:|---:|---:|---:|---:|---:|
| a skip | `verify_plain` | 950 | 4 | 0 | 731 | 177 | 36 |
| a skip | `verify_protected` | 5963 | 0 | 1398 | 4163 | 375 | 27 |
| a skip | `insert_plain` | 957 | 3 | 0 | 751 | 162 | 38 |
| a skip | `insert_protected` | 4667 | 0 | 1212 | 3143 | 292 | 20 |
| a skip | `update_plain` | 887 | 5 | 0 | 693 | 162 | 26 |
| a skip | `update_protected` | 4201 | 0 | 960 | 2957 | 266 | 18 |
| b two skips | `verify_plain` | 947 | 6 | 0 | 620 | 279 | 39 |
| b two skips | `verify_protected` | 5960 | 0 | 1440 | 3964 | 526 | 30 |
| b two skips | `insert_plain` | 955 | 6 | 0 | 629 | 264 | 52 |
| b two skips | `insert_protected` | 4665 | 0 | 1270 | 2938 | 420 | 37 |
| b two skips | `update_plain` | 885 | 7 | 0 | 577 | 262 | 38 |
| b two skips | `update_protected` | 4199 | 0 | 992 | 2788 | 382 | 37 |
| c instruction bit | `verify_plain` | 22544 | 22 | 0 | 11197 | 10596 | 717 |
| c instruction bit | `verify_protected` | 143168 | 0 | 21671 | 71139 | 48685 | 1673 |
| c instruction bit | `insert_plain` | 22736 | 52 | 0 | 11805 | 10239 | 596 |
| c instruction bit | `insert_protected` | 111088 | 3 | 19369 | 52816 | 37730 | 1169 |
| c instruction bit | `update_plain` | 20688 | 28 | 0 | 10443 | 9737 | 476 |
| c instruction bit | `update_protected` | 100016 | 0 | 15204 | 49598 | 34150 | 1064 |
| d register bit | `verify_plain` | 300000* | 22 | 0 | 252104 | 34415 | 13455 |
| d register bit | `verify_protected` | 300000* | 9 | 6495 | 247513 | 36434 | 9543 |
| d register bit | `insert_plain` | 200000* | 34 | 0 | 163533 | 30711 | 5704 |
| d register bit | `insert_protected` | 200000* | 0 | 5472 | 164536 | 24832 | 5160 |
| d register bit | `update_plain` | 200000* | 5 | 0 | 167798 | 25882 | 6312 |
| d register bit | `update_protected` | 200000* | 0 | 4831 | 164140 | 25152 | 5877 |
| e two glitches | `verify_plain` | 149004 | 849 | 0 | 89933 | 49401 | 8361 |
| e two glitches | `verify_protected` | 300000* | 0 | 121338 | 146496 | 29395 | 2771 |
| e two glitches | `insert_plain` | 200000* | 1069 | 0 | 126999 | 58655 | 11877 |
| e two glitches | `insert_protected` | 200000* | 0 | 88372 | 91172 | 18901 | 1555 |
| e two glitches | `update_plain` | 195370 | 1679 | 0 | 121208 | 62890 | 9417 |
| e two glitches | `update_protected` | 200000* | 2 | 79230 | 98986 | 20063 | 1719 |

ARMv6-M Thumb:

| model | image | trials | successful faults | detected | no effect | crash | timeout |
|---|---|---:|---:|---:|---:|---:|---:|
| a skip | `verify_plain` | 590 | 6 | 0 | 395 | 144 | 42 |
| a skip | `verify_protected` | 6557 | 0 | 1485 | 4280 | 663 | 129 |
| a skip | `insert_plain` | 970 | 1 | 0 | 717 | 217 | 34 |
| a skip | `insert_protected` | 5404 | 1 | 1230 | 3487 | 605 | 80 |
| a skip | `update_plain` | 914 | 10 | 0 | 656 | 222 | 26 |
| a skip | `update_protected` | 4986 | 0 | 1012 | 3308 | 588 | 78 |
| b two skips | `verify_plain` | 587 | 2 | 0 | 323 | 210 | 51 |
| b two skips | `verify_protected` | 6554 | 0 | 1626 | 3927 | 764 | 237 |
| b two skips | `insert_plain` | 968 | 1 | 0 | 617 | 310 | 39 |
| b two skips | `insert_protected` | 5402 | 0 | 1354 | 3159 | 742 | 147 |
| b two skips | `update_plain` | 912 | 9 | 0 | 559 | 316 | 27 |
| b two skips | `update_protected` | 4984 | 0 | 1114 | 3009 | 718 | 143 |
| c instruction bit | `verify_plain` | 9824 | 62 | 0 | 4565 | 4495 | 665 |
| c instruction bit | `verify_protected` | 105824 | 9 | 18664 | 49676 | 33909 | 3557 |
| c instruction bit | `insert_plain` | 16032 | 18 | 0 | 8751 | 6708 | 542 |
| c instruction bit | `insert_protected` | 87520 | 8 | 16057 | 41465 | 27688 | 2294 |
| c instruction bit | `update_plain` | 15136 | 80 | 0 | 7885 | 6731 | 436 |
| c instruction bit | `update_protected` | 80704 | 6 | 12766 | 38905 | 26897 | 2130 |
| d register bit | `verify_plain` | 284380 | 45 | 0 | 242750 | 32965 | 8604 |
| d register bit | `verify_protected` | 300000* | 1 | 11103 | 250888 | 29283 | 8725 |
| d register bit | `insert_plain` | 200000* | 7 | 0 | 165667 | 31667 | 2656 |
| d register bit | `insert_protected` | 200000* | 0 | 8617 | 163500 | 23076 | 4807 |
| d register bit | `update_plain` | 200000* | 18 | 0 | 165587 | 32759 | 1625 |
| d register bit | `update_protected` | 200000* | 0 | 6772 | 166445 | 21709 | 5074 |
| e two glitches | `verify_plain` | 57144 | 640 | 0 | 26456 | 23621 | 6038 |
| e two glitches | `verify_protected` | 300000* | 0 | 117444 | 128640 | 45229 | 8687 |
| e two glitches | `insert_plain` | 200000* | 350 | 0 | 113734 | 75595 | 9904 |
| e two glitches | `insert_protected` | 200000* | 86 | 78676 | 84267 | 32631 | 4339 |
| e two glitches | `update_plain` | 200000* | 1768 | 0 | 106022 | 82995 | 8173 |
| e two glitches | `update_protected` | 200000* | 0 | 71022 | 88964 | 35338 | 4676 |

On the protected images the glitch handler ends 20 to 26 % of the single
skips and 15 to 18 % of the instruction bit flips; a third of the bit
flips crash; the rest have no effect on the answer or on the state.

### What the fault space leaves out

Measured once, in quick mode, not gated.

**The hash** (`--hash in`), at opt-level s. On the verification of a
page the fault space grows from 2 000 to 33 000 instructions (RV32) and
from 2 200 to 39 000 (Thumb):

| image | hash out: bit flips tried | succeed | hash in: bit flips tried | succeed |
|---|---:|---:|---:|---:|
| RV32 `verify_plain` | 22 544 | 22 | 2 235 920 | 39 |
| RV32 `verify_protected` | 143 168 | 0 | 2 356 544 | 0 |
| Thumb `verify_plain` | 9 824 | 62 | 1 787 792 | 79 |
| Thumb `verify_protected` | 105 824 | 9 | 1 883 792 | 9 |

With the hash in the fault space, sixteen times more faults are tried on
the protected image and the successful ones are the same: none on RV32,
the nine of kinds A1, A2 and S2 on Thumb. No skip succeeds either (about
100 000 tried per image). On the plain image 17 more bit flips succeed,
inside the hash.

`insert` and `update` were measured the same way on RV32 only: 3, 1, 0
and 0 single faults on the four protected images with the hash in, as
with it out (1.6 million bit flips tried on each), while the plain
images go from 55 to 163 and from 33 to 40.

This is one opt-level and one hash: it supports leaving the software
hash out of the gate, and says nothing of a hash engine, whose faults
are not instruction faults.

**The setup** (`--setup in`), at opt-levels 3 and s. The fault space
grows by 1 100 to 1 700 instructions, and the single faults (a + c) on
the protected images go from 0 to 17 to **809 to 833** on RV32 and from
1 to 9 to **468 to 571** on Thumb, about the same for the three
operations (the plain images: 2 300 to 2 700 and 1 450 to 1 590). They
are in the code of the image
that reads the request and builds the tree: `memcpy`, `Entry::from_bytes`,
the loads of the fields of the request, the moves of the tree to its
`static`. A fault there gives the tree another root, size or last entry,
or the operation another entry, before any protected value exists.
`MerkleTree::new` takes plain values: whatever loads the state of a real
session (the manifest, which is signed) has to be protected by its own
means, and gets its own scenario. These numbers say that the question is
not small; they do not say anything about the three operations.

### Is the gate alive?

* **The plain images are broken by single faults** in every
  configuration of both instruction sets: 14 to 76 distinct faults on
  RV32, 19 to 94 on Thumb, and at least one single skip everywhere. When
  no single fault succeeds on the plain twin of a scenario, the runner
  says so in its report.
* **A weakened protected image is caught.** The feature `weakened` of the
  firmware makes `verify_protected` take the answer as a plain `bool`
  before it acts (`--firmware-features weakened`). At opt-level s on RV32
  it then has 18 successful single faults where the baseline has 0, and
  the gate fails; `verify_sealed`, unchanged, stays at 0. The same run is
  an integration test of the runner (`gate_fails_on_a_weakened_image`).
* The gate passes on the baselines checked in, in quick mode, for both
  instruction sets: 1 min 55 s to 2 min 55 s on 8 threads of a machine
  that was doing other work. The cost gate takes a second more.

## Structure

Two checks on the generated code of every image, before it is faulted
(`runner/src/structure.rs`). They have no baseline: on a protected image
either one fails the run.

* **No panic path.** The call graph of the image is read from its machine
  code (direct calls, jumps and branches; an outlined sequence belongs to
  its callers). No function of the crate, of `glitchshield` or of the
  firmware may reach the panic machinery of `core` (`core::panicking`,
  the panic handler, and the functions of `core` that lead there). One
  exception is written in the check: the software hash. `purecrypto`'s
  SHA-256 keeps bounds checks on both targets (one to four functions,
  depending on the configuration and on inlining), which is why the
  panic machinery is linked into the images at all. A device supplies its
  own hash.

  Result: in the 14 configurations (7 per instruction set) no function
  outside the software hash has a panic path, in any of the nine images.

* **No decision on one branch.** Every conditional branch that a run
  executes in the fault space is inverted, one at a time (one bit of the
  instruction: these trials are a subset of model c). A decision that the
  compiler folded into one branch shows as an attack success. This
  replaces a static count of the guards in the assembly listing, which
  glitchshield's `asm-check` does for its own primitives and which was
  not adapted here: the check is on what the branches of the binary do,
  not on how many there are.

  Result, summed over the 14 configurations and the attacker's inputs:

  | | branches inverted | reach the goal | detected | no effect | crash |
  |---|---:|---:|---:|---:|---:|
  | plain images | 2 680 | 168 | 0 | 2 115 | 397 |
  | protected images | 28 996 | 0 | 8 960 | 18 774 | 1 262 |

  On a plain image the decision is one branch, and inverting it wins:
  6 inversions on `verify_plain`, 2 on `insert_plain` and 4 on
  `update_plain` in every configuration. On the protected images none
  does. The successful faults of model c on the protected images are of
  [other kinds](#what-the-successful-single-faults-are): a branch whose
  *target* changes, an instruction that becomes a jump, a call that goes
  elsewhere, a register that takes another value.

## Cost

`--cost` measures what each image costs on its fault-free runs: flash
(`.text` + `.rodata`), static RAM, the high-water mark of the stack, the
executed instructions from reset to exit (on Thumb also Cortex-M0
cycles), for the worst input; then, per function of the crate and of
`glitchshield`, its size, its calls and its instructions. `xN` is over
the plain image of the scenario.

Opt-level s (the other configurations are in the cost baselines):

RV32IMC:

| image | text+rodata (bytes) | static RAM (bytes) | stack (bytes) | instructions |
|---|---:|---:|---:|---:|
| `verify_plain` | 5953 | 48 | 944 | 44711 |
| `verify_protected` | 7481 ×1.26 | 104 ×2.17 | 992 ×1.05 | 47476 ×1.06 |
| `verify_sealed` | 7519 ×1.26 | 104 ×2.17 | 992 ×1.05 | 47492 ×1.06 |
| `insert_plain` | 6485 | 48 | 1216 | 83727 |
| `insert_protected` | 8883 ×1.37 | 104 ×2.17 | 1264 ×1.04 | 89184 ×1.07 |
| `insert_sealed` | 8921 ×1.38 | 104 ×2.17 | 1264 ×1.04 | 89200 ×1.07 |
| `update_plain` | 6179 | 48 | 1040 | 89072 |
| `update_protected` | 8221 ×1.33 | 104 ×2.17 | 1104 ×1.06 | 94270 ×1.06 |
| `update_sealed` | 8259 ×1.34 | 104 ×2.17 | 1104 ×1.06 | 94286 ×1.06 |

ARMv6-M Thumb:

| image | text+rodata (bytes) | static RAM (bytes) | stack (bytes) | instructions | M0 cycles |
|---|---:|---:|---:|---:|---:|
| `verify_plain` | 6857 | 48 | 1004 | 52267 | 74420 |
| `verify_protected` | 8075 ×1.18 | 104 ×2.17 | 1068 ×1.06 | 55358 ×1.06 | 79287 ×1.07 |
| `verify_sealed` | 8095 ×1.18 | 104 ×2.17 | 1068 ×1.06 | 55367 ×1.06 | 79312 ×1.07 |
| `insert_plain` | 7241 | 48 | 1260 | 97757 | 139679 |
| `insert_protected` | 9095 ×1.26 | 104 ×2.17 | 1340 ×1.06 | 103851 ×1.06 | 149309 ×1.07 |
| `insert_sealed` | 9119 ×1.26 | 104 ×2.17 | 1340 ×1.06 | 103860 ×1.06 | 149334 ×1.07 |
| `update_plain` | 7005 | 48 | 1084 | 104585 | 148957 |
| `update_protected` | 8611 ×1.23 | 104 ×2.17 | 1164 ×1.07 | 110440 ×1.06 | 158142 ×1.06 |
| `update_sealed` | 8631 ×1.23 | 104 ×2.17 | 1164 ×1.07 | 110449 ×1.06 | 158167 ×1.06 |

Over the seven configurations, the protected tree costs, against the
plain one:

* **flash**: +1.0 to +3.6 kB on RV32 (x1.15 to x1.61), +0.75 to +4.5 kB
  on Thumb (x1.17 to x1.80); the low end is opt-level s, the high end is
  opt-level 3 and LTO, where the operation is inlined into its caller;
* **static RAM**: +56 bytes: the tree with its redundant copies (88
  bytes against 44) and the 8 bytes of the registered glitch handler;
* **stack**: +48 to +368 bytes;
* **time**: +1 700 to +6 700 instructions per operation, which is +3 to
  +7 % of a run whose nine tenths are the software hash. With a hash
  engine the same instructions would weigh more in a shorter run.

These are whole images with a software SHA-256 in both twins: the hash
is the largest function and by far the longest, and it is not part of
what is compared.

**The cost gate.** `--cost-baseline campaign/cost-baseline.txt` (the
Thumb file is looked for next to it) fails the run when a protected
image costs more than its recorded lines: more than 2 % on any metric,
and for the three sizes also more than 16 bytes. A line that got better
is reported, not failed. `--write-cost-baseline` records the current
numbers; `--cost-json FILE` writes them all for other tools.

## Limits

* **Simulated faults.** An instruction skip and a bit flip are models. A
  real glitch may corrupt several instructions, a memory word, a bus
  transfer or the hash engine; none of that is here. Model d flips
  registers, not memory: the state of the tree in RAM is never the
  direct target of a fault.
* **A fault space with two holes.** The hash and the setup are left out
  by default. What that hides was measured once, in quick mode, on part
  of the scenarios, and is not gated.
* **One caller.** The images call one operation and act on its answer. In
  the VM the caller does more around it (the MAC of the page, the cache,
  the commit to the host), and what it does with the same entry is where
  a replay is finally accepted or refused. The data that the operations
  are given (`Entry`, `Proof`) is not protected: a fault that changes the
  entry before it is hashed is the caller's to exclude, and model d
  counts it here.
* **One tree, few inputs.** Six pages, proofs of two nodes, seven
  attacker inputs in all. A fault that needs another tree shape or a
  longer proof is not found. The honest inputs are checked and costed,
  never attacked: a fault that corrupts an accepted update is not
  looked for.
* **A valid state only.** "Trusted state changed" needs a state that
  decodes. A fault that leaves an invalid encoding is counted as no
  effect, on the ground that every operation reports it first.
* **Sampled models.** d and e are estimates from a fixed seed; quick
  mode samples less. A sampled zero is not a zero.
* **The quick gate sees two configurations of seven** (opt-levels 3 and
  s). The lines of the others are checked by a full run only.
* **The software hash.** SHA-256 is `purecrypto`'s, compiled into the
  image. Its instructions dominate the run and the cost; a device with a
  hash engine has other numbers, and other fault models for the engine.
* **Code layout.** Several of the successes above exist because two
  functions are neighbours in the image, because a block is within reach
  of a short jump, or because a register happens to hold a value. Another
  compiler version, another dependency version, another function in the
  crate moves them: the tables differ from one opt-level to the next for
  that reason. The gate compares counts per image and configuration, and
  a count can stay the same while the faults behind it change: read the
  listing when a line moves.
* **Compiler and dependencies.** rustc 1.100.0, `glitchshield` 0.2.0,
  `purecrypto` 0.10.9. No lock file is checked in.
* **Opt-level 0** is not in the default list and has no baseline line.
