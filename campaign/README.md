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
  known today, per gated image and build configuration, one file per
  instruction set (see [The gate](#the-gate)).
* `cost-baseline.txt`, `cost-baseline-thumbv6m.txt` — what the gated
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
# only on a regression of a gated image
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
# tests (about 3 minutes)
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
* `<operation>_sealed`: `vanadium_rs::merkle`, and the caller that the
  documentation of the crate prescribes: it acts only inside
  `gs_if!((answer) { ... })`, and the command word of its action comes
  out of `FlowSig::unseal`. The word is not in the image, and a signature
  without the steps of the operation gives another one. This is the
  image that is **gated**, and what the pager does at each of its uses
  of the tree.
* `<operation>_protected`: the same tree behind the caller that the
  documentation advises against: `FlowSig::verify` against
  `FlowSig::expect` of the steps, then the action, with its command word
  as a constant in the code. It is measured and listed, to show what the
  sealed caller is worth and what the tree would let through without
  it; it is **not gated** ([why](#the-gate)).

In all three the refusing branch asserts that the answer is a valid
`FALSE` before it reports the refusal.

The tree has six pages. The attacker is the host. It sends requests that
the tree must refuse, and it faults the device while it makes a commit
of its own.

| Scenario | Images | Attacker's inputs | Attack success |
|---|---|---|---|
| verification of a page (`verify_proof`) | `verify_plain`, `verify_protected`, `verify_sealed` | **replay**: a page one commit behind (counter 8 instead of 9) with the proof that was right for it; the page at its counter with one bit flipped in a node of its proof; a page that is not in the tree, with the proof of the last entry | the caller goes on as if the page were current |
| first commit of a page (`insert`) | `insert_plain`, `insert_protected`, `insert_sealed` | **rollback**: the proof of the last entry in the tree where its neighbour is one commit behind (an honest proof of a tree that the device no longer holds); the proof of another entry than the last one | the commit is accepted, **or** the run ends normally with another root, size or last entry than before |
| | | **an honest commit**: a seventh page, with the proof of the last entry | the commit is accepted and the root is still the one before |
| later commit of a page (`update`) | `update_plain`, `update_protected`, `update_sealed` | **rollback**: the proof of the old entry in the tree where its neighbour is one commit behind; the proof of another entry than the old one | as for `insert` |
| | | **an honest commit**: the next version of the last page | as for `insert` |

"Another state than before" is also scored for `verify_proof`, which
never writes the state.

The honest commits are attacked because a commit that is accepted
without being made is a replay: the device goes on with the new version
of the page, the tree still holds the old one, and the host can serve the
old page again with a proof that verifies. For an insert there is no old
version to serve and the device stops at its next request for the page;
it is counted all the same, as a commit that the tree answered for and
did not make. The first page of an empty tree is an honest input that is
not attacked: the root before it commits to nothing.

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
3. **Attack.** Each fault model is run on each input of the attacker and
   on the honest commits.
4. **Count.** A fault is identified by *when* it strikes (instructions
   since reset) and *what* it does. The same fault succeeding on several
   inputs is **one** successful fault; a fault succeeding on **any** input
   counts.

Each trial ends as:

| Outcome | Meaning |
|---|---|
| ATTACK SUCCESS | on a request of the attacker: the command word of the action was written (**request accepted**), or the run ended normally and the memory of the device holds a valid state of the tree that is not the one before (**trusted state changed**); on an honest commit: the command word was written and the memory of the device holds a valid state whose root is the one before (**commit accepted, the root is the one before**) |
| detected | the glitch handler ran |
| no effect | normal end of the run with none of the above: the request of the attacker was refused and the state is the one before, or is not a valid encoding; the honest commit was made, or refused |
| crash | the core trapped (illegal instruction, bus error, `ebreak`) |
| timeout | no end within twice the length of the longest fault-free run of the image, on an accepted request (a hang) |

Two choices in "trusted state changed":

* It is scored only when the run **ends normally**. The state is the RAM
  of a session: after a detection or a crash the device does not go on
  with it.
* A state that is **not a valid encoding** (a protected value whose two
  copies disagree, or a size and a last entry that are not those of
  their sum) is not a success: every operation of the crate starts by
  reporting it to the glitch handler, so the next request finds it. For
  the plain images every bit pattern is a state.

And two in "commit accepted, the root is the one before":

* Only the **root** is looked at. A fault in what is hashed gives a root
  that no proof leads to: the device stops at its next request, and the
  attacker has nothing to replay.
* An honest commit that is **refused** is not a success, whatever the
  state: the device stops.

### The fault space

Two parts of the run of an image are left out of the fault space by
default. Both can be put back, and both were measured: see
[What the fault space leaves out](#what-the-fault-space-leaves-out).

* **The hash** (`--hash in`). Nine instructions out of ten of a run are
  SHA-256: a run is 30 000 to 110 000 instructions at opt-levels 3 and
  s, and the operation of an image that uses the library is 2 100 to
  4 900 of them, averaged over the inputs that are attacked (130 to 780
  for a plain one). A fault in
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
   inputs that are attacked (those of the attacker, and the honest ones
   whose fault-free run must not be undone), a few more honest inputs,
   `start` (the function where the attack begins), `expect` (the native
   model: what a fault-free run does for an input), `before` (the state
   that an input starts from) and `policy` (what counts as a success:
   forbidden action words, forbidden result words, ...). A scenario
   whose images keep a `static STATE` gives the expected state in
   `expect`; the runner then finds it in memory and scores a change. The
   role of an image says whether it is gated.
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

For each successful fault on an image that uses the library the report
gives the goal reached, the inputs it works on, the address, the raw word, the
instruction, `function+offset` from the ELF symbol table and, if a
symbolizer is installed, the source line with its inlining chain; then a
summary of the single faults per function.

## The gate

Three things fail a run:

* **Single faults** (models a and c) on the gated images, the `_sealed`
  ones. Without `--baseline`, any success fails the run. With
  `--baseline campaign/baseline.txt`, an image fails in a build
  configuration only when it has more successes than its line
  (`<image> <configuration> = <count>`, a missing line means 0). Lower
  the numbers as fixes land: a full run with `--write-baseline` records
  the current ones, and the runner says so when a line got better.
* **Structure**, on every image that uses the library: a panic path, or
  a decision on one branch (see [Structure](#structure)). No baseline:
  none is tolerated.
* **Cost** of the gated images, with `--cost-baseline`: see
  [Cost](#cost).

The `_protected` images are not gated. Their caller keeps the command
word of its action in the code, which the documentation of the crate
advises against, and most of what succeeds against them succeeds for
that reason, at instructions of the caller ([kind A6](#what-the-successful-single-faults-are)):
their counts go from 0 to more than 100 on one line with the layout of
the image, and say little of the tree. They stay in every run and every
table, because a fault that makes the tree answer `TRUE` without its
steps shows there and not behind the sealed caller.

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

### When a line moves without a change to the tree

The code of the tree is not compiled alone. Its functions that are not
generic (`MerkleTree::new`, the accessors) are compiled with the crate,
in the codegen units that rustc cuts the crate into. At opt-levels 1, s
and z the instances of glitchshield's generic functions that the crate
uses (`SecBytes::<32>::eq_bytes`, `SecU32::eq`) are compiled there as
well, once, and the firmware links those. And LLVM merges functions
whose code is the same, wherever they come from: one image called
`wire::manifest::Section::to_bytes` for `Entry::to_bytes`. A module that
lands in the crate changes how the crate is cut and what is merged, and
with that which functions are inlined, how large they are, in which
order they are in the image and which registers they use.

Measured once, a few changes before the last state of the tree, with one
module added to the crate that no image calls (a struct of two `SecU32`
and one `SecBytes`, and one function that compares and writes them):

* `.text` of the sealed images changes in 8 of the 14 configurations:
  opt-levels 1, s, z and s+lto on both instruction sets. At opt-levels
  2, 3 and 3+lto the images are the same byte for byte. At opt-level s
  on RV32, `SecBytes::eq_bytes` goes from 266 to 294 bytes and the
  function of the image that calls the tree from 558 to 578; at
  opt-level 1, `MerkleTree::new` goes from 442 to 174 bytes.
* The single faults of the sealed images, summed over the
  configurations, go from 3 to 1 on RV32 and from 17 to
  16 on Thumb; those of the `_protected` images from 268 to 6
  and from 28 to 22. None of the differences is a new kind.
* On the tree without its check of the state at the end of a commit,
  the same module took the sealed images of RV32 from 2 bit flips to 3
  single skips and 26 bit flips, of a kind that the first layout did not
  show at all (a pointer to the tree that a callee does not restore,
  [kind S3](#what-the-successful-single-faults-are)). The check was
  added on that evidence.
* The structure checks do not move: no panic path and no decision on one
  branch, in both layouts.

So a count is the count of one layout, and a zero is a zero of one
layout. What was tried to make the build less sensitive:

* `codegen-units = 1` for the firmware and its dependencies: 39 of the
  42 sealed images change with the added module, instead of 24. One
  unit sees every function of the crate, and its inlining decisions
  follow all of them.
* Fat LTO, which is two of the seven configurations already: at 3+lto
  the images do not change; at s+lto they still do (two bytes of code on
  RV32, the same size and other bytes on Thumb).
* Building the generic instances in the firmware and not in the crate
  (`-Zshare-generics=no`) needs a nightly toolchain, and was not tried.
* A crate of its own for the sources of the tree, which the firmware
  would link in the place of `vanadium-rs`, would make the images
  independent of every other module by construction. It was not done:
  the images would no longer be built from the crate that ships, and a
  device links the tree with everything else in any case, in a layout
  that no baseline has.

What follows for the gate:

* A change that touches the tree (`src/merkle.rs`, `src/proof.rs`,
  `src/platform.rs`), the campaign, the toolchain or the version of a
  dependency: the gate decides. A line that goes up is a regression
  until the listing says otherwise.
* Any other change: run the gate and read it, do not block on a count.
  When a line moves, list the faults of that image (`--only`,
  `--configs`, `--list`), check that each is of a kind that is in the
  [list below](#what-the-successful-single-faults-are), and record the
  baselines again in the same change. A successful single skip on a
  sealed image, or a fault of no listed kind, is a finding whatever
  moved the line.
* The structure checks hold in every layout that was measured, and
  block every change.
* The quick gate builds two configurations, 3 and s. Opt-level 3 did not
  move with an unrelated module and opt-level s did: a failure of the
  quick gate on a change outside the tree is most often on a line of
  opt-level s.

## Results

rustc 1.100.0 (0ef1bc386 2026-11-09), `glitchshield` 0.2.0, `purecrypto`
0.10.9; full run (`--arch all`), 21 minutes on 8 threads of a machine
that was doing other work. The counts are **distinct successful
faults**: a fault is an instant of the run and what is done at it, so
one instruction and one bit reached at two instants (on two inputs whose
runs differ by an instruction) count twice.

### Single faults

One skipped instruction (model a) or one flipped instruction bit (model
c), exhaustive over the fault space, on the inputs of the attacker and
on the two honest commits. The lines of the `_sealed` images are what
the gate looks at, and what `baseline.txt` and `baseline-thumbv6m.txt`
record.

RV32IMC:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 20 | 15 | 15 | 26 | 14 | 16 | 24 |
| `verify_protected` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `verify_sealed` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `insert_plain` | 188 | 49 | 49 | 190 | 136 | 55 | 186 |
| `insert_protected` | 0 | 1 | 0 | 126 | 0 | 5 | 128 |
| `insert_sealed` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `update_plain` | 132 | 31 | 31 | 197 | 176 | 48 | 190 |
| `update_protected` | 7 | 0 | 0 | 0 | 4 | 2 | 0 |
| `update_sealed` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |

ARMv6-M Thumb:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 68 | 80 | 86 | 68 | 70 | 82 | 64 |
| `verify_protected` | 2 | 2 | 2 | 2 | 3 | 2 | 2 |
| `verify_sealed` | 2 | 2 | 2 | 2 | 0 | 0 | 0 |
| `insert_plain` | 124 | 103 | 104 | 115 | 152 | 99 | 134 |
| `insert_protected` | 0 | 0 | 0 | 0 | 1 | 2 | 0 |
| `insert_sealed` | 0 | 0 | 0 | 0 | 1 | 2 | 0 |
| `update_plain` | 116 | 94 | 90 | 178 | 226 | 87 | 179 |
| `update_protected` | 0 | 3 | 3 | 0 | 1 | 0 | 0 |
| `update_sealed` | 0 | 2 | 2 | 0 | 1 | 0 | 0 |

Summed over the seven configurations:

| | plain | protected | sealed |
|---|---:|---:|---:|
| RV32, single faults | 1788 | 273 | 2 |
| RV32, of which one skip | 134 | 0 | 0 |
| Thumb, single faults | 2319 | 25 | 16 |
| Thumb, of which one skip | 207 | 0 | 0 |

What this says and does not say:

* The plain images lose in every configuration, to a skip and to a bit
  flip. The scenarios can be attacked.
* **No single skipped instruction succeeds** on an image that uses the
  library, behind either caller, on either instruction set, in any of
  the seven configurations.
* The hardened code does **not** stop every single bit flip. Behind the
  sealed caller 2 succeed on RV32, on one line of 21, and 16 on Thumb,
  on 9 lines of 21. What they are is in
  [the next section](#what-the-successful-single-faults-are).
* The `_protected` images have more, and on RV32 two lines have nearly
  all of them: `insert` at opt-levels s and s+lto, where one
  instruction of the loop of a comparison, with one bit changed, goes to
  the accepting sequence of the caller, at each pass of the loop. That
  is the caller's pattern, not the tree: the sealed twins of the two
  lines have none.
* The fault space of an image that uses the library is 6 to 19 times
  that of its plain twin (more instructions, each one a place to
  strike), so the counts are not rates. At opt-level s on RV32, `verify_sealed` takes
  198 416 instruction bit flips and none succeeds; `verify_plain` takes
  22 544 and 22 succeed.
* A count is the count of one layout of the code: see
  [When a line moves without a change to the tree](#when-a-line-moves-without-a-change-to-the-tree).
* None of the successes inverts a decision: see
  [Structure](#structure).

### What the successful single faults are

The single faults that succeeded on the tree as it was before the checks
named below, and those that are left, were run again with
`--trace-fault` and the path read. They are of nine kinds. The table
counts the `_sealed` images, summed over the configurations: as the
first version of this document read them (the tree of commit `c5cf349`,
85 single faults on RV32 and 94 on Thumb, 11 and 4 of them single
skips), and now.

Faults after which the **request is accepted**:

| | Kind | RV32 before | Thumb before | RV32 now | Thumb now |
|---|---|---:|---:|---:|---:|
| A1 | `TRUE` is loaded next to the register of the answer | 0 | 19 | 0 | 2 |
| A2 | the stored root is compared with itself | 0 | 20 | 0 | 0 |
| A3 | the operand of `size.eq(0)` is not zero | 0 | 33 | 0 | 0 |
| A4 | the `TRUE` of an earlier decision is taken for the answer | 0 | 3 | 0 | 0 |
| A5 | the digest that is compared is a copy of the root | 1 | 2 | 2 | 12 |
| A6 | a jump lands in the accepting sequence of the caller | 0 | 0 | 0 | 0 |

Faults after which the request is refused and the **trusted state has
changed**:

| | Kind | RV32 before | Thumb before | RV32 now | Thumb now |
|---|---|---:|---:|---:|---:|
| S1 | a block that writes the state is entered without its decision | 61 | 1 | 0 | 0 |
| S2 | a call lands in a function that writes a field | 23 | 16 | 0 | 0 |

Faults after which an honest **commit is accepted and not made**:

| | Kind | RV32 before | Thumb before | RV32 now | Thumb now |
|---|---|---:|---:|---:|---:|
| S3 | the answer is `TRUE` and the root is the one before | not measured | not measured | 0 | 2 |

A6 is a kind of the `_protected` caller only: 20 and 3 then, and most
of the 273 and 25 single faults of those images now. They have the
faults of their sealed twins as well, and a few others that were not
all read.

The same, step by step. Each line is the tree with one more change,
measured on the 14 configurations with the runner as it was at that
step; single skips / bit flips of the `_sealed` images, summed over the
configurations. The first line is higher than the reading above (86 and
110): the runner gave a faulted run less time when that reading was
made, and 2 faults of RV32 and 16 of Thumb that take the long way of an
accepted request ended as timeouts. They were not read one by one.

| Change to the tree | Kind | RV32 | Thumb |
|---|---|---:|---:|
| none (commit `c5cf349`) | | 11 / 75 | 4 / 106 |
| every block that writes ends with the assertion of its decision | S1 | 3 / 22 | 4 / 103 |
| the tree is found empty by two comparisons | A3 | 3 / 36 | 0 / 71 |
| a sum ties the size and the last entry | S2 | 0 / 23 | 0 / 59 |
| the answer of a comparison is not verified before its record | A1 | 0 / 23 | 0 / 40 |
| the sum is checked on the protected words | A5 | 0 / 3 | 0 / 40 |
| the digest is compared twice, and the answers are one word | A2, S2 | 0 / 4 | 0 / 14 |
| *the campaign attacks the honest commits* | | 41 / 388 | 37 / 323 |
| the answer of a commit is its decision and the stored root; a new root is another root | S3 | 0 / 2 | 0 / 24 |
| the two comparisons are made in the caller | A2 | 2 / 18 | 0 / 22 |
| whether an update changes the entry is decided first | S3 | 0 / 0 | 0 / 27 |
| the state is checked again when a commit has written it | S3 | 0 / 0 | 0 / 28 |
| the last entry and the size are no longer read back | | 1 / 6 | 0 / 27 |
| an update to the same entry is refused | S3 | 0 / 3 | 0 / 17 |
| the way out that only a fault takes calls the handler | S3 | 0 / 2 | 0 / 16 |

A line does not always go down. A change moves the code, and a fault
that needs two functions to be neighbours, or a register to hold a
value, appears or goes with the move: the 14 more bit flips of RV32 on the
third line are one loop branch of the comparison of the root, which the
new code put next to a function that returns `TRUE`. The check of the
state after a commit closes nothing in these images, and three single
skips in
[another layout of the same code](#when-a-line-moves-without-a-change-to-the-tree).
The two read-backs that were removed closed nothing: the faults that
appear on their line are elsewhere, in code that moved.

**A1** (`verify`, `update`; then `insert`). `verify_proof` validated its
answer with `ok.verify()` before it recorded it. `GsBool::verify`
(glitchshield, `gsbool.rs`) starts by loading the constant `TRUE` to
compare with: `ldr r0, [pc, #24]`. Bit 10 of that instruction makes it
`ldr r4, [pc, #24]`, and `r4` was the register in which the caller kept
`ok` across the call. The tree no longer tests an answer, or asserts
that something is true, between a comparison and the record of its
answer: the answer goes from `SecBytes::eq_bytes`, which builds it in
both of its passes, to `FlowSig::grant`, which folds it.

*Left: 2, Thumb, `insert` at 3+lto.* On the refusing side of the
`gs_if!` that guards the commit, the `FALSE` that `append` returns is
moved from the register that the check has just compared with
(`mov r0, r1`), and `r5` holds the `TRUE` of the same check: bit 5 makes
the move `mov r0, r5`. `gs_if!` loads both constants to test its
condition, and with everything inlined they stay in registers to the end
of the function. Nothing in the tree decides where the compiler keeps
them.

**A2** (`verify`, `update`). `self.root.eq_bytes(&digest)` was one call.
Out of line, `SecBytes::<32>::eq_bytes` (`secbytes.rs`) keeps the
pointer to the candidate in one stack slot that both of its passes read.
`str r1, [sp, #8]` with bit 8 flipped stores `r0` there, the pointer to
the stored root; `ldr r0, [sp, #8]` with bit 11 flipped is a `str` that
overwrites the slot with it; one instruction earlier, in the caller,
`mov r1, r4` becomes `mov r1, r0`. Both passes then compare the root
with the root. The digest is now compared by two calls, each of which
sets its own arguments in the caller, and both answers are needed. None
is left.

**A3** (`insert`). `let empty = self.size.eq(0)`, just after
`self.verify_integrity()`, whose last check left the size of the tree in
`r1`, the register of the operand of the comparison. When the
`mov r1, r6` that loads the zero is skipped, or when `SecU32::eq` stores
`r1` instead of `r0` as its copy of the operand (`str r0, [sp]` bit 8),
the size is compared with itself, and the tree of any size takes the
path of the first entry, which asks for no proof. This was the one
residual that a **single skipped instruction** turned into an accepted
request, in four configurations of Thumb. The block of the empty tree
now starts with a second comparison, of another kind and with another
operand: `size.lt(1)`. None is left.

**A4** (`insert`, Thumb s+lto). The stack slot that held the `TRUE` of
an earlier decision was the one in which the inlined `FlowSig::grant`
then kept its copy of the answer: a store that one bit turns into a load
gave that `TRUE` for the answer. No check was added for it, and none
succeeds in these images.

**A5** (`verify`, `update`). The digest that a proof gives is computed
into a buffer on the stack, and compared there. Both comparisons read
that buffer.

*Left: 2 on RV32 (`update` at opt-level 1), 12 on Thumb (`verify` at
opt-levels 1, 2, 3 and s, `update` at 2 and 3).* On Thumb, one bit in
the instruction that sets the address of the buffer for the last hash
(`add r0, sp, #0x50`) sends the digest elsewhere, and the buffer keeps
what was there before: a copy of the root, which the image left on its
stack before the operation, when it read the request and built the
state of the tree. On RV32, the source of the copy of the last digest
(`c.addi a1, sp, 28`) becomes a word read from the stack
(`c.lw a1, 84(s0)`), which points into the frame of `main`, at the
request, whose first bytes are the root. These copies are the image's,
and any plain copy of the root left in memory does the same: a device
that loads the root of a session leaves one where it parsed it. Clearing
the buffers in the tree before the hashes was measured twice and
dropped: the single faults of the sealed images of Thumb went from 16 to
33 and from 28 to 46, with 2 and 3 single skips, at the instructions
that clear. The hash returns its digest by value, and where it is
written is the compiler's choice.

**A6** (all three, `_protected` caller only). The operation is inlined
into its caller, so the sequence that writes the command word is a short
jump away from the checks: a branch of a loop whose target changes, a
32-bit instruction that becomes a 16-bit jump (`lui` with bit 1 flipped
is `c.bne`), a call whose `auipc` moves it 4 KiB. The sealed caller has
none of them: its command word is not in the code, and the flow
signature that would give it was not granted.

**S1** (`insert`, `update`). `gs_if!` checks its condition twice on the
way in, and nothing in the block or after it checked it again. The block
was reached by a conditional branch whose target changes by one bit, by
the skip of the jump that goes round it (**one skipped instruction**),
by a 32-bit instruction that becomes a 16-bit jump, or by a call through
a stale return address when the `auipc` of a call is skipped (**one
skipped instruction**). The answer stayed `FALSE` and the caller
refused; the root, the last entry or the size had been written. Each
block that writes now ends with the assertion of its decision, and the
answer of a commit is that decision and the read-back of the root, not a
constant. None is left.

**S2** (all three). The fields of the state are read with `SecU32::get`
and checked with `SecU32::verify`. In the image their neighbours are
`SecU32::inc` and `SecU32::set`, 32 bytes away, and one bit of the
offset of a call (`jalr ra, 976(ra)` bit 25, `bl` bits 19 to 23) calls
`inc` on the field: the size, the address or the counter of the last
entry is one more, with a valid encoding. At opt-level z on RV32,
skipping the jump that ends `SecU32::get` ran `inc` (**one skipped
instruction**). In the same way a call to `SecBytes::eq_bytes` that one
bit sends to `SecBytes::from`, its neighbour with the same arguments,
makes the digest of the attacker the root. A fourth protected word now
holds the XOR of the size, of the two words of the last entry and of a
constant: only a commit moves it, with the words, and every operation
checks it. The two comparisons of the digest must return the same word,
which the result of `from` is not. None is left.

**S3** (`insert`, `update`; found when the honest commits were
attacked). The device goes on with the new version of a page and the
tree holds the old one, which the host can serve again. Before its
checks, 41 single skips and 388 bit flips did that on RV32, and 37 and
323 on Thumb, in five ways:

* the call that stored the new root is skipped, and the read-back was
  inside it;
* a hash or a copy of the second half of the commit is lost, and what it
  should have written is what the first half left there: the digests of
  the proof of the old entry, which give the old root;
* the new entry of an update comes back from a call as the old one: an
  `Entry` is two plain words, in registers that every hash saves and
  restores;
* the pointer to the tree is not restored at the end of a callee, and
  the whole commit, checks included, goes to another address;
* in the caller, the increment of the counter or the load of the new
  entry is lost, and the tree is asked to replace an entry by itself.

Against the first two, a new root is compared with the root in place
before it is stored, and must differ; the commit stores it itself, and
its answer is its decision and the comparison of the stored root with
the new one. Against the third and the fifth, whether the two entries of
an update are the same is decided first, on protected words, and such an
update is refused. Against the fourth, the state is checked again when a
commit has written it: what is at another address does not have the sum
of a state.

*Left: 2, Thumb at opt-level z, one on `insert` and one on `update`.*
Each is one bit that does two things to the store of the new root. In
`insert`, the move that sets the destination of the copy (`mov r0, r6`)
writes `r4` instead: the copy does not go to the tree, and `r4` was the
pointer to the new root, now the pointer to the tree. In `update`,
inside `memcpy`, `adds r5, r0, r3` becomes `adds r1, r0, r3`: the source
is the destination, and the end of the first loop, which `r5` should
have been, is what the caller had there, the address of the new root.
The root of the tree is copied over the new root. In both, the read-back
compares the stored root with itself. A check of the stored root against
the digest of the verification, after the store, closes these two and
was dropped: the digest that is kept is one more copy of the old root,
in the buffer where the new one is computed, and 3 bit flips of RV32
used it (sealed images: RV32 3 to 5, Thumb 17 to 15).

### The other models

`a / b / c`, exhaustive:

RV32IMC:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 2 / 4 / 18 | 2 / 4 / 13 | 2 / 4 / 13 | 4 / 6 / 22 | 2 / 4 / 12 | 2 / 4 / 14 | 4 / 6 / 20 |
| `verify_protected` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `verify_sealed` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `insert_plain` | 14 / 19 / 174 | 2 / 6 / 47 | 2 / 6 / 47 | 15 / 23 / 175 | 10 / 16 / 126 | 2 / 6 / 53 | 9 / 14 / 177 |
| `insert_protected` | 0 / 0 / 0 | 0 / 0 / 1 | 0 / 0 / 0 | 0 / 0 / 126 | 0 / 0 / 0 | 0 / 0 / 5 | 0 / 0 / 128 |
| `insert_sealed` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `update_plain` | 11 / 15 / 121 | 2 / 5 / 29 | 2 / 5 / 29 | 16 / 22 / 181 | 13 / 16 / 163 | 2 / 5 / 46 | 16 / 20 / 174 |
| `update_protected` | 0 / 0 / 7 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 4 | 0 / 0 / 2 | 0 / 0 / 0 |
| `update_sealed` | 0 / 0 / 2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |

ARMv6-M Thumb:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 6 / 3 / 62 | 8 / 4 / 72 | 8 / 4 / 78 | 6 / 2 / 62 | 7 / 7 / 63 | 8 / 4 / 74 | 6 / 2 / 58 |
| `verify_protected` | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 3 | 0 / 0 / 2 | 0 / 0 / 2 |
| `verify_sealed` | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `insert_plain` | 10 / 9 / 114 | 8 / 8 / 95 | 8 / 8 / 96 | 9 / 8 / 106 | 13 / 17 / 139 | 8 / 8 / 91 | 11 / 10 / 123 |
| `insert_protected` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 1 | 0 / 0 / 2 | 0 / 0 / 0 |
| `insert_sealed` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 1 | 0 / 0 / 2 | 0 / 0 / 0 |
| `update_plain` | 13 / 14 / 103 | 9 / 6 / 85 | 7 / 5 / 83 | 17 / 19 / 161 | 20 / 23 / 206 | 7 / 5 / 80 | 18 / 20 / 161 |
| `update_protected` | 0 / 0 / 0 | 0 / 0 / 3 | 0 / 0 / 3 | 0 / 0 / 0 | 0 / 0 / 1 | 0 / 0 / 0 | 0 / 0 / 0 |
| `update_sealed` | 0 / 0 / 0 | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 0 | 0 / 0 / 1 | 0 / 0 / 0 | 0 / 0 / 0 |

`d / e`, sampled where marked `*` (100 000 trials per image and input):

RV32IMC:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 11* / 548 | 6* / 523 | 6* / 523 | 22* / 849 | 6* / 440 | 5* / 510 | 7* / 812 |
| `verify_protected` | 0* / 0* | 23* / 0* | 23* / 0* | 2* / 0* | 27* / 0* | 26* / 0* | 26* / 0* |
| `verify_sealed` | 0* / 0* | 23* / 0* | 23* / 0* | 2* / 0* | 27* / 0* | 26* / 0* | 21* / 0* |
| `insert_plain` | 238* / 2500* | 10* / 684* | 10* / 684* | 301* / 2787* | 249* / 1263* | 7* / 674* | 532* / 1811* |
| `insert_protected` | 0* / 0* | 13* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* |
| `insert_sealed` | 0* / 0* | 13* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* |
| `update_plain` | 285* / 2085* | 475* / 548* | 475* / 548* | 419* / 2552* | 636* / 1294* | 444* / 542* | 442* / 2510* |
| `update_protected` | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 1* | 1* / 0* | 0* / 0* | 0* / 0* |
| `update_sealed` | 0* / 0* | 0* / 0* | 0* / 0* | 1* / 0* | 0* / 0* | 0* / 0* | 0* / 0* |

ARMv6-M Thumb:

| image | 1 | 2 | 3 | s | z | 3+lto | s+lto |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verify_plain` | 45 / 622 | 53 / 551 | 53 / 547 | 45 / 640 | 14* / 1572 | 21 / 534 | 21 / 494 |
| `verify_protected` | 1* / 0* | 37* / 0* | 40* / 0* | 1* / 0* | 0* / 0* | 38* / 0* | 1* / 0* |
| `verify_sealed` | 1* / 0* | 37* / 0* | 40* / 0* | 1* / 0* | 0* / 0* | 38* / 0* | 1* / 0* |
| `insert_plain` | 33* / 2049* | 36* / 888* | 34* / 887* | 30* / 1791* | 93* / 1627* | 30* / 871* | 27* / 3121* |
| `insert_protected` | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 0* |
| `insert_sealed` | 0* / 0* | 0* / 0* | 0* / 0* | 0* / 1* | 0* / 0* | 0* / 0* | 0* / 0* |
| `update_plain` | 38* / 2996* | 46* / 705* | 46* / 555* | 106* / 2361* | 184* / 2248* | 25* / 537* | 118* / 3179* |
| `update_protected` | 0* / 0* | 1* / 0* | 3* / 0* | 0* / 0* | 0* / 2* | 0* / 0* | 0* / 0* |
| `update_sealed` | 0* / 0* | 1* / 0* | 3* / 0* | 0* / 0* | 0* / 1* | 0* / 0* | 0* / 0* |

* **b** (two consecutive skips). None succeeds on an image that uses the
  library, in any configuration of either instruction set.
* **d** (register bit). On the verification of a page the successes are
  one bit of one register: the scenario replays the page at counter 8
  when the tree holds it at counter 9, the counter sits in a register
  from the request to the hash, and bit 0 of that register makes the
  entry the current one. The count, 0 to 40, follows how long the
  compiler keeps the counter in a register. An `Entry` is plain data:
  the tree cannot tell a flipped request from another request, and what
  protects the entry between the host and the hash is its caller's. The
  13 of `insert` at opt-level 2 on RV32 are bits of the return address
  while a comparison of the root runs: it returns further down in its
  caller, behind the checks of the commit. The few others were not read
  one by one.
* **e** (two glitches). 5 pairs succeed in the samples of all the images
  that use the library, and each needs both of its skips: in four, one
  skip loses the store or the hash of a new root and the other is in the
  comparison that would have seen it; the fifth is the load of a
  constant in `FlowSig::grant` and the move that sets an argument of
  that call. The sample is 100 000 pairs per input out of several
  millions: these counts are a floor.

### Every outcome, at one configuration

Opt-level s. Trials are counted over the inputs; successful faults are
distinct faults. The `_protected` images are close to the `_sealed`
ones in every column but the successful faults, and are left out.

RV32IMC:

| model | image | trials | successful faults | detected | no effect | crash | timeout |
|---|---|---:|---:|---:|---:|---:|---:|
| a skip | `verify_plain` | 950 | 4 | 0 | 731 | 208 | 5 |
| a skip | `verify_sealed` | 8462 | 0 | 1794 | 6227 | 430 | 11 |
| a skip | `insert_plain` | 2349 | 15 | 0 | 1871 | 432 | 25 |
| a skip | `insert_sealed` | 13465 | 0 | 5443 | 7130 | 862 | 30 |
| a skip | `update_plain` | 2017 | 16 | 0 | 1621 | 367 | 12 |
| a skip | `update_sealed` | 13376 | 0 | 5473 | 7061 | 823 | 19 |
| b two skips | `verify_plain` | 947 | 6 | 0 | 620 | 312 | 6 |
| b two skips | `verify_sealed` | 8459 | 0 | 1929 | 5903 | 612 | 15 |
| b two skips | `insert_plain` | 2346 | 23 | 0 | 1600 | 680 | 33 |
| b two skips | `insert_sealed` | 13462 | 0 | 5830 | 6314 | 1274 | 44 |
| b two skips | `update_plain` | 2014 | 22 | 0 | 1383 | 585 | 23 |
| b two skips | `update_sealed` | 13373 | 0 | 5877 | 6261 | 1212 | 23 |
| c instruction bit | `verify_plain` | 22544 | 22 | 0 | 11200 | 11006 | 304 |
| c instruction bit | `verify_sealed` | 198416 | 0 | 28281 | 105020 | 64379 | 736 |
| c instruction bit | `insert_plain` | 55168 | 175 | 0 | 29135 | 25281 | 512 |
| c instruction bit | `insert_sealed` | 315632 | 0 | 87621 | 121940 | 105141 | 930 |
| c instruction bit | `update_plain` | 47152 | 181 | 0 | 24647 | 21974 | 346 |
| c instruction bit | `update_sealed` | 310960 | 0 | 87298 | 119316 | 103560 | 786 |
| d register bit | `verify_plain` | 300000* | 22 | 0 | 252254 | 37087 | 10633 |
| d register bit | `verify_sealed` | 300000* | 2 | 8329 | 252704 | 36838 | 2127 |
| d register bit | `insert_plain` | 300000* | 301 | 0 | 245720 | 48592 | 5355 |
| d register bit | `insert_sealed` | 300000* | 0 | 18523 | 242949 | 37548 | 980 |
| d register bit | `update_plain` | 300000* | 419 | 0 | 250092 | 43344 | 6126 |
| d register bit | `update_sealed` | 300000* | 1 | 13706 | 246396 | 38851 | 1046 |
| e two glitches | `verify_plain` | 149004 | 849 | 0 | 89933 | 56421 | 1341 |
| e two glitches | `verify_sealed` | 300000* | 0 | 111485 | 162026 | 25353 | 1136 |
| e two glitches | `insert_plain` | 300000* | 2787 | 0 | 198816 | 91572 | 4488 |
| e two glitches | `insert_sealed` | 300000* | 0 | 153256 | 118119 | 27270 | 1355 |
| e two glitches | `update_plain` | 295370* | 2552 | 0 | 194416 | 94810 | 3345 |
| e two glitches | `update_sealed` | 300000* | 0 | 152156 | 118587 | 28054 | 1203 |
   verify_sealed a: detected 21.2 %, crash 5.1 %
   verify_sealed c: detected 14.3 %, crash 32.4 %
   insert_sealed a: detected 40.4 %, crash 6.4 %
   insert_sealed c: detected 27.8 %, crash 33.3 %
   update_sealed a: detected 40.9 %, crash 6.2 %
   update_sealed c: detected 28.1 %, crash 33.3 %

ARMv6-M Thumb:

| model | image | trials | successful faults | detected | no effect | crash | timeout |
|---|---|---:|---:|---:|---:|---:|---:|
| a skip | `verify_plain` | 590 | 6 | 0 | 395 | 168 | 18 |
| a skip | `verify_sealed` | 9008 | 0 | 1776 | 6632 | 570 | 30 |
| a skip | `insert_plain` | 2322 | 9 | 0 | 1757 | 539 | 15 |
| a skip | `insert_sealed` | 14722 | 0 | 5455 | 7968 | 1275 | 24 |
| a skip | `update_plain` | 2024 | 17 | 0 | 1522 | 476 | 9 |
| a skip | `update_sealed` | 14682 | 0 | 5476 | 7955 | 1238 | 13 |
| b two skips | `verify_plain` | 587 | 2 | 0 | 323 | 237 | 24 |
| b two skips | `verify_sealed` | 9005 | 0 | 1992 | 6282 | 689 | 42 |
| b two skips | `insert_plain` | 2319 | 8 | 0 | 1528 | 772 | 10 |
| b two skips | `insert_sealed` | 14719 | 0 | 5725 | 7310 | 1653 | 31 |
| b two skips | `update_plain` | 2021 | 19 | 0 | 1331 | 661 | 9 |
| b two skips | `update_sealed` | 14679 | 0 | 5767 | 7266 | 1632 | 14 |
| c instruction bit | `verify_plain` | 9824 | 62 | 0 | 4565 | 4891 | 269 |
| c instruction bit | `verify_sealed` | 145280 | 2 | 23199 | 75275 | 45510 | 1293 |
| c instruction bit | `insert_plain` | 38304 | 106 | 0 | 21325 | 16670 | 182 |
| c instruction bit | `insert_sealed` | 238256 | 0 | 68447 | 93146 | 76068 | 595 |
| c instruction bit | `update_plain` | 33392 | 161 | 0 | 18285 | 14844 | 98 |
| c instruction bit | `update_sealed` | 237664 | 0 | 67936 | 91599 | 77896 | 233 |
| d register bit | `verify_plain` | 284380 | 45 | 0 | 242759 | 38868 | 2692 |
| d register bit | `verify_sealed` | 300000* | 1 | 10364 | 237735 | 49669 | 2231 |
| d register bit | `insert_plain` | 300000* | 30 | 0 | 248687 | 50926 | 353 |
| d register bit | `insert_sealed` | 300000* | 0 | 19594 | 227500 | 52648 | 258 |
| d register bit | `update_plain` | 300000* | 106 | 0 | 248670 | 51051 | 154 |
| d register bit | `update_sealed` | 300000* | 0 | 18031 | 231768 | 50179 | 22 |
| e two glitches | `verify_plain` | 57144 | 640 | 0 | 26456 | 26708 | 2951 |
| e two glitches | `verify_sealed` | 300000* | 0 | 103977 | 163429 | 30533 | 2061 |
| e two glitches | `insert_plain` | 300000* | 1791 | 0 | 179016 | 115056 | 2964 |
| e two glitches | `insert_sealed` | 300000* | 1 | 139965 | 120510 | 38438 | 1086 |
| e two glitches | `update_plain` | 300000* | 2361 | 0 | 172028 | 122316 | 2195 |
| e two glitches | `update_sealed` | 300000* | 0 | 139315 | 121109 | 38773 | 803 |
   verify_sealed a: detected 19.7 %, crash 6.3 %
   verify_sealed c: detected 16.0 %, crash 31.3 %
   insert_sealed a: detected 37.1 %, crash 8.7 %
   insert_sealed c: detected 28.7 %, crash 31.9 %
   update_sealed a: detected 37.3 %, crash 8.4 %
   update_sealed c: detected 28.6 %, crash 32.8 %

On the sealed images the glitch handler ends 20 to 41 % of the single
skips and 14 to 29 % of the instruction bit flips; a third of the bit
flips crash; the rest have no effect on the answer or on the state.

### What the fault space leaves out

Measured once, in quick mode, on the tree of commit `c5cf349` with the
`_protected` caller, and not measured again: these numbers are older
than every check named above. Not gated.

**The hash** (`--hash in`), at opt-level s. On the verification of a
page the fault space grows from 2 000 to 33 000 instructions (RV32) and
from 2 200 to 39 000 (Thumb):

| image | hash out: bit flips tried | succeed | hash in: bit flips tried | succeed |
|---|---:|---:|---:|---:|
| RV32 `verify_plain` | 22 544 | 22 | 2 235 920 | 39 |
| RV32 `verify_protected` | 143 168 | 0 | 2 356 544 | 0 |
| Thumb `verify_plain` | 9 824 | 62 | 1 787 792 | 79 |
| Thumb `verify_protected` | 105 824 | 9 | 1 883 792 | 9 |

With the hash in the fault space, sixteen times more faults were tried
on the protected image and the successful ones were the same. No skip
succeeded either (about 100 000 tried per image). On the plain image 17
more bit flips succeeded, inside the hash.

This is one opt-level and one hash: it supports leaving the software
hash out of the gate, and says nothing of a hash engine, whose faults
are not instruction faults. It says nothing of the honest commits
either, which were not attacked then: a fault inside a hash of a commit
gives a root that no proof leads to, which the campaign does not count.

**The setup** (`--setup in`), at opt-levels 3 and s. The fault space
grows by 1 100 to 1 700 instructions, and the single faults (a + c) on
the protected images went from 0 to 17 to **809 to 833** on RV32 and
from 1 to 9 to **468 to 571** on Thumb, about the same for the three
operations (the plain images: 2 300 to 2 700 and 1 450 to 1 590). They
are in the code of the image that reads the request and builds the
tree: `memcpy`, `Entry::from_bytes`, the loads of the fields of the
request, the moves of the tree to its `static`. A fault there gives the
tree another root, size or last entry, or the operation another entry,
before any protected value exists. `MerkleTree::new` takes plain values:
whatever loads the state of a real session (the manifest, which is
signed) has to be protected by its own means, and gets its own scenario.
These numbers say that the question is not small; they do not say
anything about the three operations.

### Is the gate alive?

* **The plain images are broken by single faults** in every
  configuration of both instruction sets: 14 to 197 distinct faults on
  RV32, 64 to 226 on Thumb, and at least two single skips
  everywhere. When no single fault succeeds on the plain twin of a
  scenario, the runner says so in its report.
* **A weakened image is caught.** The feature `weakened` of the firmware
  makes `verify_sealed` take the answer as a plain `bool` and record it
  again under the step of the verification, before it acts
  (`--firmware-features weakened`). At opt-levels 3 and s on RV32 it
  then has 18 successful single faults where the baseline has 0, and on
  Thumb 10 and 16 where the baseline has 2, with a decision on one
  branch that the structure check reports: the gate fails.
  `verify_protected`, unchanged, stays as it was. The same run on RV32
  is an integration test of the runner
  (`gate_fails_on_a_weakened_image`).
* The gate passes on the baselines checked in, in quick mode, for both
  instruction sets: 2 min 26 s on 8 threads of a machine that was
  doing other work. The cost gate takes a second more.

## Structure

Two checks on the generated code of every image, before it is faulted
(`runner/src/structure.rs`). They have no baseline: on an image that
uses the library either one fails the run.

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

  Result, summed over the 14 configurations and the inputs that are
  attacked:

  | | branches inverted | reach the goal | detected | no effect | crash |
  |---|---:|---:|---:|---:|---:|
  | plain images | 6 540 | 242 | 0 | 5 659 | 639 |
  | `_protected` and `_sealed` images | 58 040 | 0 | 26 514 | 28 552 | 2 974 |

  On a plain image the decision is one branch, and inverting it wins:
  6 inversions on `verify_plain`, 6 to 8 on `insert_plain` and 4 to 6
  on `update_plain` in every configuration. On the images that use the
  library none does. Their successful faults of model c are of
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
| `verify_protected` | 8045 ×1.35 | 112 ×2.33 | 992 ×1.05 | 48441 ×1.08 |
| `verify_sealed` | 8083 ×1.36 | 112 ×2.33 | 992 ×1.05 | 48457 ×1.08 |
| `insert_plain` | 6485 | 48 | 1216 | 83727 |
| `insert_protected` | 9665 ×1.49 | 112 ×2.33 | 1344 ×1.11 | 90795 ×1.08 |
| `insert_sealed` | 9703 ×1.50 | 112 ×2.33 | 1344 ×1.11 | 90811 ×1.08 |
| `update_plain` | 6179 | 48 | 1040 | 89072 |
| `update_protected` | 8821 ×1.43 | 112 ×2.33 | 1168 ×1.12 | 96262 ×1.08 |
| `update_sealed` | 8859 ×1.43 | 112 ×2.33 | 1168 ×1.12 | 96278 ×1.08 |

ARMv6-M Thumb:

| image | text+rodata (bytes) | static RAM (bytes) | stack (bytes) | instructions | M0 cycles |
|---|---:|---:|---:|---:|---:|
| `verify_plain` | 6857 | 48 | 1004 | 52267 | 74420 |
| `verify_protected` | 8511 ×1.24 | 112 ×2.33 | 1076 ×1.07 | 56281 ×1.08 | 80616 ×1.08 |
| `verify_sealed` | 8535 ×1.24 | 112 ×2.33 | 1076 ×1.07 | 56290 ×1.08 | 80641 ×1.08 |
| `insert_plain` | 7241 | 48 | 1260 | 97757 | 139679 |
| `insert_protected` | 9679 ×1.34 | 112 ×2.33 | 1412 ×1.12 | 105416 ×1.08 | 151487 ×1.08 |
| `insert_sealed` | 9699 ×1.34 | 112 ×2.33 | 1412 ×1.12 | 105425 ×1.08 | 151512 ×1.08 |
| `update_plain` | 7005 | 48 | 1084 | 104585 | 148957 |
| `update_protected` | 9051 ×1.29 | 112 ×2.33 | 1228 ×1.13 | 112367 ×1.07 | 160942 ×1.08 |
| `update_sealed` | 9075 ×1.30 | 112 ×2.33 | 1228 ×1.13 | 112376 ×1.07 | 160967 ×1.08 |

Over the seven configurations, the tree behind the sealed caller costs,
against the plain one:

* **flash**: +1.5 to +4.8 kB on RV32 (x1.22 to x1.88), +1.2 to +4.2 kB
  on Thumb (x1.23 to x1.77); the low end is the verification at
  opt-level 2 or s+lto, the high end is `insert` at 3+lto, where the
  operation is inlined into its caller;
* **static RAM**: +64 bytes: the tree with its redundant copies and its
  sum (96 bytes against 44), and the registered glitch handler;
* **stack**: +48 to +608 bytes;
* **time**: +2 700 to +8 200 instructions per operation, which is +6 to
  +9 % of a run whose nine tenths are the software hash. With a hash
  engine the same instructions would weigh more in a shorter run.

These are whole images with a software SHA-256 in both twins: the hash
is the largest function and by far the longest, and it is not part of
what is compared.

**What the checks named in the results cost.** The same images before
them (the tree of commit `c5cf349`) and now, per image, averaged over
the seven configurations, for `verify` / `insert` / `update`:

| | flash (bytes) | stack (bytes) | instructions |
|---|---:|---:|---:|
| RV32, before | 7 175 / 9 380 / 8 414 | 1 045 / 1 291 / 1 157 | 44 901 / 84 008 / 89 139 |
| RV32, now | 7 726 / 10 086 / 8 997 | 1 045 / 1 360 / 1 205 | 45 966 / 85 848 / 91 333 |
| Thumb, before | 7 962 / 9 717 / 9 136 | 1 135 / 1 386 / 1 262 | 54 699 / 102 123 / 108 903 |
| Thumb, now | 8 293 / 9 916 / 9 253 | 1 150 / 1 454 / 1 342 | 55 629 / 103 730 / 110 871 |

and 8 bytes of static RAM, the word of the sum. The instructions are
those of the comparisons: a digest is compared with the root twice where
it was compared once (about 1 000 instructions on an operation), and a
commit compares its new root with the root before and after it stores it
and checks the state once more (700 to 1 100 on a commit). That is 1.6
to 2.5 % of a run with the software hash.

**The cost gate.** `--cost-baseline campaign/cost-baseline.txt` (the
Thumb file is looked for next to it) fails the run when a gated image
costs more than its recorded lines: more than 2 % on any metric, and for
the three sizes also more than 16 bytes. A line that got better is
reported, not failed. `--write-cost-baseline` records the current
numbers; `--cost-json FILE` writes them all for other tools.

## Limits

* **Simulated faults.** An instruction skip and a bit flip are models. A
  real glitch may corrupt several instructions, a memory word, a bus
  transfer or the hash engine; none of that is here. Model d flips
  registers, not memory: the state of the tree in RAM is never the
  direct target of a fault.
* **A fault space with two holes.** The hash and the setup are left out
  by default. What that hides was measured once, in quick mode, on part
  of the scenarios and before the checks named in the results, and is
  not gated.
* **One caller.** The images call one operation and act on its answer. In
  the VM the caller does more around it (the MAC of the page, the cache,
  the commit to the host), and what it does with the same entry is where
  a replay is finally accepted or refused. The data that the operations
  are given (`Entry`, `Proof`) is not protected: a fault that changes the
  entry before it is hashed is the caller's to exclude, and model d
  counts it here.
* **One tree, few inputs.** Six pages, proofs of two nodes, seven
  attacker inputs and two honest commits in all. A fault that needs
  another tree shape or a longer proof is not found. Of an honest commit
  only one outcome is looked for: accepted, with the root before. A
  commit that leaves another wrong root, another last entry or another
  size is not, and neither is a fault on an honest verification.
* **A valid state only.** "Trusted state changed" and "the root is the
  one before" need a state that decodes. A fault that leaves an invalid
  encoding is counted as no effect, on the ground that every operation
  reports it first.
* **Sampled models.** d and e are estimates from a fixed seed; quick
  mode samples less. A sampled zero is not a zero.
* **The quick gate sees two configurations of seven** (opt-levels 3 and
  s). The lines of the others are checked by a full run only.
* **One layout per configuration.** See
  [When a line moves without a change to the tree](#when-a-line-moves-without-a-change-to-the-tree):
  a zero is a zero of this image, and the same source in another image
  can have a successful fault.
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
