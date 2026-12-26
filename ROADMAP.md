# Roadmap

vanadium-rs is a Rust port of
[ph-vanadium](https://github.com/ZKNoxHQ/ph-vanadium), followed at commit
`dad78ec` (2026-08-09). This file says what is to be ported, in which
order, and what "done" means for each step.

Status: **milestones 0 to 7 are done: the VM runs upstream's applications against upstream's host, upstream's VM runs against the host of this repository, and guests of the Rust SDK and of upstream's C SDK run on both. 8 and 9 are in progress.**

| # | Milestone | State |
|---|---|---|
| 0 | [Scaffold](#0-scaffold) | done |
| 1 | [RV32IMC interpreter](#1-rv32imc-interpreter) | done |
| 2 | [Hardened perimeter on flat memory](#2-hardened-perimeter-on-flat-memory) | done |
| 3 | [Platform trait and wire format](#3-platform-trait-and-wire-format) | done |
| 4 | [Merkle anti-replay tree](#4-merkle-anti-replay-tree) | done |
| 5 | [Streaming VM](#5-streaming-vm) | done |
| 6 | [Reference platform and host simulator](#6-reference-platform-and-host-simulator) | done |
| 7 | [Syscalls and guest SDK](#7-syscalls-and-guest-sdk) | done |
| 8 | [Fault-injection evidence](#8-fault-injection-evidence) | in progress |
| 9 | [Towards 0.1](#9-towards-01) | in progress |

Milestones 1, 3 and 4 do not depend on each other. 2 needs 1; 5 needs 2,
3 and 4; 6 needs 5; 7 needs 6. The campaign of milestone 8 can start on
the flat-memory perimeter as soon as 2 is done, and extends to the
streaming VM after 6.

Versions are cut by release-plz from what lands on `master`, as 0.0.x;
the roadmap does not assign one to each milestone. 0.1.0 is cut when
milestone 9 is done.

## What upstream contains

Line counts include headers and are rounded.

| Upstream | Lines | What it is | Here |
|---|---|---|---|
| `glitchshield/` | 1 100 | the countermeasure library | already ported: the [`glitchshield`](https://crates.io/crates/glitchshield) crate |
| `vm/src/cpu.c`, `rv_cpu.h` | 1 100 | RV32IMC decode and execute | milestone 1 |
| `vm/src/ecall_dispatcher.c`, `ecall_*.c` | 350 | syscall boundary and the syscalls | milestones 2 and 7 |
| `vm/tests/hardening/` | 1 700 | flat-memory harness, plain and protected, and its fault campaign | milestones 2 and 8 |
| `vm/src/platform.h` | 120 | the platform abstraction | milestone 3 |
| `vm/src/merkle.c` | 300 | trusted state of the anti-replay tree | milestone 4 |
| `vm/src/memory.c`, `stream.c`, `keys.c` | 1 500 | page cache, streaming protocol, keys, run loop | milestone 5 |
| `vm/platforms/std/` | 1 400 | portable crypto, test keystore, HSM and host simulator | milestone 6 |
| `vm/tests/streaming/` | 500 | end-to-end and tamper tests | milestone 6 |
| `vm/thirdparty/sha3/` | 650 | Keccak, for the syscall | milestone 7: its context layout only, in `ecall::keccak`; the permutation is written from FIPS 202 |
| `mini-c-sdk/` | 400 | guest-side C SDK | milestone 7 |
| `vm/tests/vm.c`, `vm_int.c` | 1 000 | ELF runners for `riscv-tests` | milestone 1, as tests |
| `vm/platforms/ks3/` | 10 | allocator shim for Keystone 3 | not needed: the port does not allocate |

## Rules of the port

1. **Same machine.** The guest ABI and the host protocol are upstream's,
   byte for byte ([Compatibility surface](#compatibility-surface)). An
   application built with upstream's SDK and a host written for upstream
   must work with this port. Where the port deliberately differs, the
   difference is listed in [Decisions to take](#decisions-to-take) first.
2. **No global state.** Upstream keeps the application, the page caches,
   the Merkle context and the transport buffer in statics. Here they are
   fields of one value that the embedder owns, so that tests run in
   parallel and a host can simulate several devices.
3. **`no_std`, no allocation.** Cache sizes are const generics. The budget
   is upstream's: about 10 KB of RAM. With upstream's defaults the page
   caches take 3 168 bytes (12 pages of 264 bytes) and the transport
   buffer 1 349.
4. **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`. Upstream
   reaches guest memory through pointers into the page cache; here the
   accessors take the page by index and copy out or borrow.
5. **Memory safety is not fault resistance.** A bounds check that the
   compiler inserted is one compare, and a glitch skips it as easily as
   the one a C programmer wrote. Every index that upstream re-validates
   under `GS_IF` is re-validated here too, in the hardened domain.
6. **No panic in the core.** A panic on a device is a reset the attacker
   chose the moment of. Arithmetic on guest or host values is wrapping or
   checked, slices are indexed after a check that returns an error, and
   `tools/no-panic/check.sh` checks, in CI, that no panic path is linked
   in a bare-metal image that uses the whole device side of the crate on
   inputs the compiler cannot see through: for thumbv6m and riscv32imc,
   at every optimization level (0, 1, 2, 3, s, z), with and without
   overflow checks, with and without the `debug` feature. With
   `debug-assertions` this holds at levels 2 and 3 only: `core` then
   compiles in the checks of its own preconditions, and at the other
   levels some stay, in the code of `glitchshield`. The `Debug` and
   `Display` implementations are not in the image: they go through
   `core::fmt`.
7. **Selective hardening, as upstream.** The perimeter is hardened: memory
   mapper, syscall dispatch, page verification, halt state, final verdict.
   Decode, ALU, registers and the program counter stay plain: a fault
   there only changes what the untrusted guest computes.
8. **Explicit little-endian wire format.** Upstream casts packed structs,
   which is correct on little-endian hosts only and is listed as a
   residual risk in its own documentation. Here every message is
   serialized field by field.
9. **A hardening is kept if it is measured.** As in `glitchshield`: a
   check that closes nothing in the campaign of milestone 8, or closes
   little for a high cost, is removed.

## From the C library to the crate

Upstream's VM uses parts of the C GlitchShield that the Rust crate
dropped after measuring them (call stack, armed tokens). The intended
translation, to be confirmed by milestone 8:

| Upstream | Here |
|---|---|
| `gs_bool`, `GS_TRUE`, `GS_FALSE` | `GsBool` |
| `GS_IF (plain condition)` | `gs_if!` takes a `GsBool` only: the compared values are `SecU32` and the comparison is `eq` / `lt` / `le` / `in_range` |
| `gs_u32`, and the pairs `cause`/`cause2`, `exit_code`/`exit_code2` | `SecU32` |
| `GS_ENUM_n` halt causes | `gs_enum!` and `SecState`, with checked transitions (running → halted, never back) |
| `gs_ct_memcmp` | `ct::eq`, or `SecBytes::eq_bytes` when one side is stored |
| root hash and its shadow copy | `SecBytes<32>` |
| last entry and its shadow copy | two `SecU32` (address, counter): it is hashed, so it must be readable |
| `gs_step` | `StepCounter` |
| `GS_FUNC_ENTER` / `GS_FUNC_EXIT`, `gs_call_assert_ran` | a `FlowSig` passed down the operation, each callee recording its step |
| `gs_arm` / `gs_disarm_verify` around `accept_page` and the syscall trampoline | `FlowSig::grant` for each verification, and the guarded action takes a word it needs from `FlowSig::unseal` |
| `gs_flowsig_suspend` / `resume` around a syscall handler | not needed: the signature is a local value, not global state |
| `gs_set_glitch_handler` | `set_glitch_handler`, or the `link-handler` feature of `glitchshield`, enabled by the application |

If a pattern has no good translation, the missing piece is added to
`glitchshield`, not reimplemented here.

## Compatibility surface

What must not change without a decision recorded below.

**Guest ABI.** RV32IMC, no A, F or D. `ecall` takes the number in `t0`,
arguments in `a0`–`a2`, result in `a0`. Numbers: 1 debug, 2 exit, 10–12
keccak256 init / update / final, 20 send, 21 receive, 30 and 31 the two
demonstration calls. `ebreak`, `fence` and an unknown instruction stop
the guest.

**Memory.** Pages of 256 bytes. Three sections, in this order in the
manifest: code (read-only), stack, data (which contains the heap). A load
or a store that crosses a page boundary is refused.

**Host protocol.** Requests start with a little-endian 16-bit command.

| Command | Request | Response |
|---|---|---|
| `0x6101` request page | address (6 bytes in all) | data, counter, MAC (292 bytes); for a writeable page, a count byte and that many 33-byte proof nodes, at most 32 |
| `0x6201` commit page | address, counter, ciphertext, MAC (298 bytes) | count byte and proof nodes |
| `0x6301` send buffer | 32-bit size, then at most 512 bytes | empty |
| `0x6401` receive buffer | 16-bit maximum size | raw bytes |
| `0x6501` exit | 32-bit code | empty |
| `0x6601` fatal | | empty |
| `0x6701` request manifest | | the manifest (160 bytes) |

**Cryptography.** Page MAC: HMAC-SHA256 over `data ‖ address ‖ counter`,
with the static key when the counter is 0 and the dynamic key otherwise.
Static key: `SHA256(device seed ‖ app hash)`. Dynamic keys: random at each
launch. Page encryption: AES-256-CBC, IV `address ‖ counter ‖ 0^8`.
Anti-replay tree: RFC 6962 over the 8-byte entries `address ‖ counter`.

## 0. Scaffold

Done in 0.0.0.

- [x] Crate `vanadium-rs`, Rust 1.95, edition 2024, Apache-2.0, `NOTICE`.
- [x] CI: test and lint on Linux, Windows and macOS; check of the
      published archive; bare-metal builds (`thumbv6m`, `thumbv7em`,
      `riscv32imc`, `wasm32`); MSRV; documentation with warnings denied.
- [x] release-plz: release PR, tag, GitHub release, crates.io.
- [x] This roadmap.

## 1. RV32IMC interpreter

Port of `cpu.c` and `rv_cpu.h`. No hardening, no streaming. Done: `cpu`.

- [x] `Cpu`: program counter and 32 registers, `x0` wired to zero.
- [x] Decoder to an `Op` enum. Upstream reads fields through C bitfield
      unions; here they are shifts and masks, with one function per
      immediate format, written from the encoding tables of the
      specification.
- [x] Execute: RV32I, M (with the specified results for division by zero
      and for `i32::MIN / -1`), and the C subset upstream supports.
- [x] The machine around the CPU as one trait, `Bus`: `load`, `store`
      and `ecall`, each fallible. The caller fetches, and
      `instruction_size` tells it how much.
- [x] A flat `[u8]` bus for tests.

Verified:

- the official `riscv-tests` `rv32ui`, `rv32um` and `rv32uc` suites pass:
  50 images, checked in under `testdata/riscv-tests/` with the pinned
  commit and the build commands, so CI needs no RISC-V toolchain. The two
  `fence` tests are run too, and must stop the guest, as upstream;
- a differential test replays 34 441 cases through this interpreter and
  compares the program counter, the registers, the outcome and the bus
  accesses with those of upstream's `cpu.c`, built unmodified as an
  oracle by `tools/cpu-oracle/`. The same comparison was run once on
  98 million cases: every 16-bit encoding, and 90 million random words;
- no input panics: every 16-bit encoding and 2 million random words in a
  unit test, 18 million runs of the fuzz target in `fuzz/`, and no panic
  symbol in the bare-metal objects.

Upstream's note that its `c.lw`, `c.sw`, `c.lwsp` and `c.swsp` tests do
not pass is about its test VM, which refuses stores to the section where
that suite keeps its data. The instructions are right.

## 2. Hardened perimeter on flat memory

Port of `vm/tests/hardening/` (`mapper_protected.c`, `vanadium_vm.h`) and
of the dispatcher of `ecall_dispatcher.c`: the whole security perimeter,
on sections of host memory instead of streamed pages. This is where the
`glitchshield` dependency comes in, and where the translation table above
meets real code.

Done: `halt`, `ecall`, `flat`.

- [x] Section mapper: the bounds check is the security decision, computed
      in the hardened domain, overflow-safe; check and access in the same
      block; on refusal, no access.
- [x] Syscall dispatch: a plain table scan finds the slot, a hardened
      comparison authorizes it, and the handler is only reachable with
      what the authorization produced. An unknown number is a trap. The
      table is a slice of the embedder's, who can add calls of its own;
      the calls reach the machine through a trait, `ecall::Machine`.
- [x] Halt state: latched, with distant encodings for the causes, and no
      transition back to running. A refusal stops the guest in the
      branch that refuses, not through a return value.
- [x] Run loop: one cheap test of the halt state per instruction, one
      hardened verdict per run. Fuel limit.
- [x] The two demonstration syscalls (30, 31) and send / receive over a
      host buffer, as in the harness.

Verified:

- the 11 scenarios of `test_vanadium.c` give upstream's results, with
  upstream's hand-assembled programs (`test_programs.h`): arithmetic and
  exit 142, reverse, receive, out-of-bounds store and load, write to
  code, unregistered syscall, syscall buffer past the data section,
  illegal instruction, `ebreak`, fuel exhaustion;
- 350 programs, in two layouts of the sections, leave what upstream's
  hardened C harness leaves: result, cause, output, program counter,
  registers and memory. `tools/flat-vectors/` runs upstream's code; 10
  of the programs (14 in a build with the `debug` feature) are the
  differences listed under "Decisions taken", each pinned by a test;
- 60 000 random guests in each run of the tests agree with a plain model
  of the machine, byte for byte, and leave the memory around the
  sections alone; two million random guests were compared once with
  upstream's harness;
- no panic path is linked in a bare-metal build of a machine that runs an
  opaque program: see rule 6 for the builds, which are now those of the
  whole device side.

Not measured yet: what the hardening is worth under faults. That is
milestone 8.

## 3. Platform trait and wire format

Port of `platform.h` and of the structs of `stream.h`. Done: `platform`,
`proof` and `wire`.

- [x] `Platform` trait: SHA-256 and HMAC-SHA256 over a list of segments,
      AES-256-CBC of one page in place, random bytes, device seed,
      manifest signature verification, one synchronous exchange with the
      host.
- [x] The manifest verification returns a `GsBool`, not a `bool`:
      upstream takes a `bool` from the platform and hardens the branch
      after it, which leaves the `bool` itself as a single point.
- [x] Manifest and every message of the protocol, in both directions:
      types, parsing from and serialization to bytes, little-endian, with
      exact length checks. The commit and send requests are built in
      place in a buffer of the caller; a parsed message borrows.

Every message round-trips and is byte-identical to what upstream's C
structs produce on a little-endian host: the vectors are generated from
upstream's headers by `tools/wire-vectors/`.

## 4. Merkle anti-replay tree

Port of `merkle.c`. Done: `merkle`.

- [x] Trusted state: root, size, last entry, integrity-protected.
- [x] `verify_proof`, `insert`, `update`, returning `GsBool`. Each
      records its answer in a `FlowSig` of the caller, who can then only
      go on if the operation ran and accepted.
- [x] Refusal of a proof longer than 32 nodes and of a tree size that
      would overflow.

Verified:

- a host-side reference tree (test code, with allocation) and the trusted
  state agree on the root, the size and the last entry after every one of
  4 097 inserts and 3 681 updates, and every proof the reference produces
  is accepted;
- a proof for a stale counter, a proof with one flipped bit, a proof with
  a node moved from left to right, a proof of the wrong length and a
  proof for another tree are each refused, and leave the state unchanged;
- the answers, roots, sizes and last entries match upstream's for the
  same sequences: `tools/merkle-vectors/` runs upstream's `merkle.c` with
  proofs from upstream's host.

Where the tree does not do what upstream's does, both from the
measurements of milestone 8. An update whose new entry is the old one is
refused, where upstream's accepts it and changes nothing: the pager
never asks for one, and it is what a commit becomes when a fault loses
the increment of its counter. And the state has one word more, the sum
of the size and of the last entry, which every operation checks. The
read-back of the last entry that the port first had, which upstream has
for the root only, closed nothing in those measurements and is gone.

## 5. Streaming VM

Port of `memory.c`, `stream.c` and `keys.c`: the machine itself. Done:
`pager` is the paged memory, and `vm` joins it to the interpreter, the
system calls and the halt state.

- [x] Keys: static key from the device seed and the app hash, dynamic keys
      from the platform's random source; refusal to run without a seed;
      wiped on drop and on reset.
- [x] Application start: fetch the manifest, verify its signature, check
      its version and its sections (alignment, order, `bss` inside data),
      derive keys, set up the caches and the tree, latch "started" last.
- [x] Page cache: three caches (code, stack, data), sorted, binary search,
      eviction. Plain find, hardened authorize: the index that the search
      returns is re-validated before it is used.
- [x] Section classification and the read-only rule, hardened.
- [x] Page request: MAC, then for a read-only page the counter must be 0,
      for a writeable page the Merkle proof; only then decryption; only
      then the cache slot is written. Nothing from the host reaches a
      cache slot before every check has passed.
- [x] Page commit: refusal for a read-only address, hardened counter
      increment with refusal at wrap, encrypt, MAC, exchange, tree update,
      and only then the new counter is stored. A commit that the host
      did not acknowledge stops the pager.
- [x] Heap and stack growth: zero pages are created and committed on
      first touch.
- [x] Guest memory access for the CPU (sizes 1, 2 and 4 only, inside one
      page) and for syscall buffers, page by page.
- [x] Send, receive and exit over the transport. A reply to "receive"
      longer than what the guest asked for is refused. The reply is kept
      in a buffer of its own while its bytes are copied to guest memory,
      because the copy may request and commit pages.
- [x] Instruction fetch, including a 32-bit instruction that straddles two
      pages and a 16-bit instruction in the last two bytes of the code.
- [x] The machine, `vm::Vm`: one value that owns the processor, the
      pager, the halt state and the platform. `cpu::Bus` and
      `ecall::Machine` on the pager, the run loop of the flat machine
      (one piece of code for both), the hardened verdict. Every refusal
      of the pager stops the guest with a cause, in the branch that
      refuses. The host is told of an exit, and only inside the branch
      that the verdict opens; of a stop it is told nothing, as upstream.
      A run can be given a budget of instructions and resumed.

Verified, the pager alone, in unit tests with a small host:

- 9 500 accesses over four cache geometries, each compared with a plain
  model of guest memory; the device's tree and the host's agree at the
  end;
- every refusal (signature, each manifest field, seed, transport, length,
  a flipped bit in data, counter or MAC, a stale page with the proof that
  was right for it, a spoiled proof, another address, a refused commit,
  the counter at its maximum, a store to code, an address outside every
  section) leaves the state and the caches as they were;
- the IV, the ciphertext, the MAC and the static key are upstream's byte
  for byte, and for a recorded session of upstream's device with
  upstream's host (74 operations, 62 exchanges) the pager sends the same
  requests and ends with the same tree, pages, counters and next
  eviction;
- 14 000 arbitrary replies and 7 000 arbitrary manifests: no panic, and
  nothing refused reaches a cache slot.

With 4 slots per cache the pager is 4 896 bytes: 12 slots of 272 bytes,
the 1 349-byte transport buffer, and 283 bytes of keys, sections, tree
and state. The whole VM is 5 072 bytes. A run takes about 2.6 KB of
stack at its deepest, a receive into a page that has to be created,
1 349 bytes of which are the reply (thumbv6m, from the frame sizes of
one compiler version, the platform's own functions left out).

The tests of milestone 6 pass. The VM's own unit tests reach every halt
cause, and run 6 000 seeded guests and lying hosts without a panic.

## 6. Reference platform and host simulator

Port of `vm/platforms/std/` and `vm/tests/streaming/`, in `host/`: a
second crate of the workspace, `vanadium-rs-host`, which is not
published.

- [x] Reference `Platform` for hosted targets: `SoftwarePlatform`.
      Upstream ships its own portable SHA-256, HMAC and AES, documented
      as not constant-time; the port takes them from
      [`purecrypto`](https://crates.io/crates/purecrypto), which is.
- [x] HSM role: `Package::build` makes an application package from code
      and data (page MACs, initial tree, manifest) and signs it.
- [x] Host role: `PageServer` serves the manifest and pages, stores
      commits, maintains the tree, answers proofs, collects what the
      guest sends, feeds what it receives. With a tamper hook that can
      rewrite any response.
- [x] A test keystore, clearly marked as such: `test_keys`.

Verified, the host side, without the Rust VM:

- five packages (among them upstream's 100 KiB allocation application)
  are upstream's byte for byte: manifest, signature, application hash,
  root, and the MAC of every page; the specifications that upstream
  refuses are refused;
- recorded sessions of upstream's VM with upstream's host, replayed into
  `PageServer`, get the same response to every request, and end in the
  same state;
- upstream's C VM runs against `PageServer`: the allocation application
  exits with code 0 after 403 page requests and 1 198 commits, with the
  checksum sent; a flipped bit is refused by the MAC and a stale page
  with an honest proof by the tree, and in both cases no exit reaches
  the host. This test builds upstream's C code: it runs when
  `VANADIUM_UPSTREAM_DIR` names a checkout, and not in CI.

Verified, the VM of milestone 5 against both hosts:

- against `PageServer` (in CI): the allocation application exits with
  code 0 and the checksum sent, after 403 page requests and 1 198
  commits; a flipped bit is refused by the MAC, a stale page with an
  honest proof by the tree, and no exit reaches the host;
- **the same exchanges as upstream's VM**: given the random bytes that
  upstream's VM was given, the Rust VM sends the requests of two
  recorded sessions of upstream's VM byte for byte, in order (132 and
  12 exchanges), keys, ciphertexts and MACs included;
- a host that lies once, at each exchange of a run in turn (a flipped
  bit, a cut reply, an earlier reply to the same or to another request,
  a transport error): the run ends as the honest one does, or the guest
  is stopped and no exit reaches the host; never another result;
- against upstream's C host simulator (with `VANADIUM_UPSTREAM_DIR`):
  the allocation application exits with code 0 after the same 403 and
  1 198, and upstream's own two tampering hosts are refused, by the MAC
  and by the tree. With upstream's VM against `PageServer`, this is the
  test of rule 1;
- the example guests of the SDK, packaged from their ELF files, give on
  the VM what they give on the flat machine of the runner: hello, echo
  at 20 sizes up to 4 096 bytes across pages, the allocation, a panic,
  and three ways of being stopped; and, with the system calls of
  milestone 7, the guest that hashes and the one that prints, with the
  same text printed.

## 7. Syscalls and guest SDK

- [x] `debug`, behind the feature `debug`, with its size check
      hardened. With the feature the text goes to the machine: the flat
      machine keeps it in a buffer, the streaming VM gives it to
      `Platform::debug`, whose default drops it. Without the feature the
      call is served and does nothing.
- [x] `keccak256` init / update / final, in `ecall::keccak`. The hash
      context lives in guest memory between calls, in the layout of
      upstream's `SHA3_CTX` (25 state words, 24 buffer words, `rest`,
      `block_size`), and crosses the boundary at every call. A context
      is accepted if its block size is 136, its `rest` is below 136 and
      the 56 bytes after the block are zero, which is every context
      that these calls write; any other stops the guest, with memory
      untouched. The state and the block are data. Hardened: the
      acceptance of a context and the end of each piece of the message
      in the device's buffer, which bound what is written in the memory
      of the device. Plain: the permutation, the padding, and the loop
      over the pieces of a message, where a skipped piece changes the
      digest of the guest and nothing else.
- [x] A way for the embedder to register its own syscalls without forking
      the dispatcher: the table is a slice that the embedder gives to
      each run, upstream's calls (`Syscall::UPSTREAM`), its own, or both.
      A handler is a plain function on the machine and the processor.
      On the streaming VM it reaches the platform, which is where the
      state of the embedder is (`Paged::platform_mut`); the flat machine
      has no such place.
- [x] Guest SDK in Rust for `riscv32imc-unknown-none-elf`: entry point,
      linker script, syscall wrappers, panic handler. Port of
      `mini-c-sdk`, in `sdk/`: the crate `vanadium-rs-sdk`, with example
      guests in `sdk/guests/` and, in `sdk/runner/`, a loader and a flat
      machine on the interpreter that run them in tests. Not published
      yet.
- [x] Packaging tool: ELF to application package, replacing
      `convertElf.py` and the build half of the HSM simulator:
      `vanadium_rs_host::elf` reads a guest's ELF file and makes its
      package, and the command `vanadium-host` (`info`, `run`) shows a
      package or serves it to a device that is a process of its own:
      upstream's C VM, or `vanadium-device`, which is the VM of this
      crate on the software platform
      (`vanadium-host run guest.elf -- vanadium-device`).
      The pages of the package are the bytes of the file: the linker
      script of the SDK lays a guest out in whole pages, and a file
      that is not laid out so, as a guest of upstream's C SDK, is
      rounded out to pages with zeros (decision 10). A device that does
      not end is given a limited time (`--timeout`, 300 s by default).
      A package is made in memory and served: there is no file format
      for one yet.

Done: a guest written in Rust with the SDK, and one written in C with
upstream's SDK, both hash a message with the syscall on the VM of this
crate and send the digest to the host, and the digest is right.

Verified, for the system calls of this crate:

- Keccak-256: the known answers of the Keccak team for 0, 1, 135, 136,
  137, 1 327 and 3 847 bytes, in one update and in uneven cuts; every
  length from 0 to 420; each also equal to `purecrypto`'s;
- **the same bytes as upstream**: 35 sessions of 149 calls leave the
  context, the digest and guest memory that upstream's
  `ecall_keccak256.c` leaves, after every call, a context that the
  guest copied included (`tools/ecall-vectors/`). On a mapper that
  hands out more than a block at a time, upstream leaves other bytes in
  the unused part of the block; the state, `rest` and the digest are
  the same;
- contexts that these calls do not write: every bound of `block_size`
  and `rest`, every single-bit flip of both, every byte after the
  block, and 6 000 arbitrary contexts: the guest is stopped or served
  as a plain model says, nothing outside the buffers is written, no
  panic;
- the guest of the SDK that hashes and the one that prints give on the
  streaming VM what they give on the flat machine of the runner, text
  included.

Verified, with the system calls of the runner and of upstream's
machines:

- the nine example guests (hello, echo and reverse, Keccak-256, a
  100 KiB allocation, debug, and four ways of stopping) give the same
  output and exit code on the runner and on upstream's test VM, and
  those that fit it on upstream's streaming VM, which packages the ELF
  files as the linker script makes them;
- upstream's C test guest, and a C guest that hashes with upstream's SDK,
  give on the runner what they give on upstream's VM;
- a guest that cannot panic links no panic or formatting code: the hello
  guest is 52 bytes of code.

`sdk/tools/compare-upstream.sh` runs these comparisons, and
`tools/check-upstream.sh` calls it.

Through the whole host side: every example guest, packaged from its ELF
file and served by `PageServer`, gives on upstream's C streaming VM the
output and the exit code that it gives on the flat machine of the
runner (echo only with an empty message: see the receive of
decision 9).

On the VM of this crate, as a process (`vanadium-host run ... --
vanadium-device`): every guest that a host can serve, 15 runs of the
Rust guests, 6 of echo and 7 of the two C guests of upstream's SDK,
gives the output and the exit code of upstream's test VM, the known
Keccak-256 digests, the manifest and the signature that upstream's
simulator makes of the same pages and, where upstream's streaming VM
runs the guest, its output and its count of page requests and commits.
Upstream's C VM, served the same packages, sends and ends the same.
That is 75 comparisons in `sdk/tools/compare-upstream.sh`.

Not done: a C guest that allocates (upstream's `_sbrk` puts its heap at
an address that is in no section of a streaming application), and an
ELF file with a read-only data segment of its own, which the packager
refuses: the two C guests link without one.

## 8. Fault-injection evidence

In the manner of `glitchshield`'s `campaign/` and `asm-check/`: the VM
compiled for a real target, run in a simulator, faulted at every step.

The campaign is in `campaign/`, with its results and its limits in
`campaign/README.md`. So far it faults the Merkle tree; the rest of the
perimeter follows.

- [x] The runner: glitchshield's, reused (ELF loader, RV32IMC and ARMv6-M
      Thumb simulators, fault models, gates), with the scenarios of this
      crate.
- [x] Fault models: instruction skip, instruction bit flip, register bit
      flip, two skips. Upstream's campaign instruments C statements; this
      one faults the compiled code.
- [x] Firmware images of the Merkle tree for `riscv32imc` and `thumbv6m`,
      each in a plain build and in two hardened ones: a caller that
      keeps the word of its action in its code (`_protected`), and one
      that takes it from the flow signature (`_sealed`), which is the
      one that is gated. A replayed entry, a proof that does not prove
      its entry and an honest commit, on `verify_proof`, `insert` and
      `update`. A success is a request accepted, a trusted state changed
      by a refused one, or an honest commit accepted and not made.
- [x] Structural checks on the generated code: no panic path outside the
      software hash, and no single inverted branch that reaches the goal
      on a protected image.
- [x] Baselines for single-fault successes and for cost (flash, RAM,
      stack, executed instructions), with a gate.
- [x] The residual single faults of the Merkle tree. Behind the sealed
      caller no skipped instruction succeeds any more, on either
      instruction set, in any of the seven build configurations, nor in
      three other layouts of the same code. 22 single bit flips still
      do, 4 on RV32 and 18 on Thumb, against 3 680 on the plain images.
      Closed in this crate: a sum of the size and of the last entry in
      the state, the digest compared twice, the answer of a commit tied
      to the root that is stored, the entry hashed before anything else
      is called, an update to the same entry refused. What is left is
      one bit in the code that the compiler makes, most often of an
      address or of a register number: the README lists each by kind,
      with its instruction and its source line. A count is the count of
      one layout and of one compiler, and the README says how far it
      moves with either.
- [ ] A report to `glitchshield` of what the campaign found in its
      primitives: the kinds A1, A2, A3 and S2 of the README, and the
      instances of its generic functions that are compiled with the
      crate that uses them, which no check of its own build covers.
- [ ] The same for the rest of the perimeter: the page request and commit
      of `pager` (a forged or a replayed page accepted), the mapper and
      the dispatcher of `flat` and `ecall` (host memory read or written,
      a call not authorized), the halt state and the verdict (a trap
      turned into a clean exit, an exit code changed), the start of an
      application (a manifest whose signature does not verify).
- [ ] The gates in CI, with the compiler pinned. The counts depend on the
      generated code, which moves whenever the crate changes, and with
      the compiler: the baselines are those of rustc 1.100.0, and rustc
      1.101.0 moves one line of them. A change that touches the tree is
      gated on the counts; for any other change the README says how to
      read a line that moves.

Done when the residual single faults of the protected build are listed
with the source line responsible, the cost against the plain build is
published, and both are gated.

## 9. Towards 0.1

- [x] Fuzzing of everything the host controls: manifest, page responses,
      proofs, receive replies. The host is the adversary of the threat
      model; a response must be accepted or refused, never crash the VM.
      Seven targets in `fuzz/`, beside the one of the interpreter, each
      with a model that says what the answer must be, not only that
      nothing panics: the pager against a host that lies
      (`pager_host`), the start on any manifest and signature
      (`pager_start`), an honest host on any layout that a start accepts
      (`pager_layout`), the packager, the wire format, the tree of the
      device against the full tree, and the page server. 10 to 60
      minutes each, 51 million runs in all, on the seeds of `fuzz/seeds`.
      They found one defect: a manifest of which two sections share a
      page was started, and the pager then stopped on an honest host
      with the error that it keeps for a fault. Such a manifest is now
      refused (decision 9). Each target was also run against 46
      deliberate defects of the crates, one at a time, and found each.
      Two more targets run the machine as a whole against a model of
      the nine calls: `vm` on an honest host, beside the flat machine,
      and `vm_host` on a host that lies, which must end as the honest
      run does or stop with the documented cause, and start again. A
      platform that claims any length for a reply reaches the six
      length checks of the pager, which no target reached before. Ten
      minutes each, about 5 million runs, no defect; of twenty
      deliberate defects of the machine and of its calls, each fails on
      a seed of at least one of the two. They say nothing of the
      decoding and the arithmetic, which the model shares with the
      machine.
      CI replays the seeds on every push, and runs the fuzzer for a
      minute a target once a week (`.github/workflows/fuzz.yml`).
- [x] RAM budget measured on a bare-metal build and compared with rule 3:
      `docs/ram-budget.md`, with `tools/ram-budget/measure.sh` to measure
      it again. The VM with its default caches is 5 072 bytes
      (`1 808 + 272` a slot), 8 more of static RAM for the handler of
      `glitchshield`, and about 2.6 to 2.7 KB of stack at the deepest of
      a run: 7.6 to 7.8 KB together, which leaves a little over 2 KB of
      the budget to the platform. The stack is computed from the frames
      of a linked image for thumbv6m; it is not measured on a device.
- [x] Public API review for semver, before the first minor version:
      what is expected to grow is `#[non_exhaustive]` or behind
      accessors, the tables are slices, `glitchshield` is re-exported,
      a start says which application it accepted (name, version and
      hash of the manifest, returned and not kept), the errors have
      `Display`, no `Debug` prints a key or guest memory, and
      `tests/api.rs` pins what the documentation of the crate promises
      under "Stability": the traits, the auto traits, the sizes, which
      enums are closed. Left as it is, with the reason in that
      documentation: the layouts of the protocol keep public fields,
      and the state of an embedder's system calls is in its platform.
- [x] Documentation: threat model, integration guide for a new platform,
      what the port does not protect against: `docs/threat-model.md` and
      `docs/integration.md`. The examples of the guide are doctests of
      `host/`.
- [x] `SECURITY.md`.
- [ ] One real platform as an example (candidate: Keystone 3, which
      upstream targets).

## Decisions taken

1. **A parser accepts what upstream's honest host sends, and nothing
   more.** Where upstream's own parser accepts more, the port refuses:
   bytes after the 292 of a read-only page, a reply to "receive" longer
   than asked, a non-empty reply to "send" or "exit". The list is in the
   documentation of `wire`. An honest host cannot tell the difference.
2. **The block cipher of the platform works on one page**, not on a
   length: the core encrypts nothing else, and a length that is not a
   multiple of the block size cannot be expressed.
3. **The side byte of a proof node is read as upstream reads it**: `L`
   is left, any other byte is right. It is the same proof either way;
   refusing the other bytes would buy one spelling per proof and nothing
   else.
4. **`c.jr` and `c.jalr` clear bit 0 of their target**, as the `jalr`
   they stand for does. Upstream keeps the bit, and the guest then stops
   on the fetch at an odd address. This is the one place where the
   interpreter does not compute what upstream computes.
5. **Reserved compressed encodings that upstream executes are executed
   the same way**: bit 12 of `c.sub`, `c.xor`, `c.or` and `c.and` is
   ignored, a compressed shift by 32 or more shifts by the low 5 bits,
   `c.addi16sp` with a zero immediate runs. Refusing them is a change of
   the guest ABI, to take or leave as a whole.
6. **A free cache slot has a marker of its own**, `u32::MAX`, which no
   page address can be, where upstream uses address 0: a page at address
   0 is an ordinary page. Free slots sort last instead of first, which
   does not change the traffic.
7. **Eviction is upstream's**: a random slot, from the same generator,
   and every evicted writeable page is committed, changed or not.
   Measured on 4 000 accesses with 4 slots: 42 % of the commits were of
   unchanged pages. A dirty bit would save them, but the traffic would no
   longer be upstream's, and the bit is one more piece of state whose
   loss silently rolls a page back. Kept as it is.
8. **Where the flat machine does not do what upstream's harness does**:
   - a system call writes its result to the whole of `a0`, and changes
     no other register; upstream stores it through a C union, which
     writes one byte for a boolean;
   - `c.ebreak` is a breakpoint, as `ebreak`; upstream's harness reports
     it as an illegal instruction;
   - a 16-bit instruction in the last two bytes of a section is fetched;
   - `reverse` copies the buffer through the machine, in bounded rounds:
     a buffer over two writeable sections that touch is reversed;
   - a `keccak256` context is checked before it is used, and one that
     the calls do not write stops the guest; every byte of a message
     goes through the block of the context, so that on a mapper that
     hands out more than a block at a time the unused bytes of that
     block are not upstream's (the state and the digest are);
   - an update of no byte still checks its context;
   - the text of a `debug` call goes to the machine with all its bytes;
     upstream prints it as a C string, up to its first zero byte.
9. **Where the paged memory does not do what upstream's does**, each
   with the same requests on the wire for a guest and a host that are
   upstream's:
   - the manifest must say version 1; upstream does not read the field;
   - a manifest of which two sections share a page is refused. Upstream
     starts it, and a page of two sections is of the first one that is
     tried: code, data, stack. The fuzz targets found what follows from
     accepting it: the heap and the stack are created page after page
     through whatever is on their way. No tool makes such a manifest
     for an application that runs;
   - the reply to a receive is kept in a buffer of its own until its
     bytes are in guest memory; upstream keeps it in the transport
     buffer, which the requests and commits of the destination pages
     use too;
   - a reply to a receive that is longer than what the guest asked for
     is refused;
   - a 16-bit instruction in the last two bytes of the code is fetched;
     upstream always reads the two bytes that follow;
   - an index that the authorization refuses is an error; a commit that
     the host did not acknowledge stops the pager.
10. **The memory of a packaged guest is what its ELF file says**: the
    zero-filled part of its data segment is its `bss` and its heap, and
    the packager adds none by default. Upstream's test gives its
    allocation application 100 KiB by hand; the same application built
    with the SDK states them as a `static`, and gets upstream's layout.
    The default stack is upstream's (`0x7fff0000` to `0x80000000`).
    **A file that is not laid out in pages is rounded out to pages with
    zeros, and nothing is moved.** Upstream has no tool from an ELF file
    to a streaming application: its test writes its specification by
    hand, and its simulator takes whole pages. What upstream says of an
    ELF file is what its test VM loads on flat memory: a segment is its
    bytes in the file, then zeros up to its size in memory, at the
    address of its header. The packager keeps that and adds only what
    pages of 256 bytes force. A section is every page in which its
    segment has a byte; a byte of these pages is the file's byte where
    the file has one, and zero otherwise. The data pages with a byte of
    the file are in the package and in the tree; the pages after them
    are zeroed memory that the device creates when it is first touched.
    What a guest gets beyond its file is the zeros that complete the
    first and the last page of each segment: readable, and writeable
    where they are data. Refused, each with its own error: code and data
    that share a page (the page would be read-only, and the guest
    stopped at a store to its own data, or writeable, and its code no
    longer what was signed); data over or below the code; code that is
    larger in memory than in the file; an entry point outside the code,
    or odd; a segment with a byte in the last page of the address space.
    For a file that is in whole pages nothing changes, and for the
    others the manifest and its signature are those that upstream's
    simulator makes of the same pages.
11. **Crate layout: a workspace.** The published crate is the device
   side, `no_std`, with `glitchshield` as its only dependency. The
   reference platform, the packager and the page server are in `host/`,
   with `std` and `purecrypto`. The unit tests of the core have their own
   small software platform (`src/testutil.rs`), because a crate cannot
   use, in its unit tests, a crate that depends on it.
12. **The library is `vanadium_rs`.** The package is `vanadium-rs`
   because `vanadium` is taken on crates.io, and the library keeps the
   name that follows from it. The crate is published under that name
   since 0.0.0, and the documentation, the guide and the SDK use it.

## Decisions to take

Open questions, each to be settled in the milestone named.

1. **Manifest signature (milestone 6).** Upstream's simulator signs with
   HMAC-SHA256 and a fixed key, as a stand-in for ECDSA over secp256k1,
   and fixes the signature size at 32 bytes. `purecrypto` has secp256k1
   ECDSA: the reference platform can verify real signatures. Keep the
   HMAC stand-in for interoperability with upstream's simulator, add
   ECDSA, or both behind a choice?
2. *(Settled: decision 6 above.)*
3. *(Settled: decision 7 above.)*
4. **Publishing the host crate.** `host/` is not published. Whoever writes
   a real host needs a packager and a page server: publish it later,
   under which name?
6. **Keys and the glitch handler (milestone 5).** Upstream's documented
   reaction to a detected glitch is to wipe the keys and reset, and its
   keys are in a static. Rule 2 puts them in a value the embedder owns, and the
   handler of `glitchshield` is a global function that receives a reason
   code only. Either the keys stay behind the platform (the core asks for
   a MAC and never holds the key), or the embedder is given a way to
   register what to wipe.
7. **Following upstream.** Upstream is young (eight commits). Pin
   `dad78ec` until milestone 6 passes, then review what changed. The
   commit is in `tools/upstream-commit`; `tools/check-upstream.sh`
   regenerates every checked-in output of upstream's code from a
   checkout at that commit and runs the tests that build it, locally
   and in CI.
