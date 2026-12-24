# Fuzz targets

The device has one party to talk to, the host, and the host is the
attacker: it stores the pages of the guest, and answers every request with
the bytes it likes. These targets play that host, and check the parts that
its bytes go through. Two of them run the machine as a whole: a guest,
its system calls, and the host on the other side.

## The targets

| Target | What runs | Property |
|---|---|---|
| `vm` | A guest that the input describes, on `vm::Vm` with `Syscall::UPSTREAM` and an honest host, in one call and again, after a reset, in slices. The same guest on a plain model of the machine, and on `flat::Flat`. | The VM does what the model does: the same verdict (the exit code, or the cause and the detail of the stop), registers, bytes sent, debug text and refusal. The exit request reaches the host, with that code, exactly when the verdict says exited, and nothing reaches it after a stop. A budget that is spent leaves a run that goes on, and a reset then a start give the same run. The flat machine agrees as far as the two are documented to. |
| `vm_host` | The same guest on a host that spoils the reply to some exchanges of the session. | The run ends as the honest one does, or the guest is stopped at the instruction whose access could not be served, with the documented cause, and no exit request leaves the device: never another exit code, never other bytes sent than the start of what the honest run sends. A reset and an honest start then give the honest run. |
| `pager_host` | A session of the pager against an honest `PageServer` whose replies the input tampers with, on a platform that follows its documentation or on one that reports any length. | An access that succeeds gives the bytes that the package provided or that the guest wrote. A reply that the host spoiled is refused with the documented error, and the pager is then in the documented state. |
| `pager_start` | `Pager::start` on any reply to the manifest request and any signature, then a few operations. | A start succeeds exactly when the signature verifies and the fields pass the documented checks, which the target does again on its own. A refusal is the documented one. |
| `pager_layout` | The pager with an honest host, on any manifest. | Whatever the sections are (adjacent, one inside another, cut inside a page, at the ends of the address space), the guest reads what was provided and what it wrote. |
| `packager` | `Package::build` on any specification, then the pager on the package. | The packager refuses what its documentation refuses and builds the package that it describes: manifest, signed bytes, pages, MACs, tree. |
| `wire` | Every parser of `wire` and `proof`, and the builders. | Each parser accepts exactly what its documentation says. What parses is written again to the same bytes, or to bytes that parse to the same value where a side byte has two spellings. `Request::parse` and the builders of the device agree. |
| `merkle` | `MerkleTree` (the device) against `Tree` (the host), with honest and spoiled proofs. | An operation is accepted exactly when the full tree agrees, and the device is then at its root, size and last entry. A refusal changes nothing. The `FlowSig` has the documented steps. |
| `page_server` | `PageServer::handle` on any request. | The server answers or refuses as the table of its documentation says, changes nothing when it refuses, and serves proofs that a device accepts. |
| `cpu` | The interpreter: decode and execute. | Nothing panics, and what holds for every instruction is asserted. |

No target injects a fault, so the glitch handler of `glitchshield` must
never run. Every target but `cpu`, which does not use `glitchshield`,
installs one that aborts: a call is a crash.

## Where things are

* `fuzz_targets/<target>.rs` installs the glitch handler and calls the
  check. Its doc comment says what the target checks.
* `src/` is a library with the checks, one module for each target, and
  what they share: the reader of the input, a model of guest memory, the
  edits of a reply, the dishonest host that makes them (`dishonest.rs`),
  a platform that reports any length (`lengths.rs`), the guest of the two
  targets on the whole machine (`guest.rs`) and the model of that machine
  (`model.rs`). The format of each input is in the documentation of its
  module.
* `examples/replay.rs` runs inputs through a target without the fuzzer, on
  a stable toolchain.
* `examples/seeds.rs` writes the seeds from the fields of each format, and
  runs each through its target first.
* `seeds/<target>/` holds the seeds: small inputs that reach far. An
  honest session, old versions of a page served again, a page of an
  earlier launch, a forged counter, a commit that is not acknowledged; a
  guest that hashes, one that corrupts its hash context, one for each
  limit of a system call and for each cause of a stop.
* `corpus/`, `artifacts/` and `coverage/` are what the fuzzer writes. They
  are not committed.

The crate depends on `libfuzzer-sys`, on the two crates under test, and on
`glitchshield` for the glitch handler and the types of the hardened
answers. It has no `unsafe`.

## Running a target

The targets need a nightly toolchain and `cargo-fuzz`. They were written
and run with `rustc 1.101.0-nightly (75a75c3e0 2026-09-26)` and
`cargo-fuzz 0.13.1`.

```sh
cd fuzz
mkdir -p corpus/pager_host
cargo +nightly fuzz run pager_host corpus/pager_host seeds/pager_host -- -max_len=1602
```

The first directory receives what the fuzzer finds, and the seeds are only
read. `-max_len` is the longest input that the target reads:

| Target | `-max_len` |
|---|---|
| `vm` | 964 |
| `vm_host` | 982 |
| `pager_host` | 1602 |
| `pager_start`, `pager_layout`, `packager` | 512 |
| `wire` | 1500 |
| `merkle` | 1024 |
| `page_server` | 1300 |
| `cpu` | the default |

`cargo +nightly fuzz run -s none <target> ...` builds without
AddressSanitizer. The crates under test have no `unsafe`, what the targets
report is a panic or a property that does not hold, and `pager_host` runs
seven times faster that way.

An input that fails is written to `artifacts/<target>/`. To run it again,
on a stable toolchain and under a debugger if needed:

```sh
cargo run --release --example replay -- pager_host artifacts/pager_host/crash-...
```

`cargo +nightly fuzz tmin <target> <file>` makes it smaller. The seeds are
made again, after a format has changed, with:

```sh
cargo run --release --example seeds -- seeds
```

## Why the inputs have a structure

A reply made of random bytes is refused at its MAC, and a fuzzer that only
has that learns nothing about the checks behind it. The input of
`pager_host` is a list of operations of the guest, ten bytes each, and for
each of them which exchange the host tampers with and how. The host
chooses among the replies that are close to an honest one: the honest
reply with a bit flipped or a length changed, an earlier reply to the same
request, the page of one moment with the proof of another, the data of an
old version at the counter of the current one, the page of another
address. One edit is one that no host can make: a page at another counter
with a right MAC, forged with the keys of the launch, which the target has
because the random source of the test platform is deterministic. It
reaches the checks that come after the MAC.

The other targets follow the same idea: a manifest is the difference from
a valid one, a section is in one of four regions so that sections often
touch, a request to the page server is built from fields so that a commit
is often the next version of a page.

A guest of random bytes stops at its first instruction. The input of `vm`
and `vm_host` is a list of records of six bytes, each of which is one
thing that a guest does: a register takes an address near a bound of a
section, or a value near a limit of a system call (512, 1023, 1349, 4096,
136, 400, each with its neighbours); a load or a store goes through such
a register; a system call is made with such arguments, under one of
upstream's nine numbers or one that no table holds; a hash context is
written at the offset of one of its fields; a branch goes a few
instructions back or forth. One bit of a record puts its address in a
scratch area of the guest, so that the start of a hash, its updates and
its digest meet there. Two kinds of records are words as the input has
them, so that every instruction can still be made. The code is laid
out in one of three applications: sections apart, sections that touch
from address 0, and one without initialized data whose stack starts in
the middle of a page.

## The machine as a whole

`vm` has three machines run the same guest.

* **The model** (`src/model.rs`) is the reference. It is a processor, the
  plain model of guest memory, and the list of what the guest told the
  host: no cache, no key, no host, no hardening. The nine system calls
  are written again there from the documentation of `ecall`, with a
  Keccak-256 of its own, which `examples/seeds.rs` checks against known
  digests; so are the causes and the details of a stop, from the table of
  the documentation of `vm`. A defect of a handler shows as a difference,
  which a comparison of two machines that share the handlers would not
  give.
* **The streaming VM** is compared with the model after each call of
  `run`: once for the whole guest, and after every slice of a second
  launch whose budgets the input chooses. What the device commits in a
  slice must decrypt to a content that the model had in that page during
  the slice.
* **The flat machine** runs the guest for as many instructions as the two
  machines are documented to agree on, and must then be where the model
  is, its sections included. The model works out where that ends, access
  by access: an access of the processor over two pages, an instruction
  outside the code or at an odd address, a buffer over two sections that
  touch, a buffer of no byte at an address of no section, and a receive
  that the host does not answer with exactly what was asked for. Each is
  what the documentation of `flat` and of `vm` says of its memory; the
  decisions 8 and 9 of the roadmap say where each machine leaves
  upstream.

One part is shared by the three: the interpreter. The model executes an
instruction with `Cpu::execute`. These targets say nothing of the
decoding and of the arithmetic; the target `cpu` and the tests of the
interpreter (`tests/cpu_oracle.rs`, `tests/riscv_tests.rs`) do.

The memory of the VM cannot be read from outside. It is seen through what
the guest loads, sends and hashes, and through the pages that leave a
cache.

In `vm_host` the VM runs one instruction at a time beside the model, and
the target works out for each exchange what the pager must make of the
reply, as `pager_host` does. A lie is to one exchange of a class, counted
over the session: the manifest, the pages of the code, the writeable
pages, the commits, the sends, the receives, the exit request. What a
receive gets is the host's to choose, so a lie on a receive is one that
the pager refuses: a transport error, or more bytes than were asked for.

## What counts as written when an operation fails

`pager_host` keeps a model of guest memory, and has to know what a failed
operation wrote. The documentation of `Pager` decides every case:

* a store writes after its page is in the cache: a store that fails wrote
  nothing, and a store whose page was cached does not fail on the host;
* a buffer write, and the copy of a receive, go page after page: the bytes
  before the page that is refused are written;
* a read leaves the bytes of the pages before the refused one in the
  buffer;
* a commit that the host received and whose reply is refused changes
  nothing in guest memory, and stops the pager: memory cannot be read
  until a reset, which forgets it;
* a receive whose reply is refused copies nothing.

The error does not say which page was refused. The target takes it from
the exchange that failed. The rule is in the documentation of
`src/pager_host.rs`.

## What the targets found

`packager` and `pager_layout` found, in less than a second each, that the
pager stopped with `PagerError::Inconsistent`, on an honest host, when a
page of another section lay among the pages that the heap or the stack
creates on its way to the page that is accessed. The device accepted such
a manifest, and `Inconsistent` is documented as not reached without a
fault.

It is fixed where the manifest is judged: a start refuses a manifest of
which two sections share a page, with `PagerError::Manifest`. The two
tests of `host/tests/fuzz_regressions.rs` keep the manifests that the
targets found, and check that refusal. The sessions with an honest host
fail if a page of another section is among those that an access creates.

## Checking that a target can fail

A target that never fails proves nothing. Each was run against the crates
with one deliberate defect at a time, with one worker and no sanitizer,
from an empty corpus and then from the seeds. The time is the one to the
first failure, and "in the seeds" says that a seed fails.

| Target | Defect | From nothing | From the seeds |
|---|---|---|---|
| `pager_host` | a writeable page is accepted without the check of its proof | 1.8 s, 7,258 runs | in the seeds |
| `pager_host` | a writeable page with a proof of no node is accepted | 3.8 s, 14,186 runs | in the seeds |
| `pager_host` | a page of the code is accepted at a counter that is not 0 | 4.1 s, 14,252 runs | in the seeds |
| `pager_host` | the reply to a commit is accepted whatever its proof | 1.7 s, 5,718 runs | in the seeds |
| `pager_host` | the reply to the first commit of a page is accepted whatever its proof | 0.7 s, 2,736 runs | in the seeds |
| `pager_host` | the pager goes on after a commit whose reply it refused | 1.6 s, 5,891 runs | in the seeds |
| `pager_host` | the MAC of a writeable page is not checked | 1.0 s, 4,090 runs | in the seeds |
| `pager_host` | the MAC of a page of the code is not checked | 1.0 s, 3,697 runs | in the seeds |
| `pager_host` | the static key authenticates a page at any counter | 5.0 s, 14,258 runs | in the seeds |
| `pager_host` | a MAC that is right for the counter before is accepted | 59.0 s, 206,019 runs | in the seeds |
| `pager_host` | a MAC that is right for the page next to the one asked is accepted | 7.3 s, 25,480 runs | in the seeds |
| `pager_host` | the same, for a writeable page only | 24.8 s, 82,923 runs | in the seeds |
| `pager_host` | the keys of a launch are those of the launch before | 0.0 s, 2 runs | in the seeds |
| `pager_host` | the caches are not erased by a reset nor by a start | 8.0 s, 24,981 runs | in the seeds |
| `pager_host` | a reply to a receive that is longer than asked is cut, not refused | 1.9 s, 6,760 runs | in the seeds |
| `pager_host` | a reply to a receive that is too long is copied, then refused | 2.5 s, 7,185 runs | in the seeds |
| `pager_host` | a buffer write goes on after the page that is refused | 4.4 s, 11,978 runs | in the seeds |
| `pager_host` | the data of a reply is in the slot before its checks | 2.0 s, 7,062 runs | in the seeds |
| `pager_host` | a page that leaves a cache is not committed | 0.4 s, 2,118 runs | in the seeds |
| `pager_host` | a pager that runs can be started again | 0.7 s, 3,001 runs | in the seeds |
| `pager_host` | a 16-bit instruction in the last two bytes of the code is refused | 2.6 s, 9,740 runs | in the seeds |
| `pager_start` | a pager that runs can be started again | 0.0 s, 403 runs | in the seeds |
| `pager_start` | the signature of the manifest is not checked | 0.0 s, 326 runs | in the seeds |
| `pager_start` | a `bss` above the end of the data is accepted | 0.5 s, 17,914 runs | in the seeds |
| `pager_start` | a stack that does not end at a page is accepted | 0.5 s, 18,453 runs | in the seeds |
| `pager_start` | the manifest has the data before the stack, read and written | 0.1 s, 245 runs | in the seeds |
| `pager_layout` | a page that leaves a cache is not committed | 0.3 s, 5,573 runs | in the seeds |
| `pager_layout` | a 16-bit instruction in the last two bytes of the code is refused | 0.6 s, 9,277 runs | in the seeds |
| `pager_layout` | the top of the data wraps after the last page of the address space | 0.4 s, 7,949 runs | 0.2 s, 1,095 runs |
| `pager_layout` | a section holds the address of its end | 0.0 s, 1,025 runs | in the seeds |
| `pager_layout` | the first page to create is the one after `bss`, rounded up | 0.8 s, 6,848 runs | in the seeds |
| `pager_layout` | a `bss` above the end of the data is accepted | 0.1 s, 1,793 runs | 4.7 s, 34,724 runs |
| `pager_layout` | a stack that does not end at a page is accepted | 0.3 s, 3,824 runs | 0.9 s, 4,234 runs |
| `packager` | a page that leaves a cache is not committed | 0.2 s, 6,787 runs | in the seeds |
| `packager` | a 16-bit instruction in the last two bytes of the code is refused | 10.4 s, 95,501 runs | 0.8 s, 5,846 runs |
| `packager` | a section holds the address of its end | 0.1 s, 1,866 runs | in the seeds |
| `packager` | the manifest has the data before the stack, read and written | 0.1 s, 959 runs | in the seeds |
| `packager` | two checks of the specification are exchanged | 0.0 s, 771 runs | in the seeds |
| `packager` | `bss` is the start of the data | 0.0 s, 1,224 runs | in the seeds |
| `packager` | the last entry of the manifest is the first of the tree | 0.0 s, 762 runs | in the seeds |
| `wire` | the manifest has the data before the stack, read and written | 0.9 s, 41,278 runs | in the seeds |
| `wire` | a send request whose size field is wrong is parsed | 1.6 s, 88,001 runs | in the seeds |
| `wire` | a proof of up to 64 nodes is parsed | 0.0 s, 84 runs | in the seeds |
| `wire` | a reply to a receive of exactly the size asked is refused | the empty input | in the seeds |
| `wire` | a page of the code with bytes after it is parsed | 0.0 s, 4 runs | in the seeds |
| `merkle` | `insert` accepts any proof of the right length | 0.2 s, 4,158 runs | in the seeds |
| `merkle` | `update` does not follow the last entry | 0.3 s, 3,311 runs | in the seeds |
| `merkle` | `insert` refuses one entry too early, at `u32::MAX - 1` | 0.1 s, 2,629 runs | in the seeds |
| `merkle` | `update` does not record `STEP_UPDATE` | 0.1 s, 2,486 runs | in the seeds |
| `merkle` | `verify_proof` accepts the last entry with no node | 0.1 s, 2,942 runs | in the seeds |
| `merkle` | `insert` attaches the new leaf one level too low | 0.2 s, 4,367 runs | in the seeds |
| `page_server` | a commit at any later counter is taken | 0.8 s, 21,991 runs | in the seeds |
| `page_server` | a commit of a page of the code is taken | 0.2 s, 6,609 runs | 0.2 s, 1,393 runs |
| `page_server` | a page is served into a buffer smaller than the largest reply | 1.0 s, 25,702 runs | in the seeds |
| `page_server` | a new page is taken at any counter | 0.2 s, 5,432 runs | in the seeds |
| `page_server` | one byte less can be sent | 6.8 s, 115,094 runs | in the seeds |

The defects were edits of `src/` and `host/src/` that are not kept: the
table says what each was. All 56 pairs of a defect and a target were
found, from nothing in at most 59 seconds and from the seeds in at most
five. 51 of them fail on a seed alone, without the fuzzer, and 44 of the
46 defects do so on the seeds of at least one target.

Three things came out of this:

* `merkle` first missed the insertion that is refused one entry too
  early: no session fills a tree of 2^32 entries. It got the tree that is
  kept by the hashes of its subtrees.
* `packager` first missed the manifest whose sections are read and written
  in another order: it took the signed bytes from `Manifest::to_bytes`, as
  the packager does. It now lays them out itself.
* A reset that leaves the caches as they were is not in the table, and no
  target can find it: a start erases them again, so no call shows the
  difference. The defect of the table leaves them in both.

### The two targets on the whole machine

`vm` and `vm_host` were added later, and checked the same way against
twenty defects of `src/vm.rs`, `src/run.rs` (then `src/vm/run.rs`), `src/ecall.rs`,
`src/ecall/keccak.rs`, `src/ecall/demo.rs`, `src/halt.rs`, `src/pager.rs`
and `src/flat.rs`, each alone and none kept. A run from nothing had 90
seconds and a run from the seeds 40.

| Defect | `vm`, from nothing | `vm`, from the seeds | `vm_host`, from nothing | `vm_host`, from the seeds |
|---|---|---|---|---|
| the exit request is sent for a guest that was stopped | 0.1 s, 2,045 runs | in the seeds | 0.0 s, 2,561 runs | in the seeds |
| a send drops its last byte | 0.7 s, 9,774 runs | in the seeds | 0.7 s, 21,657 runs | in the seeds |
| a receive whose reply is refused answers 0, and the guest goes on | not in 90 s | not in 40 s | 2.0 s, 49,601 runs | in the seeds |
| the cause `Buffer` is not latched | 0.1 s, 2,079 runs | in the seeds | 0.2 s, 7,088 runs | in the seeds |
| a budget lets one instruction more run | 0.0 s, 31 runs | in the seeds | 0.0 s, 2,378 runs | in the seeds |
| the result of a call is written to `a1` | 0.1 s, 2,128 runs | in the seeds | 0.6 s, 15,793 runs | in the seeds |
| a hash context is accepted with 136 bytes waiting | not in 90 s | in the seeds | not in 90 s | in the seeds |
| the bytes after the block of a hash context are not checked | not in 90 s | in the seeds | not in 90 s | in the seeds |
| an update that ends with a block does not absorb it | 14.3 s, 116,755 runs | in the seeds | 52.3 s, 323,760 runs | in the seeds |
| `reverse` takes 4,097 bytes | 6.1 s, 66,378 runs | in the seeds | not in 90 s | in the seeds |
| `reverse` does not write its middle byte back | 3.8 s, 46,663 runs | in the seeds | 28.7 s, 226,769 runs | in the seeds |
| a receive asks the host for 1,348 bytes at most | 0.8 s, 9,490 runs | in the seeds | 0.5 s, 15,596 runs | in the seeds |
| a receive into a buffer that cannot be written answers the size asked for | 0.4 s, 5,718 runs | in the seeds | 0.9 s, 26,850 runs | in the seeds |
| a reset keeps the registers of the guest | 0.0 s, 35 runs | in the seeds | 0.0 s, 2,465 runs | in the seeds |
| the detail of a stop in a call is the address after it | 0.3 s, 3,972 runs | in the seeds | 0.5 s, 16,489 runs | in the seeds |
| the refusal of the pager is not kept | 0.2 s, 2,218 runs | in the seeds | 0.0 s, 2,393 runs | in the seeds |
| `exited_with` is true for any code | 0.0 s, 72 runs | in the seeds | 0.0 s, 2,208 runs | in the seeds |
| a page that leaves the first slot of a cache is not committed | 5.6 s, 67,195 runs | in the seeds | 3.8 s, 71,785 runs | in the seeds |
| the flat machine gives every receive the start of its input | 8.7 s, 82,975 runs | in the seeds | not in 90 s | not in 40 s |
| the flat machine refuses a 16-bit instruction in the last two bytes of a section | 7.0 s, 78,705 runs | in the seeds | not in 90 s | not in 40 s |

Every one of the twenty fails on a seed of at least one target, without
the fuzzer: 19 on the seeds of `vm` and 18 on those of `vm_host`. What a
target does not find is what it does not look at. The host of `vm` is
honest and refuses no reply, and `vm_host` does not run the flat machine.

From nothing, `vm` found 17 of them in at most 15 seconds and `vm_host`
15 in at most 53. A guest that corrupts its hash context so that only one
check refuses it is three records that agree: a start, a store of one
value into one field, and an update or a digest, at one address. The
fuzzer did not write it in 90 seconds, on either target; in another run,
of 150 seconds, both found the context whose last bytes are not checked,
after 46 and 64 seconds. `vm_host` did not find the `reverse` of 4,097
bytes either. The seeds have these guests, and the two jobs of "In CI"
start from the seeds.

Five things came out of this:

* `vm_host` first missed the reset that keeps the registers: it never
  reset a VM that had run. After a stop it now resets the VM, starts it
  on an honest host and runs the honest run to its end.
* `vm_host` first missed the context that is accepted with 136 bytes
  waiting, in 150 seconds, and took 98 seconds for the one whose last
  bytes are not checked: none of its seeds had a guest that writes into
  its context. Every guest of `vm` is now a seed of `vm_host`, with a
  host that tells no lie.
* `vm` found the receive of the flat machine by fuzzing, after 3 seconds
  in one run and 15 in another, and no seed did: the host of the seed
  with the receives gives less than is asked for, and the flat machine is
  not compared from there on. The seed `receives_whole` is the same guest
  on a host that has it all.
* Neither found `reverse` without its middle byte on a seed: the seed
  `reverse_code_byte` reverses one byte of the code.
* The three defects of the hash context were missed from nothing by both
  targets, in a minute. A record can since name the scratch area of the
  guest with one bit, so that three records meet at one address without
  two equal bytes each. The fuzzer then found two of the three in one run
  and one in another: it helps, and does not replace the seeds.

## Runs

These runs are of 24 December 2026, on Linux x86_64, with the device and
host crates of commit `63cb857`, the targets as they are at the commit
that added this file, and binaries built without a sanitizer. A worker is
one libFuzzer process, which starts from the seeds.

| Target | Workers, time | Runs | `cov` | `ft` | Corpus | Failures |
|---|---|---|---|---|---|---|
| `pager_host` | 2 × 30 min | 6,634,211 | 2,079 | 13,832 | 2,385 | none |
| `pager_start` | 1 × 10 min | 8,626,421 | 892 | 3,620 | 703 | none |
| `pager_layout` | 1 × 10 min | 1,162,154 | 1,109 | 6,171 | 952 | none |
| `packager` | 1 × 10 min | 1,527,854 | 1,228 | 6,301 | 975 | none |
| `wire` | 1 × 10 min | 30,990,275 | 430 | 1,023 | 158 | none |
| `merkle` | 1 × 10 min | 906,469 | 807 | 4,825 | 605 | none |
| `page_server` | 1 × 10 min | 1,692,843 | 830 | 4,509 | 1,008 | none |
| `cpu` | 1 × 10 min | 36,173,519 | 208 | 1,464 | 1,096 | none |

`cov` and `ft` are the edges and the features that libFuzzer counts in
the whole binary, and the corpus is the number of inputs that a worker
kept.

`pager_host` started from the corpus of an earlier run of 2 × 30 minutes,
before the last two edits of its host were added: 5,459,145 runs
there, and no failure. The first run of `merkle` stopped after one second
on a mistake of the target, not of the tree: see "A tree too large to
hold" in `src/merkle.rs`. Its figures are those of the run after that was
corrected. `cpu` has no seed.

Every corpus was then run once under AddressSanitizer, which reported
nothing.

`vm` and `vm_host` were added later the same day and run with the crates
of commit `36cfe9e`, as was `pager_host` with the platform that reports
any length: one worker each, from the seeds, with no sanitizer.

| Target | Workers, time | Runs | `cov` | `ft` | Corpus | Failures |
|---|---|---|---|---|---|---|
| `vm` | 1 × 10 min | 1,761,814 | 2,797 | 13,013 | 2,615 | none |
| `vm_host` | 1 × 10 min | 1,630,017 | 2,905 | 14,508 | 2,920 | none |
| `pager_host` | 1 × 10 min | 1,878,431 | 2,119 | 13,598 | 2,365 | none |

The three corpora were then run once under AddressSanitizer, which
reported nothing.

Nothing was found in the device crate by these three runs, nor by the
runs made while the targets were written: the VM did what the model does
in every run, and the flat machine did wherever the two are documented
to agree. `host/tests/fuzz_regressions.rs` has no new test.

## The lengths that a platform reports

`Platform::exchange` returns the length of the reply. The pager checks it
against its buffer in six places, one for each kind of reply, and none of
them was reached: `SoftwarePlatform` makes a transport error of a reply
that is longer than the buffer, and so does `PageServer` under a tamper
hook.

`AnyLength` (`src/lengths.rs`) wraps the software platform and reports
the length that the host of the target claims, whatever the buffer holds;
nothing is written past the buffer. The lengths are the reply's own,
65,536, 2^32 − 1 and the largest `usize`. A session of `pager_host` or of
`vm_host` uses it when bit 7 of its first byte is set, and the over-long
reply must then be refused with `Response`, where the other platform
gives `Transport`.

The refusing branch of each of the six checks is reached by the seed
`lengths` of `pager_host` alone: the manifest, a receive, a notice, a
page, the commit of a page that the tree has, and the commit that creates
a page. The seeds `long_*` of `vm_host` reach the six through the VM. A
notice is a send, which stops the guest, or the exit request, and what
the pager makes of the reply to that one the VM does not read: the guest
has left, with its code.

Measured as in "Coverage", in `src/pager.rs` at commit `36cfe9e`, as the
number of times that the branch that refuses was taken:

| Line | Reply | Seeds of `pager_host` before | Seeds of `pager_host` | Seeds of `vm_host` | Seeds and corpus of `pager_host` after ten minutes |
|---|---|---|---|---|---|
| 473 | the manifest | 0 | 2 | 2 | 184 |
| 785 | a receive | 0 | 1 | 1 | 66 |
| 827 | a notice | 0 | 2 | 2 | 144 |
| 987 | a page | 0 | 3 | 2 | 147 |
| 1114 | a commit | 0 | 1 | 1 | 29 |
| 1174 | the commit that creates a page | 0 | 1 | 1 | 50 |

## Coverage

`cargo +nightly fuzz coverage <target> corpus/<target>` measures a corpus
if the nightly toolchain has the component `llvm-tools-preview`. The one
used here did not: the command ran the corpus and stopped where it needs
`llvm-profdata`. The corpora were measured on the stable toolchain, which
had the tools, in `$(rustc --print sysroot)/lib/rustlib/<host>/bin`, with
the `replay` example:

```sh
RUSTFLAGS="-C instrument-coverage" cargo build --release --example replay --target-dir target/cov
LLVM_PROFILE_FILE=coverage/%p.profraw target/cov/release/examples/replay pager_host corpus/pager_host seeds/pager_host
llvm-profdata merge -sparse coverage/*.profraw -o coverage/all.profdata
llvm-cov report target/cov/release/examples/replay -instr-profile=coverage/all.profdata
```

What the seeds and the corpora of the runs above reach together, `cpu`
left out:

| File | Functions | Regions | Lines |
|---|---|---|---|
| `host/src/package.rs` | 12 of 13 | 130 of 147 | 114 of 127 |
| `host/src/platform.rs` | 16 of 22 | 78 of 100 | 88 of 109 |
| `host/src/server.rs` | 21 of 22 | 183 of 203 | 182 of 194 |
| `host/src/test_keys.rs` | 3 of 3 | 12 of 12 | 9 of 9 |
| `host/src/tree.rs` | 21 of 24 | 158 of 173 | 117 of 129 |
| `src/merkle.rs` | 12 of 12 | 143 of 144 | 120 of 121 |
| `src/pager.rs` | 45 of 47 | 676 of 718 | 566 of 581 |
| `src/pager/cache.rs` | 14 of 14 | 92 of 98 | 85 of 88 |
| `src/pager/keys.rs` | 9 of 9 | 46 of 46 | 47 of 47 |
| `src/pager/sections.rs` | 14 of 14 | 82 of 83 | 76 of 77 |
| `src/proof.rs` | 11 of 12 | 70 of 75 | 52 of 55 |
| `src/wire.rs` | 13 of 14 | 59 of 70 | 51 of 59 |
| `src/wire/manifest.rs` | 7 of 7 | 80 of 80 | 61 of 61 |
| `src/wire/request.rs` | 19 of 19 | 140 of 147 | 121 of 121 |
| `src/wire/response.rs` | 15 of 15 | 104 of 104 | 88 of 88 |

What the seeds and the corpora of `vm` and `vm_host` reach, at commit
`36cfe9e`:

| File | Functions | Regions | Lines |
|---|---|---|---|
| `src/vm.rs` | 29 of 34 | 181 of 197 | 158 of 174 |
| `src/vm/run.rs`, now `src/run.rs` | 1 of 1 | 30 of 30 | 26 of 26 |
| `src/halt.rs` | 13 of 14 | 83 of 87 | 78 of 82 |
| `src/ecall.rs` | 8 of 13 | 73 of 93 | 64 of 83 |
| `src/ecall/debug.rs` | 3 of 3 | 25 of 27 | 17 of 18 |
| `src/ecall/demo.rs` | 2 of 2 | 59 of 61 | 40 of 42 |
| `src/ecall/keccak.rs` | 15 of 15 | 214 of 234 | 163 of 173 |
| `src/flat.rs` | 31 of 32 | 247 of 264 | 199 of 214 |
| `src/cpu.rs` | 38 of 39 | 442 of 448 | 243 of 249 |
| `src/cpu/decode.rs` | 10 of 10 | 136 of 138 | 130 of 132 |
| `src/cpu/fields.rs` | 28 of 28 | 126 of 126 | 99 of 99 |
| `src/pager.rs` | 44 of 46 | 674 of 727 | 556 of 580 |

What is not reached there:

* in `src/vm.rs`: `into_platform`, the two `Debug`, the two accessors of
  the platform that only a handler of another table would call, and the
  stop of a run that has halted already;
* in `src/halt.rs`: `Default`, and the cause that comes to a run that has
  halted already. No path of the VM latches two causes;
* in `src/ecall.rs`: what a table of one's own is made with (`new`,
  `number`, `Clone`, `Debug`), the `debug` that a machine has when it
  keeps no text, and the candidate that is authorized and not in the
  table. These targets run `Syscall::UPSTREAM` and nothing else;
* in the three handlers and in the Keccak permutation: the branches that
  the source marks as not reached, which bound a copy a second time in
  the hardened domain or name a slice that is always there;
* in `src/flat.rs`: `halt`, such branches, and the receive that asks for
  more than the input has left. The VM gives what the host has where the
  flat machine gives nothing, and the comparison ends before it;
* in `src/cpu.rs` and `src/cpu/decode.rs`: `Default`, the division of
  the most negative number by -1 and its remainder, `fence.tso`, and a
  system instruction that is neither `ecall` nor `ebreak`. The
  interpreter is the subject of `cpu`, not of these targets.

In `src/pager.rs`, two functions are never called: the `Default` and the
`Debug` of `Pager`. The regions that are not reached are:

* the branches that end in `Inconsistent`, the wipe of the keys that are
  not present after their derivation, the tree that a running pager does
  not have, and the arms for the code section in what only the writeable
  sections call. They are not reached without a fault, and no target
  injects one;
* `CounterExhausted`: one page would have to be committed 2^32 times in
  one launch;
* the six places where the platform reports a reply longer than the
  buffer it was given, at the time of that table. They are reached since:
  see "The lengths that a platform reports";
* the conversion of a size to `usize`, which cannot fail where a `usize`
  holds 32 bits.

## In CI

Two jobs would do.

With the tests, on the stable toolchain: every seed through its target,
without the fuzzer. It takes less than a second once the crate is built,
and fails on 44 of the 46 defects of the first table above, and on all
twenty of the second.

```sh
for target in vm vm_host pager_host pager_start pager_layout packager wire merkle page_server; do
    cargo run --release --manifest-path fuzz/Cargo.toml --example replay -- \
        $target fuzz/seeds/$target
done
```

On nightly, with `cargo-fuzz`: a minute of each target from the seeds,
ten minutes in all, after a build that took 28 seconds here with eight
jobs. In a first run of `pager_host` from the seeds alone, a minute
reached 2,044 of the 2,060 edges that thirty minutes reached, and the
fuzzer found the defects that the seeds let through in five seconds at
most.

```sh
cargo install cargo-fuzz --locked
cd fuzz
while read target max_len; do
    mkdir -p corpus/$target seeds/$target
    cargo +nightly fuzz run -s none $target corpus/$target seeds/$target -- \
        -max_total_time=60 -max_len=$max_len -rss_limit_mb=2048
done <<EOF
vm 964
vm_host 982
pager_host 1602
pager_start 512
pager_layout 512
packager 512
wire 1500
merkle 1024
page_server 1300
cpu 4096
EOF
```

The job should keep `fuzz/artifacts/` when it fails: the input is there.
