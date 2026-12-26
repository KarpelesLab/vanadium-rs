# Integration guide

How to put the VM of `vanadium-rs` in a device. Read the
[threat model](threat-model.md) first: it says what the VM defends, what
it leaves to the code described here, and that none of it has been
reviewed yet ([status](../SECURITY.md#status)).

The Rust examples of this page are compiled, and those that are whole
programs are run, as said under
[How this page is checked](#how-this-page-is-checked). Each says which
tested code of the repository it comes from.

## What you write

| | What | Where this page describes it |
|---|---|---|
| 1 | A platform: the cryptographic primitives, the random generator, the seed, the signature check and the transport of your device | [The `Platform` trait](#the-platform-trait) |
| 2 | The code that owns the VM, starts an application, runs it and acts on the verdict | [The VM](#the-vm), [A run](#a-run) |
| 3 | The system calls of your device, if upstream's nine are not what you want | [System calls](#system-calls) |
| 4 | The reaction to a detected fault | [The glitch handler](#the-glitch-handler) |

The crate is `no_std`, does not allocate, and depends on
[`glitchshield`](https://crates.io/crates/glitchshield) 0.2 only.
`GsBool`, `FlowSig`, `Sealed` and `gs_if!` are part of the API below:
the crate re-exports `glitchshield` as `vanadium_rs::glitchshield`, which
is always the version it was built with, and your crate can use it from
there or depend on the same version itself, as the examples of this page
do. There is no API stability before 0.1: pin the version you build
with. What is meant to stay stable after that, and what can grow, is
under "Stability" in the documentation of the crate
([`src/lib.rs`](../src/lib.rs)).

The other side is not in the crate: a host that serves the pages, and
whoever signs applications and provisions them for a device. `host/` has
both for tests, with public keys: see [On a desk](#on-a-desk).

## The `Platform` trait

[`vanadium_rs::platform::Platform`](../src/platform.rs) is everything the
core asks of the device. For all of it:

- **Nothing may panic.** A panic on a device is a reset at a moment the
  attacker chose.
- **The primitives are constant-time in their secret inputs.** The core
  does not check the inside of a primitive. A fault that lands there is
  caught by the checks around it or not at all: a real device computes on
  dedicated hardware or twice.
- The methods take `&mut self`: engines and transports have state.

| Method | When the core calls it | What it must guarantee |
|---|---|---|
| `sha256(parts)` | at each start, once, on `seed ‖ app hash`; then for the leaf and every node of each proof | SHA-256 of the parts, concatenated in order. The first use hashes a secret |
| `hmac_sha256(key, parts)` | once for each page served, once for each commit | HMAC-SHA256 under `key`, always 32 bytes and always secret, of the parts concatenated in order |
| `aes256_cbc_encrypt(key, iv, page)` | once for each commit | AES-256-CBC of the 256 bytes in place, 16 blocks, no padding. The core gives an IV that is used for one page at one counter |
| `aes256_cbc_decrypt(key, iv, page)` | for a served page that the device once committed, after its MAC and its proof were accepted | the inverse |
| `random(buf)` | at each start, twice, 32 bytes each | cryptographically secure bytes: they are the two keys of the launch. **If the generator fails, do not return** |
| `device_seed(Seed::AppHmac)` | at each start, once | the 32-byte seed of this device, the same at every call: generated on the device at first boot, kept in protected storage. `Err(SeedUnavailable)` if there is none; the start is then refused. `Seed` is `#[non_exhaustive]`: answer `Err` for a seed you do not know |
| `manifest_verify(manifest, signature)` | at each start, once | `GsBool::TRUE` if and only if `signature` is the signature of these 160 bytes by the signer the device trusts. See below |
| `exchange(request, response)` | for every request to the host | sends `request` (at most 518 bytes), waits, writes the reply at the start of `response` (1 349 bytes) and returns its length. **A reply that does not fit is `Err(TransportError)`, never a truncation.** Framing, retries and timeouts are yours |
| `debug(text)` | never, unless the crate is built with the feature `debug` | see [The `debug` feature](#the-debug-feature). The default drops the text |

The core treats every byte of a reply as hostile until it is
authenticated, and checks the length that `exchange` returns again. It
erases its copy of the seed after the derivation; the copies that your
platform makes of a seed or of a key are yours to erase.

### The signature check

`manifest_verify` is the root of trust: the entry point, the sections and
the initial root of the anti-replay tree are whatever a manifest that it
accepts says. It answers with a `GsBool` so that the answer is never one
bit between the verification and the decision of the core, and that only
holds if the `GsBool` is not made from a `bool`.

Compute the last comparison of the verification with
`glitchshield::ct::eq`, and return what it returns:

```rust
use glitchshield::{GsBool, ct};

/// The last step of a signature check: what the verification computed
/// against what the signature carries. Bytes of another length are
/// different.
fn accept(computed: &[u8; 32], carried: &[u8]) -> GsBool {
    ct::eq(computed, carried)
}
```

This is how the stand-in of the simulator ends
(`test_verify_manifest` in [`host/src/test_keys.rs`](../host/src/test_keys.rs)).
That stand-in is an HMAC under a public key, not a signature. A device
verifies a real signature against a public key that it holds; upstream
names ECDSA over secp256k1. The crate has no such verification and no
example of one: the choice is open in the roadmap
([decision to take 1](../ROADMAP.md#decisions-to-take)).

`signature` is what you gave to `Vm::start`. The host protocol has no
message for it: your device gets it by its own means. `manifest_verify`
sees the bytes of a manifest before anything is decided on them, and can
read them with
[`vanadium_rs::wire::Manifest::parse`](../src/wire/manifest.rs). The
code that needs to know which application was started does not read it
there: `Vm::start` returns the name, the version and the hash of the
manifest that it accepted. See
[Which application](#which-application).

### Implementations to read

- [`host/src/platform.rs`](../host/src/platform.rs): `SoftwarePlatform`,
  complete and tested, on the primitives of `purecrypto`. Its keys are
  public and it needs `std`.
- [`tools/ram-budget/probe/src/lib.rs`](../tools/ram-budget/probe/src/lib.rs): a
  `no_std` platform that computes nothing, built for
  `thumbv6m-none-eabi`. It shows the shape, not the content.

There is no platform for a real device in the repository yet.

## The VM

`Vm<P, CODE, STACK, DATA>` is the whole machine of one guest, as one
value that you own: no global state, and two VMs do not see each other.

**Owning or lending the platform.** `Vm::new(platform)` takes the
platform and gives it back with `into_platform`. A `&mut P` is a platform
too: `Vm::new(&mut platform)` borrows it, and you have it back when the
VM is dropped. Between two calls, `platform()` and `platform_mut()` reach
it.

**Where it lives.** `Vm::new` is `const`: a `static` VM is made where it
stays. A VM made at run time is built on the stack and moved, which costs
more than its size in stack once, and a VM that is moved after its start
leaves a copy of its keys where it was. A `static` VM is never dropped:
its keys are erased when you call `reset`.

A `static` VM costs its size twice. The value that `Vm::new` makes is not
all zeros, so the VM is in `.data` and not in `.bss`: its bytes are in
RAM, 5 072 of them with the default caches, and their initial value is in
the flash of the image as well, where the startup code copies it from.
The [RAM budget](ram-budget.md#a-static-vm-is-in-data) measured it.

**The cache sizes.** `CODE`, `STACK` and `DATA` are the numbers of page
slots of the three caches, 4 each unless the type says otherwise. With
the sizes of the example of `Vm::new`:

```rust
use vanadium_rs::vm::Vm;

/// The platform of the device, which is not written here.
struct Device;

/// A VM with 2 slots for the code, 2 for the stack and 8 for the data,
/// made where it stays.
static mut VM: Vm<Device, 2, 2, 8> = Vm::new(Device);
```

How the one `&mut` to such a `static` is made is your choice: an `unsafe`
line at the entry point, as in the bare-metal image of
[`tools/ram-budget/image/src/main.rs`](../tools/ram-budget/image/src/main.rs), or a
cell of your runtime.

A slot is 272 bytes of RAM, and each cache needs at least one, which is
checked at compile time. What a slot buys is exchanges with the host: a
page that is not in its cache is asked for, and the writeable page that
leaves to make room is committed first. The
[RAM budget](ram-budget.md) has the size of a VM for several choices,
the stack of a run, and what five example guests ask of their host with
each. Measure with your own application before you choose.

## A run

This is the example of the documentation of
[`src/vm.rs`](../src/vm.rs), where it is compiled with the crate:

```rust
use glitchshield::{FlowSig, Sealed, gs_if};
use vanadium_rs::ecall::Syscall;
use vanadium_rs::platform::Platform;
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};

/// What the device releases when the application ends with code 0,
/// sealed under the only path that may use it: a start that was
/// accepted, then an exit.
const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);

/// Starts the application that the host has, runs it to its end, and
/// returns what an exit with code 0 releases.
fn launch<P: Platform>(vm: &mut Vm<P>, signature: &[u8]) -> Option<u32> {
    let mut flow = FlowSig::new();
    vm.start(signature, &mut flow).ok()?;
    let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
    // The keys are not needed any more.
    vm.reset();
    gs_if!((verdict.exited_with(0)) {
        Some(flow.unseal(RELEASED))
    } else {
        None
    })
}
```

Line by line:

- **`FlowSig::new()`**: the signature of this launch. One launch, one
  signature: it records which verifications were passed, in order.
- **`vm.start(signature, &mut flow)`** asks the host for the manifest,
  has the platform check it against `signature`, checks that it describes
  an application this VM runs, derives the keys, and only then latches
  the run as running. If all of it was accepted it records `STEP_START`
  in `flow`, and returns a `Start`: which application that manifest
  names, which this example does not look at. On `Err` the VM is as it
  was and the host was told nothing. The errors are those of
  `PagerError`: `Transport`, `Response`, `Signature`, `Manifest`,
  `NoSeed`, and `AlreadyStarted` for a VM that was not reset since its
  last start.
- **`vm.run(table, None, &mut flow)`** executes the guest until it halts
  and returns the `Verdict`. It records `STEP_EXIT` in `flow` if the
  guest called exit, and a refusal otherwise.
- **`vm.reset()`** overwrites the keys with zeros, erases the cached
  pages and the registers, and makes the VM one that was never started.
  The verdict is a value of its own and stays.
- **`gs_if!((verdict.exited_with(0)) { … } else { … })`** branches on the
  `GsBool` itself: "the guest exited, and with the code 0", compared in
  the hardened domain.
- **`flow.unseal(RELEASED)`** gives `0x5EA1_ED00` if `flow` recorded an
  accepted start and then an exit, and computes it from the signature:
  the word is not in the image in clear. `RELEASED` stands for whatever
  your device does on success: a command, an index, a key slot. Code that
  reaches this line another way gets another word and a call to the
  glitch handler.

What to keep from it:

- **Decide on the `GsBool`, in `gs_if!`.** `verdict.outcome()` is the
  same verdict as a plain value, for logs. A plain `if` on it is one
  compare.
- **Call `unseal` only in the branch that the verdict opens.** On any
  other signature it reports a fault: after a guest that was stopped,
  that is a reset you did to yourself.
- **Read the verdict from the call of `run` that ends the run, once.**
  A later call returns the same verdict and records it in `flow` again,
  which is for a signature that does not hold it yet.
- **The code is the guest's.** The verdict says what the guest passed to
  exit. The [threat model](threat-model.md#what-is-not-protected) says
  what that is worth.

### Which application

The `Start` that `vm.start` returns has the name, the version and the
hash of the application, as the manifest that was accepted gives them:
`name()`, `version()` and `app_hash()`. The first two are the fields of
the manifest, whole: upstream's tools write a C string in each, padded
with zeros. Nothing is returned for a start that is refused, and the VM
keeps none of it: keep what you need. A `Start` is 88 bytes on the stack
of whoever holds it: if that is the function that calls `run`, they are
there for the whole run. The [RAM budget](ram-budget.md#what-a-start-returns)
measured it, and what a start in a function of its own gives back.

They are what the signer wrote. The VM does not hash the pages of an
application to compare: it checks the MAC of each page under a key that
is derived from this hash and from the seed of the device. And they are
plain bytes: showing a name to the user is a plain use. A device that
does something for one application only decides it in the hardened
domain, and makes the decision one of the steps that its action is sealed
under. This is the example of the documentation of `Start`, in
[`src/pager.rs`](../src/pager.rs):

```rust
use glitchshield::consts::ENUM_16;
use glitchshield::{FlowSig, Sealed, ct, gs_if};
use vanadium_rs::ecall::Syscall;
use vanadium_rs::platform::Platform;
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};

/// A step of the embedder: the application is the one that this
/// device releases something for.
const STEP_APPLICATION: u32 = ENUM_16;

/// What is released when that application exits with code 0.
const RELEASED: Sealed =
    FlowSig::seal(&[STEP_START, STEP_APPLICATION, STEP_EXIT], 0x5EA1_ED00);

fn launch<P: Platform>(vm: &mut Vm<P>, signature: &[u8], expected: &[u8; 32]) -> Option<u32> {
    let mut flow = FlowSig::new();
    let start = vm.start(signature, &mut flow).ok()?;

    let known = ct::eq(start.app_hash(), expected);
    flow.grant(STEP_APPLICATION, known);
    gs_if!((known) {} else {
        // Another application, signed as well: not run here.
        vm.reset();
        return None;
    });

    let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
    vm.reset();
    gs_if!((verdict.exited_with(0)) {
        Some(flow.unseal(RELEASED))
    } else {
        None
    })
}
```

The identifier of a step of your own is a constant of
`glitchshield::consts` that is neither `STEP_START` nor `STEP_EXIT`, the
two steps that the VM records in the signature of its caller.

### With a budget

`vm.run(table, Some(n), &mut flow)` also returns when `n` instructions
were executed and the guest has not halted. The verdict then reads
`Outcome::Running`, nothing was recorded in `flow`, and the next call
goes on where this one stopped: the device does something else in
between, and the guest sees nothing of it. Give the same table and the
same `flow` at each call. A budget counts instructions, not time: one
instruction can be a load that asks the host for a page, or a system
call that waits for it.

The program under [On a desk](#on-a-desk) runs a guest in slices.

### When the guest is stopped

`run` does not return an error: a guest that was stopped is a verdict
that is not an exit. For logs, `verdict.outcome()` gives
`Outcome::Trap(cause, detail)`, and `vm.refusal()` tells a guest that
reached outside its memory (`OutOfSection`, `ReadOnly`, …) from a host
that did not serve it (`Mac`, `Proof`, `Transport`, …). Both are plain
values.

The host is told nothing of a stop, of a refused start or of a spent
budget. If you want it to know that the device waits for nothing more,
`vm.report_fatal()` sends the fatal request. It can be called on a VM
that is not started and does not change the VM.

After a run, `reset` before another `start`: the application as the host
has it then, from its entry point, with new keys.

## System calls

`run` takes the table of system calls as a slice of `Syscall`: a number
and the function that serves it. `Syscall::UPSTREAM` has upstream's nine:

| Number | Call | |
|---|---|---|
| 1 | `debug` | does nothing without the feature `debug` |
| 2 | `exit` | ends the run; the exit request goes to the host |
| 10, 11, 12 | `keccak256_init`, `_update`, `_final` | the hash state is in guest memory |
| 20 | `send` | at most 512 bytes to the host, in clear |
| 21 | `recv` | at most 1 349 bytes from the host, which chooses them |
| 30, 31 | `host_add`, `reverse` | upstream's two demonstration calls |

A number that is not in the table stops the guest and runs nothing. A
device that does not want a call leaves it out of its table.

A table of your own has the calls you keep and yours. A handler is a
function on `Paged<P, CODE, STACK, DATA>`, the machine of the VM without
its processor: it reads its arguments in the registers `a0` to `a2`,
reaches guest memory through the `ecall::Machine` trait, and reaches your
platform with `platform_mut()`. This is the example of the documentation
of `Paged`, in [`src/vm.rs`](../src/vm.rs):

```rust
use vanadium_rs::cpu::{Cpu, Trap, reg};
use vanadium_rs::ecall::{self, Syscall, number};
use vanadium_rs::platform::Platform;
use vanadium_rs::vm::Paged;

/// A call of the embedder: 8 random bytes of the device, at `a0`.
fn random<P: Platform>(machine: &mut Paged<P>, cpu: &mut Cpu) -> Result<(), Trap> {
    use vanadium_rs::ecall::Machine;

    let mut bytes = [0; 8];
    machine.platform_mut().random(&mut bytes);
    machine.write_guest(cpu.regs[reg::A0], &bytes)
}

/// The table of a VM that ends, sends, and draws.
fn table<P: Platform>() -> [Syscall<Paged<P>>; 3] {
    [
        Syscall::new(number::EXIT, ecall::exit),
        Syscall::new(number::SEND, ecall::send),
        Syscall::new(100, random),
    ]
}
```

**Where the state of your calls lives.** A handler is a plain function,
not a closure, and a table is a constant: what a call needs besides the
registers and guest memory is in the machine it is called on. On the VM
that is your platform, which the handler reaches with `platform_mut()`:
a counter, a key slot, a display are fields of the type that implements
`Platform`. The crate has no other place for it, and this is the API
that is meant to stay. The flat machine of `vanadium_rs::flat` has none
at all: it is the port of upstream's test harness, on memory that the
caller lends, and not a machine for a device. A device that wants the
interpreter on memory of its own writes its machine: `cpu::Bus` and
`ecall::Machine` on its type, and `ecall::dispatch` on its table.

Rules for a handler:

- **Every argument is the guest's.** An address is checked by
  `read_guest` and `write_guest`, which stop the guest on a refusal. A
  size, an index or a count that your code uses on its own memory is
  yours to bound, in the hardened domain if a wrong bound reaches memory
  of the device: `reverse` and the hash calls in
  [`src/ecall/`](../src/ecall/) are the models.
- **It does not panic.**
- **`Ok` resumes the guest after the `ecall`, `Err` stops it.** The
  result goes in the whole of `a0`.
- **A number once.** If a number is twice in a table, the first entry
  serves it.
- **A handler is part of the perimeter.** The crate hardens the way to
  the handler, not the handler: what it gives a guest, any guest can
  take.

## The `debug` feature

Without the cargo feature `debug` of `vanadium-rs`, which is the default,
the debug call of a guest is served and does nothing. With it, the bytes
of each call, at most 1 023, go to `Platform::debug`, whose default drops
them.

The text is the guest's: no string of any encoding, and nothing to trust
or to parse. A device in the field is built without the feature. `host/`
enables it, which is how a guest prints on a desk.

## The glitch handler

Every check of the hardened perimeter that fails calls the glitch handler
of `glitchshield`, with a reason code. **Without a handler, a detected
fault parks the device in a loop and nothing else happens**: no counter,
no wipe, and the attacker tries again after a reset.

Register it once, at boot, before a VM is used:

```rust
use glitchshield::{Reason, set_glitch_handler};

/// The reaction of the device to a detected fault.
fn on_glitch(reason: Reason) {
    // 1. Count the attempt where a reset does not erase it.
    // 2. Erase what the device can erase: the seed, and its other secrets.
    // 3. Reset.
    let _ = reason;
}

fn boot() {
    set_glitch_handler(on_glitch);
}
```

`host/src/bin/vanadium-device.rs` registers one this way; its reaction is
to end the process with status 3.

- **It is called twice** for one detection, so that one skipped call does
  not skip the reaction. It must do the same thing twice without harm, or
  not return. If it returns, the device is parked in a loop.
- **What it should do on a device** is what makes an attempt cost
  something: count it in storage that survives a reset, erase secrets,
  reset, and after enough attempts refuse to start. Which of these, and
  how many attempts, is a decision for your device and its hardware.
- **It cannot erase the keys of the VM.** It receives a reason code, and
  the keys are in the VM that you own. The crate offers no way from one
  to the other: this is open in the roadmap
  ([decision to take 6](../ROADMAP.md#decisions-to-take)). A reset that
  clears the RAM erases them; a handler that parks the device does not.
- **The pointer is in RAM**, with its complement, and is checked before
  each call: if it is corrupted, the handler is not called and the device
  is parked. With the cargo feature `link-handler` of `glitchshield`
  there is no pointer: your binary defines the function
  `glitchshield_glitch_handler` and `set_glitch_handler` does not exist.
  Enable that feature from the final binary only. See the documentation
  of `glitchshield`.
- **`Reason` is `#[non_exhaustive]`**: a `match` on it needs a wildcard
  arm.

## Build options

- **Optimize.** `glitchshield` documents `opt-level = 0` as not
  protected. The campaign of this repository measures levels 1, 2, 3,
  `"s"` and `"z"`, and LTO with 3 and `"s"`, for the Merkle tree; its
  residual faults differ from one level to the next
  ([`campaign/README.md`](../campaign/README.md)).
- **`panic = "abort"`**, and a panic handler that resets: the core is
  written not to panic, your code may.
- **Check that no panic path is linked.** In the bare-metal image of
  [`tools/ram-budget/`](ram-budget.md#the-stack), built for
  `thumbv6m-none-eabi` with rustc 1.100.0 at commit `d935724`, no symbol
  of `core::panicking` is linked at opt-levels 2, 3 and `"s"`. At `"z"`
  one is: the compiler keeps, out of line, the length check of a copy
  whose two lengths the pager has just compared. Nothing reaches it
  without a fault. `tools/ram-budget/measure.sh stack` prints the count
  for each build.
- **The stack.** A run takes 2.6 to 2.7 KB of stack besides that of your
  platform's functions, by a computation that was not confirmed on a
  device: see the [RAM budget](ram-budget.md#the-stack).

## The keys of `host/` are for tests

[`host/src/test_keys.rs`](../host/src/test_keys.rs) has the device seed
and the signing key of the simulator as public constants, the same as
upstream's simulator. Anyone can sign a manifest that `SoftwarePlatform`
accepts and compute the MAC of any page for it. `SoftwarePlatform`,
`vanadium-device` and every package that `host/` builds are for tests and
simulation. Nothing of `host/` goes in a device.

Two things that a real deployment needs are therefore not in the
repository: a signature scheme with a private key that stays with the
signer, and the step that computes, with the seed of one device, the MACs
of the pages of an application for that device.

## On a desk

Without a device, the VM runs as a process, `vanadium-device`, on the
software platform, and `vanadium-host` packages a guest and serves it.

Build an example guest with the SDK. It needs the Rust target
`riscv32imc-unknown-none-elf`:

```sh
cd sdk/guests
cargo build --release
```

Build the two commands, from the root of the repository, and run the
guest:

```sh
cargo build --release -p vanadium-rs-host --bins
target/release/vanadium-host run \
    sdk/guests/target/riscv32imc-unknown-none-elf/release/hello \
    -- target/release/vanadium-device
```

```text
Send 21
48656c6c6f2066726f6d2074686520677565737421
Exit 0
vanadium-host: verdict 0, 1 page requests, 0 page commits
```

The second line is what the guest sent, in hexadecimal: 21 bytes of text.
`vanadium-host info <elf>` shows the package without running it, and
`--message <file>` gives the guest something to receive. The guests of
`sdk/guests/src/bin/` are the examples to start a guest from, and
[`sdk/src/lib.rs`](../sdk/src/lib.rs) documents the SDK.

### In one process

The same three roles in one program: the packager, the host and the
device. It is put together from the example of
[`host/src/lib.rs`](../host/src/lib.rs) and from the helpers of
[`host/tests/vm.rs`](../host/tests/vm.rs). The guest is three
instructions that exit with code 7; the VM borrows its platform and runs
in slices of one instruction.

```rust
use glitchshield::{FlowSig, Sealed, gs_if};
use vanadium_rs::ecall::Syscall;
use vanadium_rs::halt::Outcome;
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::platform::SoftwarePlatform;
use vanadium_rs_host::server::PageServer;

/// What this device releases when its application exits with code 7.
const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);

fn main() {
    // First, once: what a detected fault does. Nothing faults this
    // process, so a detection here is a bug to see.
    glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));

    // The guest: `li t0, 2` (the exit call), `li a0, 7`, `ecall`, in one
    // page of code.
    let mut code = [0; 256];
    let program: [u32; 3] = [0x0020_0293, 0x0070_0513, 0x0000_0073];
    for (bytes, instruction) in code.chunks_exact_mut(4).zip(program) {
        bytes.copy_from_slice(&instruction.to_le_bytes());
    }

    // The packager signs it with the public test key, and the host
    // serves it.
    let spec = AppSpec {
        name: Some("example"),
        version: Some("1.0"),
        entry_point: 0x0001_0000,
        code_start: 0x0001_0000,
        code: &code,
        data_start: 0x0002_0000,
        data: &[],
        stack_start: 0x7fff_0000,
        stack_end: 0x8000_0000,
        heap_size: 0,
    };
    let package = Package::build(&spec).expect("the specification is one of an application");
    let signature = *package.signature();
    let mut device = SoftwarePlatform::with_test_keys(PageServer::new(package));

    // The device: a VM that borrows its platform.
    let released = {
        let mut vm: Vm<_> = Vm::new(&mut device);
        let mut flow = FlowSig::new();
        vm.start(&signature, &mut flow).expect("the manifest is signed");

        let verdict = loop {
            let verdict = vm.run(Syscall::UPSTREAM, Some(1), &mut flow);
            if verdict.outcome() != Outcome::Running {
                break verdict;
            }
            // The budget is spent: the device does something else here.
        };
        vm.reset();

        gs_if!((verdict.exited_with(7)) {
            Some(flow.unseal(RELEASED))
        } else {
            None
        })
    };
    assert_eq!(released, Some(0x5EA1_ED00));

    // The platform is back: what the host saw.
    let host = device.transport();
    assert_eq!(host.exit_code(), Some(7));
    assert_eq!(host.page_requests(), 1);
}
```

The loop decides on `outcome()`, a plain value, whether to call `run`
again. That is not the decision that matters: a loop that stops early has
a verdict that is not an exit, and a loop that calls `run` once too many
has recorded the exit twice, which `unseal` reports to the glitch
handler.

## How this page is checked

Every block marked as Rust on this page is a documentation test of
`host/`, which depends on `vanadium-rs` and `glitchshield` and has this
file as the documentation of a module that is only there for these
tests ([`host/src/lib.rs`](../host/src/lib.rs)):

```text
#[cfg(doctest)]
#[doc = include_str!("../../docs/integration.md")]
mod integration_guide {}
```

`cargo test -p vanadium-rs-host --doc` compiles each block and runs it;
the program of [In one process](#in-one-process) is run with its
assertions. The tests of the workspace include it: a change of the API
that leaves an example behind fails them.
