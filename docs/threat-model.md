# Threat model

What `vanadium-rs` is meant to withstand, how, and what it leaves to
others.

The model is upstream's. ph-vanadium states it in
[`vm/docs/streaming-security.md`](https://github.com/ZKNoxHQ/ph-vanadium/blob/dad78ec29935a641ffa34b2b54aa6bfd4bd82f84/vm/docs/streaming-security.md)
and in
[`vm/tests/hardening/VANADIUM_HARDENING.md`](https://github.com/ZKNoxHQ/ph-vanadium/blob/dad78ec29935a641ffa34b2b54aa6bfd4bd82f84/vm/tests/hardening/VANADIUM_HARDENING.md);
this page says where the port stands against it.

Read the [status](../SECURITY.md#status) first. The crate is a work in
progress and has had no review. Below, "the VM refuses" or "the guest is
stopped" says what the code is written to do and what its tests check
when no fault is injected. What was also measured under simulated faults
is one module, and the page says so where it applies:
[Evidence](#evidence-and-what-is-missing).

## The setting

A device with a few kilobytes of RAM runs a guest, an RV32IMC program, in
an interpreter. The memory of the guest does not fit in the device. A
host on the other side of a transport, a computer or a phone, keeps it in
pages of 256 bytes and serves them on request.

Trusted:

- **the signer** of application manifests, and its key. Whoever signs
  decides what a device runs;
- **the platform**: the implementation of the
  [`Platform`](../src/platform.rs) trait on the device, with its
  cryptographic primitives, its random generator, its storage for the
  device seed, its signature check and its transport driver;
- **the embedder**: the code that owns the VM, starts it, and acts on its
  verdict;
- the compiler and the build.

Not trusted: the host, the guest, and the physical surroundings of the
device.

## Adversaries

**The host.** It holds every page of guest memory and the manifest, and
answers every request of the device. It can drop, reorder, forge, modify
and replay any page or message, answer with anything of any length, or
not answer. It reads what the guest sends and chooses what the guest
receives.

**The guest.** Untrusted code: any instruction, any address, any system
call with any arguments. A signature on its manifest says which
application it is. It does not make the application harmless, and the VM
confines a signed guest like any other.

**An attacker who injects faults.** With the device in hand: voltage,
clock, electromagnetic or laser glitches that skip instructions or flip
bits while the VM runs. The faults that the campaign of this repository
simulates are one skipped instruction, two consecutive ones, one flipped
bit in an instruction, and, on samples, one flipped bit in a register
and two skips at two places.

**A physical attacker, beyond faults.** The same person can also measure
the time, the power and the emissions of the device, probe its buses and
read its memory. Upstream's model names the observation of timing. This
port does nothing of its own against any of these: see
[What is not protected](#what-is-not-protected).

## What the VM defends, and how

### Against the host: pages that are authentic, secret and current

- **A signed manifest is the root.** The entry point, the three sections,
  the hash of the application and the initial root of the anti-replay
  tree come from the manifest, and the manifest is checked against a
  signature by `Platform::manifest_verify` before a key is derived or a
  page is asked for.
- **Authenticity.** Every page comes with
  `HMAC-SHA256(data ‖ address ‖ counter)`. The key is the static key of
  the application, `SHA256(device seed ‖ app hash)`, for a page at
  counter 0, and a key drawn at launch for a page that the device
  committed. The address under the MAC is the one the device asked for.
- **Confidentiality of what the VM writes.** A page that the device
  commits is encrypted with AES-256-CBC under another key drawn at
  launch, with the IV `address ‖ counter ‖ 0^8`.
- **Freshness.** `(address, counter)` of every writeable page is a leaf
  of a Merkle tree of which the device keeps the root, the size and the
  last entry. The host serves a writeable page with the proof of its
  leaf, and a commit moves the root on the proof that the host answers. A
  page of the code is accepted at counter 0 only.
- **Keys for one launch.** The two dynamic keys are drawn from
  `Platform::random` at each start, and the tree starts again from the
  manifest. What was committed during a launch cannot be read or served
  again during another.
- **Order.** The form of a reply, then its MAC, then its counter or its
  proof; only then is the page copied to a cache slot and decrypted. A
  reply that is refused changes nothing in the device. A commit is stored
  in the device only once the host's proof has moved the tree; a commit
  that is not acknowledged stops the pager until it is reset.
- **Parsers that accept what an honest host sends, and nothing more**
  ([decision 1](../ROADMAP.md#decisions-taken)). A reply that is too
  long, too short or of another form is refused.

What a lie of the host is meant to get is a stopped guest, never a guest
that runs on something else. In the tests of `host/tests/vm.rs`, a host
that lies once, at each exchange of a run in turn, gets the result of the
honest run, or a stopped guest and no exit request.

### Against the guest: confinement

- **Memory.** The guest reaches three sections, those of the manifest:
  the code, read-only, and the stack and the data. Every fetch, load,
  store and system-call buffer goes through the pager, which decides for
  each page which section it is in and whether it may be written. An
  address in no section, a store to the code and an access across two
  pages stop the guest.
- **System calls.** `ecall` is the only way from the guest into the code
  of the device, and the dispatch is its only door. A number that is not
  in the table of the embedder stops the guest, and no handler runs for
  it. What a call may read and write in guest memory is decided by the
  pager, as for any other access.
- **The end.** A guest that exited or was stopped is latched as halted
  and executes nothing more.
- **No `unsafe`, no allocation, no panic.** The crate forbids `unsafe`
  code. Nothing that a guest executes or a host answers is meant to reach
  a panic ([rule 6](../ROADMAP.md#rules-of-the-port)); see
  [the integration guide](integration.md#build-options) for what was
  checked in a linked image.

### Against faults: a hardened perimeter

The decisions that keep the two adversaries above out are written with
the countermeasures of
[`glitchshield`](https://crates.io/crates/glitchshield): values whose
corruption is an invalid encoding, decisions computed in two domains and
taken on a word that a few flipped bits make invalid rather than
opposite, and a signature of the verifications passed, from which a
protected action derives what it needs
([rule 7](../ROADMAP.md#rules-of-the-port)).

| Part | What is decided there | Module | Faulted in simulation |
|---|---|---|---|
| Start | the signature (a `GsBool` from the platform), the coherence of the manifest, the presence of the keys; "started" is latched last | `pager`, `vm` | no |
| Memory mapper | which section, may it be written, does the cache slot hold the page that was asked for; check and access in the same block | `pager`, `flat` | no |
| Page verification | the MAC, the counter 0 of a page of code, the proof of a writeable page, the next counter of a commit | `pager`, `merkle` | the tree only |
| System-call dispatch | the number is in the table; the index of the handler comes out of the flow signature | `ecall` | no |
| Halt state | running to halted and never back; causes with distant encodings; a refusal is latched in the branch that refuses | `halt` | no |
| Verdict | "exited", "exited with this code": answers in the hardened domain, recorded in the flow signature of the caller | `halt`, `vm` | no |

What is stored after a verification (a page in a slot, a counter, the
started state) and what is sent after an exit are combined with a word
that comes out of the flow signature of that verification. Reached
another way, they are not the right values.

**Plain by design.** The decode, the arithmetic, the registers and the
program counter of the interpreter are not hardened. A fault there
changes what the guest computes, and the perimeter above confines a guest
whatever it computes. The consequence for whoever relies on the result of
a guest is under [What is not protected](#what-is-not-protected).

### When a fault is detected

Every violated invariant calls the glitch handler of `glitchshield`,
which the embedder provides, twice, and then parks the device in a loop.
What the handler does is the embedder's: see
[the integration guide](integration.md#the-glitch-handler).

The handler receives a reason code and nothing else. The keys of the
session are in the VM, which the embedder owns: the crate gives the
handler no way to wipe them. This is an open question of the roadmap
([decision to take 6](../ROADMAP.md#decisions-to-take)).

## What an embedder may rely on

These are the properties the VM is built to give, within the limits of
the next section and of the [evidence](#evidence-and-what-is-missing).

1. **A verdict that says "exited with code N", under a flow signature.**
   `Vm::start` records an accepted start in the `FlowSig` of the embedder
   under `STEP_START`, and `Vm::run` records an exit under `STEP_EXIT`.
   `Verdict::exited_with(code)` answers with a `GsBool`. A word that the
   embedder sealed under both steps, at compile time, comes out of
   `FlowSig::unseal` as itself only on that path. It then says: an
   application whose manifest verified under the signature given to
   `start` called exit with this code, and every page it used until then
   was authentic and current.
2. **A guest that is stopped tells the host nothing.** The exit request,
   with the code, leaves the device from the exit call only, in a branch
   that the verdict opens. When the guest is stopped, whatever the cause,
   when a start is refused and when a budget is spent, nothing is sent.
   The fatal request is sent by `Vm::report_fatal` and by nothing else.
3. **Nothing that was refused is used.** A page that fails a check is in
   no cache slot, and a refused commit leaves the tree and the counters
   as they were.
4. **A halted guest stays halted**, and `Vm::run` gives the same verdict
   again.
5. **`Vm::reset` and dropping the VM overwrite the keys with zeros**, as
   far as that can be done without `unsafe`: see below.

What the verdict does not say:

- **Which application ran**, beyond "the one of the signature". If the
  signature comes from the host, the host chooses among everything that
  was ever signed. `Vm::start` returns the name, the version and the
  hash of the manifest that it accepted, as plain values: an embedder
  that acts for one application only compares the hash in the hardened
  domain and records the answer in the flow signature of the launch,
  as the documentation of `pager::Start` shows. The verdict itself does
  not say it.
- **That the inputs were honest.** The host chooses what the guest
  receives.
- **That the code N is the one a correct run would give.** The guest
  computes it on the plain interpreter.

## What is not protected

- **Side channels: time, power, emissions.** A MAC and a tree root are
  compared with the functions of `glitchshield`, which it documents as
  constant-time. Nothing else in the crate was written against side
  channels, nothing was measured, and the primitives are the platform's.
  The interpreter takes a time that depends on the instructions and on
  the data of the guest.
- **The access pattern.** The host sees every page request and every
  commit: which page, in which order, when. Addresses are in clear on the
  wire. A guest whose memory accesses depend on a secret tells the host
  about it.
- **The application itself.** The pages of the package, code and
  initialized data, are at counter 0 and in clear on the host. Only what
  the device commits is encrypted.
- **What the guest sends and receives, and its exit code.** They cross
  the transport in clear and without a MAC. A guest that needs a secure
  channel to someone builds it.
- **Storage across launches.** Memory is volatile by design: a launch
  starts from the signed state, and nothing that a guest wrote survives
  it.
- **Denial of service.** A host that does not serve, serves wrongly or
  serves slowly stops or stalls the guest. The exchange is synchronous
  and the core has no clock: a budget counts instructions, not time.
- **The computation of the guest under faults.** The interpreter is
  plain. A fault can make a correct, signed guest take the other branch
  of its own `if`, or exit with another code. The VM protects the device
  from the guest and the memory of the guest from the host. It does not
  protect a decision that the guest takes from a fault in the device.
- **The platform.** A platform that is wrong or malicious breaks
  everything: it sees every key. A fault that lands inside a primitive is
  caught by the checks around the primitive or not at all. The
  assumptions are [below](#what-is-asked-of-the-platform).
- **The signer and provisioning.** Whoever holds the signing key decides
  what runs. Whoever can compute a MAC under the static key of an
  application, which takes the device seed, decides what its pages are:
  the VM checks the MAC of each page and never hashes the pages to
  compare them with the hash in the manifest. The crate has no
  provisioning step. In the tests, `host/` computes these MACs with a
  public seed.
- **The system calls of the embedder.** A handler is code of the device
  that the guest calls with arguments it chose. The crate hardens the
  dispatch, not the handler.
- **Faults beyond those simulated.** Several faults in one run beyond
  two skips, a fault that corrupts more than one instruction, a fault in
  RAM at rest, a fault in the hash engine, and the reaction itself.
- **Secrets in memory.** The keys and the cached pages are in the RAM of
  the device in clear. Wiping is best effort: the stores are not
  volatile, a VM that was moved leaves a copy of its keys behind, the
  platform has its own copies while it computes, and a `static` VM is
  wiped by `Vm::reset` only.
- **Unoptimized builds.** `glitchshield` documents `opt-level = 0` as not
  protected.
- **What the embedder does next.** A plain `if` on the verdict is one
  compare, which one skipped instruction removes.
- **Bugs.** The code is not reviewed.

## What is asked of the platform

The VM is as good as its platform. Each line is an assumption of
everything above; the
[integration guide](integration.md#the-platform-trait) says how each
method is to be written.

- **Primitives that are correct and constant-time in their secret
  inputs**: SHA-256, HMAC-SHA256, AES-256-CBC. Against faults inside
  them, the device's own means: a hardware engine, or a redundant
  computation.
- **A real random generator.** The two dynamic keys of a launch are its
  output. A generator that fails must not return.
- **A device seed in protected storage**, generated on the device and
  different on every device. With the seed, anyone computes the MAC of a
  page at counter 0 for that device.
- **A signature check in the hardened domain**: a real signature against
  a public key that the device holds, with the last comparison made by
  `glitchshield::ct::eq` and the answer a `GsBool`, never a `bool` turned
  into one.
- **A transport that trusts nothing**: a reply longer than the buffer is
  an error.
- **No panic**, anywhere in the platform.

And of the embedder: a glitch handler that is registered before the VM is
used and that makes a detected fault cost the attacker something, an
optimized build, and decisions that are taken on the `GsBool` of the
verdict.

The software platform of `host/` meets none of the lines about keys: its
seed and its signing key are public constants. It is for tests.

## Evidence, and what is missing

What exists:

- **Without faults.** The tests of the crate and of `host/`, and the
  comparisons with upstream's C code that the
  [roadmap](../ROADMAP.md) lists milestone by milestone: the same
  requests as upstream's VM byte for byte, upstream's applications
  against the host of this repository and the reverse, and hosts that
  lie.
- **On arbitrary input.** The fuzz targets of
  [`fuzz/`](../fuzz/README.md) drive the pager against a host that lies,
  the start on any manifest and signature, the parsers and the tree, and
  compare each answer with a model
  ([milestone 9](../ROADMAP.md#9-towards-01)).
- **With simulated faults, for the Merkle tree.** The
  [campaign](../campaign/README.md) runs the compiled `verify_proof`,
  `insert` and `update` for RV32IMC and ARMv6-M Thumb in a simulator and
  faults them instruction by instruction; the hash and the setup of each
  image are left out of the faults. A single fault is one skipped
  instruction or one flipped bit of an instruction. Behind a caller that
  takes what it acts with from the flow signature, no skipped
  instruction succeeds, in any of seven build configurations; 4 flipped
  bits still do for RV32IMC and 18 for Thumb, summed over the seven,
  against 1 473 and 2 207 single faults on the unprotected build. Behind
  a caller that keeps the word of its action in its code, 273 and 25
  succeed, one of them a skipped instruction: how the embedder acts on
  an answer is part of the protection. On a hardened image no single
  inverted branch reaches the goal. These are the counts of one compiler
  and of one layout of the code, and both move them. The README says
  what the residual faults are, kind by kind, and what the campaign
  leaves out.

What is missing, in the words of the roadmap where it has them:

- the same campaign for the rest of the perimeter: the page request and
  commit, the mapper, the dispatcher, the halt state and the verdict, the
  start of an application
  ([milestone 8](../ROADMAP.md#8-fault-injection-evidence));
- the single bit flips that still succeed against the Merkle tree, and
  a report to `glitchshield` of what the campaign found in its
  primitives;
- any fault on hardware, and any side-channel measurement;
- a review by a person;
- a real platform. The only one in the repository is the software
  platform of `host/`.
