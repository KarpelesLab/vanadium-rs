# Security policy

## Reporting a vulnerability

Please report security issues **privately**, not in public issues or
pull requests.

- GitHub **private vulnerability reporting**: on the repository
  [`KarpelesLab/vanadium-rs`](https://github.com/KarpelesLab/vanadium-rs),
  open the **Security** tab, then **Report a vulnerability**. This opens
  a private advisory that only the maintainers see.

Please give what is needed to reproduce: the version or the commit, the
target and the build options (optimization level, features), and a
minimal case. For this crate a case is a guest, the replies of a host, or
a fault and the instruction it lands on. The maintainers aim to
acknowledge a report promptly and to coordinate disclosure with its
author.

Two things are known and need no private report:

- the keys of `host/` are public test keys
  ([`host/src/test_keys.rs`](host/src/test_keys.rs)): they protect
  nothing, by design;
- single simulated faults still succeed against the hardened code of the
  Merkle tree: [`campaign/README.md`](campaign/README.md) counts them and
  says what they are, kind by kind. A fault of another kind, or against
  another part of the VM, is worth a report.

## Supported versions

`vanadium-rs` is before 0.1: its versions are 0.0.x, cut from `master`,
and its API is not stable. Security fixes are made on `master` and
released as the next version. Earlier versions get none: use the latest.

## Status

**Work in progress, and not reviewed: do not protect anything with it
yet.**

- **Not finished.** Of the ten milestones of the
  [roadmap](ROADMAP.md), 0 to 7 are done and 8 and 9 are in progress.
  The roadmap says what was verified at each.
- **No independent review, no audit.** The code has had no independent
  human review and no audit. What checks it is its tests, and the
  comparisons with upstream's code that the roadmap describes.
- **Fault resistance: simulated, and for one module.** The campaign of
  [`campaign/`](campaign/README.md) runs the compiled code of the Merkle
  anti-replay tree (`verify_proof`, `insert`, `update`) in an
  instruction-level simulator, for RV32IMC and for ARMv6-M Thumb, and
  faults it instruction by instruction; the hash and the setup of each
  image are left out of the faults. A single fault is one skipped
  instruction or one flipped bit of an instruction. Behind a caller that
  takes what it acts with from the flow signature, as the documentation
  asks, no skipped instruction succeeds in any of seven build
  configurations, and the hardened code does not stop every flipped bit:
  4 still succeed for RV32IMC and 18 for Thumb, summed over the seven
  (1 473 and 2 207 single faults on the unprotected images). Behind a
  caller that keeps the word of its action in its code, 273 and 25
  single faults succeed, one of them a skipped instruction. These are
  the counts of one compiler and of one layout of the code, and they
  move with both. The README of the campaign says what the faults are,
  and what its own limits are.
- **The rest of the perimeter is not measured.** The page request and
  commit, the memory mapper, the system-call dispatch, the halt state,
  the verdict and the start of an application are hardened in the source
  and have not been faulted, in a simulator or otherwise.
- **Never on hardware.** No fault was injected in a device, and no
  side-channel measurement was made.
- **Fuzzed, for what the host sends.** Nine targets in
  [`fuzz/`](fuzz/README.md) check the answers of the pager, of the
  start, of the wire format, of the tree and of the machine as a whole,
  with its system calls, against a model, on arbitrary input. The
  roadmap says how long they ran and what they found. The interpreter
  is shared by the machine and its model there: what checks it is the
  comparison with upstream's.

What the VM is meant to withstand, what it leaves to the platform and to
the embedder, and what it does not protect against:
[`docs/threat-model.md`](docs/threat-model.md). How to put it in a
device, and what a platform must guarantee:
[`docs/integration.md`](docs/integration.md). What it takes of the RAM of
a device: [`docs/ram-budget.md`](docs/ram-budget.md).
