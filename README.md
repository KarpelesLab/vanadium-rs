# vanadium-rs

[![CI](https://github.com/KarpelesLab/vanadium-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/vanadium-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/vanadium-rs.svg)](https://crates.io/crates/vanadium-rs)
[![docs.rs](https://img.shields.io/docsrs/vanadium-rs)](https://docs.rs/vanadium-rs)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

A tiny RISC-V virtual machine for secure elements and microcontrollers,
hardened against fault-injection (glitch) attacks.

This crate is a Rust port of
[ph-vanadium](https://github.com/ZKNoxHQ/ph-vanadium) by
[ZKNox](https://github.com/ZKNoxHQ), the portable and hardened version of
Ledger's [Vanadium](https://github.com/LedgerHQ/vanadium-legacy) RISC-V
interpreter. See [Acknowledgements](#acknowledgements).

## Status

**Work in progress, and not reviewed: do not protect anything with it
yet.** The machine is there. It runs upstream's applications against
upstream's host with, byte for byte, the requests that upstream's VM
sends, and upstream's VM runs against the host of this repository.
Guests written with the Rust SDK of this repository and with upstream's
C SDK run on it. What
is not there yet: the measure of what the hardening is worth under
injected faults for anything but the Merkle tree.

| Module | What it is | Checked against upstream |
|---|---|---|
| `cpu` | The RV32IMC interpreter: decode and execute, memory and system calls behind a trait | The official `riscv-tests` suites; the registers and bus accesses of upstream's interpreter on 34 441 instructions |
| `wire` | The signed manifest and every message of the host protocol, both directions | The bytes of upstream's structures |
| `merkle`, `proof` | The device's side of the anti-replay tree: root, size and last entry, updated on proofs | The answers and roots of upstream's tree for the same operations |
| `halt`, `ecall`, `flat` | The hardened perimeter on flat memory: section mapper, system-call dispatch, latched halt state and verdict | The state that upstream's hardened harness leaves after 350 programs; for Keccak-256, the context and digest of upstream's calls after each of 149 calls |
| `pager` | Guest memory in authenticated, encrypted pages that the host keeps: keys, page cache, request and commit | The requests and the final state of a recorded session of upstream's device |
| `vm` | The machine: processor, paged memory, system calls and halt state as one value, started from a signed manifest and run to a hardened verdict | The exchanges of recorded sessions of upstream's VM, byte for byte; upstream's host simulator |
| `platform` | The trait an integrator implements: SHA-256, HMAC, AES, random, device seed, signature check, transport | |

Around the crate, in the repository and not published: `host/` (the
host side for tests and simulation: software platform, packager, page
server; upstream's own VM runs against it), `sdk/` (the guest SDK in
Rust, with example guests) and `campaign/` (the fault-injection
campaign).

There is no API stability before 0.1; what is meant to hold from then on
is under "Stability" in the documentation of the crate. The plan, milestone by milestone,
with what was verified at each, is in
[ROADMAP.md](https://github.com/KarpelesLab/vanadium-rs/blob/master/ROADMAP.md).

In the repository:

- [the threat model](https://github.com/KarpelesLab/vanadium-rs/blob/master/docs/threat-model.md):
  what the VM is meant to withstand, what it asks of the platform, and
  what it does not protect against;
- [the integration guide](https://github.com/KarpelesLab/vanadium-rs/blob/master/docs/integration.md):
  how to put the VM in a device;
- [the RAM budget](https://github.com/KarpelesLab/vanadium-rs/blob/master/docs/ram-budget.md),
  measured: 5 072 bytes for the VM with its default caches;
- [the security policy](https://github.com/KarpelesLab/vanadium-rs/blob/master/SECURITY.md):
  how to report a vulnerability, and the status of the code.

## Design

The same machine as upstream, with the same guest ABI and the same host
protocol, so that applications and hosts written for ph-vanadium work
with this port:

* **An RV32IMC interpreter small enough for a secure element.** Upstream
  was designed for a smartcard chip with about 10 KB of RAM left for
  applications.
* **Guest memory kept on the untrusted host.** Memory is cut in 256-byte
  pages that the device fetches on demand and writes back when it evicts
  them. Every page is authenticated (HMAC-SHA256), pages written by the
  VM are encrypted (AES-256-CBC), and a Merkle tree of page counters, of
  which the device keeps only the root, rejects the replay of an old page.
* **A security perimeter hardened against glitches.** The memory mapper,
  the syscall dispatch, the page verification, the halt state and the
  final verdict of a run use the countermeasures of the
  [`glitchshield`](https://crates.io/crates/glitchshield) crate. The
  interpreter hot path stays plain: a fault there only changes what the
  untrusted guest computes.
* **`no_std`, no allocation, no `unsafe`.** Cryptography, key storage,
  manifest signature verification and the transport to the host are the
  platform's, behind a trait.

## Minimum supported Rust version

Rust 1.95 (edition 2024).

## Acknowledgements

The design of the virtual machine, of the streaming protocol and of its
hardening comes from
[ph-vanadium](https://github.com/ZKNoxHQ/ph-vanadium) by ZKNox, which is
derived from [Vanadium](https://github.com/LedgerHQ/vanadium-legacy) by
Ledger. Both are distributed under the Apache License 2.0. See
[NOTICE](./NOTICE).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE), like the
original work.
