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

**Nothing is implemented yet.** Version 0.0.0 is the project scaffold: the
crate builds, and CI and the release pipeline are in place. No part of the
virtual machine has been ported.

The plan, milestone by milestone, is in
[ROADMAP.md](https://github.com/KarpelesLab/vanadium-rs/blob/master/ROADMAP.md).

## What is planned

The goal is the same machine as upstream, with the same guest ABI and the
same host protocol, so that applications and hosts written for ph-vanadium
work with this port:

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
