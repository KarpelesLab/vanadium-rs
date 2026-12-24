// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A tiny RISC-V (RV32IMC) virtual machine for secure elements and
//! microcontrollers, hardened against fault injection, whose guest memory
//! is kept by an untrusted host in authenticated pages.
//!
//! This crate is the device side of the machine: a Rust port of
//! [ph-vanadium](https://github.com/ZKNoxHQ/ph-vanadium) by ZKNox, with
//! the same guest ABI and the same host protocol. It is `no_std`, does
//! not allocate, and has no `unsafe`. Cryptography, the key store, the
//! verification of the signature of a manifest and the transport to the
//! host are the device's, behind one trait.
//!
//! **Work in progress, and not reviewed: do not protect anything with it
//! yet.**
//!
//! # Where to start
//!
//! An embedder does three things:
//!
//! 1. it implements [`platform::Platform`] for its device;
//! 2. it owns a [`vm::Vm`] on that platform, best in a `static`;
//! 3. it starts the application that the host has, runs it, and acts on
//!    the hardened [verdict](halt::Verdict) of the run:
//!
//! ```
//! use vanadium_rs::ecall::Syscall;
//! use vanadium_rs::glitchshield::{FlowSig, Sealed, gs_if};
//! use vanadium_rs::platform::Platform;
//! use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
//!
//! /// What the device releases when the application ends with code 0,
//! /// sealed under the only path that may use it: a start that was
//! /// accepted, then an exit.
//! const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);
//!
//! /// Starts the application that the host has, runs it to its end, and
//! /// returns what an exit with code 0 releases.
//! fn launch<P: Platform>(vm: &mut Vm<P>, signature: &[u8]) -> Option<u32> {
//!     let mut flow = FlowSig::new();
//!     // The start says which application it accepted: its name, its
//!     // version and its hash, from the signed manifest.
//!     let _application = vm.start(signature, &mut flow).ok()?;
//!     let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
//!     // The keys are not needed any more.
//!     vm.reset();
//!     gs_if!((verdict.exited_with(0)) {
//!         Some(flow.unseal(RELEASED))
//!     } else {
//!         None
//!     })
//! }
//! ```
//!
//! The documentation of [`vm`] goes on from there. The repository has an
//! [integration guide](https://github.com/KarpelesLab/vanadium-rs/blob/master/docs/integration.md),
//! a [threat model](https://github.com/KarpelesLab/vanadium-rs/blob/master/docs/threat-model.md)
//! and a measured
//! [RAM budget](https://github.com/KarpelesLab/vanadium-rs/blob/master/docs/ram-budget.md).
//!
//! # Modules
//!
//! | Module | What it is | Who uses it |
//! |---|---|---|
//! | [`platform`] | The trait of the device: SHA-256, HMAC, AES, random, device seed, signature check, transport | every embedder implements it |
//! | [`vm`] | The streaming VM: processor, paged memory, system calls and halt state as one value | every embedder |
//! | [`ecall`] | The system calls of upstream, their table, and the dispatch | an embedder that adds calls of its own, or serves fewer |
//! | [`halt`] | The latched end of a run, and its hardened verdict | every embedder reads a verdict |
//! | [`pager`] | Guest memory in authenticated, encrypted pages that the host keeps; what a start says of the application | through the VM; alone, by tests and tools |
//! | [`merkle`], [`proof`] | The device side of the anti-replay tree, and its proofs | through the pager; a host that speaks the protocol |
//! | [`wire`] | The signed manifest and every message of the host protocol, both directions | a host, a packager, a platform that reads the manifest |
//! | [`cpu`] | The RV32IMC interpreter, on memory and system calls behind a trait | a machine of the embedder's own |
//! | [`flat`] | The same perimeter on flat memory: the port of upstream's hardened harness | tests; not a device |
//!
//! # Features
//!
//! | Feature | Default | What it does |
//! |---|---|---|
//! | `debug` | no | The debug call hands the text of the guest to [`ecall::Machine::debug`], and the VM to [`platform::Platform::debug`]. Without it the call is served and does nothing. |
//!
//! A feature adds: the public API is the same with `debug` and without
//! it, and a crate that was written without it builds with it.
//!
//! # Stability
//!
//! **Before 0.1 there is none**: each `0.0.x` release may change the API,
//! and Cargo treats two of them as incompatible, so that a dependency on
//! `"0.0.1"` is a dependency on that release. From 0.1 on the crate
//! follows semantic versioning, and the API is written so that what is
//! expected to grow can grow without a breaking release:
//!
//! * **Enums that grow** are `#[non_exhaustive]`, and a `match` on one
//!   has an arm for what it does not know: [`cpu::Trap`], [`cpu::Op`],
//!   [`pager::PagerError`], [`pager::PagerState`], [`platform::Seed`],
//!   [`wire::WireError`], [`wire::Command`] and [`wire::Request`].
//! * **Enums that are closed** can be matched in full, and a variant more
//!   is a breaking change: [`halt::Outcome`] (a run is not started, is
//!   running, has exited or was stopped, and a new way to be stopped is a
//!   new [`cpu::Trap`]), [`cpu::Width`], [`proof::Side`] and
//!   [`wire::SectionId`].
//! * **Structs that grow** are made by the crate and read through
//!   accessors, or are `#[non_exhaustive]`: [`pager::Start`],
//!   [`cpu::Cpu`], [`proof::InvalidProof`].
//! * **The layouts of the protocol** have public fields and are built
//!   field by field: [`wire::Manifest`], [`wire::Section`],
//!   [`wire::PageResponse`], [`proof::Entry`], [`proof::ProofNode`]. They
//!   are upstream's formats, and a field more is another protocol: a
//!   breaking change. So are the sections of the flat machine,
//!   [`flat::Sections`].
//! * **Tables are slices**: [`ecall::Syscall::UPSTREAM`] and
//!   [`wire::Command::ALL`] get longer when upstream has a call or a
//!   command more.
//! * **The traits are the embedder's to implement**:
//!   [`platform::Platform`], [`ecall::Machine`] and [`cpu::Bus`]. None is
//!   sealed, each can be used as `dyn`, and a method that is added to one
//!   has a default, as [`platform::Platform::debug`] has.
//! * **Every public type is `Send`, `Sync` and `Unpin`**, the VM when its
//!   platform is, and the errors are `Copy`. A test of the repository,
//!   `tests/api.rs`, pins this and the sizes that the documentation
//!   gives.
//!
//! What is not part of the API: the text of the `Debug` and `Display`
//! implementations, and the number of exchanges that a run makes with its
//! host for one size of the caches. What `Debug` never shows is: no key,
//! and no memory of the guest. A message of the protocol prints the bytes
//! that it carries, which the host has, and a [`cpu::Cpu`] its registers.
//!
//! ## The public dependency
//!
//! [`glitchshield`] is in the signatures of this crate: a start and a run
//! take a `FlowSig`, a verdict answers with a `GsBool`, and
//! [`platform::Platform::manifest_verify`] returns one. It is re-exported
//! as [`vanadium_rs::glitchshield`](glitchshield), which is always the
//! version that this crate was built with: an embedder can use it from
//! there and need not name a version of its own. A release of
//! `glitchshield` that is not compatible with the one in use is a
//! breaking change of this crate, and comes with a breaking release.
//!
//! The glitch handler is `glitchshield`'s, and one for the whole image:
//! see its documentation. An image that links its handler at build time
//! depends on `glitchshield` itself, at the same version, to turn on its
//! `link-handler` feature.
//!
//! # Minimum supported Rust version
//!
//! Rust 1.95, edition 2024. The minimum is raised in a release that
//! changes the minor version (the patch version before 0.1), never
//! otherwise, and the changelog says so.

#![no_std]
// Every public type can be printed. Those that hold keys or the memory of
// the guest have a `Debug` of their own, which shows neither.
#![warn(missing_debug_implementations)]
// The public API is what the modules export, and nothing else: an item
// that is `pub` and that no path leads to from outside is reported. Not
// in the tests of the crate, whose helpers are `pub` in private modules.
#![cfg_attr(not(test), warn(unreachable_pub))]

#[cfg(test)]
extern crate std;

mod bytes;
pub mod cpu;
pub mod ecall;
pub mod flat;
pub mod halt;
pub mod merkle;
pub mod pager;
pub mod platform;
pub mod proof;
// The run loop of the two machines, `flat` and `vm`: not public.
mod run;
pub mod vm;
pub mod wire;

// The countermeasures of the perimeter, whose types are in the signatures
// of this crate: the version that it was built with, for the embedder to
// name. See "The public dependency" in the documentation of the crate.
pub use glitchshield;

#[cfg(test)]
pub(crate) mod testutil;

/// Size of a page of guest memory, in bytes.
pub const PAGE_SIZE: usize = 256;
