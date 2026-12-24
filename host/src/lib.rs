// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The host side of vanadium-rs, for tests and simulation: everything
//! around the virtual machine that is not the virtual machine.
//!
//! | Module | Role | Upstream |
//! |---|---|---|
//! | [`platform`] | the device: a software [`Platform`](vanadium_rs::platform::Platform), connected in process to a host | `vm/platforms/std/platform_*.c` |
//! | [`test_keys`] | its keystore: fixed, public test keys | `platform_keystore.c` |
//! | [`elf`] | the way in: from the ELF file of a guest to the specification of its application | `vm/tests/convertElf.py`, and the specification of `test_stream.c` |
//! | [`package`] | the HSM: builds and signs an application package | `hsm_sim_create` |
//! | [`server`] | the host: serves and stores the pages, and can be made dishonest | the page server of `hsm_sim.c` |
//! | [`tree`] | the anti-replay tree that the host keeps | the tree of `hsm_sim.c` |
//! | [`pipe`] | a device in a process of its own, served over two pipes | none: the framing of `host/tools/upstream/vm.c` |
//! | [`upstream`] | upstream's C programs, built for the tests that run them | none |
//!
//! # Not for production
//!
//! **The keys are public.** The device seed and the key that stands in
//! for the manifest signature are constants of [`test_keys`], the same as
//! in upstream's simulator: anyone can sign a manifest that
//! [`SoftwarePlatform`](platform::SoftwarePlatform) accepts, and anyone can
//! compute the MAC of a provisioned page.
//!
//! # A run
//!
//! The three roles, from a specification to the first exchange:
//!
//! ```
//! use vanadium_rs::platform::Platform;
//! use vanadium_rs::wire::{MAX_RESPONSE_SIZE, PageResponse, page_request};
//! use vanadium_rs_host::package::{AppSpec, Package};
//! use vanadium_rs_host::platform::SoftwarePlatform;
//! use vanadium_rs_host::server::PageServer;
//!
//! // The HSM builds and signs the package.
//! let spec = AppSpec {
//!     name: Some("example"),
//!     version: Some("1.0"),
//!     entry_point: 0x0001_0000,
//!     code_start: 0x0001_0000,
//!     code: &[0x13; 256],
//!     data_start: 0x0002_0000,
//!     data: &[0xda; 512],
//!     stack_start: 0x7fff_0000,
//!     stack_end: 0x8000_0000,
//!     heap_size: 0x1000,
//! };
//! let package = Package::build(&spec)?;
//!
//! // The host serves it, and the device is connected to the host.
//! let mut device = SoftwarePlatform::with_test_keys(PageServer::new(package));
//!
//! // A page of data comes with the proof of its entry in the tree.
//! let mut reply = [0; MAX_RESPONSE_SIZE];
//! let len = device.exchange(&page_request(0x0002_0100), &mut reply).unwrap();
//! let (page, proof) = PageResponse::parse_writeable(&reply[..len]).unwrap();
//! assert_eq!(page.data, &[0xda; 256]);
//! assert_eq!((page.counter, proof.len()), (0, 1));
//!
//! assert_eq!(device.transport().page_requests(), 1);
//! # Ok::<(), vanadium_rs_host::package::SpecError>(())
//! ```
//!
//! # Compared with upstream
//!
//! The tests compare the packager and the page server with upstream's C
//! code byte for byte, from files that upstream's code printed:
//! `host/testdata/`, whose `README.md` says how they are generated. With
//! `VANADIUM_UPSTREAM_DIR` set to a checkout of ph-vanadium, the test
//! `upstream` also builds upstream's VM with the programs of
//! `host/tools/upstream/`, and runs it against the page server.

pub mod elf;
pub mod package;
pub mod pipe;
pub mod platform;
pub mod server;
pub mod test_keys;
pub mod tree;
pub mod upstream;

/// The examples of `docs/integration.md`, compiled and run with the
/// tests of this crate: the guide says what the code does, or the tests
/// fail.
#[cfg(doctest)]
#[doc = include_str!("../../docs/integration.md")]
mod integration_guide {}
