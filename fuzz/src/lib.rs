// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What the fuzz targets check.
//!
//! The first modules are what the targets share: the reader of the
//! input, the model of guest memory, the edits of a reply, the dishonest
//! host that makes them, the platform that reports any length, and the
//! session of a guest with an honest host. Each of the others is one
//! target: its `run` takes the input of the fuzzer and panics when a
//! property does not hold. The files of `fuzz_targets/` only install the
//! glitch handler and call it. The checks are here, in a library, so that
//! an input can be run without the fuzzer and on a stable toolchain:
//! `examples/replay.rs` does, which is also how the coverage of a corpus
//! is measured.
//!
//! Nothing here injects a fault. The glitch handler of `glitchshield` must
//! then never run: [`abort_on_glitch`] makes a call to it a crash.

#![forbid(unsafe_code)]

pub mod dishonest;
pub mod guest;
pub mod honest;
pub mod input;
pub mod lengths;
pub mod memory;
pub mod model;
pub mod tamper;

pub mod merkle;
pub mod packager;
pub mod page_server;
pub mod pager_host;
pub mod pager_layout;
pub mod pager_start;
pub mod vm;
pub mod vm_host;
pub mod wire;

/// A target of the library: its name and its `run`.
pub type Target = (&'static str, fn(&[u8]));

/// The targets of the library.
pub const TARGETS: [Target; 9] = [
    ("merkle", merkle::run),
    ("packager", packager::run),
    ("page_server", page_server::run),
    ("pager_host", pager_host::run),
    ("pager_layout", pager_layout::run),
    ("pager_start", pager_start::run),
    ("vm", vm::run),
    ("vm_host", vm_host::run),
    ("wire", wire::run),
];

use glitchshield::{FlowSig, GsBool};
use vanadium_rs::pager::Start;

/// Installs a glitch handler that aborts the process, which the fuzzer
/// reports as a crash.
///
/// The targets inject no fault: a hardened value that is found corrupted,
/// or a flow signature that is not the expected one, is a defect of the
/// code under test.
pub fn abort_on_glitch() {
    fn handler(reason: glitchshield::Reason) {
        eprintln!("the glitch handler was called: {reason:?}");
        std::process::abort();
    }
    glitchshield::set_glitch_handler(handler);
}

/// Is `answer` exactly `TRUE`? Any word that is neither `TRUE` nor `FALSE`
/// is a defect: a hardened answer is a decision.
#[track_caller]
pub fn decided(answer: GsBool) -> bool {
    if answer == GsBool::TRUE {
        true
    } else if answer == GsBool::FALSE {
        false
    } else {
        panic!("a hardened answer that is not a decision: {answer:?}");
    }
}

/// What a start says, as plain values that a model can make: a [`Start`]
/// is only made by the pager. The program counter, the stack pointer,
/// and the name, the version and the hash of the application.
pub type Said = (u32, u32, [u8; 32], [u8; 16], [u8; 32]);

/// What `start` says.
pub fn said(start: Start) -> Said {
    (
        start.pc(),
        start.sp(),
        *start.name(),
        *start.version(),
        *start.app_hash(),
    )
}

/// A flow signature after the steps of `granted`, each with its decision.
pub fn flow_after(granted: &[(u32, bool)]) -> FlowSig {
    let mut flow = FlowSig::new();
    for (step, decision) in granted {
        flow.grant(*step, GsBool::from(*decision));
    }
    flow
}

/// Are the two signatures the same?
///
/// A `FlowSig` can only be compared with a constant by `verify`, which
/// calls the glitch handler when they differ. Its `Debug` shows its word,
/// and that is compared here: enough to tell a refusal from a fault.
pub fn same_flow(a: &FlowSig, b: &FlowSig) -> bool {
    format!("{a:?}") == format!("{b:?}")
}
