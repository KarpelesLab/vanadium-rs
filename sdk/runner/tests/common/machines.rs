// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The machines that the tests run a guest on. Each is one function that
//! returns an [`Outcome`], which is what the machines are compared on:
//!
//! * [`on_flat_machine`]: the machine of this crate, on flat memory. It
//!   takes the image of the guest. It is the reference: the test
//!   `guests` says what each guest does on it.
//! * [`on_upstream_vm`]: upstream's C VM, a process of its own, which
//!   the page server of the host crate serves the package of the guest
//!   to.
//!
//! One more machine that runs packages is one more function here, from
//! a package and what the guest receives to an [`Outcome`], and one
//! call of [`Case::same_as_flat`] for each case of its test.

use std::path::Path;
use std::sync::OnceLock;

use vanadium_rs_host::package::Package;
use vanadium_rs_host::pipe;
use vanadium_rs_host::server::PageServer;
use vanadium_rs_host::upstream::{CHECKOUT_VAR, Programs};
use vanadium_rs_sdk_runner::{End, Image, Machine};

use super::{Build, image_of, package_of};

/// More instructions than any of the guests runs: the longest run, that
/// of the allocation guest, takes fewer than 300 000.
pub const FUEL: u64 = 5_000_000;

/// What a guest did, as any machine tells it.
///
/// The text of the debug call is not in it: the VM of
/// `host/tools/upstream` is built without `HAS_DEBUG`, and prints none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The exit code of the guest. `None` if the machine stopped it.
    pub exit: Option<u32>,
    /// Everything the guest sent, in one piece.
    pub sent: Vec<u8>,
}

/// Runs `image` on the flat machine of this crate, with `input` as what
/// the host gives the guest to receive.
pub fn on_flat_machine(image: &Image<'_>, input: &[u8]) -> Outcome {
    let mut machine = Machine::new(image).expect("the image is loaded");
    machine.feed(input);
    let exit = match machine.run(FUEL) {
        End::Exit(code) => Some(code),
        End::Stopped { .. } => None,
        End::OutOfFuel => panic!("the guest is still running"),
    };
    Outcome {
        exit,
        sent: machine.sent(),
    }
}

/// Upstream's programs, built once for the tests of this binary from
/// the checkout that `VANADIUM_UPSTREAM_DIR` names. Without the
/// variable, `None`, and a line on the standard error that says that the
/// test `test` is skipped.
pub fn upstream_programs(test: &str) -> Option<&'static Programs> {
    static PROGRAMS: OnceLock<Option<Programs>> = OnceLock::new();
    let programs = PROGRAMS.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("upstream");
        Programs::from_env(&dir).expect("the programs of host/tools/upstream are built")
    });
    if programs.is_none() {
        use std::io::Write;
        // Not `eprintln!`: the harness would keep it for itself.
        let note = format!("skipped: {test}: {CHECKOUT_VAR} is not set\n");
        std::io::stderr().write_all(note.as_bytes()).unwrap();
    }
    programs.as_ref()
}

/// Runs `package` on upstream's C VM, with `input` as what the host
/// gives the guest to receive.
///
/// The VM has to accept the application and to end in order. What it
/// says of the end has to be what its host saw: the exit code of a
/// guest that exited, and a negative verdict for a guest that it
/// stopped.
pub fn on_upstream_vm(programs: &Programs, package: &Package, input: &[u8]) -> Outcome {
    let mut server = PageServer::new(package.clone());
    assert_eq!(server.feed(input), input.len(), "the host takes the input");

    let run =
        pipe::run(&mut programs.vm(server.signature()), &mut server).expect("upstream's VM starts");
    let said = String::from_utf8_lossy(&run.stderr);
    let end = run
        .end
        .unwrap_or_else(|error| panic!("{error} ({}): {said}", run.status));
    assert!(run.status.success(), "{}: {said}", run.status);
    assert!(end.started, "upstream's VM refused the application: {said}");
    match server.exit_code() {
        Some(code) => assert_eq!(end.verdict, code.cast_signed(), "{said}"),
        None => assert!(end.verdict < 0, "verdict {}: {said}", end.verdict),
    }
    Outcome {
        exit: server.exit_code(),
        sent: server.sent().to_vec(),
    }
}

/// One run of a guest: which, and what it receives.
#[derive(Clone, Debug)]
pub struct Case {
    /// The build of the guests.
    pub build: Build,
    /// The guest.
    pub guest: &'static str,
    /// What the host gives the guest to receive.
    pub input: Vec<u8>,
}

impl Case {
    /// The guest of the default build, with nothing to receive.
    pub fn of(guest: &'static str) -> Self {
        Self {
            build: Build::Default,
            guest,
            input: Vec::new(),
        }
    }

    /// The same, with the guest of another build.
    pub fn build(mut self, build: Build) -> Self {
        self.build = build;
        self
    }

    /// The same, with `bytes` more to receive.
    pub fn feed(mut self, bytes: &[u8]) -> Self {
        self.input.extend_from_slice(bytes);
        self
    }

    /// The same, with one more message to receive, as upstream's test VM
    /// gives a data file: its length on 4 bytes, big-endian, then its
    /// bytes.
    pub fn message(self, message: &[u8]) -> Self {
        let len = u32::try_from(message.len()).expect("a message of less than 4 GiB");
        self.feed(&len.to_be_bytes()).feed(message)
    }

    /// The image of the guest.
    pub fn image(&self) -> Image<'static> {
        image_of(self.build, self.guest)
    }

    /// Runs the case on the flat machine, then its package on `machine`,
    /// and fails if the two outcomes differ. Returns the outcome.
    pub fn same_as_flat(&self, machine: impl FnOnce(&Package, &[u8]) -> Outcome) -> Outcome {
        let image = self.image();
        let flat = on_flat_machine(&image, &self.input);
        let paged = machine(&package_of(&image), &self.input);
        assert_eq!(
            paged,
            flat,
            "{} ({:?}), with {} bytes to receive",
            self.guest,
            self.build,
            self.input.len()
        );
        flat
    }
}
