// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The streaming VM against upstream's C host.
//!
//! The device is the VM of the main crate; its host is upstream's HSM and
//! host simulator (`hsm_sim.c`), in a process of its own:
//! `host/tools/upstream/host.c`, which provisions the allocation
//! application of upstream's `test_stream.c` and serves it over two
//! pipes. Each exchange of the device is one `platform_io_exchange` of
//! upstream's.
//!
//! These tests need a checkout of ph-vanadium, a C compiler and a POSIX
//! shell: they build the programs of `host/tools/upstream/` in the
//! temporary directory of the test and run them. Set
//! `VANADIUM_UPSTREAM_DIR` to the path of the checkout:
//!
//! ```text
//! VANADIUM_UPSTREAM_DIR=/path/to/ph-vanadium cargo test -p vanadium-rs-host --test vm_upstream
//! ```
//!
//! Without the variable each test says on the standard error that it is
//! skipped, and passes. CI does not set it.

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;

use common::{Fields, PackageData, bytes, testdata};
use glitchshield::{FlowSig, GsBool, Sealed};
use vanadium_rs::cpu::Trap;
use vanadium_rs::ecall::Syscall;
use vanadium_rs::halt::Outcome;
use vanadium_rs::pager::PagerError;
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
use vanadium_rs_host::pipe::{End, Remote};
use vanadium_rs_host::platform::SoftwarePlatform;
use vanadium_rs_host::upstream::{CHECKOUT_VAR, Programs};

/// What upstream's `stream_run_app` returns when a page is refused
/// (`STREAM_RUN_ERROR_FETCH`): what the device of these tests tells its
/// host in its last frame when it stopped the guest.
const ERROR_FETCH: i32 = -1;

/// What the embedder of these tests releases on a clean exit: sealed
/// under a start that was accepted, then an exit.
const GRANTED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x600d_600d);

/// The programs of `host/tools/upstream/`, built once for all the tests,
/// or `None` if the variable is not set: `test` is then reported as
/// skipped.
fn programs(test: &str) -> Option<&'static Programs> {
    static BUILT: OnceLock<Option<Programs>> = OnceLock::new();

    let built = BUILT.get_or_init(|| {
        let build = Path::new(env!("CARGO_TARGET_TMPDIR")).join("vm-upstream");
        Programs::from_env(&build).expect("the programs of host/tools/upstream")
    });
    if built.is_none() {
        // Not `eprintln!`: the harness would keep it for itself.
        let note = format!("skipped: {test}: {CHECKOUT_VAR} is not set\n");
        std::io::stderr().write_all(note.as_bytes()).unwrap();
    }
    built.as_ref()
}

/// Upstream's host, as a process. It does not outlive the test: it is
/// killed when this is dropped, if it has not ended by then.
struct Host(Child);

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What the device of these tests is connected to.
type Pipes = Remote<ChildStdout, ChildStdin>;

/// A run of the VM on upstream's host.
struct Run {
    /// The verdict of the VM.
    outcome: Outcome,
    /// Why the pager refused the access that stopped the guest.
    refusal: Option<PagerError>,
    /// Where the processor was left.
    pc: u32,
    /// How many exchanges the device asked for.
    asked: u64,
    /// What upstream's host says that it saw: the lines after `state:`
    /// of what it wrote on its standard error.
    state: Fields,
    /// What upstream wrote before that.
    said: String,
}

impl Run {
    fn number(&self, key: &str) -> u64 {
        self.state.get(key).parse().expect("a number")
    }
}

/// Starts upstream's host as `scenario` says (`honest`, `flip` or
/// `replay`), runs the allocation application on the VM with that host
/// at the other end of the pipes, and tells the host how it ended, as
/// upstream's VM would.
fn run_on_upstreams_host(programs: &Programs, scenario: &str) -> Run {
    glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
    // The signature does not come from the host: it is the one that
    // upstream's HSM gave this application when the test data was made.
    let package = PackageData::load(&testdata(), "alloc100k");

    let mut host = Host(
        Command::new(programs.path("host"))
            .arg(scenario)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("upstream's host starts"),
    );
    let to_host = host.0.stdin.take().expect("a pipe to the host");
    let from_host = host.0.stdout.take().expect("a pipe from the host");
    let pipes: Pipes = Remote::new(from_host, to_host);
    let mut vm: Box<Vm<SoftwarePlatform<Pipes>>> =
        Box::new(Vm::new(SoftwarePlatform::with_test_keys(pipes)));

    let mut flow = FlowSig::new();
    let started = vm.start(&package.signature, &mut flow).is_ok();
    let verdict = vm.run(&Syscall::UPSTREAM, None, &mut flow);
    let outcome = verdict.outcome();
    let told = match outcome {
        Outcome::Exit(code) => {
            assert_eq!(verdict.exited_with(code), GsBool::TRUE);
            assert_eq!(flow.unseal(GRANTED), 0x600d_600d);
            code.cast_signed()
        }
        Outcome::Trap(..) => {
            assert_eq!(verdict.exited(), GsBool::FALSE);
            ERROR_FETCH
        }
        Outcome::NotStarted => 0,
        Outcome::Running => panic!("a run without a budget ends"),
    };
    let (refusal, pc) = (vm.refusal(), vm.cpu().pc);
    let platform = vm.into_platform();
    let asked = platform.exchanges();
    // The last frame: the host stops serving, and says what it saw.
    let end = End {
        started,
        verdict: told,
    };
    platform.into_transport().end(end).expect("the last frame");

    let mut said = String::new();
    let mut errors = host
        .0
        .stderr
        .take()
        .expect("the standard error of the host");
    errors
        .read_to_string(&mut said)
        .expect("what the host said");
    let status = host.0.wait().expect("the host ends");
    assert!(status.success(), "the host ended with {status}:\n{said}");
    let (before, state) = said
        .split_once("state:\n")
        .unwrap_or_else(|| panic!("the host said nothing of its state:\n{said}"));
    let state = Fields::parse(state);

    // The host was given the application that the test data describes,
    // and heard the device to its end.
    assert_eq!(bytes(state.get("signature")), package.signature);
    assert_eq!(state.get("started"), u32::from(started).to_string());
    assert_eq!(state.get("verdict"), told.to_string());
    assert_eq!(state.get("exchanges"), asked.to_string());
    Run {
        outcome,
        refusal,
        pc,
        asked,
        said: before.to_owned(),
        state,
    }
}

/// The run of upstream's `test_stream.c`, with the VM of the port in the
/// place of upstream's: the allocation application runs to its end on
/// upstream's host, which sees the exit, the checksum, and the traffic
/// that it sees from upstream's VM.
#[test]
fn the_vm_runs_the_allocation_application_on_upstreams_host() {
    let Some(programs) = programs("the_vm_runs_the_allocation_application_on_upstreams_host")
    else {
        return;
    };

    let run = run_on_upstreams_host(programs, "honest");

    assert_eq!(run.outcome, Outcome::Exit(0), "{}", run.said);
    assert_eq!(run.refusal, None);
    assert_eq!(run.said, "");
    assert_eq!(run.number("exited"), 1);
    assert_eq!(run.number("exit"), 0);
    // The checksum that the guest computed over its heap, and that
    // test_stream.c expects.
    assert_eq!(
        bytes(run.state.get("received")),
        0x1683_3800_u32.to_le_bytes()
    );
    assert_eq!(run.number("page_requests"), 403);
    assert_eq!(run.number("page_commits"), 1198);
    assert_eq!(run.asked, 1604);
}

/// The `flip` scenario of upstream's `test_tamper.c`, with upstream's own
/// dishonest host: its `tamper_flip` flips one bit of the first page that
/// it serves. The VM refuses the page on its MAC, the guest does not
/// execute one instruction, and no exit reaches the host.
#[test]
fn the_vm_refuses_the_flipped_page_of_upstreams_host() {
    let Some(programs) = programs("the_vm_refuses_the_flipped_page_of_upstreams_host") else {
        return;
    };

    let run = run_on_upstreams_host(programs, "flip");

    assert_eq!(run.outcome, Outcome::Trap(Trap::Fetch, 0x1_0000));
    assert_eq!(run.refusal, Some(PagerError::Mac));
    assert_eq!(run.pc, 0x1_0000);
    assert_eq!(run.number("exited"), 0);
    assert_eq!(run.state.get("received"), "");
    // The manifest and the page: the device asked for nothing after it.
    assert_eq!(run.asked, 2);
    assert_eq!(run.number("page_requests"), 1);
    assert_eq!(run.number("page_commits"), 0);
}

/// The `replay` scenario of upstream's `test_tamper.c`, with upstream's
/// own dishonest host: its `tamper_replay` serves the first commit of the
/// first page of the heap again once the page has moved on, with the
/// honest proof of its current entry. The MAC is genuine: the VM refuses
/// the page on the tree, the guest is stopped at the load that needed it,
/// and no exit reaches the host.
#[test]
fn the_vm_refuses_the_replayed_page_of_upstreams_host() {
    let Some(programs) = programs("the_vm_refuses_the_replayed_page_of_upstreams_host") else {
        return;
    };

    let run = run_on_upstreams_host(programs, "replay");

    let Outcome::Trap(Trap::Load, after) = run.outcome else {
        panic!("{:?}", run.outcome);
    };
    assert!((0x1_0000..0x1_0100).contains(&after));
    assert_eq!(run.pc, after);
    assert_eq!(run.refusal, Some(PagerError::Proof));
    assert_eq!(run.number("exited"), 0);
    assert_eq!(run.state.get("received"), "");
    // The guest had filled its heap by then: its 400 pages were made,
    // and all but those that the cache still held were committed again
    // when they left it. It had asked for the page of its code, for the
    // one of its data, and then for the first one of its heap.
    let commits = run.number("page_commits");
    assert!((400 + 396..1198).contains(&commits), "{commits} commits");
    assert_eq!(run.number("page_requests"), 3);
    assert_eq!(run.asked, 1 + 3 + commits);
}
