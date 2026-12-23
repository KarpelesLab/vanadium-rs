// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the halt state: what each transition leaves, what the verdict
//! says of it, and what it reports.

use std::sync::Once;

use glitchshield::{Sealed, set_glitch_handler};

use super::*;

/// What a verdict of "exited" leaves in a new flow signature.
const EXITED: u32 = FlowSig::expect(&[STEP_EXIT]);

/// A word that only the path of a clean exit releases.
const WORD: Sealed = FlowSig::seal(&[STEP_EXIT], 0x0BAD_CAFE);

/// Every cause that a machine can give to [`Halt::trap`].
const TRAPS: [Trap; 8] = [
    Trap::Fetch,
    Trap::Load,
    Trap::Store,
    Trap::IllegalInstruction,
    Trap::Breakpoint,
    Trap::Syscall,
    Trap::Buffer,
    Trap::Exit,
];

/// Makes a detection a panic, for the tests of this module and of the
/// modules that use it: a detection that a test does not expect must fail
/// it, and one that it expects must be visible to `should_panic`.
///
/// It is one handler, registered once for the whole test program. The
/// tests run in threads, and a detection in one of them while another one
/// replaces the handler by a different one may find half of each: it
/// then calls neither, and does not return.
pub(crate) fn panic_on_glitch() {
    static REGISTERED: Once = Once::new();
    REGISTERED.call_once(|| set_glitch_handler(|reason| panic!("glitch: {reason:?}")));
}

/// A run that has started.
fn running() -> Halt {
    panic_on_glitch();
    let mut halt = Halt::new();
    halt.start();
    halt
}

/// The plain reading of the state, and whether the verdict says "exited".
/// An exit must have left [`EXITED`] in the flow signature, and nothing
/// else may.
fn read(halt: &Halt) -> (Outcome, bool) {
    let mut flow = FlowSig::new();
    let verdict = halt.verdict(&mut flow);
    let exited = if verdict.exited() == GsBool::TRUE {
        flow.verify(EXITED);
        assert_eq!(flow.unseal(WORD), 0x0BAD_CAFE);
        true
    } else {
        assert_eq!(
            verdict.exited(),
            GsBool::FALSE,
            "an answer is TRUE or FALSE"
        );
        // The signature of a refusal is not the one of an exit: checked
        // without `verify`, which would report it.
        let mut expected = FlowSig::new();
        expected.step(STEP_EXIT);
        assert_ne!(
            std::format!("{flow:?}"),
            std::format!("{expected:?}"),
            "the flow of a run that did not exit"
        );
        false
    };
    (verdict.outcome(), exited)
}

#[test]
fn the_codes_of_the_states_are_far_apart() {
    use glitchshield::SecEnum;
    use glitchshield::consts::well_separated;

    let codes: std::vec::Vec<u32> = State::VARIANTS.iter().map(|state| state.code()).collect();
    assert_eq!(codes.len(), 10);
    assert!(well_separated(&codes));
    // The two values of the gate are the encodings of a hardened boolean.
    assert!((OPEN ^ SHUT).count_ones() >= 12);
}

#[test]
fn a_new_state_has_not_started() {
    panic_on_glitch();
    let halt = Halt::new();
    assert!(!halt.is_running());
    assert_eq!(read(&halt), (Outcome::NotStarted, false));
    assert_eq!(read(&Halt::default()), (Outcome::NotStarted, false));
}

#[test]
fn a_started_run_is_running() {
    let halt = running();
    assert!(halt.is_running());
    assert_eq!(read(&halt), (Outcome::Running, false));
}

#[test]
fn an_exit_is_latched_with_its_code() {
    for code in [0, 1, 142, 0x8000_0000, u32::MAX] {
        let mut halt = running();
        halt.exit(code);
        assert!(!halt.is_running());
        assert_eq!(read(&halt), (Outcome::Exit(code), true));
    }
}

#[test]
fn a_trap_is_latched_with_its_cause_and_its_detail() {
    for trap in TRAPS {
        let mut halt = running();
        halt.trap(trap, 0xdead_beef);
        assert!(!halt.is_running());
        // An exit that the exit call did not latch is a failed call.
        let cause = if trap == Trap::Exit {
            Trap::Syscall
        } else {
            trap
        };
        assert_eq!(read(&halt), (Outcome::Trap(cause, 0xdead_beef), false));
    }
}

#[test]
fn no_trap_is_an_exit() {
    for trap in TRAPS {
        assert_ne!(State::of(trap), State::Exited, "{trap:?}");
        assert_ne!(State::of(trap), State::Running, "{trap:?}");
        assert_ne!(State::of(trap), State::Idle, "{trap:?}");
    }
}

#[test]
fn the_first_cause_stays() {
    // Stopped, then everything else: still stopped for the first reason.
    for first in TRAPS {
        let mut halt = running();
        halt.trap(first, 1);
        let before = read(&halt);
        halt.exit(0);
        assert_eq!(read(&halt), before, "exit after {first:?}");
        for second in TRAPS {
            halt.trap(second, 2);
            assert_eq!(read(&halt), before, "{second:?} after {first:?}");
        }
        assert!(!halt.is_running());
    }

    // Exited, then everything else: still exited, with the same code.
    let mut halt = running();
    halt.exit(142);
    halt.exit(0);
    for trap in TRAPS {
        halt.trap(trap, 3);
    }
    assert_eq!(read(&halt), (Outcome::Exit(142), true));
}

#[test]
fn nothing_is_latched_before_the_start() {
    panic_on_glitch();
    let mut halt = Halt::new();
    halt.exit(0);
    halt.trap(Trap::Load, 1);
    assert!(!halt.is_running());
    assert_eq!(read(&halt), (Outcome::NotStarted, false));
    // And the run can still start.
    halt.start();
    assert_eq!(read(&halt), (Outcome::Running, false));
}

#[test]
fn the_verdict_compares_the_exit_code() {
    let mut halt = running();
    halt.exit(142);
    let verdict = halt.verdict(&mut FlowSig::new());
    assert_eq!(verdict.exited_with(142), GsBool::TRUE);
    assert_eq!(verdict.exited_with(0), GsBool::FALSE);
    assert_eq!(verdict.exited_with(143), GsBool::FALSE);
    assert_eq!(verdict.code().get(), 142);
    verdict.code().eq(142).assert_true();

    // A trap whose detail is the code asked for is not an exit with it.
    let mut halt = running();
    halt.trap(Trap::Store, 142);
    let verdict = halt.verdict(&mut FlowSig::new());
    assert_eq!(verdict.exited_with(142), GsBool::FALSE);
    assert_eq!(verdict.code().get(), 142);

    // Nor is a run that goes on, whose code is zero.
    let verdict = running().verdict(&mut FlowSig::new());
    assert_eq!(verdict.exited_with(0), GsBool::FALSE);
}

#[test]
fn the_verdict_can_be_taken_again() {
    let mut halt = running();
    halt.exit(7);
    assert_eq!(read(&halt), (Outcome::Exit(7), true));
    assert_eq!(read(&halt), (Outcome::Exit(7), true));
    let verdict = halt.verdict(&mut FlowSig::new());
    assert_eq!(verdict.clone().outcome(), verdict.outcome());
}

/// A caller that acts on a clean exit, the way the documentation says.
fn release(halt: &Halt) -> Option<u32> {
    let mut flow = FlowSig::new();
    let verdict = halt.verdict(&mut flow);
    gs_if!((verdict.exited()) {
        Some(flow.unseal(WORD))
    } else {
        None
    })
}

#[test]
fn only_an_exit_releases_the_word() {
    let mut halt = running();
    assert_eq!(release(&halt), None);
    halt.exit(0);
    assert_eq!(release(&halt), Some(0x0BAD_CAFE));

    let mut halt = running();
    halt.trap(Trap::Buffer, 0);
    assert_eq!(release(&halt), None);
    assert_eq!(release(&Halt::new()), None);
}

/// Code reached behind the test of the answer, after a trap: the
/// signature does not release the word.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_trap_does_not_unseal() {
    let mut halt = running();
    halt.trap(Trap::Store, 0);
    let mut flow = FlowSig::new();
    let _ = halt.verdict(&mut flow);
    let _ = flow.unseal(WORD);
}

#[test]
#[should_panic(expected = "glitch: State")]
fn a_run_does_not_start_twice() {
    let mut halt = running();
    halt.start();
}

#[test]
#[should_panic(expected = "glitch: State")]
fn a_halted_run_does_not_restart() {
    let mut halt = running();
    halt.trap(Trap::Load, 0);
    halt.start();
}

#[test]
#[should_panic(expected = "glitch: State")]
fn an_exited_run_does_not_restart() {
    let mut halt = running();
    halt.exit(0);
    halt.start();
}

/// The gate open on a halted state: what a skipped store of the gate
/// leaves, if its read-back is skipped too. The guest would run on.
#[test]
#[should_panic(expected = "glitch: Branch")]
fn the_verdict_refuses_an_open_gate_on_a_halted_state() {
    panic_on_glitch();
    let halt = Halt {
        state: State::Store.into_state(),
        code: SecU32::new(0),
        gate: SecU32::new(OPEN),
    };
    assert!(halt.is_running());
    let _ = halt.verdict(&mut FlowSig::new());
}

/// The gate shut on a running state: the run loop stopped, and nothing
/// says why.
#[test]
#[should_panic(expected = "glitch: Branch")]
fn the_verdict_refuses_a_shut_gate_on_a_running_state() {
    panic_on_glitch();
    let halt = Halt {
        state: State::Running.into_state(),
        code: SecU32::new(0),
        gate: SecU32::new(SHUT),
    };
    assert!(!halt.is_running());
    let _ = halt.verdict(&mut FlowSig::new());
}

/// A gate that holds neither of its two values stops the loop, and is
/// refused by the verdict.
#[test]
#[should_panic(expected = "glitch: Branch")]
fn the_verdict_refuses_a_gate_that_is_no_gate() {
    panic_on_glitch();
    let halt = Halt {
        state: State::Running.into_state(),
        code: SecU32::new(0),
        gate: SecU32::new(OPEN ^ 1),
    };
    assert!(!halt.is_running());
    let _ = halt.verdict(&mut FlowSig::new());
}
