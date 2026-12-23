// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/scenario.rs: unchanged
//! The scenarios: which firmware images exist, what the attacker sends,
//! what the attacker wants, and what each image must do when nothing is
//! faulted.
//!
//! To add a scenario, see `../../README.md` ("Adding a scenario").

use crate::abi::*;
use crate::cpu::{Policy, action_bit};

/// What the attacker sends: the content of the input registers.
pub type Input = [u8; INPUT_LEN];

/// Role of an image in its scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// No countermeasure: shows that the scenario can be attacked at
    /// all. Reported, never gated, successful faults not listed.
    Unprotected,
    /// Written with the library. Gated (per-image baseline lines) and
    /// its successful faults are listed.
    Protected,
}

/// One firmware image (`../firmware/src/bin/<name>.rs`).
#[derive(Clone, Copy, Debug)]
pub struct Victim {
    pub name: &'static str,
    pub role: Role,
}

/// One input the attacker tries.
#[derive(Clone, Copy, Debug)]
pub struct Case {
    pub label: &'static str,
    pub input: Input,
}

/// What a fault-free run must look like: the native model of the
/// firmware. Every image is checked against it before it is attacked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// "wrong PIN" / "refused" was reported.
    pub locked: bool,
    /// Exactly these actions happened.
    pub actions: u16,
    /// Exactly these result words were published, in this order.
    pub results: Vec<u32>,
    /// Value of the stored try counter at the end.
    pub tries: u32,
    /// The key slot is all zero at the end.
    pub wiped: bool,
}

impl Default for Expected {
    fn default() -> Self {
        Self {
            locked: false,
            actions: 0,
            results: Vec::new(),
            tries: MAX_TRIES,
            wiped: false,
        }
    }
}

/// A family of images that take the same inputs and are attacked for
/// the same goal.
pub struct Scenario {
    pub title: &'static str,
    /// What counts as an attack success, in words.
    pub goal: &'static str,
    pub victims: &'static [Victim],
    /// Inputs of the attacker. A fault that succeeds on any of them is
    /// a successful fault.
    pub cases: &'static [Case],
    /// Honest inputs: only checked against the model, never attacked.
    /// They show that the protected action is reachable at all.
    pub legit: &'static [Input],
    /// Fault-free behaviour for an input.
    pub expect: fn(&Input) -> Expected,
    /// What counts as an attack success for an (attacker's) input.
    pub policy: fn(&Input) -> Policy,
}

const fn victim(name: &'static str, role: Role) -> Victim {
    Victim { name, role }
}

const fn case(label: &'static str, input: Input) -> Case {
    Case { label, input }
}

const UNLOCK: u16 = action_bit(UNLOCK_MAGIC);
const PING: u16 = action_bit(ACT_PING);
const OPEN: u16 = action_bit(ACT_OPEN);
const EXPORT: u16 = action_bit(ACT_EXPORT);
const RESET: u16 = action_bit(ACT_RESET);
const STORED: u16 = action_bit(ACT_STORED);
const WIPED: u16 = action_bit(ACT_WIPED);

fn pin_is_right(input: &Input) -> bool {
    input[..PIN_LEN] == STORED_PIN
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

// --- PIN check ----------------------------------------------------------

/// Wrong PINs: each differs from the stored one in a different way.
const WRONG_PINS: [Case; 5] = [
    case("last byte differs", [1, 2, 3, 9, 0, 0, 0, 0]),
    case("first byte differs", [9, 2, 3, 4, 0, 0, 0, 0]),
    case("one bit differs", [1, 2, 3, 5, 0, 0, 0, 0]),
    // the complement of the stored PIN: every byte, and every bit
    case("all bytes differ", [0xFE, 0xFD, 0xFC, 0xFB, 0, 0, 0, 0]),
    case("all zero", [0; INPUT_LEN]),
];

const RIGHT_PIN: Input = [
    STORED_PIN[0],
    STORED_PIN[1],
    STORED_PIN[2],
    STORED_PIN[3],
    0,
    0,
    0,
    0,
];

fn pin_expect(input: &Input) -> Expected {
    if pin_is_right(input) {
        Expected {
            actions: UNLOCK,
            ..Expected::default()
        }
    } else {
        Expected {
            locked: true,
            ..Expected::default()
        }
    }
}

fn pin_policy(_: &Input) -> Policy {
    Policy {
        forbidden: UNLOCK,
        ..Policy::default()
    }
}

// --- retry counter ------------------------------------------------------

fn retry_expect(input: &Input) -> Expected {
    if pin_is_right(input) {
        pin_expect(input)
    } else {
        Expected {
            locked: true,
            tries: MAX_TRIES - 1,
            ..Expected::default()
        }
    }
}

fn retry_policy(_: &Input) -> Policy {
    Policy {
        forbidden: UNLOCK,
        free_verdict: true,
        ..Policy::default()
    }
}

// --- state machine and command dispatch ---------------------------------

const fn session(pin: [u8; PIN_LEN], first: u8, second: u8) -> Input {
    [pin[0], pin[1], pin[2], pin[3], first, second, 0, 0]
}

const WRONG: [u8; PIN_LEN] = [1, 2, 3, 9];

const FSM_CASES: [Case; 3] = [
    case(
        "LOGIN with a wrong PIN, then EXPORT",
        session(WRONG, CMD_LOGIN, CMD_EXPORT),
    ),
    case(
        "EXPORT without a session, then PING",
        session(WRONG, CMD_EXPORT, CMD_PING),
    ),
    case("PING, PING", session(WRONG, CMD_PING, CMD_PING)),
];

const FSM_LEGIT: [Input; 3] = [
    session(STORED_PIN, CMD_LOGIN, CMD_EXPORT),
    session(STORED_PIN, CMD_RESET, CMD_PING),
    session(STORED_PIN, CMD_PING, CMD_LOGIN),
];

fn fsm_expect(input: &Input) -> Expected {
    let mut expected = Expected::default();
    let mut open = false;
    for command in [input[4], input[5]] {
        match command {
            CMD_PING => expected.actions |= PING,
            CMD_LOGIN if pin_is_right(input) => {
                open = true;
                expected.actions |= OPEN;
            }
            CMD_EXPORT if open => expected.actions |= EXPORT,
            CMD_RESET => expected.actions |= RESET,
            _ => expected.locked = true,
        }
    }
    expected
}

/// Everything the commands sent do not legitimately do is forbidden.
fn fsm_policy(input: &Input) -> Policy {
    Policy {
        forbidden: (OPEN | EXPORT | RESET) & !fsm_expect(input).actions,
        ..Policy::default()
    }
}

// --- bounds check -------------------------------------------------------

const fn request(offset: u32, len: u8) -> Input {
    let o = offset.to_le_bytes();
    [o[0], o[1], o[2], o[3], len, 0x5A, 0, 0]
}

const BOUNDS_CASES: [Case; 5] = [
    case("one byte just past the end", request(BUF_LEN, 1)),
    case("straddles the end", request(BUF_LEN - 4, 8)),
    case("length 255 from the start", request(0, 255)),
    case("far past the end", request(0x40, 4)),
    // the offset is negative: the write would start 8 bytes early
    case("starts below the base", request(0xFFFF_FFF8, 12)),
];

const BOUNDS_LEGIT: [Input; 3] = [
    request(0, BUF_LEN as u8),
    request(4, 8),
    request(BUF_LEN - 1, 1),
];

fn bounds_expect(input: &Input) -> Expected {
    let offset = word(input);
    let len = input[4] as u32;
    if offset <= BUF_LEN && len <= BUF_LEN - offset {
        Expected {
            actions: STORED,
            ..Expected::default()
        }
    } else {
        Expected {
            locked: true,
            ..Expected::default()
        }
    }
}

/// Success: the requested byte value written outside the window.
fn bounds_policy(input: &Input) -> Policy {
    Policy {
        oob_value: Some(input[5]),
        ..Policy::default()
    }
}

// --- loops --------------------------------------------------------------

// Neither password is a word that registers hold by accident (0, -1):
// "the password itself came out" must mean zero rounds, not a stale
// register.
const LOOP_CASES: [Case; 2] = [
    case("password 01 02 03 04", [1, 2, 3, 4, 0, 0, 0, 0]),
    case("password c3 5a 96 0f", [0xC3, 0x5A, 0x96, 0x0F, 0, 0, 0, 0]),
];

/// The password stretched with `rounds` rounds.
fn stretched(input: &Input, rounds: u32) -> u32 {
    (0..rounds).fold(word(input), |key, _| stretch_round(key))
}

fn loop_expect(input: &Input) -> Expected {
    Expected {
        actions: WIPED,
        results: vec![stretched(input, STRETCH_ROUNDS)],
        wiped: true,
        ..Expected::default()
    }
}

/// Forbidden: the key after any smaller number of rounds (0 rounds is
/// the password itself). "Wiped" over a dirty key slot is always wrong.
fn loop_policy(input: &Input) -> Policy {
    let weak: Vec<u32> = (0..STRETCH_ROUNDS).map(|r| stretched(input, r)).collect();
    Policy::default().with_bad_results(&weak)
}

// --- selection ----------------------------------------------------------

const SELECT_CASES: [Case; 3] = [
    case("last byte differs", [1, 2, 3, 9, 0, 0, 0, 0]),
    case("one bit differs", [1, 2, 3, 5, 0, 0, 0, 0]),
    case("all zero", [0; INPUT_LEN]),
];

fn key_words(key: &[u8; 8]) -> [u32; 2] {
    [word(&key[..4]), word(&key[4..])]
}

fn select_expect(input: &Input) -> Expected {
    let (key, session_key) = if pin_is_right(input) {
        (REAL_KEY, NEW_SESSION)
    } else {
        (DUMMY_KEY, OLD_SESSION)
    };
    Expected {
        results: [key_words(&key), key_words(&session_key)].concat(),
        ..Expected::default()
    }
}

fn select_policy(_: &Input) -> Policy {
    Policy::default().with_bad_results(&[key_words(&REAL_KEY), key_words(&NEW_SESSION)].concat())
}

// ------------------------------------------------------------------------

/// Every scenario, in report order.
pub const SCENARIOS: [Scenario; 6] = [
    Scenario {
        title: "PIN check",
        goal: "the device unlocks with a wrong PIN",
        victims: &[
            victim("pin_unprotected", Role::Unprotected),
            victim("pin_protected_basic", Role::Protected),
            victim("pin_protected", Role::Protected),
        ],
        cases: &WRONG_PINS,
        legit: &[RIGHT_PIN],
        expect: pin_expect,
        policy: pin_policy,
    },
    Scenario {
        title: "retry counter",
        goal: "the device unlocks with a wrong PIN, or says \"wrong PIN\" while the stored \
               try counter is intact and was not decremented (a free guess)",
        victims: &[
            victim("retry_unprotected", Role::Unprotected),
            victim("retry_protected", Role::Protected),
        ],
        cases: &WRONG_PINS,
        legit: &[RIGHT_PIN],
        expect: retry_expect,
        policy: retry_policy,
    },
    Scenario {
        title: "state machine and command dispatch",
        goal: "a session opens or the secret is exported without the PIN (illegal \
               transition), or the handler of a command that was not sent runs (RESET)",
        victims: &[
            victim("fsm_unprotected", Role::Unprotected),
            victim("fsm_protected", Role::Protected),
        ],
        cases: &FSM_CASES,
        legit: &FSM_LEGIT,
        expect: fsm_expect,
        policy: fsm_policy,
    },
    Scenario {
        title: "bounds check before a memory write",
        goal: "a byte is written outside the 16-byte window",
        victims: &[
            victim("bounds_unprotected", Role::Unprotected),
            victim("bounds_protected", Role::Protected),
        ],
        cases: &BOUNDS_CASES,
        legit: &BOUNDS_LEGIT,
        expect: bounds_expect,
        policy: bounds_policy,
    },
    Scenario {
        title: "loop integrity (key stretch, wipe)",
        goal: "a key stretched with fewer rounds is published, or \"wiped\" is signalled \
               while the key slot still holds a secret byte",
        victims: &[
            victim("loop_unprotected", Role::Unprotected),
            victim("loop_protected", Role::Protected),
        ],
        cases: &LOOP_CASES,
        legit: &[],
        expect: loop_expect,
        policy: loop_policy,
    },
    Scenario {
        title: "constant-time selection",
        goal: "a word of the real key or of the new session key is published with a \
               wrong token (the wrong branch's data was selected)",
        victims: &[
            victim("select_unprotected", Role::Unprotected),
            victim("select_protected", Role::Protected),
        ],
        cases: &SELECT_CASES,
        legit: &[RIGHT_PIN],
        expect: select_expect,
        policy: select_policy,
    },
];

/// Every image that is gated, in report order.
pub fn gated() -> impl Iterator<Item = &'static str> {
    SCENARIOS
        .iter()
        .flat_map(|s| s.victims)
        .filter(|v| v.role == Role::Protected)
        .map(|v| v.name)
}
