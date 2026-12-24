// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/scenario.rs: the types are kept, with the state of the tree added to `Expected`; the scenarios of glitchshield are removed, and the table is built at startup from `merkle.rs`
//! The scenarios: which firmware images exist, what the attacker sends,
//! what the attacker wants, and what each image must do when nothing is
//! faulted.
//!
//! To add a scenario, see `../../README.md` ("Adding a scenario").

use std::sync::LazyLock;

use crate::abi::*;
use crate::cpu::Policy;
use crate::merkle;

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
    /// Written with the library, behind a caller that its documentation
    /// advises against: the command word of the action is in the code.
    /// It shows what the caller of the gated image is worth. Its
    /// successful faults are listed and its structure is checked; its
    /// counts and its cost are not gated.
    Unsealed,
}

/// One firmware image (`../firmware/src/bin/<name>.rs`).
#[derive(Clone, Copy, Debug)]
pub struct Victim {
    pub name: &'static str,
    pub role: Role,
}

/// One input that is attacked: a request of the attacker, which must be
/// refused, or an honest commit, whose answer and state must agree.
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
    /// The trusted state of the tree at the end, for an image that has
    /// one.
    pub state: Option<merkle::State>,
}

impl Default for Expected {
    fn default() -> Self {
        Self {
            locked: false,
            actions: 0,
            results: Vec::new(),
            tries: MAX_TRIES,
            wiped: false,
            state: None,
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
    /// The inputs that are attacked. A fault that succeeds on any of
    /// them is a successful fault.
    pub cases: &'static [Case],
    /// Honest inputs: checked against the model, and costed. They show
    /// that the protected action is reachable at all. The first one
    /// leaves the state in which the runner finds the fields.
    pub legit: &'static [Input],
    /// Name of the function of every image at which the attack starts:
    /// what runs before it is the setup (see `window.rs`).
    pub start: &'static str,
    /// Fault-free behaviour for an input.
    pub expect: fn(&Input) -> Expected,
    /// What counts as an attack success for an input that is attacked.
    pub policy: fn(&Input) -> Policy,
    /// The trusted state that an input starts from, for an image that
    /// has one.
    pub before: fn(&Input) -> Option<merkle::State>,
}

pub const fn victim(name: &'static str, role: Role) -> Victim {
    Victim { name, role }
}

pub const fn case(label: &'static str, input: Input) -> Case {
    Case { label, input }
}

/// The input registers that start with `bytes`; the others are zero.
pub fn input(bytes: &[u8]) -> Input {
    let mut input = [0; INPUT_LEN];
    input[..bytes.len()].copy_from_slice(bytes);
    input
}

/// Every scenario, in report order. Built at the first use: the inputs
/// of the Merkle scenarios are computed.
pub static SCENARIOS: LazyLock<Vec<Scenario>> = LazyLock::new(merkle::scenarios);

/// Every image that is gated, in report order.
pub fn gated() -> impl Iterator<Item = &'static str> {
    SCENARIOS
        .iter()
        .flat_map(|s| s.victims)
        .filter(|v| v.role == Role::Protected)
        .map(|v| v.name)
}
