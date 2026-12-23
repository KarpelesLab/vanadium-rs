// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The fault window: the steps of a run at which the campaign injects.
//!
//! Two parts of the run of an image are not the code under test, and are
//! left out of the fault space unless an option puts them back. Both
//! options exist to measure what leaving them out changes: see the
//! README.
//!
//! * The setup (`--setup in`): everything before the function of the
//!   image that the scenario names, where the image reads its input
//!   registers and builds the trusted state from them. It stands for the
//!   code that loads the state from a signed manifest, which is not
//!   here. A fault there gives the operation another state or another
//!   request than the ones the scenario describes.
//! * The hash (`--hash in`): nineteen instructions out of twenty of a
//!   Merkle image are SHA-256. A fault in the hash gives another digest,
//!   which the tree refuses: the decisions are around the hash, not in
//!   it. Leaving its steps out is what makes the others affordable to
//!   fault exhaustively.
//!
//! A step is a point in time of the fault-free run. A trial whose first
//! fault is outside the hash still runs the hash afterwards, faulted
//! state included.

use crate::cpu::{Arch, Policy, Site, Stop};
use crate::elf::Image;
use crate::scenario::Input;

/// The steps of a run that may be faulted.
pub struct Window {
    /// The steps, in order.
    steps: Vec<u64>,
    /// `before[i]`: how many of them are below `i`. One more entry than
    /// the run has steps.
    before: Vec<u64>,
}

impl Window {
    /// Every step of a run of `len` steps.
    #[cfg(test)]
    pub fn all(len: usize) -> Self {
        Self::new(&vec![true; len])
    }

    /// The steps `i` for which `inside[i]` is true.
    pub fn new(inside: &[bool]) -> Self {
        let mut steps = Vec::new();
        let mut before = Vec::with_capacity(inside.len() + 1);
        for (step, inside) in inside.iter().enumerate() {
            before.push(steps.len() as u64);
            if *inside {
                steps.push(step as u64);
            }
        }
        before.push(steps.len() as u64);
        Self { steps, before }
    }

    /// Number of steps in the window.
    pub fn len(&self) -> u64 {
        self.steps.len() as u64
    }

    /// Whether `step` may be faulted.
    pub fn contains(&self, step: usize) -> bool {
        step + 1 < self.before.len() && self.before[step] < self.before[step + 1]
    }

    /// The `index`-th step of the window, `index < self.len()`.
    pub fn nth(&self, index: u64) -> u64 {
        self.steps[index as usize]
    }

    /// Number of steps of the window at `step` or after it.
    pub fn from(&self, step: usize) -> u64 {
        self.len() - self.before[step.min(self.before.len() - 1)]
    }
}

/// The hash of an image: the `sha256` of its platform, which the firmware
/// keeps out of line.
fn is_hash(symbol: &str) -> bool {
    symbol.ends_with(" as vanadium_rs::platform::Platform>::sha256")
}

/// Where a step of a fault-free run is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Before the first instruction of the function under attack.
    pub setup: bool,
    /// In the hash: from the first instruction of the function until it
    /// has returned to its caller, callees included.
    pub hash: bool,
}

/// Where each step of the fault-free run of `image` on `input` is.
/// `start` is the name of the function of the image at which the setup
/// ends.
pub fn steps(
    image: &Image,
    input: Input,
    start: &str,
    step_limit: u64,
) -> Result<Vec<Step>, String> {
    let entries = |wanted: &dyn Fn(&str) -> bool| -> Vec<u32> {
        let symbols = image.symbols.iter();
        symbols
            .filter(|symbol| wanted(&symbol.name))
            .map(|symbol| symbol.addr)
            .collect()
    };
    let hashes = entries(&is_hash);
    if hashes.is_empty() {
        return Err("no function of the image is the sha256 of a platform".into());
    }
    let starts = entries(&|name| name.rsplit("::").next() == Some(start));
    let [start_pc] = starts[..] else {
        return Err(format!(
            "{} functions of the image are named {start}: one is needed, where the attack starts",
            starts.len()
        ));
    };
    // link register, stack pointer
    let (lr, sp) = match image.arch {
        Arch::Riscv32 => (1, 2),
        Arch::Thumbv6m => (14, 13),
    };
    let mut machine = image.boot(input, Policy::default());
    let mut steps = Vec::new();
    let mut setup = true;
    // The hash in progress: where it returns to, with which stack pointer.
    let mut call: Option<(u32, u32)> = None;
    let mut unused = Site::default();
    loop {
        if machine.steps >= step_limit {
            return Err("the run does not end".into());
        }
        if call == Some((machine.pc, machine.x[sp])) {
            call = None;
        }
        if call.is_none() && hashes.contains(&machine.pc) {
            call = Some((machine.x[lr] & !1, machine.x[sp]));
        }
        setup &= machine.pc != start_pc;
        steps.push(Step {
            setup,
            hash: call.is_some(),
        });
        match machine.step(&image.flash, None, &mut unused) {
            Ok(()) => {}
            Err(Stop::Exit) if call.is_none() && !setup => return Ok(steps),
            Err(Stop::Exit) => return Err(format!("the run ends before {start} has run")),
            Err(stop) => return Err(format!("the run ends with {stop:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_counts_its_steps() {
        let window = Window::new(&[true, true, false, false, true, false, true]);
        assert_eq!(window.len(), 4);
        let inside: Vec<bool> = (0..9).map(|step| window.contains(step)).collect();
        assert_eq!(
            inside,
            [true, true, false, false, true, false, true, false, false]
        );
        let steps: Vec<u64> = (0..4).map(|index| window.nth(index)).collect();
        assert_eq!(steps, [0, 1, 4, 6]);
        let from: Vec<u64> = (0..9).map(|step| window.from(step)).collect();
        assert_eq!(from, [4, 3, 2, 2, 2, 1, 1, 0, 0]);
    }

    #[test]
    fn the_whole_run_is_a_window() {
        let window = Window::all(5);
        assert_eq!(window.len(), 5);
        assert!((0..5).all(|step| window.contains(step) && window.nth(step as u64) == step as u64));
        assert!(!window.contains(5));
        assert_eq!(window.from(2), 3);
        assert_eq!(Window::all(0).len(), 0);
    }

    /// The trials of a model in a window: every glitch is at a step of
    /// the window, the count is the announced one, and the whole run as a
    /// window gives the trials of the campaign without one.
    #[test]
    fn the_trials_of_a_model_are_in_the_window() {
        use crate::campaign::{Model, Rng};
        use crate::cpu::{Arch, Site};

        // ten steps: 4-byte and 2-byte instructions in turn
        let trace: Vec<Site> = (0..10)
            .map(|i| Site {
                pc: 0x2000_0000 + 4 * i,
                raw: if i % 2 == 0 { 0x0000_0013 } else { 0x0001 },
            })
            .collect();
        let arch = Arch::Riscv32;
        let some = Window::new(&[
            false, true, true, false, false, true, false, true, true, true,
        ]);
        let all = Window::all(trace.len());
        for model in Model::ALL {
            for (window, whole) in [(&some, false), (&all, true)] {
                let mut jobs = Vec::new();
                for i in 0..trace.len() {
                    model.exhaustive_at(arch, i, &trace, window, &mut jobs);
                }
                assert_eq!(
                    jobs.len() as u64,
                    model.exhaustive_len(arch, &trace, window),
                    "{model:?}"
                );
                for job in &jobs {
                    let steps: Vec<u64> = job.injections().iter().map(|inj| inj.step).collect();
                    // the second skip of model b follows the first one
                    let glitches = if model == Model::Skip2 {
                        1
                    } else {
                        steps.len()
                    };
                    assert!(
                        steps[..glitches]
                            .iter()
                            .all(|s| window.contains(*s as usize)),
                        "{model:?} {steps:?}"
                    );
                }
                if whole {
                    let expected = match model {
                        Model::Skip1 => 10,
                        Model::Skip2 => 9,
                        Model::FlipInsn => 5 * 32 + 5 * 16,
                        Model::FlipReg => 10 * 31 * 32,
                        Model::SkipPair => 8 * 9 / 2,
                    };
                    assert_eq!(jobs.len(), expected, "{model:?}");
                }
            }
        }
        // model e in the window {1, 2, 5, 7, 8, 9}: the pairs two steps apart
        // or more are all but (1, 2), (7, 8) and (8, 9)
        assert_eq!(Model::SkipPair.exhaustive_len(arch, &trace, &some), 15 - 3);

        // the sampled trials too
        let mut rng = Rng::new(7);
        for model in [Model::FlipReg, Model::SkipPair] {
            for _ in 0..500 {
                let job = model.random(arch, &some, &mut rng);
                let steps: Vec<u64> = job.injections().iter().map(|inj| inj.step).collect();
                assert!(
                    steps.iter().all(|s| some.contains(*s as usize)),
                    "{steps:?}"
                );
                assert!(steps.len() == 1 || steps[0] + 2 <= steps[1], "{steps:?}");
            }
        }
    }

    #[test]
    fn the_hash_is_the_method_of_the_platform() {
        assert!(is_hash(
            "<vanadium_campaign_firmware::platform::Soft as vanadium_rs::platform::Platform>::sha256"
        ));
        assert!(!is_hash(
            "<vanadium_campaign_firmware::platform::Soft as vanadium_rs::platform::Platform>::hmac_sha256"
        ));
        assert!(!is_hash("purecrypto::hash::sha256::compress256_soft"));
    }
}
