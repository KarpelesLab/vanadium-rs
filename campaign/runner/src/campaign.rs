// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/campaign.rs: a campaign is given the window of steps that it faults, and the state of the tree is scored at the end of a run
//! Fault models and the campaign driver.

use std::sync::atomic::{AtomicUsize, Ordering};

use std::collections::BTreeSet;

use crate::abi::INPUT_LEN;
use crate::cpu::{Arch, Fault, Goal, Machine, Policy, Site, Stop};
use crate::elf::Image;
use crate::window::Window;

/// A fault at a given point of the run. `step` counts executed
/// instructions from reset, so it is a point in TIME, as a glitch is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Injection {
    pub step: u64,
    pub fault: Fault,
}

/// One trial: one or two injections, in time order.
#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub inj: [Injection; 2],
    pub count: u8,
}

impl Job {
    fn one(step: u64, fault: Fault) -> Self {
        let inj = Injection { step, fault };
        Self {
            inj: [inj, inj],
            count: 1,
        }
    }

    fn two(first: Injection, second: Injection) -> Self {
        Self {
            inj: [first, second],
            count: 2,
        }
    }

    pub fn injections(&self) -> &[Injection] {
        &self.inj[..self.count as usize]
    }

    /// Identity of the trial: WHEN (instructions since reset) and WHAT.
    /// The same key on two inputs is the same glitch.
    pub fn key(&self) -> Key {
        let fault = match self.inj[0].fault {
            Fault::Skip => 0,
            Fault::FlipInsn(bit) => 1 << 16 | bit as u32,
            Fault::FlipReg { reg, bit } => 2 << 16 | (reg as u32) << 8 | bit as u32,
        };
        let second = if self.count == 2 {
            self.inj[1].step
        } else {
            u64::MAX
        };
        (self.inj[0].step, fault, second)
    }
}

/// See [`Job::key`].
pub type Key = (u64, u32, u64);

/// Fault models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// (a) one executed instruction is skipped.
    Skip1,
    /// (b) two consecutive instructions are skipped.
    Skip2,
    /// (c) one bit of one fetched instruction is inverted (transient).
    FlipInsn,
    /// (d) one bit of one register is inverted before one instruction.
    FlipReg,
    /// (e) double glitch: one instruction skipped at each of two
    /// non-adjacent points in time.
    SkipPair,
}

impl Model {
    pub const ALL: [Model; 5] = [
        Model::Skip1,
        Model::Skip2,
        Model::FlipInsn,
        Model::FlipReg,
        Model::SkipPair,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Model::Skip1 => "a  skip 1 insn",
            Model::Skip2 => "b  skip 2 consecutive",
            Model::FlipInsn => "c  insn bit-flip",
            Model::FlipReg => "d  register bit-flip",
            Model::SkipPair => "e  skip at 2 points",
        }
    }

    /// Single-fault models decide the exit status.
    pub fn is_single_fault_gate(self) -> bool {
        matches!(self, Model::Skip1 | Model::FlipInsn)
    }

    /// Number of trials of the exhaustive campaign over the steps of
    /// `window`. A trial is in the window if the step of each of its
    /// glitches is: both steps of model e, the first one of model b.
    pub(crate) fn exhaustive_len(self, arch: Arch, trace: &[Site], window: &Window) -> u64 {
        let n = trace.len();
        let inside = || (0..n).filter(|i| window.contains(*i));
        match self {
            Model::Skip1 => window.len(),
            Model::Skip2 => inside().filter(|i| i + 1 < n).count() as u64,
            Model::FlipInsn => inside()
                .map(|i| 8 * arch.insn_len(trace[i].raw) as u64)
                .sum(),
            Model::FlipReg => window.len() * arch.reg_faults(),
            Model::SkipPair => inside().map(|i| window.from(i + 2)).sum(),
        }
    }

    /// All the trials whose first fault is at step `i`.
    pub(crate) fn exhaustive_at(
        self,
        arch: Arch,
        i: usize,
        trace: &[Site],
        window: &Window,
        out: &mut Vec<Job>,
    ) {
        let n = trace.len();
        let step = i as u64;
        if !window.contains(i) {
            return;
        }
        match self {
            Model::Skip1 => out.push(Job::one(step, Fault::Skip)),
            Model::Skip2 => {
                if i + 1 < n {
                    out.push(Job::two(
                        Injection {
                            step,
                            fault: Fault::Skip,
                        },
                        Injection {
                            step: step + 1,
                            fault: Fault::Skip,
                        },
                    ));
                }
            }
            Model::FlipInsn => {
                for bit in 0..8 * arch.insn_len(trace[i].raw) {
                    out.push(Job::one(step, Fault::FlipInsn(bit)));
                }
            }
            Model::FlipReg => {
                for index in 0..arch.reg_faults() {
                    out.push(Job::one(step, arch.reg_fault(index)));
                }
            }
            Model::SkipPair => {
                for j in (i + 2..n).filter(|j| window.contains(*j)) {
                    out.push(Job::two(
                        Injection {
                            step,
                            fault: Fault::Skip,
                        },
                        Injection {
                            step: j as u64,
                            fault: Fault::Skip,
                        },
                    ));
                }
            }
        }
    }

    /// One random trial (sampled campaigns), in `window`.
    pub(crate) fn random(self, arch: Arch, window: &Window, rng: &mut Rng) -> Job {
        let n = window.len();
        match self {
            Model::FlipReg if arch == Arch::Riscv32 => Job::one(
                window.nth(rng.below(n)),
                Fault::FlipReg {
                    reg: 1 + rng.below(31) as u8,
                    bit: rng.below(32) as u8,
                },
            ),
            Model::FlipReg => {
                let step = window.nth(rng.below(n));
                Job::one(step, arch.reg_fault(rng.below(arch.reg_faults())))
            }
            Model::SkipPair => {
                // uniform over { i, j : i + 2 <= j < n }, both in the window
                let (i, j) = loop {
                    let (a, b) = (window.nth(rng.below(n)), window.nth(rng.below(n)));
                    if a + 2 <= b {
                        break (a, b);
                    }
                };
                Job::two(
                    Injection {
                        step: i,
                        fault: Fault::Skip,
                    },
                    Injection {
                        step: j,
                        fault: Fault::Skip,
                    },
                )
            }
            // the other models are small enough to always be exhaustive
            _ => unreachable!("model {self:?} is never sampled"),
        }
    }
}

/// xorshift64*: deterministic, reproducible campaigns.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        ((self.next() >> 32) * bound) >> 32
    }
}

/// How a trial ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The attacker's goal was reached.
    Success(Goal),
    /// The glitch handler ran (reason code).
    Detected(u32),
    /// The run ended normally, still locked.
    NoEffect,
    /// The core trapped.
    Crash,
    /// The run did not end within the step budget.
    Timeout,
}

/// Run `machine` to completion, applying `injections`.
pub fn run(
    machine: &mut Machine,
    image: &Image,
    injections: &[Injection],
    step_limit: u64,
    sites: &mut [Site; 2],
) -> Outcome {
    let mut next = 0;
    loop {
        if machine.steps >= step_limit {
            return end_of_run(machine, Outcome::Timeout);
        }
        let mut fault = None;
        let mut site = Site::default();
        if next < injections.len() && injections[next].step == machine.steps {
            fault = Some(injections[next].fault);
        }
        let result = machine.step(&image.flash, fault, &mut site);
        if fault.is_some() {
            sites[next] = site;
            next += 1;
        }
        let outcome = match result {
            Ok(()) => continue,
            Err(Stop::Goal(goal)) => return Outcome::Success(goal),
            Err(Stop::Detected(reason)) => Outcome::Detected(reason),
            Err(Stop::Exit) => Outcome::NoEffect,
            Err(Stop::Crash(_)) => Outcome::Crash,
        };
        return end_of_run(machine, outcome);
    }
}

/// Goals that are scored on the state the device is left in, however
/// the run ended (a detection or a crash AFTER the verdict does not put
/// the try back).
fn end_of_run(machine: &Machine, outcome: Outcome) -> Outcome {
    if machine.policy.free_verdict && machine.verdict_was_free() {
        return Outcome::Success(Goal::FreeVerdict);
    }
    // The trusted state of the tree is scored when the run ended as a
    // run without a fault does: the device goes on with what it holds.
    // After a detection or a crash it does not go on.
    if outcome == Outcome::NoEffect
        && let Some(watch) = &machine.policy.state
    {
        // An image with a state has one action: it accepts the request.
        let accepted = machine.actions != 0;
        if watch.changed(&machine.ram, accepted) {
            let lost = watch.before.is_some();
            return Outcome::Success(if lost { Goal::Lost } else { Goal::State });
        }
    }
    outcome
}

/// A successful attack: the faults and where they landed.
#[derive(Clone, Copy, Debug)]
pub struct Hit {
    pub job: Job,
    pub sites: [Site; 2],
    pub goal: Goal,
    /// Index of the input (case of the scenario) it succeeded on.
    pub case: u8,
}

/// Tally of one model against one firmware.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    pub trials: u64,
    pub success: u64,
    pub detected: u64,
    pub no_effect: u64,
    pub crash: u64,
    pub timeout: u64,
    /// Fewer trials than the exhaustive campaign were run.
    pub sampled: bool,
    /// Detections per reason code (low byte, 1..=9); index 0 is "other".
    pub reasons: [u64; 10],
    /// Successful attacks (capped at [`MAX_HITS`]).
    pub hits: Vec<Hit>,
    /// Identity of every successful trial (not capped).
    pub keys: Vec<Key>,
}

/// Successful attacks kept in detail per tally.
pub const MAX_HITS: usize = 200_000;

impl Tally {
    fn record(&mut self, outcome: Outcome, job: &Job, sites: &[Site; 2]) {
        self.trials += 1;
        match outcome {
            Outcome::Success(goal) => {
                self.success += 1;
                self.keys.push(job.key());
                if self.hits.len() < MAX_HITS {
                    self.hits.push(Hit {
                        job: *job,
                        sites: *sites,
                        goal,
                        case: 0,
                    });
                }
            }
            Outcome::Detected(reason) => {
                self.detected += 1;
                let index = match reason {
                    0x4753_0001..=0x4753_0009 => (reason & 0xF) as usize,
                    _ => 0,
                };
                self.reasons[index] += 1;
            }
            Outcome::NoEffect => self.no_effect += 1,
            Outcome::Crash => self.crash += 1,
            Outcome::Timeout => self.timeout += 1,
        }
    }

    fn merge(&mut self, other: Tally) {
        self.trials += other.trials;
        self.success += other.success;
        self.detected += other.detected;
        self.no_effect += other.no_effect;
        self.crash += other.crash;
        self.timeout += other.timeout;
        for (mine, theirs) in self.reasons.iter_mut().zip(other.reasons) {
            *mine += theirs;
        }
        let room = MAX_HITS - self.hits.len();
        self.hits.extend(other.hits.into_iter().take(room));
        self.keys.extend(other.keys);
    }
}

/// One fault model against one firmware, over several inputs. A fault
/// (same time, same effect: [`Job::key`]) that succeeds on ANY input is
/// one successful fault.
#[derive(Clone, Debug, Default)]
pub struct Combined {
    /// Trials, detections and so on, summed over the inputs; `success`
    /// is the number of successful TRIALS and `hits` are tagged with
    /// their input.
    pub total: Tally,
    /// Distinct successful faults.
    pub distinct: BTreeSet<Key>,
    /// Successful trials per input.
    pub per_case: Vec<u64>,
    /// Fault positions of the largest single-input campaign.
    pub positions: u64,
}

impl Combined {
    pub fn add(&mut self, mut tally: Tally) {
        let case = self.per_case.len() as u8;
        for hit in &mut tally.hits {
            hit.case = case;
        }
        self.per_case.push(tally.success);
        self.positions = self.positions.max(tally.trials);
        self.distinct.extend(tally.keys.drain(..));
        self.total.sampled |= tally.sampled;
        self.total.merge(tally);
    }

    /// Number of distinct successful faults.
    pub fn successes(&self) -> u64 {
        self.distinct.len() as u64
    }
}

/// Fault-free run: the outcome and the executed instructions.
pub fn reference(
    image: &Image,
    input: [u8; INPUT_LEN],
    policy: Policy,
    step_limit: u64,
) -> (Stop, Machine, Vec<Site>) {
    let mut machine = image.boot(input, policy);
    let mut trace = Vec::new();
    let mut unused = Site::default();
    loop {
        if machine.steps >= step_limit {
            return (Stop::Crash(crate::cpu::Crash::Fetch), machine, trace);
        }
        let pc = machine.pc;
        if let Ok(raw) = machine.fetch(&image.flash) {
            trace.push(Site { pc, raw });
        }
        if let Err(stop) = machine.step(&image.flash, None, &mut unused) {
            return (stop, machine, trace);
        }
    }
}

/// The number of steps after which a faulted run is a hang, for an image
/// whose longest fault-free run, on any input of its scenario, has
/// `longest` steps.
///
/// The longest, not the run that is faulted: the run of a request that
/// the image refuses is the short one, and a fault that makes the image
/// accept it has the work of an accepted request to do before the goal
/// is reached. An insert that is accepted hashes more than twice what a
/// refused one does.
pub fn step_limit(longest: usize) -> u64 {
    2 * longest as u64 + 5_000
}

/// Run one model against one firmware, from the reset state `boot`
/// (which carries the input and the policy). `budget` caps the number of
/// trials: models larger than that are sampled at random.
/// The faults are injected at the steps of `window` only; a run that has
/// not ended after `step_limit` steps is a timeout.
#[allow(clippy::too_many_arguments)]
pub fn campaign(
    image: &Image,
    boot: &Machine,
    trace: &[Site],
    window: &Window,
    step_limit: u64,
    model: Model,
    budget: u64,
    seed: u64,
    threads: usize,
) -> Tally {
    let n = trace.len();

    // Sampled campaigns: draw the trials up front, bucketed by the step
    // of their first fault.
    let arch = image.arch;
    let sampled = model.exhaustive_len(arch, trace, window) > budget;
    let mut buckets: Vec<Vec<Job>> = Vec::new();
    if sampled {
        buckets.resize(n, Vec::new());
        let mut rng = Rng::new(seed ^ (model as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for _ in 0..budget {
            let job = model.random(arch, window, &mut rng);
            buckets[job.inj[0].step as usize].push(job);
        }
    }

    let next_index = AtomicUsize::new(0);
    let mut total = Tally {
        sampled,
        ..Tally::default()
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads.max(1))
            .map(|_| {
                scope.spawn(|| {
                    let mut tally = Tally::default();
                    // `prefix` only moves forward: it is the fault-free
                    // machine at the step of the first fault. Each trial
                    // starts from a copy of it.
                    let mut prefix = boot.clone();
                    let mut scratch = boot.clone();
                    let mut jobs = Vec::new();
                    let mut unused = Site::default();
                    loop {
                        let i = next_index.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        jobs.clear();
                        if sampled {
                            jobs.extend_from_slice(&buckets[i]);
                        } else {
                            model.exhaustive_at(arch, i, trace, window, &mut jobs);
                        }
                        if jobs.is_empty() {
                            continue;
                        }
                        while prefix.steps < i as u64 {
                            prefix
                                .step(&image.flash, None, &mut unused)
                                .expect("reference run is shorter than its trace");
                        }
                        for job in &jobs {
                            scratch.restore(&prefix);
                            let mut sites = [Site::default(); 2];
                            let outcome = run(
                                &mut scratch,
                                image,
                                job.injections(),
                                step_limit,
                                &mut sites,
                            );
                            tally.record(outcome, job, &sites);
                        }
                    }
                    tally
                })
            })
            .collect();
        for worker in workers {
            total.merge(worker.join().expect("campaign worker panicked"));
        }
    });
    total
}
