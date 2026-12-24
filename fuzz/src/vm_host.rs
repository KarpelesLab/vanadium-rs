// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The machine as a whole on a host that lies: `vm::Vm` runs a guest
//! while the host spoils some of its replies, and the run ends as the
//! honest one does, or the guest is stopped.
//!
//! # The run
//!
//! The guest is that of the target [`vm`](crate::vm): the input
//! describes it the same way, after [`LIES`] [lies](Lie) that say which
//! exchanges of the session the host spoils, and how. An exchange is
//! named by its rank among those of its class (the manifest, the pages of
//! the code, the writeable pages, the commits, the sends, the receives,
//! the notice of the exit), and what is done to its reply is one of the
//! sixteen edits of [`Dishonest::tampered`](crate::dishonest::Dishonest::tampered).
//!
//! The VM runs one instruction at a time, beside the [`Model`] of the
//! guest, which knows no host. For every exchange the target works out
//! whether the pager must accept the reply that it got, and with which
//! error it must refuse it otherwise: see
//! [`Dishonest::refusal`](crate::dishonest::Dishonest::refusal).
//!
//! # What is checked
//!
//! * **As long as every reply is accepted**, the VM is where the model
//!   is after each instruction, as in the target `vm`: an edit that the
//!   pager must accept changes nothing for the guest.
//! * **A manifest that is refused** refuses the start, with the error of
//!   the reply. The VM is then one that was not started, and the next
//!   start is judged the same way.
//! * **A reply that is refused during the run** stops the guest, at that
//!   instruction and at no later one:
//!
//!   * the exchange that was refused is the last one of the session: the
//!     host is told nothing after a stop, and no exit request reaches it;
//!   * the cause and the detail are those of the documentation, for the
//!     access that could not be served: the fetch of the instruction with
//!     its address, a load or a store with the address after the
//!     instruction, a system call with its number;
//!   * [`Vm::refusal`](vanadium_rs::vm::Vm::refusal) is the error of the
//!     reply;
//!   * the registers are those before the instruction, the program
//!     counter is where the interpreter leaves it, and `a0` is 0 after a
//!     call that answers yes or no;
//!   * what the host was sent is the start of what the honest run sends,
//!     and the debug text is what was printed before the instruction;
//!   * the verdict does not say exited, and the next call of `run` gives
//!     it again without an exchange;
//!   * a reset then makes the VM one that was never started, whatever
//!     the refusal left in the pager, and a start on an honest host gives
//!     the honest run, to its end.
//!
//! * **The reply to the exit request** is not read: the guest has ended
//!   with its code, whatever the host answers.
//! * **What a receive gets** is the host's to choose. A lie on a receive
//!   is a transport error or a reply that is longer than what was asked
//!   for, which stop the guest; other bytes would be another honest run.
//!
//! With the bit 7 of the first byte of the input the platform is one that
//! reports any length ([`AnyLength`](crate::lengths::AnyLength)): a reply
//! that is longer than the buffer of the device reaches the pager as a
//! length, and must be refused with `Response`.

use vanadium_rs::cpu::{Trap, reg};
use vanadium_rs::halt::Outcome;
use vanadium_rs::pager::PagerError;
use vanadium_rs::wire::SectionId;

use crate::dishonest::{Edit, Kind};
use crate::guest::{Feed, Guest, RECORD, Shape};
use crate::input::Input;
use crate::memory::page_of;
use crate::model::{Access, Model};
use crate::vm::{Device, Exchange, Lie, STEPS, WORK};

/// Number of lies of an input.
pub const LIES: usize = 3;

/// Size of the header of an input: see [`run_with_stats`].
pub const HEADER: usize = 4 + LIES * RECORD;

/// The numbers of the calls that answer yes or no in `a0`: a send, and
/// the three calls of a hash.
const YES_OR_NO: [u32; 4] = [20, 10, 11, 12];

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// As the honest run: with this outcome, or cut while it ran.
    Honest(Outcome),
    /// The guest was stopped on a reply that the pager refused with this
    /// error.
    Stopped(Trap, PagerError),
}

/// Counts of what a session did: for the seeds and the report, not for
/// the checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Records of the input that became code.
    pub records: usize,
    /// Instructions that the model executed.
    pub steps: u32,
    /// Starts that the host made the VM refuse.
    pub refused_starts: usize,
    /// Replies that the host spoiled and that the pager had to accept.
    pub accepted: usize,
    /// Exchanges of the session.
    pub exchanges: usize,
    /// How it ended.
    pub end: End,
}

/// Reads one lie: its class, the low byte of its rank, and an edit.
fn lie(input: &mut Input<'_>, high: u8) -> Option<Lie> {
    let [class, index, action, a0, a1, b] = input.array::<RECORD>()?;
    Some(Lie {
        class,
        index: u16::from(high & 3) << 8 | u16::from(index),
        edit: Edit {
            action,
            a: usize::from(u16::from_le_bytes([a0, a1])),
            b,
        },
    })
}

/// The registers, the verdict and the host of a guest that was stopped
/// at the instruction that `model` executed last, on the exchange
/// `refused`, which the pager had to refuse with `error`.
fn stopped<const C: usize, const S: usize, const D: usize>(
    device: &mut Device<C, S, D>,
    model: &Model,
    before: &Model,
    refused: &Exchange,
    error: PagerError,
) -> Trap {
    let outcome = device.outcome();
    let Outcome::Trap(trap, detail) = outcome else {
        panic!("{refused:?} was refused with {error:?} and the run is {outcome:?}");
    };
    let step = model.last;
    let layout = device.layout();
    let code_page = |addr| layout.section(addr) == Some(SectionId::Code);

    // The registers before the instruction, and what a refusal leaves of
    // it: the program counter after an instruction that was fetched, and
    // the 0 of a call that answers yes or no.
    let mut cpu = before.cpu.clone();
    match trap {
        Trap::Fetch => {
            assert_eq!(detail, step.pc, "the detail of a fetch");
            // A fetch asks for the code, and for nothing else.
            let pages = [page_of(step.pc), page_of(step.pc.wrapping_add(2))];
            assert!(
                matches!(refused.kind, Kind::Page(addr) if code_page(addr) && pages.contains(&addr)),
                "{:?} stopped the fetch at {:#x}",
                refused.kind,
                step.pc
            );
        }
        Trap::Load | Trap::Store => {
            let access = match trap {
                Trap::Load => Access::Load,
                _ => Access::Store,
            };
            assert_eq!(step.access, access, "the cause is {trap:?}");
            assert_eq!(detail, step.after, "the detail of an access");
            assert!(
                matches!(refused.kind, Kind::Page(_) | Kind::Commit(_)),
                "{:?} stopped an access",
                refused.kind
            );
            cpu.pc = step.after;
        }
        Trap::Syscall => {
            let Access::Call(number) = step.access else {
                panic!("a call was stopped at {step:?}");
            };
            assert_eq!(detail, number, "the detail of a call");
            cpu.pc = step.after;
            if YES_OR_NO.contains(&number) {
                cpu.regs[reg::A0] = 0;
            }
        }
        trap => panic!("{error:?} is no reason for {trap:?}"),
    }
    assert_eq!(device.cpu(), &cpu, "the processor of a stopped guest");
    assert_eq!(device.refusal(), Some(error), "the refusal");

    // What the host was told: the start of what the honest run tells it,
    // with nothing of the instructions after this one, and no exit.
    let events = device.events();
    assert!(events.len() >= before.events().len());
    assert!(
        model.events().starts_with(&events),
        "the host was told something else than the honest run"
    );
    device.host_agrees();
    assert!(device.debug_text() == before.debug(), "the debug text");

    // Nothing more, with or without a budget.
    assert_eq!(device.run(Some(1)), outcome);
    assert_eq!(device.run(None), outcome);
    assert!(device.take_log().is_empty());
    trap
}

/// After a stop: a reset, a start on an honest host, and the honest run
/// of `guest`, to its end or to the bound of a run.
fn relaunch<const C: usize, const S: usize, const D: usize>(
    device: &mut Device<C, S, D>,
    guest: &Guest,
) {
    device.be_honest();
    device.reset();
    device.start().expect("an honest start after a stop");
    let mut model = Model::new(guest);
    model.run(STEPS, WORK);
    device.run(match model.outcome() {
        Outcome::Running => Some(model.steps()),
        _ => None,
    });
    device.agrees_with(&model);
}

/// The session of a guest with a host that lies as `lies` say: see the
/// [module documentation](self).
fn check<const C: usize, const S: usize, const D: usize>(
    guest: &Guest,
    lies: Vec<Lie>,
    raw: &[u8],
) -> Stats {
    let mut device = Device::<C, S, D>::new(guest, lies, raw);
    let mut stats = Stats {
        records: guest.records,
        steps: 0,
        refused_starts: 0,
        accepted: 0,
        exchanges: 0,
        end: End::Honest(Outcome::Running),
    };

    // A start that is refused used one lie up.
    while device.start().is_err() {
        stats.refused_starts += 1;
        assert!(stats.refused_starts <= LIES, "an honest start is refused");
    }

    let mut model = Model::new(guest);
    let mut before = Model::new(guest);
    while model.outcome() == Outcome::Running && model.steps() < STEPS && model.work() < WORK {
        model.step();
        device.run(Some(1));
        let log = device.take_log();
        // The reply to the exit request is not read.
        let read = |exchange: &&Exchange| !matches!(exchange.kind, Kind::Exit(_));
        let refused = log
            .iter()
            .filter(read)
            .find_map(|exchange| Some((exchange, exchange.refusal?)));
        if let Some((exchange, error)) = refused {
            let last = log.last().expect("an exchange was refused");
            assert!(
                std::ptr::eq(exchange, last),
                "{:?} came after a reply that was refused",
                last.kind
            );
            let trap = stopped(&mut device, &model, &before, exchange, error);
            stats.end = End::Stopped(trap, error);
            stats.steps = model.steps();
            relaunch(&mut device, guest);
            stats.exchanges = device.exchanges();
            return stats;
        }
        device.agrees_with(&model);
        before.step();
    }
    stats.end = End::Honest(model.outcome());
    stats.steps = model.steps();
    if model.outcome() != Outcome::Running {
        device.run(None);
        device.agrees_with(&model);
    }
    stats.exchanges = device.exchanges();
    stats.accepted = device.lies_accepted();
    stats
}

/// Runs the session that `data` describes: four bytes, [`LIES`] lies of
/// six bytes, then the [records](crate::guest::Record) of the guest.
///
/// | Byte | Field |
/// |---|---|
/// | 0 | the [shape](Shape) of the guest: the caches, the application, the entry point; bit 7: the platform reports the length that the host claims |
/// | 1 | seed of the initialized data, and of what the guest receives |
/// | 2 | how the host answers the receives: see [`Feed`] |
/// | 3 | two bits for each lie: the high bits of its rank |
/// | 4 + 6 *i* | the class of lie *i*: see [`Lie`] |
/// | 5 + 6 *i* | the low byte of its rank among the exchanges of its class |
/// | 6 + 6 *i* | the action of its edit |
/// | 7 + 6 *i*, two bytes, and 9 + 6 *i* | the parameters `a` and `b` of the edit |
pub fn run_with_stats(data: &[u8]) -> Option<Stats> {
    let mut input = Input::new(data);
    let [shape, seed, plan, ranks] = input.array::<4>()?;
    let mut lies = Vec::with_capacity(LIES);
    for index in 0..LIES {
        lies.push(lie(&mut input, ranks >> (2 * index))?);
    }
    let shape = Shape(shape);
    let guest = Guest::build(shape, seed, Feed { seed, plan }, &mut input);
    Some(match shape.small_caches() {
        true => check::<1, 1, 1>(&guest, lies, data),
        false => check::<3, 2, 2>(&guest, lies, data),
    })
}

/// The target: see the [module documentation](self).
pub fn run(data: &[u8]) {
    run_with_stats(data);
}
