// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary guests and arbitrary replies, seeded: whatever the guest
//! executes and whatever the host answers, the VM does not panic, a run
//! ends as an exit that the host was told of or as a stop that it was
//! not, and a host that lies does not make another exit of it.
//!
//! [`World::run_with`] checks every verdict against the hardened answers,
//! the flow signature and what the host was told.

use super::*;
use crate::cpu::Width;
use crate::cpu::reg::{A2, A3, A4, S0, S1, SP};
use crate::platform::TransportError;

/// The registers that the guests of these tests keep addresses in: of
/// the data, of its last page, of the code, of the stack, and of
/// anywhere. `sp` is the sixth.
const BASES: [usize; 6] = [S0, S1, A2, A3, A4, SP];

/// A guest of 250 instructions that mostly are instructions: loads,
/// stores and calls around the sections and their ends, short jumps both
/// ways, arithmetic, and some words that are anything.
fn guest(rng: &mut Rng) -> Vec<u32> {
    let anywhere = rng.word();
    let mut words = [
        asm::li(S0, 0x2_0000),
        asm::li(S1, 0x2_0f00),
        asm::li(A2, ENTRY),
        asm::li(A3, 0x7fff_f000),
        asm::li(A4, anywhere),
    ]
    .concat();
    let widths = [Width::Byte, Width::Half, Width::Word];
    let register = |rng: &mut Rng| rng.below(32);
    let offset = |rng: &mut Rng| rng.below(320) as i32 - 64;
    while words.len() < 250 {
        let base = rng.pick(&BASES);
        match rng.below(20) {
            0..=3 => {
                let from = register(rng);
                words.push(asm::store(rng.pick(&widths), from, base, offset(rng)));
            }
            4..=6 => {
                let to = register(rng);
                words.push(asm::load(rng.pick(&widths), to, base, offset(rng)));
            }
            // An address moves by a few pages.
            7 | 8 => {
                let pages = rng.below(9) as i32 - 4;
                words.push(asm::addi(base, base, pages * 256));
            }
            // A call, of upstream's or not, on a buffer near an address.
            9..=11 => {
                let call = match rng.below(12) {
                    0 => number::EXIT,
                    1..=3 => number::SEND,
                    4..=6 => number::RECV,
                    7 => number::HOST_ADD,
                    8 | 9 => number::REVERSE,
                    _ => rng.below(40) as u32,
                };
                let size = match rng.below(6) {
                    0 => rng.word(),
                    1 => 500 + rng.below(30) as i32 as u32,
                    _ => rng.below(300) as u32,
                };
                words.push(asm::addi(A0, base, offset(rng)));
                words.extend(asm::li(A1, size));
                words.push(asm::addi(T0, 0, call as i32));
                words.push(asm::ECALL);
            }
            12 | 13 => {
                let (rs1, rs2) = (register(rng), register(rng));
                let offset = (rng.below(16) as i32 - 6) * 4;
                words.push(asm::branch(rng.pick(&[0, 1, 4, 5, 6, 7]), rs1, rs2, offset));
            }
            14 => words.push(asm::jal(rng.below(2), (rng.below(12) as i32 - 3) * 4)),
            15 => words.push(asm::jalr(rng.below(2), base, offset(rng) & !1)),
            16 | 17 => {
                let (rd, rs1, rs2) = (register(rng), register(rng), register(rng));
                let funct7 = rng.pick(&[0, 0, 1, 0x20]);
                words.push(asm::r_type(funct7, rs2, rs1, rng.below(8) as u32, rd));
            }
            18 => words.push(rng.word()),
            _ => {
                // Two 16-bit words: compressed instructions, or not.
                let low = rng.word() & 0xffff;
                let low = if low & 3 == 3 { low & !1 } else { low };
                words.push(rng.word() << 16 | low);
            }
        }
    }
    words
}

/// The refusals that only a host that lies or fails brings on, and those
/// that say the VM itself is in no state to serve.
fn blames_the_host(refusal: PagerError) -> bool {
    !matches!(
        refusal,
        PagerError::OutOfSection
            | PagerError::ReadOnly
            | PagerError::NotExecutable
            | PagerError::PageBoundary
            | PagerError::Misaligned
            | PagerError::TooLong
    )
}

/// A reply that is not the honest one, most of the time: `honest`
/// changed, cut or grown, an earlier reply, bytes of any length, or a
/// failure of the exchange.
fn lie(rng: &mut Rng, honest: Reply, earlier: &[Vec<u8>]) -> Reply {
    let honest = honest.unwrap_or_default();
    match rng.below(9) {
        0 => Err(TransportError),
        1 => Ok(rng.up_to(1400)),
        2 if !honest.is_empty() => {
            let mut reply = honest;
            for _ in 0..1 + rng.below(3) {
                let bit = rng.below(8 * reply.len());
                reply[bit / 8] ^= 1 << (bit % 8);
            }
            Ok(reply)
        }
        3 if !honest.is_empty() => {
            let mut reply = honest;
            reply.truncate(rng.below(reply.len()));
            Ok(reply)
        }
        4 => {
            let more = rng.up_to(40);
            Ok([honest, more].concat())
        }
        5 | 6 if !earlier.is_empty() => Ok(rng.pick(&[0, 1, 2]).min(earlier.len() - 1))
            .map(|back| earlier[earlier.len() - 1 - back].clone()),
        7 if !earlier.is_empty() => Ok(earlier[rng.below(earlier.len())].clone()),
        // The right length, and other bytes.
        _ => Ok(rng.bytes(honest.len())),
    }
}

/// The host of `world` lies from its exchange number `from` on, counted
/// from the manifest: to that one, and then to each with one chance in
/// `rarely`.
///
/// The answer counts the lies that a device has to refuse: a reply that
/// is not the honest one, to a request other than the exit, whose reply
/// the device does not read.
fn lies_from<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    seed: u64,
    from: usize,
    rarely: usize,
) -> Rc<Cell<usize>> {
    let told = Rc::new(Cell::new(0));
    let (mut rng, mut index, count) = (Rng(seed), 0, Rc::clone(&told));
    let mut earlier: Vec<Vec<u8>> = Vec::new();
    world.tamper(move |request, honest| {
        let exchange = index;
        index += 1;
        let kept = honest.clone().unwrap_or_default();
        let lying = exchange == from || (exchange > from && rng.below(rarely) == 0);
        let reply = match lying {
            true => lie(&mut rng, honest.clone(), &earlier),
            false => honest.clone(),
        };
        let read = !matches!(Request::parse(request), Ok(Request::Exit { .. }));
        if read && reply != honest {
            count.set(count.get() + 1);
        }
        earlier.push(kept);
        reply
    });
    told
}

/// Guests of any kind on an honest host: each ends, is stopped or is
/// still running when its budget is spent, the host is never the reason
/// of a stop, and a run in slices ends the same way.
#[test]
fn arbitrary_guests_end_or_are_stopped() {
    fn run<const C: usize, const S: usize, const D: usize>(
        seed: u64,
        slices: bool,
    ) -> (Outcome, Cpu, Vec<Vec<u8>>) {
        let mut rng = Rng(seed);
        let program = guest(&mut rng);
        let input = rng.up_to(900);
        let mut world: World<C, S, D> = World::new(&program);
        world.feed(&input);

        let mut left = 2000;
        let outcome = loop {
            let budget = match slices {
                true => (1 + rng.below(200) as u32).min(left),
                false => left,
            };
            left -= budget;
            match world.run(Some(budget)) {
                Outcome::Running if left > 0 => {}
                outcome => break outcome,
            }
        };
        assert_ne!(outcome, Outcome::NotStarted);
        if let Some(refusal) = world.vm.refusal() {
            assert!(!blames_the_host(refusal), "seed {seed}: {refusal:?}");
            assert!(matches!(outcome, Outcome::Trap(..)), "seed {seed}");
        }
        if let Outcome::Trap(Trap::Fetch, detail) = outcome {
            assert_eq!(world.vm.cpu().pc, detail, "seed {seed}");
        }
        if outcome != Outcome::Running {
            world.assert_ended(outcome);
        }
        let requests = world.host.borrow().requests.clone();
        (outcome, world.vm.cpu().clone(), requests)
    }

    let (mut exits, mut stops, mut running) = (0, 0, 0);
    for seed in 0..2000 {
        let whole = match seed % 3 {
            0 => run::<4, 4, 4>(seed, false),
            1 => run::<1, 1, 1>(seed, false),
            _ => run::<2, 3, 5>(seed, false),
        };
        match whole.0 {
            Outcome::Exit(_) => exits += 1,
            Outcome::Trap(..) => stops += 1,
            _ => running += 1,
        }
        if seed % 4 == 0 {
            let sliced = match seed % 3 {
                0 => run::<4, 4, 4>(seed, true),
                1 => run::<1, 1, 1>(seed, true),
                _ => run::<2, 3, 5>(seed, true),
            };
            assert_eq!(sliced, whole, "seed {seed}");
        }
    }
    // The guests are of the three kinds.
    assert!(
        exits > 20 && stops > 200 && running > 20,
        "{exits} exits, {stops} stops, {running} running"
    );
}

/// A guest whose result does not depend on what it receives, on a host
/// that lies from any exchange on: the run ends as the honest one does,
/// with the same bytes sent, or the guest is stopped. It never exits
/// with anything else, and it does not exit at all once the host has
/// told it one lie.
#[test]
fn a_host_that_lies_stops_the_guest_or_changes_nothing() {
    /// How many exchanges the honest run is, and what the guest sends.
    fn honest<const C: usize, const S: usize, const D: usize>() -> (usize, Vec<Vec<u8>>) {
        let mut world: World<C, S, D> = World::new(&WALK);
        assert_eq!(world.end(), Outcome::Exit(WALK_EXIT));
        (world.requests(), world.sent())
    }

    /// Whether the guest exited, and whether the host lied to it.
    fn run<const C: usize, const S: usize, const D: usize>(
        seed: u64,
        honest: &(usize, Vec<Vec<u8>>),
    ) -> (bool, bool) {
        let mut rng = Rng(seed);
        let from = rng.below(honest.0);
        let rarely = rng.pick(&[1, 3, 20, usize::MAX]);
        let mut world: World<C, S, D> = World::unstarted(&WALK);
        let told = lies_from(&mut world, seed, from, rarely);
        if world.start().is_err() {
            assert_eq!(from, 0, "seed {seed}: the start was refused");
            assert_eq!(world.end(), Outcome::NotStarted);
            return (false, true);
        }
        match world.end() {
            Outcome::Exit(code) => {
                assert_eq!(code, WALK_EXIT, "seed {seed}");
                assert_eq!(world.sent(), honest.1, "seed {seed}");
                assert_eq!(told.get(), 0, "seed {seed}: an exit after a lie");
                (true, false)
            }
            outcome @ Outcome::Trap(..) => {
                // The host is the reason: it lied once, and was asked
                // for nothing after that.
                let refusal = world.vm.refusal().expect("a refusal of the pager");
                assert!(blames_the_host(refusal), "seed {seed}: {refusal:?}");
                assert_eq!(told.get(), 1, "seed {seed}");
                world.host.borrow_mut().tamper = None;
                world.assert_ended(outcome);
                (false, true)
            }
            outcome => panic!("seed {seed}: {outcome:?}"),
        }
    }

    let honest = (
        honest::<4, 4, 4>(),
        honest::<1, 1, 1>(),
        honest::<2, 3, 5>(),
    );
    let (mut exits, mut lies) = (0, 0);
    for seed in 0..2000 {
        let (exited, lied) = match seed % 3 {
            0 => run::<4, 4, 4>(seed, &honest.0),
            1 => run::<1, 1, 1>(seed, &honest.1),
            _ => run::<2, 3, 5>(seed, &honest.2),
        };
        exits += usize::from(exited);
        lies += usize::from(lied);
    }
    // Nearly every host lied; the others changed the reply to the exit
    // request, or replied with the honest reply by chance.
    assert_eq!(exits + lies, 2000);
    assert!(lies > 1800, "{lies} hosts lied");
}

/// Guests of any kind on a host that lies: no panic, and every verdict
/// holds together.
#[test]
fn arbitrary_guests_on_a_host_that_lies_never_panic() {
    fn run<const C: usize, const S: usize, const D: usize>(seed: u64) {
        let mut rng = Rng(seed ^ 0x11e5);
        let program = match rng.below(4) {
            0 => Vec::from(ECHO),
            _ => guest(&mut rng),
        };
        let input = rng.up_to(900);
        let mut world: World<C, S, D> = World::unstarted(&program);
        world.feed(&input);
        let rarely = rng.pick(&[1, 2, 5, 30]);
        lies_from(&mut world, seed, rng.below(30), rarely);
        if world.start().is_err() {
            assert_eq!(world.end(), Outcome::NotStarted);
            return;
        }
        let outcome = world.run(Some(2000));
        if outcome != Outcome::Running {
            world.host.borrow_mut().tamper = None;
            world.assert_ended(outcome);
        }
    }

    for seed in 0..2000 {
        match seed % 3 {
            0 => run::<4, 4, 4>(seed),
            1 => run::<1, 1, 1>(seed),
            _ => run::<2, 3, 5>(seed),
        }
    }
}
