// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A host that answers anything: random bytes of any length, honest
//! replies with bits changed, cut or extended, replies to other requests,
//! well-formed pages and proofs of random content.
//!
//! Whatever it answers, to any exchange:
//!
//! * nothing panics, and nothing looks like a fault to the glitch handler;
//! * what the pager accepts is what the honest host would have answered,
//!   the bytes of a receive apart, which are the host's to choose, and
//!   the spelling of the side of a node of a proof, where every byte but
//!   `L` means right;
//! * the cache only ever holds what the guest put in its memory: a
//!   refused reply changes no slot, and one that is refused before
//!   anything else happened changes nothing at all.

use super::*;
use crate::wire::Command;

/// What became of one exchange with the arbitrary host.
struct Exchange {
    command: Command,
    kind: &'static str,
    /// The reply that was sent says what the honest one says.
    honest: bool,
    reply: Reply,
}

/// A reply with the sides of the nodes of its proof spelled `L` or `R`: a
/// proof reads any byte that is not `L` as right, as upstream's does. The
/// proof is after the page in the reply to a page request, and is the
/// whole reply to a commit.
fn spelled(request: &[u8], reply: &Reply) -> Reply {
    let mut reply = reply.clone()?;
    let proof = if commits(request) { 0 } else { 292 };
    for side in reply.iter_mut().skip(proof + 1).step_by(33) {
        if *side != b'L' {
            *side = b'R';
        }
    }
    Ok(reply)
}

/// How many arbitrary replies each kind of exchange got, and how many of
/// them the pager refused.
#[derive(Default)]
struct Tally {
    arbitrary: BTreeMap<&'static str, usize>,
    refused: usize,
    accepted_receives: usize,
    stopped: usize,
}

/// The kind of a request, for the tally.
fn kind(request: &[u8]) -> &'static str {
    match Request::parse(request) {
        Ok(Request::RequestManifest) => "manifest",
        Ok(Request::RequestPage { addr }) if addr < 0x2_0000 => "page of the code",
        Ok(Request::RequestPage { addr }) if addr < 0x7000_0000 => "page of the data",
        Ok(Request::RequestPage { .. }) => "page of the stack",
        Ok(Request::CommitPage { entry, .. }) if entry.counter == 1 => "first commit",
        Ok(Request::CommitPage { .. }) => "later commit",
        Ok(Request::SendBuffer { .. }) => "send",
        Ok(Request::RecvBuffer { .. }) => "receive",
        Ok(Request::Exit { .. }) => "exit",
        Ok(Request::Fatal) => "fatal",
        Err(_) => panic!("the device sent a request that does not parse"),
    }
}

/// A proof of `nodes` nodes of random content, well formed.
fn random_proof(rng: &mut Rng, nodes: usize) -> Vec<u8> {
    let mut proof = vec![nodes as u8];
    for _ in 0..nodes {
        proof.push(rng.pick(b"LRLR\0x"));
        proof.extend(rng.bytes(32));
    }
    proof
}

/// Anything that a host could answer instead of `honest`. `seen` are
/// honest replies to earlier requests.
fn arbitrary_reply(rng: &mut Rng, honest: &Reply, seen: &[Vec<u8>]) -> Reply {
    let honest = honest.clone().unwrap_or_default();
    let mut reply = honest.clone();
    match rng.below(14) {
        0 => return Err(TransportError),
        // Random bytes, of any length that a transport could give, and
        // of the lengths that mean something.
        1 => {
            let len = rng.below(1400);
            reply = rng.bytes(len);
        }
        2 => {
            let lengths = [
                0, 1, 2, 33, 34, 67, 159, 160, 161, 256, 291, 292, 293, 325, 326,
            ];
            let len = rng.pick(&lengths);
            reply = rng.bytes(len);
        }
        3 => {
            let len = rng.pick(&[1348, 1349, 1350, 1382, 2000]);
            reply = rng.bytes(len);
        }
        // The honest reply, damaged.
        4 | 5 => {
            for _ in 0..1 + rng.below(3) {
                if !reply.is_empty() {
                    let bit = rng.below(8 * reply.len());
                    reply[bit / 8] ^= 1 << (bit % 8);
                }
            }
        }
        6 => reply.truncate(rng.below(reply.len() + 1)),
        7 => {
            let more = 1 + rng.below(40);
            reply.extend(rng.bytes(more));
        }
        8 => {
            if !reply.is_empty() {
                let start = rng.below(reply.len());
                let end = (start + 1 + rng.below(40)).min(reply.len());
                let noise = rng.bytes(end - start);
                reply[start..end].copy_from_slice(&noise);
            }
        }
        // Its count of nodes, wherever that is.
        9 => {
            let at = rng.pick(&[0, 292]);
            if let Some(count) = reply.get_mut(at) {
                *count = rng.pick(&[0, 1, 2, 3, 31, 32, 33, 255]);
            }
        }
        // The honest reply to another request.
        10 | 11 => {
            if !seen.is_empty() {
                reply = seen[rng.below(seen.len())].clone();
            }
        }
        // A well-formed page, with or without a well-formed proof.
        12 => {
            reply = rng.bytes(292);
            if rng.below(2) == 0 {
                reply[256..260].copy_from_slice(&[0; 4]);
            }
            if rng.below(3) != 0 {
                let nodes = rng.below(33);
                reply.extend(random_proof(rng, nodes));
            }
        }
        // A well-formed proof.
        _ => {
            let nodes = rng.below(33);
            reply = random_proof(rng, nodes);
        }
    }
    Ok(reply)
}

/// Makes the host of `world` answer one exchange in two with anything,
/// and returns the record of what it answers. One commit in forty only: a
/// commit that is refused ends the run.
fn arbitrary_host<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    seed: u64,
) -> Rc<RefCell<Vec<Exchange>>> {
    let log = Rc::new(RefCell::new(Vec::new()));
    let record = Rc::clone(&log);
    let mut rng = Rng(seed);
    let mut seen: Vec<Vec<u8>> = Vec::new();
    world.tamper(move |request, honest| {
        let odds = if commits(request) { 40 } else { 2 };
        let reply = match rng.below(odds) {
            0 => arbitrary_reply(&mut rng, &honest, &seen),
            _ => honest.clone(),
        };
        if let Ok(honest) = &honest {
            seen.push(honest.clone());
        }
        let command = u16::from_le_bytes([request[0], request[1]]);
        record.borrow_mut().push(Exchange {
            command: Command::from_id(command).unwrap(),
            kind: kind(request),
            honest: spelled(request, &reply) == spelled(request, &honest),
            reply: reply.clone(),
        });
        reply
    });
    log
}

/// Did the host cause this refusal? The others are the guest's doing.
fn of_the_host(error: PagerError) -> bool {
    use PagerError::*;
    matches!(error, Transport | Response | Mac | Counter | Proof)
}

/// One operation of the guest against the arbitrary host, and everything
/// that must hold after it.
fn arbitrary_step<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    rng: &mut Rng,
    log: &RefCell<Vec<Exchange>>,
    tally: &mut Tally,
) {
    let before = world.snapshot();
    log.borrow_mut().clear();
    let addr = session::address(rng);
    let width = rng.pick(&[Width::Byte, Width::Half, Width::Word]);
    // What is written is in one page: it is written whole or not at all.
    let room = 0x100 - (addr & 0xff) as usize;

    // The outcome, without what it carries, and whether the host is why.
    let outcome: Result<(), PagerError> = match rng.below(14) {
        0 | 1 => {
            let loaded = world.load(addr, width);
            if !loaded.is_err_and(of_the_host) {
                assert_eq!(loaded, world.model.load(addr, width));
            }
            loaded.map(drop)
        }
        2 | 3 => {
            let value = rng.word();
            let stored = world.store(addr, width, value);
            if !stored.is_err_and(of_the_host) {
                assert_eq!(stored, world.model.store(addr, width, value));
            }
            stored
        }
        4 | 5 => {
            let pc = addr & !1;
            let fetched = world.fetch(pc);
            if !fetched.is_err_and(of_the_host) {
                assert_eq!(fetched, world.model.fetch(pc));
            }
            fetched.map(drop)
        }
        6 => {
            let len = rng.below(700);
            let (bytes, read) = world.read(addr, len);
            if !read.is_err_and(of_the_host) {
                let (expected, outcome) = world.model.read(addr, len);
                assert_eq!(read, outcome);
                assert!(bytes[..expected.len()] == expected[..]);
            }
            read
        }
        7 => {
            let len = rng.below(room + 1);
            let bytes = rng.bytes(len);
            let written = world.write(addr, &bytes);
            if !written.is_err_and(of_the_host) {
                assert_eq!(written, world.model.write(addr, &bytes));
            }
            written
        }
        8 => {
            let size = rng.below(560) as u32;
            let messages = world.host.borrow().sent.len();
            let sent = world.send(addr, size);
            let (expected, readable) = world.model.read(addr, size as usize);
            match sent {
                Ok(()) => assert!(world.host.borrow().sent[messages] == expected),
                Err(PagerError::TooLong) => assert!(size > 512),
                Err(error) if of_the_host(error) => {}
                Err(error) => assert_eq!(Err(error), readable),
            }
            if sent.is_err_and(|error| !of_the_host(error)) {
                assert_eq!(
                    world.host.borrow().sent.len(),
                    messages,
                    "sent all the same"
                );
            }
            sent
        }
        9 | 10 => {
            let size = rng.below(room + 1) as u32;
            let received = world.receive(addr, size);
            // What came, if the reply to the receive was taken.
            let log = log.borrow();
            let came = match log.first().map(|exchange| &exchange.reply) {
                Some(Ok(bytes)) if bytes.len() <= size as usize => Some(bytes.clone()),
                _ => None,
            };
            drop(log);
            match (received, came) {
                (Ok(count), Some(bytes)) => {
                    assert_eq!(count as usize, bytes.len());
                    assert_eq!(world.model.write(addr, &bytes), Ok(()));
                    tally.accepted_receives += 1;
                }
                (Err(error), Some(bytes)) if !of_the_host(error) => {
                    assert_eq!(world.model.write(addr, &bytes), Err(error));
                }
                (Err(error), _) => assert!(of_the_host(error), "{error:?}"),
                (Ok(_), None) => panic!("a receive without a reply"),
            }
            received.map(drop)
        }
        11 => world.pager.report_exit(&mut world.platform, rng.word()),
        12 => world.pager.report_fatal(&mut world.platform),
        _ => {
            assert_eq!(world.start(), Err(PagerError::AlreadyStarted));
            Ok(())
        }
    };

    let log = log.borrow();
    for exchange in log.iter().filter(|exchange| !exchange.honest) {
        *tally.arbitrary.entry(exchange.kind).or_default() += 1;
    }

    // What was accepted was honest. A reply is accepted unless it is the
    // last one of an operation that the host made fail.
    let accepted = match outcome {
        Err(error) if of_the_host(error) => log.len().saturating_sub(1),
        _ => log.len(),
    };
    for exchange in log.iter().take(accepted) {
        let receive = exchange.command == Command::RecvBuffer;
        assert!(exchange.honest || receive, "accepted: {:?}", exchange.reply);
    }
    // A refusal of the host is the refusal of the last reply, which was
    // not the honest one. A reply that is too long for what a receive
    // asked is refused too, and the guest's refusals need no exchange.
    if let Err(error) = outcome
        && of_the_host(error)
    {
        tally.refused += 1;
        let last = log
            .last()
            .expect("a refusal of the host without an exchange");
        assert!(!last.honest, "{error:?} for an honest reply");
    }

    // The cache holds what the guest put in its memory, and nothing else.
    world.check_cache();
    match world.state() {
        RUNNING => world.check(),
        STOPPED => {
            // Only a commit that was sent stops the pager.
            let last = log.last().expect("stopped without an exchange");
            assert_eq!(last.command, Command::CommitPage);
            assert!(outcome.is_err_and(of_the_host));
            tally.stopped += 1;
        }
        state => panic!("state {state:#x}"),
    }
    // A reply that is refused with nothing accepted before it changes
    // nothing, but the generator that picked a slot, and the state if it
    // was the reply to a commit. Nor does what needs no exchange.
    let refused_at_once = outcome.is_err_and(of_the_host) && log.len() == 1;
    if refused_at_once || (outcome.is_err() && log.is_empty()) {
        let before = Snapshot {
            lfsr: world.pager.lfsr,
            state: world.state(),
            ..before
        };
        world.assert_unchanged(&before);
    }
}

impl<const C: usize, const S: usize, const D: usize> World<C, S, D> {
    /// Each cache is sorted and holds a page once, of its section, with
    /// the content that the model has: what holds whatever the host did.
    #[track_caller]
    fn check_cache(&self) {
        for section in SectionId::ALL {
            let slots = self.pager.caches.of(section);
            let addresses: Vec<u32> = slots.iter().map(|slot| slot.addr.get()).collect();
            assert!(addresses.is_sorted(), "{section:?}: {addresses:x?}");
            for (index, slot) in slots.iter().enumerate() {
                let addr = slot.addr.get();
                if addr == FREE {
                    continue;
                }
                assert!(
                    index == 0 || addresses[index - 1] != addr,
                    "{addr:#x} twice"
                );
                assert_eq!(self.model.section(addr), Some(section), "{addr:#x}");
                assert!(slot.data == self.model.page(addr), "content of {addr:#x}");
            }
        }
    }
}

/// A run against the arbitrary host: a few honest operations first, so
/// that the caches are full and pages are committed, then operations
/// until the pager stops.
fn arbitrary_run<const C: usize, const S: usize, const D: usize>(seed: u64, tally: &mut Tally) {
    let mut world: World<C, S, D> = World::new(Layout::DEFAULT);
    let mut rng = Rng(seed);
    for _ in 0..rng.below(40) {
        session::step(&mut world, &mut rng);
    }
    let fed = rng.below(600);
    world.host.borrow_mut().feed.extend(rng.bytes(fed));
    world.check();

    let log = arbitrary_host(&mut world, seed ^ 0x5555_5555_5555_5555);
    for _ in 0..80 {
        arbitrary_step(&mut world, &mut rng, &log, tally);
        if world.state() != RUNNING {
            break;
        }
    }
}

/// Runs against the arbitrary host with caches of one size: thousands of
/// arbitrary replies, to every exchange of a running pager.
fn arbitrary_runs<const C: usize, const S: usize, const D: usize>(seed: u64) {
    let mut tally = Tally::default();
    for run in 0..300 {
        arbitrary_run::<C, S, D>(seed + run, &mut tally);
    }
    std::println!(
        "{C}, {S} and {D} slots: arbitrary replies: {:?}, {} refusals, {} receives accepted, \
         {} runs stopped",
        tally.arbitrary,
        tally.refused,
        tally.accepted_receives,
        tally.stopped
    );
    let total: usize = tally.arbitrary.values().sum();
    assert!(total > 3_000, "{total} arbitrary replies");
    let kinds = [
        "page of the code",
        "page of the data",
        "page of the stack",
        "first commit",
        "later commit",
        "send",
        "receive",
        "exit",
        "fatal",
    ];
    for kind in kinds {
        let replies = tally.arbitrary.get(kind).copied().unwrap_or(0);
        assert!(replies > 30, "{kind}: {replies}");
    }
    assert!(tally.refused > 2_500, "{} refusals", tally.refused);
    assert!(tally.accepted_receives > 300);
    assert!(tally.stopped > 50, "{} runs stopped", tally.stopped);
}

#[test]
fn arbitrary_replies_are_refused_and_leave_the_cache_alone() {
    arbitrary_runs::<4, 4, 4>(0x6172_6269_7472_6172);
}

#[test]
fn arbitrary_replies_are_refused_with_one_slot_a_cache() {
    arbitrary_runs::<1, 1, 1>(0x6f6e_6520_736c_6f74);
}

#[test]
fn arbitrary_replies_are_refused_with_caches_of_several_sizes() {
    arbitrary_runs::<2, 3, 2>(0x7365_7665_7261_6c20);
}

/// The same for the first exchange of all: the manifest. A start is
/// accepted for the honest manifest only, and a refused one leaves a new
/// pager.
#[test]
fn an_arbitrary_manifest_does_not_start_the_pager() {
    let new = World::<4, 4, 4>::unstarted(Layout::DEFAULT).snapshot();
    let mut world: World = World::unstarted(Layout::DEFAULT);
    let honest = world.host.borrow().manifest.to_bytes();
    let mut rng = Rng(0x6d61_6e69_6665_7374);
    let mut refused = 0;
    for _ in 0..4000 {
        // Replies to other requests too: pages and proofs.
        let code = world.host.borrow_mut().page_reply(0x1_0000);
        let data = world.host.borrow_mut().page_reply(0x2_0000);
        let seen = [code, data];
        let reply = arbitrary_reply(&mut rng, &Ok(honest.to_vec()), &seen);
        let sent = reply.clone();
        world.tamper(move |_, _| sent.clone());
        match world.start() {
            Ok(_) => {
                assert_eq!(reply, Ok(honest.to_vec()));
                world.pager.reset();
            }
            Err(error) => {
                assert!(
                    of_the_host(error) || error == PagerError::Signature,
                    "{error:?}"
                );
                assert_ne!(reply, Ok(honest.to_vec()));
                refused += 1;
            }
        }
        world.assert_unchanged(&new);
    }
    assert!(refused > 3500, "{refused}");
}

/// A manifest that is signed and arbitrary: the signature is right, and
/// what the fields say is the only reason left to refuse. The pager
/// starts or not, and does not panic on any of them.
#[test]
fn an_arbitrary_signed_manifest_starts_or_is_refused() {
    let new = World::<4, 4, 4>::unstarted(Layout::DEFAULT).snapshot();
    let mut rng = Rng(0x7369_676e_6564);
    let (mut started, mut refused) = (0, 0);
    for _ in 0..3000 {
        let mut world: World = World::unstarted(Layout::DEFAULT);
        {
            let manifest = &mut world.host.borrow_mut().manifest;
            for _ in 0..1 + rng.below(3) {
                let value = match rng.below(4) {
                    0 => rng.word(),
                    1 => rng.word() & !0xff,
                    2 => rng.pick(&[0, 1, 0xff, 0x100, 0x7fff_ff00, 0xffff_ff00, u32::MAX]),
                    _ => manifest.data.start.wrapping_add(rng.below(0x400) as u32),
                };
                let fields = [
                    &mut manifest.manifest_version,
                    &mut manifest.pc,
                    &mut manifest.bss,
                    &mut manifest.code.start,
                    &mut manifest.code.end,
                    &mut manifest.stack.start,
                    &mut manifest.stack.end,
                    &mut manifest.data.start,
                    &mut manifest.data.end,
                    &mut manifest.tree_size,
                ];
                let field = rng.below(fields.len());
                for (index, target) in fields.into_iter().enumerate() {
                    if index == field {
                        *target = value;
                    }
                }
            }
        }
        match world.start() {
            Ok(start) => {
                let manifest = world.host.borrow().manifest.clone();
                assert_eq!(start.pc, manifest.pc);
                assert_eq!(manifest.manifest_version, 1);
                assert_eq!(manifest.stack.end & 0xff, 0);
                started += 1;
                // Whatever the sections are, an access is served or
                // refused. A stack of gigabytes is created page by page:
                // the host of the test gives up after a while, which
                // stops the pager.
                let mut patience = 200;
                world.tamper(move |_, reply| {
                    patience -= 1;
                    if patience > 0 {
                        reply
                    } else {
                        Err(TransportError)
                    }
                });
                for _ in 0..8 {
                    let near = [
                        manifest.code.start,
                        manifest.data.start,
                        manifest.bss,
                        manifest.stack.end.wrapping_sub(0x400),
                    ];
                    let addr = rng.pick(&near).wrapping_add(rng.below(0x400) as u32);
                    let _ = world.load(addr, Width::Word);
                    let _ = world.fetch(addr);
                    let _ = world.store(addr, Width::Byte, 1);
                    if world.state() != RUNNING {
                        break;
                    }
                }
            }
            Err(error) => {
                assert_eq!(error, PagerError::Manifest);
                world.assert_unchanged(&new);
                refused += 1;
            }
        }
    }
    assert!(
        started > 300 && refused > 300,
        "{started} started, {refused} refused"
    );
}
