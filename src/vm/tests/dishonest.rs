// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A host that lies, or that fails, at one exchange of a run.
//!
//! Whatever the exchange was for, the guest is stopped where the reply is
//! refused, with the cause of the access that needed it; the verdict is
//! not an exit, the host is told nothing, and nothing runs after it.

use super::*;
use crate::platform::TransportError;

/// The host changes one bit of its reply.
fn flip(byte: usize) -> impl FnMut(Reply) -> Reply {
    move |reply| {
        let mut reply = reply?;
        reply[byte] ^= 0x10;
        Ok(reply)
    }
}

/// The exchange fails.
fn fail(_: Reply) -> Reply {
    Err(TransportError)
}

/// The host leaves the last byte of its reply out.
fn cut(reply: Reply) -> Reply {
    let mut reply = reply?;
    reply.pop();
    Ok(reply)
}

/// The host replies with one byte where there is nothing to say.
fn chatter(_: Reply) -> Reply {
    Ok(Vec::from([0]))
}

/// Is `request` a send?
fn send(request: &Request) -> bool {
    matches!(request, Request::SendBuffer { .. })
}

/// Is `request` a receive?
fn receive(request: &Request) -> bool {
    matches!(request, Request::RecvBuffer { .. })
}

/// Is `request` the exit?
fn exit(request: &Request) -> bool {
    matches!(request, Request::Exit { .. })
}

/// Where the fields of the reply to the request of a page are: its data,
/// its counter, its MAC, and the first node of its proof after the count.
const DATA: usize = 17;
const COUNTER: usize = 256;
const MAC: usize = 256 + 4 + 9;
const NODE: usize = 256 + 4 + 32 + 1 + 5;

/// One lie: to the request number `nth` among those that `wanted` picks.
struct Lie {
    wanted: fn(&Request) -> bool,
    nth: usize,
    lie: Box<dyn FnMut(Reply) -> Reply>,
}

fn lie(wanted: fn(&Request) -> bool, nth: usize, lie: impl FnMut(Reply) -> Reply + 'static) -> Lie {
    Lie {
        wanted,
        nth,
        lie: Box::new(lie),
    }
}

/// Runs `program` on a host that tells `lie`, and checks that the guest
/// is stopped with `expected` for the reason `refusal`, at the exchange
/// of the lie.
#[track_caller]
fn stopped<const C: usize, const S: usize, const D: usize>(
    program: &[u32],
    input: &[u8],
    lie: Lie,
    expected: Outcome,
    refusal: PagerError,
) -> World<C, S, D> {
    let mut world: World<C, S, D> = World::new(program);
    world.feed(input);
    let told = world.lie(lie.wanted, lie.nth, lie.lie);
    assert_eq!(world.end(), expected, "{refusal:?}");
    assert!(matches!(expected, Outcome::Trap(..)));
    assert_eq!(world.vm.refusal(), Some(refusal), "{expected:?}");
    // The lie was told, and the host was asked for nothing after it.
    assert_eq!(told.get(), Some(world.requests()), "{expected:?}");
    world.assert_ended(expected);
    world
}

/// A page that the host does not serve as it is stops the guest at the
/// instruction that needed it: the one to fetch, the load, the store.
#[test]
fn a_page_that_is_refused_stops_the_guest() {
    use crate::cpu::Width::Word;
    use PagerError::{Mac, Proof, Response, Transport};

    let fetch = Outcome::Trap(Trap::Fetch, ENTRY);
    // The store of upstream's program is its fifth instruction.
    let store = Outcome::Trap(Trap::Store, ENTRY + 20);
    let load_first = [&asm::li(T1, 0x2_0000)[..], &[asm::load(Word, A0, T1, 0)]].concat();
    let load = Outcome::Trap(Trap::Load, ENTRY + 12);

    // The page of the code is the first that is asked for, the page of
    // the data the second.
    let cases: Vec<(&[u32], Lie, Outcome, PagerError)> = Vec::from([
        (&programs::OK[..], lie(page, 0, flip(DATA)), fetch, Mac),
        (&programs::OK, lie(page, 0, flip(MAC)), fetch, Mac),
        (&programs::OK, lie(page, 0, flip(COUNTER)), fetch, Mac),
        (&programs::OK, lie(page, 0, fail), fetch, Transport),
        (&programs::OK, lie(page, 0, cut), fetch, Response),
        (&programs::OK, lie(page, 0, chatter), fetch, Response),
        (&programs::OK, lie(page, 1, flip(DATA)), store, Mac),
        (&programs::OK, lie(page, 1, flip(COUNTER)), store, Mac),
        (&programs::OK, lie(page, 1, flip(NODE)), store, Proof),
        (&programs::OK, lie(page, 1, fail), store, Transport),
        (&programs::OK, lie(page, 1, cut), store, Response),
        (&load_first, lie(page, 1, flip(DATA)), load, Mac),
        (&load_first, lie(page, 1, flip(MAC)), load, Mac),
        (&load_first, lie(page, 1, flip(NODE)), load, Proof),
        (&load_first, lie(page, 1, fail), load, Transport),
        (&load_first, lie(page, 1, chatter), load, Response),
    ]);
    for (program, lie, expected, refusal) in cases {
        stopped::<4, 4, 4>(program, b"", lie, expected, refusal);
    }
}

/// A page that the host kept from before stops the guest: the first
/// version of a page, which is genuine, served when the device has
/// committed a second one, and the page of another address.
#[test]
fn a_page_that_is_not_the_current_one_stops_the_guest() {
    /// Is `request` the request of the first page of the data?
    fn first(request: &Request) -> bool {
        matches!(request, Request::RequestPage { addr: 0x2_0000 })
    }

    // With one slot for the data, the first page is committed when the
    // guest goes to the second one, and asked for again when it reads
    // them back. The host then serves the version of the package: with
    // the proof that it had then, and with the proof of the page as it
    // is now.
    let again = Outcome::Trap(Trap::Load, WALK_LOAD + 4);
    for current_proof in [false, true] {
        let mut world: World<1, 1, 1> = World::new(&WALK);
        let stale = world.host.borrow_mut().page_reply(0x2_0000);
        let told = world.lie(first, 1, move |reply| {
            let mut reply = reply?;
            if !current_proof {
                return Ok(stale.clone());
            }
            // The data, the counter and the MAC.
            reply[..NODE - 6].copy_from_slice(&stale[..NODE - 6]);
            Ok(reply)
        });
        assert_eq!(world.end(), again);
        assert_eq!(world.vm.refusal(), Some(PagerError::Proof));
        assert_eq!(told.get(), Some(world.requests()));
        world.assert_ended(again);
    }

    // The second page of the data, which is genuine too, as the first:
    // its MAC is of its address.
    let first_store = Outcome::Trap(Trap::Store, WALK_STORE + 4);
    let mut world: World = World::new(&WALK);
    let other = world.host.borrow_mut().page_reply(0x2_0100);
    let told = world.lie(first, 0, move |_| Ok(other.clone()));
    assert_eq!(world.end(), first_store);
    assert_eq!(world.vm.refusal(), Some(PagerError::Mac));
    assert_eq!(told.get(), Some(world.requests()));
    world.assert_ended(first_store);
}

/// A commit that the host does not acknowledge as it must stops the
/// guest at the instruction that needed the page: the store to a page of
/// the data that does not exist yet, or to the first page of the stack.
/// The pager then serves nothing more.
#[test]
fn a_commit_that_is_refused_stops_the_guest() {
    use PagerError::{Proof, Response, Transport};

    // The third page of the data is the first one that the package does
    // not have: it is committed when the guest stores to it.
    let store = Outcome::Trap(Trap::Store, WALK_STORE + 4);
    // The proof of the reply to a commit follows its count of nodes.
    let lies = [
        (lie(commit, 0, fail), Transport),
        (lie(commit, 0, cut), Response),
        (lie(commit, 0, flip(1 + 5)), Proof),
        (lie(commit, 9, fail), Transport),
    ];
    for (lie, refusal) in lies {
        let mut world = stopped::<4, 4, 4>(&WALK, b"", lie, store, refusal);
        let machine = &mut world.vm.machine;
        assert_eq!(
            machine.pager.fetch(&mut machine.platform, ENTRY),
            Err(PagerError::Stopped)
        );
    }

    // With room for every page of the data, the commits are those of
    // its 14 new pages, then the one of the page of the stack, at the
    // store that goes through it.
    let through = Outcome::Trap(Trap::Store, WALK_LOAD + 8);
    stopped::<2, 2, 16>(&WALK, b"", lie(commit, 14, fail), through, Transport);
    stopped::<2, 2, 16>(&WALK, b"", lie(commit, 14, flip(1)), through, Proof);
}

/// A send that the host does not take, and a receive that it does not
/// answer as it must, stop the guest: the call has failed. So does a
/// page of the buffer that is refused on the way.
#[test]
fn a_call_that_the_host_does_not_serve_stops_the_guest() {
    use PagerError::{Mac, Response, Transport};

    let sending = [asm::syscall(number::SEND, 0x2_0000, 16), asm::exit(0)].concat();
    let send_failed = Outcome::Trap(Trap::Syscall, number::SEND);
    let world = stopped::<4, 4, 4>(&sending, b"", lie(send, 0, fail), send_failed, Transport);
    // The call answers before the guest is stopped: it has not sent.
    assert_eq!(world.vm.cpu().regs[A0], 0);
    stopped::<4, 4, 4>(&sending, b"", lie(send, 0, chatter), send_failed, Response);
    // The page of the buffer.
    stopped::<4, 4, 4>(&sending, b"", lie(page, 1, flip(DATA)), send_failed, Mac);

    let input = [0x77; 700];
    let receive_failed = Outcome::Trap(Trap::Syscall, number::RECV);
    stopped::<4, 4, 4>(
        &ECHO,
        &input,
        lie(receive, 0, fail),
        receive_failed,
        Transport,
    );
    // More bytes than the guest asked for: 300.
    let long = |_| Ok(Vec::from([0x77; 301]));
    stopped::<4, 4, 4>(
        &ECHO,
        &input,
        lie(receive, 0, long),
        receive_failed,
        Response,
    );
    stopped::<4, 4, 4>(
        &ECHO,
        &input,
        lie(receive, 2, fail),
        receive_failed,
        Transport,
    );
    // The pages of the buffer: the first one is in the package, the
    // second one is new.
    let world = stopped::<4, 4, 4>(&ECHO, &input, lie(page, 1, flip(DATA)), receive_failed, Mac);
    assert_eq!(world.sent(), Vec::<Vec<u8>>::new());
    stopped::<4, 4, 4>(
        &ECHO,
        &input,
        lie(commit, 0, fail),
        receive_failed,
        Transport,
    );

    // A host that gives fewer bytes than it has, or none, lies about
    // nothing: what the guest receives is its to choose.
    let mut world: World = World::new(&ECHO);
    world.feed(&input);
    world.lie(receive, 1, |_| Ok(Vec::new()));
    assert_eq!(world.end(), Outcome::Exit(300));
    assert_eq!(world.sent(), [[0x77; 300]]);
}

/// The guest has exited when the exit is latched: a host that does not
/// take the request, or that answers it with anything, changes nothing
/// to the verdict.
#[test]
fn an_exit_that_the_host_does_not_take_is_an_exit() {
    for lie in [lie(exit, 0, fail), lie(exit, 0, chatter)] {
        let mut world: World = World::new(&WALK);
        let told = world.lie(lie.wanted, lie.nth, lie.lie);
        assert_eq!(world.end(), Outcome::Exit(WALK_EXIT));
        assert_eq!(told.get(), Some(world.requests()));
        assert_eq!(world.sent(), [WALK_EXIT.to_le_bytes()]);
        world.assert_ended(Outcome::Exit(WALK_EXIT));
    }
}

/// The first cause stays: what follows the refusal in the same call does
/// not replace it, and neither does a second refusal.
#[test]
fn the_first_cause_stays() {
    let mut world: World = World::new(&ECHO);
    world.feed(&[1; 10]);
    world.lie(receive, 0, fail);
    let expected = Outcome::Trap(Trap::Syscall, number::RECV);
    assert_eq!(world.end(), expected);

    // The machine is asked again, by hand: it refuses, and what it
    // holds is what it held.
    let machine = &mut world.vm.machine;
    assert_eq!(
        machine.load(0x3000_0000, crate::cpu::Width::Word),
        Err(Trap::Load)
    );
    assert_eq!(machine.fetch(0), Err(Trap::Fetch));
    assert_eq!(Machine::send(machine, 0, 600), Err(Trap::Syscall));
    Machine::trap(machine, Trap::Breakpoint, 5);
    assert_eq!(world.vm.refusal(), Some(PagerError::Transport));
    world.assert_ended(expected);
}
