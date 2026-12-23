// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The exchanges of the guest's own I/O: send, receive, and the two
//! notices that end a run.

use super::*;
use crate::pager::RECEIVE_MAX_SIZE;
use crate::wire::Command;

/// The requests of the host's log that are of `command`.
fn requests_of<const C: usize, const S: usize, const D: usize>(
    world: &World<C, S, D>,
    command: Command,
) -> Vec<Vec<u8>> {
    let host = world.host.borrow();
    let of = host
        .requests
        .iter()
        .filter(|request| request.starts_with(&command.to_bytes()));
    of.cloned().collect()
}

/// A send that must be accepted: the host gets one message, which is what
/// the model has at `addr`.
#[track_caller]
fn check_send<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    addr: u32,
    size: u32,
) {
    let (expected, readable) = world.model.read(addr, size as usize);
    assert_eq!(readable, Ok(()));
    let messages = world.host.borrow().sent.len();
    assert_eq!(
        world.send(addr, size),
        Ok(()),
        "send of {size} at {addr:#x}"
    );
    let host = world.host.borrow();
    assert_eq!(host.sent.len(), messages + 1);
    assert!(
        host.sent[messages] == expected,
        "send of {size} at {addr:#x}"
    );
    // The request is the command, the size and the bytes.
    let request = host.requests.last().unwrap();
    assert_eq!(request[..2], Command::SendBuffer.to_bytes());
    assert_eq!(request[2..6], size.to_le_bytes());
    assert!(request[6..] == expected[..]);
}

/// A receive that must be accepted: the host has `fed` to give, the guest
/// asks for `size` bytes at `addr`, and gets the first bytes of `fed`, as
/// many as it asked for and as one receive gives.
#[track_caller]
fn check_receive<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    addr: u32,
    size: u32,
    fed: &[u8],
) {
    let asked = (size as usize).min(RECEIVE_MAX_SIZE);
    let count = asked.min(fed.len());
    let receives = requests_of(world, Command::RecvBuffer).len();
    world.host.borrow_mut().feed.extend(fed);

    assert_eq!(
        world.receive(addr, size),
        Ok(count as u32),
        "receive at {addr:#x}"
    );

    // One request, for what was asked or what one receive gives.
    let requests = requests_of(world, Command::RecvBuffer);
    assert_eq!(requests.len(), receives + 1);
    assert_eq!(requests[receives][2..], (asked as u16).to_le_bytes());
    // The host keeps what was not asked for.
    assert_eq!(world.host.borrow().feed.len(), fed.len() - count);
    world.host.borrow_mut().feed.clear();

    // Guest memory has the bytes, all of them, and nothing else moved.
    assert_eq!(world.model.write(addr, &fed[..count]), Ok(()));
    world.check_read(addr, count);
    world.check_read(addr & !0xff, 0x700);
    world.check();
}

// ------------------------------------------------------------------- send

#[test]
fn send_gives_the_host_the_bytes_of_the_guest_in_one_message() {
    let mut world: World = World::new(Layout::DEFAULT);
    let mut rng = Rng(11);
    world.check_write(0x2_0000, &rng.bytes(0x600));
    for size in [0, 1, 2, 255, 256, 257, 511, 512] {
        for addr in [0x2_0000, 0x2_0001, 0x2_0080, 0x2_00ff, 0x2_0100, 0x2_03fe] {
            check_send(&mut world, addr, size);
        }
    }
    // The code can be sent, and memory that does not exist yet: zeros.
    check_send(&mut world, 0x1_0080, 512);
    check_send(&mut world, 0x2_0700, 300);
    check_send(&mut world, 0x7fff_fe80, 384);
    world.check();
    assert_eq!(world.pager.data_top.get(), 0x2_0900);
    assert_eq!(world.pager.stack_bottom.get(), 0x7fff_fe00);
}

/// The message is built while its pages are requested, and the pages that
/// are there are committed to make room: with one slot, each page of the
/// buffer takes the place of the one before.
#[test]
fn send_reads_more_pages_than_the_cache_holds() {
    let mut world: World<1, 1, 1> = World::new(Layout::DEFAULT);
    let mut rng = Rng(12);
    world.check_write(0x2_0000, &rng.bytes(0x600));
    world.check_write(0x7fff_fd00, &rng.bytes(0x300));
    world.touch(0x2_0500);

    let before = world.host.borrow().traffic();
    // Three pages, none of which is cached.
    check_send(&mut world, 0x2_0080, 512);
    let after = world.host.borrow().traffic();
    assert_eq!((after.0 - before.0, after.1 - before.1), (3, 3));
    check_send(&mut world, 0x7fff_fd80, 512);
    check_send(&mut world, 0x1_07ff, 258);
    world.check();
}

#[test]
fn send_of_more_than_512_bytes_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.touch(0x2_0000);
    let before = world.snapshot();
    let exchanges = world.platform.exchanges;
    for size in [513, 514, 1024, 0x1_0000, u32::MAX] {
        assert_eq!(
            world.send(0x2_0000, size),
            Err(PagerError::TooLong),
            "{size}"
        );
    }
    assert_eq!(world.platform.exchanges, exchanges);
    world.assert_unchanged(&before);
    assert!(world.host.borrow().sent.is_empty());
}

/// A buffer that is not all in guest memory: nothing is sent.
#[test]
fn send_of_a_buffer_that_leaves_guest_memory_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    for (addr, size) in [
        (0x1_09f0, 0x20),
        (0x2_3ff0, 0x11),
        (0x7fff_ff00, 0x101),
        (0, 1),
    ] {
        assert_eq!(
            world.send(addr, size),
            Err(PagerError::OutOfSection),
            "{addr:#x}"
        );
    }
    assert!(world.host.borrow().sent.is_empty());
    assert!(requests_of(&world, Command::SendBuffer).is_empty());
    check_send(&mut world, 0x1_09f0, 0x10);
}

#[test]
fn send_wants_an_empty_reply() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.touch(0x2_0000);
    let before = world.snapshot();
    for len in [1, 2, 292, 1349] {
        world.tamper(move |_, _| Ok(vec![0; len]));
        assert_eq!(world.send(0x2_0000, 16), Err(PagerError::Response), "{len}");
    }
    world.tamper(|_, _| Err(TransportError));
    assert_eq!(world.send(0x2_0000, 16), Err(PagerError::Transport));
    // Refused, and that is all: the pager runs.
    world.assert_unchanged(&before);
    world.honest();
    check_send(&mut world, 0x2_0000, 16);
}

// ---------------------------------------------------------------- receive

#[test]
fn receive_copies_what_the_host_gives_to_guest_memory() {
    let mut world: World = World::new(Layout::DEFAULT);
    let mut rng = Rng(21);
    for (addr, size, fed) in [
        (0x2_0010, 16, 16),
        (0x2_0010, 16, 100),
        (0x2_0010, 100, 16),
        (0x2_00f8, 16, 16),
        (0x2_0100, 256, 256),
        (0x2_01ff, 2, 2),
        (0x2_0200, 1, 0),
        (0x2_0200, 0, 5),
        (0x2_0200, 0, 0),
        (0x7fff_ff00, 256, 255),
        (0x2_0680, 0x300, 0x300),
    ] {
        check_receive(&mut world, addr, size, &rng.bytes(fed));
    }
}

/// One receive gives at most 1349 bytes, whatever is asked for, and asks
/// the host for no more.
#[test]
fn receive_asks_for_no_more_than_one_reply_holds() {
    let mut world: World = World::new(Layout::DEFAULT);
    let mut rng = Rng(22);
    for size in [1349, 1350, 5000, 0xffff, 0x1_0000, 0x1_0001, u32::MAX] {
        check_receive(&mut world, 0x2_0600, size, &rng.bytes(1349));
        check_receive(&mut world, 0x2_0600, size, &rng.bytes(2000));
        check_receive(&mut world, 0x2_0600, size, &rng.bytes(7));
    }
    check_receive(&mut world, 0x2_0600, 1348, &rng.bytes(1349));
}

/// The pages of the destination are not in the cache: they are requested
/// while the bytes are copied, and every byte arrives.
#[test]
fn receive_into_pages_that_are_not_cached() {
    let mut world: World = World::new(Layout::DEFAULT);
    let mut rng = Rng(23);
    // The cache of the data is full of other pages, which were written.
    for page in host::pages(0x2_0600, 0x2_0a00) {
        world.check_write(page, &rng.bytes(0x100));
    }
    for page in host::pages(0x2_0000, 0x2_0600) {
        assert!(!world.cached(page));
    }
    // 1349 bytes from the middle of a page: six pages, for four slots.
    let fed = rng.bytes(1349);
    world.host.borrow_mut().feed.extend(&fed);
    let before = world.host.borrow().traffic();
    let requests = world.host.borrow().requests.len();
    assert_eq!(world.receive(0x2_0080, 1349), Ok(1349));

    {
        let host = world.host.borrow();
        let after = host.traffic();
        assert_eq!(after.0 - before.0, 6, "six pages were requested");
        assert_eq!(after.1 - before.1, 6, "and six committed to make room");
        // The receive came first, then the pages.
        assert_eq!(host.requests[requests][..2], Command::RecvBuffer.to_bytes());
        assert_eq!(host.requests.len() - requests, 1 + 12);
    }
    assert_eq!(world.model.write(0x2_0080, &fed), Ok(()));
    world.check_read(0x2_0000, 0xa00);
    world.check();
}

/// The same with one slot: each page of the destination takes the place
/// of the one before, which is committed with the bytes it just got.
#[test]
fn receive_into_more_pages_than_the_cache_holds() {
    let mut world: World<1, 1, 1> = World::new(Layout::DEFAULT);
    let mut rng = Rng(24);
    world.touch(0x2_0500);
    check_receive(&mut world, 0x2_0000, 1349, &rng.bytes(1349));
    check_receive(&mut world, 0x2_00ff, 1349, &rng.bytes(1349));
    check_receive(&mut world, 0x2_0001, 1000, &rng.bytes(1349));

    let mut world: World<2, 2, 2> = World::new(Layout::DEFAULT);
    world.touch(0x2_0500);
    check_receive(&mut world, 0x2_0000, 1349, &rng.bytes(1349));
    check_receive(&mut world, 0x2_00ff, 1349, &rng.bytes(1349));
}

/// The destination does not exist yet: its pages are created while the
/// bytes are copied.
#[test]
fn receive_into_the_heap_and_the_stack_as_they_grow() {
    for (slots, addr) in [
        (1, 0x2_0880),
        (4, 0x2_0880),
        (1, 0x7fff_f8c0),
        (4, 0x7fff_f8c0),
    ] {
        let mut rng = Rng(25);
        let fed = rng.bytes(1349);
        if slots == 1 {
            let mut world: World<1, 1, 1> = World::new(Layout::DEFAULT);
            check_receive(&mut world, addr, 1349, &fed);
        } else {
            let mut world: World = World::new(Layout::DEFAULT);
            check_receive(&mut world, addr, 1349, &fed);
        }
    }
}

/// More bytes than were asked for: none is copied.
#[test]
fn a_reply_to_a_receive_that_is_longer_than_asked_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.touch(0x2_0000);
    let before = world.snapshot();
    for (size, len) in [(0, 1), (1, 2), (100, 101), (100, 1349), (1348, 1349)] {
        world.tamper(move |_, _| Ok(vec![0x99; len]));
        assert_eq!(
            world.receive(0x2_0000, size),
            Err(PagerError::Response),
            "{size}"
        );
    }
    // Longer than any reply.
    world.tamper(|_, _| Ok(vec![0x99; 1350]));
    assert_eq!(world.receive(0x2_0000, 1349), Err(PagerError::Transport));
    assert_eq!(
        world.receive(0x2_0000, u32::MAX),
        Err(PagerError::Transport)
    );
    world.tamper(|_, _| Err(TransportError));
    assert_eq!(world.receive(0x2_0000, 16), Err(PagerError::Transport));

    world.assert_unchanged(&before);
    world.honest();
    world.check_read(0x2_0000, 0x600);
    check_receive(&mut world, 0x2_0000, 100, &[0x42; 100]);
}

/// A destination that the guest may not write: the bytes that came are
/// lost, and what could be written before the refusal is.
#[test]
fn receive_into_what_cannot_be_written_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.check_fetch(0x1_0000);
    let before = world.snapshot();
    world.host.borrow_mut().feed.extend([0x77; 64]);
    assert_eq!(world.receive(0x1_0000, 16), Err(PagerError::ReadOnly));
    assert_eq!(world.receive(0x3_0000, 16), Err(PagerError::OutOfSection));
    assert_eq!(world.receive(0x1_09f0, 16), Err(PagerError::ReadOnly));
    world.assert_unchanged(&before);
    assert_eq!(world.host.borrow().feed.len(), 64 - 48);
    world.check_fetch(0x1_0000);

    // Nothing came: nothing to write, wherever.
    world.host.borrow_mut().feed.clear();
    assert_eq!(world.receive(0x1_0000, 16), Ok(0));
    assert_eq!(world.receive(0x3_0000, 16), Ok(0));

    // The end of the data: the bytes that fit are there.
    world.host.borrow_mut().feed.extend([0x66; 32]);
    assert_eq!(world.receive(0x2_3ff0, 32), Err(PagerError::OutOfSection));
    assert_eq!(
        world.model.write(0x2_3ff0, &[0x66; 32]),
        Err(PagerError::OutOfSection)
    );
    world.check_read(0x2_3f00, 0x100);
}

// ------------------------------------------------------- the end of a run

#[test]
fn the_host_is_told_the_exit_code() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.touch(0x2_0000);
    let before = world.snapshot();
    for code in [0, 1, 0x1234_5678, u32::MAX] {
        assert_eq!(world.pager.report_exit(&mut world.platform, code), Ok(()));
        assert_eq!(world.host.borrow().exit, Some(code));
        let request = world.host.borrow().requests.last().unwrap().clone();
        assert_eq!(
            request,
            [&Command::Exit.to_bytes()[..], &code.to_le_bytes()].concat()
        );
    }
    world.assert_unchanged(&before);
    assert_eq!(world.host.borrow().fatal, 0);
}

#[test]
fn the_host_is_told_about_a_fatal_stop() {
    let mut world: World = World::new(Layout::DEFAULT);
    let before = world.snapshot();
    assert_eq!(world.pager.report_fatal(&mut world.platform), Ok(()));
    assert_eq!(world.host.borrow().fatal, 1);
    let request = world.host.borrow().requests.last().unwrap().clone();
    assert_eq!(request, Command::Fatal.to_bytes());
    world.assert_unchanged(&before);
    assert_eq!(world.host.borrow().exit, None);
}

/// The two notices need no started pager: a run that could not start, or
/// that stopped, is reported too.
#[test]
fn the_notices_are_sent_whatever_the_state_of_the_pager() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    assert_eq!(world.pager.report_fatal(&mut world.platform), Ok(()));
    assert_eq!(world.pager.report_exit(&mut world.platform, 3), Ok(()));
    assert_eq!(world.state(), IDLE);

    let mut world: World = World::new(Layout::DEFAULT);
    world.fill_data_cache();
    world.tamper(lie_about(commits, fail));
    assert_eq!(
        world.load(0x2_0400, Width::Byte),
        Err(PagerError::Transport)
    );
    world.honest();
    assert_eq!(world.state(), STOPPED);
    assert_eq!(world.pager.report_fatal(&mut world.platform), Ok(()));
    assert_eq!(world.host.borrow().fatal, 1);
    assert_eq!(world.state(), STOPPED);
}

#[test]
fn a_notice_wants_an_empty_reply() {
    let mut world: World = World::new(Layout::DEFAULT);
    let before = world.snapshot();
    world.tamper(|_, _| Ok(vec![0]));
    assert_eq!(
        world.pager.report_exit(&mut world.platform, 0),
        Err(PagerError::Response)
    );
    assert_eq!(
        world.pager.report_fatal(&mut world.platform),
        Err(PagerError::Response)
    );
    world.tamper(|_, _| Err(TransportError));
    assert_eq!(
        world.pager.report_exit(&mut world.platform, 0),
        Err(PagerError::Transport)
    );
    assert_eq!(
        world.pager.report_fatal(&mut world.platform),
        Err(PagerError::Transport)
    );
    world.assert_unchanged(&before);
}
