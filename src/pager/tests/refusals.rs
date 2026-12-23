// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Everything that the pager refuses once it is started, and what each
//! refusal leaves: the pager as it was, and nothing of the reply in a
//! cache slot.
//!
//! The replies are those of the honest host, changed on their way: the
//! offsets below are where `wire` puts the fields of a page.

use super::*;
use crate::platform::Platform;
use crate::wire::Command;

/// Where the counter of a served page starts: after the data.
const COUNTER: usize = 256;
/// Where its MAC starts.
const MAC: usize = 260;
/// Where the proof of a writeable page starts: its count byte.
const PROOF: usize = 292;
/// Size of a node of a proof: a side and a digest.
const NODE: usize = 33;

/// A lie: what the reply to one request becomes, and the refusal that it
/// must get.
type Lie = (&'static str, Box<dyn Fn(Vec<u8>) -> Reply>, PagerError);

fn lie(what: &'static str, change: impl Fn(Vec<u8>) -> Reply + 'static, error: PagerError) -> Lie {
    (what, Box::new(change), error)
}

/// The reply with one bit flipped.
fn flip(byte: usize, bit: u8) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        reply[byte] ^= 1 << bit;
        Ok(reply)
    }
}

/// The reply cut or extended to `len` bytes.
fn resized(len: usize) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        reply.resize(len, 0);
        Ok(reply)
    }
}

/// What is wrong whatever the page: the transport, the length, and one
/// bit of the data, of the counter or of the MAC.
fn lies_about_any_page() -> Vec<Lie> {
    let mut lies = vec![
        lie("a transport error", fail, PagerError::Transport),
        lie("an empty reply", resized(0), PagerError::Response),
        lie("one byte", resized(1), PagerError::Response),
        lie(
            "a page without its last byte",
            resized(PROOF - 1),
            PagerError::Response,
        ),
        lie("only the data", resized(COUNTER), PagerError::Response),
        lie("the first byte of the MAC", flip(MAC, 0), PagerError::Mac),
        lie(
            "the last byte of the MAC",
            flip(PROOF - 1, 7),
            PagerError::Mac,
        ),
        lie("the middle of the MAC", flip(MAC + 13, 3), PagerError::Mac),
    ];
    for byte in [0, 1, 100, 255] {
        lies.push(lie(
            "one bit of the data",
            flip(byte, (byte % 8) as u8),
            PagerError::Mac,
        ));
    }
    // The counter is under the MAC, and selects its key.
    for bit in 0..32 {
        let change = flip(COUNTER + bit / 8, (bit % 8) as u8);
        lies.push(lie("one bit of the counter", change, PagerError::Mac));
    }
    lies
}

/// What is wrong for a page of the code: anything after the page.
fn lies_about_a_page_of_the_code() -> Vec<Lie> {
    vec![
        lie(
            "one byte more: an empty proof",
            resized(PROOF + 1),
            PagerError::Response,
        ),
        lie(
            "a proof after the page",
            extended(1 + NODE),
            PagerError::Response,
        ),
    ]
}

/// The proof of a reply, which starts at `start`, with its nodes changed
/// by `change`, and its count set to their number.
fn with_nodes(
    start: usize,
    change: impl Fn(&mut Vec<[u8; NODE]>) + 'static,
) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        let nodes = reply.split_off(start + 1);
        let mut nodes: Vec<[u8; NODE]> = nodes
            .chunks(NODE)
            .map(|node| node.try_into().unwrap())
            .collect();
        change(&mut nodes);
        reply[start] = nodes.len() as u8;
        reply.extend(nodes.into_iter().flatten());
        Ok(reply)
    }
}

/// What is wrong with a proof, where it is in the reply: at `start`. The
/// honest proof has two nodes or more.
fn lies_about_a_proof(start: usize) -> Vec<Lie> {
    // After a page, 33 nodes are more than the device has room for.
    let too_long = match start {
        0 => PagerError::Response,
        _ => PagerError::Transport,
    };
    let other_side = move |mut reply: Vec<u8>| {
        reply[start + 1] = if reply[start + 1] == b'L' { b'R' } else { b'L' };
        Ok(reply)
    };
    vec![
        // Its form.
        lie("no proof at all", resized(start), PagerError::Response),
        lie(
            "a count without its nodes",
            resized(start + 1),
            PagerError::Response,
        ),
        lie(
            "a proof without its last byte",
            cut(1),
            PagerError::Response,
        ),
        lie(
            "a proof without its last node",
            cut(NODE),
            PagerError::Response,
        ),
        lie(
            "one byte after the proof",
            extended(1),
            PagerError::Response,
        ),
        lie(
            "one node that is not counted",
            extended(NODE),
            PagerError::Response,
        ),
        lie(
            "one node less than counted",
            count_plus(start, 1),
            PagerError::Response,
        ),
        lie(
            "one node more than counted",
            count_plus(start, 0xff),
            PagerError::Response,
        ),
        lie("33 nodes", thirty_three_nodes(start), too_long),
        // Its content.
        lie("one bit of a digest", flip(start + 2, 0), PagerError::Proof),
        lie("one bit of the last digest", flip_last(), PagerError::Proof),
        lie("the side of a node", other_side, PagerError::Proof),
        lie("no node", with_nodes(start, Vec::clear), PagerError::Proof),
        lie(
            "one node less",
            with_nodes(start, |nodes| nodes.truncate(nodes.len() - 1)),
            PagerError::Proof,
        ),
        lie(
            "the first node missing",
            with_nodes(start, |nodes| nodes.drain(..1).for_each(drop)),
            PagerError::Proof,
        ),
        lie(
            "one node twice",
            with_nodes(start, |nodes| nodes.push(nodes[0])),
            PagerError::Proof,
        ),
        lie(
            "two nodes swapped",
            with_nodes(start, |nodes| nodes.swap(0, 1)),
            PagerError::Proof,
        ),
        lie(
            "a node moved to the end",
            with_nodes(start, |nodes| nodes.rotate_left(1)),
            PagerError::Proof,
        ),
        lie(
            "a node of zeros",
            with_nodes(start, |nodes| nodes[1] = [0; NODE]),
            PagerError::Proof,
        ),
    ]
}

fn cut(bytes: usize) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        reply.truncate(reply.len() - bytes);
        Ok(reply)
    }
}

fn extended(bytes: usize) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        reply.resize(reply.len() + bytes, b'L');
        Ok(reply)
    }
}

fn count_plus(start: usize, more: u8) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        reply[start] = reply[start].wrapping_add(more);
        Ok(reply)
    }
}

fn thirty_three_nodes(start: usize) -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        reply.truncate(start);
        reply.push(33);
        reply.resize(start + 1 + 33 * NODE, b'R');
        Ok(reply)
    }
}

fn flip_last() -> impl Fn(Vec<u8>) -> Reply {
    move |mut reply| {
        *reply.last_mut().unwrap() ^= 0x80;
        Ok(reply)
    }
}

/// The host lies, once, about the page at `page`, which is not cached,
/// when the guest reads it: the pager refuses for the reason of the lie,
/// nothing of the reply is in a slot, and when the host is honest again
/// the guest reads its page.
///
/// With `exact`, the pager is as it was. Without, the cache was full of
/// pages that are committed when they leave: one was committed, honestly,
/// before the page was asked for.
#[track_caller]
fn refuses_the_page<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    page: u32,
    (what, change, error): Lie,
    exact: bool,
) {
    assert!(!world.cached(page), "{page:#x} is cached");
    let before = world.snapshot();
    world.tamper(lie_about(move |request| asks_for(request, page), change));
    let code = world.model.section(page) == Some(SectionId::Code);
    let refused = match code {
        true => world.fetch(page + 8).map(drop),
        false => world.load(page + 8, Width::Word).map(drop),
    };
    assert_eq!(refused, Err(error), "{what}");
    assert_eq!(world.state(), RUNNING, "{what}");

    if exact {
        // But for the generator that picks the slot of the next page,
        // which was asked if the cache was full.
        let before = Snapshot {
            lfsr: world.pager.lfsr,
            ..before
        };
        world.assert_unchanged(&before);
    } else {
        world.assert_unchanged_but_for_a_commit(&before);
    }
    assert!(!world.cached(page), "{what}");
    world.check();

    world.honest();
    match code {
        true => world.check_fetch(page + 8),
        false => world.check_load(page + 8, Width::Word),
    }
    assert!(world.cached(page), "{what}");
    world.check();
}

impl<const C: usize, const S: usize, const D: usize> World<C, S, D> {
    /// The pager is as it was when `before` was taken, but for the commit
    /// of one page: the same pages are in the same slots with the same
    /// content, and one of them is one version further, as the host has
    /// it.
    #[track_caller]
    fn assert_unchanged_but_for_a_commit(&self, before: &Snapshot) {
        let now = self.snapshot();
        let same = |a: &(u32, u32, [u8; PAGE_SIZE]), b: &(u32, u32, [u8; PAGE_SIZE])| {
            (a.0, a.2) == (b.0, b.2)
        };
        assert!(now.slots.iter().zip(&before.slots).all(|(a, b)| same(a, b)));
        let counters = |snapshot: &Snapshot| -> u64 {
            snapshot.slots.iter().map(|slot| u64::from(slot.1)).sum()
        };
        assert_eq!(counters(&now), counters(before) + 1, "one commit");
        let rest = Snapshot {
            slots: before.slots.clone(),
            tree: before.tree,
            lfsr: before.lfsr,
            ..now
        };
        assert!(rest == *before, "the pager has changed");
    }
}

/// A world whose data cache is full, and a page of the data that the
/// device committed and that is not cached.
fn with_a_committed_page() -> (World, u32) {
    let mut world: World = World::new(Layout::DEFAULT);
    for page in host::pages(0x2_0000, 0x2_0600) {
        world.check_store(page + 0x20, Width::Word, page);
    }
    let host = world.host.borrow();
    let committed = host.commits.iter().map(|(entry, _)| entry.addr);
    let page = committed.rev().find(|addr| !world.cached(*addr));
    drop(host);
    (
        world,
        page.expect("a page that was committed and is not cached"),
    )
}

// ------------------------------------------------------ a page of the code

#[test]
fn a_page_of_the_code_that_was_changed_is_refused() {
    let lies = lies_about_any_page().into_iter();
    for lie in lies.chain(lies_about_a_page_of_the_code()) {
        // With room in the cache.
        let mut world: World = World::new(Layout::DEFAULT);
        world.check_fetch(0x1_0000);
        refuses_the_page(&mut world, 0x1_0300, lie, true);
    }
    for lie in lies_about_any_page() {
        // With a full cache: the page that would leave stays.
        let mut world: World = World::new(Layout::DEFAULT);
        for page in host::pages(0x1_0400, 0x1_0800) {
            world.check_fetch(page);
        }
        refuses_the_page(&mut world, 0x1_0300, lie, true);
        assert_eq!(world.host.borrow().traffic().1, 0);
    }
}

/// The MAC of a page covers its address: the page of another address is
/// not the page that was asked for.
#[test]
fn another_page_of_the_code_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    let other = world.host.borrow_mut().page_reply(0x1_0400);
    let serve_other = lie("another page", move |_| Ok(other.clone()), PagerError::Mac);
    refuses_the_page(&mut world, 0x1_0300, serve_other, true);
}

/// A page of the code at a counter that is not 0, with a MAC that is
/// right for it. No host can make one: the dynamic key never leaves the
/// device, and the device never commits a page of the code. The test
/// takes the key from the pager.
#[test]
fn a_page_of_the_code_with_a_counter_is_refused() {
    for counter in [1, 2, 0x100, u32::MAX] {
        let mut world: World = World::new(Layout::DEFAULT);
        let key = world.pager.keys.hmac_dynamic;
        let forge = move |mut reply: Vec<u8>| {
            let data: [u8; PAGE_SIZE] = reply[..COUNTER].try_into().unwrap();
            let mac = host::page_mac(&key, &data, Entry::new(0x1_0300, counter));
            reply[COUNTER..MAC].copy_from_slice(&counter.to_le_bytes());
            reply[MAC..].copy_from_slice(&mac);
            Ok(reply)
        };
        let forged = lie("a counter with its MAC", forge, PagerError::Counter);
        refuses_the_page(&mut world, 0x1_0300, forged, true);
    }
}

/// The same counter with a MAC under the static key: the counter selects
/// the key, and that is not the one.
#[test]
fn the_static_key_authenticates_counter_zero_only() {
    let mut world: World = World::new(Layout::DEFAULT);
    let key = world.pager.keys.hmac_static;
    let forge = move |mut reply: Vec<u8>| {
        let data: [u8; PAGE_SIZE] = reply[..COUNTER].try_into().unwrap();
        let mac = host::page_mac(&key, &data, Entry::new(0x1_0300, 1));
        reply[COUNTER..MAC].copy_from_slice(&1_u32.to_le_bytes());
        reply[MAC..].copy_from_slice(&mac);
        Ok(reply)
    };
    let forged = lie("the static key at counter 1", forge, PagerError::Mac);
    refuses_the_page(&mut world, 0x1_0300, forged, true);
}

// ------------------------------------------------------- a writeable page

#[test]
fn a_page_of_the_package_that_was_changed_is_refused() {
    let lies = lies_about_any_page().into_iter();
    for lie in lies.chain(lies_about_a_proof(PROOF)) {
        // A page of the data at counter 0, in clear, with room in the
        // cache: its proof has three nodes.
        let mut world: World = World::new(Layout::DEFAULT);
        world.touch(0x2_0000);
        refuses_the_page(&mut world, 0x2_0300, lie, true);
    }
}

#[test]
fn a_page_that_was_committed_and_changed_is_refused() {
    let lies = lies_about_any_page().into_iter();
    for lie in lies.chain(lies_about_a_proof(PROOF)) {
        // An encrypted page, with a full cache: a page is committed to
        // make room, then the reply is refused.
        let (mut world, page) = with_a_committed_page();
        refuses_the_page(&mut world, page, lie, false);
    }
}

#[test]
fn a_page_of_the_stack_that_was_changed_is_refused() {
    for lie in lies_about_any_page() {
        let mut world: World = World::new(Layout::DEFAULT);
        for page in host::pages(0x7fff_fa00, 0x8000_0000) {
            world.check_store(page + 0x20, Width::Word, page);
        }
        let page = host::pages(0x7fff_fa00, 0x8000_0000).find(|page| !world.cached(*page));
        refuses_the_page(&mut world, page.unwrap(), lie, false);
    }
}

#[test]
fn another_page_of_the_data_is_refused() {
    // In clear, with its own proof, which is a right one.
    let mut world: World = World::new(Layout::DEFAULT);
    let other = world.host.borrow_mut().page_reply(0x2_0400);
    let serve_other = lie("another page", move |_| Ok(other.clone()), PagerError::Mac);
    refuses_the_page(&mut world, 0x2_0300, serve_other, true);

    // Encrypted.
    let (mut world, page) = with_a_committed_page();
    let committed = world.host.borrow().commits[0].0.addr;
    let other = if committed == page {
        world.host.borrow().commits[1].0.addr
    } else {
        committed
    };
    let other = world.host.borrow_mut().page_reply(other);
    let serve_other = lie("another page", move |_| Ok(other.clone()), PagerError::Mac);
    refuses_the_page(&mut world, page, serve_other, false);

    // A page of the code for a page of the data, and the other way.
    let mut world: World = World::new(Layout::DEFAULT);
    let code = world.host.borrow_mut().page_reply(0x1_0300);
    let data = world.host.borrow_mut().page_reply(0x2_0300);
    let serve_code = lie(
        "a page of the code",
        move |_| Ok(code.clone()),
        PagerError::Response,
    );
    refuses_the_page(&mut world, 0x2_0400, serve_code, true);
    let serve_data = lie(
        "a page of the data",
        move |_| Ok(data.clone()),
        PagerError::Response,
    );
    refuses_the_page(&mut world, 0x1_0400, serve_data, true);
}

/// One data slot: the page that leaves is the one that is there. The
/// guest writes `p`, which is then committed twice, and the host keeps
/// what it served at each version.
///
/// Returns the world, with `p` out of the cache at its third version, and
/// the replies that were honest for the versions 0, 1 and 2.
fn with_three_versions(p: u32, q: u32) -> (World<4, 4, 1>, [Vec<u8>; 3]) {
    let mut world: World<4, 4, 1> = World::new(Layout::DEFAULT);
    let reply = |world: &World<4, 4, 1>| world.host.borrow_mut().page_reply(p);
    let provided = reply(&world);
    world.check_store(p, Width::Word, 0x1111_1111);
    world.touch(q);
    let first = reply(&world);
    world.check_store(p + 4, Width::Word, 0x2222_2222);
    world.touch(q);
    let second = reply(&world);
    world.check_store(p + 8, Width::Word, 0x3333_3333);
    world.touch(q);
    world.check();
    assert_eq!(world.host.borrow().pages[&p].counter, 3);
    (world, [provided, first, second])
}

/// A genuine page at a previous counter, with the proof that was right
/// for it when it was current: its MAC is right, and only the tree
/// refuses it.
#[test]
fn a_previous_version_with_its_own_proof_is_refused() {
    let (p, q) = (0x2_0100, 0x2_0400);
    for version in 0..3 {
        let (mut world, versions) = with_three_versions(p, q);
        let old = versions[version].clone();
        let replay = lie(
            "a previous version",
            move |_| Ok(old.clone()),
            PagerError::Proof,
        );
        refuses_the_page(&mut world, p, replay, false);
        // The guest has what it wrote last.
        assert_eq!(world.load(p + 8, Width::Word), Ok(0x3333_3333));
    }
}

/// The same page, with the proof of the current version: the proof is a
/// right one, for another counter.
#[test]
fn a_previous_version_with_the_current_proof_is_refused() {
    let (p, q) = (0x2_0100, 0x2_0400);
    for version in 0..3 {
        let (mut world, versions) = with_three_versions(p, q);
        let old = versions[version].clone();
        let splice = move |current: Vec<u8>| Ok([&old[..PROOF], &current[PROOF..]].concat());
        let replay = lie("a previous version", splice, PagerError::Proof);
        refuses_the_page(&mut world, p, replay, false);
    }
}

/// And the current version with a proof that was right before.
#[test]
fn the_current_version_with_a_previous_proof_is_refused() {
    let (p, q) = (0x2_0100, 0x2_0400);
    for version in 0..3 {
        let (mut world, versions) = with_three_versions(p, q);
        let old = versions[version].clone();
        let splice = move |current: Vec<u8>| Ok([&current[..PROOF], &old[PROOF..]].concat());
        let replay = lie("a previous proof", splice, PagerError::Proof);
        refuses_the_page(&mut world, p, replay, false);
    }
}

/// The proof of another entry, with the page that was asked for.
#[test]
fn the_proof_of_another_page_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    let other = world.host.borrow_mut().page_reply(0x2_0400);
    let splice = move |own: Vec<u8>| Ok([&own[..PROOF], &other[PROOF..]].concat());
    let wrong = lie("the proof of another page", splice, PagerError::Proof);
    refuses_the_page(&mut world, 0x2_0300, wrong, true);
}

// ------------------------------------------------------------- a commit

/// What is wrong with the reply to a commit.
fn lies_about_a_commit() -> Vec<Lie> {
    let mut lies = lies_about_a_proof(0);
    lies.push(lie("a transport error", fail, PagerError::Transport));
    lies.push(lie("a page", resized(PROOF), PagerError::Response));
    lies
}

/// The commit of the page that leaves the cache is answered with a lie:
/// the pager refuses, keeps its tree, its counters and its pages, and
/// stops.
#[test]
fn a_commit_that_is_answered_with_a_lie_stops_the_pager() {
    for (what, change, error) in lies_about_a_commit() {
        let mut world: World = World::new(Layout::DEFAULT);
        world.fill_data_cache();
        world.check_store(0x2_0000, Width::Word, 0xaaaa_aaaa);
        world.check_store(0x2_0300, Width::Word, 0xbbbb_bbbb);
        let before = world.snapshot();
        let exchanges = world.platform.exchanges;

        world.tamper(lie_about(commits, change));
        assert_eq!(world.load(0x2_0400, Width::Byte), Err(error), "{what}");
        // The commit, and not the request that would have followed.
        assert_eq!(world.platform.exchanges, exchanges + 1, "{what}");
        assert_eq!(world.host.borrow().traffic(), (4, 1));
        let before = Snapshot {
            lfsr: world.pager.lfsr,
            ..before
        };
        world.assert_stopped_and_otherwise_unchanged(&before);

        // Stopped: not one more exchange, even with an honest host, and
        // even for a page that is cached.
        world.honest();
        let stopped = Err(PagerError::Stopped);
        assert_eq!(world.load(0x2_0000, Width::Word), stopped, "{what}");
        assert_eq!(world.load(0x2_0400, Width::Byte), stopped);
        assert_eq!(
            world.store(0x2_0000, Width::Word, 1),
            Err(PagerError::Stopped)
        );
        assert_eq!(world.fetch(0x1_0000), stopped);
        assert_eq!(world.read(0x2_0000, 8).1, Err(PagerError::Stopped));
        assert_eq!(world.write(0x2_0000, &[0; 8]), Err(PagerError::Stopped));
        let (pager, platform) = (&mut world.pager, &mut world.platform);
        assert_eq!(pager.send(platform, 0x2_0000, 8), Err(PagerError::Stopped));
        assert_eq!(pager.receive(platform, 0x2_0000, 8), stopped);
        assert_eq!(world.platform.exchanges, exchanges + 1);
        assert_eq!(world.start(), Err(PagerError::AlreadyStarted));
        world.assert_stopped_and_otherwise_unchanged(&before);
    }
}

/// The same for the commit that creates a page.
#[test]
fn the_creation_of_a_page_that_is_answered_with_a_lie_stops_the_pager() {
    for stack in [false, true] {
        for (what, change, error) in lies_about_a_commit() {
            let mut world: World = World::new(Layout::DEFAULT);
            // A tree of more than a few entries.
            world.touch(0x2_0800);
            world.touch(0x7fff_fe00);
            let before = world.snapshot();
            let exchanges = world.platform.exchanges;

            world.tamper(lie_about(commits, change));
            let addr = if stack { 0x7fff_fd00 } else { 0x2_0900 };
            assert_eq!(world.load(addr, Width::Byte), Err(error), "{what}");
            assert_eq!(world.platform.exchanges, exchanges + 1, "{what}");
            // The section goes as far as it went.
            world.assert_stopped_and_otherwise_unchanged(&before);
            assert_eq!(world.pager.data_top.get(), 0x2_0900);
            assert_eq!(world.pager.stack_bottom.get(), 0x7fff_fe00);
        }
    }
}

/// Several pages are created for one access, and the host lies about the
/// third: two exist, and the pager has stopped, so that they are not
/// created again.
#[test]
fn a_lie_in_the_middle_of_a_growth_stops_the_pager() {
    for stack in [false, true] {
        let mut world: World = World::new(Layout::DEFAULT);
        let mut count = 0;
        world.tamper(lie_about(commits, move |reply| {
            count += 1;
            if count == 3 {
                flip(5, 0)(reply)
            } else {
                Ok(reply)
            }
        }));
        let (addr, created) = match stack {
            // Created from the page that is accessed up.
            true => (0x7fff_f900, [0x7fff_f900, 0x7fff_fa00]),
            false => (0x2_0b00, [0x2_0600, 0x2_0700]),
        };
        assert_eq!(world.store(addr, Width::Word, 1), Err(PagerError::Proof));
        assert_eq!(world.state(), STOPPED);
        assert!(world.slots().iter().all(|slot| slot.0 == FREE));

        // The tree has the two pages that were acknowledged.
        let mut reference = Host::new(world.layout).tree;
        for addr in created {
            reference.push(Entry::new(addr, 1));
        }
        let tree = world.pager.tree.as_ref().unwrap();
        assert!(tree.holds(&reference.root(), 8, Entry::new(created[1], 1)));
        // The data goes as far as what was created. The stack is only
        // said to go down once all of it exists.
        let top = if stack { 0x2_0600 } else { 0x2_0800 };
        assert_eq!(world.pager.data_top.get(), top);
        assert_eq!(world.pager.stack_bottom.get(), 0x8000_0000);

        world.honest();
        let exchanges = world.platform.exchanges;
        assert_eq!(world.store(addr, Width::Word, 1), Err(PagerError::Stopped));
        assert_eq!(world.platform.exchanges, exchanges);
    }
}

/// A pager that stopped starts again after a reset, as a new run.
#[test]
fn a_stopped_pager_runs_again_after_a_reset() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.fill_data_cache();
    world.tamper(lie_about(commits, fail));
    assert_eq!(
        world.load(0x2_0400, Width::Byte),
        Err(PagerError::Transport)
    );
    assert_eq!(world.state(), STOPPED);

    world.honest();
    world.pager.reset();
    assert_eq!(world.state(), IDLE);
    assert!(world.start().is_ok());
    world.check_fetch(0x1_0000);
}

// ------------------------------------------------------------ the counter

/// The counter of a page at its last value: the page is not committed
/// again, and nothing is sent.
#[test]
fn a_counter_at_its_last_value_is_not_incremented() {
    let mut world: World<4, 4, 1> = World::new(Layout::DEFAULT);
    world.touch(0x2_0100);
    world.pager.caches.of_mut(SectionId::Data)[0]
        .counter
        .set(u32::MAX);
    let exchanges = world.platform.exchanges;
    let before = world.snapshot();

    // Another page of the data wants the slot.
    assert_eq!(
        world.load(0x2_0200, Width::Byte),
        Err(PagerError::CounterExhausted)
    );
    assert_eq!(
        world.store(0x2_0600, Width::Byte, 1),
        Err(PagerError::CounterExhausted)
    );
    assert_eq!(world.platform.exchanges, exchanges);
    let before = Snapshot {
        lfsr: world.pager.lfsr,
        ..before
    };
    world.assert_unchanged(&before);
    assert_eq!(world.state(), RUNNING);

    // The page is still there, and the rest of memory too.
    assert_eq!(
        world.load(0x2_0100, Width::Byte),
        world.model.load(0x2_0100, Width::Byte)
    );
    world.check_fetch(0x1_0000);
    world.check_store(0x7fff_fff0, Width::Word, 5);

    // One below the last value is committed, once.
    let mut world: World<4, 4, 1> = World::new(Layout::DEFAULT);
    world.touch(0x2_0100);
    world.pager.caches.of_mut(SectionId::Data)[0]
        .counter
        .set(u32::MAX - 1);
    // The host of the test would refuse this counter: the reply is not
    // the point.
    world.tamper(lie_about(commits, fail));
    assert_eq!(
        world.load(0x2_0200, Width::Byte),
        Err(PagerError::Transport)
    );
    let host = world.host.borrow();
    let commit = host.requests.last().unwrap();
    assert_eq!(commit[..2], Command::CommitPage.to_bytes());
    assert_eq!(commit[6..10], u32::MAX.to_le_bytes());
}

// ------------------------------------------------------- what the guest asks

#[test]
fn a_store_to_the_code_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.check_fetch(0x1_0200);
    let exchanges = world.platform.exchanges;
    let before = world.snapshot();
    for addr in [0x1_0000, 0x1_0200, 0x1_0204, 0x1_09fc] {
        for width in [Width::Byte, Width::Half, Width::Word] {
            assert_eq!(world.store(addr, width, 0), Err(PagerError::ReadOnly));
            world.check_store(addr, width, 0xffff_ffff);
        }
        assert_eq!(world.write(addr, &[0; 4]), Err(PagerError::ReadOnly));
        world.check_write(addr, &[0xff; 600]);
    }
    assert_eq!(world.write(0x1_09f0, &[0; 0x20]), Err(PagerError::ReadOnly));
    assert_eq!(world.platform.exchanges, exchanges);
    world.assert_unchanged(&before);
    world.check_fetch(0x1_0200);
    world.check();
}

/// The commit of a page of the code, which nothing asks for: the cache of
/// the code is never committed. Called directly, it is refused before
/// anything is encrypted or sent.
#[test]
fn a_page_of_the_code_is_never_committed() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.check_fetch(0x1_0200);
    let exchanges = world.platform.exchanges;
    let before = world.snapshot();
    let committed = world.pager.commit(&mut world.platform, SectionId::Code, 0);
    assert_eq!(committed, Err(PagerError::ReadOnly));
    assert_eq!(world.platform.exchanges, exchanges);
    world.assert_unchanged(&before);

    // Nor is a page created in the code, or where a page exists.
    for (section, page) in [
        (SectionId::Code, 0x1_0300),
        (SectionId::Data, 0x1_0300),
        (SectionId::Data, 0x2_0500),
        (SectionId::Data, 0x2_0700),
        (SectionId::Stack, 0x8000_0000),
        (SectionId::Stack, 0x2_0600),
    ] {
        let mut world: World = World::new(Layout::DEFAULT);
        let created = world.pager.create(&mut world.platform, section, page);
        assert_eq!(
            created,
            Err(PagerError::Inconsistent),
            "{section:?} {page:#x}"
        );
        assert_eq!(world.platform.exchanges, 1);
    }
}

#[test]
fn an_access_outside_every_section_is_refused() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.touch(0x2_0000);
    let exchanges = world.platform.exchanges;
    let before = world.snapshot();
    let outside = [
        0,
        0xff,
        0xffff,
        0x1_0a00,
        0x1_ffff,
        0x2_4000,
        0x7ffe_ffff,
        0x8000_0000,
        0xffff_ff00,
        u32::MAX,
    ];
    for addr in outside {
        let out = Err(PagerError::OutOfSection);
        assert_eq!(world.load(addr, Width::Byte), out, "{addr:#x}");
        assert_eq!(
            world.store(addr, Width::Byte, 0),
            Err(PagerError::OutOfSection)
        );
        assert_eq!(world.read(addr, 1).1, Err(PagerError::OutOfSection));
        assert_eq!(world.write(addr, &[0]), Err(PagerError::OutOfSection));
        let (pager, platform) = (&mut world.pager, &mut world.platform);
        assert_eq!(pager.send(platform, addr, 1), Err(PagerError::OutOfSection));
        world.check_load(addr, Width::Byte);
        world.check_store(addr, Width::Byte, 0xff);
    }
    assert_eq!(world.platform.exchanges, exchanges);
    world.assert_unchanged(&before);
}

/// A page that the host does not have: the host of the tests fails the
/// exchange, as upstream's does.
#[test]
fn a_page_that_the_host_does_not_have_is_a_transport_error() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.host.borrow_mut().pages.remove(&0x1_0500);
    let before = world.snapshot();
    assert_eq!(world.fetch(0x1_0500), Err(PagerError::Transport));
    world.assert_unchanged(&before);
}

/// A decrypted page is what the guest wrote: the test decrypts what the
/// host stores with the key of the pager, and finds the model.
#[test]
fn what_the_host_stores_is_the_page_encrypted_under_the_dynamic_key() {
    let (world, page) = with_a_committed_page();
    let host = world.host.borrow();
    let stored = host.pages[&page];
    let mut data = stored.data;
    let iv = super::super::page_iv(Entry::new(page, stored.counter));
    let key = world.pager.keys.aes_dynamic;
    TestPlatform::new().aes256_cbc_decrypt(&key, &iv, &mut data);
    assert!(data == world.model.page(page));
    assert_ne!(stored.data, data);
}
