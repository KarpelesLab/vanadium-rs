// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The start: what it takes from a signed manifest, and every way it
//! refuses one. A refused start leaves the pager as `Pager::new` made it.

use super::*;
use crate::pager::sections::samples::{INVALID, VALID, manifest};
use crate::platform::Platform;
use crate::wire::{MANIFEST_SIZE, Manifest};

/// The layout of the sample manifest of the tests of the sections, which
/// the changes of `VALID` and `INVALID` are written for.
fn sample_layout() -> Layout {
    let sample = manifest();
    Layout {
        code: sample.code,
        stack: sample.stack,
        data: sample.data,
        bss: sample.bss,
        pc: sample.pc,
    }
}

/// A device whose host has a manifest that `change` has gone over, and
/// that is signed as it is.
fn with_manifest(change: fn(&mut Manifest)) -> World {
    let world = World::unstarted(sample_layout());
    change(&mut world.host.borrow_mut().manifest);
    world
}

/// The start is refused for `reason`, and the pager is as new.
#[track_caller]
fn refuses(world: &mut World, started: Result<Start, PagerError>, reason: PagerError) {
    assert_eq!(started, Err(reason));
    let new = World::<4, 4, 4>::unstarted(world.layout);
    world.assert_unchanged(&new.snapshot());
    assert_eq!(world.state(), IDLE);
    assert_eq!(
        world.load(world.layout.pc, Width::Word),
        Err(PagerError::NotStarted)
    );
}

#[test]
fn an_honest_start_gives_the_entry_point_and_the_stack_pointer() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    let start = world.start().unwrap();
    assert_eq!(start.pc(), 0x1_0000);
    // 4 bytes below the end of the stack, aligned down to 16.
    assert_eq!(start.sp(), 0x7fff_fff0);

    // One exchange: the manifest. No page was asked for.
    assert_eq!(world.platform.exchanges, 1);
    assert_eq!(world.state(), RUNNING);
    assert_eq!(world.pager.data_top.get(), 0x2_0600);
    assert_eq!(world.pager.stack_bottom.get(), 0x8000_0000);
    assert!(world.slots().iter().all(|slot| slot.0 == FREE));

    let host = world.host.borrow();
    let keys = &world.pager.keys;
    assert_eq!(keys.hmac_static, host::static_key(&host.manifest.app_hash));
    assert_eq!(keys.present(), GsBool::TRUE);
    let tree = world.pager.tree.as_ref().unwrap();
    assert!(tree.holds(&host.manifest.tree_root, 6, Entry::new(0x2_0500, 0)));
    drop(host);
    world.check();
}

/// The start says which application it accepted: the name, the version
/// and the hash of the manifest that the host served and that was signed,
/// whole. A start that is refused says nothing: there is no `Start`.
#[test]
fn a_start_says_which_application_was_started() {
    let mut world = with_manifest(|manifest| {
        manifest.name = *b"an application of 32 bytes, full";
        manifest.version = *b"12.345.678-rc.90";
        manifest.app_hash = core::array::from_fn(|index| 0xa0 ^ index as u8);
    });
    let served = world.host.borrow().manifest.clone();

    // Under the signature of another manifest, the same bytes name
    // nothing.
    let mut other = served.clone();
    other.name[0] ^= 1;
    let started = world.start_with(&sign_manifest(&other.to_bytes()));
    refuses(&mut world, started, PagerError::Signature);

    let start = world.start().unwrap();
    assert_eq!(start.name(), &served.name);
    assert_eq!(start.version(), &served.version);
    assert_eq!(start.app_hash(), &served.app_hash);
    // It is the hash that the static key of the pages was derived from.
    assert_eq!(
        world.pager.keys.hmac_static,
        host::static_key(start.app_hash())
    );
    assert_eq!((start.pc(), start.sp()), (served.pc, 0x7fff_fff0));

    // The pager keeps none of it: a second start has nothing to say.
    assert_eq!(world.start(), Err(PagerError::AlreadyStarted));
}

/// The dynamic keys are the first two things that the device draws, the
/// encryption key first: upstream's order.
#[test]
fn the_dynamic_keys_are_drawn_in_upstreams_order() {
    let world: World = World::new(Layout::DEFAULT);
    let mut same_generator = TestPlatform::new();
    let (mut aes, mut hmac) = ([0; 32], [0; 32]);
    same_generator.random(&mut aes);
    same_generator.random(&mut hmac);
    assert_eq!(world.pager.keys.aes_dynamic, aes);
    assert_eq!(world.pager.keys.hmac_dynamic, hmac);
}

#[test]
fn the_stack_pointer_follows_the_end_of_the_stack() {
    for (end, sp) in [
        (0x8000_0000, 0x7fff_fff0),
        (0x1000, 0xff0),
        (0x7fff_0100, 0x7fff_00f0),
    ] {
        let mut layout = Layout::DEFAULT;
        layout.stack = Section::new(end - 0x100, end);
        let mut world: World = World::unstarted(layout);
        assert_eq!(world.start().unwrap().sp(), sp);
        assert_eq!(world.pager.stack_bottom.get(), end);
    }
}

/// `bss` need not be on a page boundary: the package provides the pages
/// below the one it is in.
#[test]
fn the_data_starts_where_the_page_of_bss_starts() {
    let mut layout = Layout::DEFAULT;
    layout.bss = 0x2_06c4;
    let world: World = World::new(layout);
    assert_eq!(world.pager.data_top.get(), 0x2_0600);
}

#[test]
fn nothing_is_served_before_the_start() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    let before = world.snapshot();
    let not_started = Err(PagerError::NotStarted);
    assert_eq!(world.fetch(0x1_0000), not_started);
    assert_eq!(world.load(0x1_0000, Width::Word), not_started);
    assert_eq!(
        world.store(0x2_0000, Width::Word, 1),
        Err(PagerError::NotStarted)
    );
    assert_eq!(world.read(0x2_0000, 16).1, Err(PagerError::NotStarted));
    assert_eq!(world.write(0x2_0000, &[1; 16]), Err(PagerError::NotStarted));
    let (pager, platform) = (&mut world.pager, &mut world.platform);
    assert_eq!(
        pager.send(platform, 0x2_0000, 16),
        Err(PagerError::NotStarted)
    );
    assert_eq!(pager.receive(platform, 0x2_0000, 16), not_started);
    // Not one request, not even for an empty buffer.
    assert_eq!(
        pager.read(platform, 0x2_0000, &mut []),
        Err(PagerError::NotStarted)
    );
    assert_eq!(world.platform.exchanges, 0);
    world.assert_unchanged(&before);
}

#[test]
fn a_wrong_signature_is_refused() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    let signature = world.signature();

    // One bit, anywhere.
    for bit in [0, 7, 100, 255] {
        let mut wrong = signature;
        wrong[bit / 8] ^= 1 << (bit % 8);
        let started = world.start_with(&wrong);
        refuses(&mut world, started, PagerError::Signature);
    }
    // A part of it, none of it, more than it.
    let longer = [&signature[..], &[0]].concat();
    for wrong in [&signature[..31], &[], &longer[..], &[0; 32]] {
        let started = world.start_with(wrong);
        refuses(&mut world, started, PagerError::Signature);
    }
    // The signature of another manifest.
    let mut other = world.host.borrow().manifest.clone();
    other.pc += 4;
    let started = world.start_with(&sign_manifest(&other.to_bytes()));
    refuses(&mut world, started, PagerError::Signature);

    // Nothing of that is left: the right signature starts the pager.
    assert!(world.start_with(&signature).is_ok());
    world.check();
}

/// The signature is over the bytes that the host sends: any bit of them.
#[test]
fn a_manifest_that_is_not_the_one_that_was_signed_is_refused() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    for bit in (0..8 * MANIFEST_SIZE).step_by(7) {
        world.tamper(move |_, reply| {
            let mut reply = reply?;
            reply[bit / 8] ^= 1 << (bit % 8);
            Ok(reply)
        });
        let started = world.start();
        refuses(&mut world, started, PagerError::Signature);
    }
    world.honest();
    assert!(world.start().is_ok());
}

/// A manifest that is signed, and wrong: one field at a time.
#[test]
fn each_invalid_field_of_a_signed_manifest_is_refused() {
    for (what, change) in INVALID {
        let mut world = with_manifest(change);
        let started = world.start();
        assert_eq!(started, Err(PagerError::Manifest), "{what}");
        refuses(&mut world, started, PagerError::Manifest);
        // The manifest was asked for, and nothing else.
        assert_eq!(world.platform.exchanges, 1, "{what}");
    }
}

#[test]
fn what_upstream_accepts_of_a_manifest_starts() {
    for (what, change) in VALID {
        let mut world = with_manifest(change);
        assert!(world.start().is_ok(), "{what}");
        assert_eq!(world.state(), RUNNING);
    }
}

#[test]
fn no_seed_no_start() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    world.platform = std::mem::take(&mut world.platform).without_seed();
    let started = world.start();
    refuses(&mut world, started, PagerError::NoSeed);
    // Not even the keys that need no seed.
    assert_eq!(world.pager.keys.present(), GsBool::FALSE);
    assert_eq!(world.pager.keys.aes_dynamic, [0; 32]);
    assert_eq!(world.pager.keys.hmac_dynamic, [0; 32]);
}

#[test]
fn a_reply_that_is_not_the_size_of_a_manifest_is_refused() {
    let mut world: World = World::unstarted(Layout::DEFAULT);
    let resize = |len: usize| {
        move |_: &[u8], reply: Reply| {
            let mut reply = reply?;
            reply.resize(len, 0);
            Ok(reply)
        }
    };
    for len in [0, 1, MANIFEST_SIZE - 1, MANIFEST_SIZE + 1, 292, 1349] {
        world.tamper(resize(len));
        let started = world.start();
        refuses(&mut world, started, PagerError::Response);
    }
    // Longer than any reply: the transport refuses it.
    world.tamper(resize(1350));
    let started = world.start();
    refuses(&mut world, started, PagerError::Transport);

    world.tamper(|_, _| Err(TransportError));
    let started = world.start();
    refuses(&mut world, started, PagerError::Transport);
}

#[test]
fn a_started_pager_does_not_start_again() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.check_store(0x2_0010, Width::Word, 0x1234_5678);
    let before = world.snapshot();
    let exchanges = world.platform.exchanges;

    assert_eq!(world.start(), Err(PagerError::AlreadyStarted));
    // Refused before the manifest is asked for.
    assert_eq!(world.platform.exchanges, exchanges);
    world.assert_unchanged(&before);
    world.check_load(0x2_0010, Width::Word);
}

#[test]
fn reset_ends_the_run_and_wipes_the_keys() {
    let mut world: World = World::new(Layout::DEFAULT);
    // A run that has committed pages.
    for page in 0..8 {
        world.check_store(0x2_0000 + 0x100 * page, Width::Word, page);
    }
    world.check_fetch(0x1_0000);
    let first_run = world.pager.keys.aes_dynamic;
    let static_key = world.pager.keys.hmac_static;

    world.pager.reset();
    let new = World::<4, 4, 4>::unstarted(world.layout);
    world.assert_unchanged(&new.snapshot());
    assert_eq!(world.pager.keys.present(), GsBool::FALSE);
    assert_eq!(
        world.load(0x2_0000, Width::Word),
        Err(PagerError::NotStarted)
    );

    // The next run has the same static key and other dynamic keys: what
    // the previous one committed is not authentic any more.
    assert!(world.start().is_ok());
    assert_eq!(world.pager.keys.hmac_static, static_key);
    assert_ne!(world.pager.keys.aes_dynamic, first_run);
    let committed = world.host.borrow().commits[0].0.addr;
    assert_eq!(world.load(committed, Width::Word), Err(PagerError::Mac));
    // The code is the package's: it is.
    world.check_fetch(0x1_0000);
}
