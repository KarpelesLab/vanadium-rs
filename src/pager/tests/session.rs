// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! An honest host: the guest reads its code, reads and writes its data,
//! grows its heap and its stack, over more pages than the caches hold, and
//! finds every byte as the model has it.

use super::*;
use crate::pager::page_iv;
use crate::platform::Platform;
use crate::wire::Command;

const WIDTHS: [Width; 3] = [Width::Byte, Width::Half, Width::Word];

/// An address that an application of the default layout may use: mostly
/// in the pages that a run touches, now and then anywhere.
pub(super) fn address(rng: &mut Rng) -> u32 {
    let layout = Layout::DEFAULT;
    match rng.below(16) {
        // the code
        0..=2 => layout.code.start + rng.below(0xa00) as u32,
        // the data that the package provides
        3..=5 => layout.data.start + rng.below(0x600) as u32,
        // 18 pages of heap
        6..=9 => layout.bss + rng.below(0x1200) as u32,
        // 16 pages of stack, and at times 8 more
        10..=13 => layout.stack.end - 1 - rng.below(0x1000) as u32,
        14 => layout.stack.end - 1 - rng.below(0x1800) as u32,
        _ => rng.word(),
    }
}

/// One operation that the guest could do, checked against the model.
pub(super) fn step<const C: usize, const S: usize, const D: usize>(
    world: &mut World<C, S, D>,
    rng: &mut Rng,
) {
    let addr = address(rng);
    match rng.below(10) {
        0..=2 => world.check_load(addr, rng.pick(&WIDTHS)),
        3..=5 => world.check_store(addr, rng.pick(&WIDTHS), rng.word()),
        6 | 7 => world.check_fetch(addr & !rng.pick(&[0, 1, 1, 1])),
        8 => world.check_read(addr, rng.below(700)),
        _ => {
            let len = rng.below(700);
            let bytes = rng.bytes(len);
            world.check_write(addr, &bytes);
        }
    }
}

/// Every page that exists, read through the pager, is what the model has.
fn check_all_of_memory<const C: usize, const S: usize, const D: usize>(world: &mut World<C, S, D>) {
    let layout = world.layout;
    let (top, bottom) = (world.pager.data_top.get(), world.pager.stack_bottom.get());
    let ranges = [
        (layout.code.start, layout.code.end),
        (layout.data.start, top),
        (bottom, layout.stack.end),
    ];
    for (from, to) in ranges {
        world.check_read(from, (to - from) as usize);
    }
    world.check();
}

/// A few thousand operations from a seeded generator, with `C`, `S` and
/// `D` slots: the pager and the model agree at each step, and at the end
/// the host's tree and the device's do.
fn session<const C: usize, const S: usize, const D: usize>(seed: u64, steps: usize) {
    let mut world: World<C, S, D> = World::new(Layout::DEFAULT);
    let mut rng = Rng(seed);
    for _ in 0..steps {
        step(&mut world, &mut rng);
        world.check();
    }
    assert_eq!(world.state(), RUNNING);
    check_all_of_memory(&mut world);

    // The run did what it is here for: more pages than slots, in every
    // section, so pages were evicted, committed and requested again.
    let host = world.host.borrow();
    let (requests, commits) = host.traffic();
    let recommitted = host.commits.iter().filter(|(entry, _)| entry.counter > 1);
    assert!(requests > steps / 8, "{requests} page requests");
    assert!(commits > steps / 8, "{commits} commits");
    assert!(recommitted.count() > steps / 16);
    assert!(
        host.recalled > steps / 16,
        "{} pages came back",
        host.recalled
    );
    assert!(world.pager.data_top.get() >= 0x2_1000, "the heap has grown");
    assert!(
        world.pager.stack_bottom.get() <= 0x7fff_f000,
        "the stack has grown"
    );
    assert!(host.tree.len() > 30);
}

#[test]
fn a_seeded_session_agrees_with_the_model_at_each_step() {
    session::<4, 4, 4>(0x7061_6765_7220_3434, 4000);
}

#[test]
fn a_seeded_session_with_one_slot_a_cache() {
    session::<1, 1, 1>(0x7061_6765_7220_3131, 1500);
}

#[test]
fn a_seeded_session_with_caches_of_other_sizes() {
    session::<2, 3, 5>(0x7061_6765_7220_3233, 2000);
    session::<8, 2, 16>(0x7061_6765_7220_3832, 2000);
}

/// How many of the commits of a session are of a page that the guest had
/// not changed since the host last had it: what a dirty bit would save.
/// Shown with `--nocapture`.
#[test]
fn a_session_commits_pages_that_did_not_change_too() {
    let mut world: World = World::new(Layout::DEFAULT);
    let mut rng = Rng(0x6469_7274_7920_6269);
    for _ in 0..4000 {
        step(&mut world, &mut rng);
    }
    world.check();

    let key = world.pager.keys.aes_dynamic;
    let mut platform = TestPlatform::new();
    let mut clear = |entry: Entry, page: &host::StoredPage| {
        let mut data = page.data;
        if entry.counter != 0 {
            platform.aes256_cbc_decrypt(&key, &page_iv(entry), &mut data);
        }
        data
    };
    // The clear content of each page as the host last had it: the
    // package, then each commit.
    let host = world.host.borrow();
    let mut latest = Model::new(world.layout, &Host::new(world.layout)).pages;
    let (mut new, mut changed, mut unchanged) = (0, 0, 0);
    for (entry, page) in &host.commits {
        let data = clear(*entry, page);
        match latest.insert(entry.addr, data) {
            None => {
                assert_eq!((entry.counter, data), (1, [0; PAGE_SIZE]));
                new += 1;
            }
            Some(before) if before == data => unchanged += 1,
            Some(_) => changed += 1,
        }
    }
    std::println!(
        "{} commits: {new} of new pages, {changed} of pages that had changed, \
         {unchanged} of pages that had not",
        host.commits.len()
    );
    assert_eq!(new + changed + unchanged, host.commits.len());
    assert!(changed > 0 && unchanged > 0);
}

// --------------------------------------------------------------- the code

/// Ten pages of code through four slots: a page of the code is requested
/// and never committed, and one that left the cache is requested again.
#[test]
fn the_code_is_requested_and_never_committed() {
    let mut world: World = World::new(Layout::DEFAULT);
    for round in 0..3 {
        for page in host::pages(0x1_0000, 0x1_0a00) {
            world.check_fetch(page + 4 * round);
            world.check_load(page + 0x80, Width::Word);
            world.check();
        }
    }
    let host = world.host.borrow();
    let (requests, commits) = host.traffic();
    assert_eq!(commits, 0);
    assert!(requests >= 10 + 6, "{requests} requests for 10 pages");
    // Nothing but page requests: 6 bytes each.
    assert!(
        host.requests
            .iter()
            .skip(1)
            .all(|request| request.len() == 6)
    );
    // A page of the code stays at counter 0, in clear, as provided.
    assert!(world.slots().iter().take(4).all(|slot| slot.1 == 0));
}

#[test]
fn the_slot_of_the_last_instruction_is_tried_first() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.check_fetch(0x1_0300);
    let exchanges = world.platform.exchanges;
    for pc in (0x1_0300..0x1_0400).step_by(2) {
        world.check_fetch(pc & !3);
    }
    assert_eq!(world.platform.exchanges, exchanges);
    // The hint is only a hint: another page, and back.
    world.check_fetch(0x1_0500);
    world.check_fetch(0x1_0300);
    world.check_fetch(0x1_0100);
    world.check_fetch(0x1_0500);
    assert_eq!(world.platform.exchanges, exchanges + 2);
}

/// `c.nop`: a 16-bit instruction.
const SHORT: [u8; 2] = [0x01, 0x00];
/// `addi a0, a0, 1`: a 32-bit instruction.
const LONG: [u8; 4] = [0x13, 0x05, 0x15, 0x00];

/// A device whose code has `bytes` at `addr`.
fn with_code(layout: Layout, addr: u32, bytes: &[u8]) -> World {
    let mut world: World = World::unstarted(layout);
    for (index, byte) in bytes.iter().enumerate() {
        let addr = addr.wrapping_add(index as u32);
        world.host.borrow_mut().provide(addr, &[*byte]);
        let page = world.model.pages.get_mut(&(addr & !0xff)).unwrap();
        page[(addr & 0xff) as usize] = *byte;
    }
    world.start().unwrap();
    world
}

#[test]
fn an_instruction_of_32_bits_can_straddle_two_pages() {
    let mut world = with_code(Layout::DEFAULT, 0x1_02fe, &LONG);
    assert_eq!(world.fetch(0x1_02fe), Ok(0x0015_0513));
    world.check_fetch(0x1_02fe);
    // Both pages were asked for, in order.
    let host = world.host.borrow();
    assert!(asks_for(&host.requests[1], 0x1_0200));
    assert!(asks_for(&host.requests[2], 0x1_0300));
    assert_eq!(host.requests.len(), 3);
}

/// At an address that is not a multiple of 4, the halves are read one
/// after the other, wherever they are.
#[test]
fn an_instruction_at_an_address_that_is_not_a_multiple_of_4() {
    let mut world = with_code(Layout::DEFAULT, 0x1_0402, &LONG);
    assert_eq!(world.fetch(0x1_0402), Ok(0x0015_0513));
    assert_eq!(world.platform.exchanges, 2, "one page");
    for pc in (0x1_0002..0x1_0a00).step_by(4) {
        world.check_fetch(pc);
    }
}

/// A 16-bit instruction in the last two bytes of a page of the code that
/// another one follows: the next page is asked for, as upstream does, and
/// the instruction is the low half of what comes back.
#[test]
fn an_instruction_of_16_bits_at_the_end_of_a_page() {
    let mut world = with_code(Layout::DEFAULT, 0x1_02fe, &SHORT);
    let fetched = world.fetch(0x1_02fe).unwrap();
    assert_eq!(fetched as u16, 0x0001);
    world.check_fetch(0x1_02fe);
    assert!(world.cached(0x1_0300));
}

/// The same in the last two bytes of the code: nothing follows, and
/// nothing is asked for.
#[test]
fn an_instruction_of_16_bits_at_the_end_of_the_code() {
    let mut world = with_code(Layout::DEFAULT, 0x1_09fe, &SHORT);
    assert_eq!(world.fetch(0x1_09fe), Ok(0x0001));
    world.check_fetch(0x1_09fe);
    assert_eq!(world.platform.exchanges, 2, "the manifest and one page");

    // Half of a 32-bit instruction there is not an instruction.
    let mut world = with_code(Layout::DEFAULT, 0x1_09fe, &LONG[..2]);
    assert_eq!(world.fetch(0x1_09fe), Err(PagerError::NotExecutable));
    world.check_fetch(0x1_09fe);
    // The last whole one is.
    world.check_fetch(0x1_09fc);
}

/// The end of the address space is an end too.
#[test]
fn an_instruction_of_16_bits_at_the_end_of_the_address_space() {
    let mut layout = Layout::DEFAULT;
    layout.code = Section::new(0xffff_fe00, 0xffff_ffff);
    let mut world = with_code(layout, 0xffff_fffe, &SHORT);
    assert_eq!(world.fetch(0xffff_fffe), Ok(0x0001));
    world.check_fetch(0xffff_fffc);
    world.check_fetch(0xffff_fefe);
}

#[test]
fn an_instruction_is_fetched_in_the_code_only() {
    let mut world: World = World::new(Layout::DEFAULT);
    let exchanges = world.platform.exchanges;
    for pc in [0x1_0001, 0x1_00ff, 0x2_0001, 1, u32::MAX] {
        assert_eq!(world.fetch(pc), Err(PagerError::Misaligned), "{pc:#x}");
    }
    let outside = [
        0,
        0xfffc,
        0x1_0a00,
        0x2_0000,
        0x2_0002,
        0x7fff_fff0,
        0xffff_fffe,
    ];
    for pc in outside {
        assert_eq!(world.fetch(pc), Err(PagerError::NotExecutable), "{pc:#x}");
        world.check_fetch(pc);
    }
    // The data is cached, and still not code.
    world.touch(0x2_0000);
    assert_eq!(world.fetch(0x2_0000), Err(PagerError::NotExecutable));
    assert_eq!(world.platform.exchanges, exchanges + 1);
}

// ------------------------------------------------------- the data, written

/// A page that the guest wrote leaves the cache encrypted, and comes back
/// as it was.
#[test]
fn a_page_that_was_written_comes_back_as_it_was() {
    let mut world: World = World::new(Layout::DEFAULT);
    for page in host::pages(0x2_0000, 0x2_0600) {
        world.check_write(page + 0x10, &[(page >> 8) as u8; 0x20]);
    }
    world.check();
    {
        // Six pages through four slots: at least two were committed.
        let host = world.host.borrow();
        let (_, commits) = host.traffic();
        assert!(commits >= 2);
        for (entry, page) in &host.commits {
            assert_eq!(entry.counter, 1);
            // Not in clear, and not under the key of the package.
            let clear = world.model.page(entry.addr);
            assert_ne!(page.data, clear);
            let key = &world.pager.keys.hmac_dynamic;
            assert_eq!(page.mac, host::page_mac(key, &page.data, *entry));
        }
    }
    for round in 0..3 {
        for page in host::pages(0x2_0000, 0x2_0600) {
            world.check_read(page, 0x100);
            world.check_store(page + 0x40 + round, Width::Byte, round);
            world.check();
        }
    }
    // The counters went on from where they were.
    let host = world.host.borrow();
    assert!(host.pages.values().any(|page| page.counter >= 2));
    assert!(host.recalled > 0);
}

/// As upstream, the page that leaves a writeable cache is committed
/// whether the guest changed it or not.
#[test]
fn a_page_that_was_only_read_is_committed_when_it_leaves() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.fill_data_cache();
    assert_eq!(world.host.borrow().traffic(), (4, 0));
    world.touch(0x2_0400);
    let host = world.host.borrow();
    assert_eq!(host.traffic(), (5, 1));
    // The commit comes before the request.
    let commit = host.requests[5].clone();
    assert_eq!(commit[..2], Command::CommitPage.to_bytes());
    assert!(asks_for(&host.requests[6], 0x2_0400));
}

#[test]
fn an_access_of_the_cpu_is_within_one_page() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.touch(0x2_0000);
    world.touch(0x2_0100);
    let exchanges = world.platform.exchanges;
    let across = [
        (0x2_00ff, Width::Half),
        (0x2_00fd, Width::Word),
        (0x2_00ff, Width::Word),
    ];
    for (addr, width) in across {
        assert_eq!(world.load(addr, width), Err(PagerError::PageBoundary));
        assert_eq!(world.store(addr, width, 0), Err(PagerError::PageBoundary));
        world.check_load(addr, width);
        world.check_store(addr, width, 0x5555_5555);
    }
    // Up to the last byte of the page.
    for (addr, width) in [
        (0x2_00ff, Width::Byte),
        (0x2_00fe, Width::Half),
        (0x2_00fc, Width::Word),
    ] {
        world.check_store(addr, width, 0x8765_4321);
        world.check_load(addr, width);
    }
    assert_eq!(world.platform.exchanges, exchanges);
    // The top of the address space is a page boundary too.
    assert_eq!(
        world.load(u32::MAX, Width::Half),
        Err(PagerError::PageBoundary)
    );
}

/// A buffer of a system call is copied page by page, and can cross as
/// many as it wants.
#[test]
fn a_buffer_crosses_pages() {
    let mut world: World = World::new(Layout::DEFAULT);
    let mut rng = Rng(7);
    for (addr, len) in [
        (0x2_00f0, 0x20),
        (0x2_0001, 0x5fe),
        (0x2_05ff, 1),
        (0x2_0300, 0),
    ] {
        world.check_write(addr, &rng.bytes(len));
        world.check_read(addr, len);
        world.check();
    }
    // From the code to its end, and not further.
    world.check_read(0x1_0880, 0x180);
    let (bytes, result) = world.read(0x1_0980, 0x100);
    assert_eq!(result, Err(PagerError::OutOfSection));
    assert!(bytes[0x80..].iter().all(|byte| *byte == 0xa5));
    world.check_read(0x1_0980, 0x100);
}

// ------------------------------------------------------------------ growth

/// The pages of the data above `bss` are created on their first access,
/// with all the pages below them, in ascending order.
#[test]
fn the_heap_grows_from_zeros() {
    let mut world: World = World::new(Layout::DEFAULT);
    // The page of `bss` itself.
    world.check_load(0x2_0600, Width::Word);
    assert_eq!(world.pager.data_top.get(), 0x2_0700);
    {
        let host = world.host.borrow();
        assert_eq!(host.traffic(), (0, 1), "created, not requested");
        let (entry, _) = host.commits[0];
        assert_eq!(entry, Entry::new(0x2_0600, 1));
    }
    world.check();

    // Five pages further: the four between are created too.
    world.check_store(0x2_0b08, Width::Half, 0xbeef);
    assert_eq!(world.pager.data_top.get(), 0x2_0c00);
    {
        let host = world.host.borrow();
        let created: Vec<u32> = host.commits.iter().map(|(entry, _)| entry.addr).collect();
        // 0x20600 left the cache when its slot was needed... or not: the
        // cache had free slots. Six commits, six new pages, in order.
        assert_eq!(
            created,
            [0x2_0600, 0x2_0700, 0x2_0800, 0x2_0900, 0x2_0a00, 0x2_0b00]
        );
        assert!(host.commits.iter().all(|(entry, _)| entry.counter == 1));
        assert_eq!(host.tree.len(), 6 + 6);
    }
    world.check();
    for page in host::pages(0x2_0600, 0x2_0c00) {
        world.check_read(page, 0x100);
    }
    world.check_load(0x2_0b08, Width::Half);
    world.check();
}

/// The pages of the stack are created from the one that is accessed to
/// the lowest one that exists, in ascending order as upstream.
#[test]
fn the_stack_grows_from_zeros() {
    let mut world: World = World::new(Layout::DEFAULT);
    world.check_store(0x7fff_fffc, Width::Word, 0x1111_1111);
    assert_eq!(world.pager.stack_bottom.get(), 0x7fff_ff00);
    world.check();

    world.check_load(0x7fff_fa10, Width::Word);
    assert_eq!(world.pager.stack_bottom.get(), 0x7fff_fa00);
    {
        let host = world.host.borrow();
        let created: Vec<u32> = host.commits.iter().map(|(entry, _)| entry.addr).collect();
        let expected = [
            0x7fff_ff00,
            0x7fff_fa00,
            0x7fff_fb00,
            0x7fff_fc00,
            0x7fff_fd00,
            0x7fff_fe00,
        ];
        assert_eq!(created, expected);
        assert_eq!(host.traffic(), (0, 6));
    }
    world.check();
    world.check_load(0x7fff_fffc, Width::Word);
    for page in host::pages(0x7fff_fa00, 0x8000_0000) {
        world.check_read(page, 0x100);
        world.check();
    }
    // Nothing was created twice.
    assert_eq!(world.host.borrow().tree.len(), 6 + 6);
}

/// The whole stack and the whole heap: every page is created once, and
/// the sections end where the manifest says.
#[test]
fn the_heap_and_the_stack_grow_to_the_ends_of_their_sections() {
    let mut layout = Layout::DEFAULT;
    layout.data = Section::new(0x2_0000, 0x2_1000);
    layout.stack = Section::new(0x7fff_f000, 0x8000_0000);
    let mut world: World = World::new(layout);
    world.check_store(0x2_0fff, Width::Byte, 0x77);
    world.check_store(0x7fff_f000, Width::Byte, 0x88);
    assert_eq!(world.pager.data_top.get(), 0x2_1000);
    assert_eq!(world.pager.stack_bottom.get(), 0x7fff_f000);
    assert_eq!(world.host.borrow().tree.len(), 16 + 16);
    world.check();
    for addr in [0x2_1000, 0x7fff_efff, 0x7fff_ef00, 0x8000_0000] {
        assert_eq!(world.load(addr, Width::Byte), Err(PagerError::OutOfSection));
        world.check_store(addr, Width::Byte, 1);
    }
    check_all_of_memory(&mut world);
}

// ---------------------------------------------------- the ends of the space

/// Address 0 is the address of a page like the others.
#[test]
fn a_section_can_start_at_address_zero() {
    let mut layout = Layout::DEFAULT;
    layout.code = Section::new(0, 0x600);
    layout.pc = 0;
    let mut world: World = World::new(layout);
    assert_eq!(world.platform.exchanges, 1);
    // The page at 0 is requested, not found in an empty cache.
    world.check_fetch(0);
    assert_eq!(world.platform.exchanges, 2);
    assert!(asks_for(&world.host.borrow().requests[1], 0));
    for page in host::pages(0, 0x600) {
        world.check_fetch(page + 8);
        world.check_load(page + 0x81, Width::Half);
        world.check();
    }
    world.check_fetch(0);

    // The same for a page that is written.
    let mut layout = Layout::DEFAULT;
    layout.code = Section::new(0x4_0000, 0x4_0200);
    layout.data = Section::new(0, 0x1000);
    layout.bss = 0x200;
    let mut world: World = World::new(layout);
    for round in 0..3 {
        for page in host::pages(0, 0x800) {
            world.check_store(page + round, Width::Byte, 0x40 + round);
            world.check_load(page, Width::Word);
            world.check();
        }
    }
    check_all_of_memory(&mut world);
}

/// The last page of the address space can be data: the heap grows up to
/// it, and no further.
#[test]
fn the_data_can_end_with_the_address_space() {
    let mut layout = Layout::DEFAULT;
    layout.data = Section::new(0xffff_f800, 0xffff_ffff);
    layout.bss = 0xffff_fa00;
    let mut world: World = World::new(layout);
    world.check_store(0xffff_fffc, Width::Word, 0xdead_beef);
    assert_eq!(world.pager.data_top.get(), u32::MAX);
    assert_eq!(world.host.borrow().tree.len(), 8);
    world.check();
    for round in 0..2 {
        for page in host::pages(0xffff_f800, 0xffff_ffff) {
            world.check_store(page + 4, Width::Word, page + round);
            world.check();
        }
    }
    world.check_load(0xffff_fffc, Width::Word);
    // A buffer that goes past the end wraps to address 0, which is in no
    // section here.
    world.check_write(0xffff_fff0, &[0x33; 0x20]);
    world.check_read(0xffff_ffe0, 0x40);
    world.check_read(0xffff_f800, 0x800);
    world.check();
}

/// And when address 0 is in a section, the buffer goes on there.
#[test]
fn a_buffer_wraps_at_the_end_of_the_address_space() {
    let mut layout = Layout::DEFAULT;
    layout.code = Section::new(0, 0x200);
    layout.pc = 0;
    layout.data = Section::new(0xffff_fe00, 0xffff_ffff);
    layout.bss = 0xffff_ff00;
    let mut world: World = World::new(layout);
    world.check_write(0xffff_ff80, &[0x5a; 0x80]);
    world.check_read(0xffff_ff00, 0x300);
    assert_eq!(
        world.write(0xffff_fff0, &[1; 0x20]),
        Err(PagerError::ReadOnly)
    );
    world.check_write(0xffff_fff0, &[2; 0x20]);
    world.check_read(0xffff_ffc0, 0x80);
    world.check();
}
