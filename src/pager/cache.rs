// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A page cache: a few pages of one section, kept sorted by address.
//!
//! A cache is a slice of [`Slot`]s. The functions here take the slice, so
//! that the three caches of the pager, each with its own number of slots,
//! share one code.
//!
//! This is the port of the cache of upstream's `vm/src/memory.c`: the
//! binary search, the reordering and the choice of the slot that a new
//! page takes.
//!
//! # A free slot
//!
//! The address of a slot is that of its page, or [`FREE`], which no page
//! has: a page address is a multiple of the page size. A free slot is
//! then never the answer to a search, whatever the address searched, and
//! the page at address 0 is a page like the others. Upstream marks a free
//! slot with address 0.
//!
//! `FREE` is above every page address: the free slots are the last of a
//! sorted cache, where upstream's are the first. Which slot a page takes
//! in a cache that is not full is seen by nobody; once the cache is full
//! the order is the same.
//!
//! # Plain find, hardened authorize
//!
//! [`find`] is a plain search: a fault in it gives another index. What it
//! returns is not used before [`holds`] has confirmed, in the hardened
//! domain, that the index is one of the cache and that the slot there
//! holds the page that was asked for. An index is never used to reach a
//! slot otherwise than through `get`: a wrong one is `None`, not a panic.

use glitchshield::{GsBool, SecU32, SecUsize, gs_if};

use crate::PAGE_SIZE;
use crate::wire::SectionId;

/// The address of a slot that holds no page. Not a page address: its low
/// bits are set.
pub(super) const FREE: u32 = u32::MAX;

/// One page of guest memory, in clear. 272 bytes.
pub(super) struct Slot {
    /// Address of the page, or [`FREE`]. Protected: it is what a search
    /// matches, and what the page is committed under.
    pub(super) addr: SecU32,
    /// Counter of the version of the page that the host holds: the next
    /// commit is at this counter plus one. Protected: the counter of a
    /// page must never be used twice.
    pub(super) counter: SecU32,
    /// The page.
    pub(super) data: [u8; PAGE_SIZE],
}

impl Slot {
    /// A free slot.
    pub(super) const EMPTY: Self = Self {
        addr: SecU32::new(FREE),
        counter: SecU32::new(0),
        data: [0; PAGE_SIZE],
    };

    /// Frees the slot and erases its page.
    pub(super) fn clear(&mut self) {
        self.addr.set(FREE);
        self.counter.set(0);
        self.data = [0; PAGE_SIZE];
    }
}

/// The three caches of the pager, one for each section: `CODE`, `STACK`
/// and `DATA` slots.
///
/// One value, apart from the rest of the pager: a slot can then be
/// borrowed while the keys, the tree and the response buffer are.
pub(super) struct Caches<const CODE: usize, const STACK: usize, const DATA: usize> {
    code: [Slot; CODE],
    stack: [Slot; STACK],
    data: [Slot; DATA],
}

impl<const CODE: usize, const STACK: usize, const DATA: usize> Caches<CODE, STACK, DATA> {
    /// Three empty caches.
    pub(super) const fn new() -> Self {
        Self {
            code: [Slot::EMPTY; CODE],
            stack: [Slot::EMPTY; STACK],
            data: [Slot::EMPTY; DATA],
        }
    }

    /// The cache of `section`.
    pub(super) fn of(&self, section: SectionId) -> &[Slot] {
        match section {
            SectionId::Code => &self.code,
            SectionId::Stack => &self.stack,
            SectionId::Data => &self.data,
        }
    }

    /// The cache of `section`, to change it.
    pub(super) fn of_mut(&mut self, section: SectionId) -> &mut [Slot] {
        match section {
            SectionId::Code => &mut self.code,
            SectionId::Stack => &mut self.stack,
            SectionId::Data => &mut self.data,
        }
    }

    /// Frees every slot and erases every page.
    pub(super) fn clear(&mut self) {
        for section in &SectionId::ALL {
            for slot in self.of_mut(*section) {
                slot.clear();
            }
        }
    }
}

/// The sequence that picks the page to evict from a full cache: upstream's
/// 16-bit xorshift, from upstream's seed, so that the same accesses evict
/// the same pages on both sides.
///
/// Not a security parameter: which page leaves changes the traffic, not
/// what is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Lfsr(u16);

impl Lfsr {
    /// The sequence at its start. Any non-zero state would do.
    pub(super) const fn new() -> Self {
        Self(0xACE1)
    }

    /// The next number.
    pub(super) fn next(&mut self) -> u16 {
        let mut state = self.0;
        state ^= state >> 7;
        state ^= state << 9;
        state ^= state >> 13;
        self.0 = state;
        state
    }
}

/// Index of the slot that holds the page at `page`, if the search finds
/// one. Plain: the caller confirms with [`holds`].
///
/// `page` is a page address. The slots are sorted, which [`settle`]
/// maintains.
pub(super) fn find(slots: &[Slot], page: u32) -> Option<usize> {
    let (mut low, mut high): (usize, usize) = (0, slots.len());
    while low < high {
        let middle = low.midpoint(high);
        let addr = slots.get(middle)?.addr.get();
        if addr == page {
            return Some(middle);
        }
        if addr < page {
            // `middle` is below `high`: this does not wrap.
            low = middle.wrapping_add(1);
        } else {
            high = middle;
        }
    }
    None
}

/// Is `index` a slot of this cache, and does it hold the page at `page`?
///
/// # What `TRUE` has established
///
/// `index` is below the number of slots, compared in the hardened domain
/// and not only by the bounds check of the language, and the protected
/// address of that slot is `page`. Since `page` is a page address, the
/// slot is not free.
pub(super) fn holds(slots: &[Slot], index: usize, page: u32) -> GsBool {
    let inside = SecUsize::from(index).lt(slots.len());
    let Some(slot) = slots.get(index) else {
        return GsBool::FALSE;
    };
    inside & slot.addr.eq(page)
}

/// Index of the slot that the next page takes: a free one if there is
/// one, else the one that `lfsr` picks. `None` for a cache without slots.
///
/// The free slots are the last ones: one test of the last slot tells
/// whether there is one. The sequence is only advanced for a full cache,
/// as upstream's.
pub(super) fn victim(slots: &[Slot], lfsr: &mut Lfsr) -> Option<usize> {
    let last = slots.len().checked_sub(1)?;
    gs_if!((slots.get(last)?.addr.eq(FREE)) {
        Some(last)
    } else {
        usize::from(lfsr.next()).checked_rem(slots.len())
    })
}

/// Puts the slot at `index`, whose address has just changed, where the
/// order wants it, and returns its new index. The other slots must be
/// sorted.
///
/// The slot moves one place at a time, by exchanges with its neighbour: a
/// rotation would do the same with a slot of 272 bytes on the stack.
pub(super) fn settle(slots: &mut [Slot], index: usize) -> usize {
    let Some(slot) = slots.get(index) else {
        return index;
    };
    let addr = slot.addr.get();
    // The slots below it, once sorted, are those with a lower address.
    // Both numbers count slots: they do not wrap.
    let (mut target, mut other): (usize, usize) = (0, 0);
    for slot in slots.iter() {
        if other != index && slot.addr.get() < addr {
            target = target.wrapping_add(1);
        }
        other = other.wrapping_add(1);
    }
    // `at` moves between `index` and `target`, two indices: it does not
    // wrap either.
    let mut at = index;
    while at > target {
        at = at.wrapping_sub(1);
        exchange(slots, at);
    }
    while at < target {
        exchange(slots, at);
        at = at.wrapping_add(1);
    }
    target
}

/// Exchanges the slots at `low` and `low + 1`, if both are there.
fn exchange(slots: &mut [Slot], low: usize) {
    let pair = slots.get_mut(low..).and_then(|rest| rest.first_chunk_mut());
    if let Some([first, second]) = pair {
        core::mem::swap(first, second);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn addresses(slots: &[Slot]) -> Vec<u32> {
        slots.iter().map(|slot| slot.addr.get()).collect()
    }

    /// Loads the page at `page` as the pager does, without the host: the
    /// slot is filled with the low byte of the page number.
    fn load(slots: &mut [Slot], lfsr: &mut Lfsr, page: u32) -> usize {
        let index = victim(slots, lfsr).unwrap();
        slots[index].addr.set(page);
        slots[index].data = [(page >> 8) as u8; PAGE_SIZE];
        settle(slots, index)
    }

    #[test]
    fn a_slot_is_272_bytes() {
        assert_eq!(core::mem::size_of::<Slot>(), 272);
    }

    #[test]
    fn free_is_not_a_page_address() {
        assert_ne!(FREE & (PAGE_SIZE as u32 - 1), 0);
    }

    #[test]
    fn nothing_is_found_in_an_empty_cache() {
        let slots = [const { Slot::EMPTY }; 4];
        for page in [0, 0x100, 0xffff_ff00] {
            assert_eq!(find(&slots, page), None);
            for index in 0..6 {
                assert_eq!(holds(&slots, index, page), GsBool::FALSE);
            }
        }
        // A free slot does not hold "the page at FREE" for a caller that
        // would ask: there is no such page, and no caller asks.
        assert_eq!(find(&[], 0), None);
        assert_eq!(victim(&[], &mut Lfsr::new()), None);
    }

    #[test]
    fn the_page_at_address_zero_is_a_page() {
        let mut slots = [const { Slot::EMPTY }; 4];
        let mut lfsr = Lfsr::new();
        assert_eq!(find(&slots, 0), None);
        let index = load(&mut slots, &mut lfsr, 0);
        assert_eq!(index, 0);
        assert_eq!(find(&slots, 0), Some(0));
        assert_eq!(holds(&slots, 0, 0), GsBool::TRUE);
        assert_eq!(holds(&slots, 1, 0), GsBool::FALSE);
    }

    #[test]
    fn free_slots_are_taken_first_and_the_cache_stays_sorted() {
        let mut slots = [const { Slot::EMPTY }; 5];
        let mut lfsr = Lfsr::new();
        for page in [0x500, 0x100, 0x900, 0x300, 0x700] {
            let index = load(&mut slots, &mut lfsr, page);
            assert_eq!(slots[index].addr.get(), page);
            assert!(addresses(&slots).is_sorted());
        }
        // Free slots were there each time: the sequence has not moved.
        assert_eq!(lfsr, Lfsr::new());
        assert_eq!(addresses(&slots), [0x100, 0x300, 0x500, 0x700, 0x900]);
        for (index, page) in [0x100, 0x300, 0x500, 0x700, 0x900].into_iter().enumerate() {
            assert_eq!(find(&slots, page), Some(index));
            assert_eq!(holds(&slots, index, page), GsBool::TRUE);
            assert_eq!(slots[index].data[0], (page >> 8) as u8);
        }
        assert_eq!(find(&slots, 0x200), None);
        assert_eq!(find(&slots, 0), None);
        assert_eq!(find(&slots, 0xa00), None);
    }

    #[test]
    fn a_full_cache_evicts_what_the_sequence_picks() {
        let mut slots = [const { Slot::EMPTY }; 4];
        let mut lfsr = Lfsr::new();
        for page in [0x100, 0x200, 0x300, 0x400] {
            load(&mut slots, &mut lfsr, page);
        }
        let mut expected = Lfsr::new();
        let evicted = usize::from(expected.next()) % 4;
        assert_eq!(victim(&slots, &mut lfsr), Some(evicted));
        assert_eq!(lfsr, expected);
    }

    #[test]
    fn holds_refuses_what_find_did_not_return() {
        let mut slots = [const { Slot::EMPTY }; 4];
        let mut lfsr = Lfsr::new();
        for page in [0x100, 0x200, 0x300] {
            load(&mut slots, &mut lfsr, page);
        }
        for (index, page) in [0x100, 0x200, 0x300].into_iter().enumerate() {
            for wrong in [index.wrapping_sub(1), index + 1, 4, 5, usize::MAX] {
                assert_eq!(holds(&slots, wrong, page), GsBool::FALSE);
            }
        }
        assert_eq!(holds(&slots, 3, FREE), GsBool::TRUE, "the free slot");
    }

    /// Random loads into caches of every small size: sorted after each,
    /// every page that is in is found where it is, and the content
    /// follows the address when the slots move.
    #[test]
    fn random_loads_keep_the_order() {
        let mut state = 0x1234_5678_u32;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for size in 1..=7 {
            let mut slots: Vec<Slot> = (0..size).map(|_| Slot::EMPTY).collect();
            let mut lfsr = Lfsr::new();
            for _ in 0..400 {
                let page = (random() % 24) << 8;
                if let Some(index) = find(&slots, page) {
                    assert_eq!(holds(&slots, index, page), GsBool::TRUE);
                    continue;
                }
                let index = load(&mut slots, &mut lfsr, page);
                assert_eq!(find(&slots, page), Some(index));
                assert!(addresses(&slots).is_sorted(), "{size} slots");
                for slot in slots.iter().filter(|slot| slot.addr.get() != FREE) {
                    assert_eq!(slot.data, [(slot.addr.get() >> 8) as u8; PAGE_SIZE]);
                }
            }
        }
    }

    #[test]
    fn each_section_has_its_cache() {
        let mut caches = Caches::<1, 2, 3>::new();
        assert_eq!(caches.of(SectionId::Code).len(), 1);
        assert_eq!(caches.of(SectionId::Stack).len(), 2);
        assert_eq!(caches.of(SectionId::Data).len(), 3);
        for (number, section) in SectionId::ALL.into_iter().enumerate() {
            let slot = &mut caches.of_mut(section)[0];
            slot.addr.set(0x100 * number as u32);
            slot.data = [number as u8 + 1; PAGE_SIZE];
        }
        for (number, section) in SectionId::ALL.into_iter().enumerate() {
            assert_eq!(caches.of(section)[0].addr.get(), 0x100 * number as u32);
            assert_eq!(caches.of(section)[0].data[9], number as u8 + 1);
        }
        caches.clear();
        for section in SectionId::ALL {
            for slot in caches.of(section) {
                assert_eq!(slot.addr.get(), FREE);
                assert_eq!(slot.data, [0; PAGE_SIZE]);
            }
        }
    }

    #[test]
    fn clear_frees_and_erases() {
        let mut slot = Slot::EMPTY;
        slot.addr.set(0x100);
        slot.counter.set(3);
        slot.data = [0x55; PAGE_SIZE];
        slot.clear();
        assert_eq!(slot.addr.get(), FREE);
        assert_eq!(slot.counter.get(), 0);
        assert_eq!(slot.data, [0; PAGE_SIZE]);
    }
}
