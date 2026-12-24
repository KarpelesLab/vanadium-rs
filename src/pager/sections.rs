// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The sections of guest memory: which page is in which, which may be
//! written, and what a manifest must say about them.
//!
//! This is the port of the classification of upstream's `vm/src/memory.c`
//! (`in_section`, `get_cache`, `memory_addr_writeable`) and of the checks
//! that `stream_init_app` of `vm/src/stream.c` makes on the sections of a
//! manifest.
//!
//! # A page, not an address
//!
//! As upstream, what is classified is the address of a page: a page is in
//! a section when its first byte is. The end of the code and of the data,
//! and the start of the stack, need not be on a page boundary: the page
//! that the end of a section cuts is in it whole, and the page that the
//! start of the stack cuts is not in it at all.
//!
//! # Hardening
//!
//! The bounds are [`SecU32`]s and every question is answered by hardened
//! comparisons, as a [`GsBool`]: "is this page in a section", "may it be
//! written" and "is this manifest coherent" are the decisions that a
//! skipped compare would turn into a store to the code or into an access
//! to memory that the application does not have.

use glitchshield::{GsBool, SecU32, gs_if};

use super::PagerError;
use crate::PAGE_SIZE;
use crate::wire::{MANIFEST_VERSION, Manifest, Section, SectionId};

/// The bits of an address that are its offset in its page.
pub(super) const OFFSET_MASK: u32 = PAGE_SIZE as u32 - 1;

/// The bounds of one section: from `start`, included, to `end`, excluded.
pub(super) struct Bounds {
    start: SecU32,
    end: SecU32,
}

impl Bounds {
    /// The bounds of no address.
    const fn new() -> Self {
        Self {
            start: SecU32::new(0),
            end: SecU32::new(0),
        }
    }

    fn set(&mut self, section: Section) {
        self.start.set(section.start);
        self.end.set(section.end);
    }

    /// Is `addr` in the section? `start <= addr`, and `addr < end`.
    pub(super) fn contains(&self, addr: u32) -> GsBool {
        self.start.le(addr) & self.end.gt(addr)
    }
}

/// The three sections of an application.
pub(super) struct Sections {
    /// The code: read-only.
    pub(super) code: Bounds,
    /// The stack: writeable.
    pub(super) stack: Bounds,
    /// The data, which contains the heap: writeable.
    pub(super) data: Bounds,
}

impl Sections {
    /// No section: no address is in any, which is how a pager that is not
    /// started refuses every access.
    pub(super) const fn new() -> Self {
        Self {
            code: Bounds::new(),
            stack: Bounds::new(),
            data: Bounds::new(),
        }
    }

    /// The sections of `manifest`, which the caller has verified.
    pub(super) fn set(&mut self, manifest: &Manifest) {
        self.code.set(manifest.code);
        self.stack.set(manifest.stack);
        self.data.set(manifest.data);
    }

    /// Back to no section.
    pub(super) fn clear(&mut self) {
        let nowhere = Section::new(0, 0);
        self.code.set(nowhere);
        self.stack.set(nowhere);
        self.data.set(nowhere);
    }

    /// The section of the page at `page`, for a read.
    ///
    /// The sections are tried in upstream's order: code, data, stack.
    /// [`PagerError::OutOfSection`] if the page is in none.
    pub(super) fn readable(&self, page: u32) -> Result<SectionId, PagerError> {
        gs_if!((self.code.contains(page)) {
            return Ok(SectionId::Code);
        });
        self.writeable_section(page)
    }

    /// The section of the page at `page`, for a write.
    ///
    /// [`PagerError::ReadOnly`] if the page is in the code,
    /// [`PagerError::OutOfSection`] if it is in no section.
    ///
    /// A function of its own, not a flag given to
    /// [`readable`](Self::readable): what makes a store a store is then
    /// the code that runs, not one bit of data.
    pub(super) fn writeable(&self, page: u32) -> Result<SectionId, PagerError> {
        gs_if!((self.code.contains(page)) {
            return Err(PagerError::ReadOnly);
        });
        self.writeable_section(page)
    }

    /// The writeable section of the page at `page`.
    fn writeable_section(&self, page: u32) -> Result<SectionId, PagerError> {
        gs_if!((self.data.contains(page)) {
            return Ok(SectionId::Data);
        });
        gs_if!((self.stack.contains(page)) {
            return Ok(SectionId::Stack);
        });
        Err(PagerError::OutOfSection)
    }

    /// Is `addr` in the code section? This is the read-only rule: a page
    /// of the code is served at counter 0 and without a proof, and is
    /// never committed.
    pub(super) fn is_code(&self, addr: u32) -> GsBool {
        self.code.contains(addr)
    }

    /// Is `addr` in a section that the VM writes: the data or the stack?
    /// Upstream's `memory_addr_writeable`.
    pub(super) fn is_writeable(&self, addr: u32) -> GsBool {
        self.data.contains(addr) | self.stack.contains(addr)
    }

    /// Is the page at `page` one of `section`, and of no section that is
    /// tried before it? What [`readable`](Self::readable) returns, as a
    /// decision: for the code that was told the section of a page and
    /// acts on it.
    pub(super) fn is_of(&self, section: SectionId, page: u32) -> GsBool {
        let code = self.code.contains(page);
        let data = self.data.contains(page);
        match section {
            SectionId::Code => code,
            SectionId::Data => !code & data,
            SectionId::Stack => !code & !data & self.stack.contains(page),
        }
    }
}

/// Is `value` the address of a page?
fn aligned(value: u32) -> GsBool {
    let mut offset = SecU32::from(value);
    offset &= OFFSET_MASK;
    offset.eq(0)
}

/// The number of the first page that starts at `addr` or after it: at
/// most 2^24, for an address in the last page.
fn page_from(addr: u32) -> u32 {
    /// A page is 2 to this power bytes.
    const PAGE_SHIFT: u32 = PAGE_SIZE.trailing_zeros();
    let cut = u32::from(addr & OFFSET_MASK != 0);
    // Neither the shift nor the sum has an overflow to check for.
    addr.wrapping_shr(PAGE_SHIFT).wrapping_add(cut)
}

/// Have the two sections no page in common?
///
/// The pages of a section are those whose first byte is in it: see the
/// [module documentation](self). They go from the first page at or after
/// its start to the page before the first one at or after its end.
fn apart(a: Section, b: Section) -> GsBool {
    let (a_first, a_end) = (page_from(a.start), page_from(a.end));
    let (b_first, b_end) = (page_from(b.start), page_from(b.end));
    // One is all below the other, or one has no page at all.
    SecU32::from(a_end).le(b_first)
        | SecU32::from(b_end).le(a_first)
        | SecU32::from(a_end).le(a_first)
        | SecU32::from(b_end).le(b_first)
}

/// Does `manifest` describe an application that this VM runs?
///
/// # What `TRUE` has established
///
/// * the format is [`MANIFEST_VERSION`];
/// * the end of the stack, where the stack pointer starts, and the starts
///   of the code and of the data are page addresses;
/// * the code and the stack are not empty, and the data does not end
///   before it starts;
/// * `bss` is in the data section, its end included;
/// * no page is in two sections.
///
/// These are upstream's checks, and two more. The version, which
/// upstream does not look at and its tools always write. And the sections
/// apart from each other, which upstream does not ask: a page of the
/// code and of the data would be read-only to the guest that the
/// manifest says may write it, and the heap and the stack grow page
/// after page through whatever is on their way. No tool makes such a
/// manifest for an application that runs.
///
/// The manifest is signed: this is a second line, against a signer that
/// was wrong and against a fault between the signature and here.
pub(super) fn coherent(manifest: &Manifest) -> GsBool {
    let version = SecU32::from(manifest.manifest_version).eq(MANIFEST_VERSION);
    let pages =
        aligned(manifest.stack.end) & aligned(manifest.code.start) & aligned(manifest.data.start);
    let data_start = SecU32::from(manifest.data.start);
    let order = SecU32::from(manifest.code.start).lt(manifest.code.end)
        & data_start.le(manifest.data.end)
        & SecU32::from(manifest.stack.start).lt(manifest.stack.end);
    let bss = data_start.le(manifest.bss) & SecU32::from(manifest.bss).le(manifest.data.end);
    let apart = apart(manifest.code, manifest.data)
        & apart(manifest.code, manifest.stack)
        & apart(manifest.data, manifest.stack);
    version & pages & order & bss & apart
}

/// A manifest, and every way it can be wrong: for the tests here and for
/// those of the start.
#[cfg(test)]
pub(super) mod samples {
    use super::*;
    use crate::proof::Entry;

    /// The manifest of an application that the VM runs.
    pub fn manifest() -> Manifest {
        Manifest {
            manifest_version: MANIFEST_VERSION,
            name: [0; 32],
            version: [0; 16],
            app_hash: [0; 32],
            pc: 0x1_0000,
            bss: 0x2_0300,
            code: Section::new(0x1_0000, 0x1_0600),
            stack: Section::new(0x7fff_0000, 0x8000_0000),
            data: Section::new(0x2_0000, 0x2_0b00),
            tree_root: [0; 32],
            tree_size: 0,
            last_entry: Entry::new(0, 0),
        }
    }

    /// A change to a manifest, and what it is.
    pub type Change = (&'static str, fn(&mut Manifest));

    /// Changes to [`manifest`] that upstream accepts, and this VM too:
    /// ends that are not on a page boundary, an empty data section, `bss`
    /// at either end of the data, sections that touch, a section that
    /// has no page where another has its pages.
    pub const VALID: [Change; 13] = [
        ("code end not on a page", |m| m.code.end = 0x1_0601),
        ("stack start not on a page", |m| m.stack.start = 0x7fff_0001),
        ("data end not on a page", |m| m.data.end = 0x2_0b01),
        ("bss not on a page", |m| m.bss = 0x2_0301),
        ("bss at the start of the data", |m| m.bss = m.data.start),
        ("bss at the end of the data", |m| m.bss = m.data.end),
        ("empty data", |m| {
            m.data = Section::new(0x2_0000, 0x2_0000);
            m.bss = 0x2_0000;
        }),
        ("data right after the code", |m| {
            m.data = Section::new(0x1_0600, 0x1_0b00);
            m.bss = 0x1_0700;
        }),
        ("data after the page that the end of the code cuts", |m| {
            m.code.end = 0x1_0501;
            m.data = Section::new(0x1_0600, 0x1_0b00);
            m.bss = 0x1_0700;
        }),
        ("stack right after the data", |m| {
            m.stack = Section::new(0x2_0b00, 0x2_1000)
        }),
        ("stack from inside the last page of the data", |m| {
            // The page that the start of the stack cuts is not its page.
            m.stack = Section::new(0x2_0a01, 0x2_1000)
        }),
        ("empty data inside the code", |m| {
            m.data = Section::new(0x1_0200, 0x1_0200);
            m.bss = 0x1_0200;
        }),
        ("stack without a page, inside the data", |m| {
            m.stack = Section::new(0x2_0401, 0x2_0500)
        }),
    ];

    /// Changes to [`manifest`] that make it wrong, one field at a time,
    /// then one section at a time.
    pub const INVALID: [Change; 23] = [
        ("version 0", |m| m.manifest_version = 0),
        ("version 2", |m| m.manifest_version = 2),
        ("stack end not on a page", |m| m.stack.end = 0x7fff_ff80),
        ("code start not on a page", |m| m.code.start = 0x1_0004),
        ("data start not on a page", |m| m.data.start = 0x2_0001),
        ("empty code", |m| m.code.end = m.code.start),
        ("code ends before it starts", |m| m.code.end = 0xff00),
        ("data ends before it starts", |m| {
            m.data.end = 0x1_ff00;
            m.bss = 0x1_ff00;
        }),
        ("empty stack", |m| m.stack.start = m.stack.end),
        ("stack ends before it starts", |m| {
            m.stack.start = 0x8000_0100
        }),
        ("bss below the data", |m| m.bss = 0x1_ffff),
        ("bss above the data", |m| m.bss = 0x2_0b01),
        ("bss far above the data", |m| m.bss = u32::MAX),
        ("bss at zero", |m| m.bss = 0),
        ("data over the last page of the code", |m| {
            m.data.start = 0x1_0500;
            m.bss = 0x1_0500;
        }),
        ("data from the page that the end of the code cuts", |m| {
            m.code.end = 0x1_0501;
            m.data.start = 0x1_0500;
            m.bss = 0x1_0500;
        }),
        ("data over all the code", |m| {
            m.data.start = 0xff00;
            m.bss = 0xff00;
        }),
        ("code inside the data", |m| {
            m.code = Section::new(0x2_0400, 0x2_0500)
        }),
        ("code over the first page of the data", |m| {
            m.code.end = 0x2_0001
        }),
        ("stack over the last page of the data", |m| {
            m.stack = Section::new(0x2_0a00, 0x2_1000)
        }),
        ("stack inside the data", |m| {
            m.stack = Section::new(0x2_0400, 0x2_0500)
        }),
        ("stack over the code", |m| {
            m.stack = Section::new(0xff01, 0x1_0100)
        }),
        ("data over the first page of the stack", |m| {
            m.data.end = 0x7fff_0001
        }),
    ];
}

#[cfg(test)]
mod tests {
    use super::samples::{INVALID, VALID, manifest};
    use super::*;

    fn sections(manifest: &Manifest) -> Sections {
        let mut sections = Sections::new();
        sections.set(manifest);
        sections
    }

    #[test]
    fn no_address_is_in_no_section() {
        let sections = Sections::new();
        for addr in [0, 1, 0x100, 0x1_0000, u32::MAX] {
            assert_eq!(sections.readable(addr), Err(PagerError::OutOfSection));
            assert_eq!(sections.writeable(addr), Err(PagerError::OutOfSection));
            assert_eq!(sections.is_code(addr), GsBool::FALSE);
            assert_eq!(sections.is_writeable(addr), GsBool::FALSE);
        }
    }

    #[test]
    fn each_page_is_of_its_section() {
        let mut sections = sections(&manifest());
        let cases = [
            (0xff00, None),
            (0x1_0000, Some(SectionId::Code)),
            (0x1_0500, Some(SectionId::Code)),
            (0x1_0600, None),
            (0x1_ff00, None),
            (0x2_0000, Some(SectionId::Data)),
            (0x2_0a00, Some(SectionId::Data)),
            (0x2_0b00, None),
            (0x7ffe_ff00, None),
            (0x7fff_0000, Some(SectionId::Stack)),
            (0x7fff_ff00, Some(SectionId::Stack)),
            (0x8000_0000, None),
            (0, None),
            (0xffff_ff00, None),
        ];
        for (page, section) in cases {
            let read = section.ok_or(PagerError::OutOfSection);
            let write = match section {
                Some(SectionId::Code) => Err(PagerError::ReadOnly),
                _ => read,
            };
            assert_eq!(sections.readable(page), read, "{page:#x}");
            assert_eq!(sections.writeable(page), write, "{page:#x}");
            let code = section == Some(SectionId::Code);
            assert_eq!(sections.is_code(page), GsBool::from_bool(code));
            for id in SectionId::ALL {
                let of = GsBool::from_bool(section == Some(id));
                assert_eq!(sections.is_of(id, page), of, "{page:#x} {id:?}");
            }
            let writeable = matches!(section, Some(SectionId::Data | SectionId::Stack));
            assert_eq!(sections.is_writeable(page), GsBool::from_bool(writeable));
        }
        sections.clear();
        assert_eq!(sections.readable(0x1_0000), Err(PagerError::OutOfSection));
    }

    #[test]
    fn a_section_can_start_at_zero_and_end_at_the_top() {
        let mut manifest = manifest();
        manifest.code = Section::new(0, 0x200);
        manifest.stack = Section::new(0xffff_fe00, 0xffff_ff00);
        let sections = sections(&manifest);
        assert_eq!(sections.readable(0), Ok(SectionId::Code));
        assert_eq!(sections.readable(0x100), Ok(SectionId::Code));
        assert_eq!(sections.readable(0x200), Err(PagerError::OutOfSection));
        assert_eq!(sections.writeable(0xffff_fe00), Ok(SectionId::Stack));
        assert_eq!(
            sections.writeable(0xffff_ff00),
            Err(PagerError::OutOfSection)
        );
    }

    /// A page of two sections is of the first one tried: code, data,
    /// stack. No start accepts such sections: this is what the mapper
    /// answers if a fault brings them.
    #[test]
    fn overlapping_sections_are_tried_in_upstreams_order() {
        let mut manifest = manifest();
        manifest.data = Section::new(0x1_0400, 0x2_0000);
        manifest.stack = Section::new(0x1_ff00, 0x2_0100);
        let sections = sections(&manifest);
        assert_eq!(sections.readable(0x1_0400), Ok(SectionId::Code));
        assert_eq!(sections.writeable(0x1_0400), Err(PagerError::ReadOnly));
        assert_eq!(sections.readable(0x1_ff00), Ok(SectionId::Data));
        assert_eq!(sections.writeable(0x2_0000), Ok(SectionId::Stack));
        // A page is of one section, whatever the others say.
        for page in [0x1_0400, 0x1_ff00, 0x2_0000] {
            let found = sections.readable(page).unwrap();
            for id in SectionId::ALL {
                let of = GsBool::from_bool(id == found);
                assert_eq!(sections.is_of(id, page), of, "{page:#x} {id:?}");
            }
        }
    }

    #[test]
    fn the_manifest_of_an_application_is_coherent() {
        assert_eq!(coherent(&manifest()), GsBool::TRUE);
    }

    #[test]
    fn what_upstream_accepts_is_coherent() {
        for (what, change) in VALID {
            let mut manifest = manifest();
            change(&mut manifest);
            assert_eq!(coherent(&manifest), GsBool::TRUE, "{what}");
        }
    }

    #[test]
    fn each_field_that_is_wrong_is_refused() {
        for (what, change) in INVALID {
            let mut manifest = manifest();
            change(&mut manifest);
            assert_eq!(coherent(&manifest), GsBool::FALSE, "{what}");
        }
    }

    /// The decision on two sections against the pages of each, one by
    /// one: at the ends of the address space too, where nothing wraps.
    #[test]
    fn sections_are_apart_when_no_page_is_in_both() {
        let bounds = [
            0,
            1,
            0xff,
            0x100,
            0x101,
            0x1ff,
            0x200,
            0x300,
            0x3ff,
            0x400,
            0xffff_fd00,
            0xffff_fe01,
            0xffff_ff00,
            0xffff_ff01,
            u32::MAX,
        ];
        // The pages whose first byte is in the section, among those that
        // the bounds above can reach.
        let pages = |section: Section| {
            let low = (0..0x600).step_by(PAGE_SIZE);
            let high = (0xffff_fc00..=0xffff_ff00).step_by(PAGE_SIZE);
            low.chain(high)
                .filter(move |page| section.start <= *page && *page < section.end)
        };
        let mut shared = 0;
        for a_start in bounds {
            for a_end in bounds {
                for b_start in bounds {
                    for b_end in bounds {
                        let a = Section::new(a_start, a_end);
                        let b = Section::new(b_start, b_end);
                        let common = pages(a).any(|page| pages(b).any(|other| other == page));
                        shared += usize::from(common);
                        assert_eq!(apart(a, b), GsBool::from_bool(!common), "{a:?} {b:?}");
                    }
                }
            }
        }
        // Both answers were checked.
        assert!(shared > 1000 && shared < bounds.len().pow(4) - 1000);
    }
}
