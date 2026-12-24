// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A plain model of guest memory: what a guest must read, whatever the
//! pager and the host do to give it.
//!
//! The model is the pages that the package provides and the bytes that
//! the guest wrote, by address. It knows the sections of the manifest and
//! nothing else: no cache, no counter, no key, no host. It is written from
//! the documentation of `vanadium_rs::pager`, not from its code:
//!
//! * a page is of the first section that holds its first byte, the code
//!   first, then the data, then the stack;
//! * the code is read and fetched, the data and the stack are read and
//!   written, the rest is refused;
//! * a page of the data or of the stack that was never written is zeros;
//! * an access of the CPU is within one page, a buffer goes page after
//!   page and stops at the first page that is refused, and the addresses
//!   of a buffer wrap at 4 GiB.

use std::collections::HashMap;

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::{Width, instruction_size};
use vanadium_rs::pager::PagerError;
use vanadium_rs::wire::{Manifest, Section, SectionId};

/// The bits of an address that are its offset in its page.
const OFFSET_MASK: u32 = PAGE_SIZE as u32 - 1;

/// The address of the page of `addr`.
pub const fn page_of(addr: u32) -> u32 {
    addr & !OFFSET_MASK
}

/// A byte that a package provides at `addr`, in the applications that
/// the targets make: every page is different, so that a page served for
/// another one shows.
pub fn provided_byte(addr: u32) -> u8 {
    (addr.wrapping_mul(0x9e37_79b1) >> 24) as u8 ^ addr as u8
}

/// The page that such a package provides at `page`.
pub fn provided_page(page: u32) -> [u8; PAGE_SIZE] {
    core::array::from_fn(|offset| provided_byte(page.wrapping_add(offset as u32)))
}

/// The pages that an address of an input can name: around each bound of
/// each section and around each address of `others`, two pages before it
/// and eight after it, and the two ends of the address space.
///
/// An access at a random address is in no section. The inputs name a page
/// of this table instead, and an offset in it.
pub fn page_table(layout: &Layout, others: &[u32]) -> Vec<u32> {
    let sections = [layout.code, layout.data, layout.stack];
    let bounds = sections
        .iter()
        .flat_map(|section| [section.start, section.end]);
    let mut table = vec![0, 0xffff_ff00];
    for bound in bounds.chain(others.iter().copied()) {
        for step in -2..=8_i32 {
            let page = page_of(bound).wrapping_add_signed(step * PAGE_SIZE as i32);
            if !table.contains(&page) {
                table.push(page);
            }
        }
    }
    table
}

/// The sections of an application, as its manifest gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The code: read-only.
    pub code: Section,
    /// The data, which contains the heap: writeable.
    pub data: Section,
    /// The stack: writeable.
    pub stack: Section,
}

impl Layout {
    /// The sections of `manifest`.
    pub fn of(manifest: &Manifest) -> Self {
        Self {
            code: manifest.code,
            data: manifest.data,
            stack: manifest.stack,
        }
    }

    /// The section of `addr`: that of the first byte of its page.
    pub fn section(&self, addr: u32) -> Option<SectionId> {
        let page = page_of(addr);
        let holds = |section: Section| section.start <= page && page < section.end;
        if holds(self.code) {
            Some(SectionId::Code)
        } else if holds(self.data) {
            Some(SectionId::Data)
        } else if holds(self.stack) {
            Some(SectionId::Stack)
        } else {
            None
        }
    }

    /// The section of `addr`, for a read.
    pub fn readable(&self, addr: u32) -> Result<SectionId, PagerError> {
        self.section(addr).ok_or(PagerError::OutOfSection)
    }

    /// The section of `addr`, for a write.
    pub fn writeable(&self, addr: u32) -> Result<SectionId, PagerError> {
        match self.section(addr) {
            None => Err(PagerError::OutOfSection),
            Some(SectionId::Code) => Err(PagerError::ReadOnly),
            Some(section) => Ok(section),
        }
    }

    /// The bounds of the section `id`.
    pub fn bounds(&self, id: SectionId) -> Section {
        match id {
            SectionId::Code => self.code,
            SectionId::Data => self.data,
            SectionId::Stack => self.stack,
        }
    }

    /// The pages of the section `id`, in ascending order, `limit` at most:
    /// those between its bounds that are of no section tried before it.
    pub fn pages(&self, id: SectionId, limit: usize) -> Vec<u32> {
        let bounds = self.bounds(id);
        // A page has a number of 24 bits.
        let first = bounds.start.div_ceil(PAGE_SIZE as u32);
        let pages = (first..1 << 24)
            .map(|number| number << 8)
            .take_while(|page| *page < bounds.end);
        pages
            .filter(|page| self.section(*page) == Some(id))
            .take(limit)
            .collect()
    }
}

/// Does `manifest` describe an application that the VM runs? The checks
/// that the documentation of `Pager::start` lists:
///
/// * the format is version 1;
/// * the end of the stack and the starts of the code and of the data are
///   page addresses;
/// * the code and the stack are not empty, and the data does not end
///   before it starts;
/// * `bss` is in the data section, its end included;
/// * no page is in two sections.
pub fn runnable(manifest: &Manifest) -> bool {
    let aligned = |addr: u32| addr & OFFSET_MASK == 0;
    let (code, data, stack) = (manifest.code, manifest.data, manifest.stack);
    manifest.manifest_version == 1
        && aligned(stack.end)
        && aligned(code.start)
        && aligned(data.start)
        && code.start < code.end
        && stack.start < stack.end
        && data.start <= data.end
        && (data.start..=data.end).contains(&manifest.bss)
        && !share_a_page((code.start, code.end), (data.start, data.end))
        && !share_a_page((code.start, code.end), (stack.start, stack.end))
        && !share_a_page((data.start, data.end), (stack.start, stack.end))
}

/// Is a page in both sections, each a start and an end? A page is in a
/// section when its first byte is: the pages of a section are numbered
/// from its start, rounded up, to its end, rounded up and excluded.
pub fn share_a_page(a: (u32, u32), b: (u32, u32)) -> bool {
    let size = PAGE_SIZE as u64;
    let pages =
        |(start, end): (u32, u32)| u64::from(start).div_ceil(size)..u64::from(end).div_ceil(size);
    let (a, b) = (pages(a), pages(b));
    a.start.max(b.start) < a.end.min(b.end)
}

/// The stack pointer that a start gives: 4 bytes below the end of the
/// stack, aligned down to 16 bytes.
pub fn initial_sp(manifest: &Manifest) -> u32 {
    manifest.stack.end.wrapping_sub(4) & 0xffff_fff0
}

/// The part of a buffer that is in one page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// Address of the page.
    pub page: u32,
    /// Where the part starts in the page.
    pub offset: usize,
    /// Where the part starts in the buffer.
    pub at: usize,
    /// Its length: at least one byte.
    pub len: usize,
}

/// A buffer of `len` bytes at `addr`, page after page. The addresses wrap
/// at 4 GiB.
pub fn spans(addr: u32, len: usize) -> Vec<Span> {
    let mut spans = Vec::new();
    let (mut addr, mut at) = (addr, 0);
    while at < len {
        let offset = (addr & OFFSET_MASK) as usize;
        let count = (len - at).min(PAGE_SIZE - offset);
        spans.push(Span {
            page: page_of(addr),
            offset,
            at,
            len: count,
        });
        addr = addr.wrapping_add(count as u32);
        at += count;
    }
    spans
}

/// What the model says of a buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The buffer, page after page.
    pub spans: Vec<Span>,
    /// How many of the pages the guest may access: all of them, or those
    /// before the first one that is refused.
    pub allowed: usize,
    /// `Ok`, or why the page after the allowed ones is refused.
    pub outcome: Result<(), PagerError>,
}

impl Plan {
    /// Number of bytes of the buffer that are in the first `pages` pages.
    pub fn bytes_in(&self, pages: usize) -> usize {
        self.spans.iter().take(pages).map(|span| span.len).sum()
    }

    /// Index of the part of the buffer that is in the page at `page`.
    pub fn index_of(&self, page: u32) -> Option<usize> {
        self.spans.iter().position(|span| span.page == page)
    }
}

/// Guest memory as the guest must see it.
#[derive(Clone, Debug)]
pub struct Memory {
    /// The sections.
    pub layout: Layout,
    /// The pages that were provided or written.
    pages: HashMap<u32, [u8; PAGE_SIZE]>,
    /// The package also provides [`provided_page`] for the code and for
    /// the pages of the data below this address. A page that is neither
    /// in `pages` nor provided is zeros.
    provided_below: Option<u32>,
}

impl Memory {
    /// The memory of an application before it runs: `provided` are the
    /// pages of its package, in the order of the package. When two are at
    /// one address, the first one is the page: the code comes first.
    pub fn new(layout: Layout, provided: impl IntoIterator<Item = (u32, [u8; PAGE_SIZE])>) -> Self {
        let mut pages = HashMap::new();
        for (addr, data) in provided {
            pages.entry(addr).or_insert(data);
        }
        Self {
            layout,
            pages,
            provided_below: None,
        }
    }

    /// The memory of an application whose package provides
    /// [`provided_page`] for every page of the code, and for the pages of
    /// the data below `data_top`. Nothing is listed: a section can be the
    /// whole address space.
    pub fn patterned(layout: Layout, data_top: u32) -> Self {
        Self {
            layout,
            pages: HashMap::new(),
            provided_below: Some(data_top),
        }
    }

    /// Whether the package provides [`provided_page`] at `page`.
    pub fn provides(&self, page: u32) -> bool {
        let Some(data_top) = self.provided_below else {
            return false;
        };
        match self.layout.section(page) {
            Some(SectionId::Code) => true,
            Some(SectionId::Data) => page < data_top,
            _ => false,
        }
    }

    /// The page at `page`.
    pub fn page(&self, page: u32) -> [u8; PAGE_SIZE] {
        match self.pages.get(&page) {
            Some(data) => *data,
            None if self.provides(page) => provided_page(page),
            None => [0; PAGE_SIZE],
        }
    }

    /// The page at `page`, to change it.
    fn page_mut(&mut self, page: u32) -> &mut [u8; PAGE_SIZE] {
        let now = self.page(page);
        self.pages.entry(page).or_insert(now)
    }

    fn byte(&self, addr: u32) -> u8 {
        self.page(page_of(addr))[(addr & OFFSET_MASK) as usize]
    }

    fn in_one_page(addr: u32, width: Width) -> Result<(), PagerError> {
        if (addr & OFFSET_MASK) + width.bytes() > PAGE_SIZE as u32 {
            return Err(PagerError::PageBoundary);
        }
        Ok(())
    }

    /// A load of the CPU.
    pub fn load(&self, addr: u32, width: Width) -> Result<u32, PagerError> {
        Self::in_one_page(addr, width)?;
        self.layout.readable(addr)?;
        let bytes = (0..width.bytes()).map(|index| u32::from(self.byte(addr + index)));
        Ok(bytes.rev().fold(0, |value, byte| value << 8 | byte))
    }

    /// Whether a store of the CPU is accepted. Nothing is written.
    pub fn storable(&self, addr: u32, width: Width) -> Result<(), PagerError> {
        Self::in_one_page(addr, width)?;
        self.layout.writeable(addr).map(drop)
    }

    /// A store of the CPU.
    pub fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), PagerError> {
        self.storable(addr, width)?;
        let page = self.page_mut(page_of(addr));
        let offset = (addr & OFFSET_MASK) as usize;
        let bytes = value.to_le_bytes();
        for (to, from) in page[offset..]
            .iter_mut()
            .zip(&bytes[..width.bytes() as usize])
        {
            *to = *from;
        }
        Ok(())
    }

    /// Half an instruction: two bytes of the code.
    fn half(&self, addr: u32) -> Result<u16, PagerError> {
        if self.layout.section(addr) != Some(SectionId::Code) {
            return Err(PagerError::NotExecutable);
        }
        // An even address: both bytes are in one page.
        Ok(u16::from_le_bytes([
            self.byte(addr),
            self.byte(addr.wrapping_add(1)),
        ]))
    }

    /// The instruction at `pc`: both halves if they are code, and a
    /// 16-bit instruction alone when nothing of the code follows it.
    pub fn fetch(&self, pc: u32) -> Result<u32, PagerError> {
        if pc & 1 != 0 {
            return Err(PagerError::Misaligned);
        }
        let low = self.half(pc)?;
        match self.half(pc.wrapping_add(2)) {
            Ok(high) => Ok(u32::from(high) << 16 | u32::from(low)),
            Err(_) if instruction_size(low) == 2 => Ok(u32::from(low)),
            Err(error) => Err(error),
        }
    }

    /// What becomes of a buffer of `len` bytes at `addr`, read or written
    /// page after page.
    pub fn plan(&self, addr: u32, len: usize, write: bool) -> Plan {
        let spans = spans(addr, len);
        let refused = spans.iter().enumerate().find_map(|(index, span)| {
            let section = match write {
                true => self.layout.writeable(span.page),
                false => self.layout.readable(span.page),
            };
            section.err().map(|error| (index, error))
        });
        let (allowed, outcome) = match refused {
            Some((index, error)) => (index, Err(error)),
            None => (spans.len(), Ok(())),
        };
        Plan {
            spans,
            allowed,
            outcome,
        }
    }

    /// The bytes of the first `pages` pages of the buffer of `plan`.
    pub fn read(&self, plan: &Plan, pages: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for span in plan.spans.iter().take(pages) {
            bytes.extend(&self.page(span.page)[span.offset..span.offset + span.len]);
        }
        bytes
    }

    /// Writes the bytes of the first `pages` pages of the buffer of
    /// `plan`, which holds `bytes`.
    pub fn write(&mut self, plan: &Plan, pages: usize, bytes: &[u8]) {
        for span in plan.spans.iter().take(pages) {
            let page = self.page_mut(span.page);
            page[span.offset..span.offset + span.len]
                .copy_from_slice(&bytes[span.at..span.at + span.len]);
        }
    }

    /// The page at `page` as it is once the buffer of `plan`, which holds
    /// `bytes`, is written whole.
    pub fn page_after(&self, plan: &Plan, bytes: &[u8], page: u32) -> [u8; PAGE_SIZE] {
        let mut data = self.page(page);
        for span in plan.spans.iter().filter(|span| span.page == page) {
            data[span.offset..span.offset + span.len]
                .copy_from_slice(&bytes[span.at..span.at + span.len]);
        }
        data
    }
}
