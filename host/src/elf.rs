// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! From the ELF file of a guest to the specification of an application.
//!
//! Three steps, each with its own refusals:
//!
//! 1. [`Image::parse`] reads the file: a 32-bit, little-endian RISC-V
//!    executable, of which it takes the entry point and the loadable
//!    segments. Sections, symbols and relocations are not read.
//! 2. [`Image::layout`] lays the image out in the pages of a device:
//!    which segment is the code, which is the data, the pages of each,
//!    and what the file does not say, from [`Options`].
//! 3. [`Layout::spec`] is the [`AppSpec`] that [`Package::build`] takes.
//!
//! [`package`] does all three, and builds the package.
//!
//! ```
//! use vanadium_rs_host::elf::{Image, Options, PF_R, PF_W, PF_X, Segment};
//! use vanadium_rs_host::package::Package;
//!
//! // What `Image::parse` gives for a guest of the SDK: one page of code,
//! // one page of initialized data and two of zeroed memory.
//! let image = Image {
//!     entry: 0x0001_0000,
//!     segments: vec![
//!         Segment {
//!             addr: 0x0001_0000,
//!             flags: PF_R | PF_X,
//!             data: &[0x13; 256],
//!             mem_size: 256,
//!         },
//!         Segment {
//!             addr: 0x0002_0000,
//!             flags: PF_R | PF_W,
//!             data: &[0xda; 256],
//!             mem_size: 768,
//!         },
//!     ],
//! };
//! let layout = image.layout(&Options::default())?;
//! let spec = layout.spec();
//! assert_eq!((spec.data.len(), spec.heap_size), (256, 512));
//! assert_eq!((spec.stack_start, spec.stack_end), (0x7fff_0000, 0x8000_0000));
//!
//! let package = Package::build(&spec)?;
//! assert_eq!(package.manifest().bss, 0x0002_0100);
//! assert_eq!(package.manifest().data.end, 0x0002_0300);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What is asked of the file
//!
//! | Segment | Flags | What it becomes |
//! |---|---|---|
//! | code, one | `R X` | the code section. All its bytes are in the file |
//! | data, at most one, above the code | `R W` | the data section. Its bytes in the file are the initialized data, and the rest of its size in memory is zeroed memory |
//!
//! A file that asks for anything else is refused with an [`ImageError`]
//! that says what: a device has three sections and no way to map a
//! fourth.
//!
//! # Pages
//!
//! A device holds guest memory in pages of 256 bytes, and a page is of
//! one section as a whole: all of it is read-only, or all of it can be
//! written. A package is made of whole pages. A segment starts and ends
//! where its linker put it, so an image is laid out as follows:
//!
//! * a section is the pages in which its segment has a byte, from the
//!   page of its first byte to the page of its last;
//! * a byte of these pages is the byte of the file when the file has one
//!   for its address, and zero otherwise: before the segment in its
//!   first page, after it in its last, and in the memory that the
//!   segment has and the file does not;
//! * the pages of the data in which the file has a byte are the
//!   initialized data, which the package holds; the pages after them are
//!   zeroed memory, which the device creates on first touch
//!   ([`AppSpec::heap_size`], what upstream's packaging calls the heap);
//! * the code and the data share no page. A file in which they do is
//!   refused ([`ImageError::SharedPage`]): the page would be read-only,
//!   and the guest stopped at its first store to its own data, or
//!   writable, and the code in it no longer what was signed.
//!
//! Nothing is moved: a byte of the file is at the address that the file
//! gives it, and the hash of the application is over these pages. No
//! page is added either: an address is in a section because its page
//! holds a byte of a segment, or because [`Options`] asked for a heap or
//! a stack there. What a guest gets that its file does not ask for is
//! the zeros around a segment in its first and its last page, which it
//! can read, and write where they are data.
//!
//! The linker script of the guest SDK, `sdk/vanadium.ld`, lays a guest
//! out in whole pages: the pages of its package are then the bytes of
//! its file, and nothing is added. A guest of upstream's C SDK, linked
//! with the default script of its linker, is not laid out so:
//!
//! ```
//! use vanadium_rs_host::elf::{Image, Options, PF_R, PF_W, PF_X, Segment};
//!
//! // 0x1e0 bytes of code, and four bytes of zeroed memory at the same
//! // offset in a page further up.
//! let image = Image {
//!     entry: 0x0001_0144,
//!     segments: vec![
//!         Segment {
//!             addr: 0x0001_0000,
//!             flags: PF_R | PF_X,
//!             data: &[0x13; 0x1e0],
//!             mem_size: 0x1e0,
//!         },
//!         Segment {
//!             addr: 0x0001_11e0,
//!             flags: PF_R | PF_W,
//!             data: &[],
//!             mem_size: 4,
//!         },
//!     ],
//! };
//! let layout = image.layout(&Options::default())?;
//! // Two pages of code: the bytes of the file, then zeros.
//! assert_eq!((layout.code_start, layout.code.len()), (0x0001_0000, 0x200));
//! assert_eq!(layout.code[0x1e0..], [0; 0x20]);
//! // One page of zeroed memory, which holds the four bytes.
//! assert_eq!((layout.data_start, layout.heap_size), (0x0001_1100, 0x100));
//! assert!(layout.data.is_empty());
//! # Ok::<(), vanadium_rs_host::elf::ImageError>(())
//! ```
//!
//! # Upstream
//!
//! Upstream has no tool from an ELF file to an application of its
//! streaming VM. `vm/tests/streaming/test_stream.c` writes the
//! specification of its one application by hand, and `hsm_sim_create`
//! takes whole pages and refuses anything else. What upstream says of
//! an ELF file is what its test VM loads on flat memory (`vm/tests/vm.c`,
//! and `vm/tests/convertElf.py` for `vm/tests/vm_int.c`): a segment is
//! its bytes in the file, then zeros up to its size in memory, at the
//! address of its header, and there is one segment for each value of
//! the flags.
//!
//! This module reads the same fields of the same headers and keeps that
//! rule. The memory of a guest has the bytes that upstream's test VM
//! gives it, at the same addresses, and each segment is rounded out to
//! pages with zeros, because a package has nothing smaller than a page.
//! The specification then goes to [`Package::build`], the port of
//! `hsm_sim_create`: the package is the one that upstream's simulator
//! builds from the same pages.
//!
//! Upstream's test VM also loads a segment of constants (`R`) and one of
//! code that can be written (`R W X`), and segments in any order. A
//! streaming application has no section for the first two, and they are
//! refused here.

use std::fmt;

use vanadium_rs::PAGE_SIZE;

use crate::package::{AppSpec, Package, SpecError};

/// Flag of a segment: executable.
pub const PF_X: u32 = 1;
/// Flag of a segment: writable.
pub const PF_W: u32 = 2;
/// Flag of a segment: readable.
pub const PF_R: u32 = 4;

/// First address of the stack section, unless [`Options`] says
/// otherwise: `STACK_START` of upstream's
/// `vm/tests/streaming/test_stream.c`. With [`DEFAULT_STACK_END`], a
/// stack of 64 KiB.
pub const DEFAULT_STACK_START: u32 = 0x7fff_0000;

/// First address after the stack section, where the stack pointer
/// starts, unless [`Options`] says otherwise: `STACK_END` of upstream's
/// `test_stream.c`.
pub const DEFAULT_STACK_END: u32 = 0x8000_0000;

/// Heap that an application gets after the memory that its file asks
/// for, unless [`Options`] says otherwise: none.
///
/// Upstream's `test_stream.c` gives its application a heap of 100 KiB
/// because nothing else says how much memory that application uses. A
/// file says it: the zeroed memory of its data segment is in the
/// specification whatever this is.
pub const DEFAULT_HEAP_SIZE: u32 = 0;

/// Address of the data section of an application whose file has no data
/// segment, unless [`Options`] says otherwise: `ALLOC_APP_DATA_ADDR` of
/// upstream's `vm/tests/streaming/alloc_app.h`, and where the linker
/// script of the guest SDK puts the data.
pub const DEFAULT_DATA_START: u32 = 0x0002_0000;

/// `e_type` of an executable file.
const ET_EXEC: u16 = 2;
/// `e_machine` of RISC-V.
const EM_RISCV: u16 = 243;
/// The bits of `e_flags` that name the floating-point ABI of a RISC-V
/// file: zero for the soft-float ABI.
const EF_RISCV_FLOAT_ABI: u32 = 0x6;
/// `e_phnum` when the number of program headers is kept elsewhere.
const PN_XNUM: u16 = 0xffff;
/// `p_type` of a loadable segment.
const PT_LOAD: u32 = 1;
/// `p_type` of the table of the dynamic linker.
const PT_DYNAMIC: u32 = 2;
/// `p_type` of the path of the dynamic linker.
const PT_INTERP: u32 = 3;
/// Size of the header of a 32-bit file.
const HEADER_SIZE: usize = 52;
/// Size of a program header of a 32-bit file.
const PROGRAM_HEADER_SIZE: usize = 32;

/// The size of a page, as an address.
const PAGE: u32 = PAGE_SIZE as u32;

/// Why a file was not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElfError {
    /// The file ends before the end of its header.
    TruncatedHeader,
    /// The file does not start with the ELF magic.
    NotElf,
    /// Not a 32-bit file: `EI_CLASS` is not 1.
    NotElf32,
    /// Not a little-endian file: `EI_DATA` is not 1.
    NotLittleEndian,
    /// Not an executable file: an object file, a shared object, a
    /// position-independent executable or a core file. The value is
    /// `e_type`.
    NotExecutable(u16),
    /// Not a RISC-V file. The value is `e_machine`.
    NotRiscV(u16),
    /// The file is built for a floating-point ABI: the machine has no
    /// floating-point registers.
    FloatAbi,
    /// Program headers that are not the 32 bytes of those of a 32-bit
    /// file. The value is `e_phentsize`.
    ProgramHeaderSize(u16),
    /// More program headers than the header of the file can count.
    ProgramHeaderCount,
    /// The file ends before the end of its program headers.
    TruncatedProgramHeaders,
    /// The file needs a dynamic linker: it has a `PT_INTERP` or a
    /// `PT_DYNAMIC` program header.
    Dynamic,
    /// A loadable segment is larger in the file than in memory, or ends
    /// above the address space. The value is the index of its program
    /// header.
    SegmentSize(usize),
    /// The bytes of a loadable segment are not all in the file. The
    /// value is the index of its program header.
    TruncatedSegment(usize),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => f.write_str("the file ends before the end of its ELF header"),
            Self::NotElf => f.write_str("not an ELF file"),
            Self::NotElf32 => f.write_str("not a 32-bit ELF file"),
            Self::NotLittleEndian => f.write_str("not a little-endian ELF file"),
            Self::NotExecutable(kind) => {
                write!(f, "not an executable file (ELF type {kind})")
            }
            Self::NotRiscV(machine) => write!(f, "not a RISC-V file (ELF machine {machine})"),
            Self::FloatAbi => f.write_str("the file is built for a floating-point ABI"),
            Self::ProgramHeaderSize(size) => {
                write!(f, "program headers of {size} bytes, where 32 are expected")
            }
            Self::ProgramHeaderCount => f.write_str("too many program headers"),
            Self::TruncatedProgramHeaders => {
                f.write_str("the file ends before the end of its program headers")
            }
            Self::Dynamic => f.write_str("the file needs a dynamic linker"),
            Self::SegmentSize(index) => write!(
                f,
                "segment {index} is larger in the file than in memory, or ends above the address space"
            ),
            Self::TruncatedSegment(index) => {
                write!(f, "the bytes of segment {index} are not all in the file")
            }
        }
    }
}

impl std::error::Error for ElfError {}

/// A loadable segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Address of its first byte in guest memory.
    pub addr: u32,
    /// Its flags: [`PF_R`], [`PF_W`], [`PF_X`].
    pub flags: u32,
    /// Its bytes in the file.
    pub data: &'a [u8],
    /// Its size in memory: at least that of `data`. The rest is zero.
    pub mem_size: u32,
}

/// What an ELF file says to load.
///
/// The bytes of the segments are borrowed from the file: a file cannot
/// make the loader allocate more than its own program headers take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image<'a> {
    /// Address of the first instruction.
    pub entry: u32,
    /// The loadable segments, in the order of the file.
    pub segments: Vec<Segment<'a>>,
}

/// The `N` bytes at `offset`, if the file has them.
fn bytes<const N: usize>(file: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    file.get(offset..end)?.try_into().ok()
}

fn u16_at(file: &[u8], offset: usize) -> Option<u16> {
    bytes(file, offset).map(u16::from_le_bytes)
}

fn u32_at(file: &[u8], offset: usize) -> Option<u32> {
    bytes(file, offset).map(u32::from_le_bytes)
}

/// A 32-bit offset or size of the file, as an index.
fn index(word: u32) -> Option<usize> {
    usize::try_from(word).ok()
}

impl<'a> Image<'a> {
    /// Reads the headers of `file`, and finds its loadable segments.
    ///
    /// # Errors
    ///
    /// An [`ElfError`] for a file that is not a 32-bit, little-endian,
    /// statically linked RISC-V executable for the soft-float ABI, or
    /// whose headers point outside of it. No file makes this function
    /// panic.
    ///
    /// # What `Ok` has established
    ///
    /// Each segment has at most as many bytes in the file as in memory,
    /// and ends at or below the last address. Nothing is said of where
    /// the segments are: they may overlap, and be in any order.
    /// [`layout`](Self::layout) judges that.
    pub fn parse(file: &'a [u8]) -> Result<Self, ElfError> {
        // A file of another kind is told from a short ELF file.
        if !file.starts_with(b"\x7fELF") {
            return Err(ElfError::NotElf);
        }
        // EI_CLASS: 32 bits. EI_DATA: little-endian.
        match file.get(4) {
            Some(1) => {}
            Some(_) => return Err(ElfError::NotElf32),
            None => return Err(ElfError::TruncatedHeader),
        }
        match file.get(5) {
            Some(1) => {}
            Some(_) => return Err(ElfError::NotLittleEndian),
            None => return Err(ElfError::TruncatedHeader),
        }
        let header = file.get(..HEADER_SIZE).ok_or(ElfError::TruncatedHeader)?;
        let half = |offset| u16_at(header, offset).ok_or(ElfError::TruncatedHeader);
        let word = |offset| u32_at(header, offset).ok_or(ElfError::TruncatedHeader);

        let kind = half(16)?;
        if kind != ET_EXEC {
            return Err(ElfError::NotExecutable(kind));
        }
        let machine = half(18)?;
        if machine != EM_RISCV {
            return Err(ElfError::NotRiscV(machine));
        }
        let entry = word(24)?;
        let table = word(28)?;
        if word(36)? & EF_RISCV_FLOAT_ABI != 0 {
            return Err(ElfError::FloatAbi);
        }
        let entry_size = half(42)?;
        let count = half(44)?;
        if count == PN_XNUM {
            return Err(ElfError::ProgramHeaderCount);
        }
        if count > 0 && usize::from(entry_size) != PROGRAM_HEADER_SIZE {
            return Err(ElfError::ProgramHeaderSize(entry_size));
        }

        // The whole table, before any of its entries is read. Where a
        // table of no entry is does not matter.
        let table = match count {
            0 => &[][..],
            _ => index(table)
                .and_then(|start| {
                    let size = usize::from(count).checked_mul(PROGRAM_HEADER_SIZE)?;
                    file.get(start..start.checked_add(size)?)
                })
                .ok_or(ElfError::TruncatedProgramHeaders)?,
        };
        let (headers, _) = table.as_chunks::<PROGRAM_HEADER_SIZE>();

        let mut segments = Vec::new();
        for (number, header) in headers.iter().enumerate() {
            let word = |offset| u32_at(header, offset).ok_or(ElfError::TruncatedProgramHeaders);
            match word(0)? {
                PT_LOAD => {}
                PT_DYNAMIC | PT_INTERP => return Err(ElfError::Dynamic),
                _ => continue,
            }
            let offset = word(4)?;
            let addr = word(8)?;
            let file_size = word(16)?;
            let mem_size = word(20)?;
            let flags = word(24)?;
            if file_size > mem_size || addr.checked_add(mem_size).is_none() {
                return Err(ElfError::SegmentSize(number));
            }
            let data = index(offset)
                .zip(index(file_size))
                .and_then(|(start, size)| file.get(start..start.checked_add(size)?))
                .ok_or(ElfError::TruncatedSegment(number))?;
            segments.push(Segment {
                addr,
                flags,
                data,
                mem_size,
            });
        }
        Ok(Self { entry, segments })
    }

    /// Lays the image out in the pages of a device, with what the file
    /// does not say taken from `options`: the application that this
    /// image is.
    ///
    /// See the [module documentation](self) for what is asked of the
    /// segments, and for how a segment that does not start or end at a
    /// page becomes pages.
    ///
    /// # Errors
    ///
    /// An [`ImageError`] that names what is wrong with the image or with
    /// `options`. When several things are, which one is reported is not
    /// specified. No image and no options make this function panic.
    ///
    /// # What `Ok` has established
    ///
    /// * [`Package::build`] accepts the [specification](Layout::spec);
    /// * a device accepts the manifest that it makes: the checks of
    ///   [`Pager::start`](vanadium_rs::pager::Pager::start) on the
    ///   sections pass;
    /// * the three sections are whole pages, none overlaps another, the
    ///   code is below the data, and no address wraps around;
    /// * the code is the pages in which the code segment has a byte, and
    ///   the data, before any heap of `options`, the pages in which the
    ///   data segment has one;
    /// * a byte of the code and of the initialized data is the byte that
    ///   the file has for its address, and zero where the file has
    ///   none;
    /// * the entry point is the address of an instruction of the code
    ///   segment.
    ///
    /// This is more than upstream's simulator asks of a specification,
    /// and more than a device asks of a manifest: neither looks at the
    /// entry point, nor at whether two sections overlap.
    ///
    /// # Memory
    ///
    /// The pages are copies of the bytes of the file: what is allocated
    /// is the size of the two segments in the file, and less than four
    /// pages more. Memory that the file does not have is never
    /// allocated here, whatever size the headers give it.
    pub fn layout<'o>(&self, options: &Options<'o>) -> Result<Layout<'o>, ImageError> {
        let mut code = None;
        let mut data = None;
        for segment in &self.segments {
            if segment.flags == PF_R | PF_X {
                if code.is_some() {
                    return Err(ImageError::SecondCode);
                }
                if data.is_some() {
                    return Err(ImageError::SegmentOrder);
                }
                code = Some(segment);
            } else if segment.flags == PF_R | PF_W {
                if data.is_some() {
                    return Err(ImageError::SecondData);
                }
                data = Some(segment);
            } else {
                return Err(ImageError::SegmentFlags(segment.flags));
            }
        }

        // The code: all of it in the file. Every page of the code is
        // provisioned and hashed: a segment that is larger in memory
        // would have a few bytes of a file ask for gigabytes of pages.
        let code = code.ok_or(ImageError::NoCode)?;
        let code_size = u32::try_from(code.data.len()).map_err(|_| ImageError::TooLarge)?;
        if code_size != code.mem_size {
            return Err(ImageError::CodeNotInFile);
        }
        if code_size == 0 {
            return Err(ImageError::NoCode);
        }
        // Where the segment ends, and where its last page does.
        let code_segment_end = code
            .addr
            .checked_add(code_size)
            .ok_or(ImageError::TooLarge)?;
        let code_start = page_of(code.addr);
        let code_end = next_page(code_segment_end).ok_or(ImageError::TooLarge)?;

        // The entry point is in the segment, not in the zeros around it.
        if !(code.addr..code_segment_end).contains(&self.entry) {
            return Err(ImageError::EntryOutsideCode);
        }
        // An instruction is 16 or 32 bits long, at an even address.
        if !self.entry.is_multiple_of(2) {
            return Err(ImageError::EntryOdd);
        }

        // The data: the pages in which the file has a byte, then the
        // zeroed memory, which is created by the device.
        let (data_start, initialized, zeroed) = match data {
            Some(data) => {
                let size = u32::try_from(data.data.len()).map_err(|_| ImageError::TooLarge)?;
                if size > data.mem_size {
                    return Err(ImageError::SegmentSize);
                }
                let file_end = data.addr.checked_add(size).ok_or(ImageError::TooLarge)?;
                let memory_end = data
                    .addr
                    .checked_add(data.mem_size)
                    .ok_or(ImageError::TooLarge)?;
                if data.addr < code.addr {
                    return Err(ImageError::SegmentOrder);
                }
                if data.addr < code_segment_end {
                    return Err(ImageError::SegmentOverlap);
                }
                let data_start = page_of(data.addr);
                if data_start < code_end {
                    return Err(ImageError::SharedPage);
                }
                // Where the pages of the bytes up to `end` end: bytes
                // that are none are in no page.
                let pages_end = |end: u32| {
                    if end == data.addr {
                        Some(data_start)
                    } else {
                        next_page(end)
                    }
                };
                let initialized_end = pages_end(file_end).ok_or(ImageError::TooLarge)?;
                let data_end = pages_end(memory_end).ok_or(ImageError::TooLarge)?;
                // The file has no more bytes than the segment has memory.
                let zeroed = data_end
                    .checked_sub(initialized_end)
                    .ok_or(ImageError::SegmentSize)?;
                (data_start, pages(data.addr, data.data)?, zeroed)
            }
            None => {
                if !options.data_start.is_multiple_of(PAGE) {
                    return Err(ImageError::DataStart);
                }
                // As the linker script: after the code if the code goes
                // that far.
                (options.data_start.max(code_end), Vec::new(), 0)
            }
        };
        if !options.heap_size.is_multiple_of(PAGE) {
            return Err(ImageError::HeapSize);
        }
        let heap_size = zeroed
            .checked_add(options.heap_size)
            .ok_or(ImageError::TooLarge)?;
        // The initialized data is in the file, whose sizes are 32 bits.
        let data_end = u32::try_from(initialized.len())
            .ok()
            .and_then(|size| data_start.checked_add(size))
            .and_then(|end| end.checked_add(heap_size))
            .ok_or(ImageError::TooLarge)?;

        // The stack: whole pages, apart from the two other sections.
        let (stack_start, stack_end) = (options.stack_start, options.stack_end);
        if !stack_start.is_multiple_of(PAGE) {
            return Err(ImageError::StackStart);
        }
        if !stack_end.is_multiple_of(PAGE) {
            return Err(ImageError::StackEnd);
        }
        if stack_start >= stack_end {
            return Err(ImageError::StackRange);
        }
        let apart = |start: u32, end: u32| stack_end <= start || end <= stack_start;
        if !apart(code_start, code_end) || !apart(data_start, data_end) {
            return Err(ImageError::StackOverlap);
        }

        Ok(Layout {
            name: options.name,
            version: options.version,
            entry_point: self.entry,
            code_start,
            code: pages(code.addr, code.data)?,
            data_start,
            data: initialized,
            stack_start,
            stack_end,
            heap_size,
        })
    }
}

/// The address of the page of `addr`.
const fn page_of(addr: u32) -> u32 {
    addr & !(PAGE - 1)
}

/// The address of the first page at or above `addr`: where a section
/// that ends at `addr` ends. `None` above the last page, whose end is
/// not an address.
fn next_page(addr: u32) -> Option<u32> {
    addr.checked_add(PAGE - 1).map(page_of)
}

/// The pages in which the bytes of a segment at `addr` are: zeros from
/// the start of the first page, the bytes, and zeros to the end of the
/// last page. No page for no byte.
fn pages(addr: u32, bytes: &[u8]) -> Result<Vec<u8>, ImageError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    // Less than a page.
    let before = (addr - page_of(addr)) as usize;
    let size = before
        .checked_add(bytes.len())
        .and_then(|size| size.checked_next_multiple_of(PAGE_SIZE))
        .ok_or(ImageError::TooLarge)?;
    let mut pages = vec![0; size];
    // In range: `size` is at least the two lengths together.
    if let Some(segment) = pages.get_mut(before..before + bytes.len()) {
        segment.copy_from_slice(bytes);
    }
    Ok(pages)
}

/// An application laid out in pages: what [`Image::layout`] makes of an
/// image, and what [`Package::build`] is given, as
/// [`spec`](Self::spec).
///
/// The fields are those of [`AppSpec`], which borrows them. The code and
/// the initialized data are owned here: they are the bytes of the file
/// where the file has them, and the zeros that complete their first and
/// their last page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout<'a> {
    /// Name of the application: [`Options::name`].
    pub name: Option<&'a str>,
    /// Version of the application: [`Options::version`].
    pub version: Option<&'a str>,
    /// Entry point: that of the file.
    pub entry_point: u32,
    /// Address of the code: the page of the first byte of the code
    /// segment.
    pub code_start: u32,
    /// The code: every page in which the code segment has a byte.
    pub code: Vec<u8>,
    /// Address of the data section: the page of the first byte of the
    /// data segment, or where [`Options::data_start`] puts the section
    /// of a file without one.
    pub data_start: u32,
    /// The initialized data: every page in which the data segment has a
    /// byte of the file.
    pub data: Vec<u8>,
    /// First address of the stack section: [`Options::stack_start`].
    pub stack_start: u32,
    /// First address after the stack section:
    /// [`Options::stack_end`].
    pub stack_end: u32,
    /// The writeable memory after the initialized data: the pages of
    /// the data segment that have no byte of the file, then
    /// [`Options::heap_size`].
    pub heap_size: u32,
}

impl Layout<'_> {
    /// The specification of the application, for [`Package::build`].
    pub fn spec(&self) -> AppSpec<'_> {
        AppSpec {
            name: self.name,
            version: self.version,
            entry_point: self.entry_point,
            code_start: self.code_start,
            code: &self.code,
            data_start: self.data_start,
            data: &self.data,
            stack_start: self.stack_start,
            stack_end: self.stack_end,
            heap_size: self.heap_size,
        }
    }
}

/// What the file of an application does not say: its name, its version,
/// where its stack is, and how much memory it gets after its own.
///
/// [`Options::default`] has upstream's stack and no heap:
/// [`DEFAULT_STACK_START`], [`DEFAULT_STACK_END`], [`DEFAULT_HEAP_SIZE`],
/// [`DEFAULT_DATA_START`].
///
/// ```
/// use vanadium_rs_host::elf::Options;
///
/// let options = Options {
///     name: Some("example"),
///     heap_size: 0x1000,
///     ..Options::default()
/// };
/// assert_eq!(options.stack_end - options.stack_start, 64 * 1024);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options<'a> {
    /// Name of the application: see [`AppSpec::name`].
    pub name: Option<&'a str>,
    /// Version of the application: see [`AppSpec::version`].
    pub version: Option<&'a str>,
    /// First address of the stack section: a multiple of the page size.
    pub stack_start: u32,
    /// First address after the stack section, and the initial stack
    /// pointer: a multiple of the page size, above `stack_start`.
    pub stack_end: u32,
    /// Heap: writeable memory after the last page of the data segment
    /// of the file, zeroed memory included, for a guest that allocates
    /// past what it declares. A multiple of the page size. The device
    /// creates its pages on first touch: what is asked for and not used
    /// costs nothing.
    pub heap_size: u32,
    /// Address of the data section when the file has no data segment: a
    /// multiple of the page size. The section starts there, or after the
    /// last page of the code if the code goes past it, as the linker
    /// script of the guest SDK places it. It is empty unless `heap_size`
    /// is not zero. Not read when the file has a data segment.
    pub data_start: u32,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            name: None,
            version: None,
            stack_start: DEFAULT_STACK_START,
            stack_end: DEFAULT_STACK_END,
            heap_size: DEFAULT_HEAP_SIZE,
            data_start: DEFAULT_DATA_START,
        }
    }
}

/// Why an image is not an application, or cannot be one with the
/// options given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageError {
    /// A loadable segment that is neither code (`R X`) nor data
    /// (`R W`). The value is its flags. Constants belong in the code
    /// segment, and code that is written to cannot run: the code of an
    /// application is read-only.
    SegmentFlags(u32),
    /// More than one code segment.
    SecondCode,
    /// More than one data segment.
    SecondData,
    /// The data segment is before the code segment, in the file or in
    /// memory.
    SegmentOrder,
    /// The data segment starts inside the code segment.
    SegmentOverlap,
    /// The data segment starts in a page in which the code segment has a
    /// byte. A page is of one section: read-only, the guest could not
    /// write its own data, and writable, its code would not stay what
    /// was signed. Linking the data at the next page is the remedy.
    SharedPage,
    /// No code segment, or an empty one.
    NoCode,
    /// The code segment is larger in memory than in the file: code is
    /// not zeroed memory.
    CodeNotInFile,
    /// The entry point is not in the code segment.
    EntryOutsideCode,
    /// The entry point is an odd address.
    EntryOdd,
    /// The data segment has more bytes than its size in memory. Not
    /// reached with an image that [`Image::parse`] made.
    SegmentSize,
    /// [`Options::data_start`] is not the address of a page, and the
    /// file has no data segment.
    DataStart,
    /// [`Options::heap_size`] is not a whole number of pages.
    HeapSize,
    /// A section ends above the last page that has an end, at
    /// `0xffffff00`, or its size does not fit in 32 bits.
    TooLarge,
    /// [`Options::stack_start`] is not the address of a page.
    StackStart,
    /// [`Options::stack_end`] is not the address of a page.
    StackEnd,
    /// The stack section is empty: it does not start below its end.
    StackRange,
    /// The stack section overlaps the code or the data section.
    StackOverlap,
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SegmentFlags(flags) => {
                return write!(
                    f,
                    "a segment with flags {flags:#x}, which is neither code (R X) nor data (R W)"
                );
            }
            Self::SecondCode => "more than one code segment",
            Self::SecondData => "more than one data segment",
            Self::SegmentOrder => "the data segment is before the code segment",
            Self::SegmentOverlap => "the data segment overlaps the code segment",
            Self::SharedPage => {
                "the data segment starts in a page of the code segment: \
                 a page of 256 bytes is either read-only or writable"
            }
            Self::NoCode => "no code segment, or an empty one",
            Self::CodeNotInFile => "the code segment is larger in memory than in the file",
            Self::EntryOutsideCode => "the entry point is not in the code segment",
            Self::EntryOdd => "the entry point is an odd address",
            Self::SegmentSize => "the data segment has more bytes than its size in memory",
            Self::DataStart => "the data section does not start at a page",
            Self::HeapSize => "the heap is not a whole number of pages",
            Self::TooLarge => "a section does not fit in the address space",
            Self::StackStart => "the stack section does not start at a page",
            Self::StackEnd => "the stack section does not end at a page",
            Self::StackRange => "the stack section does not start below its end",
            Self::StackOverlap => "the stack section overlaps the code or the data section",
        })
    }
}

impl std::error::Error for ImageError {}

/// Why [`package`] did not make a package of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageError {
    /// The file was not loaded.
    Elf(ElfError),
    /// What the file loads is not an application.
    Image(ImageError),
    /// The packager refused the specification. Not reached: what
    /// [`Image::layout`] returns is an application that the packager
    /// accepts.
    Spec(SpecError),
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(error) => error.fmt(f),
            Self::Image(error) => error.fmt(f),
            Self::Spec(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PackageError {}

impl From<ElfError> for PackageError {
    fn from(error: ElfError) -> Self {
        Self::Elf(error)
    }
}

impl From<ImageError> for PackageError {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

impl From<SpecError> for PackageError {
    fn from(error: SpecError) -> Self {
        Self::Spec(error)
    }
}

/// Builds and signs the package of the application in the ELF file
/// `file`: [`Image::parse`], [`Image::layout`] with `options`, then
/// [`Package::build`] of its [specification](Layout::spec).
///
/// The package is signed with the public test key, as every package of
/// this crate: see [`test_keys`](crate::test_keys).
pub fn package(file: &[u8], options: &Options<'_>) -> Result<Package, PackageError> {
    let image = Image::parse(file)?;
    let layout = image.layout(options)?;
    Ok(Package::build(&layout.spec())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE_ADDR: u32 = 0x0001_0000;
    const DATA_ADDR: u32 = 0x0002_0000;
    const CODE: [u8; 2 * PAGE_SIZE] = [0x13; 2 * PAGE_SIZE];
    const DATA: [u8; 3 * PAGE_SIZE] = [0xda; 3 * PAGE_SIZE];

    /// The code of a guest: two pages.
    fn code() -> Segment<'static> {
        Segment {
            addr: CODE_ADDR,
            flags: PF_R | PF_X,
            data: &CODE,
            mem_size: 2 * PAGE,
        }
    }

    /// The data of a guest: one page that the file has, four that it
    /// does not.
    fn data() -> Segment<'static> {
        Segment {
            addr: DATA_ADDR,
            flags: PF_R | PF_W,
            data: &DATA[..PAGE_SIZE],
            mem_size: 5 * PAGE,
        }
    }

    /// An image that is an application.
    fn image() -> Image<'static> {
        Image {
            entry: CODE_ADDR + 4,
            segments: vec![code(), data()],
        }
    }

    /// The image with other segments.
    fn with(segments: &[Segment<'static>]) -> Image<'static> {
        Image {
            entry: CODE_ADDR + 4,
            segments: segments.to_vec(),
        }
    }

    /// The image with the default options, laid out.
    fn laid_out(image: &Image<'_>) -> Layout<'static> {
        image.layout(&Options::default()).unwrap()
    }

    fn refused(image: &Image<'_>, options: &Options<'_>) -> ImageError {
        image.layout(options).unwrap_err()
    }

    /// Why the image is refused with the default options.
    fn why(image: &Image<'_>) -> ImageError {
        refused(image, &Options::default())
    }

    #[test]
    fn the_defaults_are_those_of_upstreams_test() {
        let options = Options::default();
        assert_eq!(options.name, None);
        assert_eq!(options.version, None);
        // STACK_START and STACK_END of test_stream.c.
        assert_eq!(options.stack_start, 0x7fff_0000);
        assert_eq!(options.stack_end, 0x8000_0000);
        assert_eq!(options.heap_size, 0);
        // ALLOC_APP_DATA_ADDR of alloc_app.h.
        assert_eq!(options.data_start, 0x0002_0000);
    }

    #[test]
    fn code_and_data_become_the_specification() {
        let options = Options {
            name: Some("guest"),
            version: Some("1.0"),
            ..Options::default()
        };
        let layout = image().layout(&options).unwrap();
        let spec = layout.spec();
        assert_eq!(
            spec,
            AppSpec {
                name: Some("guest"),
                version: Some("1.0"),
                entry_point: CODE_ADDR + 4,
                code_start: CODE_ADDR,
                code: &CODE,
                data_start: DATA_ADDR,
                data: &DATA[..PAGE_SIZE],
                stack_start: DEFAULT_STACK_START,
                stack_end: DEFAULT_STACK_END,
                // The memory that the file does not have.
                heap_size: 4 * PAGE,
            }
        );

        let package = Package::build(&spec).unwrap();
        let manifest = package.manifest();
        assert_eq!(manifest.pc, CODE_ADDR + 4);
        assert_eq!(
            (manifest.code.start, manifest.code.end),
            (0x1_0000, 0x1_0200)
        );
        assert_eq!(
            (manifest.data.start, manifest.data.end),
            (0x2_0000, 0x2_0500)
        );
        assert_eq!(manifest.bss, 0x2_0100);
        assert_eq!(manifest.tree_size, 1);
        assert_eq!(package.pages().len(), 3);
    }

    #[test]
    fn the_heap_follows_the_memory_of_the_file() {
        let options = Options {
            heap_size: 0x1000,
            ..Options::default()
        };
        let layout = image().layout(&options).unwrap();
        assert_eq!(layout.heap_size, 4 * PAGE + 0x1000);
        let package = Package::build(&layout.spec()).unwrap();
        assert_eq!(package.manifest().bss, 0x2_0100);
        assert_eq!(package.manifest().data.end, 0x2_1500);
        // The stack and the heap are not in the hash of the application.
        let plain = Package::build(&laid_out(&image()).spec()).unwrap();
        assert_eq!(package.manifest().app_hash, plain.manifest().app_hash);
    }

    #[test]
    fn data_without_zeroed_memory_and_zeroed_memory_without_data() {
        let all_in_file = Segment {
            data: &DATA,
            mem_size: 3 * PAGE,
            ..data()
        };
        let layout = laid_out(&with(&[code(), all_in_file]));
        assert_eq!((layout.data.len(), layout.heap_size), (3 * PAGE_SIZE, 0));

        let none_in_file = Segment {
            data: &[],
            mem_size: 2 * PAGE,
            ..data()
        };
        let layout = laid_out(&with(&[code(), none_in_file]));
        assert_eq!((layout.data_start, layout.data.len()), (DATA_ADDR, 0));
        assert_eq!(layout.heap_size, 2 * PAGE);

        // A segment of nothing is a data section of nothing, at a page
        // or inside one.
        for addr in [DATA_ADDR, DATA_ADDR + 0x7c, DATA_ADDR + 0xff] {
            let empty = Segment {
                addr,
                data: &[],
                mem_size: 0,
                ..data()
            };
            let layout = laid_out(&with(&[code(), empty]));
            assert_eq!((layout.data_start, layout.data.len()), (DATA_ADDR, 0));
            assert_eq!(layout.heap_size, 0);
        }
    }

    #[test]
    fn an_image_without_data_gets_an_empty_data_section() {
        let layout = laid_out(&with(&[code()]));
        assert_eq!(layout.data_start, DEFAULT_DATA_START);
        assert_eq!((layout.data.len(), layout.heap_size), (0, 0));
        let package = Package::build(&layout.spec()).unwrap();
        let manifest = package.manifest();
        assert_eq!(
            (manifest.data.start, manifest.data.end),
            (0x2_0000, 0x2_0000)
        );
        assert_eq!((manifest.bss, manifest.tree_size), (0x2_0000, 0));

        // With a heap, the section is the heap.
        let options = Options {
            heap_size: 0x300,
            data_start: 0x0003_0000,
            ..Options::default()
        };
        let layout = with(&[code()]).layout(&options).unwrap();
        assert_eq!((layout.data_start, layout.heap_size), (0x3_0000, 0x300));

        // Code that goes past the address pushes the section after it:
        // after its last page, which it need not fill.
        static LARGE: [u8; 0x1_0100] = [0x13; 0x1_0100];
        for (size, data_start) in [
            (0x1_0000, 0x2_0000),
            (0x1_0001, 0x2_0100),
            (0x1_0100, 0x2_0100),
        ] {
            let large = Segment {
                data: &LARGE[..size],
                mem_size: size as u32,
                ..code()
            };
            assert_eq!(laid_out(&with(&[large])).data_start, data_start);
        }

        // The address is not read when the file has a data segment.
        let options = Options {
            data_start: 0x1234,
            ..Options::default()
        };
        assert_eq!(image().layout(&options).unwrap().data_start, DATA_ADDR);
        assert_eq!(refused(&with(&[code()]), &options), ImageError::DataStart);
    }

    #[test]
    fn segments_that_are_neither_code_nor_data_are_refused() {
        for flags in [
            0,
            PF_R,
            PF_W,
            PF_X,
            PF_W | PF_X,
            PF_R | PF_W | PF_X,
            PF_R | PF_X | 8,
            PF_R | PF_W | 0x8000_0000,
        ] {
            let odd = Segment {
                addr: 0x0003_0000,
                flags,
                ..code()
            };
            assert_eq!(
                why(&with(&[code(), data(), odd])),
                ImageError::SegmentFlags(flags)
            );
            // Wherever it is, and whatever else the image has.
            assert_eq!(why(&with(&[odd])), ImageError::SegmentFlags(flags));
        }
    }

    #[test]
    fn one_segment_of_each_kind() {
        let again = Segment {
            addr: 0x0003_0000,
            ..code()
        };
        assert_eq!(why(&with(&[code(), again])), ImageError::SecondCode);
        assert_eq!(why(&with(&[code(), data(), again])), ImageError::SecondCode);
        let again = Segment {
            addr: 0x0003_0000,
            ..data()
        };
        assert_eq!(why(&with(&[code(), data(), again])), ImageError::SecondData);
        assert_eq!(why(&with(&[data(), again])), ImageError::SecondData);

        assert_eq!(why(&with(&[])), ImageError::NoCode);
        assert_eq!(why(&with(&[data()])), ImageError::NoCode);
    }

    #[test]
    fn the_code_comes_first_and_the_data_does_not_touch_it() {
        // In the file.
        assert_eq!(why(&with(&[data(), code()])), ImageError::SegmentOrder);
        // In memory.
        let below = Segment {
            addr: 0x8000,
            ..data()
        };
        assert_eq!(why(&with(&[code(), below])), ImageError::SegmentOrder);
        // Data that ends where the code starts is below it all the same.
        let just_below = Segment {
            addr: CODE_ADDR - 5 * PAGE,
            ..data()
        };
        assert_eq!(why(&with(&[code(), just_below])), ImageError::SegmentOrder);

        for addr in [
            CODE_ADDR,
            CODE_ADDR + 1,
            CODE_ADDR + PAGE,
            CODE_ADDR + 0x1ff,
        ] {
            let inside = Segment { addr, ..data() };
            assert_eq!(why(&with(&[code(), inside])), ImageError::SegmentOverlap);
        }
        // The page after the code is free.
        let after = Segment {
            addr: CODE_ADDR + 2 * PAGE,
            ..data()
        };
        assert_eq!(laid_out(&with(&[code(), after])).data_start, 0x1_0200);
    }

    /// The pages of a segment of `size` bytes of `0x13` at `addr`: zeros,
    /// the bytes, zeros.
    fn padded(addr: u32, size: usize) -> Vec<u8> {
        let before = (addr % PAGE) as usize;
        let mut pages = vec![0; before];
        pages.resize(before + size, 0x13);
        pages.resize(pages.len().next_multiple_of(PAGE_SIZE), 0);
        pages
    }

    #[test]
    fn code_is_rounded_out_to_pages_with_zeros() {
        // Where the segment is, its size, and the pages of the code.
        for (addr, size, start, end) in [
            // Whole pages: nothing is added.
            (0x1_0000, 0x200, 0x1_0000, 0x1_0200),
            // The end inside a page: a guest of upstream's C SDK.
            (0x1_0000, 0x1e0, 0x1_0000, 0x1_0200),
            (0x1_0000, 1, 0x1_0000, 0x1_0100),
            (0x1_0000, 0x101, 0x1_0000, 0x1_0200),
            // The start inside a page.
            (0x1_00b4, 0x14c, 0x1_0000, 0x1_0200),
            (0x1_00fe, 2, 0x1_0000, 0x1_0100),
            // Both, in one page and over three.
            (0x1_0010, 0x20, 0x1_0000, 0x1_0100),
            (0x1_00fe, 0x104, 0x1_0000, 0x1_0300),
        ] {
            let segment = Segment {
                addr,
                data: &CODE[..size],
                mem_size: size as u32,
                ..code()
            };
            let image = Image {
                entry: addr,
                segments: vec![segment, data()],
            };
            let layout = laid_out(&image);
            let context = format!("{size:#x} bytes at {addr:#x}");
            assert_eq!(layout.code_start, start, "{context}");
            assert_eq!(layout.code.len(), (end - start) as usize, "{context}");
            assert_eq!(layout.code, padded(addr, size), "{context}");
            // The data is where it was.
            assert_eq!(layout.data_start, DATA_ADDR, "{context}");
        }
    }

    #[test]
    fn the_code_is_all_in_the_file() {
        let code_with = |change: fn(&mut Segment<'static>)| {
            let mut segment = code();
            change(&mut segment);
            why(&with(&[segment, data()]))
        };
        assert_eq!(
            code_with(|code| code.mem_size += PAGE),
            ImageError::CodeNotInFile
        );
        // Not even to the end of its last page.
        assert_eq!(
            code_with(|code| {
                code.data = &CODE[..0x1e0];
                code.mem_size = 0x200;
            }),
            ImageError::CodeNotInFile
        );
        // More bytes than memory: not what the loader gives.
        assert_eq!(
            code_with(|code| code.mem_size -= PAGE),
            ImageError::CodeNotInFile
        );
        assert_eq!(
            code_with(|code| {
                code.data = &[];
                code.mem_size = 0;
            }),
            ImageError::NoCode
        );
    }

    #[test]
    fn the_entry_point_is_an_instruction_of_the_code() {
        let entry = |entry| Image { entry, ..image() }.layout(&Options::default());
        for accepted in [CODE_ADDR, CODE_ADDR + 2, CODE_ADDR + 2 * PAGE - 2] {
            assert_eq!(entry(accepted).unwrap().entry_point, accepted);
        }
        for outside in [0, CODE_ADDR - 2, CODE_ADDR + 2 * PAGE, DATA_ADDR, u32::MAX] {
            assert_eq!(entry(outside).unwrap_err(), ImageError::EntryOutsideCode);
        }
        for odd in [CODE_ADDR + 1, CODE_ADDR + 2 * PAGE - 1] {
            assert_eq!(entry(odd).unwrap_err(), ImageError::EntryOdd);
        }

        // In the segment, not in the zeros that complete its pages.
        let inside = Segment {
            addr: CODE_ADDR + 0x10,
            data: &CODE[..0x20],
            mem_size: 0x20,
            ..code()
        };
        let entry = |entry| {
            let image = Image {
                entry,
                segments: vec![inside],
            };
            image.layout(&Options::default()).map(|_| ())
        };
        assert_eq!(entry(CODE_ADDR + 0x10), Ok(()));
        assert_eq!(entry(CODE_ADDR + 0x2e), Ok(()));
        for zeros in [
            CODE_ADDR,
            CODE_ADDR + 0xe,
            CODE_ADDR + 0x30,
            CODE_ADDR + 0xfe,
        ] {
            assert_eq!(entry(zeros), Err(ImageError::EntryOutsideCode));
        }
    }

    #[test]
    fn data_is_rounded_out_to_pages_with_zeros() {
        // Where the segment is, its sizes in the file and in memory;
        // then where the section starts, its pages of initialized data
        // and its pages of zeroed memory.
        for (addr, file_size, mem_size, start, initialized, zeroed) in [
            // Whole pages: nothing is added.
            (0x2_0000, 0x100, 0x500, 0x2_0000, 1, 4),
            // Zeroed memory only, inside one page: a guest of upstream's
            // C SDK.
            (0x1_11e0, 0, 4, 0x1_1100, 0, 1),
            (0x2_00ff, 0, 1, 0x2_0000, 0, 1),
            (0x2_00ff, 0, 2, 0x2_0000, 0, 2),
            (0x2_0080, 0, 0x300, 0x2_0000, 0, 4),
            // The start inside a page.
            (0x2_0010, 0xf0, 0xf0, 0x2_0000, 1, 0),
            (0x2_00ff, 0x101, 0x101, 0x2_0000, 2, 0),
            // The bytes of the file end inside a page, and the memory
            // in the same page, at its end, in the next, further.
            (0x2_0000, 0x10, 0x10, 0x2_0000, 1, 0),
            (0x2_0000, 0x10, 0x80, 0x2_0000, 1, 0),
            (0x2_0000, 0x10, 0x100, 0x2_0000, 1, 0),
            (0x2_0000, 0x10, 0x101, 0x2_0000, 1, 1),
            (0x2_0000, 0x10, 0x480, 0x2_0000, 1, 4),
            // Everything inside pages.
            (0x2_0034, 0x100, 0x300, 0x2_0000, 2, 2),
            (0x2_00fe, 4, 0x206, 0x2_0000, 2, 2),
            (0x2_0001, 1, 2, 0x2_0000, 1, 0),
        ] {
            let segment = Segment {
                addr,
                data: &DATA[..file_size],
                mem_size,
                ..data()
            };
            let layout = laid_out(&with(&[code(), segment]));
            let context = format!("{file_size:#x} of {mem_size:#x} bytes at {addr:#x}");
            assert_eq!(layout.data_start, start, "{context}");
            assert_eq!(layout.data.len(), initialized * PAGE_SIZE, "{context}");
            assert_eq!(layout.heap_size, zeroed * PAGE, "{context}");
            // The bytes of the file where the file has them, and zeros.
            let mut expected = padded(addr, file_size);
            expected
                .iter_mut()
                .for_each(|byte| *byte = *byte / 0x13 * 0xda);
            match file_size {
                0 => assert!(layout.data.is_empty(), "{context}"),
                _ => assert_eq!(layout.data, expected, "{context}"),
            }
        }
    }

    #[test]
    fn the_code_and_the_data_share_no_page() {
        // The code ends at 0x101e0, inside its second page.
        let short = Segment {
            data: &CODE[..0x1e0],
            mem_size: 0x1e0,
            ..code()
        };
        for (addr, mem_size) in [
            // Right after the code, and further in its last page.
            (0x1_01e0, 5 * PAGE),
            (0x1_01e4, 4),
            (0x1_01ff, 1),
            // A segment of nothing has no page, and is refused all the
            // same: its section would start in the code.
            (0x1_01f0, 0),
        ] {
            let shared = Segment {
                addr,
                data: &[],
                mem_size,
                ..data()
            };
            assert_eq!(
                why(&with(&[short, shared])),
                ImageError::SharedPage,
                "{mem_size:#x} bytes at {addr:#x}"
            );
        }
        // With bytes of the file too.
        let shared = Segment {
            addr: 0x1_01e0,
            ..data()
        };
        assert_eq!(why(&with(&[short, shared])), ImageError::SharedPage);
        // Inside the code segment, it is an overlap.
        let inside = Segment {
            addr: 0x1_01df,
            ..data()
        };
        assert_eq!(why(&with(&[short, inside])), ImageError::SegmentOverlap);

        // The next page is free, from its first byte and from any other.
        for addr in [0x1_0200, 0x1_0201, 0x1_02ff] {
            let next = Segment { addr, ..data() };
            let layout = laid_out(&with(&[short, next]));
            assert_eq!((layout.code.len(), layout.data_start), (0x200, 0x1_0200));
        }
    }

    #[test]
    fn at_the_edges_of_the_address_space() {
        // Code in the first page, from the address 0 and inside it.
        for addr in [0, 0x40] {
            let first = Segment {
                addr,
                data: &CODE[..0x80],
                mem_size: 0x80,
                ..code()
            };
            let image = Image {
                entry: addr,
                segments: vec![first, data()],
            };
            let layout = laid_out(&image);
            assert_eq!((layout.code_start, layout.code.len()), (0, 0x100));
        }

        // The last page has no end that is an address: no section has
        // a byte in it. The one before it is the last of a section.
        let code_at = |addr: u32, size: usize| {
            let segment = Segment {
                addr,
                data: &CODE[..size],
                mem_size: size as u32,
                ..code()
            };
            let image = Image {
                entry: addr,
                segments: vec![segment],
            };
            let options = Options {
                data_start: 0,
                stack_start: 0x100,
                stack_end: 0x200,
                ..Options::default()
            };
            image
                .layout(&options)
                .map(|layout| (layout.code_start, layout.code.len()))
        };
        assert_eq!(code_at(0xffff_fe00, 0x100), Ok((0xffff_fe00, 0x100)));
        assert_eq!(code_at(0xffff_fe80, 0x80), Ok((0xffff_fe00, 0x100)));
        assert_eq!(code_at(0xffff_fe80, 0x82), Err(ImageError::TooLarge));
        assert_eq!(code_at(0xffff_ff00, 0x80), Err(ImageError::TooLarge));
        assert_eq!(code_at(0xffff_fffe, 1), Err(ImageError::TooLarge));

        let data_at = |addr: u32, file_size: usize, mem_size: u32, heap_size: u32| {
            let segment = Segment {
                addr,
                data: &DATA[..file_size],
                mem_size,
                ..data()
            };
            let options = Options {
                heap_size,
                ..Options::default()
            };
            with(&[code(), segment])
                .layout(&options)
                .map(|layout| (layout.data_start, layout.data.len(), layout.heap_size))
        };
        // Zeroed memory up to the last page, and past it with a heap.
        assert_eq!(
            data_at(0xffff_fa00, 0x100, 0x500, 0),
            Ok((0xffff_fa00, 0x100, 0x400))
        );
        assert_eq!(
            data_at(0xffff_fa00, 0x100, 0x500, PAGE),
            Err(ImageError::TooLarge)
        );
        assert_eq!(
            data_at(0xffff_fa80, 0x100, 0x480, 0),
            Ok((0xffff_fa00, 0x200, 0x300))
        );
        // One byte in the last page: of the memory, of the file.
        assert_eq!(
            data_at(0xffff_fa80, 0x100, 0x481, 0),
            Err(ImageError::TooLarge)
        );
        assert_eq!(
            data_at(0xffff_fe80, 0x81, 0x81, 0),
            Err(ImageError::TooLarge)
        );
        assert_eq!(data_at(0xffff_ff00, 0, 1, 0), Err(ImageError::TooLarge));
        // A segment of nothing there has no byte in it.
        assert_eq!(data_at(0xffff_ff80, 0, 0, 0), Ok((0xffff_ff00, 0, 0)));
        // More bytes than memory: not what the loader gives.
        assert_eq!(
            data_at(0x2_0000, 0x100, 0xff, 0),
            Err(ImageError::SegmentSize)
        );
    }

    #[test]
    fn the_heap_is_whole_pages_that_fit() {
        let heap = |heap_size| {
            let options = Options {
                heap_size,
                ..Options::default()
            };
            image().layout(&options).map(|layout| layout.heap_size)
        };
        assert_eq!(heap(0x100), Ok(0x500));
        assert_eq!(heap(1), Err(ImageError::HeapSize));
        assert_eq!(heap(0xff), Err(ImageError::HeapSize));
        // Up to the stack, which starts at 0x7fff0000, and no further:
        // the memory of the file ends at 0x20500.
        assert_eq!(heap(0x7ffc_fb00), Ok(0x7ffc_ff00));
        assert_eq!(heap(0x7ffc_fc00), Err(ImageError::StackOverlap));
        assert_eq!(heap(0xffff_ff00), Err(ImageError::TooLarge));
        assert_eq!(heap(0xffff_fb00), Err(ImageError::TooLarge));

        // The heap follows the last page of the segment, wherever the
        // segment ends in it.
        let inside = Segment {
            addr: DATA_ADDR + 0x34,
            data: &DATA[..0x10],
            mem_size: 0x120,
            ..data()
        };
        let options = Options {
            heap_size: 0x300,
            ..Options::default()
        };
        let layout = with(&[code(), inside]).layout(&options).unwrap();
        assert_eq!((layout.data.len(), layout.heap_size), (0x100, 0x400));
    }

    #[test]
    fn the_stack_is_whole_pages_apart_from_the_rest() {
        let stack_of = |image: &Image<'_>, stack_start, stack_end| {
            let options = Options {
                stack_start,
                stack_end,
                ..Options::default()
            };
            image
                .layout(&options)
                .map(|layout| (layout.stack_start, layout.stack_end))
        };
        let stack = |stack_start, stack_end| stack_of(&image(), stack_start, stack_end);
        // Anywhere that is free: below the code, between the code and
        // the data, above the data, at the top of the address space.
        for (start, end) in [
            (0, 0x1_0000),
            (0x1_0200, 0x2_0000),
            (0x2_0500, 0x2_0600),
            (0xdead_0000, 0xdead_a000),
            (0xffff_0000, 0xffff_ff00),
        ] {
            assert_eq!(stack(start, end), Ok((start, end)));
        }
        assert_eq!(stack(0x7fff_0001, 0x8000_0000), Err(ImageError::StackStart));
        assert_eq!(stack(0x7fff_0000, 0x7fff_fff0), Err(ImageError::StackEnd));
        assert_eq!(stack(0x8000_0000, 0x8000_0000), Err(ImageError::StackRange));
        assert_eq!(stack(0x8000_0100, 0x8000_0000), Err(ImageError::StackRange));
        for (start, end) in [
            // over the code
            (0, 0x1_0100),
            (0x1_0100, 0x1_0200),
            (0x1_0100, 0x1_8000),
            // over the data, zeroed memory included
            (0x1_8000, 0x2_0100),
            (0x2_0400, 0x2_0600),
            // over everything
            (0, 0xffff_ff00),
        ] {
            assert_eq!(stack(start, end), Err(ImageError::StackOverlap));
        }

        // The pages of a segment are its section, where the segment
        // starts and ends inside them: code from 0x10110 to 0x102f0,
        // data from 0x20110 to 0x202f0.
        let inside = with(&[
            Segment {
                addr: CODE_ADDR + 0x110,
                data: &CODE[..0x1e0],
                mem_size: 0x1e0,
                ..code()
            },
            Segment {
                addr: DATA_ADDR + 0x110,
                data: &DATA[..0x10],
                mem_size: 0x1e0,
                ..data()
            },
        ]);
        let inside = Image {
            entry: CODE_ADDR + 0x110,
            ..inside
        };
        for (start, end) in [
            (0x1_0000, 0x1_0100),
            (0x1_0300, 0x2_0100),
            (0x2_0300, 0x2_0400),
        ] {
            assert_eq!(stack_of(&inside, start, end), Ok((start, end)));
        }
        for (start, end) in [
            (0x1_0000, 0x1_0200),
            (0x1_0200, 0x1_0400),
            (0x2_0000, 0x2_0200),
            (0x2_0200, 0x2_0300),
        ] {
            assert_eq!(stack_of(&inside, start, end), Err(ImageError::StackOverlap));
        }
    }

    #[test]
    fn errors_are_displayed() {
        assert_eq!(ElfError::NotElf.to_string(), "not an ELF file");
        assert_eq!(
            ElfError::NotExecutable(3).to_string(),
            "not an executable file (ELF type 3)"
        );
        assert_eq!(
            ElfError::TruncatedSegment(2).to_string(),
            "the bytes of segment 2 are not all in the file"
        );
        assert_eq!(
            ImageError::SegmentFlags(7).to_string(),
            "a segment with flags 0x7, which is neither code (R X) nor data (R W)"
        );
        assert_eq!(
            ImageError::EntryOdd.to_string(),
            "the entry point is an odd address"
        );
        assert_eq!(
            ImageError::SharedPage.to_string(),
            "the data segment starts in a page of the code segment: \
             a page of 256 bytes is either read-only or writable"
        );
        // The error of the whole way says what the step said.
        assert_eq!(
            PackageError::from(ElfError::Dynamic).to_string(),
            ElfError::Dynamic.to_string()
        );
        assert_eq!(
            PackageError::from(ImageError::NoCode).to_string(),
            ImageError::NoCode.to_string()
        );
        assert_eq!(
            PackageError::from(SpecError::NoCode).to_string(),
            SpecError::NoCode.to_string()
        );
    }
}
