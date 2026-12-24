// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A machine on flat memory: sections of host memory behind a hardened
//! mapper, without streaming.
//!
//! [`Flat`] is the whole security perimeter of the virtual machine around
//! the plain interpreter of [`cpu`](crate::cpu), on the simplest memory
//! there is: four [`Sections`] that the embedder lends, each a slice of
//! host memory at a guest address.
//!
//! * The **mapper** decides, for every byte the guest asks for, whether
//!   it is the guest's: instruction fetches, loads and stores, and the
//!   buffers of the system calls all go through it, and through nothing
//!   else.
//! * The **system calls** are those of the table the embedder gives,
//!   behind the dispatch of [`ecall`]. Send and receive
//!   work on two host buffers, and the text of the debug calls is kept
//!   in a third one if the embedder gives it
//!   ([`Flat::collect_debug`]).
//! * The **run loop** ([`Flat::run`]) executes the guest until it halts
//!   or its fuel runs out, and returns the verdict of
//!   [`halt`](crate::halt).
//!
//! This is the port of upstream's `vm/tests/hardening/mapper_protected.c`
//! and `vanadium_vm.h`: the harness upstream hardens and attacks. The
//! streaming machine has the same perimeter on pages that the host keeps.
//!
//! It is a machine for tests, as upstream's harness is, and not one for
//! a device: it has the memory that its caller lends and the three
//! buffers above, and no place for a state of the embedder that a system
//! call would reach. A handler on it has the
//! registers and the memory of the guest. A device runs [`Vm`], whose
//! handlers reach the platform; an embedder that wants the interpreter
//! on a memory of its own writes its machine, with [`Bus`], [`Machine`]
//! and [`ecall::dispatch`], as this module does.
//!
//! [`Vm`]: crate::vm::Vm
//!
//! ```
//! use glitchshield::{FlowSig, Sealed, gs_if};
//! use vanadium_rs::cpu::{Cpu, reg};
//! use vanadium_rs::ecall::Syscall;
//! use vanadium_rs::flat::{Flat, Section, Sections};
//! use vanadium_rs::halt::{Outcome, STEP_EXIT};
//!
//! // Upstream's first test program: 7 + 35, stored to and loaded from the
//! // data section, plus 100 by the host, is the exit code.
//! const PROGRAM: [u32; 10] = [
//!     0x0070_0513, // addi a0, x0, 7
//!     0x0230_0593, // addi a1, x0, 35
//!     0x00b5_0633, // add  a2, a0, a1
//!     0x0002_0337, // lui  t1, 0x20
//!     0x00c3_2023, // sw   a2, 0(t1)
//!     0x0003_2503, // lw   a0, 0(t1)
//!     0x01e0_0293, // addi t0, x0, 30
//!     0x0000_0073, // ecall: host_add
//!     0x0020_0293, // addi t0, x0, 2
//!     0x0000_0073, // ecall: exit
//! ];
//! /// What the embedder does when the guest says 142, under the only
//! /// path that may do it.
//! const GRANTED: Sealed = FlowSig::seal(&[STEP_EXIT], 0x600D_600D);
//!
//! # glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
//! let mut code = [0u8; 40];
//! for (bytes, word) in code.chunks_exact_mut(4).zip(PROGRAM) {
//!     bytes.copy_from_slice(&word.to_le_bytes());
//! }
//! let (mut data, mut stack, mut heap) = ([0u8; 64], [0u8; 64], [0u8; 64]);
//! let mut output = [0u8; 16];
//!
//! let mut machine = Flat::new(
//!     Sections {
//!         code: Section::new(0x0001_0000, &code[..]),
//!         data: Section::new(0x0002_0000, &mut data[..]),
//!         stack: Section::new(0xdead_0000, &mut stack[..]),
//!         heap: Section::new(0xdf00_0000, &mut heap[..]),
//!     },
//!     b"",
//!     &mut output,
//!     Syscall::UPSTREAM,
//! );
//! let mut cpu = Cpu::new();
//! cpu.pc = 0x0001_0000;
//! cpu.regs[reg::SP] = 0xdead_0000 + 64;
//!
//! let mut flow = FlowSig::new();
//! let verdict = machine.run(&mut cpu, 1000, &mut flow);
//! assert_eq!(verdict.outcome(), Outcome::Exit(142));
//! let granted = gs_if!((verdict.exited_with(142)) {
//!     Some(flow.unseal(GRANTED))
//! } else {
//!     None
//! });
//! assert_eq!(granted, Some(0x600D_600D));
//! ```
//!
//! # The mapper
//!
//! An access is `size` bytes at a guest address. A section contains it if
//! `addr >= base`, `size <= len` and `addr - base <= len - size`: no sum
//! that could wrap. The three conditions are computed twice, on the
//! values and on their complements, by
//! [`SecU32::in_range`](glitchshield::SecU32::in_range), on a base and a
//! length that are stored as protected values. The bytes are copied in
//! the branch that this answer opens, and nowhere else: a refused access
//! touches nothing.
//!
//! The slice of a section is then indexed with a checked `get`, which is
//! a second, plain check of the same thing. It is not the decision: it is
//! what Rust asks before it lends bytes, and it turns a wrong offset into
//! a refusal instead of a panic.
//!
//! As upstream:
//!
//! * a load or a fetch may be in any section, a store in any but the code
//!   section;
//! * an access is in one section: one that starts in a section and ends
//!   in the next is refused, even if the two are adjacent;
//! * an access of no byte, which only a system call can ask for, is
//!   accepted from the first address of a section to the one after its
//!   last byte;
//! * if two sections overlap, the first one in the order code, data,
//!   stack, heap serves the access.
//!
//! # When the guest is stopped
//!
//! Every refusal of the mapper is latched in the [`Halt`] state by the
//! branch that refuses, before a [`Trap`] is returned to the interpreter:
//! the [`Trap`] is a plain value, and a fault that turns it into a
//! success finds the run halted at the next instruction. The run loop
//! only has to latch what the interpreter itself reports (an unknown
//! instruction, a breakpoint) and what a system call returns.
//!
//! The cause and the detail of each halt are upstream's:
//!
//! | Cause | When | Detail |
//! |---|---|---|
//! | [`Trap::Fetch`] | the instruction is not in a section | its address |
//! | [`Trap::Load`], [`Trap::Store`] | the mapper refused the access | the address after the instruction |
//! | [`Trap::Buffer`] | the mapper refused the buffer of a system call | the address after the `ecall` |
//! | [`Trap::Syscall`] | the number is not in the table, or the call failed | the number |
//! | [`Trap::IllegalInstruction`] | not an instruction of the machine | the instruction as fetched |
//! | [`Trap::Breakpoint`] | `ebreak`, `c.ebreak` | the address 4 bytes after the instruction |
//!
//! # Differences from upstream's harness
//!
//! * **Fetch.** Upstream reads 4 bytes at the program counter, whatever
//!   the instruction. So does this machine when the section has them, and
//!   when it has only 2 left it reads those: a 16-bit instruction in the
//!   last two bytes of a section runs here, and cannot be fetched there.
//! * **`c.ebreak`** stops the guest as a breakpoint. Upstream's harness
//!   knows `ebreak` by its 32-bit encoding only, and reports the 16-bit
//!   one as an illegal instruction.
//! * **Program load.** Upstream copies the program into its code section
//!   under a hardened size check. Here the code section is the slice the
//!   embedder lends: nothing is copied.
//! * **The demonstration call `reverse`** works in rounds: see
//!   [`ecall::reverse`]. With sections that are far apart, as upstream's
//!   are, it accepts and refuses the same buffers.

use core::fmt;

use glitchshield::{FlowSig, GsBool, SecU32, SecUsize, gs_if};

use crate::bytes::copy_bytes;
use crate::cpu::{Bus, Cpu, Trap, Width, instruction_size};
use crate::ecall::{self, Machine, Syscall};
use crate::halt::{Halt, Verdict};
use crate::run::{self, Runnable};

#[cfg(test)]
mod tests;

/// A piece of host memory that the guest sees at `base`.
///
/// `B` is `&[u8]` for the code section, which the guest cannot write, and
/// `&mut [u8]` for the others.
pub struct Section<B> {
    /// Guest address of the first byte.
    pub base: u32,
    /// The bytes. If there are more than `u32::MAX` of them, the guest
    /// sees the first `u32::MAX`.
    pub bytes: B,
}

impl<B> Section<B> {
    /// The section of `bytes` at the guest address `base`.
    pub const fn new(base: u32, bytes: B) -> Self {
        Self { base, bytes }
    }
}

/// Shows where the section is, and not its bytes: they are guest memory.
impl<B> fmt::Debug for Section<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Section")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

/// The memory of the guest: four sections, as upstream's harness has
/// them. Where they are and how long is the embedder's choice.
///
/// Sections are not meant to overlap. If they do, an address is served by
/// the first section that contains the whole access, in the order of the
/// fields.
#[derive(Debug)]
pub struct Sections<'a> {
    /// The program: read and executed, never written.
    pub code: Section<&'a [u8]>,
    /// The data of the program.
    pub data: Section<&'a mut [u8]>,
    /// The stack.
    pub stack: Section<&'a mut [u8]>,
    /// The heap.
    pub heap: Section<&'a mut [u8]>,
}

/// A section behind its bounds: what the mapper decides on.
struct Mapped<B> {
    /// Guest address of the first byte.
    base: SecU32,
    /// Number of bytes that the guest sees.
    len: SecU32,
    /// The bytes.
    bytes: B,
}

impl<B: AsRef<[u8]>> Mapped<B> {
    fn new(section: Section<B>) -> Self {
        // A guest address is 32 bits wide: what is beyond is out of its
        // reach, whatever the host slice holds.
        let len = u32::try_from(section.bytes.as_ref().len()).unwrap_or(u32::MAX);
        Self {
            base: SecU32::from(section.base),
            len: SecU32::from(len),
            bytes: section.bytes,
        }
    }

    /// Is the access of `size` bytes at `addr` inside the section?
    ///
    /// This is the security decision of the machine.
    ///
    /// # What `TRUE` has established
    ///
    /// `addr >= base`, `size <= len` and `addr - base <= len - size`,
    /// each in both domains, with the base and the length read from
    /// their protected copies: every byte of the access is a byte of the
    /// section.
    fn contains(&self, addr: u32, size: usize) -> GsBool {
        match u32::try_from(size) {
            Ok(size) => SecU32::from(addr).in_range(size, &self.base, &self.len),
            // More bytes than the address space has.
            Err(_) => GsBool::FALSE,
        }
    }

    /// Where the access at `addr` starts in the bytes of the section.
    /// Means something for an access that the section contains.
    fn offset(&self, addr: u32) -> Option<usize> {
        usize::try_from(addr.wrapping_sub(self.base.get())).ok()
    }

    /// Copies the `out.len()` bytes at `addr` into `out`, if the section
    /// contains them all. Answers whether it does; on `FALSE`, nothing was
    /// read and `out` is as it was.
    fn read(&self, addr: u32, out: &mut [u8]) -> GsBool {
        let inside = self.contains(addr, out.len());
        // The check and the access, in one block.
        gs_if!((inside) {
            let from = self
                .offset(addr)
                .and_then(|start| range(self.bytes.as_ref(), start, out.len()));
            let Some(from) = from else {
                // Not reached: the access is inside the section.
                return GsBool::FALSE;
            };
            copy_bytes(out, from);
        });
        inside
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> Mapped<B> {
    /// Copies `bytes` to `addr`, if the section contains them all.
    /// Answers whether it does; on `FALSE`, nothing was written.
    fn write(&mut self, addr: u32, bytes: &[u8]) -> GsBool {
        let inside = self.contains(addr, bytes.len());
        // The check and the access, in one block.
        gs_if!((inside) {
            let to = self
                .offset(addr)
                .and_then(|start| range_mut(self.bytes.as_mut(), start, bytes.len()));
            let Some(to) = to else {
                // Not reached: the access is inside the section.
                return GsBool::FALSE;
            };
            copy_bytes(to, bytes);
        });
        inside
    }
}

/// The `len` bytes of `bytes` from `start` on, if they are there.
fn range(bytes: &[u8], start: usize, len: usize) -> Option<&[u8]> {
    bytes.get(start..start.checked_add(len)?)
}

/// The `len` bytes of `bytes` from `start` on, if they are there.
fn range_mut(bytes: &mut [u8], start: usize, len: usize) -> Option<&mut [u8]> {
    bytes.get_mut(start..start.checked_add(len)?)
}

/// The mapper: the four sections, and the two ways into them.
struct Memory<'a> {
    /// The code section. Nothing writes it: [`Memory::write`] does not
    /// look at it, and its bytes are borrowed for reading only.
    code: Mapped<&'a [u8]>,
    /// The data, stack and heap sections, in this order.
    writeable: [Mapped<&'a mut [u8]>; 3],
}

impl<'a> Memory<'a> {
    fn new(sections: Sections<'a>) -> Self {
        Self {
            code: Mapped::new(sections.code),
            writeable: [
                Mapped::new(sections.data),
                Mapped::new(sections.stack),
                Mapped::new(sections.heap),
            ],
        }
    }

    /// Copies the `out.len()` bytes of guest memory at `addr` into `out`.
    ///
    /// `TRUE`: one section contains them all, and they are in `out`.
    /// `FALSE`: no section does, and no byte of host memory was read.
    fn read(&self, addr: u32, out: &mut [u8]) -> GsBool {
        let mut found = self.code.read(addr, out);
        for section in &self.writeable {
            gs_if!((found) {
                return found;
            });
            found = section.read(addr, out);
        }
        // The answer of the last section asked, not a constant.
        found
    }

    /// Copies `bytes` to guest memory at `addr`.
    ///
    /// `TRUE`: one writeable section contains them all, and they are
    /// written. `FALSE`: none does, and no byte of host memory was
    /// written. The code section is never asked.
    fn write(&mut self, addr: u32, bytes: &[u8]) -> GsBool {
        let [data, others @ ..] = &mut self.writeable;
        let mut found = data.write(addr, bytes);
        for section in others {
            gs_if!((found) {
                return found;
            });
            found = section.write(addr, bytes);
        }
        // The answer of the last section asked, not a constant.
        found
    }
}

/// A machine on flat memory: see the [module documentation](self).
///
/// It borrows its sections, its two host buffers and its table of system
/// calls for as long as it lives. The processor is the caller's: a
/// [`Cpu`] with the program counter at the entry point and the stack
/// pointer where the program expects it.
pub struct Flat<'a> {
    /// The sections, behind the mapper.
    memory: Memory<'a>,
    /// How the run ended, once it has.
    halt: Halt,
    /// What the guest receives.
    input: &'a [u8],
    /// How many bytes of `input` the guest has received.
    received: usize,
    /// Where what the guest sends goes.
    output: &'a mut [u8],
    /// How many bytes of `output` the guest has sent.
    sent: usize,
    /// The address after the instruction that [`Flat::run`] is executing:
    /// the detail of a refused access, as upstream records it.
    after: u32,
    /// The system calls of this machine.
    syscalls: &'a [Syscall<Self>],
    /// Where the text of the debug calls is kept: empty, unless the
    /// embedder gave a buffer ([`Flat::collect_debug`]).
    debug: &'a mut [u8],
    /// How many bytes of `debug` hold text.
    printed: usize,
}

impl<'a> Flat<'a> {
    /// A machine on `sections`, ready to run.
    ///
    /// The guest receives the bytes of `input`, in order, and what it
    /// sends is appended to `output`: a send that does not fit is a
    /// failed call. `syscalls` is the table of its system calls, for
    /// instance [`Syscall::UPSTREAM`].
    pub fn new(
        sections: Sections<'a>,
        input: &'a [u8],
        output: &'a mut [u8],
        syscalls: &'a [Syscall<Self>],
    ) -> Self {
        let mut machine = Self {
            memory: Memory::new(sections),
            halt: Halt::new(),
            input,
            received: 0,
            output,
            sent: 0,
            after: 0,
            syscalls,
            debug: &mut [],
            printed: 0,
        };
        // Last, when everything the run relies on is in place.
        machine.halt.start();
        machine
    }

    /// Runs the guest on `cpu` until it halts, for at most `fuel`
    /// instructions, and returns the verdict of the run.
    ///
    /// A guest that has not halted when the fuel runs out can go on:
    /// calling `run` again resumes it. A guest that has halted executes
    /// nothing more, and the verdict is the same again.
    ///
    /// # Flow
    ///
    /// A clean exit of the guest is recorded in `flow` under
    /// [`halt::STEP_EXIT`](crate::halt::STEP_EXIT): see [`Halt::verdict`].
    pub fn run(&mut self, cpu: &mut Cpu, fuel: u32, flow: &mut FlowSig) -> Verdict {
        // The loop of both machines: one cheap test of the halt state
        // per instruction. The judgement is here, after it.
        run::run(self, cpu, Some(fuel));
        self.halt.verdict(flow)
    }

    /// What the guest has sent so far: the start of the output buffer.
    pub fn output(&self) -> &[u8] {
        self.output.get(..self.sent).unwrap_or(&[])
    }

    /// The halt state of the run, for a verdict outside of
    /// [`run`](Self::run).
    pub fn halt(&self) -> &Halt {
        &self.halt
    }

    /// Keeps the text of the debug calls in `buffer`, from its start. A
    /// text that does not fit is cut where the buffer ends, and what
    /// comes after it is dropped: a debug call does not fail for it.
    ///
    /// Without a buffer the text is dropped. There is a text to keep in a
    /// build with the `debug` feature of this crate only: see
    /// [`ecall::debug`](ecall::debug()).
    pub fn collect_debug(&mut self, buffer: &'a mut [u8]) {
        self.debug = buffer;
        self.printed = 0;
    }

    /// The text of the debug calls so far, one call after the other: the
    /// start of the buffer of [`collect_debug`](Self::collect_debug).
    pub fn debug_text(&self) -> &[u8] {
        self.debug.get(..self.printed).unwrap_or(&[])
    }
}

/// Shows nothing of the machine: it holds guest memory, and what the
/// guest received and sent.
impl fmt::Debug for Flat<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flat").finish_non_exhaustive()
    }
}

impl Runnable for Flat<'_> {
    fn halt_mut(&mut self) -> &mut Halt {
        &mut self.halt
    }

    /// Fetches the instruction at `pc`: 32 bits if a section has them,
    /// or the 16 bits of a 16-bit instruction at the end of a section,
    /// zero-extended.
    ///
    /// A refusal is latched here ([`Trap::Fetch`], with `pc`).
    fn fetch(&mut self, pc: u32) -> Result<u32, Trap> {
        let mut word = [0u8; 4];
        let whole = self.memory.read(pc, &mut word);
        gs_if!((whole) {
            return Ok(u32::from_le_bytes(word));
        });

        // Fewer than 4 bytes are left in the section, or `pc` is in
        // none. A 16-bit instruction needs 2.
        let mut half = [0u8; 2];
        let short = self.memory.read(pc, &mut half);
        gs_if!((short) {
            let low = u16::from_le_bytes(half);
            if instruction_size(low) == 2 {
                return Ok(u32::from(low));
            }
            // The first half of a 32-bit instruction, without the second.
        });

        self.halt.trap(Trap::Fetch, pc);
        Err(Trap::Fetch)
    }

    fn executing(&mut self, after: u32) {
        self.after = after;
    }
}

impl Bus for Flat<'_> {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let mut bytes = [0u8; 4];
        let loaded = match bytes.get_mut(..width.bytes() as usize) {
            Some(out) => self.memory.read(addr, out),
            // Not reached: a width is 1, 2 or 4 bytes.
            None => GsBool::FALSE,
        };
        gs_if!((loaded) {
            Ok(u32::from_le_bytes(bytes))
        } else {
            // Stopped here, by the branch that refuses.
            self.halt.trap(Trap::Load, self.after);
            Err(Trap::Load)
        })
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        let bytes = value.to_le_bytes();
        let stored = match bytes.get(..width.bytes() as usize) {
            Some(bytes) => self.memory.write(addr, bytes),
            // Not reached: a width is 1, 2 or 4 bytes.
            None => GsBool::FALSE,
        };
        gs_if!((stored) {
            Ok(())
        } else {
            // Stopped here, by the branch that refuses.
            self.halt.trap(Trap::Store, self.after);
            Err(Trap::Store)
        })
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        let table = self.syscalls;
        ecall::dispatch(table, self, cpu)
    }
}

impl Machine for Flat<'_> {
    fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
        gs_if!((self.memory.read(addr, buf)) {
            Ok(())
        } else {
            self.halt.trap(Trap::Buffer, self.after);
            Err(Trap::Buffer)
        })
    }

    fn write_guest(&mut self, addr: u32, bytes: &[u8]) -> Result<(), Trap> {
        gs_if!((self.memory.write(addr, bytes)) {
            Ok(())
        } else {
            self.halt.trap(Trap::Buffer, self.after);
            Err(Trap::Buffer)
        })
    }

    /// Appends the buffer of the guest to the output.
    ///
    /// The bytes must fit in what is left of the output buffer: this
    /// bounds a write to host memory, and is compared in the hardened
    /// domain. A buffer that does not fit is a failed call; nothing is
    /// sent in part.
    fn send(&mut self, addr: u32, size: u32) -> Result<(), Trap> {
        let room = self.output.len().saturating_sub(self.sent);
        let Ok(size) = usize::try_from(size) else {
            return Err(Trap::Syscall);
        };
        gs_if!((SecUsize::from(size).le(room)) {
            let Some(to) = range_mut(self.output, self.sent, size) else {
                // Not reached: the bytes fit.
                return Err(Trap::Syscall);
            };
            // From guest memory straight to the output: the mapper
            // decides, as for any other read.
            gs_if!((self.memory.read(addr, to)) {
                self.sent = self.sent.wrapping_add(size);
                Ok(())
            } else {
                self.halt.trap(Trap::Buffer, self.after);
                Err(Trap::Buffer)
            })
        } else {
            Err(Trap::Syscall)
        })
    }

    /// Gives the guest the next `size` bytes of the input.
    ///
    /// All or nothing, as upstream's harness: if fewer than `size` bytes
    /// are left, or if the buffer of the guest is refused, the guest
    /// receives nothing, is told so with a zero, and goes on.
    fn recv(&mut self, addr: u32, size: u32) -> Result<u32, Trap> {
        let left = self.input.len().saturating_sub(self.received);
        let Ok(count) = usize::try_from(size) else {
            return Ok(0);
        };
        gs_if!((SecUsize::from(count).le(left)) {
            let Some(from) = range(self.input, self.received, count) else {
                // Not reached: the bytes are there.
                return Ok(0);
            };
            gs_if!((self.memory.write(addr, from)) {
                self.received = self.received.wrapping_add(count);
                Ok(size)
            } else {
                Ok(0)
            })
        } else {
            Ok(0)
        })
    }

    fn exit(&mut self, code: u32) {
        self.halt.exit(code);
    }

    fn trap(&mut self, trap: Trap, code: u32) {
        self.halt.trap(trap, code);
    }

    /// Appends the text to the buffer of [`Flat::collect_debug`], as far
    /// as it fits.
    ///
    /// What is copied is what the buffer has room for: this bounds a
    /// write to host memory, and is compared in the hardened domain.
    fn debug(&mut self, text: &[u8]) {
        let room = self.debug.len().saturating_sub(self.printed);
        let count = text.len().min(room);
        gs_if!((SecUsize::from(count).le(room)) {
            let (Some(to), Some(from)) = (
                range_mut(self.debug, self.printed, count),
                text.get(..count),
            ) else {
                // Not reached: the bytes fit, and the text has them.
                return;
            };
            copy_bytes(to, from);
            self.printed = self.printed.wrapping_add(count);
        });
    }
}
