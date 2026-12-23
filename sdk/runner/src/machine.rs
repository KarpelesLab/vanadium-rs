// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A machine on flat memory, for the tests of the guests: the memory map
//! and the system calls of upstream's test VM, `vm/tests/vm.c`, around the
//! interpreter of `vanadium_rs`.
//!
//! This is test equipment, without any hardening. It is as strict as the
//! strictest of upstream's machines, so that a guest that runs here runs
//! on all of them: it refuses a send of more than 512 bytes, as the
//! streaming machine does, and it fetches instructions from the code only.
//!
//! The machines do not all write the result of a system call the same
//! way: see [`Results`]. This one does as it is told, so that a guest can
//! be run each way.

use std::fmt;

use vanadium_rs::cpu::{Bus, Cpu, Trap, Width, instruction_size, reg};

use crate::elf::{Image, PF_R, PF_W, PF_X};
use crate::keccak::{self, Context};

/// Address of the stack, which the machine provides.
pub const STACK_ADDR: u32 = 0xdead_0000;
/// Size of the stack. The stack pointer starts at its end.
pub const STACK_SIZE: u32 = 40960;
/// Address of the heap of a guest of upstream's C SDK, which the machine
/// provides.
pub const HEAP_ADDR: u32 = 0xdf00_0000;
/// Size of that heap.
pub const HEAP_SIZE: u32 = 8192;

/// The most bytes of one debug call.
pub const DEBUG_MAX_SIZE: u32 = 1023;
/// The most bytes of one send call.
pub const SEND_MAX_SIZE: u32 = 512;
/// The most bytes of one reverse call.
pub const REVERSE_MAX_SIZE: u32 = 4096;

/// The numbers of the system calls.
mod nr {
    pub const DEBUG: u32 = 1;
    pub const EXIT: u32 = 2;
    pub const KECCAK256_INIT: u32 = 10;
    pub const KECCAK256_UPDATE: u32 = 11;
    pub const KECCAK256_FINAL: u32 = 12;
    pub const SEND: u32 = 20;
    pub const RECV: u32 = 21;
    pub const HOST_ADD: u32 = 30;
    pub const REVERSE: u32 = 31;
}

/// How a machine writes the result of a system call into the registers of
/// the guest. The machines differ, and a guest has to run the same on all
/// of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Results {
    /// The whole of `a0`, and no other register: the machines of
    /// `vanadium_rs`.
    Whole,
    /// As upstream's machine built for a 32-bit device. A boolean is one
    /// byte, the low byte of `a0`, whose other bytes stay as the guest
    /// left them. A size or a word is the whole of `a0`.
    Upstream32,
    /// As upstream's machine built for a 64-bit host, which its test VM
    /// is. A boolean is as on a device. A size or a word is 64 bits wide:
    /// its high half goes to `a1`.
    Upstream64,
}

impl Results {
    /// Every way.
    pub const ALL: [Self; 3] = [Self::Whole, Self::Upstream32, Self::Upstream64];

    /// Returns a boolean to the guest.
    fn set_bool(self, cpu: &mut Cpu, value: bool) {
        let value = u32::from(value);
        cpu.regs[reg::A0] = match self {
            Self::Whole => value,
            Self::Upstream32 | Self::Upstream64 => cpu.regs[reg::A0] & !0xff | value,
        };
    }

    /// Returns a size or a word to the guest.
    fn set_word(self, cpu: &mut Cpu, value: u32) {
        cpu.regs[reg::A0] = value;
        if self == Self::Upstream64 {
            cpu.regs[reg::A1] = 0;
        }
    }
}

/// Why an image was not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// A segment with flags that are neither those of code (`R X`,
    /// `RWX`), of constants (`R`) nor of data (`RW`).
    UnsupportedFlags(u32),
    /// Two segments of the same kind.
    DuplicateSegment(u32),
    /// A segment of no byte: upstream's test VM cannot map it.
    EmptySegment,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFlags(flags) => {
                write!(f, "a segment with unsupported flags {flags:#x}")
            }
            Self::DuplicateSegment(flags) => write!(f, "a second segment with flags {flags:#x}"),
            Self::EmptySegment => f.write_str("an empty segment"),
        }
    }
}

impl std::error::Error for LoadError {}

/// Something the guest gave to the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// The text of one debug call.
    Debug(Vec<u8>),
    /// The bytes of one send call.
    Send(Vec<u8>),
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The guest exited with this code.
    Exit(u32),
    /// The machine stopped the guest.
    Stopped {
        /// Why.
        trap: Trap,
        /// Address of the instruction that did not complete.
        pc: u32,
    },
    /// The guest was still running when the fuel ran out.
    OutOfFuel,
}

/// What a range of guest memory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Code,
    Constants,
    Data,
    Stack,
    Heap,
}

/// A range of guest memory.
#[derive(Debug)]
struct Region {
    kind: Kind,
    addr: u32,
    data: Vec<u8>,
}

impl Region {
    fn writable(&self) -> bool {
        !matches!(self.kind, Kind::Code | Kind::Constants)
    }

    /// Where the `size` bytes at `addr` are in `data`, if all of them are
    /// in this region.
    fn range(&self, addr: u32, size: u32) -> Option<std::ops::Range<usize>> {
        let start = addr.checked_sub(self.addr)? as usize;
        let end = start.checked_add(size as usize)?;
        (end <= self.data.len()).then_some(start..end)
    }
}

/// The machine: guest memory, what the host feeds the guest, and what the
/// guest gave back.
#[derive(Debug)]
pub struct Machine {
    regions: Vec<Region>,
    entry: u32,
    /// What the receive call reads.
    input: Vec<u8>,
    /// How much of `input` was read.
    read: usize,
    /// How the results of the system calls are written: as the machines
    /// of `vanadium_rs` do, unless changed.
    pub results: Results,
    /// What the guest printed and sent, in order.
    pub output: Vec<Output>,
    /// The numbers of the system calls that the guest made, in order.
    pub calls: Vec<u32>,
    /// How many instructions the guest was given to execute, the one that
    /// ended the run included.
    pub instructions: u64,
    /// The code the guest exited with.
    exit: Option<u32>,
}

impl Machine {
    /// Loads `image`: its segments, and a zeroed stack and heap.
    ///
    /// As upstream's test VM, the machine takes at most one segment of
    /// code, one of constants and one of data, and does not let the guest
    /// write the first two.
    pub fn new(image: &Image<'_>) -> Result<Self, LoadError> {
        let mut regions: Vec<Region> = Vec::new();
        for segment in &image.segments {
            let kind = match segment.flags {
                flags if flags == PF_R | PF_X || flags == PF_R | PF_W | PF_X => Kind::Code,
                PF_R => Kind::Constants,
                flags if flags == PF_R | PF_W => Kind::Data,
                flags => return Err(LoadError::UnsupportedFlags(flags)),
            };
            if regions.iter().any(|region| region.kind == kind) {
                return Err(LoadError::DuplicateSegment(segment.flags));
            }
            if segment.mem_size == 0 {
                return Err(LoadError::EmptySegment);
            }
            let mut data = segment.data.to_vec();
            data.resize(segment.mem_size as usize, 0);
            regions.push(Region {
                kind,
                addr: segment.addr,
                data,
            });
        }
        regions.push(Region {
            kind: Kind::Stack,
            addr: STACK_ADDR,
            data: vec![0; STACK_SIZE as usize],
        });
        regions.push(Region {
            kind: Kind::Heap,
            addr: HEAP_ADDR,
            data: vec![0; HEAP_SIZE as usize],
        });
        Ok(Self {
            regions,
            entry: image.entry,
            input: Vec::new(),
            read: 0,
            results: Results::Whole,
            output: Vec::new(),
            calls: Vec::new(),
            instructions: 0,
            exit: None,
        })
    }

    /// Adds `bytes` to what the receive call reads.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.input.extend_from_slice(bytes);
    }

    /// Adds a message to what the receive call reads, as upstream's test
    /// VM gives a data file: its length on 4 bytes, big-endian, then its
    /// bytes.
    pub fn feed_message(&mut self, message: &[u8]) {
        let len = u32::try_from(message.len()).expect("a message of less than 4 GiB");
        self.feed(&len.to_be_bytes());
        self.feed(message);
    }

    /// Everything the guest sent, in one piece.
    pub fn sent(&self) -> Vec<u8> {
        let mut sent = Vec::new();
        for output in &self.output {
            if let Output::Send(bytes) = output {
                sent.extend_from_slice(bytes);
            }
        }
        sent
    }

    /// Everything the guest printed with the debug call, in one piece.
    pub fn debug_text(&self) -> Vec<u8> {
        let mut text = Vec::new();
        for output in &self.output {
            if let Output::Debug(bytes) = output {
                text.extend_from_slice(bytes);
            }
        }
        text
    }

    /// The `size` bytes at `addr`, if they are in one range of memory.
    fn bytes(&self, addr: u32, size: u32) -> Option<&[u8]> {
        self.regions
            .iter()
            .find_map(|region| Some(&region.data[region.range(addr, size)?]))
    }

    /// The `size` bytes at `addr`, to write, if they are in one range of
    /// memory that the guest may write.
    fn bytes_mut(&mut self, addr: u32, size: u32) -> Option<&mut [u8]> {
        self.regions
            .iter_mut()
            .filter(|region| region.writable())
            .find_map(|region| {
                let range = region.range(addr, size)?;
                Some(&mut region.data[range])
            })
    }

    /// The instruction at `pc`, if it is in the code: 16 bits, and 16
    /// more if they are the first half of a 32-bit instruction.
    fn fetch(&self, pc: u32) -> Option<u32> {
        let code = self
            .regions
            .iter()
            .find(|region| region.kind == Kind::Code)?;
        let half = |addr: u32| {
            let bytes = &code.data[code.range(addr, 2)?];
            Some(u16::from_le_bytes(bytes.try_into().expect("2 bytes")))
        };
        let low = half(pc)?;
        if instruction_size(low) == 2 {
            return Some(u32::from(low));
        }
        let high = half(pc.wrapping_add(2))?;
        Some(u32::from(high) << 16 | u32::from(low))
    }

    /// Runs the guest from its entry point, for at most `fuel`
    /// instructions.
    ///
    /// Every register starts at zero, except the stack pointer, which
    /// starts at the end of the stack.
    pub fn run(&mut self, fuel: u64) -> End {
        let mut cpu = Cpu::new();
        cpu.pc = self.entry;
        cpu.regs[reg::SP] = STACK_ADDR + STACK_SIZE;
        for _ in 0..fuel {
            let pc = cpu.pc;
            self.instructions += 1;
            let result = match self.fetch(pc) {
                Some(inst) => cpu.execute(inst, self),
                None => Err(Trap::Fetch),
            };
            match result {
                Ok(()) => {}
                Err(Trap::Exit) => return End::Exit(self.exit.expect("an exit code")),
                Err(trap) => return End::Stopped { trap, pc },
            }
        }
        End::OutOfFuel
    }

    /// The context of a hash, read from guest memory.
    fn context(&self, addr: u32) -> Result<Context, Trap> {
        let bytes = self
            .bytes(addr, keccak::CONTEXT_SIZE as u32)
            .ok_or(Trap::Buffer)?;
        Context::from_bytes(bytes.try_into().expect("the size of a context")).ok_or(Trap::Syscall)
    }

    /// Writes the context of a hash to guest memory.
    fn set_context(&mut self, addr: u32, context: &Context) -> Result<(), Trap> {
        self.bytes_mut(addr, keccak::CONTEXT_SIZE as u32)
            .ok_or(Trap::Buffer)?
            .copy_from_slice(&context.to_bytes());
        Ok(())
    }
}

impl Bus for Machine {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let bytes = self.bytes(addr, width.bytes()).ok_or(Trap::Load)?;
        let mut word = [0; 4];
        word[..bytes.len()].copy_from_slice(bytes);
        Ok(u32::from_le_bytes(word))
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        let bytes = self.bytes_mut(addr, width.bytes()).ok_or(Trap::Store)?;
        let len = bytes.len();
        bytes.copy_from_slice(&value.to_le_bytes()[..len]);
        Ok(())
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        let results = self.results;
        let number = cpu.regs[reg::T0];
        let [a0, a1, a2] = [cpu.regs[reg::A0], cpu.regs[reg::A1], cpu.regs[reg::A2]];
        self.calls.push(number);
        match number {
            nr::DEBUG => {
                if a1 > DEBUG_MAX_SIZE {
                    return Err(Trap::Syscall);
                }
                let text = self.bytes(a0, a1).ok_or(Trap::Buffer)?;
                // The text is printed as a C string.
                let end = text.iter().position(|&byte| byte == 0);
                let text = text[..end.unwrap_or(text.len())].to_vec();
                self.output.push(Output::Debug(text));
            }
            nr::EXIT => {
                self.exit = Some(a0);
                return Err(Trap::Exit);
            }
            nr::KECCAK256_INIT => {
                // The context is read before it is written: it has to be
                // memory of the guest, whatever is in it.
                self.bytes(a0, keccak::CONTEXT_SIZE as u32)
                    .ok_or(Trap::Buffer)?;
                self.set_context(a0, &Context::new())?;
                results.set_bool(cpu, true);
            }
            nr::KECCAK256_UPDATE => {
                let mut context = self.context(a0)?;
                if a2 > 0 {
                    context.update(self.bytes(a1, a2).ok_or(Trap::Buffer)?);
                }
                self.set_context(a0, &context)?;
                results.set_bool(cpu, true);
            }
            nr::KECCAK256_FINAL => {
                let digest = self.context(a0)?.finalize();
                self.bytes_mut(a1, keccak::DIGEST_SIZE as u32)
                    .ok_or(Trap::Buffer)?
                    .copy_from_slice(&digest);
                results.set_bool(cpu, true);
            }
            nr::SEND => {
                if a1 > SEND_MAX_SIZE {
                    return Err(Trap::Syscall);
                }
                let bytes = self.bytes(a0, a1).ok_or(Trap::Buffer)?.to_vec();
                self.output.push(Output::Send(bytes));
                results.set_bool(cpu, true);
            }
            nr::RECV => {
                // All of what the guest asks for, or nothing.
                let size = a1 as usize;
                let received = match self.input.get(self.read..) {
                    Some(left) if size <= left.len() => {
                        let bytes = left[..size].to_vec();
                        self.bytes_mut(a0, a1)
                            .ok_or(Trap::Buffer)?
                            .copy_from_slice(&bytes);
                        self.read += size;
                        a1
                    }
                    _ => 0,
                };
                results.set_word(cpu, received);
            }
            nr::HOST_ADD => results.set_word(cpu, a0.wrapping_add(100)),
            nr::REVERSE => {
                if a1 == 0 || a1 > REVERSE_MAX_SIZE {
                    return Err(Trap::Syscall);
                }
                self.bytes_mut(a0, a1).ok_or(Trap::Buffer)?.reverse();
            }
            _ => return Err(Trap::Syscall),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Segment;

    const CODE: u32 = 0x1_0000;
    const DATA: u32 = 0x1_0100;

    /// The bytes of the data that are in the file.
    const DATA_BYTES: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// An image of the page of code `code` and of one page of data, of
    /// which 16 bytes are in the file.
    fn image_with(code: &[u8; 256]) -> Image<'_> {
        Image {
            entry: CODE,
            segments: vec![
                Segment {
                    addr: CODE,
                    flags: PF_R | PF_X,
                    data: code,
                    mem_size: 256,
                },
                Segment {
                    addr: DATA,
                    flags: PF_R | PF_W,
                    data: &DATA_BYTES,
                    mem_size: 256,
                },
            ],
        }
    }

    /// The image, with a page of code that is no program.
    fn image() -> Image<'static> {
        image_with(&[0x11; 256])
    }

    /// Makes the system call `number` with the arguments `args`, and
    /// returns the registers `a0` and `a1` after it.
    fn call(machine: &mut Machine, number: u32, args: [u32; 3]) -> Result<[u32; 2], Trap> {
        let mut cpu = Cpu::new();
        cpu.regs[reg::T0] = number;
        cpu.regs[reg::A0..=reg::A2].copy_from_slice(&args);
        machine.ecall(&mut cpu)?;
        Ok([cpu.regs[reg::A0], cpu.regs[reg::A1]])
    }

    #[test]
    fn memory_map() {
        let mut machine = Machine::new(&image()).unwrap();
        assert_eq!(machine.load(CODE, Width::Word), Ok(0x1111_1111));
        assert_eq!(machine.load(DATA + 1, Width::Half), Ok(0x0201));
        // The part of the data that is not in the file is zero.
        assert_eq!(machine.load(DATA + 252, Width::Word), Ok(0));
        assert_eq!(machine.load(DATA + 253, Width::Word), Err(Trap::Load));
        assert_eq!(machine.load(0, Width::Byte), Err(Trap::Load));
        assert_eq!(machine.load(CODE - 1, Width::Half), Err(Trap::Load));

        assert_eq!(machine.store(CODE, Width::Byte, 0), Err(Trap::Store));
        assert_eq!(machine.store(DATA, Width::Half, 0xaabb_ccdd), Ok(()));
        assert_eq!(machine.load(DATA, Width::Word), Ok(0x0302_ccdd));

        let top = STACK_ADDR + STACK_SIZE;
        assert_eq!(machine.store(top - 4, Width::Word, 7), Ok(()));
        assert_eq!(machine.load(top - 4, Width::Word), Ok(7));
        assert_eq!(machine.store(top - 3, Width::Word, 7), Err(Trap::Store));
        assert_eq!(machine.store(HEAP_ADDR, Width::Byte, 7), Ok(()));
        assert_eq!(
            machine.store(HEAP_ADDR + HEAP_SIZE, Width::Byte, 7),
            Err(Trap::Store)
        );
    }

    #[test]
    fn segments_that_are_refused() {
        let mut twice = image();
        twice.segments.push(twice.segments[1]);
        assert_eq!(
            Machine::new(&twice).unwrap_err(),
            LoadError::DuplicateSegment(PF_R | PF_W)
        );

        let mut flags = image();
        flags.segments[1].flags = PF_W;
        assert_eq!(
            Machine::new(&flags).unwrap_err(),
            LoadError::UnsupportedFlags(PF_W)
        );

        let mut empty = image();
        empty.segments[1].data = &[];
        empty.segments[1].mem_size = 0;
        assert_eq!(Machine::new(&empty).unwrap_err(), LoadError::EmptySegment);
    }

    #[test]
    fn fetch_from_the_code_only() {
        // c.nop, nop, and the first half of a nop at the end of the code.
        let mut code = [0x11; 256];
        code[..6].copy_from_slice(&[0x01, 0x00, 0x13, 0x00, 0x00, 0x00]);
        code[254..].copy_from_slice(&[0x13, 0x00]);
        let machine = Machine::new(&image_with(&code)).unwrap();
        assert_eq!(machine.fetch(CODE), Some(0x0001));
        assert_eq!(machine.fetch(CODE + 2), Some(0x0000_0013));
        assert_eq!(machine.fetch(CODE + 252), Some(0x1111));
        assert_eq!(machine.fetch(CODE + 254), None);
        assert_eq!(machine.fetch(DATA), None);
        assert_eq!(machine.fetch(STACK_ADDR), None);
    }

    #[test]
    fn send_and_debug() {
        let mut machine = Machine::new(&image()).unwrap();
        // From the constants of the code, and from the data.
        assert_eq!(call(&mut machine, nr::SEND, [CODE, 2, 0]), Ok([1, 2]));
        assert_eq!(call(&mut machine, nr::SEND, [DATA + 1, 3, 0]), Ok([1, 3]));
        assert_eq!(
            call(&mut machine, nr::SEND, [STACK_ADDR, 512, 0]).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            call(&mut machine, nr::SEND, [STACK_ADDR, 513, 0]),
            Err(Trap::Syscall)
        );
        assert_eq!(
            call(&mut machine, nr::SEND, [DATA + 255, 2, 0]),
            Err(Trap::Buffer)
        );
        // An empty buffer still has to be in guest memory.
        assert_eq!(call(&mut machine, nr::SEND, [1, 0, 0]), Err(Trap::Buffer));

        assert_eq!(
            call(&mut machine, nr::DEBUG, [DATA + 1, 3, 0]),
            Ok([DATA + 1, 3])
        );
        // A C string: it stops at the zero byte.
        assert_eq!(
            call(&mut machine, nr::DEBUG, [DATA + 14, 4, 0]).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            call(&mut machine, nr::DEBUG, [STACK_ADDR, 1024, 0]),
            Err(Trap::Syscall)
        );

        assert_eq!(machine.sent().len(), 2 + 3 + 512);
        assert_eq!(machine.sent()[..5], [0x11, 0x11, 1, 2, 3]);
        assert_eq!(machine.debug_text(), [1, 2, 3, 14, 15]);
        assert_eq!(machine.calls, [20, 20, 20, 20, 20, 20, 1, 1, 1]);
    }

    #[test]
    fn receive_is_all_or_nothing() {
        let mut machine = Machine::new(&image()).unwrap();
        machine.feed(&[9, 8, 7, 6, 5]);
        assert_eq!(call(&mut machine, nr::RECV, [DATA, 3, 0xffff]), Ok([3, 3]));
        assert_eq!(call(&mut machine, nr::RECV, [DATA + 3, 3, 0]), Ok([0, 3]));
        assert_eq!(call(&mut machine, nr::RECV, [DATA + 3, 2, 0]), Ok([2, 2]));
        assert_eq!(call(&mut machine, nr::RECV, [DATA, 1, 0]), Ok([0, 1]));
        assert_eq!(machine.load(DATA, Width::Word), Ok(0x0607_0809));
        assert_eq!(machine.load(DATA + 4, Width::Byte), Ok(5));

        machine.feed(&[1]);
        assert_eq!(
            call(&mut machine, nr::RECV, [CODE, 1, 0]),
            Err(Trap::Buffer)
        );
    }

    #[test]
    fn demonstration_calls() {
        let mut machine = Machine::new(&image()).unwrap();
        assert_eq!(call(&mut machine, nr::HOST_ADD, [42, 7, 0]), Ok([142, 7]));
        assert_eq!(
            call(&mut machine, nr::HOST_ADD, [u32::MAX, 7, 0]),
            Ok([99, 7])
        );

        assert_eq!(call(&mut machine, nr::REVERSE, [DATA, 4, 0]), Ok([DATA, 4]));
        assert_eq!(machine.load(DATA, Width::Word), Ok(0x0001_0203));
        assert_eq!(
            call(&mut machine, nr::REVERSE, [DATA, 0, 0]),
            Err(Trap::Syscall)
        );
        assert_eq!(
            call(&mut machine, nr::REVERSE, [STACK_ADDR, 4097, 0]),
            Err(Trap::Syscall)
        );
        assert_eq!(
            call(&mut machine, nr::REVERSE, [CODE, 4, 0]),
            Err(Trap::Buffer)
        );

        assert_eq!(call(&mut machine, 3, [0, 0, 0]), Err(Trap::Syscall));
        assert_eq!(call(&mut machine, nr::EXIT, [5, 0, 0]), Err(Trap::Exit));
        assert_eq!(machine.exit, Some(5));
    }

    /// What each kind of machine leaves in `a0` and `a1`: after a call
    /// that returns a boolean, after two that return a word, and after
    /// one that returns nothing.
    #[test]
    fn results_of_each_machine() {
        let context = STACK_ADDR + 0x100;
        let expected = [
            (Results::Whole, [1, 5], [3, 3], [142, 7], [DATA, 4]),
            (
                Results::Upstream32,
                [context | 1, 5],
                [3, 3],
                [142, 7],
                [DATA, 4],
            ),
            (
                Results::Upstream64,
                [context | 1, 5],
                [3, 0],
                [142, 0],
                [DATA, 4],
            ),
        ];
        for (results, boolean, size, word, nothing) in expected {
            let mut machine = Machine::new(&image()).unwrap();
            machine.results = results;
            machine.feed(&[1, 2, 3]);
            assert_eq!(
                call(&mut machine, nr::KECCAK256_INIT, [context, 5, 6]),
                Ok(boolean),
                "{results:?}"
            );
            assert_eq!(
                call(&mut machine, nr::RECV, [DATA, 3, 0]),
                Ok(size),
                "{results:?}"
            );
            assert_eq!(
                call(&mut machine, nr::HOST_ADD, [42, 7, 0]),
                Ok(word),
                "{results:?}"
            );
            assert_eq!(
                call(&mut machine, nr::REVERSE, [DATA, 4, 0]),
                Ok(nothing),
                "{results:?}"
            );
        }
    }

    #[test]
    fn keccak_calls() {
        let mut machine = Machine::new(&image()).unwrap();
        let context = STACK_ADDR + 0x100;
        let digest = STACK_ADDR + 0x400;

        // A context that the init call did not write.
        assert_eq!(
            call(&mut machine, nr::KECCAK256_UPDATE, [context, DATA, 4]),
            Err(Trap::Syscall)
        );
        assert_eq!(
            call(&mut machine, nr::KECCAK256_FINAL, [context, digest, 0]),
            Err(Trap::Syscall)
        );
        // A context in the code, and one that ends after the data.
        assert_eq!(
            call(&mut machine, nr::KECCAK256_INIT, [CODE, 0, 0]),
            Err(Trap::Buffer)
        );
        assert_eq!(
            call(&mut machine, nr::KECCAK256_INIT, [DATA, 0, 0]),
            Err(Trap::Buffer)
        );

        assert_eq!(
            call(&mut machine, nr::KECCAK256_INIT, [context, 5, 6]),
            Ok([1, 5])
        );
        assert_eq!(
            call(&mut machine, nr::KECCAK256_UPDATE, [context, DATA, 4]).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            call(&mut machine, nr::KECCAK256_UPDATE, [context, DATA + 4, 12]).map(|_| ()),
            Ok(())
        );
        // No byte, at an address that is not memory.
        assert_eq!(
            call(&mut machine, nr::KECCAK256_UPDATE, [context, 1, 0]).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            call(
                &mut machine,
                nr::KECCAK256_UPDATE,
                [context, DATA + 250, 12]
            ),
            Err(Trap::Buffer)
        );
        assert_eq!(
            call(&mut machine, nr::KECCAK256_FINAL, [context, CODE, 0]),
            Err(Trap::Buffer)
        );
        assert_eq!(
            call(&mut machine, nr::KECCAK256_FINAL, [context, digest, 0]).map(|_| ()),
            Ok(())
        );

        let message: Vec<u8> = (0..16).collect();
        let expected = purecrypto::hash::keccak256(&message);
        assert_eq!(machine.bytes(digest, 32), Some(&expected[..]));
    }
}
