// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/elf.rs: the data objects of the symbol table are kept too (`objects`), and the literal pools that the ARM mapping symbols mark (`pools`)
//! Minimal ELF32 little-endian loader: `PT_LOAD` segments and the
//! function symbols, nothing else.

use crate::abi::*;
use crate::cpu::{Arch, Flash, Machine, Policy};

/// A function symbol.
#[derive(Clone, Debug)]
pub struct Symbol {
    pub addr: u32,
    pub size: u32,
    pub name: String,
}

/// An allocated section (`SHF_ALLOC`) of the image.
#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub addr: u32,
    pub size: u32,
    /// `SHT_NOBITS`: takes room in memory, not in the image (`.bss`).
    pub nobits: bool,
}

/// A firmware image ready to run.
pub struct Image {
    /// Instruction set, from the ELF header.
    pub arch: Arch,
    /// Address of the first instruction executed after reset.
    pub entry: u32,
    /// Stack pointer at reset. ARMv6-M only: the core loads it from the
    /// vector table. The RV32 startup code sets it itself.
    pub reset_sp: u32,
    pub flash: Flash,
    /// Initial RAM content.
    pub ram: Vec<u8>,
    /// Function symbols sorted by address.
    pub symbols: Vec<Symbol>,
    /// Data object symbols: the statics of the image.
    pub objects: Vec<Symbol>,
    /// Data in the code, as `(start, end)` addresses sorted by address:
    /// the literal pools of a Thumb image, from its mapping symbols (`$d`
    /// to the next `$t`). Empty for RV32, which has none.
    pub pools: Vec<(u32, u32)>,
    /// Allocated, non-empty sections, in file order.
    pub sections: Vec<Section>,
}

fn u16_at(data: &[u8], off: usize) -> Result<u32, String> {
    let bytes = data.get(off..off + 2).ok_or("truncated ELF")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]) as u32)
}

fn u32_at(data: &[u8], off: usize) -> Result<u32, String> {
    let bytes = data.get(off..off + 4).ok_or("truncated ELF")?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn slice(data: &[u8], off: u32, len: u32) -> Result<&[u8], String> {
    data.get(off as usize..off as usize + len as usize)
        .ok_or_else(|| "ELF section or segment out of file bounds".to_string())
}

impl Image {
    /// Parse an RV32 or an ARMv6-M executable.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 52 || &data[..4] != b"\x7fELF" {
            return Err("not an ELF file".into());
        }
        if data[4] != 1 || data[5] != 1 {
            return Err("not a 32-bit little-endian ELF".into());
        }
        let arch = match u16_at(data, 18)? {
            243 => Arch::Riscv32,
            40 => Arch::Thumbv6m,
            _ => return Err("neither a RISC-V nor an ARM ELF".into()),
        };
        let mut entry = u32_at(data, 24)?;
        let phoff = u32_at(data, 28)? as usize;
        let shoff = u32_at(data, 32)? as usize;
        let phentsize = u16_at(data, 42)? as usize;
        let phnum = u16_at(data, 44)? as usize;
        let shentsize = u16_at(data, 46)? as usize;
        let shnum = u16_at(data, 48)? as usize;

        let mut flash = vec![0u8; FLASH_SIZE as usize];
        let mut ram = vec![0u8; RAM_SIZE as usize];
        for i in 0..phnum {
            let ph = phoff + i * phentsize;
            if u32_at(data, ph)? != 1 {
                continue; // not PT_LOAD
            }
            let offset = u32_at(data, ph + 4)?;
            let vaddr = u32_at(data, ph + 8)?;
            let filesz = u32_at(data, ph + 16)?;
            let memsz = u32_at(data, ph + 20)?;
            if memsz == 0 {
                continue;
            }
            let (region, base, size) = if vaddr.wrapping_sub(FLASH_BASE) < FLASH_SIZE {
                (&mut flash, FLASH_BASE, FLASH_SIZE)
            } else if vaddr.wrapping_sub(RAM_BASE) < RAM_SIZE {
                (&mut ram, RAM_BASE, RAM_SIZE)
            } else {
                return Err(format!("segment at {vaddr:#x} is outside flash and RAM"));
            };
            let start = vaddr - base;
            if memsz > size - start || filesz > memsz {
                return Err(format!("segment at {vaddr:#x} does not fit its region"));
            }
            region[start as usize..(start + filesz) as usize]
                .copy_from_slice(slice(data, offset, filesz)?);
        }

        // Allocated sections, for the size report.
        let shstrndx = u16_at(data, 50)? as usize;
        let names = if shstrndx < shnum {
            let sh = shoff + shstrndx * shentsize;
            slice(data, u32_at(data, sh + 16)?, u32_at(data, sh + 20)?)?
        } else {
            &[]
        };
        let mut sections = Vec::new();
        for i in 0..shnum {
            let sh = shoff + i * shentsize;
            let size = u32_at(data, sh + 20)?;
            if u32_at(data, sh + 8)? & 2 == 0 || size == 0 {
                continue; // not SHF_ALLOC
            }
            let name = names.get(u32_at(data, sh)? as usize..).unwrap_or(&[]);
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            sections.push(Section {
                name: String::from_utf8_lossy(&name[..end]).into_owned(),
                addr: u32_at(data, sh + 12)?,
                size,
                nobits: u32_at(data, sh + 4)? == 8,
            });
        }

        let mut symbols = Vec::new();
        let mut objects = Vec::new();
        // ARM mapping symbols: `(address, is data)`.
        let mut mapping = Vec::new();
        for i in 0..shnum {
            let sh = shoff + i * shentsize;
            if u32_at(data, sh + 4)? != 2 {
                continue; // not SHT_SYMTAB
            }
            let symtab = slice(data, u32_at(data, sh + 16)?, u32_at(data, sh + 20)?)?;
            let link = shoff + u32_at(data, sh + 24)? as usize * shentsize;
            let strtab = slice(data, u32_at(data, link + 16)?, u32_at(data, link + 20)?)?;
            for sym in symtab.as_chunks::<16>().0 {
                let is_func = sym[12] & 0xF == 2;
                let is_object = sym[12] & 0xF == 1;
                let size = u32_at(sym, 8)?;
                let name_off = u32_at(sym, 0)? as usize;
                let name = strtab.get(name_off..).unwrap_or(&[]);
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                // `$d` and `$t`, alone or followed by `.` and a suffix
                if arch == Arch::Thumbv6m
                    && let [b'$', kind @ (b'd' | b't'), rest @ ..] = &name[..end]
                    && matches!(rest, [] | [b'.', ..])
                {
                    mapping.push((u32_at(sym, 4)?, *kind == b'd'));
                }
                if !(is_func || is_object) || size == 0 {
                    continue;
                }
                // bit 0 of the address of a Thumb function is the Thumb
                // bit, not part of the address
                let thumb_bit = (arch == Arch::Thumbv6m && is_func) as u32;
                let list = if is_func { &mut symbols } else { &mut objects };
                list.push(Symbol {
                    addr: u32_at(sym, 4)? & !thumb_bit,
                    size,
                    name: demangle(&String::from_utf8_lossy(&name[..end])),
                });
            }
        }
        symbols.sort_by_key(|s| s.addr);

        // A pool goes from a `$d` to the next `$t`; the last one, to the
        // end of the flash.
        mapping.sort_unstable();
        let mut pools: Vec<(u32, u32)> = Vec::new();
        let mut open = None;
        for (addr, is_data) in mapping {
            match (open, is_data) {
                (None, true) => open = Some(addr),
                (Some(start), false) => {
                    pools.push((start, addr));
                    open = None;
                }
                _ => {}
            }
        }
        if let Some(start) = open {
            pools.push((start, FLASH_BASE + FLASH_SIZE));
        }

        // ARMv6-M reset: the core loads SP and PC from the first two
        // words of the vector table, at the start of the flash.
        let mut reset_sp = 0;
        if arch == Arch::Thumbv6m {
            reset_sp = u32_at(&flash, 0)?;
            let reset_pc = u32_at(&flash, 4)?;
            if reset_pc != entry || reset_pc & 1 == 0 {
                return Err(format!(
                    "the reset vector ({reset_pc:#x}) is not the ELF entry point \
                     ({entry:#x}) with the Thumb bit set"
                ));
            }
            entry = reset_pc & !1;
        }

        Ok(Self {
            arch,
            entry,
            reset_sp,
            flash: Flash { bytes: flash },
            ram,
            symbols,
            objects,
            pools,
            sections,
        })
    }

    /// A machine at the reset vector with `input` on the input registers
    /// and `policy` deciding what an attack success is.
    pub fn boot(&self, input: [u8; INPUT_LEN], policy: Policy) -> Machine {
        let mut machine = match self.arch {
            Arch::Riscv32 => Machine::new(self.entry, &self.ram, input),
            Arch::Thumbv6m => Machine::new_thumb(self.reset_sp, self.entry, &self.ram, input),
        };
        machine.policy = policy;
        machine
    }

    /// `function+offset` for a code address.
    pub fn locate(&self, addr: u32) -> String {
        let index = self.symbols.partition_point(|s| s.addr <= addr);
        match index.checked_sub(1).map(|i| &self.symbols[i]) {
            Some(sym) if addr - sym.addr < sym.size => {
                format!("{}+{:#x}", sym.name, addr - sym.addr)
            }
            _ => "?".to_string(),
        }
    }
}

/// Demangle a Rust v0 symbol into a readable path. Covers what the
/// firmware contains (paths, impls, generic arguments, back references);
/// anything else is returned unchanged.
pub fn demangle(name: &str) -> String {
    let Some(body) = name.strip_prefix("_R") else {
        return name.to_string();
    };
    let mut parser = V0 {
        s: body.as_bytes(),
        pos: 0,
        out: String::new(),
        depth: 0,
    };
    match parser.path() {
        Some(()) => parser.out,
        None => name.to_string(),
    }
}

struct V0<'a> {
    s: &'a [u8],
    pos: usize,
    out: String,
    depth: u32,
}

impl V0<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// `<base-62-number>`: digits terminated by `_`.
    fn base62(&mut self) -> Option<u64> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut value = 0u64;
        loop {
            let digit = match self.next()? {
                b'_' => return value.checked_add(1),
                c @ b'0'..=b'9' => c - b'0',
                c @ b'a'..=b'z' => c - b'a' + 10,
                c @ b'A'..=b'Z' => c - b'A' + 36,
                _ => return None,
            };
            value = value.checked_mul(62)?.checked_add(digit as u64)?;
        }
    }

    fn disambiguator(&mut self) -> Option<()> {
        if self.eat(b's') {
            self.base62()?;
        }
        Some(())
    }

    fn ident(&mut self) -> Option<()> {
        self.eat(b'u'); // punycode marker: printed raw
        let mut len = 0usize;
        while let Some(c @ b'0'..=b'9') = self.peek() {
            len = len.checked_mul(10)?.checked_add((c - b'0') as usize)?;
            self.pos += 1;
        }
        self.eat(b'_');
        let bytes = self.s.get(self.pos..self.pos.checked_add(len)?)?;
        self.out.push_str(core::str::from_utf8(bytes).ok()?);
        self.pos += len;
        Some(())
    }

    /// Parse at the position a back reference points to.
    fn backref(&mut self, parse: fn(&mut Self) -> Option<()>) -> Option<()> {
        let target = self.base62()? as usize;
        if target >= self.pos || self.depth > 32 {
            return None;
        }
        let saved = self.pos;
        self.pos = target;
        self.depth += 1;
        let result = parse(self);
        self.depth -= 1;
        self.pos = saved;
        result
    }

    fn path(&mut self) -> Option<()> {
        match self.next()? {
            b'C' => {
                self.disambiguator()?;
                self.ident()
            }
            b'N' => {
                let namespace = self.next()?;
                self.path()?;
                self.disambiguator()?;
                self.out.push_str("::");
                if self.peek() == Some(b'0') {
                    self.pos += 1;
                    self.out.push_str(if namespace == b'C' {
                        "{closure}"
                    } else {
                        "{anon}"
                    });
                    Some(())
                } else {
                    self.ident()
                }
            }
            b'M' => {
                self.disambiguator()?;
                // the impl's own path is not printed, only its type
                let len = self.out.len();
                self.path()?;
                self.out.truncate(len);
                self.ty()
            }
            b'X' => {
                self.disambiguator()?;
                let len = self.out.len();
                self.path()?;
                self.out.truncate(len);
                self.out.push('<');
                self.ty()?;
                self.out.push_str(" as ");
                self.path()?;
                self.out.push('>');
                Some(())
            }
            b'Y' => {
                self.out.push('<');
                self.ty()?;
                self.out.push_str(" as ");
                self.path()?;
                self.out.push('>');
                Some(())
            }
            b'I' => {
                self.path()?;
                self.out.push('<');
                let mut first = true;
                while !self.eat(b'E') {
                    if !first {
                        self.out.push_str(", ");
                    }
                    first = false;
                    self.generic_arg()?;
                }
                self.out.push('>');
                Some(())
            }
            b'B' => self.backref(Self::path),
            _ => None,
        }
    }

    fn generic_arg(&mut self) -> Option<()> {
        match self.peek()? {
            b'L' => {
                self.pos += 1;
                self.base62()?;
                self.out.push_str("'_");
                Some(())
            }
            b'K' => {
                self.pos += 1;
                self.konst()
            }
            _ => self.ty(),
        }
    }

    fn konst(&mut self) -> Option<()> {
        if self.eat(b'B') {
            return self.backref(Self::konst);
        }
        if self.eat(b'p') {
            self.out.push('_');
            return Some(());
        }
        // integer constants only: <type> ["n"] <hex digits> "_"
        self.next()?;
        if self.eat(b'n') {
            self.out.push('-');
        }
        let start = self.pos;
        while self.next()? != b'_' {}
        let hex = core::str::from_utf8(&self.s[start..self.pos - 1]).ok()?;
        let value = u64::from_str_radix(if hex.is_empty() { "0" } else { hex }, 16).ok()?;
        self.out.push_str(&value.to_string());
        Some(())
    }

    fn ty(&mut self) -> Option<()> {
        let basic = match self.peek()? {
            b'a' => "i8",
            b'b' => "bool",
            b'c' => "char",
            b'd' => "f64",
            b'e' => "str",
            b'f' => "f32",
            b'h' => "u8",
            b'i' => "isize",
            b'j' => "usize",
            b'l' => "i32",
            b'm' => "u32",
            b'n' => "i128",
            b'o' => "u128",
            b's' => "i16",
            b't' => "u16",
            b'u' => "()",
            b'v' => "...",
            b'x' => "i64",
            b'y' => "u64",
            b'z' => "!",
            b'p' => "_",
            _ => "",
        };
        if !basic.is_empty() {
            self.pos += 1;
            self.out.push_str(basic);
            return Some(());
        }
        match self.peek()? {
            b'A' => {
                self.pos += 1;
                self.out.push('[');
                self.ty()?;
                self.out.push_str("; ");
                self.konst()?;
                self.out.push(']');
                Some(())
            }
            b'S' => {
                self.pos += 1;
                self.out.push('[');
                self.ty()?;
                self.out.push(']');
                Some(())
            }
            b'T' => {
                self.pos += 1;
                self.out.push('(');
                while !self.eat(b'E') {
                    self.ty()?;
                    self.out.push(',');
                }
                self.out.push(')');
                Some(())
            }
            c @ (b'R' | b'Q') => {
                self.pos += 1;
                if self.eat(b'L') {
                    self.base62()?;
                }
                self.out.push_str(if c == b'R' { "&" } else { "&mut " });
                self.ty()
            }
            c @ (b'P' | b'O') => {
                self.pos += 1;
                self.out
                    .push_str(if c == b'P' { "*const " } else { "*mut " });
                self.ty()
            }
            b'B' => {
                self.pos += 1;
                self.backref(Self::ty)
            }
            b'F' | b'D' => None, // fn pointers, trait objects: give up
            _ => self.path(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::demangle;

    #[test]
    fn v0_symbols() {
        assert_eq!(
            demangle("_RNvCsac5PmR051Rn_13pin_protected6verify"),
            "pin_protected::verify"
        );
        assert_eq!(
            demangle(
                "_RNvMNtCsfbeSeKrTEUT_12glitchshield9callstackNtB2_9CallStack3popCsac5PmR051Rn_13pin_protected"
            ),
            "glitchshield::callstack::CallStack::pop"
        );
        assert_eq!(demangle("main"), "main");
        assert_eq!(demangle("_Rgarbage"), "_Rgarbage");
    }
}
