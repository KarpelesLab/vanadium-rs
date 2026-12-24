// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/cost.rs: the library is `vanadium_rs` and `glitchshield`; the name in the baseline file
//! What the hardening costs: code size, RAM, stack and execution time of
//! every image, measured on the fault-free runs, and the regression gate
//! on those numbers. See the "Cost" section of `../../README.md`.

use std::collections::BTreeMap;
use std::path::Path;

use crate::Config;
use crate::abi::*;
use crate::campaign::reference;
use crate::cpu::{self, Arch, Op, Policy, Site, Stop};
use crate::elf::Image;
use crate::scenario::{Input, Role, SCENARIOS, Scenario};
use crate::thumb::{self, TOp};

// --- the profiler ---------------------------------------------------------

/// Dynamic cost of one function in one run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FnCost {
    /// Times it was entered (called, tail-called or fallen into).
    pub calls: u64,
    /// Instructions executed at an address of the function.
    pub exclusive: u64,
    /// Instructions executed between its entry and its return, callees
    /// included. A recursive activation is counted once.
    pub inclusive: u64,
    /// Largest stack excursion of one call: the stack pointer at entry
    /// minus the lowest stack pointer reached before it returns, callees
    /// included.
    pub stack: u32,
}

impl FnCost {
    fn max(&mut self, other: &FnCost) {
        self.calls = self.calls.max(other.calls);
        self.exclusive = self.exclusive.max(other.exclusive);
        self.inclusive = self.inclusive.max(other.inclusive);
        self.stack = self.stack.max(other.stack);
    }
}

/// What one fault-free run cost.
#[derive(Clone, Debug)]
pub struct Profile {
    pub stop: Stop,
    /// Instructions executed.
    pub steps: u64,
    /// Thumb: cycles on a Cortex-M0 ([`thumb::cycles_m0`]). RV32: 0.
    pub cycles: u64,
    /// Thumb: `muls` executed (1 cycle each in `cycles`).
    pub muls: u64,
    /// Stack high-water mark: the first stack pointer of the run minus
    /// the lowest one reached, in bytes.
    pub stack: u32,
    /// The same, measured the other way: the stack area is painted
    /// before the run and this is the distance from the first stack
    /// pointer down to the lowest byte the run changed. Never more than
    /// `stack` (room that is reserved is not always written).
    pub painted: u32,
    /// The run selected the process stack pointer (Thumb): `stack` then
    /// follows two stacks and means nothing.
    pub psp_used: bool,
    /// One entry per symbol of the image, in the same order, and a last
    /// one for the code that belongs to no symbol.
    pub functions: Vec<FnCost>,
}

/// One activation on the shadow call stack.
struct Frame {
    sym: usize,
    /// Where it returns to (`u32::MAX`: never).
    ret: u32,
    /// Stack pointer when it was entered.
    entry_sp: u32,
    /// Instructions executed before it was entered.
    entry_steps: u64,
    /// Lowest stack pointer seen since.
    min_sp: u32,
    /// Entered by a jump from the frame below, whose return it shares.
    tail: bool,
}

/// The byte the stack area is painted with at RAM offset `offset`.
fn paint(offset: usize) -> u8 {
    ((offset as u32).wrapping_mul(0x9E37_79B1) >> 24) as u8
}

/// Runs an image without faults and attributes what it does to the
/// functions of its symbol table.
pub struct Profiler<'a> {
    image: &'a Image,
    /// Symbol index per halfword of the flash (`u32::MAX`: none).
    index: Vec<u32>,
    /// RAM offset of the first byte after `.data` and `.bss`.
    static_end: usize,
}

impl<'a> Profiler<'a> {
    pub fn new(image: &'a Image) -> Self {
        let mut index = vec![u32::MAX; (FLASH_SIZE / 2) as usize];
        for (number, symbol) in image.symbols.iter().enumerate() {
            let start = symbol.addr.wrapping_sub(FLASH_BASE) / 2;
            let end = start.saturating_add(symbol.size.div_ceil(2));
            for slot in index
                .iter_mut()
                .take(end as usize)
                .skip(start as usize)
                .filter(|slot| **slot == u32::MAX)
            {
                // of two symbols at one address, the first one wins
                *slot = number as u32;
            }
        }
        let static_end = image
            .sections
            .iter()
            .filter(|s| s.addr.wrapping_sub(RAM_BASE) < RAM_SIZE)
            .map(|s| (s.addr - RAM_BASE + s.size) as usize)
            .max()
            .unwrap_or(0)
            .min(RAM_SIZE as usize);
        Self {
            image,
            index,
            static_end,
        }
    }

    /// Index of the symbol that contains `addr`; the number of symbols
    /// when there is none.
    fn symbol_at(&self, addr: u32) -> usize {
        let none = self.image.symbols.len();
        match self.index.get((addr.wrapping_sub(FLASH_BASE) / 2) as usize) {
            Some(&number) if number != u32::MAX => number as usize,
            _ => none,
        }
    }

    /// Run `input` to the end (or to `step_limit` instructions).
    ///
    /// The call stack is followed on the instructions themselves: a call
    /// (`jal`/`jalr` that links, `bl`, `blx`) enters the function at its
    /// target; a jump to the return address of the innermost call, with
    /// the stack pointer back to its value at entry, leaves it; any other
    /// arrival at the first instruction of another function is a tail
    /// call (the caller stays "active" until the callee returns for it).
    pub fn run(&self, input: Input, policy: Policy, step_limit: u64) -> Profile {
        let image = self.image;
        let arch = image.arch;
        let sp_index = match arch {
            Arch::Riscv32 => 2,
            Arch::Thumbv6m => thumb::SP,
        };
        let in_ram = |sp: u32| sp.wrapping_sub(RAM_BASE) <= RAM_SIZE;
        let symbols = image.symbols.len();

        let mut machine = image.boot(input, policy);
        for offset in self.static_end..machine.ram.len() {
            machine.ram[offset] = paint(offset);
        }

        let mut functions = vec![FnCost::default(); symbols + 1];
        let mut depth = vec![0u32; symbols + 1];
        let mut frames: Vec<Frame> = Vec::new();
        let mut cycles = 0u64;
        let mut muls = 0u64;
        let mut psp_used = false;
        // The first stack pointer of the run. Thumb: loaded by the core
        // at reset. RV32: set by the first instructions of `_start`.
        let mut initial_sp = Some(machine.x[sp_index]).filter(|sp| in_ram(*sp));
        let mut lowest_sp = initial_sp.unwrap_or(0);

        let root = self.symbol_at(machine.pc);
        functions[root].calls += 1;
        depth[root] += 1;
        frames.push(Frame {
            sym: root,
            ret: u32::MAX,
            entry_sp: lowest_sp,
            entry_steps: 0,
            min_sp: lowest_sp,
            tail: false,
        });

        // Leave the innermost activation.
        fn close(
            frames: &mut Vec<Frame>,
            functions: &mut [FnCost],
            depth: &mut [u32],
            steps: u64,
        ) -> bool {
            let Some(frame) = frames.pop() else {
                return false;
            };
            let cost = &mut functions[frame.sym];
            depth[frame.sym] -= 1;
            if depth[frame.sym] == 0 {
                cost.inclusive += steps - frame.entry_steps;
            }
            cost.stack = cost.stack.max(frame.entry_sp.saturating_sub(frame.min_sp));
            if let Some(parent) = frames.last_mut() {
                parent.min_sp = parent.min_sp.min(frame.min_sp);
            }
            frame.tail
        }

        let mut unused = Site::default();
        let stop = loop {
            if machine.steps >= step_limit {
                break Stop::Crash(cpu::Crash::Fetch);
            }
            let pc = machine.pc;
            let raw = machine.fetch(&image.flash).unwrap_or(0);
            let len = arch.insn_len(raw) as u32;
            let call = match arch {
                Arch::Riscv32 => {
                    let insn = cpu::decode(raw);
                    // `ra` and `t0` are the link registers of the ABI
                    matches!(insn.op, Op::Jal | Op::Jalr) && (insn.rd == 1 || insn.rd == 5)
                }
                Arch::Thumbv6m => {
                    let insn = thumb::decode(raw);
                    let taken = insn.op == TOp::BCond && machine.condition(insn.rd);
                    cycles += thumb::cycles_m0(&insn, taken) as u64;
                    muls += (insn.op == TOp::Mul) as u64;
                    matches!(insn.op, TOp::Bl | TOp::Blx)
                }
            };
            functions[self.symbol_at(pc)].exclusive += 1;

            let result = machine.step(&image.flash, None, &mut unused);

            let sp = machine.x[sp_index];
            if in_ram(sp) {
                if initial_sp.is_none() {
                    initial_sp = Some(sp);
                    lowest_sp = sp;
                    for frame in &mut frames {
                        frame.entry_sp = sp;
                        frame.min_sp = sp;
                    }
                }
                lowest_sp = lowest_sp.min(sp);
                if let Some(frame) = frames.last_mut() {
                    frame.min_sp = frame.min_sp.min(sp);
                }
            }
            psp_used |= arch == Arch::Thumbv6m && machine.x[thumb::CONTROL] != 0;
            if let Err(stop) = result {
                break stop;
            }

            let next = machine.pc;
            let target = self.symbol_at(next);
            let top = frames.last().expect("the root frame is never closed");
            let enters = target != symbols && image.symbols[target].addr == next;
            if call {
                functions[target].calls += 1;
                depth[target] += 1;
                frames.push(Frame {
                    sym: target,
                    ret: pc.wrapping_add(len),
                    entry_sp: sp,
                    entry_steps: machine.steps,
                    min_sp: sp,
                    tail: false,
                });
            } else if next == top.ret && sp == top.entry_sp {
                // a return: also out of the functions that were entered
                // by a jump and return on behalf of the one that jumped
                while close(&mut frames, &mut functions, &mut depth, machine.steps) {}
            } else if enters && target != top.sym {
                let (ret, entry_sp) = (top.ret, top.entry_sp);
                functions[target].calls += 1;
                depth[target] += 1;
                frames.push(Frame {
                    sym: target,
                    ret,
                    entry_sp,
                    // the jump itself belongs to the function that jumps
                    entry_steps: machine.steps,
                    min_sp: sp.min(entry_sp),
                    tail: true,
                });
            }
        };
        while !frames.is_empty() {
            close(&mut frames, &mut functions, &mut depth, machine.steps);
        }

        let first = initial_sp.unwrap_or(0);
        let top_offset = (first.wrapping_sub(RAM_BASE) as usize).min(machine.ram.len());
        let painted = (self.static_end..top_offset)
            .find(|&offset| machine.ram[offset] != paint(offset))
            .map_or(0, |offset| (top_offset - offset) as u32);
        Profile {
            stop,
            steps: machine.steps,
            cycles,
            muls,
            stack: first.saturating_sub(lowest_sp),
            painted,
            psp_used,
            functions,
        }
    }
}

// --- one image ------------------------------------------------------------

/// Cost of one image on one input.
#[derive(Clone, Debug)]
pub struct InputCost {
    pub input: Input,
    /// An honest input (the protected action happens) rather than one of
    /// the attacker's.
    pub honest: bool,
    pub insns: u64,
    pub cycles: u64,
    pub muls: u64,
    pub stack: u32,
    pub painted: u32,
}

/// A function of the symbol table: its size and, over every input, the
/// largest of each dynamic figure.
#[derive(Clone, Debug)]
pub struct FnRow {
    pub name: String,
    pub size: u32,
    /// A second name of the code of the row before it (the compiler
    /// merges functions that compile to the same bytes): the same bytes
    /// again, and nothing is ever attributed to it.
    pub alias: bool,
    pub cost: FnCost,
}

impl FnRow {
    /// A function of the library itself (not library code inlined into
    /// the firmware, which is part of the firmware function).
    pub fn is_library(&self) -> bool {
        self.name.contains("glitchshield::") || self.name.contains("vanadium_rs::")
    }
}

/// Cost of one image in one build configuration.
#[derive(Clone, Debug)]
pub struct ImageCost {
    pub name: &'static str,
    pub role: Role,
    /// Index of its scenario in [`SCENARIOS`].
    pub scenario: usize,
    /// Bytes of `.text`.
    pub text: u32,
    /// Bytes of the other read-only sections in flash (`.rodata`), the
    /// vector table excepted.
    pub rodata: u32,
    /// Bytes of the vector table (Thumb).
    pub vectors: u32,
    /// Bytes of `.data`.
    pub data: u32,
    /// Bytes of `.bss`.
    pub bss: u32,
    /// One entry per input: the honest ones, then the attacker's.
    pub inputs: Vec<InputCost>,
    /// Every function symbol, by address.
    pub functions: Vec<FnRow>,
}

impl ImageCost {
    pub fn insns(&self) -> u64 {
        self.inputs.iter().map(|i| i.insns).max().unwrap_or(0)
    }

    pub fn cycles(&self) -> u64 {
        self.inputs.iter().map(|i| i.cycles).max().unwrap_or(0)
    }

    /// Cycles of the worst input on a Cortex-M0 built with the small
    /// multiplier, where `muls` takes 32 cycles instead of 1.
    pub fn cycles_small_multiplier(&self) -> u64 {
        let cycles = self.inputs.iter().map(|i| i.cycles + 31 * i.muls);
        cycles.max().unwrap_or(0)
    }

    pub fn stack(&self) -> u32 {
        self.inputs.iter().map(|i| i.stack).max().unwrap_or(0)
    }
}

/// Section sizes of `image`: `.text`, other flash sections, the vector
/// table, `.data`-like and `.bss`-like RAM sections.
pub fn section_sizes(image: &Image) -> [u32; 5] {
    let mut sizes = [0; 5];
    for section in &image.sections {
        let slot = if section.addr.wrapping_sub(RAM_BASE) < RAM_SIZE {
            if section.nobits { 4 } else { 3 }
        } else if section.name == ".text" {
            0
        } else if section.name == ".vector_table" {
            2
        } else {
            1
        };
        sizes[slot] += section.size;
    }
    sizes
}

/// Measure one image on every input of its scenario.
pub fn measure(
    name: &'static str,
    role: Role,
    scenario: usize,
    image: &Image,
) -> Result<ImageCost, String> {
    let profiler = Profiler::new(image);
    let Scenario {
        legit,
        cases,
        policy,
        ..
    } = &SCENARIOS[scenario];
    let runs = legit
        .iter()
        .map(|input| (*input, true, Policy::default()))
        .chain(cases.iter().map(|c| (c.input, false, policy(&c.input))));

    let mut inputs = Vec::new();
    let mut functions: Vec<FnRow> = image
        .symbols
        .iter()
        .enumerate()
        .map(|(index, symbol)| FnRow {
            name: symbol.name.clone(),
            size: symbol.size,
            alias: index > 0 && image.symbols[index - 1].addr == symbol.addr,
            cost: FnCost::default(),
        })
        .collect();
    functions.push(FnRow {
        name: "(no symbol)".to_string(),
        size: 0,
        alias: false,
        cost: FnCost::default(),
    });
    for (input, honest, policy) in runs {
        let fail = |what: String| Err(format!("{name}, input {input:02x?}, cost run: {what}"));
        let profile = profiler.run(input, policy, 1_000_000);
        if profile.stop != Stop::Exit {
            return fail(format!("the run ends with {:?}", profile.stop));
        }
        // The profiled run paints the stack area; the run that is
        // attacked does not. They must be the same run.
        let (_, plain, _) = reference(image, input, policy, 1_000_000);
        if plain.steps != profile.steps {
            return fail(format!(
                "{} instructions, {} when the unused stack is not zero: the image reads \
                 memory it never wrote",
                profile.steps, plain.steps
            ));
        }
        if profile.psp_used {
            return fail("the image switches to the process stack pointer".into());
        }
        if profile.painted > profile.stack {
            return fail(format!(
                "a store {} bytes below the first stack pointer, and the stack pointer only \
                 went down by {}",
                profile.painted, profile.stack
            ));
        }
        for (row, cost) in functions.iter_mut().zip(&profile.functions) {
            row.cost.max(cost);
        }
        inputs.push(InputCost {
            input,
            honest,
            insns: profile.steps,
            cycles: profile.cycles,
            muls: profile.muls,
            stack: profile.stack,
            painted: profile.painted,
        });
    }
    if functions.last().is_some_and(|f| f.cost.exclusive == 0) {
        functions.pop();
    }
    let [text, rodata, vectors, data, bss] = section_sizes(image);
    Ok(ImageCost {
        name,
        role,
        scenario,
        text,
        rodata,
        vectors,
        data,
        bss,
        inputs,
        functions,
    })
}

/// The images of one build configuration.
pub struct ConfigCost {
    pub config: Config,
    pub images: Vec<ImageCost>,
}

// --- metrics --------------------------------------------------------------

/// What is reported, tracked in the baseline and gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Metric {
    /// `.text` + `.rodata`, bytes.
    Text,
    /// `.data` + `.bss`, bytes.
    Ram,
    /// Stack high-water mark of the worst input, bytes.
    Stack,
    /// Executed instructions of the worst input.
    Insns,
    /// Cortex-M0 cycles of the worst input (Thumb only).
    Cycles,
}

impl Metric {
    pub const ALL: [Metric; 5] = [
        Metric::Text,
        Metric::Ram,
        Metric::Stack,
        Metric::Insns,
        Metric::Cycles,
    ];

    /// Name in the baseline file and in the JSON report.
    pub fn key(self) -> &'static str {
        match self {
            Metric::Text => "text",
            Metric::Ram => "ram",
            Metric::Stack => "stack",
            Metric::Insns => "insns",
            Metric::Cycles => "cycles",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Metric::Text => "text+rodata (bytes)",
            Metric::Ram => "static RAM (bytes)",
            Metric::Stack => "stack (bytes)",
            Metric::Insns => "instructions",
            Metric::Cycles => "M0 cycles",
        }
    }

    /// Whether the metric exists for `arch`: there is no canonical RV32
    /// core to count cycles for.
    pub fn applies(self, arch: Arch) -> bool {
        self != Metric::Cycles || arch == Arch::Thumbv6m
    }

    pub fn of(arch: Arch) -> impl Iterator<Item = Metric> {
        Metric::ALL.into_iter().filter(move |m| m.applies(arch))
    }

    pub fn value(self, image: &ImageCost) -> u64 {
        match self {
            Metric::Text => (image.text + image.rodata) as u64,
            Metric::Ram => (image.data + image.bss) as u64,
            Metric::Stack => image.stack() as u64,
            Metric::Insns => image.insns(),
            Metric::Cycles => image.cycles(),
        }
    }

    /// Largest value the gate accepts over a baseline of `base`: 2 %
    /// more, and for the sizes at least 16 bytes more (one more saved
    /// register pair, one more literal: a small image must not fail on
    /// what is noise on a large one).
    pub fn allowed(self, base: u64) -> u64 {
        let percent = base / 50;
        match self {
            Metric::Text | Metric::Ram | Metric::Stack => base + percent.max(16),
            Metric::Insns | Metric::Cycles => base + percent,
        }
    }
}

/// The unprotected image of the scenario of `image`, in `images`.
fn unprotected<'a>(images: &'a [ImageCost], image: &ImageCost) -> Option<&'a ImageCost> {
    images
        .iter()
        .find(|i| i.scenario == image.scenario && i.role == Role::Unprotected)
}

fn ratio(value: u64, base: u64) -> String {
    if base == 0 {
        "-".to_string()
    } else {
        format!("x{:.2}", value as f64 / base as f64)
    }
}

// --- the report -----------------------------------------------------------

/// One markdown table. The first column is left-aligned.
fn print_markdown(header: &[String], rows: &[Vec<String>]) {
    let width = |column: usize| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .chain([header[column].chars().count()])
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..header.len()).map(width).collect();
    let line = |cells: &[String]| {
        let mut text = String::from("|");
        for (index, cell) in cells.iter().enumerate() {
            if index == 0 {
                text.push_str(&format!(" {cell:<w$} |", w = widths[0]));
            } else {
                text.push_str(&format!(" {cell:>w$} |", w = widths[index]));
            }
        }
        text
    };
    println!("{}", line(header));
    let mut rule = String::from("|");
    for (index, width) in widths.iter().enumerate() {
        rule.push_str(&"-".repeat(width + 1));
        rule.push_str(if index == 0 { "-|" } else { ":|" });
    }
    println!("{rule}");
    for row in rows {
        println!("{}", line(row));
    }
}

fn strings(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|cell| cell.to_string()).collect()
}

/// Inputs of an image as "a / b / c", honest ones first.
fn per_input<T: ToString>(image: &ImageCost, value: impl Fn(&InputCost) -> T) -> String {
    let values: Vec<String> = image.inputs.iter().map(|i| value(i).to_string()).collect();
    values.join(" / ")
}

/// The tables of one build configuration: every scenario, protected
/// against unprotected, then the library functions by size and by
/// executed instructions.
pub fn print_config(arch: Arch, config: &Config, images: &[ImageCost], top: usize) {
    println!("\n=== cost: {} ({}) ===", config.label(), arch.target());
    for (number, scenario) in SCENARIOS.iter().enumerate() {
        let rows: Vec<&ImageCost> = images.iter().filter(|i| i.scenario == number).collect();
        if rows.is_empty() {
            continue;
        }
        println!("\n--- {} ---", scenario.title);
        let mut header = vec!["image".to_string()];
        header.extend(Metric::of(arch).map(|m| m.title().to_string()));
        let mut table = Vec::new();
        for image in &rows {
            let base = unprotected(images, image).filter(|_| image.role != Role::Unprotected);
            let mut row = vec![image.name.to_string()];
            for metric in Metric::of(arch) {
                let value = metric.value(image);
                row.push(match base.map(|b| metric.value(b)) {
                    Some(base) => format!(
                        "{value} ({}, {:+})",
                        ratio(value, base),
                        value as i64 - base as i64
                    ),
                    None => value.to_string(),
                });
            }
            table.push(row);
        }
        print_markdown(&header, &table);
        let honest = scenario.legit.len();
        let mut noted = false;
        for image in &rows {
            let mut differ = Vec::new();
            let all_same = |value: &dyn Fn(&InputCost) -> u64| {
                image
                    .inputs
                    .windows(2)
                    .all(|w| value(&w[0]) == value(&w[1]))
            };
            if !all_same(&|i| i.insns) {
                differ.push(format!("instructions {}", per_input(image, |i| i.insns)));
            }
            if arch == Arch::Thumbv6m && !all_same(&|i| i.cycles) {
                differ.push(format!("cycles {}", per_input(image, |i| i.cycles)));
            }
            if !all_same(&|i| i.stack as u64) {
                differ.push(format!("stack {}", per_input(image, |i| i.stack)));
            }
            if !differ.is_empty() {
                if !noted {
                    println!(
                        "per input ({honest} honest, then {} attacker), the tables give the \
                         worst:",
                        scenario.cases.len()
                    );
                    noted = true;
                }
                println!("  {}: {}", image.name, differ.join("; "));
            }
        }
    }
    print_functions(images, top);
}

/// The library functions of one configuration, over all its images.
fn print_functions(images: &[ImageCost], top: usize) {
    if top == 0 {
        return;
    }
    // by name: the largest copy, how many images have one
    let mut sizes: BTreeMap<&str, (u32, usize)> = BTreeMap::new();
    // by name: the costliest image, by inclusive instructions
    let mut dynamic: BTreeMap<&str, (FnCost, &str)> = BTreeMap::new();
    for image in images {
        for function in image
            .functions
            .iter()
            .filter(|f| f.is_library() && !f.alias)
        {
            let entry = sizes.entry(&function.name).or_default();
            entry.0 = entry.0.max(function.size);
            entry.1 += 1;
            let entry = dynamic
                .entry(&function.name)
                .or_insert((FnCost::default(), image.name));
            if function.cost.inclusive > entry.0.inclusive {
                *entry = (function.cost, image.name);
            }
        }
    }
    if sizes.is_empty() {
        println!(
            "\nno library function is left as a symbol in this configuration (all \
             inlined into the firmware functions)"
        );
        return;
    }

    let mut by_size: Vec<_> = sizes.into_iter().collect();
    by_size.sort_by_key(|(name, (size, _))| (std::cmp::Reverse(*size), *name));
    println!(
        "\nlibrary functions by size ({} of {}; bytes of the largest copy, images that \
         have one; functions merged by the compiler are under one of their names):",
        top.min(by_size.len()),
        by_size.len()
    );
    let rows: Vec<Vec<String>> = by_size
        .iter()
        .take(top)
        .map(|(name, (size, count))| vec![name.to_string(), size.to_string(), count.to_string()])
        .collect();
    print_markdown(&strings(&["function", "bytes", "images"]), &rows);

    let mut by_insns: Vec<_> = dynamic
        .into_iter()
        .filter(|(_, (cost, _))| cost.calls > 0)
        .collect();
    by_insns.sort_by_key(|(name, (cost, _))| (std::cmp::Reverse(cost.inclusive), *name));
    println!(
        "\nlibrary functions by executed instructions ({} of {} that run; the image and \
         input where each costs most; inclusive = callees included; stack = largest \
         excursion of one call, bytes):",
        top.min(by_insns.len()),
        by_insns.len()
    );
    let rows: Vec<Vec<String>> = by_insns
        .iter()
        .take(top)
        .map(|(name, (cost, image))| {
            vec![
                name.to_string(),
                cost.calls.to_string(),
                cost.inclusive.to_string(),
                cost.exclusive.to_string(),
                cost.stack.to_string(),
                image.to_string(),
            ]
        })
        .collect();
    print_markdown(
        &strings(&[
            "function",
            "calls",
            "inclusive",
            "exclusive",
            "stack",
            "image",
        ]),
        &rows,
    );
}

/// One table per metric: a row per image, a column per configuration.
/// `with_ratio` adds the factor over the unprotected image.
pub fn print_summary(arch: Arch, configs: &[ConfigCost], with_ratio: bool) {
    let Some(first) = configs.first() else {
        return;
    };
    for metric in Metric::of(arch) {
        println!("\ncost: {}", metric.title());
        let mut header = vec!["image".to_string()];
        header.extend(configs.iter().map(|c| c.config.key()));
        let mut rows = Vec::new();
        for (index, image) in first.images.iter().enumerate() {
            let mut row = vec![image.name.to_string()];
            for config in configs {
                let image = &config.images[index];
                let value = metric.value(image);
                let base = unprotected(&config.images, image)
                    .filter(|_| with_ratio && image.role != Role::Unprotected);
                row.push(match base.map(|b| metric.value(b)) {
                    Some(base) if base != 0 => format!("{value} {}", ratio(value, base)),
                    _ => value.to_string(),
                });
            }
            rows.push(row);
        }
        print_markdown(&header, &rows);
    }
}

/// Flash of the example device of the budget view, bytes.
pub const BUDGET_FLASH: u64 = 320 * 1024;
/// RAM of the example device of the budget view, bytes.
pub const BUDGET_RAM: u64 = 10 * 1024;
/// Clock frequencies of the budget view, Hz.
pub const BUDGET_CLOCKS: [u64; 2] = [28_000_000, 48_000_000];

/// What a protected operation costs on a small ARMv6-M device: the
/// protected images at `-Os` and `-O3`, against an example budget.
pub fn print_budget(configs: &[ConfigCost]) {
    let chosen: Vec<&ConfigCost> = ["s", "3"]
        .iter()
        .filter_map(|key| configs.iter().find(|c| c.config.key() == *key))
        .collect();
    if chosen.is_empty() {
        return;
    }
    println!(
        "\nbudget view: the protected images on an example ARMv6-M device with {} kB of \
         flash and {} kB of RAM (whole image, reset to exit, worst input; \"over unprot.\" \
         is what the protection adds; times with the single-cycle multiplier, the last \
         column is the cycles with the 32-cycle one)",
        BUDGET_FLASH / 1024,
        BUDGET_RAM / 1024
    );
    let mut header = strings(&[
        "image",
        "opt",
        "flash bytes",
        "over unprot.",
        "% of flash",
        "RAM bytes (stack + static)",
        "over unprot.",
        "% of RAM",
        "cycles",
        "over unprot.",
    ]);
    for clock in BUDGET_CLOCKS {
        header.push(format!("at {} MHz", clock / 1_000_000));
    }
    header.push("cycles, 32-cycle muls".to_string());
    let mut rows = Vec::new();
    for index in 0..chosen[0].images.len() {
        for config in &chosen {
            let image = &config.images[index];
            if image.role != Role::Protected {
                continue;
            }
            let base = unprotected(&config.images, image);
            let flash = Metric::Text.value(image);
            let ram_of = |i: &ImageCost| Metric::Stack.value(i) + Metric::Ram.value(i);
            let ram = ram_of(image);
            let cycles = image.cycles();
            let over = |value: u64, base: Option<u64>| match base {
                Some(base) => format!("{:+}", value as i64 - base as i64),
                None => "-".to_string(),
            };
            let mut row = vec![
                image.name.to_string(),
                config.config.key(),
                flash.to_string(),
                over(flash, base.map(|b| Metric::Text.value(b))),
                format!("{:.2}%", 100.0 * flash as f64 / BUDGET_FLASH as f64),
                format!(
                    "{ram} ({} + {})",
                    Metric::Stack.value(image),
                    Metric::Ram.value(image)
                ),
                over(ram, base.map(ram_of)),
                format!("{:.2}%", 100.0 * ram as f64 / BUDGET_RAM as f64),
                cycles.to_string(),
                over(cycles, base.map(|b| b.cycles())),
            ];
            for clock in BUDGET_CLOCKS {
                row.push(format!("{:.1} us", 1e6 * cycles as f64 / clock as f64));
            }
            row.push(image.cycles_small_multiplier().to_string());
            rows.push(row);
        }
    }
    print_markdown(&header, &rows);
}

// --- baseline and gate ----------------------------------------------------

fn baseline_key(image: &str, config: &Config, metric: Metric) -> String {
    format!("{image} {} {}", config.key(), metric.key())
}

/// Cost baseline: `<image> <configuration> <metric> = <value>` lines,
/// `#` comments. Refused when it was measured for another target.
pub fn read_baseline(path: &Path, arch: Arch) -> Result<BTreeMap<String, u64>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let current = crate::rustc_version();
    let header = text
        .lines()
        .find_map(|line| line.strip_prefix("# Measured with "));
    let measured = header.and_then(|rest| rest.split(" for ").next());
    let target = header
        .and_then(|rest| rest.split(" for ").nth(1))
        .map(|target| target.trim_end_matches('.'));
    if let Some(target) = target
        && target != arch.target()
    {
        return Err(format!(
            "{}: this cost baseline was measured for {target}, not for {}",
            path.display(),
            arch.target()
        ));
    }
    if let Some(measured) = measured
        && measured != current
    {
        eprintln!(
            "note: the cost baseline was measured with {measured}, this is {current}; \
             if the cost gate fails without a source change, refresh the baseline with \
             --write-cost-baseline"
        );
    }
    let mut baseline = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let entry = line.split_once('=').and_then(|(key, value)| {
            let words: Vec<&str> = key.split_whitespace().collect();
            let [image, config, metric] = words[..] else {
                return None;
            };
            let config = Config::parse(config).ok()?;
            let metric = Metric::ALL.into_iter().find(|m| m.key() == metric)?;
            Some((
                baseline_key(image, &config, metric),
                value.trim().parse().ok()?,
            ))
        });
        let Some((key, value)) = entry else {
            return Err(format!(
                "{}: cannot parse '{line}' (expected '<image> <configuration> <metric> = \
                 <value>')",
                path.display()
            ));
        };
        baseline.insert(key, value);
    }
    Ok(baseline)
}

pub fn write_baseline(path: &Path, arch: Arch, configs: &[ConfigCost]) -> Result<(), String> {
    let target = arch.target();
    let metrics: Vec<&str> = Metric::of(arch).map(Metric::key).collect();
    let mut text = format!(
        "# vanadium-rs campaign cost baseline.\n\
         # What each gated firmware image costs in each build configuration, on its\n\
         # fault-free runs (worst input):\n\
         #   <image> <configuration> <metric> = <value>\n\
         # with the metrics {}:\n\
         #   text    bytes of .text + .rodata\n\
         #   ram     bytes of .data + .bss\n\
         #   stack   stack high-water mark, bytes\n\
         #   insns   executed instructions, reset to exit\n\
         #   cycles  Cortex-M0 cycles, reset to exit (thumbv6m only)\n\
         # The cost gate fails when a line is exceeded by more than 2 % (text, ram\n\
         # and stack: by more than 2 % and more than 16 bytes) or is missing.\n\
         # Refresh with: --cost --arch all --write-cost-baseline campaign/cost-baseline.txt\n\
         # Measured with {} for {target}.\n",
        metrics.join(", "),
        crate::rustc_version()
    );
    for name in crate::scenario::gated() {
        text.push('\n');
        for config in configs {
            for image in config.images.iter().filter(|i| i.name == name) {
                for metric in Metric::of(arch) {
                    text.push_str(&format!(
                        "{} = {}\n",
                        baseline_key(name, &config.config, metric),
                        metric.value(image)
                    ));
                }
            }
        }
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Compare the gated images with the baseline. Returns whether the gate
/// passes.
pub fn gate(arch: Arch, configs: &[ConfigCost], baseline: &BTreeMap<String, u64>) -> bool {
    println!(
        "\nCOST GATE: {} of the gated images (fault-free runs, worst input)",
        Metric::of(arch)
            .map(Metric::key)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut failed = false;
    let mut better = false;
    for config in configs {
        for image in config.images.iter().filter(|i| i.role == Role::Protected) {
            let mut cells = Vec::new();
            let mut remarks = Vec::new();
            let mut verdict = "ok";
            for metric in Metric::of(arch) {
                let value = metric.value(image);
                cells.push(format!("{} {value}", metric.key()));
                let Some(&base) = baseline.get(&baseline_key(image.name, &config.config, metric))
                else {
                    verdict = "FAIL";
                    remarks.push(format!("{}: no baseline line", metric.key()));
                    continue;
                };
                let change = if base == 0 {
                    format!("{:+}", value as i64 - base as i64)
                } else {
                    format!(
                        "{:+}, {:+.1}%",
                        value as i64 - base as i64,
                        100.0 * (value as f64 - base as f64) / base as f64
                    )
                };
                if value > metric.allowed(base) {
                    verdict = "FAIL";
                    remarks.push(format!(
                        "{} {value} > {base} ({change}; allowed: {})",
                        metric.key(),
                        metric.allowed(base)
                    ));
                } else if value > base {
                    remarks.push(format!(
                        "{} {value} > {base} ({change}, tolerated)",
                        metric.key()
                    ));
                } else if value < base {
                    better = true;
                    remarks.push(format!(
                        "notice: {} {value} < {base} ({change}), better than the baseline",
                        metric.key()
                    ));
                }
            }
            failed |= verdict == "FAIL";
            println!(
                "  {:<20} {:<6} {}   {verdict}",
                image.name,
                config.config.key(),
                cells.join("  ")
            );
            for remark in remarks {
                println!("      {remark}");
            }
        }
    }
    if better {
        println!("  (better than the baseline: record it with --write-cost-baseline)");
    }
    println!("COST GATE: {}", if failed { "FAIL" } else { "pass" });
    !failed
}

// --- JSON -----------------------------------------------------------------

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The whole cost report as JSON (see the README for the schema).
pub fn json(archs: &[(Arch, Vec<ConfigCost>)]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": 1,\n");
    out.push_str(&format!(
        "  \"rustc\": {},\n",
        json_string(&crate::rustc_version())
    ));
    out.push_str("  \"architectures\": [");
    for (a, (arch, configs)) in archs.iter().enumerate() {
        out.push_str(if a == 0 { "\n" } else { ",\n" });
        out.push_str(&format!(
            "    {{\n      \"arch\": {},\n      \"target\": {},\n      \"cycle_model\": {},\n",
            json_string(arch.name()),
            json_string(arch.target()),
            if *arch == Arch::Thumbv6m {
                "\"cortex-m0\""
            } else {
                "null"
            }
        ));
        out.push_str("      \"configs\": [");
        for (c, config) in configs.iter().enumerate() {
            out.push_str(if c == 0 { "\n" } else { ",\n" });
            out.push_str(&format!(
                "        {{\n          \"config\": {},\n          \"images\": [",
                json_string(&config.config.key())
            ));
            for (i, image) in config.images.iter().enumerate() {
                out.push_str(if i == 0 { "\n" } else { ",\n" });
                json_image(&mut out, *arch, image);
            }
            out.push_str("\n          ]\n        }");
        }
        out.push_str("\n      ]\n    }");
    }
    out.push_str("\n  ]\n}\n");
    out
}

fn json_image(out: &mut String, arch: Arch, image: &ImageCost) {
    let pad = "            ";
    let role = match image.role {
        Role::Unprotected => "unprotected",
        Role::Protected => "protected",
        Role::Unsealed => "unsealed",
    };
    out.push_str(&format!("{pad}{{\n"));
    out.push_str(&format!(
        "{pad}  \"name\": {},\n{pad}  \"role\": \"{role}\",\n{pad}  \"scenario\": {},\n",
        json_string(image.name),
        json_string(SCENARIOS[image.scenario].title)
    ));
    out.push_str(&format!(
        "{pad}  \"sections\": {{\"text\": {}, \"rodata\": {}, \"vector_table\": {}, \
         \"data\": {}, \"bss\": {}}},\n",
        image.text, image.rodata, image.vectors, image.data, image.bss
    ));
    // the gated figures: worst input
    let worst: Vec<String> = Metric::of(arch)
        .map(|m| format!("\"{}\": {}", m.key(), m.value(image)))
        .collect();
    out.push_str(&format!("{pad}  \"worst\": {{{}}},\n", worst.join(", ")));
    out.push_str(&format!("{pad}  \"inputs\": ["));
    for (index, input) in image.inputs.iter().enumerate() {
        let hex: String = input.input.iter().map(|b| format!("{b:02x}")).collect();
        let cycles = if arch == Arch::Thumbv6m {
            format!(", \"cycles\": {}, \"muls\": {}", input.cycles, input.muls)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{}\n{pad}    {{\"input\": \"{hex}\", \"honest\": {}, \"insns\": {}{cycles}, \
             \"stack\": {}, \"stack_written\": {}}}",
            if index == 0 { "" } else { "," },
            input.honest,
            input.insns,
            input.stack,
            input.painted
        ));
    }
    out.push_str(&format!("\n{pad}  ],\n{pad}  \"functions\": ["));
    for (index, function) in image.functions.iter().enumerate() {
        out.push_str(&format!(
            "{}\n{pad}    {{\"name\": {}, \"library\": {}, \"alias\": {}, \"size\": {}, \
             \"calls\": {}, \"insns_inclusive\": {}, \"insns_exclusive\": {}, \"stack\": {}}}",
            if index == 0 { "" } else { "," },
            json_string(&function.name),
            function.is_library(),
            function.alias,
            function.size,
            function.cost.calls,
            function.cost.inclusive,
            function.cost.exclusive,
            function.cost.stack
        ));
    }
    out.push_str(&format!("\n{pad}  ]\n{pad}}}"));
}
