// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The image that `check.sh` links to check rule 6 of the port: no panic
//! in the core.
//!
//! It is a bare-metal program that uses the whole device side of
//! `vanadium-rs`, and that is never run. What is checked is that it
//! links:
//!
//! * the panic handler calls [`a_panic_path_is_linked`], a function that
//!   is defined nowhere. The linker drops what nothing reaches, and the
//!   handler with it; if a panic path is left anywhere in what the image
//!   uses, the handler is reached, and the link fails on that name;
//! * everything that the crate is given comes from [`outside`]: three
//!   functions written in assembly, of which the compiler has the name
//!   and nothing else. It knows nothing of the guest, of the host, of
//!   the device, nor of the order in which the crate is called: it
//!   cannot remove a check because it knows how the check ends, as it
//!   does in a test with fixed inputs.
//!
//! The image itself is written as the crate is: no index, no arithmetic
//! that can overflow, no `unwrap`, and plain `for` loops over slices. A
//! panic path of its own would hide those of the crate.
//!
//! # What is used
//!
//! | Scenario | Of the crate |
//! |---|---|
//! | [`streaming`] | `vm::Vm`: start and what it says of the application, run with a budget and without, reset, report_fatal, the accessors; with the calls of `Syscall::UPSTREAM` and with a table of the embedder; owning its platform and borrowing it; with 4 slots a cache and with 1, 2 and 3 |
//! | [`paging`] | `pager::Pager` without the VM: every operation, in any order, its state and its tree, with 4 slots a cache and with 2, 1 and 5 |
//! | [`flat`] | `flat::Flat`: sections of any base and length, run, the output and the text of the debug calls |
//! | [`tree`] | `merkle::MerkleTree`: verify_proof, insert and update, on any state and any proof |
//! | [`messages`], [`proofs`] | every parser and every builder of `wire` and `proof`, on any bytes of any length and into buffers of any length |
//! | [`processor`] | `cpu::Cpu` on a bus of its own, `decode`, `instruction_size` |
//! | [`calls`] | `ecall::dispatch` and every call of the crate on a machine of its own |
//! | [`halting`] | `halt::Halt` and its verdict |
//!
//! Not used: the `Debug` and `Display` implementations. They go through
//! `core::fmt`, which is not the crate's to keep free of panics, and a
//! device has no use for them.

#![no_std]
#![no_main]

use glitchshield::{FlowSig, GsBool, Reason, Sealed, ct, gs_if};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::{Bus, Cpu, Trap, Width, decode, instruction_size, reg};
use vanadium_rs::ecall::{self, Machine, Syscall, number};
use vanadium_rs::flat::{Flat, Section, Sections};
use vanadium_rs::halt::{Halt, Outcome, STEP_EXIT, Verdict};
use vanadium_rs::merkle::{MerkleTree, STEP_INSERT, STEP_UPDATE, STEP_VERIFY};
use vanadium_rs::pager::{Pager, PagerError, PagerState, STEP_START, Start};
use vanadium_rs::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};
use vanadium_rs::proof::{Entry, MAX_PROOF_SIZE, Proof, ProofNode, Side};
use vanadium_rs::vm::{Paged, Vm};
use vanadium_rs::wire::{
    self, Command, CommitRequest, MAX_RESPONSE_SIZE, Manifest, PageResponse, Request, SectionId,
    SendRequest, WireError,
};

/// What the compiler cannot see through: the guest, the host, the device
/// and whoever calls the crate.
mod outside {
    // The three functions. In assembly, so that there is no code that the
    // compiler could read: what they return is nothing it can fold into
    // the code of the crate. The image is never run, and each of them
    // only returns.
    #[cfg(target_arch = "arm")]
    core::arch::global_asm!(
        r#"
        .section .text.outside, "ax", %progbits
        .global outside_word
        .type outside_word, %function
        .thumb_func
    outside_word:
        bx lr
        .global outside_fill
        .type outside_fill, %function
        .thumb_func
    outside_fill:
        bx lr
        .global outside_take
        .type outside_take, %function
        .thumb_func
    outside_take:
        bx lr
    "#
    );

    #[cfg(target_arch = "riscv32")]
    core::arch::global_asm!(
        r#"
        .section .text.outside, "ax", @progbits
        .global outside_word
        .type outside_word, @function
    outside_word:
        ret
        .global outside_fill
        .type outside_fill, @function
    outside_fill:
        ret
        .global outside_take
        .type outside_take, @function
    outside_take:
        ret
    "#
    );

    #[cfg(not(any(target_arch = "arm", target_arch = "riscv32")))]
    compile_error!("this image is built for thumbv6m-none-eabi and riscv32imc-unknown-none-elf");

    unsafe extern "C" {
        fn outside_word() -> u32;
        fn outside_fill(to: *mut u8, len: usize);
        fn outside_take(from: *const u8, len: usize);
    }

    /// A number that nothing is known of.
    pub fn word() -> u32 {
        // SAFETY: the image is never run. The function has no argument.
        unsafe { outside_word() }
    }

    /// A size that nothing is known of.
    pub fn size() -> usize {
        word() as usize
    }

    /// Yes or no, and nobody knows which.
    pub fn flag() -> bool {
        word() & 1 != 0
    }

    /// Bytes that nothing is known of, in the whole of `buf`.
    pub fn fill(buf: &mut [u8]) {
        // SAFETY: the pointer and the length are those of a slice that
        // is borrowed for writing.
        unsafe { outside_fill(buf.as_mut_ptr(), buf.len()) }
    }

    /// `N` bytes that nothing is known of.
    pub fn array<const N: usize>() -> [u8; N] {
        let mut bytes = [0; N];
        fill(&mut bytes);
        bytes
    }

    /// Gives `bytes` to the outside: what the crate computed is used.
    pub fn take(bytes: &[u8]) {
        // SAFETY: the pointer and the length are those of a slice.
        unsafe { outside_take(bytes.as_ptr(), bytes.len()) }
    }

    /// Gives a number to the outside.
    pub fn note(value: u32) {
        take(&value.to_le_bytes());
    }

    /// The start of `buf`, of a length that nothing is known of, with
    /// bytes that nothing is known of.
    pub fn part(buf: &mut [u8]) -> &mut [u8] {
        match buf.split_at_mut_checked(size()) {
            Some((start, _)) => {
                fill(start);
                start
            }
            None => &mut [],
        }
    }
}

use outside::{array, fill, flag, note, part, size, take, word};

// The symbol that makes the link fail: the panic handler calls it, and
// nothing defines it.
#[cfg(not(feature = "explain"))]
unsafe extern "C" {
    fn a_panic_path_is_linked() -> !;
}

/// With the `explain` feature the symbol exists, and an image with a
/// panic path links: `check.sh` then reads in it where the path starts.
#[cfg(feature = "explain")]
#[unsafe(no_mangle)]
extern "C" fn a_panic_path_is_linked() -> ! {
    loop {
        note(0);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: the function is never called: an image that reaches this
    // handler does not link, and one that links is not run.
    #[allow(unused_unsafe)]
    unsafe {
        a_panic_path_is_linked()
    }
}

/// The reaction to a detected fault: not a panic. The outside is told.
fn glitch(reason: Reason) {
    note(reason.code());
}

/// Where the linker starts: everything it keeps is reached from here.
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    glitchshield::set_glitch_handler(glitch);
    let mut device = Device;
    loop {
        match word() & 15 {
            0 => streaming::<Device, 4, 4, 4>(Device),
            1 => streaming::<&mut Device, 1, 2, 3>(&mut device),
            2 => paging::<4, 4, 4>(&mut device),
            3 => paging::<2, 1, 5>(&mut device),
            4 => flat(),
            5 => tree(&mut device),
            6 => messages(),
            7 => proofs(),
            8 => processor(),
            9 => calls(),
            10 => halting(),
            #[cfg(feature = "control")]
            11 => control(),
            _ => {}
        }
    }
}

/// The positive control: a slice indexed with a number that nothing is
/// known of. The bounds check stays, and so does its panic.
#[cfg(feature = "control")]
#[inline(never)]
fn control() {
    let bytes: [u8; 8] = array();
    note(u32::from(bytes[size()]));
}

/// A device that the compiler knows nothing of: every answer of the
/// platform comes from the outside, and everything it is given goes
/// there.
struct Device;

impl Platform for Device {
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        for part in parts {
            take(part);
        }
        array()
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        take(key);
        for part in parts {
            take(part);
        }
        array()
    }

    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        take(key);
        take(iv);
        take(page);
        fill(page);
    }

    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        take(key);
        take(iv);
        take(page);
        fill(page);
    }

    fn random(&mut self, buf: &mut [u8]) {
        fill(buf);
    }

    fn device_seed(&mut self, _seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        if flag() {
            Ok(array())
        } else {
            Err(SeedUnavailable)
        }
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        take(manifest);
        take(signature);
        // A decision of the hardened domain, on bytes that nothing is
        // known of.
        ct::eq(&array::<SHA256_SIZE>(), &array::<SHA256_SIZE>())
    }

    /// A hostile host and a hostile transport at once: any bytes, and a
    /// length that may be more than the buffer has.
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        take(request);
        fill(response);
        if flag() {
            Ok(size())
        } else {
            Err(TransportError)
        }
    }

    fn debug(&mut self, text: &[u8]) {
        take(text);
    }
}

/// A word that a clean exit of a started run releases.
const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);

/// A word that an accepted proof releases, for each operation of the
/// tree.
const VERIFIED: Sealed = FlowSig::seal(&[STEP_VERIFY], 1);
/// See [`VERIFIED`].
const INSERTED: Sealed = FlowSig::seal(&[STEP_INSERT], 2);
/// See [`VERIFIED`].
const UPDATED: Sealed = FlowSig::seal(&[STEP_VERIFY, STEP_UPDATE], 3);

/// Any cause of a stop.
fn any_trap() -> Trap {
    match word() & 7 {
        0 => Trap::Fetch,
        1 => Trap::Load,
        2 => Trap::Store,
        3 => Trap::IllegalInstruction,
        4 => Trap::Breakpoint,
        5 => Trap::Syscall,
        6 => Trap::Buffer,
        _ => Trap::Exit,
    }
}

/// Any width of an access.
fn any_width() -> Width {
    match word() & 3 {
        0 => Width::Byte,
        1 => Width::Half,
        _ => Width::Word,
    }
}

/// Any entry of the tree.
fn any_entry() -> Entry {
    Entry::new(word(), word())
}

/// A processor in a state that nothing is known of.
fn any_cpu() -> Cpu {
    let mut cpu = Cpu::new();
    cpu.pc = word();
    for reg in &mut cpu.regs {
        *reg = word();
    }
    cpu
}

/// Gives the state of a processor to the outside.
fn take_cpu(cpu: &Cpu) {
    note(cpu.pc);
    for reg in &cpu.regs {
        note(*reg);
    }
}

/// Gives what a start says to the outside: where the guest starts, and
/// which application it is.
fn take_start(started: Result<Start, PagerError>) {
    match started {
        Ok(start) => {
            note(start.pc());
            note(start.sp());
            take(start.name());
            take(start.version());
            take(start.app_hash());
        }
        Err(error) => note(u32::from(error == PagerError::Signature)),
    }
}

/// Gives where a pager is to the outside, and whether it has a tree.
fn take_pager<const CODE: usize, const STACK: usize, const DATA: usize>(
    pager: &Pager<CODE, STACK, DATA>,
) {
    note(match pager.state() {
        PagerState::NotStarted => 0,
        PagerState::Running => 1,
        PagerState::Stopped => 2,
        // The states that a pager gains.
        _ => 3,
    });
    note(u32::from(pager.tree().is_some()));
}

/// Gives the answer of an operation of the pager to the outside.
fn report<T>(result: Result<T, PagerError>) {
    note(u32::from(result.is_ok()));
}

/// Gives the length that a builder returned to the outside.
fn length(result: Result<usize, WireError>) {
    match result {
        Ok(len) => note(len as u32),
        Err(_) => note(u32::MAX),
    }
}

/// Reads a verdict as an embedder does: the hardened answers first, and
/// what they open; then the plain reading.
fn judge(verdict: &Verdict, flow: &FlowSig) {
    gs_if!((verdict.exited()) {
        note(1);
    });
    gs_if!((verdict.exited_with(word())) {
        note(flow.unseal(RELEASED));
    } else {
        note(0);
    });
    note(verdict.code().get());
    match verdict.outcome() {
        Outcome::NotStarted => note(0),
        Outcome::Running => note(1),
        Outcome::Exit(code) => note(code),
        Outcome::Trap(trap, detail) => {
            note(u32::from(trap == Trap::Exit));
            note(detail);
        }
    }
}

/// A call of the embedder, on any machine: everything a call can ask of
/// its machine, with arguments that nothing is known of.
fn own<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let mut buffer = [0u8; 96];
    match cpu.regs[reg::A2] & 7 {
        0 => machine.read_guest(cpu.regs[reg::A0], part(&mut buffer))?,
        1 => machine.write_guest(cpu.regs[reg::A0], part(&mut buffer))?,
        2 => machine.send(cpu.regs[reg::A0], cpu.regs[reg::A1])?,
        3 => cpu.regs[reg::A0] = machine.recv(cpu.regs[reg::A0], cpu.regs[reg::A1])?,
        4 => machine.trap(any_trap(), cpu.regs[reg::A0]),
        5 => machine.debug(part(&mut buffer)),
        6 => machine.exit(cpu.regs[reg::A0]),
        _ => return Err(any_trap()),
    }
    Ok(())
}

/// The table of an embedder: the calls of the crate, each under its
/// number, and one of its own.
fn table<M: Machine>() -> [Syscall<M>; 10] {
    [
        Syscall::new(number::DEBUG, ecall::debug),
        Syscall::new(number::EXIT, ecall::exit),
        Syscall::new(number::KECCAK256_INIT, ecall::keccak256_init),
        Syscall::new(number::KECCAK256_UPDATE, ecall::keccak256_update),
        Syscall::new(number::KECCAK256_FINAL, ecall::keccak256_final),
        Syscall::new(number::SEND, ecall::send),
        Syscall::new(number::RECV, ecall::recv),
        Syscall::new(number::HOST_ADD, ecall::host_add),
        Syscall::new(number::REVERSE, ecall::reverse),
        Syscall::new(100, own),
    ]
}

/// One of two tables, cut at a length that nothing is known of.
fn either<'t, M>(own: &'t [Syscall<M>], upstream: &'t [Syscall<M>]) -> &'t [Syscall<M>] {
    let table = if flag() { own } else { upstream };
    table.get(..size()).unwrap_or(table)
}

/// The streaming VM, with `CODE`, `STACK` and `DATA` slots in its caches:
/// its operations in an order that nothing is known of, so that each is
/// compiled for every state of the machine.
#[inline(never)]
fn streaming<P: Platform, const CODE: usize, const STACK: usize, const DATA: usize>(platform: P) {
    let own = table::<Paged<P, CODE, STACK, DATA>>();
    let upstream = Syscall::UPSTREAM;
    let mut vm: Vm<P, CODE, STACK, DATA> = Vm::new(platform);
    let mut flow = FlowSig::new();
    let mut signature = [0u8; 72];
    loop {
        match word() & 7 {
            0 => take_start(vm.start(part(&mut signature), &mut flow)),
            1 => {
                let budget = if flag() { Some(word()) } else { None };
                let verdict = vm.run(either(&own, upstream), budget, &mut flow);
                judge(&verdict, &flow);
            }
            2 => vm.reset(),
            3 => report(vm.report_fatal()),
            4 => {
                take_cpu(vm.cpu());
                note(u32::from(vm.halt().is_running()));
                note(u32::from(vm.refusal() == Some(PagerError::Mac)));
                take_pager(vm.pager());
                judge(&vm.halt().verdict(&mut flow), &flow);
            }
            5 => {
                let _: &P = vm.platform();
                vm.platform_mut().random(part(&mut signature));
            }
            _ => break,
        }
    }
    // The keys are wiped here, and the platform comes back.
    let mut platform = vm.into_platform();
    platform.random(&mut signature);
}

/// The pager without the VM: its operations in an order that nothing is
/// known of, at addresses and with sizes that nothing is known of.
#[inline(never)]
fn paging<const CODE: usize, const STACK: usize, const DATA: usize>(device: &mut Device) {
    let mut pager: Pager<CODE, STACK, DATA> = Pager::new();
    let mut flow = FlowSig::new();
    let mut buffer = [0u8; 700];
    loop {
        match word() & 15 {
            0 => take_start(pager.start(device, part(&mut buffer), &mut flow)),
            1 => pager.reset(),
            2 => match pager.fetch(device, word()) {
                Ok(inst) => note(inst),
                Err(error) => note(u32::from(error == PagerError::Misaligned)),
            },
            3 => match pager.load(device, word(), any_width()) {
                Ok(value) => note(value),
                Err(error) => note(u32::from(error == PagerError::PageBoundary)),
            },
            4 => report(pager.store(device, word(), any_width(), word())),
            5 => {
                let buf = part(&mut buffer);
                report(pager.read(device, word(), buf));
                take(buf);
            }
            6 => report(pager.write(device, word(), part(&mut buffer))),
            7 => report(pager.send(device, word(), word())),
            8 => match pager.receive(device, word(), word()) {
                Ok(count) => note(count),
                Err(error) => note(u32::from(error == PagerError::Response)),
            },
            9 => report(pager.report_exit(device, word())),
            10 => report(pager.report_fatal(device)),
            11 => take_pager(&pager),
            // The tree of the pager, read by its embedder: a proof that
            // nothing is known of, against the state that the device
            // holds.
            12 => {
                if let (Some(tree), Ok(proof)) = (pager.tree(), Proof::parse(part(&mut buffer))) {
                    let found = tree.verify_proof(device, any_entry(), proof, &mut flow);
                    gs_if!((found) {
                        note(1);
                    });
                }
            }
            _ => break,
        }
    }
}

/// The flat machine: sections of any base and any length, a guest that
/// nothing is known of, and its system calls.
#[inline(never)]
fn flat() {
    let (mut code, mut data) = ([0u8; 192], [0u8; 96]);
    let (mut stack, mut heap) = ([0u8; 96], [0u8; 96]);
    let (mut input, mut output, mut text) = ([0u8; 64], [0u8; 64], [0u8; 64]);
    let own = table::<Flat<'_>>();
    let upstream = Syscall::UPSTREAM;
    let mut machine = Flat::new(
        Sections {
            code: Section::new(word(), &*part(&mut code)),
            data: Section::new(word(), part(&mut data)),
            stack: Section::new(word(), part(&mut stack)),
            heap: Section::new(word(), part(&mut heap)),
        },
        part(&mut input),
        part(&mut output),
        either(&own, upstream),
    );
    if flag() {
        machine.collect_debug(part(&mut text));
    }
    let mut cpu = any_cpu();
    let mut flow = FlowSig::new();
    loop {
        match word() & 7 {
            0 => {
                let verdict = machine.run(&mut cpu, word(), &mut flow);
                judge(&verdict, &flow);
            }
            1 => take(machine.output()),
            2 => take(machine.debug_text()),
            3 => judge(&machine.halt().verdict(&mut flow), &flow),
            4 => take_cpu(&cpu),
            _ => break,
        }
    }
}

/// The anti-replay tree: any state, any entry, any proof that parses.
#[inline(never)]
fn tree(device: &mut Device) {
    let mut tree = MerkleTree::new(&array(), word(), any_entry());
    let mut flow = FlowSig::new();
    let mut bytes = [0u8; MAX_PROOF_SIZE];
    loop {
        let Ok(proof) = Proof::parse(part(&mut bytes)) else {
            continue;
        };
        match word() & 3 {
            0 => {
                let found = tree.verify_proof(device, any_entry(), proof, &mut flow);
                gs_if!((found) {
                    note(flow.unseal(VERIFIED));
                });
            }
            1 => {
                let inserted = tree.insert(device, any_entry(), proof, &mut flow);
                gs_if!((inserted) {
                    note(flow.unseal(INSERTED));
                });
            }
            2 => {
                let updated = tree.update(device, any_entry(), any_entry(), proof, &mut flow);
                gs_if!((updated) {
                    note(flow.unseal(UPDATED));
                });
            }
            _ => break,
        }
    }
}

/// Gives the nodes of a proof to the outside, and takes the proof apart
/// in every way there is.
fn walk(proof: Proof<'_>) {
    note(proof.len() as u32);
    note(u32::from(proof.is_empty()));
    for node in proof.iter() {
        take_node(node);
    }
    if let Some(node) = proof.get(size()) {
        take_node(node);
    }
    if let Some((low, high)) = proof.split_at(size()) {
        for node in low.iter() {
            take_node(node);
        }
        note(high.len() as u32);
    }
}

/// Gives a node of a proof to the outside.
fn take_node(node: ProofNode<'_>) {
    note(u32::from(node.side == Side::Left));
    take(node.digest);
}

/// The entries and the proofs: parsed from any bytes of any length.
#[inline(never)]
fn proofs() {
    let mut bytes = [0u8; MAX_PROOF_SIZE + 40];
    if let Ok(proof) = Proof::parse(part(&mut bytes)) {
        walk(proof);
    }
    if let Ok(proof) = Proof::new(part(&mut bytes)) {
        walk(proof);
    }
    walk(Proof::EMPTY);
    let entry = Entry::from_bytes(array());
    note(entry.addr);
    note(entry.counter);
    take(&any_entry().to_bytes());
}

/// The wire format: every parser on any bytes of any length, and every
/// builder into a buffer of any length.
#[inline(never)]
fn messages() {
    let mut bytes = [0u8; MAX_RESPONSE_SIZE + 40];
    let mut out = [0u8; MAX_RESPONSE_SIZE + 40];
    let bytes = &*part(&mut bytes);

    // The manifest.
    if let Ok(manifest) = Manifest::parse(bytes) {
        take(&manifest.to_bytes());
        length(manifest.write(part(&mut out)));
        for id in &SectionId::ALL {
            take(&manifest.section(*id).to_bytes());
        }
    }

    // The requests, as a host reads them.
    match Request::parse(bytes) {
        Ok(request) => {
            note(u32::from(request.command().id()));
            match request {
                Request::RequestPage { addr } => note(addr),
                Request::CommitPage { entry, data, mac } => {
                    take(&entry.to_bytes());
                    take(data);
                    take(mac);
                }
                Request::SendBuffer { data } => take(data),
                Request::RecvBuffer { max_size } => note(u32::from(max_size)),
                Request::Exit { code } => note(code),
                Request::Fatal | Request::RequestManifest => {}
                // The requests that the protocol gains.
                _ => {}
            }
        }
        Err(error) => note(u32::from(error == WireError::Command)),
    }
    for command in Command::ALL {
        take(&command.to_bytes());
    }
    if let Some(command) = Command::from_id(word() as u16) {
        note(u32::from(command.id()));
    }

    // The requests, as the device builds them.
    take(&wire::page_request(word()));
    take(&wire::manifest_request());
    take(&wire::recv_request(word() as u16));
    take(&wire::exit_request(word()));
    take(&wire::fatal_request());
    if let Ok(mut request) = CommitRequest::new(part(&mut out), any_entry()) {
        fill(request.data_mut());
        fill(request.mac_mut());
        for piece in &request.mac_input() {
            take(piece);
        }
    }
    if let Ok(mut request) = SendRequest::new(part(&mut out), size()) {
        let mut piece = [0u8; 80];
        while flag() {
            note(request.remaining() as u32);
            note(u32::from(request.push(part(&mut piece)).is_ok()));
        }
        if let Ok(request) = request.finish() {
            take(request);
        }
    }

    // The responses, both ways.
    if let Ok(page) = PageResponse::parse_read_only(bytes) {
        take(page.data);
        take(page.mac);
        take(&page.entry(word()).to_bytes());
        length(page.write_read_only(part(&mut out)));
    }
    if let Ok((page, proof)) = PageResponse::parse_writeable(bytes) {
        note(page.counter);
        length(page.write_writeable(part(&mut out), proof.iter()));
        walk(proof);
    }
    if let Ok(proof) = wire::parse_commit_response(bytes) {
        length(wire::write_commit_response(part(&mut out), proof.iter()));
    }
    let max = word() as u16;
    if let Ok(data) = wire::parse_recv_response(bytes, max) {
        take(data);
        length(wire::write_recv_response(part(&mut out), data, max));
    }
    note(u32::from(wire::parse_empty_response(bytes).is_ok()));
}

/// A bus that the compiler knows nothing of.
struct Wires;

impl Bus for Wires {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        note(addr);
        note(width.bytes());
        if flag() { Ok(word()) } else { Err(Trap::Load) }
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        note(addr);
        note(width.bytes());
        note(value);
        if flag() { Ok(()) } else { Err(Trap::Store) }
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        *cpu = any_cpu();
        if flag() { Ok(()) } else { Err(any_trap()) }
    }
}

/// The interpreter alone: any word as an instruction, on any state.
#[inline(never)]
fn processor() {
    let mut cpu = any_cpu();
    while flag() {
        let inst = word();
        note(instruction_size(inst as u16));
        if let Some(op) = decode(inst) {
            note(op.size());
        }
        if let Err(trap) = cpu.execute(inst, &mut Wires) {
            note(u32::from(trap == Trap::Breakpoint));
        }
        take_cpu(&cpu);
    }
}

/// A machine whose memory is somewhere else: what it reads is anything,
/// and any of its operations may fail.
struct Remote;

impl Remote {
    /// Done, or refused: nobody knows which.
    fn answer(&mut self, refusal: Trap) -> Result<(), Trap> {
        if flag() { Ok(()) } else { Err(refusal) }
    }
}

impl Machine for Remote {
    fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
        note(addr);
        fill(buf);
        self.answer(Trap::Buffer)
    }

    fn write_guest(&mut self, addr: u32, bytes: &[u8]) -> Result<(), Trap> {
        note(addr);
        take(bytes);
        self.answer(Trap::Buffer)
    }

    fn send(&mut self, addr: u32, size: u32) -> Result<(), Trap> {
        note(addr);
        note(size);
        self.answer(Trap::Syscall)
    }

    fn recv(&mut self, addr: u32, size: u32) -> Result<u32, Trap> {
        note(addr);
        note(size);
        if flag() {
            Ok(word())
        } else {
            Err(Trap::Syscall)
        }
    }

    fn exit(&mut self, code: u32) {
        note(code);
    }

    fn trap(&mut self, trap: Trap, code: u32) {
        note(u32::from(trap == Trap::Syscall));
        note(code);
    }

    fn debug(&mut self, text: &[u8]) {
        take(text);
    }
}

/// The dispatch and the calls of the crate, on a machine that gives them
/// anything: a hash context that nothing is known of, among others.
#[inline(never)]
fn calls() {
    let own = table::<Remote>();
    let upstream = Syscall::UPSTREAM;
    let mut machine = Remote;
    while flag() {
        let mut cpu = any_cpu();
        let served = ecall::dispatch(either(&own, upstream), &mut machine, &mut cpu);
        note(u32::from(served.is_ok()));
        take_cpu(&cpu);
    }
}

/// The halt state alone: its transitions in any order, and its verdict.
#[inline(never)]
fn halting() {
    let mut halt = Halt::new();
    let mut flow = FlowSig::new();
    loop {
        match word() & 7 {
            0 => halt.start(),
            1 => halt.exit(word()),
            2 => halt.trap(any_trap(), word()),
            3 => note(u32::from(halt.is_running())),
            4 => judge(&halt.verdict(&mut flow), &flow),
            _ => break,
        }
    }
}
