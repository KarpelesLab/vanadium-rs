// From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/src/lib.rs: the modules and the helpers of the Merkle images (`input`, `accept`, `refuse`, `Slot`, `unavailable`), at the end, are new
// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Platform layer of the simulated device: reset vector, memory-mapped
//! registers, panic handler. Shared by every firmware image.
#![no_std]

pub mod abi;
pub mod plain;
pub mod platform;
pub mod request;
pub mod selftest_algo;

use core::arch::{asm, global_asm};
use core::cell::{Cell, UnsafeCell};
use core::mem::MaybeUninit;
use core::ptr;

use abi::*;

// RV32 reset vector: set `sp`, call `main`; a fault cannot run off the end.
#[cfg(target_arch = "riscv32")]
global_asm!(
    r#"
    .section .text._start, "ax"
    .globl _start
    .type _start, @function
_start:
    .option push
    .option norelax
    la sp, _stack_top
    .option pop
    call main
1:  j 1b
    .size _start, . - _start
"#
);

/// One byte of the PIN typed by the user.
#[inline(always)]
pub fn pin_byte(index: usize) -> u8 {
    // SAFETY: the four PIN registers are always readable.
    unsafe { ptr::read_volatile((MMIO_PIN as usize + (index & 3)) as *const u8) }
}

/// One input byte (`index` 0..8); the first four are the PIN.
#[inline(always)]
pub fn input_byte(index: usize) -> u8 {
    // SAFETY: the input registers are always readable.
    unsafe { ptr::read_volatile((MMIO_PIN as usize + (index & (INPUT_LEN - 1))) as *const u8) }
}

/// The protected action. Inlined into its caller on purpose: it stands
/// for work done by the function that calls it, not for a separate
/// routine that a corrupted jump could reach directly.
#[inline(always)]
pub fn unlock() {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_UNLOCK as usize as *mut u32, UNLOCK_MAGIC) }
}

/// Write `word` to the action register: the protected action when the
/// caller supplies the command word itself, typically unsealed from its
/// flow signature (`FlowSig::unseal`), so that the word is nowhere in the image.
/// Anything but a known action word is a bus error.
#[inline(always)]
pub fn unlock_with(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_UNLOCK as usize as *mut u32, word) }
}

/// An action of the device, visible to the simulator (one of the
/// `ACT_*` words). Same register as [`unlock_with`].
#[inline(always)]
pub fn action(word: u32) {
    unlock_with(word)
}

/// The persistent try counter as stored: `(value, complement)`.
#[inline(always)]
pub fn nvm_read_tries() -> (u32, u32) {
    let base = MMIO_TRIES as usize as *const u32;
    // SAFETY: device registers.
    unsafe { (ptr::read_volatile(base), ptr::read_volatile(base.add(1))) }
}

/// Store the persistent try counter: the value, then its complement.
#[inline(always)]
pub fn nvm_write_tries(value: u32, complement: u32) {
    let base = MMIO_TRIES as usize as *mut u32;
    // SAFETY: device registers.
    unsafe {
        ptr::write_volatile(base, value);
        ptr::write_volatile(base.add(1), complement);
    }
}

/// Publish a result word (derived key, selected key).
#[inline(always)]
pub fn publish(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_RESULT as usize as *mut u32, word) }
}

/// One byte of the key slot (`index` 0..8).
#[inline(always)]
pub fn keyslot_read(index: usize) -> u8 {
    // SAFETY: the key-slot registers are always readable.
    unsafe {
        ptr::read_volatile((MMIO_KEYSLOT as usize + (index & (KEYSLOT_LEN - 1))) as *const u8)
    }
}

/// Overwrite one byte of the key slot (`index` 0..8).
#[inline(always)]
pub fn keyslot_write(index: usize, value: u8) {
    // SAFETY: the key-slot registers are always writable.
    unsafe {
        ptr::write_volatile(
            (MMIO_KEYSLOT as usize + (index & (KEYSLOT_LEN - 1))) as *mut u8,
            value,
        )
    }
}

/// The memory write of the bounds scenario: one byte at `addr`.
///
/// # Safety
///
/// This is a raw write. The caller must have checked `addr` against the
/// window (`BUF_BASE`, `BUF_LEN`); that check is what the scenario
/// measures.
#[inline(always)]
pub unsafe fn poke(addr: usize, value: u8) {
    // SAFETY: the caller checked the address.
    unsafe { ptr::write_volatile(addr as *mut u8, value) }
}

/// Tell the user that the PIN was wrong (or the request refused).
#[inline(always)]
pub fn report_locked() {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_STATUS as usize as *mut u32, LOCKED_MAGIC) }
}

/// Write `word` to the status register: the "wrong PIN" report when the
/// caller supplies the status word itself, typically unsealed from the
/// path that leads to the refusal (`FlowSig::unseal`), so that the word is
/// nowhere in the image. Any other word says nothing.
#[inline(always)]
pub fn report_with(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_STATUS as usize as *mut u32, word) }
}

/// Reaction to a detected fault: report it, never come back.
pub fn report_detected(code: u32) -> ! {
    loop {
        // SAFETY: device register.
        unsafe { ptr::write_volatile(MMIO_DETECT as usize as *mut u32, code) }
    }
}

/// Emit one word on the debug port.
#[inline(always)]
pub fn debug_word(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_DEBUG as usize as *mut u32, word) }
}

/// Normal end of the run.
pub fn exit() -> ! {
    loop {
        // SAFETY: the simulator stops on `ecall` (RV32) / `svc` (Thumb).
        #[cfg(target_arch = "riscv32")]
        unsafe {
            asm!("ecall")
        }
        #[cfg(target_arch = "arm")]
        unsafe {
            asm!("svc 0")
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        // SAFETY: the simulator reports `ebreak` (RV32) / `bkpt` (Thumb)
        // as a crash.
        #[cfg(target_arch = "riscv32")]
        unsafe {
            asm!("ebreak")
        }
        #[cfg(target_arch = "arm")]
        unsafe {
            asm!("bkpt 0")
        }
    }
}

// ARMv6-M: the vector table sits at the start of the flash. At reset the
// core itself loads the stack pointer from its first word and the PC from
// its second one, so the reset handler only calls `main`. No exception is
// ever taken on the simulated device (a fault ends the run, `svc` is the
// normal end): the other fourteen entries point to a trap loop and are
// there so that the image is a well-formed Cortex-M0 image.
#[cfg(target_arch = "arm")]
global_asm!(
    r#"
    .section .vector_table, "a", %progbits
    .globl __vector_table
    .type __vector_table, %object
__vector_table:
    .word _stack_top
    .word _start
    .rept 14
    .word _trap
    .endr
    .size __vector_table, . - __vector_table

    .section .text._start, "ax", %progbits
    .globl _start
    .type _start, %function
    .thumb_func
_start:
    bl main
1:  b 1b
    .size _start, . - _start

    .type _trap, %function
    .thumb_func
_trap:
    b _trap
    .size _trap, . - _trap
"#
);

// --- vanadium-rs: the Merkle images ------------------------------------

/// The input registers as one buffer: the state of the tree and the
/// request of the host (see `abi.rs`).
#[inline(always)]
pub fn input() -> &'static [u8; INPUT_LEN] {
    // SAFETY: the `INPUT_LEN` input registers are always readable, hold
    // the same bytes for the whole run and are never written: nothing
    // else refers to them.
    unsafe { &*(MMIO_PIN as usize as *const [u8; INPUT_LEN]) }
}

/// The caller of the tree goes on: the action of a Merkle image, with the
/// command word in the code. Inlined into its caller, as [`unlock`].
#[inline(always)]
pub fn accept() {
    unlock()
}

/// [`accept`] with a command word that the caller supplies, typically
/// unsealed from its flow signature.
#[inline(always)]
pub fn accept_with(word: u32) {
    unlock_with(word)
}

/// The caller of the tree refuses the request.
#[inline(always)]
pub fn refuse() {
    report_locked()
}

/// What the firmware has no device for: the core stops. Not a panic: no
/// message, no unwinding, nothing of `core::panicking`.
pub fn unavailable() -> ! {
    loop {
        // SAFETY: the simulator reports `ebreak` (RV32) / `bkpt` (Thumb)
        // as a crash.
        #[cfg(target_arch = "riscv32")]
        unsafe {
            asm!("ebreak")
        }
        #[cfg(target_arch = "arm")]
        unsafe {
            asm!("bkpt 0")
        }
    }
}

/// RAM for the trusted state of an image, as a `static`: the runner finds
/// it by its symbol (`STATE`) and reads it when the run has ended,
/// whatever a fault did to the stack pointer.
pub struct Slot<T> {
    taken: Cell<bool>,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: the firmware has one thread and no interrupt handler.
unsafe impl<T> Sync for Slot<T> {}

impl<T> Slot<T> {
    /// An empty slot.
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            taken: Cell::new(false),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Stores `value` and lends it for the rest of the run. `None` the
    /// second time: the slot is lent once, which is what makes the
    /// exclusive reference out of a shared one sound.
    #[allow(clippy::mut_from_ref)]
    pub fn put(&'static self, value: T) -> Option<&'static mut T> {
        if self.taken.replace(true) {
            return None;
        }
        // SAFETY: `taken` was false, so this is the only reference to the
        // content that was ever made; it is written before it is lent.
        Some(unsafe { (*self.value.get()).write(value) })
    }
}
