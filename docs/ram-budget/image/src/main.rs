// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A bare-metal image that starts one guest on a `static` VM and runs it
//! with the nine calls of upstream: what `docs/ram-budget.md` measures the
//! stack of a run on.
//!
//! The image is linked to be read (`measure.sh`), not to be run: it has
//! no vector table and no memory map, and its platform computes nothing.
//! `launch` is the example of `src/vm.rs`.

#![no_std]
#![no_main]

use core::ptr::addr_of_mut;

use glitchshield::{FlowSig, Sealed, gs_if};
use probe::Device;
use vanadium_rs::ecall::Syscall;
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};

/// The VM of the image: four slots a cache unless a feature says
/// otherwise.
#[cfg(not(any(feature = "small", feature = "large")))]
type Machine = Vm<Device>;
/// The VM of the image: one slot a cache.
#[cfg(feature = "small")]
type Machine = Vm<Device, 1, 1, 1>;
/// The VM of the image: eight slots a cache.
#[cfg(all(feature = "large", not(feature = "small")))]
type Machine = Vm<Device, 8, 8, 8>;

/// What a run that exits with 0 releases.
const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);

/// The VM, where a device keeps it.
static mut VM: Machine = Vm::new(Device { word: 1 });

/// Starts the guest, runs it to its end and reads the verdict.
#[inline(never)]
fn launch(vm: &mut Machine, signature: &[u8]) -> Option<u32> {
    let mut flow = FlowSig::new();
    vm.start(signature, &mut flow).ok()?;
    let verdict = vm.run(&Syscall::UPSTREAM, None, &mut flow);
    // The keys are not needed any more.
    vm.reset();
    gs_if!((verdict.exited_with(0)) {
        Some(flow.unseal(RELEASED))
    } else {
        None
    })
}

/// The entry point: the root of the calls that `stack.py` follows.
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: the image has one thread, and this is the only reference to
    // the VM that is ever made.
    let vm = unsafe { &mut *addr_of_mut!(VM) };
    let signature = probe::signature(vm.platform());
    let word = launch(vm, &signature);
    let _ = vm.report_fatal();
    loop {
        core::hint::black_box(word);
    }
}

/// Nothing of the VM panics: this is what the target asks for.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
