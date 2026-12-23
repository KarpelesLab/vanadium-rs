// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fills and reads back 100 KiB of memory: the port of upstream's
//! allocation application, `vm/tests/streaming/alloc_app.h`.
//!
//! The program:
//!
//! 1. reads a magic word in its initialized data, and checks it;
//! 2. writes to its initialized data;
//! 3. fills 100 KiB with the address of each word: on the streaming
//!    machine, this creates 400 pages;
//! 4. reads the 100 KiB back, checks every word against its address, and
//!    adds them up;
//! 5. compares the sum with the one it expects, sends it to the host on 4
//!    bytes, little-endian, and exits with 0. On any mismatch it exits
//!    with 42.
//!
//! Upstream's application is hand-assembled for fixed addresses, and its
//! host writes the expected sum into its data. Here the 100 KiB are a
//! static, which the linker places in `.bss`, after the initialized data,
//! and the program computes the expected sum from where that is.

#![no_std]
#![no_main]

use core::hint::black_box;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

/// 100 KiB, in words.
const HEAP_WORDS: usize = 100 * 1024 / 4;

/// The word that the initialized data starts with.
const MAGIC: u32 = 0x1122_3344;

/// The exit code of a mismatch.
const EXIT_FAIL: u32 = 42;

/// The initialized data: the magic, then a word that the program writes.
/// An atomic is a word that safe code can write in a static: this target
/// loads and stores it as any other word.
static DATA: [AtomicU32; 2] = [AtomicU32::new(MAGIC), AtomicU32::new(0)];

/// The 100 KiB, which the machine gives zeroed.
static HEAP: [AtomicU32; HEAP_WORDS] = [const { AtomicU32::new(0) }; HEAP_WORDS];

/// The address of a word, as the guest sees it.
fn address(word: &AtomicU32) -> u32 {
    core::ptr::from_ref(word) as u32
}

fn main() -> u32 {
    // Through `black_box`, the compiler takes the statics as memory that
    // it knows nothing about: every load and every store below is done,
    // and the magic is read from the image.
    let [magic, written] = black_box(&DATA);
    let heap = black_box(&HEAP);

    if magic.load(Relaxed) != MAGIC {
        return EXIT_FAIL;
    }
    written.store(MAGIC, Relaxed);

    for word in heap {
        word.store(address(word), Relaxed);
    }

    let mut sum = 0u32;
    for word in heap {
        let value = word.load(Relaxed);
        if value != address(word) {
            return EXIT_FAIL;
        }
        sum = sum.wrapping_add(value);
    }

    // The sum of the addresses of the words: base, base + 4, and so on.
    let count = HEAP_WORDS as u32;
    let expected = count
        .wrapping_mul(address(&heap[0]))
        .wrapping_add(2u32.wrapping_mul(count).wrapping_mul(count - 1));
    if sum != expected || written.load(Relaxed) != MAGIC {
        return EXIT_FAIL;
    }

    sdk::send(&sum.to_le_bytes());
    0
}
