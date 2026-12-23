// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Keccak-256, computed by the machine: a hasher over the three system
//! calls init, update and final.

use core::fmt;
use core::mem::{offset_of, size_of};

use crate::{arch, nr};

/// The state of a hash in progress. It lives in guest memory, and the
/// machine reads and writes it at each call: the layout is the machine's,
/// upstream's `sha3_ctx_t`.
#[derive(Clone)]
#[repr(C)]
// The guest only keeps the bytes: the fields are the machine's to use.
#[allow(dead_code)]
struct Context {
    /// The 1600 bits of the Keccak state.
    hash: [u64; 25],
    /// The bytes of the message that do not make a block yet.
    message: [u64; 24],
    /// How many bytes there are in `message`.
    rest: u32,
    /// The size of a block in bytes: 136 for Keccak-256.
    block_size: u32,
}

// The layout that the machine expects, on every target.
const _: () = {
    assert!(size_of::<Context>() == 400);
    assert!(offset_of!(Context, hash) == 0);
    assert!(offset_of!(Context, message) == 200);
    assert!(offset_of!(Context, rest) == 392);
    assert!(offset_of!(Context, block_size) == 396);
};

/// A Keccak-256 hash in progress.
///
/// This is the original Keccak, as Ethereum uses it, not SHA3-256: the
/// padding differs. The machine computes; the guest keeps the state
/// between the calls, 400 bytes.
///
/// ```no_run
/// use vanadium_rs_sdk::Keccak256;
///
/// let mut hasher = Keccak256::new();
/// hasher.update(b"hello, ");
/// hasher.update(b"world");
/// let digest: [u8; 32] = hasher.finalize();
/// ```
#[derive(Clone)]
pub struct Keccak256 {
    ctx: Context,
}

impl Keccak256 {
    /// Size of a digest, in bytes.
    pub const OUTPUT_SIZE: usize = 32;

    /// Starts a hash.
    #[must_use]
    pub fn new() -> Self {
        let mut hasher = Self {
            ctx: Context {
                hash: [0; 25],
                message: [0; 24],
                rest: 0,
                block_size: 0,
            },
        };
        // SAFETY: the machine reads and writes the context, which
        // `hasher` owns: `size_of::<Context>()` bytes that are
        // initialized, and of which every value is a valid `Context`.
        unsafe { arch::ecall(nr::KECCAK256_INIT, hasher.ctx_addr(), 0, 0) };
        hasher
    }

    /// Adds `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // SAFETY: the machine reads and writes the context, which the
        // exclusive borrow of `self` covers, and reads `data.len()` bytes
        // at `data.as_ptr()`, which the borrow of `data` keeps readable.
        unsafe {
            arch::ecall(
                nr::KECCAK256_UPDATE,
                self.ctx_addr(),
                data.as_ptr() as usize,
                data.len(),
            )
        };
    }

    /// Ends the hash and returns the digest of the message.
    #[must_use]
    pub fn finalize(mut self) -> [u8; Self::OUTPUT_SIZE] {
        let mut digest = [0; Self::OUTPUT_SIZE];
        // SAFETY: the machine reads the context, and may write it: `self`
        // owns it. It writes the 32 bytes of the digest at
        // `digest.as_mut_ptr()`, a local array of that size.
        unsafe {
            arch::ecall(
                nr::KECCAK256_FINAL,
                self.ctx_addr(),
                digest.as_mut_ptr() as usize,
                0,
            )
        };
        digest
    }

    /// Address of the context, for a call that may write it.
    fn ctx_addr(&mut self) -> usize {
        &raw mut self.ctx as usize
    }
}

impl Default for Keccak256 {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Keccak256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keccak256").finish_non_exhaustive()
    }
}

/// The Keccak-256 digest of `data`.
#[must_use]
pub fn keccak256(data: &[u8]) -> [u8; Keccak256::OUTPUT_SIZE] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize()
}
