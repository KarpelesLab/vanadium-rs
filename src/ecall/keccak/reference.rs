// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A plain Keccak-256 over the context that a guest keeps, to compare the
//! calls with: one byte at a time, on a context that is parsed and
//! serialized.
//!
//! It is the hash of the test runner of the SDK (`sdk/runner/src/keccak.rs`),
//! which is written from FIPS 202 too, in another way: the round
//! constants and the walk of rho and pi are computed while the
//! permutation runs. It shares no code with the calls.

use super::{KECCAK256_CONTEXT_SIZE, KECCAK256_DIGEST_SIZE};

/// Size of a block of Keccak-256: the rate of the sponge, in bytes.
pub const BLOCK_SIZE: usize = 136;

/// Keccak-f[1600]: the 24 rounds, on the state as 25 lanes. The lane
/// (x, y) is at index `x + 5 * y`.
pub fn permute(a: &mut [u64; 25]) {
    // The state of the register that gives the round constants.
    let mut lfsr: u8 = 1;
    for _ in 0..24 {
        // Theta.
        let mut parity = [0u64; 5];
        for (x, parity) in parity.iter_mut().enumerate() {
            *parity = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }

        // Rho and pi: the lane at (x, y) is rotated and goes to
        // (y, 2x + 3y), along the one cycle that visits the 24 lanes
        // other than (0, 0).
        let (mut x, mut y) = (1, 0);
        let mut lane = a[1];
        for t in 0..24u32 {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            let next = a[x + 5 * y];
            a[x + 5 * y] = lane.rotate_left((t + 1) * (t + 2) / 2 % 64);
            lane = next;
        }

        // Chi.
        let (rows, _) = a.as_chunks_mut::<5>();
        for row in rows {
            let before = *row;
            for (x, lane) in row.iter_mut().enumerate() {
                *lane = before[x] ^ (!before[(x + 1) % 5] & before[(x + 2) % 5]);
            }
        }

        // Iota: the round constant has a bit at each position 2^j - 1,
        // taken from a register of polynomial x^8 + x^6 + x^5 + x^4 + 1.
        for j in 0..7 {
            let bit = lfsr & 1;
            lfsr = (lfsr << 1) ^ if lfsr & 0x80 != 0 { 0x71 } else { 0 };
            if bit != 0 {
                a[0] ^= 1u64 << ((1u32 << j) - 1);
            }
        }
    }
}

/// A Keccak-256 hash in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    /// The state of the sponge.
    hash: [u64; 25],
    /// The first [`BLOCK_SIZE`] bytes: at each offset, the last byte of
    /// the message that came there. The first `rest` of them wait.
    message: [u8; 192],
    /// How many bytes of `message` are waiting: less than a block.
    rest: usize,
}

impl Context {
    /// The context of an empty message: what the init call writes.
    pub const fn new() -> Self {
        Self {
            hash: [0; 25],
            message: [0; 192],
            rest: 0,
        }
    }

    /// Reads a context from guest memory. `None` if it is not one that
    /// [`to_bytes`](Self::to_bytes) writes: another block size, a block
    /// or more of waiting bytes, or a byte after the block in `message`.
    pub fn from_bytes(bytes: &[u8; KECCAK256_CONTEXT_SIZE]) -> Option<Self> {
        let (hash, tail) = bytes.split_at(200);
        let (message, tail) = tail.split_at(192);
        let (rest, block_size) = tail.split_at(4);
        let rest = u32::from_le_bytes(rest.try_into().unwrap()) as usize;
        let block_size = u32::from_le_bytes(block_size.try_into().unwrap()) as usize;
        if block_size != BLOCK_SIZE || rest >= BLOCK_SIZE {
            return None;
        }
        if message[BLOCK_SIZE..].iter().any(|&byte| byte != 0) {
            return None;
        }
        let mut context = Self::new();
        let (lanes, _) = hash.as_chunks::<8>();
        for (lane, bytes) in context.hash.iter_mut().zip(lanes) {
            *lane = u64::from_le_bytes(*bytes);
        }
        context.message.copy_from_slice(message);
        context.rest = rest;
        Some(context)
    }

    /// The context as it is kept in guest memory.
    pub fn to_bytes(&self) -> [u8; KECCAK256_CONTEXT_SIZE] {
        let mut bytes = [0; KECCAK256_CONTEXT_SIZE];
        let (lanes, _) = bytes.as_chunks_mut::<8>();
        for (bytes, lane) in lanes.iter_mut().zip(&self.hash) {
            *bytes = lane.to_le_bytes();
        }
        bytes[200..392].copy_from_slice(&self.message);
        bytes[392..396].copy_from_slice(&(self.rest as u32).to_le_bytes());
        bytes[396..].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        bytes
    }

    /// How many bytes of the message wait for a block.
    pub fn rest(&self) -> usize {
        self.rest
    }

    /// Absorbs the block that is waiting in `message`.
    fn absorb(&mut self) {
        let (block, _) = self.message[..BLOCK_SIZE].as_chunks::<8>();
        for (lane, bytes) in self.hash.iter_mut().zip(block) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        permute(&mut self.hash);
    }

    /// Adds `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.message[self.rest] = byte;
            self.rest += 1;
            if self.rest == BLOCK_SIZE {
                self.absorb();
                self.rest = 0;
            }
        }
    }

    /// Pads the message as the original Keccak does (a 1 bit, zeros, a 1
    /// bit: the bytes `01 00 .. 00 80`), and returns the digest.
    pub fn finalize(mut self) -> [u8; KECCAK256_DIGEST_SIZE] {
        self.message[self.rest..BLOCK_SIZE].fill(0);
        self.message[self.rest] |= 0x01;
        self.message[BLOCK_SIZE - 1] |= 0x80;
        self.absorb();

        let mut digest = [0; KECCAK256_DIGEST_SIZE];
        let (lanes, _) = digest.as_chunks_mut::<8>();
        for (bytes, lane) in lanes.iter_mut().zip(&self.hash) {
            *bytes = lane.to_le_bytes();
        }
        digest
    }
}
