// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Keccak-256 over the context that the guest keeps: what the three
//! Keccak system calls compute.
//!
//! The context is in guest memory between the calls, in the layout of
//! upstream's `sha3_ctx_t`, little-endian:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 200 | `hash`: the 25 words of the state |
//! | 200 | 192 | `message`: the bytes that do not make a block yet |
//! | 392 | 4 | `rest`: how many bytes there are in `message` |
//! | 396 | 4 | `block_size`: 136 |
//!
//! The permutation is written from FIPS 202, and the tests compare the
//! digests with those of `purecrypto`.

/// Size of the context in guest memory.
pub const CONTEXT_SIZE: usize = 400;

/// Size of a digest.
pub const DIGEST_SIZE: usize = 32;

/// Size of a block of Keccak-256: the rate of the sponge, in bytes.
const BLOCK_SIZE: usize = 136;

/// Keccak-f[1600]: the 24 rounds, on the state as 25 lanes. The lane
/// (x, y) is at index `x + 5 * y`.
fn permute(a: &mut [u64; 25]) {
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
    /// The bytes of the message that do not make a block yet: the first
    /// `rest` bytes.
    message: [u8; 192],
    /// How many bytes of `message` are waiting: less than a block.
    rest: usize,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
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
    /// [`to_bytes`](Self::to_bytes) writes: another block size, or a
    /// block or more of waiting bytes.
    pub fn from_bytes(bytes: &[u8; CONTEXT_SIZE]) -> Option<Self> {
        let (hash, tail) = bytes.split_at(200);
        let (message, tail) = tail.split_at(192);
        let (rest, block_size) = tail.split_at(4);
        let rest = u32::from_le_bytes(rest.try_into().expect("4 bytes")) as usize;
        let block_size = u32::from_le_bytes(block_size.try_into().expect("4 bytes")) as usize;
        if block_size != BLOCK_SIZE || rest >= BLOCK_SIZE {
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
    pub fn to_bytes(&self) -> [u8; CONTEXT_SIZE] {
        let mut bytes = [0; CONTEXT_SIZE];
        let (lanes, _) = bytes.as_chunks_mut::<8>();
        for (bytes, lane) in lanes.iter_mut().zip(&self.hash) {
            *bytes = lane.to_le_bytes();
        }
        bytes[200..392].copy_from_slice(&self.message);
        bytes[392..396].copy_from_slice(&(self.rest as u32).to_le_bytes());
        bytes[396..].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        bytes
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
    pub fn finalize(mut self) -> [u8; DIGEST_SIZE] {
        self.message[self.rest..BLOCK_SIZE].fill(0);
        self.message[self.rest] |= 0x01;
        self.message[BLOCK_SIZE - 1] |= 0x80;
        self.absorb();

        let mut digest = [0; DIGEST_SIZE];
        let (lanes, _) = digest.as_chunks_mut::<8>();
        for (bytes, lane) in lanes.iter_mut().zip(&self.hash) {
            *bytes = lane.to_le_bytes();
        }
        digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message of `len` bytes that does not repeat with the block.
    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    fn digest(parts: &[&[u8]]) -> [u8; DIGEST_SIZE] {
        let mut context = Context::new();
        for part in parts {
            // As a guest does: the context goes through memory between
            // two calls.
            context = Context::from_bytes(&context.to_bytes()).unwrap();
            context.update(part);
        }
        context.finalize()
    }

    #[test]
    fn empty_message() {
        // The digest of the empty message is the best-known value of
        // Keccak-256: the hash of an account without code in Ethereum.
        let expected = [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ];
        assert_eq!(digest(&[]), expected);
    }

    #[test]
    fn every_length_around_two_blocks() {
        for len in 0..=2 * BLOCK_SIZE + 3 {
            let message = message(len);
            assert_eq!(
                digest(&[&message]),
                purecrypto::hash::keccak256(&message),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn every_split_of_a_message() {
        let message = message(3 * BLOCK_SIZE + 5);
        let expected = purecrypto::hash::keccak256(&message);
        for at in 0..=message.len() {
            let (head, tail) = message.split_at(at);
            assert_eq!(digest(&[head, tail]), expected, "split at {at}");
        }
        let parts: Vec<&[u8]> = message.chunks(7).collect();
        assert_eq!(digest(&parts), expected);
    }

    #[test]
    fn layout() {
        let mut context = Context::new();
        context.update(b"abc");
        let bytes = context.to_bytes();
        assert_eq!(bytes[..200], [0; 200]);
        assert_eq!(bytes[200..203], *b"abc");
        assert_eq!(bytes[392..396], 3u32.to_le_bytes());
        assert_eq!(bytes[396..], 136u32.to_le_bytes());
        assert_eq!(Context::from_bytes(&bytes), Some(context));

        // After a whole block, the state is no longer zero and nothing
        // is waiting.
        let mut context = Context::new();
        context.update(&[0; BLOCK_SIZE]);
        let bytes = context.to_bytes();
        assert_ne!(bytes[..200], [0; 200]);
        assert_eq!(bytes[392..396], [0; 4]);
    }

    #[test]
    fn foreign_contexts_are_refused() {
        let good = Context::new().to_bytes();

        let mut bad = good;
        bad[396..].copy_from_slice(&72u32.to_le_bytes());
        assert_eq!(Context::from_bytes(&bad), None);

        let mut bad = good;
        bad[392..396].copy_from_slice(&136u32.to_le_bytes());
        assert_eq!(Context::from_bytes(&bad), None);

        // What the guest holds before the init call.
        assert_eq!(Context::from_bytes(&[0; CONTEXT_SIZE]), None);
    }
}
