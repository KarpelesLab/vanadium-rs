// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The platform of the firmware images: SHA-256 and HMAC-SHA256 in
//! software, from `purecrypto`, and nothing else.
//!
//! The simulated device has no block cipher, no random generator, no seed
//! and no host: the images that are attacked today only hash.

use glitchshield::GsBool;
use purecrypto::hash::{Digest, Hmac, Sha256};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};

use crate::unavailable;

/// The software platform.
pub struct Soft;

impl Platform for Soft {
    /// Out of line, so that the hash is one function with one symbol: the
    /// runner tells the instructions of the hash from those of its caller
    /// by it.
    #[inline(never)]
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize()
    }

    #[inline(never)]
    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        let mut mac = Hmac::<Sha256>::new(key);
        for part in parts {
            mac.update(part);
        }
        mac.finalize()
    }

    fn aes256_cbc_encrypt(
        &mut self,
        _key: &[u8; AES256_KEY_SIZE],
        _iv: &[u8; AES_BLOCK_SIZE],
        _page: &mut [u8; PAGE_SIZE],
    ) {
        unavailable()
    }

    fn aes256_cbc_decrypt(
        &mut self,
        _key: &[u8; AES256_KEY_SIZE],
        _iv: &[u8; AES_BLOCK_SIZE],
        _page: &mut [u8; PAGE_SIZE],
    ) {
        unavailable()
    }

    fn random(&mut self, _buf: &mut [u8]) {
        unavailable()
    }

    fn device_seed(&mut self, _seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        Err(SeedUnavailable)
    }

    fn manifest_verify(&mut self, _manifest: &[u8], _signature: &[u8]) -> GsBool {
        GsBool::FALSE
    }

    fn exchange(&mut self, _request: &[u8], _response: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError)
    }
}
