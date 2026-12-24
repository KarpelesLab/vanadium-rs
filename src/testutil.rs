// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Test support: a software [`Platform`], for the unit tests of this crate.
//!
//! The keys are the fixed test values of upstream's
//! `vm/platforms/std/platform_keystore.c`, so that what a test computes
//! here can be compared with what upstream's simulator computes.

use std::boxed::Box;
use std::sync::Once;
use std::vec::Vec;

use glitchshield::{GsBool, ct, set_glitch_handler};
use purecrypto::cipher::{Aes256, Cbc};
use purecrypto::hash::{Digest, Hmac, Sha256};

use crate::PAGE_SIZE;
use crate::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};

/// Makes a detection of the `glitchshield` crate a panic, for every test
/// of the crate: a detection that a test does not expect must fail it,
/// and one that it expects must be visible to `should_panic`.
///
/// It is one handler, registered once for the whole test program. The
/// tests run in threads, and a detection in one of them while another one
/// replaces the handler by a different one may find half of each: it
/// then calls neither, and does not return.
pub fn panic_on_glitch() {
    static REGISTERED: Once = Once::new();
    REGISTERED.call_once(|| set_glitch_handler(|reason| panic!("glitch: {reason:?}")));
}

/// Stand-in for the device's seed of [`Seed::AppHmac`].
pub const TEST_APP_HMAC_SEED: [u8; SEED_SIZE] = [0x62; SEED_SIZE];

/// Key of the stand-in for the manifest signature: HMAC-SHA256 instead of
/// ECDSA. Anyone who has it can sign.
pub const TEST_HSM_KEY: [u8; 32] = [
    0x1c, 0x6b, 0x54, 0xa5, 0x41, 0x1c, 0xc0, 0x15, 0x4a, 0xba, 0x30, 0x1a, 0x97, 0x0d, 0xa1, 0x16,
    0x05, 0xa5, 0xc6, 0x80, 0x6f, 0x5e, 0x3a, 0x62, 0xde, 0x57, 0x32, 0x4c, 0xd1, 0x4e, 0x63, 0x7a,
];

/// The host of a [`TestPlatform`]: takes a request, writes the reply and
/// returns its length.
pub type Host = Box<dyn FnMut(&[u8], &mut [u8]) -> Result<usize, TransportError>>;

/// SHA-256 of the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// HMAC-SHA256, under `key`, of the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
    let mut mac = Hmac::<Sha256>::new(key);
    for part in parts {
        mac.update(part);
    }
    mac.finalize()
}

/// The stand-in signature of `manifest` that [`TestPlatform`] accepts.
pub fn sign_manifest(manifest: &[u8]) -> [u8; SHA256_SIZE] {
    hmac_sha256(&TEST_HSM_KEY, &[manifest])
}

/// A software platform with fixed keys and a deterministic "random"
/// generator. For tests only.
pub struct TestPlatform {
    host: Option<Host>,
    seed_available: bool,
    random_counter: u64,
    /// Number of exchanges with the host so far.
    pub exchanges: usize,
    /// The text of the debug calls so far, one call after the other.
    pub debug: Vec<u8>,
}

impl TestPlatform {
    /// A platform without a host: every exchange is a transport error.
    pub fn new() -> Self {
        Self {
            host: None,
            seed_available: true,
            random_counter: 0,
            exchanges: 0,
            debug: Vec::new(),
        }
    }

    /// A platform whose exchanges are answered by `host`.
    pub fn with_host(
        host: impl FnMut(&[u8], &mut [u8]) -> Result<usize, TransportError> + 'static,
    ) -> Self {
        Self {
            host: Some(Box::new(host)),
            ..Self::new()
        }
    }

    /// Makes [`Platform::device_seed`] fail from now on.
    pub fn without_seed(mut self) -> Self {
        self.seed_available = false;
        self
    }
}

impl Default for TestPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for TestPlatform {
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        sha256(parts)
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        hmac_sha256(key, parts)
    }

    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        Cbc::new(Aes256::new(key), iv)
            .encrypt(page)
            .expect("a page is a whole number of blocks");
    }

    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        Cbc::new(Aes256::new(key), iv)
            .decrypt(page)
            .expect("a page is a whole number of blocks");
    }

    fn random(&mut self, buf: &mut [u8]) {
        // Deterministic, so that a failing test fails again: SHA-256 of a
        // counter, block after block.
        for chunk in buf.chunks_mut(SHA256_SIZE) {
            let block = sha256(&[b"TestPlatform::random", &self.random_counter.to_le_bytes()]);
            self.random_counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        match seed {
            Seed::AppHmac if self.seed_available => Ok(TEST_APP_HMAC_SEED),
            _ => Err(SeedUnavailable),
        }
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        ct::eq(&sign_manifest(manifest), signature)
    }

    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.exchanges += 1;
        let host = self.host.as_mut().ok_or(TransportError)?;
        let len = host(request, response)?;
        if len > response.len() {
            return Err(TransportError);
        }
        Ok(len)
    }

    fn debug(&mut self, text: &[u8]) {
        self.debug.extend_from_slice(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // The same known answers as upstream's platform_selftest.c: if these
    // hold, the test platform computes what upstream's std platform does.

    #[test]
    fn sha256_abc() {
        // FIPS 180-4
        assert_eq!(
            sha256(&[b"a", b"bc"]).as_slice(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case_1() {
        assert_eq!(
            hmac_sha256(&[0x0b; 20], &[b"Hi ", b"There"]).as_slice(),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
    }

    #[test]
    fn aes256_cbc_round_trip_and_known_answer() {
        let mut platform = TestPlatform::new();
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv = [0u8; 16];
        // FIPS 197 C.3: with a zero IV, the first CBC block is the ECB one.
        let mut page = [0u8; PAGE_SIZE];
        page[..16].copy_from_slice(&hex("00112233445566778899aabbccddeeff"));
        let plain = page;
        platform.aes256_cbc_encrypt(&key, &iv, &mut page);
        assert_eq!(&page[..16], hex("8ea2b7ca516745bfeafc49904b496089"));
        assert_ne!(page[16..32], page[32..48], "chained, not ECB");
        platform.aes256_cbc_decrypt(&key, &iv, &mut page);
        assert_eq!(page, plain);
    }

    #[test]
    fn manifest_signature() {
        let mut platform = TestPlatform::new();
        let signature = sign_manifest(b"manifest");
        platform
            .manifest_verify(b"manifest", &signature)
            .assert_true();
        platform
            .manifest_verify(b"manifesu", &signature)
            .assert_false();
        platform
            .manifest_verify(b"manifest", &signature[..31])
            .assert_false();
    }

    #[test]
    fn seed_random_and_exchange() {
        let mut platform = TestPlatform::new();
        assert_eq!(platform.device_seed(Seed::AppHmac), Ok(TEST_APP_HMAC_SEED));
        let (mut a, mut b) = ([0u8; 40], [0u8; 40]);
        platform.random(&mut a);
        platform.random(&mut b);
        assert_ne!(a, b);
        assert_eq!(platform.exchange(&[1], &mut a), Err(TransportError));

        let mut platform = TestPlatform::with_host(|request, response| {
            response[..request.len()].copy_from_slice(request);
            Ok(request.len())
        })
        .without_seed();
        assert_eq!(platform.device_seed(Seed::AppHmac), Err(SeedUnavailable));
        assert_eq!(platform.exchange(&[7, 8], &mut a), Ok(2));
        assert_eq!(a[..2], [7, 8]);
        assert_eq!(platform.exchanges, 1);
    }
}
