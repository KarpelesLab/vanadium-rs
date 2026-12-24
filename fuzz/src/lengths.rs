// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A platform that reports the length that the host claims, whatever the
//! buffer of the device holds.
//!
//! [`Platform::exchange`] returns the length of the reply, and its
//! documentation asks the platform to make a transport error of a reply
//! that is longer than the buffer. [`SoftwarePlatform`] does, and so does
//! the [`PageServer`](vanadium_rs_host::server::PageServer) under it: the
//! device then never sees a length that its buffer does not hold. The
//! pager checks the length again all the same, in each of the six places
//! where it takes a reply, because a platform is code that it does not
//! trust to be right.
//!
//! [`AnyLength`] is the platform that is not right: a
//! [`SoftwarePlatform`] whose exchange returns the length that its host
//! [claimed](Claim), which may be any number. Nothing is written past the
//! buffer: the bytes are those that the host wrote in it, and only the
//! length is a lie. The targets whose host lies use it, so that the six
//! checks are reached.

use std::cell::Cell;
use std::rc::Rc;

use glitchshield::GsBool;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};
use vanadium_rs_host::platform::{SoftwarePlatform, Transport};

/// The length that the host wants the device to be told for the exchange
/// in progress: set by the host while it answers, taken by the platform
/// when the exchange returns. `None` leaves the answer of the
/// [`SoftwarePlatform`] as it is.
pub type Claim = Rc<Cell<Option<usize>>>;

/// A [`SoftwarePlatform`] that reports the length that its host claims:
/// see the [module documentation](self).
pub struct AnyLength<T> {
    platform: SoftwarePlatform<T>,
    claim: Claim,
}

impl<T: Transport> AnyLength<T> {
    /// `platform`, with an exchange that returns what `claim` holds when
    /// it holds something.
    pub fn new(platform: SoftwarePlatform<T>, claim: Claim) -> Self {
        Self { platform, claim }
    }

    /// The platform underneath: its host, its counts, the text of the
    /// debug calls.
    pub fn software(&self) -> &SoftwarePlatform<T> {
        &self.platform
    }

    /// The platform underneath, to change its host between two exchanges.
    pub fn software_mut(&mut self) -> &mut SoftwarePlatform<T> {
        &mut self.platform
    }
}

impl<T: Transport> Platform for AnyLength<T> {
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        self.platform.sha256(parts)
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        self.platform.hmac_sha256(key, parts)
    }

    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        self.platform.aes256_cbc_encrypt(key, iv, page);
    }

    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        self.platform.aes256_cbc_decrypt(key, iv, page);
    }

    fn random(&mut self, buf: &mut [u8]) {
        self.platform.random(buf);
    }

    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        self.platform.device_seed(seed)
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        self.platform.manifest_verify(manifest, signature)
    }

    /// The exchange of the platform underneath, and then the length that
    /// the host claimed, if it claimed one: longer than `response` or
    /// not, it is returned as it is.
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.claim.set(None);
        let answered = self.platform.exchange(request, response);
        match self.claim.take() {
            Some(len) => Ok(len),
            None => answered,
        }
    }

    fn debug(&mut self, text: &[u8]) {
        self.platform.debug(text);
    }
}
