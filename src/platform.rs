// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The platform: what the VM core needs from the device it runs on.
//!
//! Everything security-relevant that depends on the device is behind the
//! [`Platform`] trait: the cryptographic primitives, the device keystore,
//! the verification of the manifest signature and the transport to the
//! untrusted host. The core never touches hardware.
//!
//! The trait is the port of upstream's `vm/src/platform.h`.

use glitchshield::GsBool;

use crate::PAGE_SIZE;

/// Size of a SHA-256 digest, and of an HMAC-SHA256 tag, in bytes.
pub const SHA256_SIZE: usize = 32;

/// Size of an AES block, and of a CBC initialization vector, in bytes.
pub const AES_BLOCK_SIZE: usize = 16;

/// Size of an AES-256 key, in bytes.
pub const AES256_KEY_SIZE: usize = 32;

/// Size of a device seed, in bytes.
pub const SEED_SIZE: usize = 32;

/// A per-device seed, see [`Platform::device_seed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Seed {
    /// The seed from which the static page-authentication key of each
    /// application is derived: `SHA256(seed ‖ app hash)`.
    AppHmac,
}

/// The device has no seed to give: see [`Platform::device_seed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedUnavailable;

impl core::fmt::Display for SeedUnavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the device has no seed to give")
    }
}

impl core::error::Error for SeedUnavailable {}

/// The exchange with the host failed: see [`Platform::exchange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportError;

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the exchange with the host failed")
    }
}

impl core::error::Error for TransportError {}

/// What the VM core needs from the device it runs on.
///
/// The methods take `&mut self` because hardware engines and transports
/// are stateful.
///
/// # For implementers
///
/// * The cryptographic primitives must be constant-time in their secret
///   inputs, and are the last line of defence against a fault that lands
///   inside them: the core checks around them, not within. A real device
///   runs them on dedicated hardware or with redundant computation.
/// * Nothing in this trait may panic. A panic on a device is a reset the
///   attacker chose the moment of.
pub trait Platform {
    /// SHA-256 of the concatenation of `parts`.
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE];

    /// HMAC-SHA256, under `key`, of the concatenation of `parts`.
    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE];

    /// Encrypts one page in place with AES-256-CBC, without padding.
    ///
    /// The core derives `iv` from the address and the counter of the page,
    /// so that it is unique per page and per version.
    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    );

    /// Decrypts one page in place with AES-256-CBC, without padding.
    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    );

    /// Fills `buf` with cryptographically secure random bytes.
    ///
    /// The dynamic keys of an application are drawn here at each launch.
    /// A device whose generator fails must not return: predictable keys
    /// are worse than no run.
    fn random(&mut self, buf: &mut [u8]);

    /// Returns a per-device seed, generated once at first boot and kept in
    /// protected storage.
    ///
    /// The core derives per-application secrets from it and does not keep
    /// it. On a real device the seed lives in memory that is wiped when a
    /// glitch is detected.
    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable>;

    /// Verifies the signature of the serialized manifest.
    ///
    /// This is the root of trust of everything the manifest carries: the
    /// entry point, the sections and the initial root of the anti-replay
    /// tree. The answer is a [`GsBool`], so that it is never a single bit
    /// between the verification and the decision the core takes on it.
    /// Compute it in the hardened domain (`glitchshield::ct::eq` on the
    /// final comparison), not from a `bool`.
    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool;

    /// One synchronous exchange with the untrusted host: sends `request`,
    /// writes the reply at the start of `response` and returns its length.
    ///
    /// A reply longer than `response` is a transport error, not a
    /// truncation. The core checks the returned length again, and treats
    /// every byte of the reply as hostile until it is authenticated.
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError>;

    /// The guest has a text for whoever debugs it: the bytes of one debug
    /// call as they are in guest memory, at most
    /// [`DEBUG_MAX_SIZE`](crate::ecall::DEBUG_MAX_SIZE) of them.
    /// Upstream's `printf` in `sys_debug`.
    ///
    /// The streaming VM calls this, and only in a build with the `debug`
    /// feature of this crate. The default drops the text, which is what a
    /// device in the field does. The text is the guest's and is not to be
    /// trusted: it is no string of any encoding.
    fn debug(&mut self, text: &[u8]) {
        let _ = text;
    }
}

/// A platform lent to the VM: the embedder keeps the value, and has it
/// back when the VM is dropped.
impl<P: Platform + ?Sized> Platform for &mut P {
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        (**self).sha256(parts)
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        (**self).hmac_sha256(key, parts)
    }

    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        (**self).aes256_cbc_encrypt(key, iv, page);
    }

    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        (**self).aes256_cbc_decrypt(key, iv, page);
    }

    fn random(&mut self, buf: &mut [u8]) {
        (**self).random(buf);
    }

    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        (**self).device_seed(seed)
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        (**self).manifest_verify(manifest, signature)
    }

    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        (**self).exchange(request, response)
    }

    fn debug(&mut self, text: &[u8]) {
        (**self).debug(text);
    }
}
