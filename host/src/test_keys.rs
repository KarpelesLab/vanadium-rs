// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The keystore of the simulator: **fixed test keys, published in this
//! file**.
//!
//! Nothing here protects anything. The two keys are the constants of
//! upstream's `vm/platforms/std/platform_keystore.c`, so that a package
//! built here is the one upstream's simulator builds, and a device
//! simulated here accepts upstream's packages.
//!
//! * [`TEST_APP_HMAC_SEED`] stands in for the seed that a real device
//!   generates at first boot and keeps in protected storage.
//! * [`TEST_HSM_KEY`] stands in for the signing key of the HSM. The
//!   "signature" of a manifest is an HMAC-SHA256 under it, where a real
//!   platform verifies an ECDSA signature against a public key. It is a
//!   symmetric key, and it is public: **anyone can sign a manifest that
//!   [`SoftwarePlatform`](crate::platform::SoftwarePlatform) accepts.**
//!
//! Every name of this module says `test` for that reason.

use glitchshield::{GsBool, ct};
use vanadium_rs::platform::{SEED_SIZE, SHA256_SIZE};

use crate::platform::{hmac_sha256, sha256};

/// Size of the stand-in signature of a manifest, in bytes. Upstream's
/// `PLATFORM_MANIFEST_SIG_SIZE`.
pub const TEST_SIGNATURE_SIZE: usize = SHA256_SIZE;

/// The device seed of the simulator, for
/// [`Seed::AppHmac`](vanadium_rs::platform::Seed::AppHmac). **A fixed,
/// public test value**: upstream's `test_app_hmac_seed`.
pub const TEST_APP_HMAC_SEED: [u8; SEED_SIZE] = [0x62; SEED_SIZE];

/// The key of the stand-in for the manifest signature. **A fixed, public
/// test value**: upstream's `test_hsm_key`. Anyone can sign with it.
pub const TEST_HSM_KEY: [u8; 32] = [
    0x1c, 0x6b, 0x54, 0xa5, 0x41, 0x1c, 0xc0, 0x15, 0x4a, 0xba, 0x30, 0x1a, 0x97, 0x0d, 0xa1, 0x16,
    0x05, 0xa5, 0xc6, 0x80, 0x6f, 0x5e, 0x3a, 0x62, 0xde, 0x57, 0x32, 0x4c, 0xd1, 0x4e, 0x63, 0x7a,
];

/// The stand-in signature of a serialized manifest: its HMAC-SHA256 under
/// [`TEST_HSM_KEY`]. Not a signature: whoever can verify it can make it.
///
/// Upstream's `platform_hsm_sim_sign`.
pub fn test_sign_manifest(manifest: &[u8]) -> [u8; TEST_SIGNATURE_SIZE] {
    hmac_sha256(&TEST_HSM_KEY, &[manifest])
}

/// Whether `signature` is the stand-in signature of `manifest`, answered
/// in the hardened domain: the comparison is `glitchshield::ct::eq`, and
/// a signature of another length is refused by it.
///
/// Upstream's `platform_manifest_verify`.
pub fn test_verify_manifest(manifest: &[u8], signature: &[u8]) -> GsBool {
    ct::eq(&test_sign_manifest(manifest), signature)
}

/// The static page-authentication key of the application whose hash is
/// `app_hash`, on the simulated device:
/// `SHA256(TEST_APP_HMAC_SEED ‖ app_hash)`.
///
/// The packager computes the MACs of the provisioned pages under it, in
/// place of the device that computes them when an application is
/// provisioned. Upstream's `derive_static_hmac_key`.
pub fn test_static_page_key(app_hash: &[u8; SHA256_SIZE]) -> [u8; SHA256_SIZE] {
    sha256(&[&TEST_APP_HMAC_SEED, app_hash])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_is_the_hmac_under_the_test_key() {
        let signature = test_sign_manifest(b"manifest");
        assert_eq!(signature, hmac_sha256(&TEST_HSM_KEY, &[b"manifest"]));
        test_verify_manifest(b"manifest", &signature).assert_true();
    }

    #[test]
    fn another_manifest_or_another_signature_is_refused() {
        let signature = test_sign_manifest(b"manifest");
        test_verify_manifest(b"manifesu", &signature).assert_false();
        let mut flipped = signature;
        flipped[31] ^= 0x80;
        test_verify_manifest(b"manifest", &flipped).assert_false();
    }

    #[test]
    fn a_signature_of_another_length_is_refused() {
        let signature = test_sign_manifest(b"manifest");
        test_verify_manifest(b"manifest", &signature[..31]).assert_false();
        let mut longer = signature.to_vec();
        longer.push(0);
        test_verify_manifest(b"manifest", &longer).assert_false();
        test_verify_manifest(b"manifest", &[]).assert_false();
    }

    #[test]
    fn the_static_key_is_the_hash_of_seed_and_app_hash() {
        let app_hash = [0x5a; SHA256_SIZE];
        let mut input = TEST_APP_HMAC_SEED.to_vec();
        input.extend(app_hash);
        assert_eq!(test_static_page_key(&app_hash), sha256(&[&input]));
    }
}
