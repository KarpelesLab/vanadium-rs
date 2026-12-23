// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The keys of a session.
//!
//! One key authenticates the pages of the package, which never change: it
//! is derived from a seed of the device and from the hash of the
//! application, so that it is the same at every launch and nothing is
//! stored per application. Two keys, drawn at random at each launch,
//! encrypt and authenticate the pages that the VM writes: what was
//! committed during a launch can be neither read nor served again during
//! another.
//!
//! This is the port of upstream's `vm/src/keys.c`.
//!
//! # What "wiped" means here
//!
//! [`Keys::wipe`] overwrites the three keys with zeros, and [`Keys`] does
//! it when it is dropped. Without `unsafe` there is no volatile store: the
//! zeros go through [`core::hint::black_box`], which asks the compiler to
//! keep them and is documented as best effort. Three things are out of
//! its reach whatever the store is:
//!
//! * the copies that the platform makes of a key while it uses it, and
//!   the digest that the derivation returns by value: those are on the
//!   stack of the platform and of the caller;
//! * a value that is moved: the move copies the keys and leaves the old
//!   bytes where they were. The pager derives its keys in place and is
//!   best kept where it was created;
//! * a value that is never dropped: a `static`, a leak, a reset. The
//!   reaction to a detected fault does not come through here either.

use glitchshield::{GsBool, ct};

use crate::platform::{AES256_KEY_SIZE, Platform, SHA256_SIZE, Seed, SeedUnavailable};

/// Size of a page-authentication key, in bytes: that of a digest.
pub(super) const HMAC_KEY_SIZE: usize = SHA256_SIZE;

/// The three keys of a session. 96 bytes.
pub(super) struct Keys {
    /// Authenticates the pages at counter 0, those of the package:
    /// `SHA256(seed ‖ app hash)`. Upstream's `KeyHMAC1`.
    pub(super) hmac_static: [u8; HMAC_KEY_SIZE],
    /// Encrypts the pages that the VM commits. Upstream's `KeyAES2`.
    pub(super) aes_dynamic: [u8; AES256_KEY_SIZE],
    /// Authenticates the pages that the VM commits, whose counter is not
    /// 0. Upstream's `KeyHMAC2`.
    pub(super) hmac_dynamic: [u8; HMAC_KEY_SIZE],
}

impl Keys {
    /// No key: all zeros. Nothing is authenticated with these: the pager
    /// uses its keys only once it is started.
    pub(super) const fn new() -> Self {
        Self {
            hmac_static: [0; HMAC_KEY_SIZE],
            aes_dynamic: [0; AES256_KEY_SIZE],
            hmac_dynamic: [0; HMAC_KEY_SIZE],
        }
    }

    /// Derives the static key of the application whose hash is `app_hash`
    /// and draws the two dynamic keys, in place.
    ///
    /// Without a seed there is no static key that the host cannot
    /// compute: nothing is derived, the keys are left as they were, and
    /// the caller must not go on.
    pub(super) fn derive<P: Platform>(
        &mut self,
        platform: &mut P,
        app_hash: &[u8; SHA256_SIZE],
    ) -> Result<(), SeedUnavailable> {
        let mut seed = platform.device_seed(Seed::AppHmac)?;
        self.hmac_static = platform.sha256(&[&seed, app_hash]);
        erase(&mut seed);

        // In upstream's order: a platform with a deterministic generator
        // gives both implementations the same keys.
        platform.random(&mut self.aes_dynamic);
        platform.random(&mut self.hmac_dynamic);
        Ok(())
    }

    /// Are the three keys there?
    ///
    /// # What `TRUE` has established
    ///
    /// None of the three keys is all zeros, which is what they are before
    /// [`derive`](Self::derive) and after [`wipe`](Self::wipe): each was
    /// written. A derivation that was skipped would otherwise leave keys
    /// that the host knows.
    pub(super) fn present(&self) -> GsBool {
        !ct::eq(&self.hmac_static, &[0; HMAC_KEY_SIZE])
            & !ct::eq(&self.aes_dynamic, &[0; AES256_KEY_SIZE])
            & !ct::eq(&self.hmac_dynamic, &[0; HMAC_KEY_SIZE])
    }

    /// The key under which the MAC of a page served at `counter` is
    /// verified: the static one for a page of the package, the dynamic one
    /// for a page that the VM committed.
    ///
    /// A plain choice, as upstream's: the counter is under the MAC, so the
    /// other key gives another MAC, and the page is refused.
    pub(super) fn verification(&self, counter: u32) -> &[u8; HMAC_KEY_SIZE] {
        if counter == 0 {
            &self.hmac_static
        } else {
            &self.hmac_dynamic
        }
    }

    /// The key under which the MAC of a page that the VM commits is
    /// computed: always the dynamic one. The static key verifies and
    /// never signs: a commit is never at counter 0.
    pub(super) fn commit(&self) -> &[u8; HMAC_KEY_SIZE] {
        &self.hmac_dynamic
    }

    /// The key that encrypts the pages that the VM commits.
    pub(super) fn aes(&self) -> &[u8; AES256_KEY_SIZE] {
        &self.aes_dynamic
    }

    /// Overwrites the keys with zeros: see the
    /// [module documentation](self) for what that guarantees.
    pub(super) fn wipe(&mut self) {
        erase(&mut self.hmac_static);
        erase(&mut self.aes_dynamic);
        erase(&mut self.hmac_dynamic);
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Overwrites `bytes` with zeros, and tells the compiler that they are
/// read afterwards: a store to memory that is about to be released is
/// otherwise one it may remove.
fn erase<const N: usize>(bytes: &mut [u8; N]) {
    *bytes = [0; N];
    core::hint::black_box(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TEST_APP_HMAC_SEED, TestPlatform, sha256};

    #[test]
    fn the_static_key_is_the_hash_of_the_seed_and_the_app_hash() {
        let app_hash = [0x3c; SHA256_SIZE];
        let mut keys = Keys::new();
        keys.derive(&mut TestPlatform::new(), &app_hash).unwrap();
        assert_eq!(keys.hmac_static, sha256(&[&TEST_APP_HMAC_SEED, &app_hash]));
        assert_eq!(keys.verification(0), &keys.hmac_static);
        assert_eq!(keys.present(), GsBool::TRUE);
    }

    #[test]
    fn the_dynamic_keys_are_drawn_at_each_launch() {
        let app_hash = [0x3c; SHA256_SIZE];
        let mut platform = TestPlatform::new();
        let (mut first, mut second) = (Keys::new(), Keys::new());
        first.derive(&mut platform, &app_hash).unwrap();
        second.derive(&mut platform, &app_hash).unwrap();
        // The same application on the same device...
        assert_eq!(first.hmac_static, second.hmac_static);
        // ...with other keys for what it writes.
        assert_ne!(first.aes_dynamic, second.aes_dynamic);
        assert_ne!(first.hmac_dynamic, second.hmac_dynamic);
        assert_ne!(first.aes_dynamic, first.hmac_dynamic);
        for counter in [1, 2, u32::MAX] {
            assert_eq!(first.verification(counter), &first.hmac_dynamic);
        }
        assert_eq!(first.commit(), &first.hmac_dynamic);
        assert_eq!(first.aes(), &first.aes_dynamic);
    }

    #[test]
    fn no_seed_no_key() {
        let mut keys = Keys::new();
        let mut platform = TestPlatform::new().without_seed();
        assert_eq!(
            keys.derive(&mut platform, &[0; SHA256_SIZE]),
            Err(SeedUnavailable)
        );
        // Not even the dynamic ones.
        assert_eq!(keys.aes_dynamic, [0; AES256_KEY_SIZE]);
        assert_eq!(keys.hmac_dynamic, [0; HMAC_KEY_SIZE]);
        assert_eq!(keys.hmac_static, [0; HMAC_KEY_SIZE]);
        assert_eq!(keys.present(), GsBool::FALSE);
    }

    /// One key that was not written is enough for the keys not to be
    /// there.
    #[test]
    fn a_key_of_zeros_is_a_key_that_is_missing() {
        assert_eq!(Keys::new().present(), GsBool::FALSE);
        for missing in 0..3 {
            let mut keys = Keys::new();
            keys.derive(&mut TestPlatform::new(), &[7; SHA256_SIZE])
                .unwrap();
            assert_eq!(keys.present(), GsBool::TRUE);
            match missing {
                0 => keys.hmac_static = [0; HMAC_KEY_SIZE],
                1 => keys.aes_dynamic = [0; AES256_KEY_SIZE],
                _ => keys.hmac_dynamic = [0; HMAC_KEY_SIZE],
            }
            assert_eq!(keys.present(), GsBool::FALSE, "key {missing}");
        }
    }

    #[test]
    fn wipe_leaves_zeros() {
        let mut keys = Keys::new();
        keys.derive(&mut TestPlatform::new(), &[7; SHA256_SIZE])
            .unwrap();
        assert_ne!(keys.hmac_static, [0; HMAC_KEY_SIZE]);
        keys.wipe();
        assert_eq!(keys.hmac_static, [0; HMAC_KEY_SIZE]);
        assert_eq!(keys.aes_dynamic, [0; AES256_KEY_SIZE]);
        assert_eq!(keys.hmac_dynamic, [0; HMAC_KEY_SIZE]);
        assert_eq!(keys.present(), GsBool::FALSE);
    }
}
