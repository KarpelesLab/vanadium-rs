// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A software [`Platform`] for hosted targets, and its in-process
//! transport.
//!
//! [`SoftwarePlatform`] is the port of upstream's `vm/platforms/std/`: the
//! device side of a simulation. Its primitives are those of the
//! `purecrypto` crate, where upstream ships its own. Its keystore is
//! [`test_keys`](crate::test_keys): fixed and public.
//!
//! The host is whatever implements [`Transport`]: a
//! [`PageServer`](crate::server::PageServer), or a closure wrapped by
//! [`from_fn`].

use glitchshield::GsBool;
use purecrypto::cipher::{Aes256, Cbc};
use purecrypto::hash::{Digest, Hmac, Sha256};
use purecrypto::rng::{HmacDrbg, OsRng, RngCore};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};

use crate::test_keys::{TEST_APP_HMAC_SEED, test_verify_manifest};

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

/// The host, as the device reaches it: one synchronous exchange at a time.
///
/// This is [`Platform::exchange`] on its own, so that a platform can be
/// connected to any host. An implementation writes the reply at the start
/// of `response` and returns its length; the platform refuses a length
/// that is more than `response` holds.
pub trait Transport {
    /// Answers `request`: see [`Platform::exchange`].
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        (**self).exchange(request, response)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        (**self).exchange(request, response)
    }
}

/// A host that is not there: every exchange is a transport error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Disconnected;

impl Transport for Disconnected {
    fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError)
    }
}

/// A closure as a host: see [`from_fn`].
#[derive(Clone, Copy, Debug)]
pub struct FromFn<F>(F);

/// Makes a host of a closure that takes the request and the buffer of the
/// reply, and returns the length of the reply.
///
/// ```
/// use vanadium_rs::platform::Platform;
/// use vanadium_rs_host::platform::{SoftwarePlatform, from_fn};
///
/// // A host that sends every request back.
/// let echo = from_fn(|request, response| {
///     response[..request.len()].copy_from_slice(request);
///     Ok(request.len())
/// });
/// let mut platform = SoftwarePlatform::with_test_keys(echo);
/// let mut reply = [0; 8];
/// assert_eq!(platform.exchange(&[1, 2, 3], &mut reply), Ok(3));
/// assert_eq!(reply[..3], [1, 2, 3]);
/// ```
pub fn from_fn<F>(host: F) -> FromFn<F>
where
    F: FnMut(&[u8], &mut [u8]) -> Result<usize, TransportError>,
{
    FromFn(host)
}

impl<F> Transport for FromFn<F>
where
    F: FnMut(&[u8], &mut [u8]) -> Result<usize, TransportError>,
{
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        (self.0)(request, response)
    }
}

/// Where the random bytes of a [`SoftwarePlatform`] come from.
enum Random {
    /// The operating system.
    Os,
    /// A generator that gives the same bytes at every run. Boxed: it is
    /// much larger than the other variant.
    Deterministic(Box<HmacDrbg<Sha256>>),
}

/// A software platform: the device of a simulation.
///
/// * SHA-256, HMAC-SHA256 and AES-256-CBC are those of `purecrypto`.
/// * Random bytes come from the operating system, or from a deterministic
///   generator after
///   [`with_deterministic_random`](Self::with_deterministic_random).
/// * The transport is `T`, in the same process.
///
/// # The keys are test keys
///
/// The device seed is [`TEST_APP_HMAC_SEED`] and a manifest is accepted if
/// it carries the stand-in signature of
/// [`test_sign_manifest`](crate::test_keys::test_sign_manifest). Both keys
/// are in the source of this crate: **this platform authenticates nothing
/// against anyone who has read it**. It is for tests and simulation, and
/// its only constructor says so.
///
/// ```
/// use vanadium_rs::platform::Platform;
/// use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform};
/// use vanadium_rs_host::test_keys::test_sign_manifest;
///
/// let mut device = SoftwarePlatform::with_test_keys(Disconnected);
/// let signature = test_sign_manifest(b"a manifest");
/// device.manifest_verify(b"a manifest", &signature).assert_true();
/// device.manifest_verify(b"another one", &signature).assert_false();
/// ```
pub struct SoftwarePlatform<T> {
    transport: T,
    random: Random,
    /// Whether [`Platform::device_seed`] has a seed to give.
    seed_available: bool,
    /// Number of exchanges asked of the transport so far.
    exchanges: u64,
    /// The text of the debug calls of the guest so far.
    debug: Vec<u8>,
}

impl<T: Transport> SoftwarePlatform<T> {
    /// A platform with the public test keys of
    /// [`test_keys`](crate::test_keys), connected to the host `transport`.
    /// Its random bytes come from the operating system.
    pub fn with_test_keys(transport: T) -> Self {
        Self {
            transport,
            random: Random::Os,
            seed_available: true,
            exchanges: 0,
            debug: Vec::new(),
        }
    }

    /// Makes [`Platform::random`] deterministic: the same `seed` gives the
    /// same bytes at every run, so that a failing test fails again.
    ///
    /// The dynamic keys of the application are then predictable. That is
    /// the point, and one more reason why this platform is for tests.
    pub fn with_deterministic_random(mut self, seed: u64) -> Self {
        let generator = HmacDrbg::new(
            b"vanadium-rs-host: deterministic random for tests",
            &seed.to_le_bytes(),
            &[],
        );
        self.random = Random::Deterministic(Box::new(generator));
        self
    }

    /// Makes [`Platform::device_seed`] fail from now on: a device that was
    /// never provisioned.
    pub fn without_seed(mut self) -> Self {
        self.seed_available = false;
        self
    }

    /// The host that this platform is connected to.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The host that this platform is connected to, to change it between
    /// two exchanges.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Takes the platform apart, and gives its host back.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Number of exchanges that the device asked for so far, failed ones
    /// included.
    pub fn exchanges(&self) -> u64 {
        self.exchanges
    }

    /// What the guest printed with the debug call so far, one call after
    /// the other: bytes of the guest, which need not be text.
    pub fn debug_text(&self) -> &[u8] {
        &self.debug
    }

    /// The same, taken: the next call gives what the guest prints from
    /// now on.
    pub fn take_debug_text(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.debug)
    }
}

impl<T: Transport> Platform for SoftwarePlatform<T> {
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
        match &mut self.random {
            Random::Os => OsRng.fill_bytes(buf),
            Random::Deterministic(generator) => generator.fill_bytes(buf),
        }
    }

    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        match seed {
            Seed::AppHmac if self.seed_available => Ok(TEST_APP_HMAC_SEED),
            _ => Err(SeedUnavailable),
        }
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        test_verify_manifest(manifest, signature)
    }

    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.exchanges = self.exchanges.wrapping_add(1);
        let len = self.transport.exchange(request, response)?;
        // A host that claims more than the buffer holds did not answer.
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

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn platform() -> SoftwarePlatform<Disconnected> {
        SoftwarePlatform::with_test_keys(Disconnected)
    }

    // The known answers of upstream's platform_selftest.c: with these, the
    // platform computes what upstream's std platform computes.

    #[test]
    fn sha256_of_abc() {
        // FIPS 180-4
        let want = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(platform().sha256(&[b"abc"]).as_slice(), want);
        // in segments, and with an empty one
        assert_eq!(platform().sha256(&[b"a", b"", b"bc"]).as_slice(), want);
        assert_eq!(sha256(&[b"ab", b"c"]).as_slice(), want);
    }

    #[test]
    fn sha256_of_nothing() {
        // The root of an empty tree.
        let want = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(platform().sha256(&[]).as_slice(), want);
    }

    #[test]
    fn hmac_sha256_rfc_4231_case_1() {
        let want = hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        let key = [0x0b; 20];
        assert_eq!(
            platform().hmac_sha256(&key, &[b"Hi There"]).as_slice(),
            want
        );
        assert_eq!(
            platform().hmac_sha256(&key, &[b"Hi ", b"There"]).as_slice(),
            want
        );
    }

    #[test]
    fn aes256_fips_197_and_round_trip() {
        let mut platform = platform();
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv = [0; 16];
        // FIPS 197, C.3. With a zero IV, the first CBC block is the ECB
        // block.
        let mut page = [0; PAGE_SIZE];
        page[..16].copy_from_slice(&hex("00112233445566778899aabbccddeeff"));
        let plain = page;
        platform.aes256_cbc_encrypt(&key, &iv, &mut page);
        assert_eq!(&page[..16], hex("8ea2b7ca516745bfeafc49904b496089"));
        // The 15 other blocks are equal in clear and are chained.
        assert_ne!(page[16..32], page[32..48]);
        platform.aes256_cbc_decrypt(&key, &iv, &mut page);
        assert_eq!(page, plain);
    }

    #[test]
    fn aes256_cbc_chains_from_the_iv() {
        let mut platform = platform();
        let key = [7; 32];
        let mut a = [0x11; PAGE_SIZE];
        let mut b = a;
        platform.aes256_cbc_encrypt(&key, &[0; 16], &mut a);
        platform.aes256_cbc_encrypt(&key, &[1; 16], &mut b);
        assert_ne!(a[..16], b[..16]);
        platform.aes256_cbc_decrypt(&key, &[1; 16], &mut b);
        assert_eq!(b, [0x11; PAGE_SIZE]);
    }

    #[test]
    fn the_seed_is_the_test_seed() {
        assert_eq!(
            platform().device_seed(Seed::AppHmac),
            Ok(TEST_APP_HMAC_SEED)
        );
        assert_eq!(
            platform().without_seed().device_seed(Seed::AppHmac),
            Err(SeedUnavailable)
        );
    }

    #[test]
    fn the_manifest_is_verified_with_the_test_key() {
        let signature = crate::test_keys::test_sign_manifest(b"manifest");
        let mut platform = platform();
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
    fn os_random_fills_the_buffer() {
        let mut platform = platform();
        let (mut a, mut b) = ([0; 64], [0; 64]);
        platform.random(&mut a);
        platform.random(&mut b);
        assert_ne!(a, [0; 64]);
        assert_ne!(a, b);
        // nothing to fill
        platform.random(&mut []);
    }

    #[test]
    fn deterministic_random_repeats() {
        let draw = |seed| {
            let mut platform = platform().with_deterministic_random(seed);
            let (mut a, mut b) = ([0; 32], [0; 40]);
            platform.random(&mut a);
            platform.random(&mut b);
            (a, b)
        };
        let (a, b) = draw(1);
        assert_ne!(a[..], b[..32], "two draws are two keys");
        assert_eq!(draw(1), (a, b), "the same seed gives the same bytes");
        assert_ne!(draw(2).0, a, "another seed gives other bytes");
    }

    #[test]
    fn an_exchange_goes_to_the_host() {
        let mut platform = SoftwarePlatform::with_test_keys(from_fn(|request, response| {
            response[..request.len()].copy_from_slice(request);
            Ok(request.len())
        }));
        let mut reply = [0; 4];
        assert_eq!(platform.exchange(&[7, 8], &mut reply), Ok(2));
        assert_eq!(reply, [7, 8, 0, 0]);
        assert_eq!(platform.exchanges(), 1);
    }

    #[test]
    fn a_host_that_is_not_there_is_a_transport_error() {
        let mut platform = platform();
        assert_eq!(platform.exchange(&[1], &mut [0; 4]), Err(TransportError));
        assert_eq!(platform.exchanges(), 1);
    }

    #[test]
    fn a_reply_longer_than_the_buffer_is_a_transport_error() {
        let mut platform =
            SoftwarePlatform::with_test_keys(from_fn(|_, response| Ok(response.len() + 1)));
        assert_eq!(platform.exchange(&[1], &mut [0; 4]), Err(TransportError));
    }

    #[test]
    fn the_host_can_be_borrowed_and_taken_back() {
        let mut count = 0;
        let mut host = from_fn(|_: &[u8], _: &mut [u8]| {
            count += 1;
            Ok(0)
        });
        let mut platform = SoftwarePlatform::with_test_keys(&mut host);
        assert_eq!(platform.exchange(&[], &mut []), Ok(0));
        assert_eq!(platform.transport_mut().exchange(&[], &mut []), Ok(0));
        let _ = platform.into_transport();
        assert_eq!(count, 2);

        let boxed: Box<dyn Transport> = Box::new(Disconnected);
        let mut platform = SoftwarePlatform::with_test_keys(boxed);
        assert_eq!(platform.exchange(&[], &mut []), Err(TransportError));
    }
}
