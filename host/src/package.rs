// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The HSM role: building and signing an application package.
//!
//! From the code and the initialized data of an application
//! ([`AppSpec`]), [`Package::build`] makes what a host needs to serve it
//! and what a device needs to trust it:
//!
//! * the pages of 256 bytes, each with its MAC under the static key of
//!   the application on the device,
//!   [`test_static_page_key`];
//! * the anti-replay tree over the writeable pages, all at counter 0;
//! * the manifest, which carries the root of that tree, and its
//!   signature.
//!
//! This is the port of `hsm_sim_create` of upstream's
//! `vm/platforms/std/hsm_sim.c`, and a package is byte for byte the one
//! that upstream builds from the same specification.
//!
//! # The keys are test keys
//!
//! The package is "signed" with
//! [`test_sign_manifest`], under a
//! key that is public. See [`test_keys`](crate::test_keys).

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::SHA256_SIZE;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{
    MANIFEST_NAME_SIZE, MANIFEST_VERSION, MANIFEST_VERSION_STRING_SIZE, Manifest, Section,
};

use crate::platform::{hmac_sha256, sha256};
use crate::test_keys::{TEST_SIGNATURE_SIZE, test_sign_manifest, test_static_page_key};
use crate::tree::Tree;

/// The name that the manifest gets when [`AppSpec::name`] is `None`.
pub const DEFAULT_NAME: &str = "app";

/// The version that the manifest gets when [`AppSpec::version`] is `None`.
pub const DEFAULT_VERSION: &str = "0.1";

/// What an application is made of, as given to the packager.
///
/// Port of upstream's `struct hsm_app_spec`.
///
/// ```
/// use vanadium_rs_host::package::{AppSpec, Package};
///
/// let code = [0x13; 512]; // two pages
/// let spec = AppSpec {
///     name: Some("example"),
///     version: None,
///     entry_point: 0x0001_0000,
///     code_start: 0x0001_0000,
///     code: &code,
///     data_start: 0x0002_0000,
///     data: &[],
///     stack_start: 0x7fff_0000,
///     stack_end: 0x8000_0000,
///     heap_size: 0x1000,
/// };
/// let package = Package::build(&spec)?;
/// assert_eq!(package.pages().len(), 2);
/// assert_eq!(package.manifest().data.end, 0x0002_1000);
/// # Ok::<(), vanadium_rs_host::package::SpecError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppSpec<'a> {
    /// Name of the application, [`DEFAULT_NAME`] if `None`. The manifest
    /// keeps its first 31 bytes, as a C string: what follows a zero byte
    /// is dropped.
    pub name: Option<&'a str>,
    /// Version of the application, [`DEFAULT_VERSION`] if `None`. The
    /// manifest keeps its first 15 bytes, as a C string.
    pub version: Option<&'a str>,
    /// Entry point: the program counter at start.
    pub entry_point: u32,
    /// Address of the code: a multiple of the page size.
    pub code_start: u32,
    /// The code: a whole number of pages, at least one.
    pub code: &'a [u8],
    /// Address of the data section: a multiple of the page size.
    pub data_start: u32,
    /// The initialized data: a whole number of pages, possibly none.
    pub data: &'a [u8],
    /// First address of the stack section.
    pub stack_start: u32,
    /// First address after the stack section, and the initial stack
    /// pointer: a multiple of the page size, above `stack_start`.
    pub stack_end: u32,
    /// Size of the heap: the writeable space that follows the initialized
    /// data in the data section, whose pages the device creates on first
    /// touch. A multiple of the page size.
    pub heap_size: u32,
}

/// Why the packager refused a specification.
///
/// The variants up to [`HeapSize`](Self::HeapSize) are the refusals of
/// upstream's `hsm_sim_create`, in the order in which it checks. Upstream
/// also refuses a specification without a code or a data pointer: a slice
/// is never missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpecError {
    /// There is no code.
    NoCode,
    /// The code is not a whole number of pages.
    CodeLength,
    /// The initialized data is not a whole number of pages.
    DataLength,
    /// The code does not start at a page.
    CodeStart,
    /// The data section does not start at a page.
    DataStart,
    /// The stack section does not end at a page.
    StackEnd,
    /// The stack section is empty: it does not start below its end.
    StackRange,
    /// The heap is not a whole number of pages.
    HeapSize,
    /// The code or the initialized data does not fit in the 32-bit address
    /// space. Upstream has no such refusal: it computes modulo 2^32.
    TooLarge,
}

impl core::fmt::Display for SpecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoCode => "the application has no code",
            Self::CodeLength => "the code is not a whole number of pages",
            Self::DataLength => "the initialized data is not a whole number of pages",
            Self::CodeStart => "the code does not start at a page",
            Self::DataStart => "the data section does not start at a page",
            Self::StackEnd => "the stack section does not end at a page",
            Self::StackRange => "the stack section does not start below its end",
            Self::HeapSize => "the heap is not a whole number of pages",
            Self::TooLarge => "the code or the data does not fit in the address space",
        })
    }
}

impl std::error::Error for SpecError {}

/// A page as the host stores it.
///
/// A page is provisioned at counter 0, in clear, with a MAC under the
/// static key. Once the device has committed it, `data` is ciphertext and
/// `mac` is under a dynamic key that the host never sees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPage {
    /// Address of the page.
    pub addr: u32,
    /// Counter of the stored version: 0 as provisioned.
    pub counter: u32,
    /// The page, as it is served.
    pub data: [u8; PAGE_SIZE],
    /// MAC of `data ‖ addr ‖ counter`.
    pub mac: [u8; SHA256_SIZE],
    /// Whether the page is code: served without a proof, never committed.
    pub read_only: bool,
}

/// An application package: what the HSM role hands to the host, and the
/// signature that the device is started with.
#[derive(Clone, Debug)]
pub struct Package {
    manifest: Manifest,
    signature: [u8; TEST_SIGNATURE_SIZE],
    /// The code pages, then the pages of initialized data.
    pages: Vec<StoredPage>,
    /// Over the pages of initialized data, in order.
    tree: Tree,
}

impl Package {
    /// Builds and signs the package of `spec`.
    ///
    /// The specification is checked as upstream checks it, and nothing
    /// more is asked of it: sections may overlap, the entry point may be
    /// anywhere and an address may wrap around the address space, since
    /// addresses are computed modulo 2^32 as upstream computes them. The
    /// device judges the manifest when it starts the application.
    pub fn build(spec: &AppSpec<'_>) -> Result<Self, SpecError> {
        let page = PAGE_SIZE as u32;
        if spec.code.is_empty() {
            return Err(SpecError::NoCode);
        }
        if !spec.code.len().is_multiple_of(PAGE_SIZE) {
            return Err(SpecError::CodeLength);
        }
        if !spec.data.len().is_multiple_of(PAGE_SIZE) {
            return Err(SpecError::DataLength);
        }
        if !spec.code_start.is_multiple_of(page) {
            return Err(SpecError::CodeStart);
        }
        if !spec.data_start.is_multiple_of(page) {
            return Err(SpecError::DataStart);
        }
        if !spec.stack_end.is_multiple_of(page) {
            return Err(SpecError::StackEnd);
        }
        if spec.stack_start >= spec.stack_end {
            return Err(SpecError::StackRange);
        }
        if !spec.heap_size.is_multiple_of(page) {
            return Err(SpecError::HeapSize);
        }
        let code_len = u32::try_from(spec.code.len()).map_err(|_| SpecError::TooLarge)?;
        let data_len = u32::try_from(spec.data.len()).map_err(|_| SpecError::TooLarge)?;

        let code_end = spec.code_start.wrapping_add(code_len);
        let data_end = spec.data_start.wrapping_add(data_len);

        // The hash of the application covers where it is loaded and all
        // its bytes. The static key is derived from it.
        let app_hash = sha256(&[
            &spec.code_start.to_le_bytes(),
            &code_end.to_le_bytes(),
            &spec.data_start.to_le_bytes(),
            &data_end.to_le_bytes(),
            spec.code,
            spec.data,
        ]);
        let static_key = test_static_page_key(&app_hash);

        // The pages, at counter 0, and the tree over the writeable ones.
        let mut pages = Vec::new();
        let mut tree = Tree::new();
        let (code, _) = spec.code.as_chunks::<PAGE_SIZE>();
        for (addr, data) in addresses(spec.code_start).zip(code) {
            pages.push(provision(&static_key, addr, data, true));
        }
        let (data, _) = spec.data.as_chunks::<PAGE_SIZE>();
        for (addr, data) in addresses(spec.data_start).zip(data) {
            pages.push(provision(&static_key, addr, data, false));
            // Fewer than 2^24 pages, each at its own address.
            tree.insert(Entry::new(addr, 0))
                .map_err(|_| SpecError::TooLarge)?;
        }

        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            name: c_string(spec.name.unwrap_or(DEFAULT_NAME)),
            version: c_string(spec.version.unwrap_or(DEFAULT_VERSION)),
            app_hash,
            pc: spec.entry_point,
            bss: data_end,
            code: Section::new(spec.code_start, code_end),
            stack: Section::new(spec.stack_start, spec.stack_end),
            data: Section::new(spec.data_start, data_end.wrapping_add(spec.heap_size)),
            tree_root: tree.root(),
            tree_size: u32::try_from(tree.len()).map_err(|_| SpecError::TooLarge)?,
            // Zero when there is no entry, as the field is in upstream's
            // manifest.
            last_entry: tree.last().unwrap_or(Entry::new(0, 0)),
        };
        let signature = test_sign_manifest(&manifest.to_bytes());

        Ok(Self {
            manifest,
            signature,
            pages,
            tree,
        })
    }

    /// The manifest. The host serves it; its
    /// [`to_bytes`](Manifest::to_bytes) are what is signed.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The stand-in signature of the manifest, under the public test key:
    /// what the device is given when it starts the application.
    pub fn signature(&self) -> &[u8; TEST_SIGNATURE_SIZE] {
        &self.signature
    }

    /// The pages as provisioned: the code, then the initialized data.
    pub fn pages(&self) -> &[StoredPage] {
        &self.pages
    }

    /// The anti-replay tree as provisioned: one entry at counter 0 for
    /// each page of initialized data. Its root is in the manifest.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Takes the package apart, for the host that serves it.
    pub(crate) fn into_parts(self) -> (Manifest, [u8; TEST_SIGNATURE_SIZE], Vec<StoredPage>, Tree) {
        (self.manifest, self.signature, self.pages, self.tree)
    }
}

/// The addresses of the pages from `start` on, modulo 2^32.
fn addresses(start: u32) -> impl Iterator<Item = u32> {
    core::iter::successors(Some(start), |addr| {
        Some(addr.wrapping_add(PAGE_SIZE as u32))
    })
}

/// A page as the provisioning flow stores it: at counter 0, with its MAC
/// under the static key.
fn provision(
    static_key: &[u8; SHA256_SIZE],
    addr: u32,
    data: &[u8; PAGE_SIZE],
    read_only: bool,
) -> StoredPage {
    StoredPage {
        addr,
        counter: 0,
        data: *data,
        mac: page_mac(static_key, data, Entry::new(addr, 0)),
        read_only,
    }
}

/// MAC of a page: HMAC-SHA256 of `data ‖ addr ‖ counter`.
fn page_mac(key: &[u8; SHA256_SIZE], data: &[u8; PAGE_SIZE], entry: Entry) -> [u8; SHA256_SIZE] {
    hmac_sha256(key, &[data, &entry.to_bytes()])
}

/// A field of `N` bytes that holds `text` as a C string: as much of it as
/// fits before a terminating zero, and zeros to the end. What `snprintf`
/// writes with `%s`.
fn c_string<const N: usize>(text: &str) -> [u8; N] {
    let mut field = [0; N];
    let bytes = text.bytes().take_while(|&byte| byte != 0);
    for (to, from) in field.iter_mut().take(N.saturating_sub(1)).zip(bytes) {
        *to = from;
    }
    field
}

// The two fields that `c_string` fills have the sizes that the manifest
// gives them.
const _: () = assert!(MANIFEST_NAME_SIZE == 32 && MANIFEST_VERSION_STRING_SIZE == 16);

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: [u8; 2 * PAGE_SIZE] = [0x13; 2 * PAGE_SIZE];
    const DATA: [u8; 3 * PAGE_SIZE] = [0xda; 3 * PAGE_SIZE];

    /// A specification that is accepted.
    fn spec() -> AppSpec<'static> {
        AppSpec {
            name: Some("test"),
            version: Some("1.2"),
            entry_point: 0x0001_0004,
            code_start: 0x0001_0000,
            code: &CODE,
            data_start: 0x0002_0000,
            data: &DATA,
            stack_start: 0x7fff_0000,
            stack_end: 0x8000_0000,
            heap_size: 0x400,
        }
    }

    #[test]
    fn the_manifest_describes_the_application() {
        let package = Package::build(&spec()).unwrap();
        let manifest = package.manifest();
        assert_eq!(manifest.manifest_version, 1);
        assert_eq!(&manifest.name[..5], b"test\0");
        assert_eq!(&manifest.version[..4], b"1.2\0");
        assert_eq!(manifest.pc, 0x0001_0004);
        assert_eq!(manifest.code, Section::new(0x0001_0000, 0x0001_0200));
        assert_eq!(manifest.stack, Section::new(0x7fff_0000, 0x8000_0000));
        // the heap follows the initialized data
        assert_eq!(manifest.bss, 0x0002_0300);
        assert_eq!(manifest.data, Section::new(0x0002_0000, 0x0002_0700));
        assert_eq!(manifest.tree_size, 3);
        assert_eq!(manifest.last_entry, Entry::new(0x0002_0200, 0));
        assert_eq!(manifest.tree_root, package.tree().root());
    }

    #[test]
    fn the_app_hash_covers_the_addresses_and_the_bytes() {
        let package = Package::build(&spec()).unwrap();
        let mut input = Vec::new();
        for word in [0x0001_0000u32, 0x0001_0200, 0x0002_0000, 0x0002_0300] {
            input.extend(word.to_le_bytes());
        }
        input.extend(CODE);
        input.extend(DATA);
        assert_eq!(package.manifest().app_hash, sha256(&[&input]));

        // the heap and the stack are not in it
        let other = AppSpec {
            heap_size: 0x800,
            stack_start: 0x7ffe_0000,
            ..spec()
        };
        let other = Package::build(&other).unwrap();
        assert_eq!(other.manifest().app_hash, package.manifest().app_hash);
        // where the code is loaded is
        let moved = AppSpec {
            code_start: 0x0001_0100,
            ..spec()
        };
        let moved = Package::build(&moved).unwrap();
        assert_ne!(moved.manifest().app_hash, package.manifest().app_hash);
    }

    #[test]
    fn the_signature_is_that_of_the_serialized_manifest() {
        let package = Package::build(&spec()).unwrap();
        let bytes = package.manifest().to_bytes();
        assert_eq!(*package.signature(), test_sign_manifest(&bytes));
    }

    #[test]
    fn pages_are_provisioned_at_counter_0_under_the_static_key() {
        let package = Package::build(&spec()).unwrap();
        let key = test_static_page_key(&package.manifest().app_hash);
        let pages = package.pages();
        assert_eq!(pages.len(), 5);
        let expected = [
            (0x0001_0000, true, 0x13),
            (0x0001_0100, true, 0x13),
            (0x0002_0000, false, 0xda),
            (0x0002_0100, false, 0xda),
            (0x0002_0200, false, 0xda),
        ];
        for (page, (addr, read_only, byte)) in pages.iter().zip(expected) {
            assert_eq!(page.addr, addr);
            assert_eq!(page.counter, 0);
            assert_eq!(page.read_only, read_only);
            assert_eq!(page.data, [byte; PAGE_SIZE]);
            let mut input = page.data.to_vec();
            input.extend(addr.to_le_bytes());
            input.extend(0u32.to_le_bytes());
            assert_eq!(page.mac, hmac_sha256(&key, &[&input]));
        }
        // The same data at another address has another MAC.
        assert_ne!(pages[0].mac, pages[1].mac);
    }

    #[test]
    fn the_tree_is_over_the_writeable_pages() {
        let package = Package::build(&spec()).unwrap();
        let entries: Vec<Entry> = (0..3)
            .map(|i| Entry::new(0x0002_0000 + 0x100 * i, 0))
            .collect();
        assert_eq!(package.tree().entries(), entries);
    }

    #[test]
    fn without_initialized_data_the_tree_is_empty() {
        let spec = AppSpec {
            data: &[],
            ..spec()
        };
        let package = Package::build(&spec).unwrap();
        let manifest = package.manifest();
        assert_eq!(manifest.tree_size, 0);
        assert_eq!(manifest.tree_root, sha256(&[]));
        assert_eq!(manifest.last_entry, Entry::new(0, 0));
        assert_eq!(manifest.bss, 0x0002_0000);
        assert_eq!(manifest.data, Section::new(0x0002_0000, 0x0002_0400));
        assert_eq!(package.pages().len(), 2);
    }

    #[test]
    fn names_are_c_strings() {
        let build = |name, version| {
            let spec = AppSpec {
                name,
                version,
                ..spec()
            };
            let package = Package::build(&spec).unwrap();
            (package.manifest().name, package.manifest().version)
        };

        let (name, version) = build(None, None);
        assert_eq!(&name[..4], b"app\0");
        assert_eq!(&version[..4], b"0.1\0");
        assert!(name[4..].iter().all(|&byte| byte == 0));

        // 31 and 15 bytes are kept, and a terminating zero
        let long = "0123456789abcdefghijklmnopqrstuvwxyz";
        let (name, version) = build(Some(long), Some(long));
        assert_eq!(&name[..31], &long.as_bytes()[..31]);
        assert_eq!(name[31], 0);
        assert_eq!(&version[..15], &long.as_bytes()[..15]);
        assert_eq!(version[15], 0);

        // exactly what fits
        let (name, _) = build(Some(&long[..31]), None);
        assert_eq!(&name[..31], &long.as_bytes()[..31]);
        assert_eq!(name[31], 0);

        // empty, and cut at a zero byte as a C string is
        let (name, version) = build(Some(""), Some("1\x002"));
        assert_eq!(name, [0; 32]);
        assert_eq!(&version[..3], b"1\0\0");
    }

    #[test]
    fn each_invalid_specification_is_refused() {
        let refused = |spec: AppSpec<'_>| Package::build(&spec).map(|_| ()).unwrap_err();

        assert_eq!(
            refused(AppSpec {
                code: &[],
                ..spec()
            }),
            SpecError::NoCode
        );
        assert_eq!(
            refused(AppSpec {
                code: &CODE[..PAGE_SIZE + 1],
                ..spec()
            }),
            SpecError::CodeLength
        );
        assert_eq!(
            refused(AppSpec {
                code: &CODE[..PAGE_SIZE - 1],
                ..spec()
            }),
            SpecError::CodeLength
        );
        assert_eq!(
            refused(AppSpec {
                data: &DATA[..1],
                ..spec()
            }),
            SpecError::DataLength
        );
        assert_eq!(
            refused(AppSpec {
                code_start: 0x0001_0001,
                ..spec()
            }),
            SpecError::CodeStart
        );
        assert_eq!(
            refused(AppSpec {
                data_start: 0x0002_00ff,
                ..spec()
            }),
            SpecError::DataStart
        );
        assert_eq!(
            refused(AppSpec {
                stack_end: 0x7fff_fff0,
                ..spec()
            }),
            SpecError::StackEnd
        );
        assert_eq!(
            refused(AppSpec {
                stack_start: 0x8000_0000,
                ..spec()
            }),
            SpecError::StackRange
        );
        assert_eq!(
            refused(AppSpec {
                stack_start: 0x8000_0100,
                ..spec()
            }),
            SpecError::StackRange
        );
        assert_eq!(
            refused(AppSpec {
                heap_size: 0x401,
                ..spec()
            }),
            SpecError::HeapSize
        );
    }

    #[test]
    fn the_first_check_that_fails_is_reported() {
        let spec = AppSpec {
            code: &[],
            data: &DATA[..1],
            code_start: 1,
            data_start: 1,
            stack_start: 9,
            stack_end: 1,
            heap_size: 1,
            ..spec()
        };
        assert_eq!(Package::build(&spec).unwrap_err(), SpecError::NoCode);
        let spec = AppSpec {
            code: &CODE,
            ..spec
        };
        assert_eq!(Package::build(&spec).unwrap_err(), SpecError::DataLength);
    }

    #[test]
    fn what_upstream_accepts_is_accepted() {
        // The stack may start anywhere, the entry point may be anywhere,
        // and the sections may overlap or wrap around: the device judges.
        let spec = AppSpec {
            entry_point: 0xffff_ffff,
            code_start: 0xffff_ff00,
            data_start: 0xffff_ff00,
            stack_start: 0x0000_0001,
            stack_end: 0x0000_0100,
            ..spec()
        };
        let package = Package::build(&spec).unwrap();
        let manifest = package.manifest();
        assert_eq!(manifest.code, Section::new(0xffff_ff00, 0x0000_0100));
        assert_eq!(manifest.bss, 0x0000_0200);
        assert_eq!(manifest.data, Section::new(0xffff_ff00, 0x0000_0600));
        let addrs: Vec<u32> = package.pages().iter().map(|page| page.addr).collect();
        assert_eq!(addrs, [0xffff_ff00, 0, 0xffff_ff00, 0, 0x100]);
    }

    #[test]
    fn errors_are_displayed() {
        assert_eq!(SpecError::NoCode.to_string(), "the application has no code");
    }
}
