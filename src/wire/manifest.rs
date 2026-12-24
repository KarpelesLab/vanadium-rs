// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The manifest of an application.

use super::{Reader, WireError, Writer};
use crate::platform::SHA256_SIZE;
use crate::proof::Entry;

/// The version of the manifest format that upstream defines.
pub const MANIFEST_VERSION: u32 = 1;

/// Size of the name field of the manifest, in bytes.
pub const MANIFEST_NAME_SIZE: usize = 32;

/// Size of the version string field of the manifest, in bytes.
pub const MANIFEST_VERSION_STRING_SIZE: usize = 16;

/// Number of sections of guest memory.
pub const SECTION_COUNT: usize = 3;

/// Size of the serialized manifest, in bytes.
pub const MANIFEST_SIZE: usize = 4
    + MANIFEST_NAME_SIZE
    + MANIFEST_VERSION_STRING_SIZE
    + SHA256_SIZE
    + 4
    + 4
    + SECTION_COUNT * Section::SIZE
    + SHA256_SIZE
    + 4
    + Entry::SIZE;

/// One of the three sections of guest memory.
///
/// The manifest has these three, [`SECTION_COUNT`] of them: a fourth is
/// another format of the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionId {
    /// The code: read-only, its pages are never committed.
    Code,
    /// The stack: writeable.
    Stack,
    /// The data, which contains the heap: writeable.
    Data,
}

impl SectionId {
    /// The sections, in the order in which the manifest lists them.
    pub const ALL: [Self; SECTION_COUNT] = [Self::Code, Self::Stack, Self::Data];
}

/// The addresses of a section: from `start`, included, to `end`, excluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    /// First address of the section.
    pub start: u32,
    /// First address after the section.
    pub end: u32,
}

impl Section {
    /// Size of a serialized section, in bytes.
    pub const SIZE: usize = 8;

    /// The section from `start`, included, to `end`, excluded.
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    /// Serializes the section: `start ‖ end`, both little-endian.
    pub const fn to_bytes(self) -> [u8; Self::SIZE] {
        let [s0, s1, s2, s3] = self.start.to_le_bytes();
        let [e0, e1, e2, e3] = self.end.to_le_bytes();
        [s0, s1, s2, s3, e0, e1, e2, e3]
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            start: reader.u32()?,
            end: reader.u32()?,
        })
    }
}

/// The manifest of an application: what is signed when the application is
/// provisioned for a device, and the root of trust of everything it
/// carries.
///
/// The host serves it in reply to a
/// [manifest request](super::manifest_request). The signature is over its
/// [`MANIFEST_SIZE`] serialized bytes, and is checked on those bytes by
/// [`Platform::manifest_verify`](crate::platform::Platform::manifest_verify).
///
/// Port of upstream's `struct manifest_s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Version of the manifest format: [`MANIFEST_VERSION`] is the only
    /// one defined.
    pub manifest_version: u32,
    /// Name of the application. Upstream's tools write a C string, padded
    /// with zeros.
    pub name: [u8; MANIFEST_NAME_SIZE],
    /// Version of the application, as a C string padded with zeros.
    pub version: [u8; MANIFEST_VERSION_STRING_SIZE],
    /// Hash of the application. The static page-authentication key is
    /// derived from it.
    pub app_hash: [u8; SHA256_SIZE],
    /// Entry point: the program counter at start.
    pub pc: u32,
    /// End of the provisioned data, in the data section. The pages from
    /// there to the end of the section are the heap: the device creates
    /// them.
    pub bss: u32,
    /// The code section.
    pub code: Section,
    /// The stack section. Its end is the initial stack pointer.
    pub stack: Section,
    /// The data section.
    pub data: Section,
    /// Root of the anti-replay tree of the application as provisioned.
    pub tree_root: [u8; SHA256_SIZE],
    /// Number of entries of the anti-replay tree as provisioned.
    pub tree_size: u32,
    /// Last entry of the anti-replay tree as provisioned. It means nothing
    /// when the tree is empty.
    pub last_entry: Entry,
}

impl Manifest {
    /// Parses a serialized manifest: exactly [`MANIFEST_SIZE`] bytes, or
    /// [`WireError::Length`]. This is what upstream accepts.
    ///
    /// Any content parses. Whether the version is known and the sections
    /// are aligned, ordered and consistent with `bss` is judged
    /// afterwards, on the parsed value and in the hardened domain; and
    /// nothing in it is to be trusted before the signature of `bytes` is
    /// verified.
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        let manifest = Self {
            manifest_version: reader.u32()?,
            name: *reader.array()?,
            version: *reader.array()?,
            app_hash: *reader.array()?,
            pc: reader.u32()?,
            bss: reader.u32()?,
            // In the order of `SectionId::ALL`.
            code: Section::read(&mut reader)?,
            stack: Section::read(&mut reader)?,
            data: Section::read(&mut reader)?,
            tree_root: *reader.array()?,
            tree_size: reader.u32()?,
            last_entry: Entry::from_bytes(*reader.array()?),
        };
        reader.end()?;
        Ok(manifest)
    }

    /// Serializes the manifest. These are the bytes that are signed.
    pub fn to_bytes(&self) -> [u8; MANIFEST_SIZE] {
        let fields: [&[u8]; 12] = [
            &self.manifest_version.to_le_bytes(),
            &self.name,
            &self.version,
            &self.app_hash,
            &self.pc.to_le_bytes(),
            &self.bss.to_le_bytes(),
            // In the order of `SectionId::ALL`.
            &self.code.to_bytes(),
            &self.stack.to_bytes(),
            &self.data.to_bytes(),
            &self.tree_root,
            &self.tree_size.to_le_bytes(),
            &self.last_entry.to_bytes(),
        ];
        // Every byte is written: the fields are `MANIFEST_SIZE` bytes in
        // all, which the tests check against upstream's bytes.
        let mut bytes = [0; MANIFEST_SIZE];
        let fields = fields.iter().flat_map(|field| field.iter());
        for (to, from) in bytes.iter_mut().zip(fields) {
            *to = *from;
        }
        bytes
    }

    /// Host side: writes the reply to a manifest request at the start of
    /// `out`, and returns its length, [`MANIFEST_SIZE`].
    ///
    /// [`WireError::Buffer`] if `out` is too small.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut writer = Writer::new(out);
        writer.put(&self.to_bytes())?;
        Ok(writer.len())
    }

    /// The bounds of the section `id`.
    pub const fn section(&self, id: SectionId) -> Section {
        match id {
            SectionId::Code => self.code,
            SectionId::Stack => self.stack,
            SectionId::Data => self.data,
        }
    }
}
