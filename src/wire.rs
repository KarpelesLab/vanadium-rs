// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The wire format: the signed manifest, and the messages exchanged with
//! the untrusted host.
//!
//! The device sends a request and the host answers it, one exchange at a
//! time ([`Platform::exchange`](crate::platform::Platform::exchange)). A
//! request starts with a 16-bit [`Command`]. A response has no header: its
//! layout follows from the request it answers. Integers are little-endian
//! and nothing is padded.
//!
//! The types are the port of the structs of upstream's `vm/src/stream.h`.
//! Upstream casts packed structs, which is right on a little-endian machine
//! only; here every field is read and written explicitly.
//!
//! # No copy of a page
//!
//! The device has about 10 KB of RAM. A parsed message borrows the bytes
//! it was parsed from, and the two large requests are built in place in a
//! buffer of the caller: [`CommitRequest`] and [`SendRequest`]. Nothing
//! here allocates.
//!
//! # What a parser decides
//!
//! Whether the bytes have the shape of the message, and nothing else.
//! Every length check is exact, and a parser returns a [`WireError`] on
//! any input of any length: it never panics.
//!
//! A message that parses is not a message to trust. The MAC of a page, its
//! counter, its proof and the content of the manifest are judged
//! afterwards, in the hardened domain, on the parsed values. A refusal
//! here is not a security decision, which is why nothing in this module is
//! hardened.

use crate::PAGE_SIZE;
use crate::platform::SHA256_SIZE;
use crate::proof::{Entry, MAX_PROOF_SIZE};

mod manifest;
mod request;

pub use manifest::{
    MANIFEST_NAME_SIZE, MANIFEST_SIZE, MANIFEST_VERSION, MANIFEST_VERSION_STRING_SIZE, Manifest,
    SECTION_COUNT, Section, SectionId,
};
pub use request::{
    Command, CommitRequest, Request, SendRequest, exit_request, fatal_request, manifest_request,
    page_request, recv_request,
};

/// Size of the command id that starts every request, in bytes.
pub const COMMAND_SIZE: usize = 2;

/// Size of a page request: the command and the address of the page.
pub const PAGE_REQUEST_SIZE: usize = COMMAND_SIZE + 4;

/// Size of a commit request: the command, the address and the new counter
/// of the page, its ciphertext and its MAC.
pub const COMMIT_REQUEST_SIZE: usize = COMMAND_SIZE + Entry::SIZE + PAGE_SIZE + SHA256_SIZE;

/// Size of what precedes the data in a send request: the command and the
/// 32-bit size of the data.
pub const SEND_REQUEST_HEADER_SIZE: usize = COMMAND_SIZE + 4;

/// Most bytes that one send request carries.
pub const SEND_MAX_SIZE: usize = 512;

/// Size of the largest send request.
pub const SEND_REQUEST_MAX_SIZE: usize = SEND_REQUEST_HEADER_SIZE + SEND_MAX_SIZE;

/// Size of a receive request: the command and the 16-bit maximum size of
/// the reply.
pub const RECV_REQUEST_SIZE: usize = COMMAND_SIZE + 2;

/// Size of an exit request: the command and the 32-bit exit code.
pub const EXIT_REQUEST_SIZE: usize = COMMAND_SIZE + 4;

/// Size of a fatal request: the command alone.
pub const FATAL_REQUEST_SIZE: usize = COMMAND_SIZE;

/// Size of a manifest request: the command alone.
pub const MANIFEST_REQUEST_SIZE: usize = COMMAND_SIZE;

/// Size of the largest request, which is the largest send request.
pub const MAX_REQUEST_SIZE: usize = SEND_REQUEST_MAX_SIZE;

/// Size of the reply to a page request, without the proof that follows it
/// for a writeable page: the data, the counter and the MAC.
pub const PAGE_RESPONSE_SIZE: usize = PAGE_SIZE + 4 + SHA256_SIZE;

/// Size of the largest response: a page followed by the largest proof.
///
/// This is the size of the buffer that the device needs for
/// [`Platform::exchange`](crate::platform::Platform::exchange).
pub const MAX_RESPONSE_SIZE: usize = PAGE_RESPONSE_SIZE + MAX_PROOF_SIZE;

/// Why a message was refused, or could not be built.
///
/// This is about the shape of the bytes only: see the
/// [module documentation](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// The message does not have the length that its layout requires, or
    /// carries more than its layout allows.
    Length,
    /// The request does not start with a command of the protocol.
    Command,
    /// The proof is not a count byte followed by exactly that many nodes,
    /// or has more than [`MAX_PROOF_NODES`](crate::proof::MAX_PROOF_NODES).
    Proof,
    /// The buffer given to a builder does not have the size it needs.
    Buffer,
}

/// Reads a message field by field. Asking for more bytes than are left is
/// [`WireError::Length`].
struct Reader<'a> {
    /// What has not been read yet.
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], WireError> {
        let (head, rest) = self.bytes.split_first_chunk().ok_or(WireError::Length)?;
        self.bytes = rest;
        Ok(head)
    }

    /// The next two bytes, as a little-endian integer.
    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(*self.array()?))
    }

    /// The next four bytes, as a little-endian integer.
    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(*self.array()?))
    }

    /// Everything that has not been read.
    fn rest(self) -> &'a [u8] {
        self.bytes
    }

    /// Checks that everything has been read.
    fn end(self) -> Result<(), WireError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(WireError::Length)
        }
    }
}

/// Writes a message field by field at the start of a buffer. Writing past
/// the end of the buffer is [`WireError::Buffer`].
#[derive(Debug)]
struct Writer<'a> {
    buf: &'a mut [u8],
    /// Number of bytes written: at most `buf.len()`.
    len: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Appends `bytes`. Nothing is written if they do not all fit.
    fn put(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let end = self.len.checked_add(bytes.len()).ok_or(WireError::Buffer)?;
        let to = self.buf.get_mut(self.len..end).ok_or(WireError::Buffer)?;
        // `to` and `bytes` have the same length. A loop, not
        // `copy_from_slice`, which has a panic for the other case.
        for (to, from) in to.iter_mut().zip(bytes) {
            *to = *from;
        }
        self.len = end;
        Ok(())
    }

    /// Number of bytes written so far.
    fn len(&self) -> usize {
        self.len
    }

    /// Number of bytes that still fit.
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.len)
    }

    /// Whether the buffer is full.
    fn is_full(&self) -> bool {
        self.remaining() == 0
    }

    /// The whole buffer, written or not.
    fn into_buf(self) -> &'a mut [u8] {
        self.buf
    }
}
