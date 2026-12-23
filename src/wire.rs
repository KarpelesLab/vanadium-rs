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
//! | Command | Request | Response |
//! |---|---|---|
//! | [`RequestPage`](Command::RequestPage) | [`page_request`] | [`PageResponse`]; for a page of a writeable section, a [`Proof`](crate::proof::Proof) follows |
//! | [`CommitPage`](Command::CommitPage) | [`CommitRequest`] | a [`Proof`](crate::proof::Proof): [`parse_commit_response`] |
//! | [`SendBuffer`](Command::SendBuffer) | [`SendRequest`] | empty: [`parse_empty_response`] |
//! | [`RecvBuffer`](Command::RecvBuffer) | [`recv_request`] | raw bytes: [`parse_recv_response`] |
//! | [`Exit`](Command::Exit) | [`exit_request`] | empty |
//! | [`Fatal`](Command::Fatal) | [`fatal_request`] | empty |
//! | [`RequestManifest`](Command::RequestManifest) | [`manifest_request`] | the manifest: [`Manifest::parse`] |
//!
//! Both ends are here. The device builds requests and parses responses.
//! A host (the simulator, a test) parses requests with [`Request::parse`]
//! and builds responses with [`PageResponse::write_read_only`],
//! [`PageResponse::write_writeable`], [`write_commit_response`],
//! [`write_recv_response`] and [`Manifest::write`].
//!
//! ```
//! use vanadium_rs::wire::{PAGE_RESPONSE_SIZE, PageResponse, Request, page_request};
//!
//! // The device asks for a page of the code section.
//! let request = page_request(0x0001_0000);
//!
//! // The host finds out what is asked, and builds the reply.
//! assert_eq!(
//!     Request::parse(&request)?,
//!     Request::RequestPage { addr: 0x0001_0000 }
//! );
//! let stored = PageResponse {
//!     data: &[0x13; 256],
//!     counter: 0,
//!     mac: &[0xaa; 32],
//! };
//! let mut reply = [0; PAGE_RESPONSE_SIZE];
//! let len = stored.write_read_only(&mut reply)?;
//!
//! // The device takes the reply apart. It has not verified anything yet.
//! let page = PageResponse::parse_read_only(&reply[..len])?;
//! assert_eq!(page, stored);
//! # Ok::<(), vanadium_rs::wire::WireError>(())
//! ```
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
//!
//! # Stricter than upstream
//!
//! Where upstream's parser accepts more than upstream's own honest peer
//! sends, the parser here accepts only what the peer sends:
//!
//! * [`PageResponse::parse_read_only`]: no byte after the 292 of the page.
//! * [`parse_recv_response`]: no more bytes than were asked for.
//! * [`parse_empty_response`], for the reply to a send and to an exit:
//!   empty.
//! * [`Request::parse`]: nothing after the command of a manifest request
//!   or of a fatal request, and no send of more than [`SEND_MAX_SIZE`]
//!   bytes.
//!
//! One place is as upstream has it, because it is
//! [`Proof`](crate::proof::Proof)'s: in a proof node, any side byte but
//! `L` is read as the right side, where upstream's host sends `L` or `R`.
//! Such a proof parses, and the builders here write `R` for that node.

use crate::PAGE_SIZE;
use crate::platform::SHA256_SIZE;
use crate::proof::{Entry, MAX_PROOF_SIZE};

mod manifest;
mod request;
mod response;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use manifest::{
    MANIFEST_NAME_SIZE, MANIFEST_SIZE, MANIFEST_VERSION, MANIFEST_VERSION_STRING_SIZE, Manifest,
    SECTION_COUNT, Section, SectionId,
};
pub use request::{
    Command, CommitRequest, Request, SendRequest, exit_request, fatal_request, manifest_request,
    page_request, recv_request,
};
pub use response::{
    PageResponse, parse_commit_response, parse_empty_response, parse_recv_response,
    write_commit_response, write_recv_response,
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

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Length => "the message does not have the length of its layout",
            Self::Command => "the request does not start with a command of the protocol",
            Self::Proof => "the proof is not well formed",
            Self::Buffer => "the buffer does not have the size that the message needs",
        })
    }
}

impl core::error::Error for WireError {}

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

    /// Changes the byte written at `index`.
    fn patch(&mut self, index: usize, byte: u8) -> Result<(), WireError> {
        if index >= self.len {
            return Err(WireError::Buffer);
        }
        *self.buf.get_mut(index).ok_or(WireError::Buffer)? = byte;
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
