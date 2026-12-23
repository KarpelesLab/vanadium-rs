// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Responses: built by the host, parsed by the device.

use super::{Reader, WireError, Writer};
use crate::PAGE_SIZE;
use crate::platform::SHA256_SIZE;
use crate::proof::{Entry, MAX_PROOF_NODES, Proof, ProofNode, Side};

/// The reply to a page request: the page as the host stores it, the
/// counter of that version and its MAC.
///
/// For a page of a writeable section, a proof follows on the wire: see
/// [`parse_writeable`](Self::parse_writeable).
///
/// Nothing here is authenticated yet. The MAC covers
/// `data ‖ addr ‖ counter`, where `addr` is the address that the device
/// asked for: [`entry`](Self::entry) gives the last two. The data is to be
/// decrypted, when the counter is not 0, only after the MAC and the proof
/// have been verified.
///
/// Port of upstream's `struct page_response_s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageResponse<'a> {
    /// The page: plain if `counter` is 0, encrypted otherwise.
    pub data: &'a [u8; PAGE_SIZE],
    /// Counter of this version of the page: 0 as provisioned.
    pub counter: u32,
    /// MAC of the page.
    pub mac: &'a [u8; SHA256_SIZE],
}

impl<'a> PageResponse<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, WireError> {
        Ok(Self {
            data: reader.array()?,
            counter: reader.u32()?,
            mac: reader.array()?,
        })
    }

    fn put(&self, writer: &mut Writer<'_>) -> Result<(), WireError> {
        writer.put(self.data)?;
        writer.put(&self.counter.to_le_bytes())?;
        writer.put(self.mac)
    }

    /// Parses the reply to the request for a page of the read-only
    /// section: exactly
    /// [`PAGE_RESPONSE_SIZE`](super::PAGE_RESPONSE_SIZE) bytes, or
    /// [`WireError::Length`].
    ///
    /// Stricter than upstream, which takes the first 292 bytes of a longer
    /// reply and ignores the rest. Upstream's host sends exactly 292.
    pub fn parse_read_only(bytes: &'a [u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        let page = Self::read(&mut reader)?;
        reader.end()?;
        Ok(page)
    }

    /// Parses the reply to the request for a page of a writeable section:
    /// [`PAGE_RESPONSE_SIZE`](super::PAGE_RESPONSE_SIZE) bytes, then the
    /// proof that the entry of the page is in the anti-replay tree.
    ///
    /// [`WireError::Length`] if the reply is shorter than the page;
    /// [`WireError::Proof`] if what follows is not a count byte and
    /// exactly that many nodes, at most
    /// [`MAX_PROOF_NODES`]. This is what upstream accepts.
    pub fn parse_writeable(bytes: &'a [u8]) -> Result<(Self, Proof<'a>), WireError> {
        let mut reader = Reader::new(bytes);
        let page = Self::read(&mut reader)?;
        let proof = parse_proof(reader.rest())?;
        Ok((page, proof))
    }

    /// The entry of this version of the page, the page being at `addr`:
    /// what the MAC covers after the data, and what the proof is about.
    pub const fn entry(&self, addr: u32) -> Entry {
        Entry::new(addr, self.counter)
    }

    /// Host side: writes the reply for a page of the read-only section at
    /// the start of `out`, and returns its length.
    ///
    /// [`WireError::Buffer`] if `out` is too small.
    pub fn write_read_only(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut writer = Writer::new(out);
        self.put(&mut writer)?;
        Ok(writer.len())
    }

    /// Host side: writes the reply for a page of a writeable section at
    /// the start of `out`, with the nodes of its proof, from the leaf up,
    /// and returns its length.
    ///
    /// [`WireError::Proof`] if there are more than [`MAX_PROOF_NODES`]
    /// nodes; [`WireError::Buffer`] if `out` is too small. A buffer of
    /// [`MAX_RESPONSE_SIZE`](super::MAX_RESPONSE_SIZE) bytes is large
    /// enough for any reply.
    pub fn write_writeable<'n>(
        &self,
        out: &mut [u8],
        proof: impl IntoIterator<Item = ProofNode<'n>>,
    ) -> Result<usize, WireError> {
        let mut writer = Writer::new(out);
        self.put(&mut writer)?;
        put_proof(&mut writer, proof)?;
        Ok(writer.len())
    }
}

/// Parses the reply to a commit request: a proof, and nothing else.
///
/// The proof is that of the previous entry of the page, or that of the
/// last entry of the tree when the page is new.
///
/// [`WireError::Proof`] if the reply is not a count byte and exactly that
/// many nodes, at most [`MAX_PROOF_NODES`]. This is what upstream accepts.
pub fn parse_commit_response(bytes: &[u8]) -> Result<Proof<'_>, WireError> {
    parse_proof(bytes)
}

/// Host side: writes the reply to a commit request at the start of `out`,
/// from the nodes of the proof, from the leaf up, and returns its length.
///
/// [`WireError::Proof`] if there are more than [`MAX_PROOF_NODES`] nodes;
/// [`WireError::Buffer`] if `out` is too small. A buffer of
/// [`MAX_PROOF_SIZE`](crate::proof::MAX_PROOF_SIZE) bytes is large enough
/// for any proof.
pub fn write_commit_response<'n>(
    out: &mut [u8],
    proof: impl IntoIterator<Item = ProofNode<'n>>,
) -> Result<usize, WireError> {
    let mut writer = Writer::new(out);
    put_proof(&mut writer, proof)?;
    Ok(writer.len())
}

/// Parses the reply to a receive request that asked for at most
/// `max_size` bytes: the bytes themselves, with no framing.
///
/// [`WireError::Length`] if the reply is longer than `max_size`.
///
/// Stricter than upstream, which takes a reply of any length. Upstream's
/// host never sends more than was asked for.
pub fn parse_recv_response(bytes: &[u8], max_size: u16) -> Result<&[u8], WireError> {
    if bytes.len() > usize::from(max_size) {
        return Err(WireError::Length);
    }
    Ok(bytes)
}

/// Host side: writes the reply to a receive request that asked for at
/// most `max_size` bytes at the start of `out`, and returns its length.
///
/// [`WireError::Length`] if `data` is longer than `max_size`;
/// [`WireError::Buffer`] if `out` is too small.
pub fn write_recv_response(out: &mut [u8], data: &[u8], max_size: u16) -> Result<usize, WireError> {
    let data = parse_recv_response(data, max_size)?;
    let mut writer = Writer::new(out);
    writer.put(data)?;
    Ok(writer.len())
}

/// Parses a reply that carries nothing: that to a send, to an exit and to
/// a fatal request. [`WireError::Length`] if it is not empty.
///
/// Stricter than upstream, which takes any reply to a send and does not
/// look at the reply to an exit. Upstream's host sends an empty reply to
/// both. The host builds this reply by writing nothing.
pub fn parse_empty_response(bytes: &[u8]) -> Result<(), WireError> {
    Reader::new(bytes).end()
}

fn parse_proof(bytes: &[u8]) -> Result<Proof<'_>, WireError> {
    Proof::parse(bytes).map_err(|_| WireError::Proof)
}

/// Appends a proof as it is framed on the wire: a count byte, then the
/// nodes, each a side byte and a digest.
fn put_proof<'n>(
    writer: &mut Writer<'_>,
    proof: impl IntoIterator<Item = ProofNode<'n>>,
) -> Result<(), WireError> {
    let count_at = writer.len();
    writer.put(&[0])?;
    let mut count: u8 = 0;
    for node in proof {
        count = count
            .checked_add(1)
            .filter(|&count| usize::from(count) <= MAX_PROOF_NODES)
            .ok_or(WireError::Proof)?;
        writer.put(&[match node.side {
            Side::Left => b'L',
            Side::Right => b'R',
        }])?;
        writer.put(node.digest)?;
    }
    writer.patch(count_at, count)
}
