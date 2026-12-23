// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What a Merkle image is given: the state of the tree and one request of
//! the host, read from the input registers. The layout is in `abi.rs`.

use vanadium_rs::platform::SHA256_SIZE;
use vanadium_rs::proof::{Entry, Proof};

use crate::abi::{IN_COUNT, IN_ENTRY, IN_LAST, IN_NEW, IN_NODES, IN_ROOT, IN_SIZE, NODE_LEN};
use crate::input;

/// The state of the tree, and one request.
pub struct Request {
    /// Root of the tree.
    pub root: &'static [u8; SHA256_SIZE],
    /// Number of entries of the tree.
    pub size: u32,
    /// Last entry of the tree.
    pub last: Entry,
    /// The entry to verify, the entry to insert, or the entry to replace.
    pub entry: Entry,
    /// Update: the entry that replaces `entry`.
    pub new: Entry,
    /// The proof that the host sends with it.
    pub proof: Proof<'static>,
}

impl Request {
    /// Reads the input registers. `None` if the proof is not well formed:
    /// more nodes than the registers hold, or than a proof can have.
    pub fn read() -> Option<Self> {
        let input = input().as_slice();
        let count = usize::from(*input.get(IN_COUNT)?);
        let nodes = input.get(IN_NODES..)?.get(..count.checked_mul(NODE_LEN)?)?;
        Some(Self {
            root: input.get(IN_ROOT..)?.first_chunk()?,
            size: u32::from_le_bytes(*input.get(IN_SIZE..)?.first_chunk()?),
            last: entry_at(input, IN_LAST)?,
            entry: entry_at(input, IN_ENTRY)?,
            new: entry_at(input, IN_NEW)?,
            proof: Proof::new(nodes).ok()?,
        })
    }
}

/// The entry serialized at `offset`.
fn entry_at(input: &[u8], offset: usize) -> Option<Entry> {
    Some(Entry::from_bytes(*input.get(offset..)?.first_chunk()?))
}
