// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Entries and proofs of the anti-replay tree, as they travel on the wire.
//!
//! The tree itself (the trusted state the device keeps, and the
//! verification of a proof against it) is in [`merkle`](crate::merkle).
//! These are the plain data types that the wire format produces and that
//! the tree consumes. They are the port of `struct entry_s` and
//! `struct proof_s` of upstream's `vm/src/merkle.h`.

use crate::platform::SHA256_SIZE;

/// One leaf of the anti-replay tree: the address of a writeable page and
/// the counter of its current version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Address of the page.
    pub addr: u32,
    /// Counter of the page: 0 as provisioned, incremented at each commit.
    pub counter: u32,
}

impl Entry {
    /// Size of a serialized entry, in bytes.
    pub const SIZE: usize = 8;

    /// The entry of the page at `addr`, at version `counter`.
    pub const fn new(addr: u32, counter: u32) -> Self {
        Self { addr, counter }
    }

    /// Serializes the entry: `addr ‖ counter`, both little-endian.
    ///
    /// This is what is hashed into the tree, and what a page MAC covers
    /// after the page data.
    pub const fn to_bytes(self) -> [u8; Self::SIZE] {
        let a = self.addr.to_le_bytes();
        let c = self.counter.to_le_bytes();
        [a[0], a[1], a[2], a[3], c[0], c[1], c[2], c[3]]
    }

    /// Parses a serialized entry.
    pub const fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            addr: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            counter: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// Most nodes a proof can have: the depth of a tree of 2^32 pages.
pub const MAX_PROOF_NODES: usize = 32;

/// Size of a serialized proof node: one byte for the side, then a digest.
pub const PROOF_NODE_SIZE: usize = 1 + SHA256_SIZE;

/// Size of the largest serialized proof: the count byte and
/// [`MAX_PROOF_NODES`] nodes.
pub const MAX_PROOF_SIZE: usize = 1 + MAX_PROOF_NODES * PROOF_NODE_SIZE;

/// On which side of its parent a proof node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The node is the left child: the running digest goes on the right.
    Left,
    /// The node is the right child: the running digest goes on the left.
    Right,
}

/// One step of a proof: a sibling digest and its side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofNode<'a> {
    /// Side of this node under its parent.
    pub side: Side,
    /// Digest of this node.
    pub digest: &'a [u8; SHA256_SIZE],
}

/// The proof is not well formed: see [`Proof::parse`] and [`Proof::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProof;

impl core::fmt::Display for InvalidProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the proof is not well formed")
    }
}

impl core::error::Error for InvalidProof {}

/// A Merkle proof sent by the host: at most [`MAX_PROOF_NODES`] nodes,
/// from the leaf up to the root.
///
/// A `Proof` borrows the bytes of the reply it was parsed from. Being
/// well formed says nothing about being valid: that is
/// [`merkle`](crate::merkle)'s decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof<'a> {
    /// At most `MAX_PROOF_NODES` nodes.
    nodes: &'a [[u8; PROOF_NODE_SIZE]],
}

impl<'a> Proof<'a> {
    /// The proof with no node: that of the only leaf of a one-leaf tree.
    pub const EMPTY: Proof<'static> = Proof { nodes: &[] };

    /// Parses a proof as it is framed on the wire: a count byte, then
    /// exactly that many nodes and nothing else.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, InvalidProof> {
        let (&count, nodes) = bytes.split_first().ok_or(InvalidProof)?;
        let proof = Self::new(nodes)?;
        if proof.len() != usize::from(count) {
            return Err(InvalidProof);
        }
        Ok(proof)
    }

    /// A proof from its nodes alone, without the count byte.
    pub fn new(nodes: &'a [u8]) -> Result<Self, InvalidProof> {
        let (nodes, rest) = nodes.as_chunks::<PROOF_NODE_SIZE>();
        if !rest.is_empty() || nodes.len() > MAX_PROOF_NODES {
            return Err(InvalidProof);
        }
        Ok(Self { nodes })
    }

    /// Number of nodes.
    pub const fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the proof has no node.
    pub const fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The node at `index`, counted from the leaf.
    pub fn get(&self, index: usize) -> Option<ProofNode<'a>> {
        self.iter().nth(index)
    }

    /// The nodes, from the leaf up to the root.
    pub fn iter(&self) -> impl Iterator<Item = ProofNode<'a>> + use<'a> {
        self.nodes.iter().filter_map(|node| {
            let (&side, digest) = node.split_first()?;
            Some(ProofNode {
                // As upstream: 'L' is left, any other byte is right.
                side: if side == b'L' {
                    Side::Left
                } else {
                    Side::Right
                },
                digest: digest.try_into().ok()?,
            })
        })
    }

    /// Splits the proof in two: its first `mid` nodes, and the rest.
    ///
    /// `None` if the proof has fewer than `mid` nodes.
    pub fn split_at(&self, mid: usize) -> Option<(Self, Self)> {
        let (low, high) = self.nodes.split_at_checked(mid)?;
        Some((Self { nodes: low }, Self { nodes: high }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn framed(count: u8, nodes: usize) -> Vec<u8> {
        let mut bytes = vec![count];
        for i in 0..nodes {
            bytes.push(if i % 2 == 0 { b'L' } else { b'R' });
            bytes.extend([i as u8; SHA256_SIZE]);
        }
        bytes
    }

    #[test]
    fn entry_is_little_endian() {
        let entry = Entry::new(0x1122_3344, 0xAABB_CCDD);
        let bytes = entry.to_bytes();
        assert_eq!(bytes, [0x44, 0x33, 0x22, 0x11, 0xDD, 0xCC, 0xBB, 0xAA]);
        assert_eq!(Entry::from_bytes(bytes), entry);
    }

    #[test]
    fn sizes_match_upstream() {
        assert_eq!(PROOF_NODE_SIZE, 33);
        assert_eq!(MAX_PROOF_SIZE, 1057);
    }

    #[test]
    fn parse_wants_the_exact_length() {
        assert_eq!(Proof::parse(&[]), Err(InvalidProof));
        assert_eq!(Proof::parse(&[0]).map(|p| p.len()), Ok(0));
        assert_eq!(Proof::parse(&framed(3, 3)).map(|p| p.len()), Ok(3));
        // count and length disagree, either way
        assert_eq!(Proof::parse(&framed(2, 3)), Err(InvalidProof));
        assert_eq!(Proof::parse(&framed(4, 3)), Err(InvalidProof));
        // not a whole number of nodes
        let mut bytes = framed(3, 3);
        bytes.pop();
        assert_eq!(Proof::parse(&bytes), Err(InvalidProof));
        bytes.extend([0, 0]);
        assert_eq!(Proof::parse(&bytes), Err(InvalidProof));
    }

    #[test]
    fn parse_refuses_more_than_32_nodes() {
        assert_eq!(Proof::parse(&framed(32, 32)).map(|p| p.len()), Ok(32));
        assert_eq!(Proof::parse(&framed(33, 33)), Err(InvalidProof));
    }

    #[test]
    fn nodes_come_out_in_order() {
        let bytes = framed(3, 3);
        let proof = Proof::parse(&bytes).unwrap();
        let nodes: Vec<_> = proof.iter().collect();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].side, Side::Left);
        assert_eq!(nodes[1].side, Side::Right);
        assert_eq!(nodes[2].digest, &[2; SHA256_SIZE]);
        assert_eq!(proof.get(1), Some(nodes[1]));
        assert_eq!(proof.get(3), None);
    }

    #[test]
    fn a_side_that_is_not_l_is_right() {
        let mut bytes = framed(1, 1);
        bytes[1] = b'X';
        let proof = Proof::parse(&bytes).unwrap();
        assert_eq!(proof.get(0).unwrap().side, Side::Right);
    }

    #[test]
    fn split_at_keeps_every_node() {
        let bytes = framed(3, 3);
        let proof = Proof::parse(&bytes).unwrap();
        let (low, high) = proof.split_at(1).unwrap();
        assert_eq!((low.len(), high.len()), (1, 2));
        assert_eq!(high.get(0), proof.get(1));
        let (low, high) = proof.split_at(3).unwrap();
        assert_eq!((low.len(), high.len()), (3, 0));
        assert!(high.is_empty());
        assert!(proof.split_at(4).is_none());
        assert!(proof.split_at(usize::MAX).is_none());
        assert!(Proof::EMPTY.is_empty());
    }
}
