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

use core::fmt;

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

/// On which side of its parent a proof node is: one of two, for good.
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
///
/// Only this crate makes one: it can say more one day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidProof;

impl fmt::Display for InvalidProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proof<'a> {
    /// The nodes as they are on the wire, one after the other: a whole
    /// number of them, and at most `MAX_PROOF_NODES`.
    ///
    /// Kept as bytes, and cut into nodes when they are read: each cut is a
    /// check that can fail, which leaves the compiler nothing to prove.
    nodes: &'a [u8],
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
        let proof = Self { nodes };
        // The bytes after the last whole node: there must be none. The
        // divisor is a constant, which the compiler knows not to be zero.
        let rest = nodes.len() % PROOF_NODE_SIZE;
        if rest != 0 || proof.len() > MAX_PROOF_NODES {
            return Err(InvalidProof);
        }
        Ok(proof)
    }

    /// Number of nodes.
    pub const fn len(&self) -> usize {
        self.nodes.len() / PROOF_NODE_SIZE
    }

    /// Whether the proof has no node.
    pub const fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The node at `index`, counted from the leaf.
    pub fn get(&self, index: usize) -> Option<ProofNode<'a>> {
        let start = index.checked_mul(PROOF_NODE_SIZE)?;
        let (node, _) = first_node(self.nodes.get(start..)?)?;
        Some(node)
    }

    /// The nodes, from the leaf up to the root.
    pub fn iter(&self) -> impl Iterator<Item = ProofNode<'a>> + use<'a> {
        Nodes { rest: self.nodes }
    }

    /// Splits the proof in two: its first `mid` nodes, and the rest.
    ///
    /// `None` if the proof has fewer than `mid` nodes.
    pub fn split_at(&self, mid: usize) -> Option<(Self, Self)> {
        let mid = mid.checked_mul(PROOF_NODE_SIZE)?;
        let (low, high) = (self.nodes.get(..mid)?, self.nodes.get(mid..)?);
        Some((Self { nodes: low }, Self { nodes: high }))
    }
}

/// Shows the nodes as arrays of [`PROOF_NODE_SIZE`] bytes.
impl fmt::Debug for Proof<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// The bytes of the nodes, shown node by node.
        struct Raw<'a>(&'a [u8]);

        impl fmt::Debug for Raw<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut list = f.debug_list();
                let mut rest = self.0;
                while let Some(node) = rest.first_chunk::<PROOF_NODE_SIZE>() {
                    list.entry(node);
                    rest = rest.get(PROOF_NODE_SIZE..).unwrap_or_default();
                }
                list.finish()
            }
        }

        f.debug_struct("Proof")
            .field("nodes", &Raw(self.nodes))
            .finish()
    }
}

/// The node at the start of `bytes`, and the bytes after it. `None` if
/// `bytes` is shorter than a node.
fn first_node(bytes: &[u8]) -> Option<(ProofNode<'_>, &[u8])> {
    let (&side, after) = bytes.split_first()?;
    let digest = after.first_chunk()?;
    let rest = after.get(SHA256_SIZE..)?;
    let node = ProofNode {
        // As upstream: 'L' is left, any other byte is right.
        side: if side == b'L' {
            Side::Left
        } else {
            Side::Right
        },
        digest,
    };
    Some((node, rest))
}

/// The nodes of a proof, from the leaf up to the root: what
/// [`Proof::iter`] returns.
struct Nodes<'a> {
    /// The nodes that are not read yet.
    rest: &'a [u8],
}

impl<'a> Iterator for Nodes<'a> {
    type Item = ProofNode<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (node, rest) = first_node(self.rest)?;
        self.rest = rest;
        Some(node)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.rest.len() / PROOF_NODE_SIZE;
        (left, Some(left))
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

    #[test]
    fn the_iterator_knows_how_many_nodes_are_left() {
        let bytes = framed(3, 3);
        let proof = Proof::parse(&bytes).unwrap();
        let mut nodes = proof.iter();
        assert_eq!(nodes.size_hint(), (3, Some(3)));
        nodes.next();
        assert_eq!(nodes.size_hint(), (2, Some(2)));
        assert_eq!(nodes.count(), 2);
        assert_eq!(Proof::EMPTY.iter().size_hint(), (0, Some(0)));
    }

    #[test]
    fn debug_shows_the_nodes_one_by_one() {
        let bytes = framed(2, 2);
        let proof = Proof::parse(&bytes).unwrap();
        let (nodes, _) = bytes[1..].as_chunks::<PROOF_NODE_SIZE>();
        assert_eq!(
            std::format!("{proof:?}"),
            std::format!("Proof {{ nodes: {nodes:?} }}")
        );
        assert_eq!(
            std::format!("{proof:#?}"),
            std::format!(
                "Proof {{\n    nodes: {},\n}}",
                std::format!("{nodes:#?}").replace('\n', "\n    ")
            )
        );
        assert_eq!(std::format!("{:?}", Proof::EMPTY), "Proof { nodes: [] }");
    }
}
