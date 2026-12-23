// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The whole anti-replay tree, as the host keeps it.
//!
//! The device holds the root, the size and the last entry
//! ([`vanadium_rs::merkle`]); the host holds every entry and proves to the
//! device what it serves and what it stores. This is the tree of RFC 6962,
//! section 2.1, over [`Entry`] leaves: a leaf is `SHA256(0x00 ‖ entry)`, a
//! node is `SHA256(0x01 ‖ left ‖ right)`, and a tree of more than one leaf
//! splits at the largest power of two below its size.
//!
//! One address has one entry, as in upstream's host: [`Tree::insert`]
//! refuses an address that is in the tree, and [`Tree::update`] changes
//! the counter of the one that is there.
//!
//! The proofs are node for node what `proof_path` of upstream's
//! `vm/platforms/std/hsm_sim.c` builds. Upstream hashes every subtree
//! again for each proof; this tree keeps the hashes of the complete
//! subtrees, so that a proof costs a logarithmic number of hashes.

use std::collections::HashMap;

use vanadium_rs::platform::SHA256_SIZE;
use vanadium_rs::proof::{Entry, MAX_PROOF_SIZE, ProofNode, Side};
use vanadium_rs::wire::{WireError, write_commit_response};

use crate::platform::sha256;

/// A SHA-256 digest: the hash of a leaf or of a node.
pub type Digest = [u8; SHA256_SIZE];

/// Why the tree refused to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeError {
    /// [`Tree::insert`]: the address has an entry already.
    Present,
    /// [`Tree::update`]: the address has no entry.
    Absent,
}

impl core::fmt::Display for TreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Present => "the address is in the tree already",
            Self::Absent => "the address is not in the tree",
        })
    }
}

impl std::error::Error for TreeError {}

/// A proof that the tree gives for one of its entries: the nodes from the
/// leaf up to the root, each with its side.
///
/// It owns its digests; [`nodes`](Self::nodes) lends them in the form that
/// the builders of [`vanadium_rs::wire`] take.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeProof {
    nodes: Vec<(Side, Digest)>,
}

impl TreeProof {
    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the proof has no node: that of the only entry of a tree.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The nodes, from the leaf up to the root.
    pub fn nodes(&self) -> impl Iterator<Item = ProofNode<'_>> {
        self.nodes.iter().map(|(side, digest)| ProofNode {
            side: *side,
            digest,
        })
    }

    /// The proof as it is framed on the wire: a count byte, then the
    /// nodes. [`Proof::parse`](vanadium_rs::proof::Proof::parse) reads it
    /// back.
    ///
    /// [`WireError::Proof`] if the proof has more nodes than the protocol
    /// carries, which takes a tree of more than 2^32 entries.
    pub fn to_bytes(&self) -> Result<Vec<u8>, WireError> {
        let mut bytes = vec![0; MAX_PROOF_SIZE];
        let len = write_commit_response(&mut bytes, self.nodes())?;
        bytes.truncate(len);
        Ok(bytes)
    }
}

/// A Merkle tree over all its entries, in the order they were inserted.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    entries: Vec<Entry>,
    /// Where the entry of each address is in `entries`.
    positions: HashMap<u32, usize>,
    /// `levels[h][i]` is the hash of the complete subtree over the entries
    /// `i << h .. (i + 1) << h`. Subtrees that are not complete are not
    /// kept: they are hashed when they are asked for.
    levels: Vec<Vec<Digest>>,
}

impl Tree {
    /// The empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the tree has no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries, in the order they were inserted.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry at `index`.
    pub fn get(&self, index: usize) -> Option<Entry> {
        self.entries.get(index).copied()
    }

    /// The last entry: the one whose proof the device needs to append
    /// another.
    pub fn last(&self) -> Option<Entry> {
        self.entries.last().copied()
    }

    /// Index of the entry of the page at `addr`.
    pub fn position(&self, addr: u32) -> Option<usize> {
        self.positions.get(&addr).copied()
    }

    /// Appends the entry of a page that has none, and returns its index.
    ///
    /// [`TreeError::Present`] if the address of `entry` is in the tree
    /// already, whatever its counter: the tree is unchanged. Upstream's
    /// `tree_insert`.
    pub fn insert(&mut self, entry: Entry) -> Result<usize, TreeError> {
        if self.positions.contains_key(&entry.addr) {
            return Err(TreeError::Present);
        }
        let index = self.entries.len();
        self.positions.insert(entry.addr, index);
        self.push(entry);
        Ok(index)
    }

    /// Sets the counter of the entry of the page at `addr`, and returns
    /// the index of the entry.
    ///
    /// [`TreeError::Absent`] if the address has no entry: the tree is
    /// unchanged. Upstream's `tree_update`.
    pub fn update(&mut self, addr: u32, counter: u32) -> Result<usize, TreeError> {
        let index = self.position(addr).ok_or(TreeError::Absent)?;
        self.replace(index, Entry::new(addr, counter));
        Ok(index)
    }

    /// The root. The root of the empty tree is the hash of nothing.
    pub fn root(&self) -> Digest {
        self.hash(0, self.len())
    }

    /// The proof of the entry at `index`, or `None` if there is no such
    /// entry.
    pub fn proof(&self, index: usize) -> Option<TreeProof> {
        if index >= self.len() {
            return None;
        }
        let mut nodes = Vec::new();
        self.path(0, self.len(), index, &mut nodes);
        Some(TreeProof { nodes })
    }

    /// Appends an entry, and the hashes of the subtrees that it completes.
    fn push(&mut self, entry: Entry) {
        let mut index = self.entries.len();
        self.entries.push(entry);

        let mut digest = leaf(entry);
        let mut height = 0;
        loop {
            if self.levels.len() == height {
                self.levels.push(Vec::new());
            }
            self.levels[height].push(digest);
            // A right child completes its parent.
            if index.is_multiple_of(2) {
                break;
            }
            digest = node(&self.levels[height][index - 1], &digest);
            index /= 2;
            height += 1;
        }
    }

    /// Replaces the entry at `index`, which exists, and the hashes of the
    /// complete subtrees that it is in.
    fn replace(&mut self, index: usize, entry: Entry) {
        self.entries[index] = entry;

        let mut index = index;
        let mut digest = leaf(entry);
        let mut height = 0;
        loop {
            self.levels[height][index] = digest;
            // Without a sibling, the parent is not complete: not kept.
            let Some(sibling) = self.levels[height].get(index ^ 1) else {
                break;
            };
            digest = if index.is_multiple_of(2) {
                node(&digest, sibling)
            } else {
                node(sibling, &digest)
            };
            index /= 2;
            height += 1;
        }
    }

    /// Hash of the subtree over the entries `start .. start + len`: `MTH`
    /// in the RFC. Only called for the subtrees of the tree, whose `start`
    /// is a multiple of every power of two up to `len`.
    fn hash(&self, start: usize, len: usize) -> Digest {
        if len == 0 {
            return sha256(&[]);
        }
        if len.is_power_of_two() {
            // Complete: kept.
            return self.levels[len.ilog2() as usize][start / len];
        }
        let k = split(len);
        node(&self.hash(start, k), &self.hash(start + k, len - k))
    }

    /// Appends to `nodes` the path of the entry at `start + index` in the
    /// subtree over `start .. start + len`: `PATH` in the RFC, with the
    /// side of each node.
    fn path(&self, start: usize, len: usize, index: usize, nodes: &mut Vec<(Side, Digest)>) {
        if len <= 1 {
            return;
        }
        let k = split(len);
        if index < k {
            self.path(start, k, index, nodes);
            nodes.push((Side::Right, self.hash(start + k, len - k)));
        } else {
            self.path(start + k, len - k, index - k, nodes);
            nodes.push((Side::Left, self.hash(start, k)));
        }
    }
}

/// Hash of the leaf of `entry`.
fn leaf(entry: Entry) -> Digest {
    sha256(&[&[0x00], &entry.to_bytes()])
}

/// Hash of the node whose children are `left` and `right`.
fn node(left: &Digest, right: &Digest) -> Digest {
    sha256(&[&[0x01], left, right])
}

/// Where a tree of `len` entries, at least 2, splits: the largest power of
/// two below `len`.
fn split(len: usize) -> usize {
    1 << (len - 1).ilog2()
}

#[cfg(test)]
mod tests {
    use vanadium_rs::proof::Proof;

    use super::*;

    /// `MTH` of RFC 6962, as the RFC writes it.
    fn mth(entries: &[Entry]) -> Digest {
        match entries {
            [] => sha256(&[]),
            [entry] => sha256(&[&[0x00], &entry.to_bytes()]),
            _ => {
                let (left, right) = entries.split_at(split(entries.len()));
                sha256(&[&[0x01], &mth(left), &mth(right)])
            }
        }
    }

    /// `PATH` of RFC 6962, as the RFC writes it, with the sides.
    fn path(index: usize, entries: &[Entry]) -> Vec<(Side, Digest)> {
        if entries.len() <= 1 {
            return Vec::new();
        }
        let k = split(entries.len());
        let (left, right) = entries.split_at(k);
        let (mut nodes, node) = if index < k {
            (path(index, left), (Side::Right, mth(right)))
        } else {
            (path(index - k, right), (Side::Left, mth(left)))
        };
        nodes.push(node);
        nodes
    }

    fn entry(i: usize) -> Entry {
        Entry::new(0x1000 + 0x100 * i as u32, (i * i) as u32 % 7)
    }

    fn assert_same(tree: &Tree, entries: &[Entry]) {
        assert_eq!(tree.len(), entries.len());
        assert_eq!(tree.is_empty(), entries.is_empty());
        assert_eq!(tree.entries(), entries);
        assert_eq!(tree.last(), entries.last().copied());
        assert_eq!(
            tree.root(),
            mth(entries),
            "root of {} entries",
            entries.len()
        );
        for index in 0..entries.len() {
            assert_eq!(tree.get(index), Some(entries[index]));
            assert_eq!(tree.position(entries[index].addr), Some(index));
            assert_eq!(
                tree.proof(index).unwrap().nodes,
                path(index, entries),
                "proof of {index} in {} entries",
                entries.len()
            );
        }
        assert_eq!(tree.get(entries.len()), None);
        assert_eq!(tree.proof(entries.len()), None);
    }

    #[test]
    fn split_is_the_largest_power_of_two_below() {
        let expected = [(2, 1), (3, 2), (4, 2), (5, 4), (8, 4), (9, 8), (4097, 4096)];
        for (len, k) in expected {
            assert_eq!(split(len), k);
        }
    }

    #[test]
    fn the_empty_tree_hashes_nothing() {
        let tree = Tree::new();
        assert_eq!(tree.root(), sha256(&[]));
        assert_eq!(tree.get(0), None);
        assert_eq!(tree.last(), None);
        assert_eq!(tree.proof(0), None);
        assert_eq!(tree.position(0), None);
    }

    #[test]
    fn roots_and_proofs_are_those_of_the_rfc() {
        let mut tree = Tree::new();
        let mut entries = Vec::new();
        assert_same(&tree, &entries);
        for i in 0..150 {
            assert_eq!(tree.insert(entry(i)), Ok(i));
            entries.push(entry(i));
            assert_same(&tree, &entries);
        }
    }

    #[test]
    fn updating_an_entry_is_rebuilding_the_tree() {
        for len in [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 31, 33, 64, 100] {
            let mut tree = Tree::new();
            let mut entries: Vec<Entry> = (0..len).map(entry).collect();
            for &entry in &entries {
                tree.insert(entry).unwrap();
            }
            for index in 0..len {
                let new = Entry::new(entries[index].addr, entries[index].counter + 1);
                assert_eq!(tree.update(new.addr, new.counter), Ok(index));
                entries[index] = new;
                assert_eq!(tree.root(), mth(&entries), "{index} of {len}");
            }
            assert_same(&tree, &entries);
            // and it still grows
            tree.insert(entry(len)).unwrap();
            entries.push(entry(len));
            assert_same(&tree, &entries);
        }
    }

    #[test]
    fn an_address_has_one_entry() {
        let mut tree = Tree::new();
        (0..5).for_each(|i| {
            tree.insert(entry(i)).unwrap();
        });
        let root = tree.root();

        // the same address at another counter is the same page
        let again = Entry::new(entry(3).addr, 99);
        assert_eq!(tree.insert(again), Err(TreeError::Present));
        assert_eq!(tree.update(0xdead_0000, 1), Err(TreeError::Absent));
        assert_eq!(tree.len(), 5);
        assert_eq!(tree.root(), root, "a refusal changes nothing");
        assert_eq!(tree.get(3), Some(entry(3)));
    }

    /// The proof of the last entry is what an insert is given: all its
    /// nodes are on the left, and there are as many as upstream's
    /// `merkle_insert` counts.
    #[test]
    fn the_proof_of_the_last_entry_has_only_left_nodes() {
        let mut tree = Tree::new();
        for len in 1..=300usize {
            tree.insert(entry(len - 1)).unwrap();
            let proof = tree.proof(len - 1).unwrap();
            assert!(proof.nodes().all(|node| node.side == Side::Left));
            let expected = len.trailing_zeros() + len.count_ones() - 1;
            assert_eq!(proof.len(), expected as usize, "{len} entries");
            assert_eq!(proof.is_empty(), len == 1);
        }
    }

    #[test]
    fn a_proof_is_framed_as_the_device_parses_it() {
        let mut tree = Tree::new();
        (0..6).for_each(|i| {
            tree.insert(entry(i)).unwrap();
        });
        let proof = tree.proof(1).unwrap();
        let bytes = proof.to_bytes().unwrap();
        assert_eq!(bytes.len(), 1 + 33 * proof.len());
        assert_eq!(usize::from(bytes[0]), proof.len());
        let parsed = Proof::parse(&bytes).unwrap();
        assert!(parsed.iter().eq(proof.nodes()));

        assert_eq!(TreeProof::default().to_bytes().unwrap(), [0]);
    }
}
