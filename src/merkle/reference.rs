// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The whole anti-replay tree, as a host keeps it: what the tests compare
//! the trusted state with.
//!
//! It is the tree of RFC 6962, section 2.1, over [`Entry`] leaves, and its
//! proofs are those of the host protocol, node for node what `proof_path`
//! of upstream's `vm/platforms/std/hsm_sim.c` builds.
//!
//! It allocates, and is test code. It needs nothing from the crate but
//! [`Entry`], and takes its hash function as an argument: a host simulator
//! can use it as it is.

use std::vec::Vec;

use crate::proof::Entry;

/// A SHA-256 digest.
pub type Digest = [u8; 32];

/// SHA-256 of the concatenation of the parts.
pub type Sha256 = fn(&[&[u8]]) -> Digest;

/// A Merkle tree over all its entries, in the order they were appended.
pub struct ReferenceTree {
    sha256: Sha256,
    entries: Vec<Entry>,
    /// `levels[h][i]` is the hash of the complete subtree over the entries
    /// `i << h .. (i + 1) << h`. Subtrees that are not complete are not
    /// kept: they are hashed when they are asked for.
    levels: Vec<Vec<Digest>>,
}

impl ReferenceTree {
    /// The empty tree, hashing with `sha256`.
    pub fn new(sha256: Sha256) -> Self {
        Self {
            sha256,
            entries: Vec::new(),
            levels: Vec::new(),
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the tree has no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry at `index`.
    pub fn get(&self, index: usize) -> Option<Entry> {
        self.entries.get(index).copied()
    }

    /// The last entry.
    pub fn last(&self) -> Option<Entry> {
        self.entries.last().copied()
    }

    /// Index of the entry of the page at `addr`.
    pub fn position(&self, addr: u32) -> Option<usize> {
        self.entries.iter().position(|entry| entry.addr == addr)
    }

    /// Appends an entry.
    pub fn push(&mut self, entry: Entry) {
        let mut index = self.entries.len();
        self.entries.push(entry);

        let mut digest = self.leaf(entry);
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
            digest = self.node(&self.levels[height][index - 1], &digest);
            index /= 2;
            height += 1;
        }
    }

    /// Replaces the entry at `index`, which must exist.
    pub fn replace(&mut self, index: usize, entry: Entry) {
        self.entries[index] = entry;

        let mut index = index;
        let mut digest = self.leaf(entry);
        let mut height = 0;
        loop {
            self.levels[height][index] = digest;
            // Without a sibling, the parent is not complete: not kept.
            let Some(&sibling) = self.levels[height].get(index ^ 1) else {
                break;
            };
            digest = if index.is_multiple_of(2) {
                self.node(&digest, &sibling)
            } else {
                self.node(&sibling, &digest)
            };
            index /= 2;
            height += 1;
        }
    }

    /// The root. The root of the empty tree is the hash of nothing.
    pub fn root(&self) -> Digest {
        self.hash(0, self.len())
    }

    /// The proof of the entry at `index`, which must exist: its nodes from
    /// the leaf up, each as its side (`L` or `R`) and its digest. This is
    /// what follows the count byte on the wire.
    pub fn proof(&self, index: usize) -> Vec<u8> {
        assert!(index < self.len(), "no entry at {index}");
        let mut nodes = Vec::new();
        self.path(0, self.len(), index, &mut nodes);
        nodes
    }

    /// Hash of the leaf of `entry`.
    fn leaf(&self, entry: Entry) -> Digest {
        (self.sha256)(&[&[0x00], &entry.to_bytes()])
    }

    /// Hash of the node whose children are `left` and `right`.
    fn node(&self, left: &Digest, right: &Digest) -> Digest {
        (self.sha256)(&[&[0x01], left, right])
    }

    /// Hash of the subtree over the entries `start .. start + len`: `MTH`
    /// in the RFC. Only called for the subtrees of the tree, whose `start`
    /// is a multiple of every power of two up to `len`.
    fn hash(&self, start: usize, len: usize) -> Digest {
        if len == 0 {
            return (self.sha256)(&[]);
        }
        if len.is_power_of_two() {
            // Complete: kept.
            return self.levels[len.ilog2() as usize][start / len];
        }
        let k = split(len);
        self.node(&self.hash(start, k), &self.hash(start + k, len - k))
    }

    /// Appends to `nodes` the path of the entry at `start + index` in the
    /// subtree over `start .. start + len`: `PATH` in the RFC, with the
    /// side of each node.
    fn path(&self, start: usize, len: usize, index: usize, nodes: &mut Vec<u8>) {
        if len <= 1 {
            return;
        }
        let k = split(len);
        if index < k {
            self.path(start, k, index, nodes);
            nodes.push(b'R');
            nodes.extend(self.hash(start + k, len - k));
        } else {
            self.path(start + k, len - k, index - k, nodes);
            nodes.push(b'L');
            nodes.extend(self.hash(start, k));
        }
    }
}

/// Where a tree of `len` entries, at least 2, splits: the largest power of
/// two below `len`.
fn split(len: usize) -> usize {
    1 << (len - 1).ilog2()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::sha256;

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
    fn path(index: usize, entries: &[Entry]) -> Vec<u8> {
        if entries.len() <= 1 {
            return Vec::new();
        }
        let k = split(entries.len());
        let (left, right) = entries.split_at(k);
        let (mut nodes, side, sibling) = if index < k {
            (path(index, left), b'R', mth(right))
        } else {
            (path(index - k, right), b'L', mth(left))
        };
        nodes.push(side);
        nodes.extend(sibling);
        nodes
    }

    fn entry(i: usize) -> Entry {
        Entry::new(0x1000 + 0x100 * i as u32, (i * i) as u32 % 7)
    }

    fn assert_same(tree: &ReferenceTree, entries: &[Entry]) {
        assert_eq!(tree.len(), entries.len());
        assert_eq!(tree.is_empty(), entries.is_empty());
        assert_eq!(tree.last(), entries.last().copied());
        assert_eq!(
            tree.root(),
            mth(entries),
            "root of {} entries",
            entries.len()
        );
        for index in 0..entries.len() {
            assert_eq!(tree.get(index), Some(entries[index]));
            assert_eq!(
                tree.proof(index),
                path(index, entries),
                "proof of {index} in {} entries",
                entries.len()
            );
        }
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
        let tree = ReferenceTree::new(sha256);
        assert_eq!(tree.root(), sha256(&[]));
        assert_eq!(tree.get(0), None);
        assert_eq!(tree.last(), None);
    }

    #[test]
    fn roots_and_proofs_are_those_of_the_rfc() {
        let mut tree = ReferenceTree::new(sha256);
        let mut entries = Vec::new();
        assert_same(&tree, &entries);
        for i in 0..150 {
            tree.push(entry(i));
            entries.push(entry(i));
            assert_same(&tree, &entries);
        }
    }

    #[test]
    fn replacing_a_leaf_is_rebuilding_the_tree() {
        for len in [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 31, 33, 64, 100] {
            let mut tree = ReferenceTree::new(sha256);
            let mut entries: Vec<Entry> = (0..len).map(entry).collect();
            entries.iter().for_each(|&e| tree.push(e));
            for index in 0..len {
                let new = Entry::new(entries[index].addr, entries[index].counter + 1);
                tree.replace(index, new);
                entries[index] = new;
                assert_eq!(tree.root(), mth(&entries), "{index} of {len}");
            }
            assert_same(&tree, &entries);
            // and it still grows
            tree.push(entry(len));
            entries.push(entry(len));
            assert_same(&tree, &entries);
        }
    }

    #[test]
    fn position_finds_a_page() {
        let mut tree = ReferenceTree::new(sha256);
        (0..5).for_each(|i| tree.push(entry(i)));
        assert_eq!(tree.position(entry(3).addr), Some(3));
        assert_eq!(tree.position(0xdead_0000), None);
    }

    /// The proof of the last entry is what an insert is given: all its
    /// nodes are on the left, and there are as many as upstream's
    /// `merkle_insert` counts.
    #[test]
    fn the_proof_of_the_last_entry_has_only_left_nodes() {
        let mut tree = ReferenceTree::new(sha256);
        for len in 1..=300usize {
            tree.push(entry(len - 1));
            let proof = tree.proof(len - 1);
            let sides: Vec<u8> = proof.chunks(33).map(|node| node[0]).collect();
            assert!(sides.iter().all(|&side| side == b'L'));
            let expected = len.trailing_zeros() + len.count_ones() - 1;
            assert_eq!(sides.len(), expected as usize, "{len} entries");
        }
    }
}
