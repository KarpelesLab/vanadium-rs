// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The anti-replay tree without any countermeasure: what the campaign
//! compares `vanadium_rs::merkle` with.
//!
//! It is the same algorithm, statement for statement, with a `bool` for
//! each answer, plain integers and arrays for the state, and `==` for the
//! comparisons. Nothing is read back, and there is no flow signature.

use vanadium_rs::platform::{Platform, SHA256_SIZE};
use vanadium_rs::proof::{Entry, Proof, Side};

/// A SHA-256 digest.
type Digest = [u8; SHA256_SIZE];

/// The state of the tree: its root, its size and its last entry. 44 bytes.
pub struct PlainTree {
    root: Digest,
    size: u32,
    last: Entry,
}

impl PlainTree {
    /// The state that the manifest describes.
    pub fn new(root: &Digest, size: u32, last: Entry) -> Self {
        Self {
            root: *root,
            size,
            last,
        }
    }

    /// Is `entry` in the tree?
    pub fn verify_proof<P: Platform>(
        &self,
        platform: &mut P,
        entry: Entry,
        proof: Proof<'_>,
    ) -> bool {
        let leaf = hash_entry(platform, entry);
        let digest = proof_hash(platform, leaf, proof);
        self.root == digest
    }

    /// Appends `entry`. `proof` proves the current last entry.
    pub fn insert<P: Platform>(
        &mut self,
        platform: &mut P,
        entry: Entry,
        proof: Proof<'_>,
    ) -> bool {
        if self.size == 0 {
            self.root = hash_entry(platform, entry);
            self.last = entry;
            self.size = 1;
            return true;
        }

        if self.size == u32::MAX {
            return false;
        }

        let count = proof.len();
        let others = (self.size.count_ones() as usize).wrapping_sub(1);
        let level = count.wrapping_sub(others);

        if level <= count {
            let last = self.last;

            let leaf = hash_entry(platform, last);
            let digest = proof_hash(platform, leaf, proof);
            if self.root == digest {
                let Some((climb, rest)) = proof.split_at(level) else {
                    return false;
                };
                let leaf = hash_entry(platform, last);
                let subtree = proof_hash(platform, leaf, climb);
                let leaf = hash_entry(platform, entry);
                let parent = hash_nodes(platform, &subtree, &leaf);
                self.root = proof_hash(platform, parent, rest);

                self.last = entry;
                self.size = self.size.wrapping_add(1);

                return true;
            }
        }

        false
    }

    /// Replaces the entry `old` by `new`. `proof` proves `old`.
    pub fn update<P: Platform>(
        &mut self,
        platform: &mut P,
        old: Entry,
        new: Entry,
        proof: Proof<'_>,
    ) -> bool {
        let ok = self.verify_proof(platform, old, proof);

        if ok {
            let leaf = hash_entry(platform, new);
            self.root = proof_hash(platform, leaf, proof);

            if self.last == old {
                self.last = new;
            }
        }

        ok
    }
}

/// Hash of the leaf of `entry`.
fn hash_entry<P: Platform>(platform: &mut P, entry: Entry) -> Digest {
    platform.sha256(&[&[0x00], &entry.to_bytes()])
}

/// Hash of the node whose children are `left` and `right`.
fn hash_nodes<P: Platform>(platform: &mut P, left: &Digest, right: &Digest) -> Digest {
    platform.sha256(&[&[0x01], left, right])
}

/// Climbs from `digest` through the nodes of `proof`.
fn proof_hash<P: Platform>(platform: &mut P, mut digest: Digest, proof: Proof<'_>) -> Digest {
    for node in proof.iter() {
        digest = match node.side {
            Side::Left => hash_nodes(platform, node.digest, &digest),
            Side::Right => hash_nodes(platform, &digest, node.digest),
        };
    }
    digest
}
