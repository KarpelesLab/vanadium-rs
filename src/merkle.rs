// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The anti-replay tree: the trusted state the device keeps, and the
//! operations on it.
//!
//! Each writeable page has a counter, incremented every time the device
//! commits the page to the host. The pairs `(address, counter)` are the
//! leaves of a Merkle tree that the host stores. The device keeps a
//! [`MerkleTree`]: the root, the number of leaves and the last leaf. That
//! is enough to check what the host says about the rest:
//!
//! * [`verify_proof`](MerkleTree::verify_proof): a page that the host
//!   serves is at its current version. A genuine page at an older version
//!   has a valid MAC, and only the tree refuses it.
//!
//! The tree is the one of RFC 6962: a leaf is `SHA256(0x00 ‖ entry)`, a
//! node is `SHA256(0x01 ‖ left ‖ right)`, and a tree of more than one leaf
//! splits at the largest power of two below its size.
//!
//! This is the port of upstream's `vm/src/merkle.c`.
//!
//! # Hardening
//!
//! * The root is a [`SecBytes`]; the size and the two words of the last
//!   entry are [`SecU32`]. A corrupted state is an invalid encoding, which
//!   every operation reports to the glitch handler before it does anything
//!   else.
//! * An answer is a [`GsBool`] that comes out of the comparison of a
//!   digest with the stored root: it is never a `bool` on the way.
//! * Each operation records its answer in the [`FlowSig`] of its caller,
//!   see below.
//!
//! The loops over the nodes of a proof are plain, as upstream's: a round
//! that is skipped gives another digest, which is a refusal when the
//! digest is compared with the root.
//!
//! # The flow signature
//!
//! A [`GsBool`] is hard to turn into the opposite answer, but it is still
//! a value that the caller has to test: a fault that sends execution past
//! the call, or into the accepting branch of the caller, does not go
//! through the test. So each operation also takes the [`FlowSig`] of the
//! operation it is part of, and records its answer in it with
//! [`FlowSig::grant`], under its own identifier:
//!
//! | Operation | What it records when it accepts |
//! |---|---|
//! | [`verify_proof`](MerkleTree::verify_proof) | [`STEP_VERIFY`] |
//!
//! After a refusal the signature is one that nothing expects, and an
//! operation that did not run leaves its step missing. The caller either
//! takes a word that its next action needs from [`FlowSig::unseal`], or
//! ends its accepting branch with [`FlowSig::verify`]: both call the glitch
//! handler unless every step is there, in order, each with a `TRUE`
//! answer.
//!
//! A page request, reduced to what concerns the tree:
//!
//! ```
//! use glitchshield::consts::ENUM_16;
//! use glitchshield::{FlowSig, GsBool, Sealed, gs_if};
//! use vanadium_rs::merkle::{MerkleTree, STEP_VERIFY};
//! use vanadium_rs::platform::Platform;
//! use vanadium_rs::proof::{Entry, Proof};
//!
//! /// A step of the caller: the MAC of the page was right.
//! const MAC_OK: u32 = ENUM_16;
//! /// The cache slot that the page goes to, sealed under the only path
//! /// that may write it: authenticated, then found in the tree.
//! const SLOT: Sealed = FlowSig::seal(&[MAC_OK, STEP_VERIFY], 3);
//!
//! /// The slot to write, or `None` if the page is refused.
//! fn slot_of_page<P: Platform>(
//!     tree: &MerkleTree,
//!     platform: &mut P,
//!     mac_ok: GsBool,
//!     entry: Entry,
//!     proof: Proof<'_>,
//! ) -> Option<u32> {
//!     let mut flow = FlowSig::new();
//!     flow.grant(MAC_OK, mac_ok);
//!     let current = tree.verify_proof(platform, entry, proof, &mut flow);
//!     gs_if!((mac_ok & current) {
//!         // Reached without the two steps, `unseal` calls the glitch
//!         // handler, and what it computes is not the slot.
//!         Some(flow.unseal(SLOT))
//!     } else {
//!         None
//!     })
//! }
//! # use vanadium_rs::platform::{Seed, SeedUnavailable, TransportError};
//! # struct Software;
//! # impl Platform for Software {
//! #     fn sha256(&mut self, parts: &[&[u8]]) -> [u8; 32] {
//! #         use purecrypto::hash::{Digest, Sha256};
//! #         let mut hasher = Sha256::new();
//! #         parts.iter().for_each(|part| hasher.update(part));
//! #         hasher.finalize()
//! #     }
//! #     fn hmac_sha256(&mut self, _: &[u8], _: &[&[u8]]) -> [u8; 32] {
//! #         unimplemented!()
//! #     }
//! #     fn aes256_cbc_encrypt(&mut self, _: &[u8; 32], _: &[u8; 16], _: &mut [u8; 256]) {
//! #         unimplemented!()
//! #     }
//! #     fn aes256_cbc_decrypt(&mut self, _: &[u8; 32], _: &[u8; 16], _: &mut [u8; 256]) {
//! #         unimplemented!()
//! #     }
//! #     fn random(&mut self, _: &mut [u8]) {
//! #         unimplemented!()
//! #     }
//! #     fn device_seed(&mut self, _: Seed) -> Result<[u8; 32], SeedUnavailable> {
//! #         unimplemented!()
//! #     }
//! #     fn manifest_verify(&mut self, _: &[u8], _: &[u8]) -> GsBool {
//! #         unimplemented!()
//! #     }
//! #     fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
//! #         unimplemented!()
//! #     }
//! # }
//! # glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
//! # let mut platform = Software;
//!
//! // A tree of one page: the root is the hash of the leaf, and the proof
//! // of the leaf has no node.
//! let page = Entry::new(0x2000_0000, 1);
//! let root = platform.sha256(&[&[0x00], &page.to_bytes()]);
//! let tree = MerkleTree::new(&root, 1, page);
//!
//! let slot = slot_of_page(&tree, &mut platform, GsBool::TRUE, page, Proof::EMPTY);
//! assert_eq!(slot, Some(3));
//!
//! // The version before this one is not in the tree.
//! let stale = Entry::new(0x2000_0000, 0);
//! let slot = slot_of_page(&tree, &mut platform, GsBool::TRUE, stale, Proof::EMPTY);
//! assert_eq!(slot, None);
//! ```

use glitchshield::consts::ENUM_2;
use glitchshield::{FlowSig, GsBool, SecBytes, SecU32};

use crate::platform::{Platform, SHA256_SIZE};
use crate::proof::{Entry, Proof, Side};

/// Identifier under which [`MerkleTree::verify_proof`] records its answer
/// in the flow signature. Upstream's `VH_ID_MERKLE_VERIFY`.
pub const STEP_VERIFY: u32 = ENUM_2;

/// What a leaf hash starts with: a leaf cannot be taken for a node.
const LEAF_PREFIX: [u8; 1] = [0x00];

/// What a node hash starts with.
const NODE_PREFIX: [u8; 1] = [0x01];

/// A SHA-256 digest: the hash of a leaf or of a node.
type Digest = [u8; SHA256_SIZE];

/// The trusted state of the anti-replay tree: its root, its size and its
/// last entry. 88 bytes.
///
/// The state starts from the signed manifest ([`new`](Self::new)). See the
/// [module documentation](self).
#[derive(Debug)]
pub struct MerkleTree {
    /// Root of the tree.
    root: SecBytes<SHA256_SIZE>,
    /// Number of entries.
    size: SecU32,
    /// Address of the last entry. It is kept because an insert needs the
    /// proof of the last entry, and readable because it is hashed.
    last_addr: SecU32,
    /// Counter of the last entry.
    last_counter: SecU32,
}

impl MerkleTree {
    /// The state of the tree that the signed manifest describes: its root,
    /// its number of entries and its last entry.
    ///
    /// Nothing is checked here, and nothing could be: the three values
    /// are trusted because the signature of the manifest was verified.
    /// When `size` is 0, `root` and `last_entry` are never used to accept
    /// anything.
    pub fn new(root: &[u8; SHA256_SIZE], size: u32, last_entry: Entry) -> Self {
        let tree = Self {
            root: SecBytes::from(root),
            size: SecU32::from(size),
            last_addr: SecU32::from(last_entry.addr),
            last_counter: SecU32::from(last_entry.counter),
        };
        tree.verify_integrity();
        tree
    }

    /// Is `entry` in the tree?
    ///
    /// This is the check of a page that the host serves: its address and
    /// the counter it comes with must be an entry of the tree, or the page
    /// is an older version of itself.
    ///
    /// # What `TRUE` has established
    ///
    /// The leaf hash of `entry`, combined with the nodes of `proof` in
    /// order, each on the side it names, gives the trusted root. No other
    /// entry does with the same nodes, short of a SHA-256 collision, and
    /// the root commits to every leaf: `entry` is a leaf of the tree.
    ///
    /// Where the leaf is, and whether the proof has the length that the
    /// size of the tree calls for, is not looked at. An empty tree has no
    /// leaf: the root of its manifest is not the hash of one.
    ///
    /// # Flow
    ///
    /// The answer is recorded in `flow` under [`STEP_VERIFY`].
    pub fn verify_proof<P: Platform>(
        &self,
        platform: &mut P,
        entry: Entry,
        proof: Proof<'_>,
        flow: &mut FlowSig,
    ) -> GsBool {
        self.verify_integrity();

        let leaf = hash_entry(platform, entry);
        let digest = proof_hash(platform, leaf, proof);
        let ok = self.root.eq_bytes(&digest);
        // The answer must be a decision.
        ok.verify();

        flow.grant(STEP_VERIFY, ok);
        ok
    }

    /// Reports a corrupted state to the glitch handler.
    fn verify_integrity(&self) {
        self.root.verify();
        self.last_addr.verify();
        self.last_counter.verify();
        self.size.verify();
    }
}

/// Hash of the leaf of `entry`.
fn hash_entry<P: Platform>(platform: &mut P, entry: Entry) -> Digest {
    platform.sha256(&[&LEAF_PREFIX, &entry.to_bytes()])
}

/// Hash of the node whose children are `left` and `right`.
fn hash_nodes<P: Platform>(platform: &mut P, left: &Digest, right: &Digest) -> Digest {
    platform.sha256(&[&NODE_PREFIX, left, right])
}

/// Climbs from `digest` through the nodes of `proof`: what comes out is the
/// root of the tree that `proof` is a path of, if `digest` is where the
/// path starts.
fn proof_hash<P: Platform>(platform: &mut P, mut digest: Digest, proof: Proof<'_>) -> Digest {
    for node in proof.iter() {
        digest = match node.side {
            Side::Left => hash_nodes(platform, node.digest, &digest),
            Side::Right => hash_nodes(platform, &digest, node.digest),
        };
    }
    digest
}
