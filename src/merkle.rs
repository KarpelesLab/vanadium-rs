// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The anti-replay tree: the trusted state the device keeps, and the three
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
//!   has a valid MAC, and only the tree refuses it;
//! * [`insert`](MerkleTree::insert): the first commit of a page appends a
//!   leaf;
//! * [`update`](MerkleTree::update): a later commit replaces the leaf of
//!   the page.
//!
//! The tree is the one of RFC 6962: a leaf is `SHA256(0x00 ‖ entry)`, a
//! node is `SHA256(0x01 ‖ left ‖ right)`, and a tree of more than one leaf
//! splits at the largest power of two below its size.
//!
//! This is the port of upstream's `vm/src/merkle.c`.
//!
//! # What the tree does not know
//!
//! The leaves are entries, not pages: nothing here checks that an address
//! is in the tree once. An address that is inserted twice has two counters
//! that verify. The caller inserts a page at its first commit, and updates
//! it from then on.
//!
//! # Hardening
//!
//! The kinds of faults named here and in the comments (A1 to A7, S1 to
//! S3) are those of `campaign/README.md`, which lists what was measured,
//! what each check closed, at what cost, and what still succeeds.
//!
//! * The root is a [`SecBytes`]; the size and the two words of the last
//!   entry are [`SecU32`]. A corrupted state is an invalid encoding, which
//!   every operation reports to the glitch handler before it reads the
//!   state.
//! * The size and the two words of the last entry are tied by a fourth
//!   word, their sum, that every operation checks with the encodings. A
//!   call that a fault sends into a function that writes one protected
//!   word (the increment of the size instead of its read, the record of
//!   a step that is given the address of the size) leaves a word that is
//!   valid alone, and not with the others (S2).
//! * An answer is a [`GsBool`] that comes out of the comparison of a
//!   digest with the stored root, or of the size with a constant: it is
//!   never a `bool` on the way. The branches inside the operations are
//!   [`gs_if!`] on such a word.
//! * A digest is compared with the root twice, and the two answers must
//!   be the same word: one comparison is one call, with one pointer to
//!   each side (A2). Between the comparison and the record of its answer,
//!   nothing tests the answer or asserts that it is true: both load the
//!   constant `TRUE` next to it (A1).
//! * That the tree is empty, the one decision that needs no proof, is
//!   made twice, by two comparisons with two operands (A3).
//! * A block that writes the state ends by asserting the decision it was
//!   entered on. [`gs_if!`] checks the decision on the way in, and a fault
//!   can land behind that check: a branch whose target changed by one
//!   bit, a jump that was skipped, a call through a stale return address
//!   (S1).
//! * A commit changes the root. The new root is compared with the one in
//!   place before it is stored, and the answer of a commit is its
//!   decision *and* the comparison of the stored root with the new one: a
//!   commit that is accepted and is not in the root is the old version of
//!   a page that verifies again (S3). For the same reason an update whose
//!   two entries are the same is refused.
//! * Each operation records its answer in the [`FlowSig`] of its caller,
//!   see below.
//!
//! The loops over the nodes of a proof are plain, as upstream's: a round
//! that is skipped gives another digest, which is a refusal when the
//! digest is compared with the root.
//!
//! The entries and the proofs are plain values, in registers and on the
//! stack for as long as an operation runs. What an operation establishes,
//! it establishes of the entry that reached its hash; an entry that a
//! fault changes on the way there is another request. A verification
//! hashes its entry before it calls anything else: while the entry waits
//! in registers, one bit of a callee that writes the register of the
//! counter makes the old version of a page the one that is in the tree
//! (A7).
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
//! | [`insert`](MerkleTree::insert) | [`STEP_INSERT`] |
//! | [`update`](MerkleTree::update) | [`STEP_VERIFY`], then [`STEP_UPDATE`]: it verifies the old entry first |
//!
//! After a refusal the signature is one that nothing expects, and an
//! operation that did not run leaves its step missing.
//!
//! # What a caller does with an answer
//!
//! One fault after the operation must not be an accepted request. That is
//! the caller's to arrange:
//!
//! 1. The answer stays a [`GsBool`] and is tested with [`gs_if!`]. Taken
//!    as a `bool`, it is one branch.
//! 2. The accepting branch takes a word that its next action cannot do
//!    without (an index, a mask, an increment, a command) from
//!    [`FlowSig::unseal`]. The word is sealed at compile time, with
//!    [`FlowSig::seal`], under the steps that the accepted operation
//!    leaves, and is nowhere in the code: execution that a fault sends
//!    into the branch, past the test or from anywhere else, finds a
//!    signature without the steps, calls the glitch handler and gets
//!    another word.
//! 3. The refusing branch does nothing with the request.
//! 4. The entry that the operation was given is the one that the next
//!    action uses.
//!
//! Ending the accepting branch with [`FlowSig::verify`] and then acting
//! with operands that are in the code is weaker, and measured so: the
//! instructions that act are a jump away from the check. The campaign
//! runs both callers on the same tree. Single faults that land in the
//! accepting sequence succeed against the second one in most build
//! configurations, and none does against the sealed one (A6).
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

use glitchshield::consts::{ENUM_0, ENUM_1, ENUM_2, ENUM_31};
use glitchshield::{FlowSig, GsBool, Reason, SecBytes, SecU32, SecUsize, glitch_trigger, gs_if};

use crate::platform::{Platform, SHA256_SIZE};
use crate::proof::{Entry, Proof, Side};

// Open to the crate: the tests of the modules that hold a tree build
// their host on it.
#[cfg(test)]
pub(crate) mod reference;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// Identifier under which [`MerkleTree::insert`] records its answer in the
/// flow signature. Upstream's `VH_ID_MERKLE_INSERT`.
pub const STEP_INSERT: u32 = ENUM_0;

/// Identifier under which [`MerkleTree::update`] records its answer in the
/// flow signature. Upstream's `VH_ID_MERKLE_UPDATE`.
pub const STEP_UPDATE: u32 = ENUM_1;

/// Identifier under which [`MerkleTree::verify_proof`] records its answer
/// in the flow signature. Upstream's `VH_ID_MERKLE_VERIFY`.
pub const STEP_VERIFY: u32 = ENUM_2;

/// What a leaf hash starts with: a leaf cannot be taken for a node.
const LEAF_PREFIX: [u8; 1] = [0x00];

/// What a node hash starts with.
const NODE_PREFIX: [u8; 1] = [0x01];

/// A SHA-256 digest: the hash of a leaf or of a node.
type Digest = [u8; SHA256_SIZE];

/// What the sum of the state starts from: the sum of a tree is not one of
/// the words it covers.
const SUM_SEED: u32 = ENUM_31;

/// The sum of a tree of `size` entries whose last one is `last`: no one
/// of the three words can change and leave it.
const fn sum_of(size: u32, last: Entry) -> u32 {
    SUM_SEED ^ size ^ last.addr ^ last.counter
}

/// The trusted state of the anti-replay tree: its root, its size and its
/// last entry. 96 bytes.
///
/// The state starts from the signed manifest ([`new`](Self::new)) and then
/// only changes through [`insert`](Self::insert) and
/// [`update`](Self::update), each on a proof that the host's tree is the
/// one this state describes. See the [module documentation](self).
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
    /// [`sum_of`] the size and the last entry. The three words are
    /// protected one by one, and the functions that write one of them
    /// are a few bytes from those that read it: a call that lands in a
    /// neighbour, or in any function that stores through its first
    /// argument, leaves a word that is valid and wrong (S2). The sum only
    /// moves in a commit, with the words.
    sum: SecU32,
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
            sum: SecU32::from(sum_of(size, last_entry)),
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
        // The entry is hashed before anything else is called. It is two
        // plain words in registers, and a callee that one bit makes
        // write the register of the counter gives the tree the next
        // version of the page to verify, which is the one it holds (A7).
        let leaf = hash_entry(platform, entry);
        self.verify_integrity();

        let digest = proof_hash(platform, leaf, proof);
        let ok = self.is_root(&digest);

        flow.grant(STEP_VERIFY, ok);
        ok
    }

    /// Appends `entry` to the tree. `proof` proves the current last entry;
    /// it is not read when the tree is empty.
    ///
    /// This is the first commit of a page. The host answers with the proof
    /// of its last entry, which holds the nodes that the new root is made
    /// of.
    ///
    /// # What `TRUE` has established
    ///
    /// Either the tree was empty, and it is now the tree of `entry` alone.
    ///
    /// Or the tree had fewer than `u32::MAX` entries and `proof` proves
    /// the last entry against the root, as in
    /// [`verify_proof`](Self::verify_proof): the nodes are those of the
    /// tree that this state describes. The state is then the one of that
    /// tree with `entry` appended: the root is recomputed from the nodes
    /// of the proof, the size is one more, the last entry is `entry`.
    ///
    /// That `entry.addr` was not in the tree already is not established:
    /// see the [module documentation](self).
    ///
    /// With `FALSE`, the state is unchanged.
    ///
    /// # Flow
    ///
    /// The answer is recorded in `flow` under [`STEP_INSERT`].
    pub fn insert<P: Platform>(
        &mut self,
        platform: &mut P,
        entry: Entry,
        proof: Proof<'_>,
        flow: &mut FlowSig,
    ) -> GsBool {
        let ok = self.append(platform, entry, proof);
        flow.grant(STEP_INSERT, ok);
        ok
    }

    /// Replaces the entry `old` by `new`. `proof` proves `old`.
    ///
    /// This is a later commit of a page: `old` and `new` are its address
    /// with its previous and its new counter. The host answers with the
    /// proof of the entry it held before the commit.
    ///
    /// # What `TRUE` has established
    ///
    /// `proof` proves `old` against the root, as in
    /// [`verify_proof`](Self::verify_proof): `old` was a leaf. `new` is
    /// another entry. The root is now what the same nodes give with the
    /// leaf hash of `new`, which is the root of the tree where that leaf
    /// is `new` and no other leaf has changed: `old` no longer verifies,
    /// unless it is in the tree twice. If `old` was the last entry, the
    /// last entry is now `new`. The size is the same.
    ///
    /// With `FALSE`, the state is unchanged. An update whose `new` is
    /// `old` is refused: it would commit nothing, and it is what a commit
    /// becomes when a fault loses the increment of its counter.
    ///
    /// # Flow
    ///
    /// The answer of the verification of `old` is recorded in `flow` under
    /// [`STEP_VERIFY`], then the answer of the update under
    /// [`STEP_UPDATE`].
    pub fn update<P: Platform>(
        &mut self,
        platform: &mut P,
        old: Entry,
        new: Entry,
        proof: Proof<'_>,
        flow: &mut FlowSig,
    ) -> GsBool {
        // Whether the two entries are the same, from the entries as they
        // come in: they are plain values, which the steps below keep in
        // registers and on the stack across every hash. A commit
        // changes the entry, and one that does not is refused (S3).
        let same = SecU32::from(old.addr).eq(new.addr) & SecU32::from(old.counter).eq(new.counter);

        // 1. The proof must be a proof of the old entry: the host's tree
        //    did hold this address at this counter.
        let ok = self.verify_proof(platform, old, proof, flow);
        let done = self.replace(platform, ok & !same, old, new, proof);
        flow.grant(STEP_UPDATE, done);
        done
    }

    /// The second half of [`update`](Self::update), when `ok` says that
    /// `proof` proves `old` and that `new` is another entry: the commit,
    /// and whether it is made.
    fn replace<P: Platform>(
        &mut self,
        platform: &mut P,
        ok: GsBool,
        old: Entry,
        new: Entry,
        proof: Proof<'_>,
    ) -> GsBool {
        gs_if!((ok) {
            // 2. Replace the leaf and recompute the root.
            let leaf = hash_entry(platform, new);
            let root = proof_hash(platform, leaf, proof);
            // Another entry is another root. The digests of the proof of
            // `old` are still where the same steps have just left them,
            // and so is `old`: a copy or a hash that a fault loses here,
            // or a register that comes back from a call with the other
            // entry, gives the root that is there already (S3). That the
            // entries differ was decided before any of that.
            self.root.eq_bytes(&root).assert_false();
            self.root = SecBytes::from(&root);

            // The last entry follows if it is the one that was replaced.
            let was_last = self.last_addr.eq(old.addr) & self.last_counter.eq(old.counter);
            gs_if!((was_last) {
                self.set_last_entry(new);
                self.sum ^= sum_of(0, old) ^ sum_of(0, new);
            });
            // What was written is the state of a tree: `self` is one
            // pointer, and all of the above goes where it points (S3).
            self.verify_integrity();
            // Entered without its decision, the block ends here (S1).
            ok.assert_true();
            // The answer is that the root is the new one (S3).
            return ok & self.root.eq_bytes(&root);
        });

        GsBool::FALSE
    }

    /// The body of [`insert`](Self::insert): everything but the record of
    /// the answer.
    fn append<P: Platform>(&mut self, platform: &mut P, entry: Entry, proof: Proof<'_>) -> GsBool {
        self.verify_integrity();

        let empty = self.size.eq(0);
        gs_if!((empty) {
            // This path asks for no proof, and `empty` hangs on one
            // operand: the zero that `eq` is given. When the move that
            // loads it is lost, the register holds what was there, the
            // size itself after the check above, and a tree of any size is
            // empty (A3). So it is decided a second time, by another
            // comparison with another operand.
            self.size.lt(1).assert_true();

            // The first entry: the tree is its leaf.
            let last = self.last_entry();
            let root = hash_entry(platform, entry);
            self.root = SecBytes::from(&root);
            self.set_last_entry(entry);
            self.size.set(1);
            self.sum ^= sum_of(0, last) ^ sum_of(1, entry);
            // Entered without its decision, the block ends here (S1).
            empty.assert_true();
            // The answer is the decision that led here, not a constant,
            // and that the root is the new one (S3).
            return empty & self.root.eq_bytes(&root);
        });

        gs_if!((self.size.eq(u32::MAX)) {
            // The size of the tree would overflow.
            return GsBool::FALSE;
        });

        // A tree is a row of complete subtrees, one for each bit set in
        // its size, the largest first. The proof of the last entry climbs
        // the smallest one, then has one node for each of the others:
        // `level` is the number of nodes of the climb, and the height at
        // which the new leaf is attached.
        let count = proof.len();
        let size = self.size.get();
        let others = (size.count_ones() as usize).wrapping_sub(1);
        let level = count.wrapping_sub(others);

        // With fewer nodes than there are other subtrees, the subtraction
        // wrapped and `level` is above `count`.
        gs_if!((SecUsize::from(level).le(count)) {
            let last = self.last_entry();

            // 1. The proof must be a proof of the last entry against the
            //    current root.
            let leaf = hash_entry(platform, last);
            let digest = proof_hash(platform, leaf, proof);
            let ok = self.is_root(&digest);
            gs_if!((ok) {
                // 2. The new root: the subtree that the last entry closes
                //    gets the new leaf as its right sibling, and the rest
                //    of the proof leads from there to the root.
                let Some((climb, rest)) = proof.split_at(level) else {
                    // `level` is at most the length, as decided above:
                    // only a fault comes here. A way out of this block
                    // with an answer would be one more place to reach
                    // with `TRUE` in the register of the answer (S3).
                    glitch_trigger(Reason::Branch)
                };
                let leaf = hash_entry(platform, last);
                let subtree = proof_hash(platform, leaf, climb);
                let leaf = hash_entry(platform, entry);
                let parent = hash_nodes(platform, &subtree, &leaf);
                let root = proof_hash(platform, parent, rest);
                // One more entry is another root. The digests of the
                // proof of the last entry are still where step 1 has
                // left them: a copy or a hash that a fault loses here
                // gives the root that is there already (S3).
                self.root.eq_bytes(&root).assert_false();
                self.root = SecBytes::from(&root);

                self.set_last_entry(entry);
                self.size.inc();
                self.sum ^= sum_of(size, last) ^ sum_of(size.wrapping_add(1), entry);
                // What was written is the state of a tree: `self` is
                // one pointer, and all of the above goes where it
                // points (S3).
                self.verify_integrity();
                // Entered without its decision, the block ends here (S1).
                ok.assert_true();

                // The answer is that the root is the new one (S3).
                return ok & self.root.eq_bytes(&root);
            });
        });

        GsBool::FALSE
    }

    /// Whether the state is exactly this one. For the tests of the modules
    /// that hold a tree, which cannot read its fields.
    #[cfg(test)]
    pub(crate) fn holds(&self, root: &Digest, size: u32, last_entry: Entry) -> bool {
        self.root.eq_bytes(root) == GsBool::TRUE
            && self.size.get() == size
            && self.last_entry() == last_entry
    }

    /// Reports a corrupted state to the glitch handler: a value whose two
    /// copies disagree, or a size and a last entry that are not those of
    /// the sum.
    fn verify_integrity(&self) {
        // On the two halves of each word, which no step decodes: a half
        // that is wrong alone makes the two sides of the comparison
        // disagree, and no plain copy of the last entry is left behind,
        // where a fault in a later hash could find it.
        let mut sum = self.size.clone();
        sum ^= &self.last_addr;
        sum ^= &self.last_counter;
        sum ^= SUM_SEED;
        self.sum.eq(&sum).assert_true();
        // The root comes last. `assert_true` returns with `TRUE` where a
        // function returns its value, and this is the end of the
        // functions that write the state: a call that a fault sends to
        // one of them instead of to a comparison would hand that word to
        // its caller as the answer.
        self.root.verify();
    }

    /// Is `digest` the root of the tree?
    ///
    /// The comparison is made twice, and both must say yes. One
    /// comparison is one call, whose `TRUE` nothing else stands behind:
    /// a fault in it that makes it compare the root with the root (it
    /// keeps the pointer to the other side in one place, A2), or that
    /// leaves it for a neighbour that returns `TRUE` of other operands,
    /// is an accepted proof. A fault is in one of the two calls.
    ///
    /// And the two answers must be the same word. The function that
    /// makes a `SecBytes` out of bytes takes the two arguments of the
    /// comparison, and is next to it in an image: a call that a fault
    /// sends there makes the digest the root, and the request that is
    /// refused now is accepted the next time (S2). What it returns is not
    /// an answer, and the other call returns one.
    ///
    /// Nothing here, and nothing between here and the record of the
    /// answer, tests the answer or asserts that something is true: both
    /// load the constant `TRUE`, one bit of an instruction away from the
    /// register of the answer (A1).
    #[inline(always)]
    fn is_root(&self, digest: &Digest) -> GsBool {
        let first = self.root.eq_bytes(digest);
        let second = self.root.eq_bytes(digest);
        SecU32::from(first.to_raw() ^ second.to_raw())
            .gt(0)
            .assert_false();
        first & second
    }

    /// The last entry, decoded to be hashed.
    fn last_entry(&self) -> Entry {
        Entry::new(self.last_addr.get(), self.last_counter.get())
    }

    /// Stores a new last entry. The sum moves with it: a store that did
    /// not happen leaves a state that the next operation reports.
    fn set_last_entry(&mut self, entry: Entry) {
        self.last_addr.set(entry.addr);
        self.last_counter.set(entry.counter);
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
