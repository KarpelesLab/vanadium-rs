// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the trusted state: against the reference tree, against what a
//! host can try, and against what upstream's C code answers.

use std::format;
use std::string::String;
use std::vec::Vec;

use glitchshield::Sealed;

use super::reference::ReferenceTree;
use super::vectors::{Op, RawEntry, SECTIONS, Step, initial_entry};
use super::*;
use crate::proof::PROOF_NODE_SIZE;
use crate::testutil::{TestPlatform, panic_on_glitch, sha256};

/// What an accepted verification leaves in a new flow signature.
const VERIFIED: u32 = FlowSig::expect(&[STEP_VERIFY]);
/// What an accepted insert leaves.
const INSERTED: u32 = FlowSig::expect(&[STEP_INSERT]);
/// What an accepted update leaves.
const UPDATED: u32 = FlowSig::expect(&[STEP_VERIFY, STEP_UPDATE]);

/// The last entry that the manifest of an empty tree carries.
const NO_ENTRY: Entry = Entry::new(0, 0);

/// SplitMix64: the same sequence at every run, so that a failure repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn proof(nodes: &[u8]) -> Proof<'_> {
    Proof::new(nodes).expect("a whole number of nodes, at most 32")
}

/// Reads an answer. An acceptance must have left `expected` in the flow
/// signature: every accepted operation of these tests is checked the way
/// a caller checks it.
fn accepted(answer: GsBool, flow: &FlowSig, expected: u32) -> bool {
    if answer == GsBool::TRUE {
        flow.verify(expected);
        true
    } else {
        assert_eq!(answer, GsBool::FALSE, "an answer is TRUE or FALSE");
        false
    }
}

fn verify(tree: &MerkleTree, platform: &mut TestPlatform, entry: Entry, nodes: &[u8]) -> bool {
    let mut flow = FlowSig::new();
    let answer = tree.verify_proof(platform, entry, proof(nodes), &mut flow);
    accepted(answer, &flow, VERIFIED)
}

fn insert(tree: &mut MerkleTree, platform: &mut TestPlatform, entry: Entry, nodes: &[u8]) -> bool {
    let mut flow = FlowSig::new();
    let answer = tree.insert(platform, entry, proof(nodes), &mut flow);
    accepted(answer, &flow, INSERTED)
}

fn update(
    tree: &mut MerkleTree,
    platform: &mut TestPlatform,
    old: Entry,
    new: Entry,
    nodes: &[u8],
) -> bool {
    let mut flow = FlowSig::new();
    let answer = tree.update(platform, old, new, proof(nodes), &mut flow);
    accepted(answer, &flow, UPDATED)
}

#[track_caller]
fn assert_state(tree: &MerkleTree, root: &Digest, size: u32, last: Entry, what: &str) {
    assert_eq!(tree.root.eq_bytes(root), GsBool::TRUE, "root: {what}");
    assert_eq!(tree.size.get(), size, "size: {what}");
    assert_eq!(tree.last_entry(), last, "last entry: {what}");
}

/// The next version of a page.
fn next(entry: Entry) -> Entry {
    Entry::new(entry.addr, entry.counter.wrapping_add(1))
}

/// A device and the honest host it talks to.
struct World {
    platform: TestPlatform,
    tree: MerkleTree,
    host: ReferenceTree,
    /// Pages created so far: the next one gets the next address.
    pages: u32,
}

impl World {
    /// A device started from the manifest of a host that has `len` pages.
    fn with_pages(len: usize) -> Self {
        let mut host = ReferenceTree::new(sha256);
        for i in 0..len as u32 {
            // counters of all sizes, 0 included
            let counter = i.wrapping_mul(0x9e37_79b1) >> (i % 32);
            host.push(Entry::new(0x1000_0000 + 0x100 * i, counter));
        }
        let last = host.last().unwrap_or(NO_ENTRY);
        let tree = MerkleTree::new(&host.root(), len as u32, last);
        let world = Self {
            platform: TestPlatform::new(),
            tree,
            host,
            pages: len as u32,
        };
        world.assert_agree("at the start");
        world
    }

    /// The device holds the state of the host's tree. After a refusal,
    /// this is also the proof that nothing was stored.
    #[track_caller]
    fn assert_agree(&self, what: &str) {
        assert_state(
            &self.tree,
            &self.host.root(),
            self.host.len() as u32,
            self.host.last().unwrap_or(NO_ENTRY),
            what,
        );
    }

    fn len(&self) -> usize {
        self.host.len()
    }

    fn entry(&self, index: usize) -> Entry {
        self.host.get(index).expect("an entry of the host")
    }

    /// What the host answers to the commit of a new page: the proof of its
    /// last entry, or nothing if it has none.
    fn proof_of_last(&self) -> Vec<u8> {
        match self.len() {
            0 => Vec::new(),
            len => self.host.proof(len - 1),
        }
    }

    /// The host serves the page at `index`: accepted.
    #[track_caller]
    fn verify(&mut self, index: usize) {
        let (entry, nodes) = (self.entry(index), self.host.proof(index));
        assert!(
            verify(&self.tree, &mut self.platform, entry, &nodes),
            "entry {index} of {}",
            self.len()
        );
    }

    /// Every proof of the host is accepted.
    #[track_caller]
    fn verify_all(&mut self) {
        for index in 0..self.len() {
            self.verify(index);
        }
    }

    /// The device commits a new page: accepted, and both sides agree.
    #[track_caller]
    fn insert(&mut self) -> Entry {
        let entry = Entry::new(0x2000_0000 + 0x100 * self.pages, 1);
        self.pages += 1;
        let nodes = self.proof_of_last();
        assert!(
            insert(&mut self.tree, &mut self.platform, entry, &nodes),
            "insert into {} entries",
            self.len()
        );
        self.host.push(entry);
        self.assert_agree("after an insert");
        entry
    }

    /// The device commits a new version of the page at `index`: accepted,
    /// and both sides agree.
    #[track_caller]
    fn update(&mut self, index: usize) -> Entry {
        let old = self.entry(index);
        let nodes = self.host.proof(index);
        assert!(
            update(&mut self.tree, &mut self.platform, old, next(old), &nodes),
            "update of entry {index} of {}",
            self.len()
        );
        self.host.replace(index, next(old));
        self.assert_agree("after an update");
        next(old)
    }

    /// Something the device must refuse, and that must leave no trace.
    #[track_caller]
    fn refuses_verify(&mut self, entry: Entry, nodes: &[u8], what: &str) {
        assert!(
            !verify(&self.tree, &mut self.platform, entry, nodes),
            "verified: {what}"
        );
        self.assert_agree(what);
    }

    #[track_caller]
    fn refuses_insert(&mut self, entry: Entry, nodes: &[u8], what: &str) {
        assert!(
            !insert(&mut self.tree, &mut self.platform, entry, nodes),
            "inserted: {what}"
        );
        self.assert_agree(what);
    }

    #[track_caller]
    fn refuses_update(&mut self, old: Entry, new: Entry, nodes: &[u8], what: &str) {
        assert!(
            !update(&mut self.tree, &mut self.platform, old, new, nodes),
            "updated: {what}"
        );
        self.assert_agree(what);
    }
}

// ---------------------------------------------------------------- basics

#[test]
fn the_state_is_upstreams_and_one_word() {
    // root and shadow, size, entry and shadow, as upstream: 32 + 32 + 8 +
    // 8 + 8; then the sum of the size and of the entry, and its shadow
    assert_eq!(core::mem::size_of::<MerkleTree>(), 88 + 8);
}

#[test]
fn the_steps_are_upstreams_function_identifiers() {
    assert_eq!(STEP_INSERT, 0x66A4_5941); // GS_ENUM_0
    assert_eq!(STEP_UPDATE, 0x253A_0B9C); // GS_ENUM_1
    assert_eq!(STEP_VERIFY, 0x6B23_576F); // GS_ENUM_2
}

#[test]
fn hashing_is_rfc_6962() {
    let mut platform = TestPlatform::new();
    let entry = Entry::new(0x1122_3344, 0x5566_7788);
    let leaf = sha256(&[&[0x00, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55]]);
    assert_eq!(hash_entry(&mut platform, entry), leaf);

    let (left, right) = ([0x11; 32], [0x22; 32]);
    let node = sha256(&[&[0x01], &[0x11; 32], &[0x22; 32]]);
    assert_eq!(hash_nodes(&mut platform, &left, &right), node);

    // A left node goes on the left, a right node on the right, and the
    // first node is the one next to the leaf.
    let mut nodes = Vec::from(*b"L");
    nodes.extend(left);
    nodes.push(b'R');
    nodes.extend(right);
    let up = sha256(&[&[0x01], &sha256(&[&[0x01], &left, &leaf]), &right]);
    assert_eq!(proof_hash(&mut platform, leaf, proof(&nodes)), up);
    assert_eq!(proof_hash(&mut platform, leaf, Proof::EMPTY), leaf);
}

#[test]
fn new_keeps_what_the_manifest_says() {
    panic_on_glitch();
    let root = [0x5a; 32];
    let last = Entry::new(0x2000_0100, 9);
    let tree = MerkleTree::new(&root, 1234, last);
    assert_state(&tree, &root, 1234, last, "new");
    assert_eq!(tree.root.eq_bytes(&[0x5b; 32]), GsBool::FALSE);
}

// ------------------------------------------- 1. against the reference tree

/// The sizes at which everything is checked: the first ones, then each
/// power of two with the size before and the size after.
const SIZES: [usize; 36] = [
    0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257,
    511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049, 4095, 4096, 4097,
];

/// A few commits and page requests, as they come.
fn churn(world: &mut World, rng: &mut Rng, rounds: usize) {
    if world.len() == 0 {
        return;
    }
    for _ in 0..rounds {
        match rng.below(4) {
            0 => world.verify(rng.below(world.len())),
            // the last entry is the one whose update moves the state most
            1 => drop(world.update(world.len() - 1)),
            _ => drop(world.update(rng.below(world.len()))),
        }
    }
}

/// One device, from the empty tree to 4097 pages, with updates and page
/// requests between the inserts: the root, the size and the last entry
/// are those of the reference after every commit, and at each size of
/// `SIZES` every proof of the reference is accepted.
#[test]
fn a_long_random_sequence_agrees_with_the_reference() {
    panic_on_glitch();
    let mut rng = Rng(0x6d65_726b_6c65);
    let mut world = World::with_pages(0);
    loop {
        if SIZES.contains(&world.len()) {
            churn(&mut world, &mut rng, 24);
            world.verify_all();
        }
        if world.len() == 4097 {
            break;
        }
        let rounds = rng.below(3);
        churn(&mut world, &mut rng, rounds);
        world.insert();
    }
    assert_eq!(world.tree.size.get(), 4097);
}

/// A device started from the manifest of a tree of each size, then taken
/// across the next sizes.
#[test]
fn a_tree_of_any_size_from_the_manifest_agrees_with_the_reference() {
    panic_on_glitch();
    let mut rng = Rng(0x6d61_6e69_6665_7374);
    for len in SIZES {
        let mut world = World::with_pages(len);
        world.verify_all();
        for _ in 0..4 {
            churn(&mut world, &mut rng, 6);
            world.insert();
            world.verify(world.len() - 1);
        }
        churn(&mut world, &mut rng, 6);
        world.verify_all();
        assert_eq!(world.len(), len + 4);
    }
}

#[test]
fn an_update_of_the_last_entry_moves_it() {
    panic_on_glitch();
    let mut world = World::with_pages(6);
    let new = world.update(5);
    assert_eq!(world.tree.last_entry(), new);
    // and the next insert is proven with the new last entry
    world.insert();
}

#[test]
fn an_update_elsewhere_leaves_the_last_entry() {
    panic_on_glitch();
    let mut world = World::with_pages(6);
    let last = world.entry(5);
    for index in 0..5 {
        world.update(index);
        assert_eq!(world.tree.last_entry(), last);
    }
}

/// An update that replaces an entry by itself is accepted, as upstream's,
/// and is the one commit that leaves the root: the check that a commit
/// changes the root does not take it for a commit that was lost.
#[test]
fn an_update_to_the_same_entry_changes_nothing() {
    panic_on_glitch();
    let mut world = World::with_pages(6);
    for index in [0, 3, 5] {
        let entry = world.entry(index);
        let nodes = world.host.proof(index);
        assert!(
            update(&mut world.tree, &mut world.platform, entry, entry, &nodes),
            "entry {index}"
        );
        world.assert_agree("after an update to the same entry");
    }
    // and the next version of the same page is a commit like any other
    world.update(3);
}

/// The last entry is recognized by its address and its counter together.
#[test]
fn half_of_the_last_entry_is_not_the_last_entry() {
    panic_on_glitch();
    let last = Entry::new(0x3000_0000, 7);
    for other in [Entry::new(0x3000_0000, 5), Entry::new(0x3000_0100, 7)] {
        let mut host = ReferenceTree::new(sha256);
        host.push(Entry::new(0x1000_0000, 1));
        host.push(other);
        host.push(last);
        let mut platform = TestPlatform::new();
        let mut tree = MerkleTree::new(&host.root(), 3, last);

        let nodes = host.proof(1);
        assert!(update(&mut tree, &mut platform, other, next(other), &nodes));
        host.replace(1, next(other));
        assert_state(&tree, &host.root(), 3, last, "the last entry stays");
    }
}

// ------------------------------------------------- 2. what a host can try

/// Every way of spoiling a proof that these tests try, each with its
/// name: one flipped bit, a node moved to the other side, a proof that is
/// shorter, a proof that is longer. One bit of the digests in `stride` is
/// flipped: all of them with 1.
fn spoiled(nodes: &[u8], stride: usize) -> Vec<(String, Vec<u8>)> {
    let count = nodes.len() / PROOF_NODE_SIZE;
    let mut all = Vec::new();
    for node in 0..count {
        let at = node * PROOF_NODE_SIZE;
        let this = &nodes[at..at + PROOF_NODE_SIZE];

        // not the same bits in every node
        for bit in (node % stride..8 * SHA256_SIZE).step_by(stride) {
            let mut bad = nodes.to_vec();
            bad[at + 1 + bit / 8] ^= 1 << (bit % 8);
            all.push((
                format!("bit {bit} of the digest of node {node} flipped"),
                bad,
            ));
        }

        let mut bad = nodes.to_vec();
        bad[at] = if bad[at] == b'L' { b'R' } else { b'L' };
        all.push((format!("node {node} moved to the other side"), bad));

        let mut bad = nodes.to_vec();
        bad.drain(at..at + PROOF_NODE_SIZE);
        all.push((format!("node {node} missing"), bad));

        let mut bad = nodes.to_vec();
        bad.splice(at..at, this.iter().copied());
        all.push((format!("node {node} twice"), bad));
    }
    if count > 1 {
        all.push((String::from("no node at all"), Vec::new()));
    }
    for side in ['L', 'R'] {
        let mut extra = Vec::from([side as u8]);
        extra.extend([0xa5; SHA256_SIZE]);

        let mut bad = nodes.to_vec();
        bad.extend(&extra);
        all.push((format!("one more {side} node at the end"), bad));

        let mut bad = extra;
        bad.extend(nodes);
        all.push((format!("one more {side} node at the start"), bad));
    }
    all
}

/// The entries to try in a tree of `len`: all of them in a small tree, the
/// ends and a few others in a large one.
fn sample(len: usize, rng: &mut Rng) -> Vec<usize> {
    if len <= 9 {
        return (0..len).collect();
    }
    Vec::from([0, 1, len / 2, len - 2, len - 1, rng.below(len)])
}

/// A spoiled proof is refused by all three operations, and nothing is
/// stored: one flipped bit, a node moved from left to right or from right
/// to left, a proof that is shorter, a proof that is longer.
#[test]
fn a_spoiled_proof_is_refused() {
    panic_on_glitch();
    let mut rng = Rng(0x0073_706f_696c_6564);
    let mut tried = 0;
    for len in [1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 16, 17, 100, 1000, 4097] {
        // every bit of every digest in the small trees
        let stride = if len <= 9 { 1 } else { 13 };
        let mut world = World::with_pages(len);
        for index in sample(len, &mut rng) {
            let entry = world.entry(index);
            let nodes = world.host.proof(index);
            world.verify(index);
            for (what, bad) in spoiled(&nodes, stride) {
                let what = format!("entry {index} of {len}, {what}");
                world.refuses_verify(entry, &bad, &what);
                world.refuses_update(entry, next(entry), &bad, &what);
                tried += 1;
            }
        }

        let nodes = world.proof_of_last();
        let page = Entry::new(0x2000_0000, 1);
        for (what, bad) in spoiled(&nodes, stride) {
            world.refuses_insert(page, &bad, &format!("insert into {len}, {what}"));
            tried += 1;
        }

        // The device was not disturbed: it still works with the host.
        world.insert();
        world.update(len / 2);
        world.verify_all();
    }
    assert!(tried > 10_000, "{tried} spoiled proofs");
}

/// A side is `L` or it is right: a bit flipped in the side of a left node
/// moves the node, and the proof is refused.
#[test]
fn a_flipped_bit_in_the_side_of_a_left_node_is_refused() {
    panic_on_glitch();
    let mut world = World::with_pages(11);
    let mut tried = 0;
    for index in 0..11 {
        let entry = world.entry(index);
        let nodes = world.host.proof(index);
        for at in (0..nodes.len()).step_by(PROOF_NODE_SIZE) {
            if nodes[at] != b'L' {
                continue;
            }
            for bit in 0..8 {
                let mut bad = nodes.clone();
                bad[at] ^= 1 << bit;
                world.refuses_verify(entry, &bad, "a bit of a side");
                tried += 1;
            }
        }
    }
    assert!(tried > 0);
}

/// As upstream, any side byte but `L` is right: the proofs are the same
/// proof, and the wire format has no other spelling to refuse.
#[test]
fn a_right_node_is_right_whatever_its_side_byte() {
    panic_on_glitch();
    let world = World::with_pages(4);
    let mut platform = TestPlatform::new();
    let entry = world.entry(0);
    let mut nodes = world.host.proof(0);
    assert_eq!(nodes[0], b'R');
    nodes[0] = b'R' ^ 0x01;
    assert!(verify(&world.tree, &mut platform, entry, &nodes));
}

/// The replay that the tree is there for: a page at an older counter, with
/// the proof that was right for it, or with the proof of the current one.
#[test]
fn a_stale_counter_is_refused() {
    panic_on_glitch();
    for len in [1, 2, 3, 8, 11, 64, 100] {
        let mut world = World::with_pages(len);
        for index in 0..len {
            let stale = world.entry(index);
            let stale_proof = world.host.proof(index);
            world.verify(index);

            let current = world.update(index);
            // The nodes of a path do not depend on its leaf: the proof
            // that was right for the old counter is the honest proof of
            // the new one.
            assert_eq!(world.host.proof(index), stale_proof);
            let what = format!("entry {index} of {len}");
            world.refuses_verify(stale, &stale_proof, &what);
            world.refuses_update(stale, next(current), &stale_proof, &what);
            world.verify(index);

            // And once more after the rest of the tree has moved.
            world.update((index + 1) % len);
            world.insert();
            let nodes = world.host.proof(index);
            world.refuses_verify(stale, &nodes, &what);
            world.refuses_verify(stale, &stale_proof, &what);
            world.refuses_update(stale, current, &nodes, &what);
        }
    }
}

/// A counter that the page has not reached yet is not in the tree either.
#[test]
fn a_counter_from_the_future_is_refused() {
    panic_on_glitch();
    let mut world = World::with_pages(11);
    for index in 0..11 {
        let entry = world.entry(index);
        let nodes = world.host.proof(index);
        world.refuses_verify(next(entry), &nodes, "the next counter");
        world.refuses_update(next(entry), next(next(entry)), &nodes, "the next counter");
        let elsewhere = Entry::new(entry.addr ^ 0x100, entry.counter);
        world.refuses_verify(elsewhere, &nodes, "another address");
    }
}

/// The proof of an entry in a tree that is not the device's: another
/// entry differs, or the tree has another size.
#[test]
fn a_proof_for_another_tree_is_refused() {
    panic_on_glitch();
    for len in [2, 3, 8, 11, 100] {
        let mut world = World::with_pages(len);
        let page = Entry::new(0x2000_0000, 1);

        // The same pages, the first one at another counter.
        let mut differs = World::with_pages(len);
        differs.update(0);
        // One page more, one page less.
        let mut longer = World::with_pages(len);
        longer.insert();
        let shorter = World::with_pages(len - 1);

        // (the other tree, the entries that are in both, what it is)
        for (other, shared, what) in [
            (&differs, 1..len, "a tree where another counter differs"),
            (&longer, 0..len, "a tree with one entry more"),
            (&shorter, 0..len - 1, "a tree with one entry less"),
        ] {
            for index in shared {
                // The entry is in both trees, and the device of the other
                // tree accepts the proof that this one refuses.
                let entry = world.entry(index);
                assert_eq!(other.entry(index), entry);
                let nodes = other.host.proof(index);
                let mut platform = TestPlatform::new();
                assert!(verify(&other.tree, &mut platform, entry, &nodes));

                world.refuses_verify(entry, &nodes, what);
                world.refuses_update(entry, next(entry), &nodes, what);
            }
            world.refuses_insert(page, &other.proof_of_last(), what);
        }

        // The proof of another entry of the same tree.
        for index in 0..len {
            let nodes = world.host.proof((index + 1) % len);
            world.refuses_verify(world.entry(index), &nodes, "the proof of the next entry");
        }
    }
}

/// An insert is proven with the last entry and no other.
#[test]
fn an_insert_needs_the_proof_of_the_last_entry() {
    panic_on_glitch();
    for len in [2, 3, 4, 7, 8, 9, 33] {
        let mut world = World::with_pages(len);
        let page = Entry::new(0x2000_0000, 1);
        for index in 0..len - 1 {
            let nodes = world.host.proof(index);
            world.refuses_insert(
                page,
                &nodes,
                &format!("the proof of entry {index} of {len}"),
            );
        }
        world.insert();
    }
}

#[test]
fn an_empty_tree_holds_nothing() {
    panic_on_glitch();
    let mut world = World::with_pages(0);
    let page = Entry::new(0x2000_0000, 1);
    world.refuses_verify(page, &[], "nothing is in an empty tree");
    world.refuses_verify(NO_ENTRY, &[], "not even the entry of its manifest");
    world.refuses_update(page, next(page), &[], "nothing to update");
    world.refuses_update(NO_ENTRY, page, &[], "nothing to update");
}

/// As upstream: there is no last entry to prove, so the proof is not read.
#[test]
fn the_first_insert_reads_no_proof() {
    panic_on_glitch();
    for nodes in [Vec::new(), Vec::from([0x4c; 2 * PROOF_NODE_SIZE])] {
        let mut world = World::with_pages(0);
        let page = Entry::new(0x2000_0000, 1);
        assert!(insert(&mut world.tree, &mut world.platform, page, &nodes));
        world.host.push(page);
        world.assert_agree("one entry");
        assert_eq!(world.host.root(), sha256(&[&[0x00], &page.to_bytes()]));
        world.verify(0);
        world.insert();
    }
}

/// A chain of `count` left nodes over `entry`, and where it leads: the
/// proof of the last entry of a tree that no host can hold.
fn chain(entry: Entry, count: usize) -> (Vec<u8>, Digest) {
    let mut nodes = Vec::new();
    for i in 0..count {
        nodes.push(b'L');
        nodes.extend([0x11u8.wrapping_mul(i as u8 + 1); SHA256_SIZE]);
    }
    let mut platform = TestPlatform::new();
    let leaf = hash_entry(&mut platform, entry);
    let root = proof_hash(&mut platform, leaf, proof(&nodes));
    (nodes, root)
}

/// The size is a `u32`: a tree of `u32::MAX` entries takes no more, with
/// a proof that the tree of one entry less accepts.
#[test]
fn an_insert_into_a_full_tree_is_refused() {
    panic_on_glitch();
    let mut platform = TestPlatform::new();
    let last = Entry::new(0x3000_0000, 7);
    let page = Entry::new(0x3000_0100, 1);
    // 32 bits set in the size: 31 nodes for the other subtrees, and none
    // to climb.
    let (nodes, root) = chain(last, 31);

    let mut tree = MerkleTree::new(&root, u32::MAX, last);
    assert!(verify(&tree, &mut platform, last, &nodes));
    assert!(!insert(&mut tree, &mut platform, page, &nodes));
    assert_state(&tree, &root, u32::MAX, last, "a full tree");
    // The size is what refuses, not the proof: no proof does better.
    for count in [0, 1, 30, 32] {
        let (nodes, root) = chain(last, count);
        let mut tree = MerkleTree::new(&root, u32::MAX, last);
        assert!(verify(&tree, &mut platform, last, &nodes));
        assert!(!insert(&mut tree, &mut platform, page, &nodes));
        assert_state(&tree, &root, u32::MAX, last, "a full tree");
    }

    // One entry less: the same insert is accepted, and is the last one.
    let mut tree = MerkleTree::new(&root, u32::MAX - 1, last);
    assert!(insert(&mut tree, &mut platform, page, &nodes));
    assert_eq!(tree.size.get(), u32::MAX);
    assert_eq!(tree.last_entry(), page);
    // The new leaf was attached one node up: its sibling is the subtree
    // that the previous last entry closed.
    let leaf = hash_entry(&mut platform, last);
    let subtree = proof_hash(&mut platform, leaf, proof(&nodes[..PROOF_NODE_SIZE]));
    let mut nodes = nodes;
    nodes[1..PROOF_NODE_SIZE].copy_from_slice(&subtree);
    assert!(verify(&tree, &mut platform, page, &nodes));

    let another = Entry::new(0x3000_0200, 1);
    assert!(!insert(&mut tree, &mut platform, another, &nodes));
    assert_eq!(tree.size.get(), u32::MAX);
    assert_eq!(tree.last_entry(), page);
    // A full tree is still updated.
    assert!(update(&mut tree, &mut platform, page, next(page), &nodes));
    assert_eq!(tree.size.get(), u32::MAX);
    assert_eq!(tree.last_entry(), next(page));
    assert!(!insert(&mut tree, &mut platform, another, &nodes));
}

/// A proof of the last entry with fewer nodes than the tree has other
/// subtrees: the number of nodes to climb would be negative.
#[test]
fn a_proof_shorter_than_the_size_requires_is_refused() {
    panic_on_glitch();
    let mut platform = TestPlatform::new();
    let last = Entry::new(0x3000_0000, 2);
    let page = Entry::new(0x3000_0100, 1);
    // (size, nodes): one node short, then many
    for (size, count) in [
        (3, 0),
        (7, 1),
        (0xffff, 14),
        (0xffff_fffe, 29),
        (0xffff_fffe, 0),
    ] {
        let (nodes, root) = chain(last, count);
        let mut tree = MerkleTree::new(&root, size, last);
        // The proof does lead to the root: its length is what is wrong.
        assert!(verify(&tree, &mut platform, last, &nodes));
        assert!(!insert(&mut tree, &mut platform, page, &nodes));
        assert_state(&tree, &root, size, last, "a short proof");
    }
    // With one node more, the same insert is accepted.
    for (size, count) in [(3, 1), (7, 2), (0xffff, 15), (0xffff_fffe, 30)] {
        let (nodes, root) = chain(last, count);
        let mut tree = MerkleTree::new(&root, size, last);
        assert!(insert(&mut tree, &mut platform, page, &nodes));
        assert_eq!(tree.size.get(), size + 1);
        assert_eq!(tree.last_entry(), page);
    }
}

/// A proof cannot have more than 32 nodes: the type refuses it, before
/// the tree is asked.
#[test]
fn a_proof_longer_than_32_nodes_is_not_a_proof() {
    assert!(Proof::new(&[0x4c; 32 * PROOF_NODE_SIZE]).is_ok());
    assert!(Proof::new(&[0x4c; 33 * PROOF_NODE_SIZE]).is_err());
}

// ------------------------------------------------- the flow signature

/// A word that a caller needs after an accepted page request.
const WORD: u32 = 0x3ca5_96c3;
const AFTER_VERIFY: Sealed = FlowSig::seal(&[STEP_VERIFY], WORD);
const AFTER_INSERT: Sealed = FlowSig::seal(&[STEP_INSERT], WORD);
const AFTER_UPDATE: Sealed = FlowSig::seal(&[STEP_VERIFY, STEP_UPDATE], WORD);

/// How a caller checks that an operation ran and accepted: the word it
/// needs comes out of the signature that the operation wrote in.
#[test]
fn an_accepted_operation_unseals_the_word_of_its_caller() {
    panic_on_glitch();
    let mut world = World::with_pages(5);
    let (entry, nodes) = (world.entry(2), world.host.proof(2));

    let mut flow = FlowSig::new();
    let ok = world
        .tree
        .verify_proof(&mut world.platform, entry, proof(&nodes), &mut flow);
    ok.assert_true();
    assert_eq!(flow.unseal(AFTER_VERIFY), WORD);

    let mut flow = FlowSig::new();
    let ok = world.tree.update(
        &mut world.platform,
        entry,
        next(entry),
        proof(&nodes),
        &mut flow,
    );
    ok.assert_true();
    assert_eq!(flow.unseal(AFTER_UPDATE), WORD);
    world.host.replace(2, next(entry));

    let nodes = world.proof_of_last();
    let page = Entry::new(0x2000_0000, 1);
    let mut flow = FlowSig::new();
    let ok = world
        .tree
        .insert(&mut world.platform, page, proof(&nodes), &mut flow);
    ok.assert_true();
    assert_eq!(flow.unseal(AFTER_INSERT), WORD);
}

/// The steps of the tree come after those of the caller, in one signature.
#[test]
fn the_steps_follow_those_of_the_caller() {
    panic_on_glitch();
    let mut world = World::with_pages(5);
    let (entry, nodes) = (world.entry(4), world.host.proof(4));
    const BEFORE: u32 = glitchshield::consts::ENUM_16;
    const AFTER: u32 = glitchshield::consts::ENUM_17;

    let mut flow = FlowSig::new();
    flow.step(BEFORE);
    let ok = world.tree.update(
        &mut world.platform,
        entry,
        next(entry),
        proof(&nodes),
        &mut flow,
    );
    flow.grant(AFTER, ok);
    flow.verify(FlowSig::expect(&[BEFORE, STEP_VERIFY, STEP_UPDATE, AFTER]));
}

/// A refusal leaves a signature that opens nothing.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_refused_verification_unseals_nothing() {
    panic_on_glitch();
    let mut world = World::with_pages(5);
    let (entry, nodes) = (world.entry(2), world.host.proof(2));
    let mut flow = FlowSig::new();
    let ok = world
        .tree
        .verify_proof(&mut world.platform, next(entry), proof(&nodes), &mut flow);
    ok.assert_false();
    let _ = flow.unseal(AFTER_VERIFY);
}

#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_refused_insert_unseals_nothing() {
    panic_on_glitch();
    let mut world = World::with_pages(5);
    let nodes = world.host.proof(0);
    let page = Entry::new(0x2000_0000, 1);
    let mut flow = FlowSig::new();
    let ok = world
        .tree
        .insert(&mut world.platform, page, proof(&nodes), &mut flow);
    ok.assert_false();
    let _ = flow.unseal(AFTER_INSERT);
}

#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_refused_update_unseals_nothing() {
    panic_on_glitch();
    let mut world = World::with_pages(5);
    let (entry, nodes) = (world.entry(2), world.host.proof(3));
    let mut flow = FlowSig::new();
    let ok = world.tree.update(
        &mut world.platform,
        entry,
        next(entry),
        proof(&nodes),
        &mut flow,
    );
    ok.assert_false();
    let _ = flow.unseal(AFTER_UPDATE);
}

/// What a fault that skips the call leaves: no step.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn an_operation_that_did_not_run_unseals_nothing() {
    panic_on_glitch();
    let flow = FlowSig::new();
    let _ = flow.unseal(AFTER_VERIFY);
}

/// A verification does not stand for an update: the caller of an update
/// that stopped after its verification finds a step missing.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_verification_is_not_an_update() {
    panic_on_glitch();
    let mut world = World::with_pages(5);
    let (entry, nodes) = (world.entry(2), world.host.proof(2));
    let mut flow = FlowSig::new();
    let ok = world
        .tree
        .verify_proof(&mut world.platform, entry, proof(&nodes), &mut flow);
    ok.assert_true();
    let _ = flow.unseal(AFTER_UPDATE);
}

// ------------------------------------------------ 3. against upstream

fn entry_of(raw: RawEntry) -> Entry {
    Entry::new(raw.0, raw.1)
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "an even number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn digest(text: &str) -> Digest {
    hex(text).try_into().expect("32 bytes")
}

/// The nodes of the proof of a step, as they are on the wire.
fn nodes_of(step: &Step) -> Vec<u8> {
    let nodes: Vec<u8> = step.proof.iter().flat_map(|node| hex(node)).collect();
    assert_eq!(nodes.len(), step.proof.len() * PROOF_NODE_SIZE);
    nodes
}

/// Each sequence that upstream's `merkle.c` was given, with the same
/// proofs: the same answer, and the same root, size and last entry after
/// every step.
#[test]
fn the_answers_and_the_roots_are_upstreams() {
    panic_on_glitch();
    for section in SECTIONS {
        let mut platform = TestPlatform::new();
        let mut tree = MerkleTree::new(&digest(section.root), section.size, entry_of(section.last));
        for (number, step) in section.steps.iter().enumerate() {
            let what = format!("{}, step {number} {}", section.name, step.note);
            let nodes = nodes_of(step);
            let answer = match step.op {
                Op::Verify(entry) => verify(&tree, &mut platform, entry_of(entry), &nodes),
                Op::Insert(entry) => insert(&mut tree, &mut platform, entry_of(entry), &nodes),
                Op::Update(old, new) => update(
                    &mut tree,
                    &mut platform,
                    entry_of(old),
                    entry_of(new),
                    &nodes,
                ),
            };
            assert_eq!(answer, step.accepted, "{what}");
            assert_state(
                &tree,
                &digest(step.root),
                step.size,
                entry_of(step.last),
                &what,
            );
        }
    }
}

/// The reference tree is upstream's host: the same roots, and for every
/// honest step the proof that upstream's `proof_path` made.
#[test]
fn the_reference_tree_is_upstreams_host() {
    let mut proofs = 0;
    for section in SECTIONS {
        let Some(len) = section.host else {
            continue;
        };
        let mut host = ReferenceTree::new(sha256);
        for index in 0..len {
            host.push(entry_of(initial_entry(index)));
        }
        assert_eq!(host.root(), digest(section.root), "{}", section.name);
        assert_eq!(host.len() as u32, section.size);
        assert_eq!(host.last().unwrap_or(NO_ENTRY), entry_of(section.last));

        for (number, step) in section.steps.iter().enumerate() {
            let what = format!("{}, step {number} {}", section.name, step.note);
            let index_of = |entry: RawEntry| {
                let index = host.position(entry.0).expect("a page of the host");
                assert_eq!(host.get(index), Some(entry_of(entry)), "{what}");
                index
            };
            if step.honest {
                let expected = match step.op {
                    Op::Verify(entry) | Op::Update(entry, _) => host.proof(index_of(entry)),
                    Op::Insert(_) if host.is_empty() => Vec::new(),
                    Op::Insert(_) => host.proof(host.len() - 1),
                };
                assert_eq!(expected, nodes_of(step), "{what}");
                assert!(step.accepted, "{what}");
                proofs += 1;
            }
            if step.accepted {
                match step.op {
                    Op::Verify(_) => {}
                    Op::Insert(entry) => host.push(entry_of(entry)),
                    Op::Update(old, new) => {
                        let index = index_of(old);
                        host.replace(index, entry_of(new));
                    }
                }
            }
            assert_eq!(host.root(), digest(step.root), "{what}");
            assert_eq!(host.len() as u32, step.size, "{what}");
            assert_eq!(host.last().unwrap_or(NO_ENTRY), entry_of(step.last));
        }
    }
    assert!(proofs > 0);
}

/// What the tests above rely on being in the vectors: every operation,
/// accepted and refused, and the sizes around the powers of two.
#[test]
fn the_vectors_cover_what_they_should() {
    let (mut accepted, mut refused) = ([0; 3], [0; 3]);
    let mut sizes = Vec::new();
    for section in SECTIONS {
        assert!(!section.steps.is_empty(), "{}", section.name);
        sizes.push(section.size);
        for step in section.steps {
            let kind = match step.op {
                Op::Verify(_) => 0,
                Op::Insert(_) => 1,
                Op::Update(..) => 2,
            };
            if step.accepted {
                accepted[kind] += 1;
            } else {
                refused[kind] += 1;
                assert!(!step.honest && !step.note.is_empty());
            }
            sizes.push(step.size);
        }
    }
    assert!(accepted.iter().all(|&count| count > 0), "{accepted:?}");
    assert!(refused.iter().all(|&count| count > 0), "{refused:?}");
    for size in [
        0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257,
    ] {
        assert!(sizes.contains(&size), "no tree of {size} entries");
    }
    for size in [4095, 4096, 4097, u32::MAX - 1, u32::MAX] {
        assert!(sizes.contains(&size), "no tree of {size} entries");
    }
}
