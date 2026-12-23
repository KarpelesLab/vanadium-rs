// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The tree of the host against the trusted state of the device: over a
//! random sequence of inserts and updates, the device follows every change
//! on the proof that the host gives, accepts every proof of the host, and
//! holds the root of the host.

use glitchshield::{FlowSig, GsBool};
use vanadium_rs::merkle::{MerkleTree, STEP_INSERT, STEP_UPDATE, STEP_VERIFY};
use vanadium_rs::proof::{Entry, Proof};
use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform};
use vanadium_rs_host::tree::{Tree, TreeError, TreeProof};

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

/// A device and the host it talks to.
struct World {
    platform: SoftwarePlatform<Disconnected>,
    device: MerkleTree,
    host: Tree,
    /// Pages created so far: the next one gets the next address.
    pages: u32,
}

/// The trusted state that a manifest made from `host` would start.
fn state_of(host: &Tree) -> MerkleTree {
    MerkleTree::new(
        &host.root(),
        host.len() as u32,
        host.last().unwrap_or(NO_ENTRY),
    )
}

/// Reads an answer of the device; an acceptance must have left its steps
/// in the flow signature.
fn accepted(answer: GsBool, flow: &FlowSig, steps: &[u32]) -> bool {
    if answer == GsBool::TRUE {
        flow.verify(FlowSig::expect(steps));
        true
    } else {
        assert_eq!(answer, GsBool::FALSE, "an answer is TRUE or FALSE");
        false
    }
}

/// Whether `tree` accepts `proof` for `entry`.
fn verifies(
    platform: &mut SoftwarePlatform<Disconnected>,
    tree: &MerkleTree,
    entry: Entry,
    proof: &TreeProof,
) -> bool {
    let bytes = proof.to_bytes().unwrap();
    let proof = Proof::parse(&bytes).unwrap();
    let mut flow = FlowSig::new();
    let answer = tree.verify_proof(platform, entry, proof, &mut flow);
    accepted(answer, &flow, &[STEP_VERIFY])
}

impl World {
    /// A host with `len` provisioned pages, and a device started from its
    /// manifest.
    fn with_pages(len: u32) -> Self {
        glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
        let mut host = Tree::new();
        for i in 0..len {
            host.insert(Entry::new(0x1000_0000 + 0x100 * i, 0)).unwrap();
        }
        Self {
            platform: SoftwarePlatform::with_test_keys(Disconnected),
            device: state_of(&host),
            host,
            pages: 0,
        }
    }

    /// The device accepts the proof that the host gives for the entry at
    /// `index`, and so does a device that starts from the root of the
    /// host: the two hold the same root. The same proof is refused for
    /// the page at any other counter.
    #[track_caller]
    fn check(&mut self, index: usize) {
        let entry = self.host.get(index).unwrap();
        let proof = self.host.proof(index).unwrap();
        let fresh = state_of(&self.host);
        assert!(
            verifies(&mut self.platform, &self.device, entry, &proof),
            "entry {index} of {} on the device",
            self.host.len()
        );
        assert!(
            verifies(&mut self.platform, &fresh, entry, &proof),
            "entry {index} of {} from the root of the host",
            self.host.len()
        );
        for counter in [entry.counter.wrapping_sub(1), entry.counter.wrapping_add(1)] {
            let other = Entry::new(entry.addr, counter);
            assert!(
                !verifies(&mut self.platform, &self.device, other, &proof),
                "another version of entry {index}"
            );
        }
    }

    /// Every entry of the host.
    #[track_caller]
    fn check_all(&mut self) {
        for index in 0..self.host.len() {
            self.check(index);
        }
    }

    /// The device commits a new page. The host answers with the proof of
    /// its last entry before the insert, as the page server does.
    #[track_caller]
    fn insert(&mut self) -> usize {
        let entry = Entry::new(0x2000_0000 + 0x100 * self.pages, 1);
        self.pages += 1;

        let proof = match self.host.len().checked_sub(1) {
            Some(last) => self.host.proof(last).unwrap(),
            None => TreeProof::default(),
        };
        let index = self.host.insert(entry).unwrap();
        assert_eq!(index, self.host.len() - 1);

        let bytes = proof.to_bytes().unwrap();
        let mut flow = FlowSig::new();
        let answer = self.device.insert(
            &mut self.platform,
            entry,
            Proof::parse(&bytes).unwrap(),
            &mut flow,
        );
        assert!(
            accepted(answer, &flow, &[STEP_INSERT]),
            "insert after {} entries",
            index
        );
        index
    }

    /// The device commits the page at `index` again. The host answers
    /// with the proof of the entry before the update.
    #[track_caller]
    fn update(&mut self, index: usize) {
        let old = self.host.get(index).unwrap();
        let new = Entry::new(old.addr, old.counter.wrapping_add(1));

        let proof = self.host.proof(index).unwrap();
        assert_eq!(self.host.update(new.addr, new.counter), Ok(index));

        let bytes = proof.to_bytes().unwrap();
        let mut flow = FlowSig::new();
        let answer = self.device.update(
            &mut self.platform,
            old,
            new,
            Proof::parse(&bytes).unwrap(),
            &mut flow,
        );
        assert!(
            accepted(answer, &flow, &[STEP_VERIFY, STEP_UPDATE]),
            "update of {index} in {} entries",
            self.host.len()
        );
    }
}

#[test]
fn every_proof_of_a_growing_tree_is_accepted() {
    // From nothing, through every size up to 130: all the shapes of a tree
    // around the powers of two.
    let mut world = World::with_pages(0);
    for _ in 0..130 {
        world.insert();
        world.check_all();
    }
}

#[test]
fn the_device_follows_a_random_sequence_of_inserts_and_updates() {
    for (seed, provisioned, steps) in [(1, 0, 1500), (2, 1, 1500), (3, 5, 1500), (4, 64, 1500)] {
        let mut rng = Rng(seed);
        let mut world = World::with_pages(provisioned);
        world.check_all();
        let (mut inserts, mut updates) = (0, 0);
        for step in 0..steps {
            // Two updates for one insert, as a device that evicts does.
            let changed = if world.host.is_empty() || rng.below(3) == 0 {
                inserts += 1;
                world.insert()
            } else {
                updates += 1;
                let index = rng.below(world.host.len());
                world.update(index);
                index
            };
            // What changed, the last entry, and one entry anywhere.
            world.check(changed);
            world.check(world.host.len() - 1);
            world.check(rng.below(world.host.len()));
            if step % 250 == 0 {
                world.check_all();
            }
        }
        world.check_all();
        assert!(inserts > steps / 4 && updates > steps / 2);
    }
}

#[test]
fn a_page_is_updated_many_times() {
    let mut world = World::with_pages(3);
    let index = world.insert();
    for _ in 0..300 {
        world.update(index);
        world.update(1);
    }
    world.check_all();
    assert_eq!(world.host.get(index).unwrap().counter, 301);
    assert_eq!(world.host.get(1).unwrap().counter, 300);
}

#[test]
fn what_the_host_tree_refuses_leaves_the_device_in_step() {
    let mut world = World::with_pages(4);
    let present = world.host.get(2).unwrap();
    assert_eq!(
        world.host.insert(Entry::new(present.addr, 7)),
        Err(TreeError::Present)
    );
    assert_eq!(world.host.update(0x3000_0000, 1), Err(TreeError::Absent));
    world.check_all();
}
