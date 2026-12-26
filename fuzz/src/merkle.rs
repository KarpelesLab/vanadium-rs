// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The tree of the device against the full tree of the host: the device,
//! which keeps a root, a size and the last entry, accepts what the full
//! tree agrees with and nothing else.
//!
//! # The session
//!
//! A full tree ([`Tree`]) is filled with some entries, and a
//! [`MerkleTree`] is made of its root, its size and its last entry, as a
//! manifest would give them. The input is then a list of the three
//! operations of the device, each on an entry of the full tree with the
//! proof that the full tree gives for it, or with an entry and a proof
//! that the input spoils: see [`Operation`] and [`SPOILS`].
//!
//! # What is checked
//!
//! * `verify_proof` and `update` accept exactly when the leaf hash of
//!   the entry, combined with the nodes of the proof, gives the root of
//!   the full tree: this is computed here, from the documentation. The
//!   only proof that does is the one that the full tree gives for an
//!   entry that it holds, up to the spelling of the side of a node.
//!   An update to the entry that is there already is refused whatever
//!   its proof: the verification of the proof is then recorded with its
//!   own answer, and the update with a refusal.
//! * `insert` accepts any proof when the tree is empty, and otherwise
//!   exactly when the proof proves the last entry.
//! * After an operation that is accepted, the full tree does the same,
//!   and the device is at its root, its size and its last entry. The
//!   root is compared through the device itself, which must accept the
//!   proofs of the full tree; the size and the last entry through its
//!   `Debug`, which shows them.
//! * After an operation that is refused, the device is as it was.
//! * The answer is `TRUE` or `FALSE`, and the flow signature of the
//!   caller has the documented steps with that answer: `STEP_VERIFY`,
//!   `STEP_INSERT`, or `STEP_VERIFY` then `STEP_UPDATE`.
//! * Nothing panics and the glitch handler is not called.
//!
//! # A size that is not the size of the tree
//!
//! `MerkleTree::new` checks nothing: its values are trusted because the
//! manifest was signed. One mode of the input gives the device another
//! size than that of the full tree: `u32::MAX`, where `insert` must
//! refuse, 0, where it must accept without a proof and become the tree of
//! one entry, or any other, where an insertion that is accepted gives a
//! root that no tree has. From then on the root is unknown to the target,
//! and only what holds without it is checked: no panic, an answer that is
//! a decision, the steps, a size that is one more after an insertion that
//! is accepted, a device that a refusal leaves as it was.
//!
//! # A tree too large to hold
//!
//! The trees above have a few dozen entries, and their proofs a few
//! nodes. The other mode of the input starts from a tree of up to
//! `u32::MAX` entries that are all the same, which needs no memory: a
//! complete subtree of equal leaves has a hash that depends on its height
//! alone. The target keeps that tree as an append-only tree is kept, by
//! the hash of each of its complete subtrees, with the nodes between the
//! last entry and the root of the last of them: see [`Large`]. It knows
//! the root and the proof of the last entry, and follows an insertion and
//! an update of the last entry. The device is checked against it as
//! against the full tree, with proofs of up to 31 nodes, at the sizes
//! where a subtree closes and at the last size: `insert` must refuse at
//! `u32::MAX` and accept, with the proof of the last entry, one below.
//!
//! Such a tree holds one entry many times, which the tree of a pager
//! does not: "nothing here checks that an address is in the tree once".
//! The same entry then has a proof for each of its places, and an update
//! replaces the copy that the proof names. The session ends when the
//! device accepts an update with another proof than the one of the last
//! place, since the target only follows that one.

use glitchshield::consts::ENUM_16;
use glitchshield::{FlowSig, GsBool};
use vanadium_rs::merkle::{MerkleTree, STEP_INSERT, STEP_UPDATE, STEP_VERIFY};
use vanadium_rs::proof::{Entry, PROOF_NODE_SIZE, Proof};
use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform, sha256};
use vanadium_rs_host::tree::Tree;

use crate::input::{Input, Random};
use crate::tamper;
use crate::{decided, flow_after, same_flow};

/// Size of one operation in the input.
pub const RECORD: usize = 8;

/// Most operations that one input runs.
pub const MAX_OPERATIONS: usize = 96;

/// Number of ways to spoil an entry and its proof: see [`Session::spoil`].
pub const SPOILS: u8 = 14;

/// A step of the caller, recorded before the operation: the steps of the
/// tree come after what the flow holds already.
const STEP_CALLER: u32 = ENUM_16;

/// Most proofs that are kept to be given again later.
const MAX_RECORDED: usize = 64;

/// One operation of the input: [`RECORD`] bytes.
///
/// | Bytes | Field |
/// |---|---|
/// | 0 | `op`, modulo 3: `verify_proof`, `insert`, `update` |
/// | 1 | `which`: the entry, as an index modulo the size of the tree |
/// | 2–3 | `counter`: the counter of the new entry |
/// | 4 | `spoil`: 0 for the proof of the full tree, or one more than the way to spoil it |
/// | 5–7 | `a`, `b`, `c`: the parameters of the spoiling |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Operation {
    /// The operation.
    pub op: u8,
    /// Which entry.
    pub which: u8,
    /// The counter of the new entry.
    pub counter: u16,
    /// How the entry and its proof are spoiled, if they are.
    pub spoil: u8,
    /// Parameters of the spoiling.
    pub a: u8,
    /// See [`a`](Self::a).
    pub b: u8,
    /// See [`a`](Self::a).
    pub c: u8,
}

/// The operations, as [`Operation::op`] names them.
pub mod op {
    /// `verify_proof`.
    pub const VERIFY: u8 = 0;
    /// `insert`.
    pub const INSERT: u8 = 1;
    /// `update`.
    pub const UPDATE: u8 = 2;
}

impl Operation {
    /// Reads one operation.
    pub fn read(input: &mut Input<'_>) -> Option<Self> {
        let [op, which, c0, c1, spoil, a, b, c] = input.array::<RECORD>()?;
        Some(Self {
            op,
            which,
            counter: u16::from_le_bytes([c0, c1]),
            spoil,
            a,
            b,
            c,
        })
    }

    /// The operation as the input has it.
    pub fn to_bytes(self) -> [u8; RECORD] {
        let [c0, c1] = self.counter.to_le_bytes();
        [
            self.op, self.which, c0, c1, self.spoil, self.a, self.b, self.c,
        ]
    }
}

/// The hash that the documentation gives for `entry` and the nodes of a
/// proof: the leaf is `SHA256(0x00 ‖ entry)`, and each node is hashed
/// with what is below it, on the side that it names.
pub fn fold(entry: Entry, nodes: &[u8]) -> [u8; 32] {
    let mut digest = sha256(&[&[0x00], &entry.to_bytes()]);
    let (nodes, _) = nodes.as_chunks::<PROOF_NODE_SIZE>();
    for node in nodes {
        let (side, sibling) = node.split_at(1);
        digest = match side {
            b"L" => sha256(&[&[0x01], sibling, &digest]),
            _ => sha256(&[&[0x01], &digest, sibling]),
        };
    }
    digest
}

/// The root of the tree of RFC 6962 over `entries`: the hash of nothing
/// for no entry, `SHA256(0x00 ‖ entry)` for one, and otherwise
/// `SHA256(0x01 ‖ left ‖ right)`, split at the largest power of two below
/// their number.
pub fn root(entries: &[Entry]) -> [u8; 32] {
    match entries {
        [] => sha256(&[]),
        [entry] => sha256(&[&[0x00], &entry.to_bytes()]),
        _ => {
            let split = entries.len().next_power_of_two() / 2;
            let (left, right) = entries.split_at(split);
            sha256(&[&[0x01], &root(left), &root(right)])
        }
    }
}

/// What the `Debug` of a device shows: its size and its last entry. The
/// root is not shown.
fn shown(size: u32, last: Entry) -> String {
    format!("{:?}", MerkleTree::new(&[0; 32], size, last))
}

/// The platform of the device: its hash function, and no host.
type Platform = SoftwarePlatform<Disconnected>;

/// What the verification of the proof records in an update: the answer
/// of the update, unless the update is to the entry that is there
/// already. That one is refused, and its proof has an answer of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verified {
    /// As the operation answers.
    AsAnswered,
    /// The proof proves, or does not, whatever the operation answers.
    Known(bool),
    /// The model does not know the root, and so not whether it proves.
    Unknown,
}

impl Verified {
    /// For an update of `old` to `new` whose proof proves `old`, if the
    /// model knows.
    fn of_update(old: Entry, new: Entry, proves: Option<bool>) -> Self {
        match (old == new, proves) {
            (false, _) => Self::AsAnswered,
            (true, Some(proves)) => Self::Known(proves),
            (true, None) => Self::Unknown,
        }
    }
}

/// Runs one operation of the device with the flow of a caller, and checks
/// its answer and its steps. Returns whether it accepted.
fn call(
    device: &mut MerkleTree,
    platform: &mut Platform,
    steps: &[u32],
    expected: Option<bool>,
    operation: impl FnOnce(&mut MerkleTree, &mut Platform, &mut FlowSig) -> GsBool,
) -> bool {
    call_verified(
        device,
        platform,
        steps,
        expected,
        Verified::AsAnswered,
        operation,
    )
}

/// [`call`], where the first step is the verification of a proof and
/// `verified` says what it records.
fn call_verified(
    device: &mut MerkleTree,
    platform: &mut Platform,
    steps: &[u32],
    expected: Option<bool>,
    verified: Verified,
    operation: impl FnOnce(&mut MerkleTree, &mut Platform, &mut FlowSig) -> GsBool,
) -> bool {
    let mut flow = FlowSig::new();
    flow.step(STEP_CALLER);
    let answer = operation(device, platform, &mut flow);
    let accepted = decided(answer);
    if let Some(expected) = expected {
        assert_eq!(accepted, expected, "the answer of the device");
    }

    // The steps, each with the answer: but for the verification of a
    // proof that has an answer of its own.
    let with = |first: bool| {
        let mut granted = vec![(STEP_CALLER, true)];
        granted.extend(steps.iter().map(|step| (*step, accepted)));
        if let Some(step) = granted.get_mut(1) {
            step.1 = first;
        }
        flow_after(&granted)
    };
    let recorded = match verified {
        Verified::AsAnswered => same_flow(&flow, &with(accepted)),
        Verified::Known(proves) => same_flow(&flow, &with(proves)),
        Verified::Unknown => same_flow(&flow, &with(true)) || same_flow(&flow, &with(false)),
    };
    assert!(recorded, "the flow");
    let path = [&[STEP_CALLER], steps].concat();
    let granted = FlowSig::expect(&path);
    if accepted {
        // The caller's check: it calls the glitch handler unless every
        // step is there.
        flow.verify(granted);
    } else {
        let mut all = FlowSig::new();
        path.iter().for_each(|step| all.step(*step));
        assert!(
            !same_flow(&flow, &all),
            "a refusal with the flow of an acceptance"
        );
    }
    accepted
}

struct Session {
    platform: Platform,
    device: MerkleTree,
    full: Tree,
    /// The root of the device is the root of `full`.
    in_step: bool,
    /// The device was given the size and the last entry of `full`.
    sized: bool,
    /// The size that the device must hold.
    size: u32,
    /// The last entry that the device must hold.
    last: Entry,
    /// Proofs of earlier moments, each with its entry.
    recorded: Vec<(Entry, Vec<u8>)>,
    /// Number of addresses given to new entries.
    fresh: u32,
}

impl Session {
    /// The proof that the full tree gives for its entry `index`, as a
    /// count and nodes. A proof of no node when there is no such entry.
    fn honest(&self, index: usize) -> Vec<u8> {
        match self.full.proof(index) {
            Some(proof) => proof.to_bytes().expect("a proof of the full tree"),
            None => vec![0],
        }
    }

    /// Whether the device describes the full tree: its root, its size and
    /// its last entry.
    fn describes(&self) -> bool {
        self.in_step
            && self.size as usize == self.full.len()
            && self.full.last().is_none_or(|last| last == self.last)
    }

    /// Does `proof` prove `entry` against the root of the device? `None`
    /// when the target does not know the root.
    fn proves(&self, entry: Entry, proof: &[u8]) -> Option<bool> {
        if !self.in_step {
            return None;
        }
        let proves = fold(entry, &proof[1..]) == self.full.root();
        // Only the proof of the full tree does, for an entry that it
        // holds.
        let held = self
            .full
            .position(entry.addr)
            .filter(|index| self.full.get(*index) == Some(entry));
        let honest = held.is_some_and(|index| {
            tamper::spelled(proof, 0) == tamper::spelled(&self.honest(index), 0)
        });
        assert_eq!(proves, honest, "a proof that is not the full tree's");
        Some(proves)
    }

    /// An address that the full tree does not hold.
    fn fresh_address(&mut self, wanted: u32) -> u32 {
        let mut addr = wanted;
        while self.full.position(addr).is_some() {
            self.fresh += 1;
            addr = 0x8000_0000 | self.fresh << 8;
        }
        addr
    }

    /// Keeps an entry and its proof, to give them again when the tree has
    /// changed.
    fn record(&mut self, entry: Entry, proof: &[u8]) {
        if self.recorded.len() < MAX_RECORDED {
            self.recorded.push((entry, proof.to_vec()));
        }
    }

    /// Spoils `entry` and its `proof`.
    ///
    /// | Way | What is given to the device |
    /// |---|---|
    /// | 0 | the proof with one bit of a node flipped |
    /// | 1 | without one node |
    /// | 2 | with one node twice |
    /// | 3 | with two nodes exchanged |
    /// | 4 | with the side of one node changed |
    /// | 5 | with the side of one node spelled otherwise |
    /// | 6 | the proof of another entry of the tree |
    /// | 7 | a proof of an earlier moment, with the entry as it is now |
    /// | 8 | the entry and the proof of an earlier moment |
    /// | 9 | the entry at another counter or another address |
    /// | 10 | the proof and one more node |
    /// | 11 | no node |
    /// | 12 | nodes of random bytes |
    /// | 13 | the entry of an earlier moment, with the proof as it is now |
    fn spoil(&self, entry: &mut Entry, proof: &mut Vec<u8>, operation: Operation) {
        let Operation { a, b, c, .. } = operation;
        let (a, b) = (usize::from(a), usize::from(b));
        let earlier = (!self.recorded.is_empty()).then(|| &self.recorded[a % self.recorded.len()]);
        let mut random = Random::new(u64::from_le_bytes([a as u8, b as u8, c, 0, 0, 0, 0, 1]));
        match (operation.spoil - 1) % SPOILS {
            0 => tamper::flip(&mut proof[1..], a << 8 | b),
            1 => tamper::edit_nodes(proof, 0, |nodes| {
                if !nodes.is_empty() {
                    nodes.remove(a % nodes.len());
                }
            }),
            2 => tamper::edit_nodes(proof, 0, |nodes| {
                if !nodes.is_empty() {
                    nodes.insert(b % nodes.len(), nodes[a % nodes.len()]);
                }
            }),
            3 => tamper::edit_nodes(proof, 0, |nodes| {
                if !nodes.is_empty() {
                    let len = nodes.len();
                    nodes.swap(a % len, b % len);
                }
            }),
            4 => tamper::edit_nodes(proof, 0, |nodes| {
                if !nodes.is_empty() {
                    let node = a % nodes.len();
                    nodes[node][0] = if nodes[node][0] == b'L' { b'R' } else { b'L' };
                }
            }),
            5 => tamper::set_side(proof, 0, a, c),
            6 => *proof = self.honest(a % self.full.len().max(1)),
            7 => *proof = earlier.map_or(vec![0], |(_, proof)| proof.clone()),
            8 => {
                if let Some((old, earlier)) = earlier {
                    *entry = *old;
                    *proof = earlier.clone();
                }
            }
            9 => match c % 4 {
                0 => entry.counter = entry.counter.wrapping_add(1),
                1 => entry.counter = entry.counter.wrapping_sub(1),
                2 => entry.counter ^= 1 << (a % 32),
                _ => entry.addr ^= 1 << (a % 32),
            },
            10 => tamper::edit_nodes(proof, 0, |nodes| {
                let node: [u8; PROOF_NODE_SIZE] = random.bytes(PROOF_NODE_SIZE)[..]
                    .try_into()
                    .expect("a node");
                nodes.insert(a % (nodes.len() + 1), node);
            }),
            11 => *proof = vec![0],
            12 => {
                let count = a % 34;
                *proof = [vec![count as u8], random.bytes(count * PROOF_NODE_SIZE)].concat();
            }
            _ => {
                if let Some((old, _)) = earlier {
                    *entry = *old;
                }
            }
        }
    }

    /// Runs one operation of the device: see [`call`].
    fn call(
        &mut self,
        steps: &[u32],
        expected: Option<bool>,
        operation: impl FnOnce(&mut MerkleTree, &mut Platform, &mut FlowSig) -> GsBool,
    ) -> bool {
        call(
            &mut self.device,
            &mut self.platform,
            steps,
            expected,
            operation,
        )
    }

    /// The device is at the size and the last entry that it must hold,
    /// and at the root of the full tree if the target knows its root.
    fn check(&mut self, turn: usize) {
        let shown_now = format!("{:?}", self.device);
        assert_eq!(shown_now, shown(self.size, self.last), "the state");
        if self.sized {
            assert!(self.describes(), "the device and the full tree differ");
        }
        if !self.in_step || self.full.is_empty() {
            return;
        }
        // The root of the full tree is the one of the definition: now and
        // then, since it hashes every entry.
        if turn.is_multiple_of(16) {
            assert_eq!(self.full.root(), root(self.full.entries()), "the root");
        }
        // The device accepts the proofs of the full tree: it holds its
        // root.
        let len = self.full.len();
        for index in [len - 1, turn % len] {
            let entry = self.full.get(index).expect("an entry");
            let proof = self.honest(index);
            assert_eq!(fold(entry, &proof[1..]), self.full.root());
            let parsed = Proof::parse(&proof).expect("a proof of the full tree");
            let accepted = self.call(&[STEP_VERIFY], Some(true), |device, platform, flow| {
                device.verify_proof(platform, entry, parsed, flow)
            });
            assert!(accepted, "the device is not at the root of the full tree");
        }
    }

    fn step(&mut self, operation: Operation, turn: usize) {
        let len = self.full.len();
        let index = usize::from(operation.which) % len.max(1);
        let counter = u32::from(operation.counter) * 0x0001_0001;
        match operation.op % 3 {
            op::VERIFY => {
                let mut entry = self.full.get(index).unwrap_or(self.last);
                let mut proof = self.honest(index);
                self.record(entry, &proof);
                if operation.spoil != 0 {
                    self.spoil(&mut entry, &mut proof, operation);
                }
                // More than 32 nodes: not a proof, and nothing to give.
                let Ok(parsed) = Proof::parse(&proof) else {
                    return;
                };
                let expected = self.proves(entry, &proof);
                self.call(&[STEP_VERIFY], expected, |device, platform, flow| {
                    device.verify_proof(platform, entry, parsed, flow)
                });
            }
            op::INSERT => {
                let wanted = u32::from_le_bytes([0, operation.which, operation.a, operation.b]);
                let entry = Entry::new(self.fresh_address(wanted), counter);
                // The proof of the last entry of the device.
                let last = self.full.position(self.last.addr).unwrap_or(len);
                let mut proof = self.honest(last);
                self.record(self.last, &proof);
                if operation.spoil != 0 {
                    let mut unused = entry;
                    self.spoil(&mut unused, &mut proof, operation);
                }
                let Ok(parsed) = Proof::parse(&proof) else {
                    return;
                };
                let described = self.describes();
                let others = (self.size.count_ones() as usize).wrapping_sub(1);
                let expected = match self.size {
                    // Not read.
                    0 => Some(true),
                    u32::MAX => Some(false),
                    _ => self.proves(self.last, &proof).map(|proves| {
                        // The proof of the last entry of a tree has a
                        // node for each of its other subtrees.
                        assert!(!(described && proves) || parsed.len() >= others);
                        proves && parsed.len() >= others
                    }),
                };
                let accepted = self.call(&[STEP_INSERT], expected, |device, platform, flow| {
                    device.insert(platform, entry, parsed, flow)
                });
                if accepted {
                    if self.size == 0 {
                        // The tree of this entry alone.
                        self.full = Tree::new();
                        self.in_step = true;
                        self.sized = true;
                    } else if !described {
                        // A root that was made with another size.
                        self.in_step = false;
                    }
                    self.full.insert(entry).expect("an address that is new");
                    self.size += 1;
                    self.last = entry;
                }
            }
            _ => {
                let mut old = self.full.get(index).unwrap_or(self.last);
                let mut proof = self.honest(index);
                self.record(old, &proof);
                if operation.spoil != 0 {
                    self.spoil(&mut old, &mut proof, operation);
                }
                let Ok(parsed) = Proof::parse(&proof) else {
                    return;
                };
                // The same page at another counter, as the pager does and
                // as the full tree can follow. At the counter that it
                // has, it is the entry that is there: refused.
                let new = Entry::new(old.addr, counter);
                let proves = self.proves(old, &proof);
                let expected = if old == new { Some(false) } else { proves };
                let steps = [STEP_VERIFY, STEP_UPDATE];
                let accepted = call_verified(
                    &mut self.device,
                    &mut self.platform,
                    &steps,
                    expected,
                    Verified::of_update(old, new, proves),
                    |device, platform, flow| device.update(platform, old, new, parsed, flow),
                );
                if accepted {
                    // The last entry follows if it is the one replaced.
                    if old == self.last {
                        self.last = new;
                    }
                    if self.in_step {
                        let updated = self.full.update(new.addr, new.counter);
                        assert!(updated.is_ok(), "an entry that the tree does not hold");
                    }
                }
            }
        }
        self.check(turn);
    }
}

/// The hash of a node over two subtrees.
fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[0x01], left, right])
}

/// A tree of any size, kept as an append-only tree is: see the
/// [module documentation](self).
struct Large {
    /// The complete subtrees that the tree is a row of, the largest
    /// first: the height and the hash of each. One for each bit of the
    /// size.
    subtrees: Vec<(u32, [u8; 32])>,
    /// The siblings between the last entry and the root of the last
    /// subtree, from the bottom. All are on the left: the last entry is
    /// the rightmost.
    climb: Vec<[u8; 32]>,
    size: u32,
    last: Entry,
}

impl Large {
    /// The tree of `size` entries that are all `entry`. `size` is not 0.
    fn uniform(size: u32, entry: Entry) -> Self {
        // The complete subtree of each height.
        let mut complete = vec![fold(entry, &[])];
        for height in 0..31 {
            complete.push(node(&complete[height], &complete[height]));
        }
        let heights = (0..32).rev().filter(|height| size >> height & 1 == 1);
        let subtrees: Vec<_> = heights
            .map(|height| (height, complete[height as usize]))
            .collect();
        let lowest = size.trailing_zeros() as usize;
        Self {
            subtrees,
            climb: complete[..lowest].to_vec(),
            size,
            last: entry,
        }
    }

    /// The root: each subtree is the left sibling of what the smaller
    /// ones make.
    fn root(&self) -> [u8; 32] {
        let mut subtrees = self.subtrees.iter().rev();
        let (_, mut root) = *subtrees.next().expect("a tree that is not empty");
        for (_, subtree) in subtrees {
            root = node(subtree, &root);
        }
        root
    }

    /// The proof of the last entry, as a count and nodes: the climb in
    /// the last subtree, then every other subtree, the smallest first.
    fn proof(&self) -> Vec<u8> {
        let others = self.subtrees.iter().rev().skip(1).map(|(_, hash)| hash);
        let siblings: Vec<_> = self.climb.iter().chain(others).collect();
        let mut proof = vec![siblings.len() as u8];
        for sibling in siblings {
            proof.push(b'L');
            proof.extend_from_slice(sibling);
        }
        proof
    }

    /// Appends `entry`: a subtree of one leaf, joined to the one before
    /// it as long as both have the same height.
    fn append(&mut self, entry: Entry) {
        self.subtrees.push((0, fold(entry, &[])));
        self.climb.clear();
        while let [.., (before, left), (height, right)] = self.subtrees[..]
            && before == height
        {
            self.subtrees.truncate(self.subtrees.len() - 2);
            self.subtrees.push((height + 1, node(&left, &right)));
            self.climb.push(left);
        }
        self.size += 1;
        self.last = entry;
    }

    /// Replaces the last entry by `entry`.
    fn replace_last(&mut self, entry: Entry) {
        let mut hash = fold(entry, &[]);
        for sibling in &self.climb {
            hash = node(sibling, &hash);
        }
        self.subtrees.last_mut().expect("a subtree").1 = hash;
        self.last = entry;
    }
}

/// The sizes that a large tree starts at, as the third byte of the input
/// names them from 8 on, modulo 8: the last sizes, where a subtree of
/// height 31 closes, the number of pages of an address space, and any
/// size made of the three other bytes of the header.
fn large_size(mode: u8, [b0, b1, b2]: [u8; 3]) -> u32 {
    let size = match mode % 8 {
        0 => u32::MAX,
        1 => u32::MAX - 1,
        2 => u32::MAX - 2,
        3 => 1 << 31,
        4 => (1 << 31) - 1,
        5 => 1 << 24,
        6 => u32::from_le_bytes([b0, b1, b2, 0xff]),
        _ => u32::from_le_bytes([b0, b1, b2, 0]),
    };
    size.max(1)
}

/// The session of a tree too large to hold. The operations are those of
/// the other session, on the last entry, the only one that the target
/// has a proof of.
///
/// [`Operation::spoil`] is 0 for the proof of the last entry, or one more
/// than, modulo 6: one bit of a node flipped, one node less, the side of
/// one node changed, the entry at another counter, the proof of an
/// earlier moment, the proof and one more node.
fn large(size: u32, seed: u8, input: &mut Input<'_>) {
    let mut platform = SoftwarePlatform::with_test_keys(Disconnected);
    let entry = Entry::new(0x2000_0000, u32::from(seed) % 5);
    let mut tree = Large::uniform(size, entry);
    assert_eq!(tree.subtrees.len(), size.count_ones() as usize);
    let mut device = MerkleTree::new(&tree.root(), size, entry);
    let mut recorded: Vec<Vec<u8>> = Vec::new();

    for turn in 0..MAX_OPERATIONS {
        let Some(operation) = Operation::read(input) else {
            break;
        };
        let Operation { a, b, c, .. } = operation;
        let root = tree.root();
        let mut entry = tree.last;
        let mut proof = tree.proof();
        assert_eq!(fold(entry, &proof[1..]), root, "the proof of the target");
        if recorded.len() < MAX_RECORDED {
            recorded.push(proof.clone());
        }
        if operation.spoil != 0 {
            let (a, b) = (usize::from(a), usize::from(b));
            match (operation.spoil - 1) % 6 {
                0 => tamper::flip(&mut proof[1..], a << 8 | b),
                1 => tamper::edit_nodes(&mut proof, 0, |nodes| {
                    if !nodes.is_empty() {
                        nodes.remove(a % nodes.len());
                    }
                }),
                2 => tamper::set_side(&mut proof, 0, a, c),
                3 => entry.counter ^= 1 << (a % 32),
                4 => proof = recorded[a % recorded.len()].clone(),
                _ => tamper::edit_nodes(&mut proof, 0, |nodes| {
                    nodes.insert(a % (nodes.len() + 1), [b as u8; PROOF_NODE_SIZE]);
                }),
            }
        }
        // More than 32 nodes: not a proof, and nothing to give.
        let Ok(parsed) = Proof::parse(&proof) else {
            continue;
        };
        // Decided here, from the documentation.
        let proves = fold(entry, &proof[1..]) == root;
        let counter = u32::from(operation.counter) * 0x0001_0001;
        match operation.op % 3 {
            op::VERIFY => {
                let steps = [STEP_VERIFY];
                call(
                    &mut device,
                    &mut platform,
                    &steps,
                    Some(proves),
                    |d, p, f| d.verify_proof(p, entry, parsed, f),
                );
            }
            op::INSERT => {
                // The proof must be that of the last entry, whatever the
                // entry that is appended.
                let proves = fold(tree.last, &proof[1..]) == root;
                let expected = proves && tree.size != u32::MAX;
                let new = Entry::new(0x4000_0000 | (turn as u32) << 8, counter);
                let steps = [STEP_INSERT];
                let accepted = call(
                    &mut device,
                    &mut platform,
                    &steps,
                    Some(expected),
                    |d, p, f| d.insert(p, new, parsed, f),
                );
                if accepted {
                    tree.append(new);
                }
            }
            _ => {
                // An update to the entry that is there is refused.
                let new = Entry::new(entry.addr, counter);
                let steps = [STEP_VERIFY, STEP_UPDATE];
                let accepted = call_verified(
                    &mut device,
                    &mut platform,
                    &steps,
                    Some(proves && entry != new),
                    Verified::of_update(entry, new, Some(proves)),
                    |d, p, f| d.update(p, entry, new, parsed, f),
                );
                if accepted {
                    assert_eq!(entry, tree.last, "a proof of another entry");
                    // A tree of equal entries holds the last one at other
                    // places too: where both halves of a subtree are the
                    // same, a node on the other side proves a copy. The
                    // device has replaced that copy, as it must, and the
                    // target does not follow it there.
                    if tamper::spelled(&proof, 0) != tree.proof() {
                        return;
                    }
                    tree.replace_last(new);
                }
            }
        }

        // The device is at the size, the last entry and the root of the
        // target: it accepts the proof of the last entry.
        assert_eq!(
            format!("{device:?}"),
            shown(tree.size, tree.last),
            "the state"
        );
        let proof = tree.proof();
        let parsed = Proof::parse(&proof).expect("a proof of at most 32 nodes");
        let last = tree.last;
        let steps = [STEP_VERIFY];
        call(&mut device, &mut platform, &steps, Some(true), |d, p, f| {
            d.verify_proof(p, last, parsed, f)
        });
    }
}

/// Runs the session that `data` describes: four bytes that make the tree,
/// then the operations.
///
/// | Byte | Field |
/// |---|---|
/// | 0 | number of entries of the tree at the start, modulo 40 |
/// | 1 | seed of their counters |
/// | 2 | modulo 16. The size that the device is given: 0 to 3, that of the tree; 4, `u32::MAX`; 5, 0; 6, one more; 7, one less. From 8 on, a tree too large to hold, of the size that [`large_size`] gives |
/// | 3 | the last entry that the device is given, if byte 2 is 4 to 7: an index, modulo the size |
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let Some([count, seed, size, last]) = input.array::<4>() else {
        return;
    };
    if size % 16 >= 8 {
        return large(large_size(size, [count, seed, last]), seed, &mut input);
    }
    let mut random = Random::new(u64::from(seed));
    let mut full = Tree::new();
    for index in 0..u32::from(count % 40) {
        let entry = Entry::new(0x2000_0000 + (index << 8), random.number() as u32 % 5);
        full.insert(entry).expect("an address that is new");
    }
    let len = full.len() as u32;
    let honest_last = full.last().unwrap_or(Entry::new(u32::from(seed) << 8, 0));
    let sized = size % 8 < 4;
    let (size, last) = match size % 8 {
        0..4 => (len, honest_last),
        other => {
            let size = match other {
                4 => u32::MAX,
                5 => 0,
                6 => len + 1,
                _ => len.saturating_sub(1),
            };
            let index = usize::from(last) % full.len().max(1);
            (size, full.get(index).unwrap_or(honest_last))
        }
    };
    let mut session = Session {
        platform: SoftwarePlatform::with_test_keys(Disconnected),
        device: MerkleTree::new(&full.root(), size, last),
        full,
        in_step: true,
        sized,
        size,
        last,
        recorded: Vec::new(),
        fresh: 0,
    };
    session.check(0);
    for turn in 0..MAX_OPERATIONS {
        let Some(operation) = Operation::read(&mut input) else {
            break;
        };
        session.step(operation, turn);
    }
}
