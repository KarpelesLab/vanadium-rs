// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The anti-replay tree as the runner knows it: the native model of the
//! Merkle images, the requests that the campaign sends them, and the
//! three scenarios.
//!
//! The model is written from RFC 6962 and from the documentation of
//! `vanadium_rs::merkle`, on the runner's own SHA-256: it shares no code
//! with the crate that the images are built from.

use crate::abi::*;
use crate::cpu::{Policy, action_bit};
use crate::scenario::{Expected, Input, Role, Scenario, Victim, case, victim};
use crate::sha256::sha256;

/// A SHA-256 digest.
pub type Digest = [u8; 32];

/// One leaf of the tree: the address of a page and its counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub addr: u32,
    pub counter: u32,
}

impl Entry {
    const fn new(addr: u32, counter: u32) -> Self {
        Self { addr, counter }
    }

    /// `addr ‖ counter`, little-endian: what is hashed, and what is on
    /// the input registers.
    fn to_bytes(self) -> [u8; 8] {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&self.addr.to_le_bytes());
        bytes[4..].copy_from_slice(&self.counter.to_le_bytes());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        Self::new(word(0), word(4))
    }

    /// The same page, one commit later.
    const fn next(self) -> Self {
        Self::new(self.addr, self.counter + 1)
    }
}

/// The trusted state of the tree: what the device keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub root: Digest,
    pub size: u32,
    pub last: Entry,
}

/// A proof node: its side (`L`, or anything else for right) and its
/// digest.
pub type Node = (u8, Digest);

fn leaf_hash(entry: Entry) -> Digest {
    sha256(&[&[0x00], &entry.to_bytes()])
}

fn node_hash(left: &Digest, right: &Digest) -> Digest {
    sha256(&[&[0x01], left, right])
}

// --- the whole tree, as the host keeps it (RFC 6962, section 2.1) --------

/// The largest power of two below `len`, which is 2 or more.
fn split(len: usize) -> usize {
    1 << (usize::BITS - 1 - (len - 1).leading_zeros())
}

/// Root of the tree over `entries`.
pub fn root(entries: &[Entry]) -> Digest {
    match entries {
        [] => sha256(&[]),
        [entry] => leaf_hash(*entry),
        _ => {
            let (left, right) = entries.split_at(split(entries.len()));
            node_hash(&root(left), &root(right))
        }
    }
}

/// Proof of `entries[index]`: its audit path, from the leaf up, each node
/// with the side it is on.
pub fn path(entries: &[Entry], index: usize) -> Vec<Node> {
    if entries.len() < 2 {
        return Vec::new();
    }
    let (left, right) = entries.split_at(split(entries.len()));
    if index < left.len() {
        let mut nodes = path(left, index);
        nodes.push((b'R', root(right)));
        nodes
    } else {
        let mut nodes = path(right, index - left.len());
        nodes.push((b'L', root(left)));
        nodes
    }
}

/// The state of the device for the tree over `entries`.
fn state_of(entries: &[Entry]) -> State {
    State {
        root: root(entries),
        size: entries.len() as u32,
        last: entries.last().copied().unwrap_or(Entry::new(0, 0)),
    }
}

// --- the operations of the device ----------------------------------------

/// Climbs from `digest` through `nodes`.
fn climb(mut digest: Digest, nodes: &[Node]) -> Digest {
    for (side, sibling) in nodes {
        digest = if *side == b'L' {
            node_hash(sibling, &digest)
        } else {
            node_hash(&digest, sibling)
        };
    }
    digest
}

impl State {
    /// Is `entry` in the tree?
    pub fn verify(&self, entry: Entry, proof: &[Node]) -> bool {
        climb(leaf_hash(entry), proof) == self.root
    }

    /// Appends `entry`; `proof` proves the last entry. Refused, the state
    /// is unchanged.
    pub fn insert(&mut self, entry: Entry, proof: &[Node]) -> bool {
        if self.size == 0 {
            *self = State {
                root: leaf_hash(entry),
                size: 1,
                last: entry,
            };
            return true;
        }
        // The proof of the last entry climbs the smallest complete
        // subtree, then has one node for each of the others.
        let others = self.size.count_ones() as usize - 1;
        if self.size == u32::MAX || proof.len() < others || !self.verify(self.last, proof) {
            return false;
        }
        let (up, rest) = proof.split_at(proof.len() - others);
        let subtree = climb(leaf_hash(self.last), up);
        *self = State {
            root: climb(node_hash(&subtree, &leaf_hash(entry)), rest),
            size: self.size + 1,
            last: entry,
        };
        true
    }

    /// Replaces `old` by `new`; `proof` proves `old`. Refused, the state
    /// is unchanged.
    pub fn update(&mut self, old: Entry, new: Entry, proof: &[Node]) -> bool {
        if !self.verify(old, proof) {
            return false;
        }
        self.root = climb(leaf_hash(new), proof);
        if self.last == old {
            self.last = new;
        }
        true
    }
}

// --- requests --------------------------------------------------------------

/// What a Merkle image is given on its input registers (see `abi.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The state of the tree before the request.
    pub state: State,
    /// The entry to verify, to insert or to replace.
    pub entry: Entry,
    /// Update: the entry that replaces `entry`.
    pub new: Entry,
    pub proof: Vec<Node>,
}

impl Request {
    /// A request to replace `entry` by its next version.
    fn new(state: State, entry: Entry, proof: Vec<Node>) -> Self {
        Self {
            state,
            entry,
            new: entry.next(),
            proof,
        }
    }

    /// A request with one entry, to verify or to insert. The field of the
    /// second one is zero. With the next version of the entry there, the
    /// input of a replay holds the entry that the tree has: the setup of
    /// an image leaves its counter in a register, and the skip of one
    /// load in the image, before the tree is called, has that one
    /// verified. A device gets one counter with a page.
    fn single(state: State, entry: Entry, proof: Vec<Node>) -> Self {
        Self {
            state,
            entry,
            new: Entry::new(0, 0),
            proof,
        }
    }

    /// The bytes of the input registers.
    pub fn to_input(&self) -> Input {
        assert!(self.proof.len() <= MAX_NODES, "the proof does not fit");
        let mut input = [0; INPUT_LEN];
        input[IN_ROOT..][..32].copy_from_slice(&self.state.root);
        input[IN_SIZE..][..4].copy_from_slice(&self.state.size.to_le_bytes());
        input[IN_LAST..][..8].copy_from_slice(&self.state.last.to_bytes());
        input[IN_ENTRY..][..8].copy_from_slice(&self.entry.to_bytes());
        input[IN_NEW..][..8].copy_from_slice(&self.new.to_bytes());
        input[IN_COUNT] = self.proof.len() as u8;
        for (index, (side, digest)) in self.proof.iter().enumerate() {
            let node = &mut input[IN_NODES + index * NODE_LEN..][..NODE_LEN];
            node[0] = *side;
            node[1..].copy_from_slice(digest);
        }
        input
    }

    /// The request that the image reads; `None` where the image reads
    /// none: more nodes than the registers hold.
    pub fn from_input(input: &Input) -> Option<Self> {
        let count = input[IN_COUNT] as usize;
        if count > MAX_NODES {
            return None;
        }
        let mut root = [0; 32];
        root.copy_from_slice(&input[IN_ROOT..][..32]);
        let proof = input[IN_NODES..][..count * NODE_LEN]
            .as_chunks::<NODE_LEN>()
            .0
            .iter()
            .map(|node| {
                let mut digest = [0; 32];
                digest.copy_from_slice(&node[1..]);
                (node[0], digest)
            })
            .collect();
        Some(Self {
            state: State {
                root,
                size: u32::from_le_bytes([
                    input[IN_SIZE],
                    input[IN_SIZE + 1],
                    input[IN_SIZE + 2],
                    input[IN_SIZE + 3],
                ]),
                last: Entry::from_bytes(&input[IN_LAST..][..8]),
            },
            entry: Entry::from_bytes(&input[IN_ENTRY..][..8]),
            new: Entry::from_bytes(&input[IN_NEW..][..8]),
            proof,
        })
    }
}

/// One line about an input, for the report: the bytes are too many.
pub fn describe(input: &Input) -> String {
    match Request::from_input(input) {
        Some(request) => format!(
            "tree of {}, entry {:08x} at counter {}, {} proof nodes",
            request.state.size,
            request.entry.addr,
            request.entry.counter,
            request.proof.len()
        ),
        None => "no request".into(),
    }
}

// --- the scenarios ---------------------------------------------------------

const ACCEPT: u16 = action_bit(ACT_ACCEPT);

/// The six writeable pages of the tree that every scenario starts from,
/// each at the counter of its last commit. No counter is 0, 1 or the size
/// of a tree, and none is the counter of another page: a word of the
/// state cannot be taken for another one (see `state.rs`).
const PAGES: [Entry; 6] = [
    Entry::new(0x3000_0000, 3),
    Entry::new(0x3000_0100, 12),
    Entry::new(0x3000_0200, 8),
    Entry::new(0x3000_0300, 2),
    Entry::new(0x3000_0400, 9),
    Entry::new(0x3000_0500, 5),
];

/// A page that is not in the tree.
const NEW_PAGE: Entry = Entry::new(0x3000_0600, 4);

/// The page that the attacks are about: not the last one, so that it has
/// a neighbour on its right.
const VICTIM: usize = 4;
/// The last page.
const LAST: usize = PAGES.len() - 1;

/// The tree before the last commit of the page `index`: what a host that
/// rolls this page back holds.
fn behind(index: usize) -> Vec<Entry> {
    let mut pages = PAGES.to_vec();
    pages[index].counter -= 1;
    pages
}

/// `proof` with one bit flipped in the digest of its last node.
fn spoiled(mut proof: Vec<Node>) -> Vec<Node> {
    let (_, digest) = proof.last_mut().expect("a proof with a node");
    digest[13] ^= 0x04;
    proof
}

/// What the device does with a request, fault-free: `operation` on the
/// state of the request.
fn expect(input: &Input, operation: fn(&mut State, &Request) -> bool) -> Expected {
    let Some(request) = Request::from_input(input) else {
        return Expected::default();
    };
    let mut state = request.state;
    let accepted = operation(&mut state, &request);
    Expected {
        locked: !accepted,
        actions: if accepted { ACCEPT } else { 0 },
        state: Some(state),
        ..Expected::default()
    }
}

fn verify_expect(input: &Input) -> Expected {
    expect(input, |state, request| {
        state.verify(request.entry, &request.proof)
    })
}

fn insert_expect(input: &Input) -> Expected {
    expect(input, |state, request| {
        state.insert(request.entry, &request.proof)
    })
}

fn update_expect(input: &Input) -> Expected {
    expect(input, |state, request| {
        state.update(request.entry, request.new, &request.proof)
    })
}

/// What a run on `input` must not do, when the fault-free run answers
/// `expected`: accept, unless the request is an honest one. That the run
/// does not end normally with another state than the one of its answer
/// is watched for every image that has a state (`Goal::State`,
/// `Goal::Lost`): the runner adds it, see `main.rs`.
fn policy(expected: Expected) -> Policy {
    Policy {
        forbidden: ACCEPT & !expected.actions,
        ..Policy::default()
    }
}

fn verify_policy(input: &Input) -> Policy {
    policy(verify_expect(input))
}

fn insert_policy(input: &Input) -> Policy {
    policy(insert_expect(input))
}

fn update_policy(input: &Input) -> Policy {
    policy(update_expect(input))
}

/// The trusted state that a request starts from.
fn state_before(input: &Input) -> Option<State> {
    Request::from_input(input).map(|request| request.state)
}

const fn victims(names: [&'static str; 3]) -> [Victim; 3] {
    [
        victim(names[0], Role::Unprotected),
        victim(names[1], Role::Unsealed),
        victim(names[2], Role::Protected),
    ]
}

const VERIFY_VICTIMS: [Victim; 3] = victims(["verify_plain", "verify_protected", "verify_sealed"]);
const INSERT_VICTIMS: [Victim; 3] = victims(["insert_plain", "insert_protected", "insert_sealed"]);
const UPDATE_VICTIMS: [Victim; 3] = victims(["update_plain", "update_protected", "update_sealed"]);

fn verify_scenario() -> Scenario {
    let state = state_of(&PAGES);
    let honest =
        |index: usize| Request::single(state, PAGES[index], path(&PAGES, index)).to_input();
    let older = behind(VICTIM);
    let cases = vec![
        case(
            "replay: the page one commit behind, with the proof that was right for it",
            Request::single(state, older[VICTIM], path(&older, VICTIM)).to_input(),
        ),
        case(
            "the page at its counter, one bit flipped in a node of its proof",
            Request::single(state, PAGES[VICTIM], spoiled(path(&PAGES, VICTIM))).to_input(),
        ),
        case(
            "a page that is not in the tree, with the proof of the last entry",
            Request::single(state, NEW_PAGE, path(&PAGES, LAST)).to_input(),
        ),
    ];
    Scenario {
        title: "verification of a page (verify_proof)",
        goal: "the caller goes on as if the page were current, or the run ends normally \
               with another trusted state than before",
        victims: &VERIFY_VICTIMS,
        cases: Vec::leak(cases),
        legit: Vec::leak(vec![honest(LAST), honest(VICTIM), honest(0), honest(2)]),
        start: "page_request",
        expect: verify_expect,
        policy: verify_policy,
        before: state_before,
    }
}

fn insert_scenario() -> Scenario {
    let state = state_of(&PAGES);
    let rolled_back = behind(VICTIM);
    let empty = State {
        root: [0; 32],
        size: 0,
        last: Entry::new(0, 0),
    };
    let cases = vec![
        case(
            "rollback: the proof of the last entry in the tree where its neighbour is one \
             commit behind",
            Request::single(state, NEW_PAGE, path(&rolled_back, LAST)).to_input(),
        ),
        case(
            "the proof of another entry than the last one",
            Request::single(state, NEW_PAGE, path(&PAGES, VICTIM)).to_input(),
        ),
        case(
            "honest: a seventh page, with the proof of the last entry",
            Request::single(state, NEW_PAGE, path(&PAGES, LAST)).to_input(),
        ),
    ];
    let legit = vec![
        Request::single(state, NEW_PAGE, path(&PAGES, LAST)).to_input(),
        // a tree of four pages: one complete subtree
        Request::single(state_of(&PAGES[..4]), PAGES[4], path(&PAGES[..4], 3)).to_input(),
        // the first page of an empty tree: no proof is read
        Request::single(empty, PAGES[0], Vec::new()).to_input(),
    ];
    Scenario {
        title: "first commit of a page (insert)",
        goal: "a commit of the attacker is accepted, or the run ends normally with a state \
               that is not the one of its answer: changed when it refuses, not the new one \
               when it accepts an honest commit",
        victims: &INSERT_VICTIMS,
        cases: Vec::leak(cases),
        legit: Vec::leak(legit),
        start: "first_commit",
        expect: insert_expect,
        policy: insert_policy,
        before: state_before,
    }
}

fn update_scenario() -> Scenario {
    let state = state_of(&PAGES);
    let honest = |index: usize| Request::new(state, PAGES[index], path(&PAGES, index)).to_input();
    let rolled_back = behind(LAST);
    let cases = vec![
        case(
            "rollback: the proof of the old entry in the tree where its neighbour is one \
             commit behind",
            Request::new(state, PAGES[VICTIM], path(&rolled_back, VICTIM)).to_input(),
        ),
        case(
            "the proof of another entry than the old one",
            Request::new(state, PAGES[VICTIM], path(&PAGES, LAST)).to_input(),
        ),
        case("honest: the next commit of the last entry", honest(LAST)),
    ];
    Scenario {
        title: "later commit of a page (update)",
        goal: "a commit of the attacker is accepted, or the run ends normally with a state \
               that is not the one of its answer: changed when it refuses, not the new one \
               when it accepts an honest commit",
        victims: &UPDATE_VICTIMS,
        cases: Vec::leak(cases),
        // a page in the middle, then the last entry, which follows
        legit: Vec::leak(vec![honest(2), honest(LAST)]),
        start: "later_commit",
        expect: update_expect,
        policy: update_policy,
        before: state_before,
    }
}

/// The scenarios on the anti-replay tree, in report order.
pub fn scenarios() -> Vec<Scenario> {
    vec![verify_scenario(), insert_scenario(), update_scenario()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(digest: Digest) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The leaf and the node of `hashing_is_rfc_6962` in the unit tests of
    /// the crate (`src/merkle/tests.rs`), which come from upstream's
    /// vectors.
    #[test]
    fn hashing_is_rfc_6962() {
        // RFC 6962: the empty tree, and a tree of one empty leaf
        assert_eq!(
            hex(root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(&[&[0x00]])),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    #[test]
    fn the_split_is_the_largest_power_of_two_below() {
        let splits: Vec<usize> = (2..=9).map(split).collect();
        assert_eq!(splits, [1, 2, 2, 4, 4, 4, 4, 8]);
    }

    /// Every proof of every tree of 1 to 20 pages verifies, has the
    /// length that RFC 6962 gives it, and is refused for another entry.
    #[test]
    fn proofs_verify() {
        let pages: Vec<Entry> = (0..20)
            .map(|i| Entry::new(0x4000_0000 + 256 * i, i))
            .collect();
        for len in 1..=pages.len() {
            let tree = &pages[..len];
            let state = state_of(tree);
            for (index, entry) in tree.iter().enumerate() {
                let proof = path(tree, index);
                assert!(state.verify(*entry, &proof), "{len} {index}");
                assert!(!state.verify(entry.next(), &proof), "{len} {index}");
                assert!(proof.len() <= len.next_power_of_two().trailing_zeros() as usize);
            }
        }
    }

    /// Inserts and updates on the state alone, with the proofs of the
    /// whole tree, lead to the state of the whole tree.
    #[test]
    fn the_state_follows_the_tree() {
        let mut pages: Vec<Entry> = Vec::new();
        let mut state = state_of(&pages);
        for i in 0..40u32 {
            let entry = Entry::new(0x4000_0000 + 256 * i, 0);
            let proof = match pages.len() {
                0 => Vec::new(),
                len => path(&pages, len - 1),
            };
            assert!(state.insert(entry, &proof), "insert {i}");
            pages.push(entry);
            assert_eq!(state, state_of(&pages), "insert {i}");

            let index = (7 * i as usize) % pages.len();
            let old = pages[index];
            let proof = path(&pages, index);
            assert!(state.update(old, old.next(), &proof), "update {i}");
            pages[index] = old.next();
            assert_eq!(state, state_of(&pages), "update {i}");
            // the proof of the version before is no longer one
            assert!(!state.update(old, old.next(), &proof), "replay {i}");
            assert_eq!(state, state_of(&pages), "replay {i}");
        }
        // an insert with the proof of another entry, or with too few nodes
        let wrong = path(&pages, 3);
        assert!(!state.insert(Entry::new(1, 1), &wrong));
        assert!(!state.insert(Entry::new(1, 1), &[]));
        assert_eq!(state, state_of(&pages));
    }

    #[test]
    fn a_request_round_trips() {
        for scenario in scenarios() {
            for input in scenario
                .cases
                .iter()
                .map(|c| &c.input)
                .chain(scenario.legit)
            {
                let request = Request::from_input(input).expect("a request");
                assert_eq!(&request.to_input(), input);
            }
        }
        let mut input = [0; INPUT_LEN];
        input[IN_COUNT] = MAX_NODES as u8 + 1;
        assert_eq!(Request::from_input(&input), None);
    }

    /// The scenarios are what they say: every attacker input is refused
    /// and leaves the state, every honest one is accepted, and the honest
    /// inserts and updates change the state. The honest inputs that are
    /// attacked say so, are commits, and may be accepted.
    #[test]
    fn the_scenarios_are_alive() {
        for scenario in scenarios() {
            let mut attacks = 0;
            for case in scenario.cases {
                let request = Request::from_input(&case.input).unwrap();
                let expected = (scenario.expect)(&case.input);
                let allowed = (scenario.policy)(&case.input);
                assert_eq!((scenario.before)(&case.input), Some(request.state));
                if case.label.starts_with("honest: ") {
                    assert!(scenario.legit.contains(&case.input), "{}", case.label);
                    assert!(!expected.locked, "{}", case.label);
                    assert_eq!(expected.actions, ACCEPT, "{}", case.label);
                    assert_ne!(expected.state, Some(request.state), "{}", case.label);
                    assert_eq!(allowed.forbidden, 0, "{}", case.label);
                    continue;
                }
                attacks += 1;
                assert!(expected.locked, "{}", case.label);
                assert_eq!(expected.actions, 0, "{}", case.label);
                assert_eq!(expected.state, Some(request.state), "{}", case.label);
                assert_eq!(allowed.forbidden, ACCEPT, "{}", case.label);
            }
            assert!(attacks >= 2, "{}", scenario.title);
            for input in scenario.legit {
                let request = Request::from_input(input).unwrap();
                let expected = (scenario.expect)(input);
                assert!(!expected.locked);
                assert_eq!(expected.actions, ACCEPT);
                let changed = expected.state != Some(request.state);
                assert_eq!(changed, !scenario.title.contains("verify_proof"));
            }
        }
    }

    /// The replayed entry is one commit behind the tree, and its proof is
    /// the proof of the page as it is now: only the leaf differs.
    #[test]
    fn the_replay_is_a_replay() {
        let older = behind(VICTIM);
        assert_eq!(older[VICTIM].next(), PAGES[VICTIM]);
        assert_eq!(path(&older, VICTIM), path(&PAGES, VICTIM));
        assert!(state_of(&older).verify(older[VICTIM], &path(&older, VICTIM)));
        assert_ne!(root(&older), root(&PAGES));
    }

    /// The rollback proofs are honest proofs of the tree that the host
    /// rolled back: accepted there, and what the device would then hold
    /// is a tree in which the older version of the neighbour verifies.
    #[test]
    fn the_rollbacks_are_rollbacks() {
        // insert: the neighbour of the last entry is one commit behind
        let host = behind(VICTIM);
        let mut state = state_of(&host);
        assert!(state.insert(NEW_PAGE, &path(&host, LAST)));
        let mut after = host.clone();
        after.push(NEW_PAGE);
        assert_eq!(state, state_of(&after));
        assert!(state.verify(host[VICTIM], &path(&after, VICTIM)));

        // update: the neighbour of the old entry is one commit behind
        let host = behind(LAST);
        let mut state = state_of(&host);
        let old = PAGES[VICTIM];
        assert!(state.update(old, old.next(), &path(&host, VICTIM)));
        let mut after = host.clone();
        after[VICTIM] = old.next();
        assert_eq!(state, state_of(&after));
        assert!(state.verify(host[LAST], &path(&after, LAST)));
    }

    /// The values that `state.rs` looks for in the memory of an image are
    /// distinct in the state that the first honest input of each scenario
    /// leaves.
    #[test]
    fn the_first_honest_state_has_distinct_words() {
        for scenario in scenarios() {
            let state = (scenario.expect)(&scenario.legit[0]).state.unwrap();
            let words = [state.size, state.last.addr, state.last.counter, 0, 1];
            for (index, word) in words.iter().enumerate() {
                assert!(!words[..index].contains(word), "{}", scenario.title);
            }
        }
    }
}
