// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The start of the pager: any reply to the manifest request, any
//! signature, and then a host that knows nothing secret.
//!
//! # What is checked
//!
//! * `Pager::start` never panics, and its answer is the one that its
//!   documentation gives, in the documented order: `Transport`,
//!   `Response` for a reply that is not the size of a manifest,
//!   `Signature`, `Manifest`, `NoSeed`, or the place where the guest
//!   starts. The target decides this on its own: it computes the
//!   signature of the reply under the public test key, and reads the
//!   fields of the manifest at the offsets of the format.
//! * So a start that succeeds was given a manifest whose signature
//!   verifies and whose fields pass the documented checks.
//! * The answer is recorded in the flow of the caller: `STEP_START`
//!   granted exactly when the start succeeded.
//! * A start that is refused leaves a pager that is not started, and that
//!   an honest start then starts. A start that succeeds leaves one that
//!   refuses another start, without an exchange.
//!
//! After a start that succeeded, the guest runs a few operations against
//! a host that answers from a script: errors, bytes without meaning, and
//! the pages that anyone can make, since the static key of the test
//! platform is public. The manifest can be any that the checks accept:
//! sections of any size, anywhere. Then:
//!
//! * nothing panics, the glitch handler is not called, and no operation
//!   is `Inconsistent`;
//! * an access that succeeds gives the bytes of the model: the page that
//!   the host could make for the code, zeros for a page that was created,
//!   what the guest stored;
//! * the pager only stops in an operation that sent a commit, and then
//!   stays stopped.
//!
//! # The input
//!
//! Six bytes say what the host and the caller do; the next 160 are the
//! manifest, as the difference from a valid one or as they are. The
//! difference is the default: an input of zeros is an honest start, and
//! one changed byte is one changed field.

use std::collections::HashSet;

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::Width;
use vanadium_rs::pager::{Pager, PagerError, STEP_START};
use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{MANIFEST_SIZE, MAX_RESPONSE_SIZE, Manifest, Request, Section};
use vanadium_rs_host::platform::{SoftwarePlatform, Transport, hmac_sha256, sha256};
use vanadium_rs_host::test_keys::{TEST_APP_HMAC_SEED, TEST_HSM_KEY};

use crate::input::{Input, filler};
use crate::memory::{Layout, Memory, page_of, page_table, provided_page, share_a_page};
use crate::tamper::{self, Reply};
use crate::{Said, flow_after, said, same_flow};

/// Size of the description of the start in the input.
pub const HEADER: usize = 6;

/// Most operations of the guest after a start.
pub const MAX_OPERATIONS: usize = 32;

/// Size of one operation of the guest in the input.
pub const RECORD: usize = 4;

/// A step of the caller, recorded before the start.
const STEP_CALLER: u32 = glitchshield::consts::ENUM_16;

/// What `read` must leave in the part of a buffer that it did not fill.
const UNTOUCHED: u8 = 0xa5;

/// The flags of the first byte of the input.
pub mod flag {
    /// The manifest is the next 160 bytes as they are, not their
    /// difference from the valid one.
    pub const RAW: u8 = 0x01;
    /// Two bits: the signature that the caller gives. 0, that of the
    /// reply; 1, that one with a bit flipped; 2, bytes of any length;
    /// 3, that of the valid manifest.
    pub const SIGNATURE: u8 = 0x06;
    /// The transport fails.
    pub const TRANSPORT: u8 = 0x08;
    /// The device has no seed.
    pub const NO_SEED: u8 = 0x10;
    /// The reply has the length that the second byte gives.
    pub const LENGTH: u8 = 0x20;
}

/// A manifest that the pager starts: no initialized data, so that its
/// tree is empty and a host that knows nothing can acknowledge the first
/// commits.
pub fn valid_manifest() -> Manifest {
    let mut name = [0; 32];
    name[..4].copy_from_slice(b"fuzz");
    Manifest {
        manifest_version: 1,
        name,
        version: [0; 16],
        app_hash: [0x61; 32],
        pc: 0x0001_0000,
        bss: 0x0002_0000,
        code: Section::new(0x0001_0000, 0x0001_0400),
        stack: Section::new(0x7fff_fc00, 0x8000_0000),
        data: Section::new(0x0002_0000, 0x0002_0800),
        tree_root: sha256(&[]),
        tree_size: 0,
        last_entry: Entry::new(0, 0),
    }
}

/// The little-endian word at `at`.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// What a start on a manifest of these bytes says. The fields are read
/// where the format has them: the name at 4, the version at 36, the hash
/// at 52, the entry point at 84 and the end of the stack at 104.
fn says(manifest: &[u8]) -> Said {
    let field = |at: usize, len: usize| &manifest[at..at + len];
    (
        word(manifest, 84),
        word(manifest, 104).wrapping_sub(4) & 0xffff_fff0,
        field(4, 32).try_into().expect("the name"),
        field(36, 16).try_into().expect("the version"),
        field(52, 32).try_into().expect("the hash"),
    )
}

/// Does a manifest of these bytes pass the checks that the documentation
/// of `Pager::start` lists? The fields are read where the format has
/// them: the version at 0, `bss` at 88, then the code, the stack and the
/// data, each a start and an end.
fn runs(manifest: &[u8]) -> bool {
    let aligned = |addr: u32| addr.is_multiple_of(PAGE_SIZE as u32);
    let (version, bss) = (word(manifest, 0), word(manifest, 88));
    let code = (word(manifest, 92), word(manifest, 96));
    let stack = (word(manifest, 100), word(manifest, 104));
    let data = (word(manifest, 108), word(manifest, 112));
    version == 1
        && aligned(stack.1)
        && aligned(code.0)
        && aligned(data.0)
        && code.0 < code.1
        && stack.0 < stack.1
        && data.0 <= data.1
        && data.0 <= bss
        && bss <= data.1
        && !share_a_page(code, data)
        && !share_a_page(code, stack)
        && !share_a_page(data, stack)
}

/// A host that answers the manifest request with one reply, and the rest
/// from a script.
struct Scripted {
    manifest: Reply,
    /// The key of the pages at counter 0: derived from the public seed.
    static_key: [u8; 32],
    script: Vec<u8>,
    cursor: usize,
    exchanges: usize,
    commits: usize,
    /// The addresses whose page was served as the code is.
    served: HashSet<u32>,
}

impl Scripted {
    fn new(manifest: Reply, script: &[u8]) -> Self {
        let app_hash = match &manifest {
            Ok(bytes) if bytes.len() == MANIFEST_SIZE => &bytes[52..84],
            _ => &[0; 32],
        };
        Self {
            static_key: sha256(&[&TEST_APP_HMAC_SEED, app_hash]),
            manifest,
            script: script.to_vec(),
            cursor: 0,
            exchanges: 0,
            commits: 0,
            served: HashSet::new(),
        }
    }

    /// The next byte of the script: 0 when it is over, which is the reply
    /// that lets the guest go on.
    fn next(&mut self) -> u8 {
        let byte = self.script.get(self.cursor).copied().unwrap_or(0);
        self.cursor += 1;
        byte
    }

    /// A page for `addr` that passes the check of the MAC: the page of
    /// the pattern, at `counter`, under the static key.
    fn page(&self, addr: u32, counter: u32) -> Vec<u8> {
        let data = provided_page(addr);
        let entry = Entry::new(addr, counter).to_bytes();
        let mac = hmac_sha256(&self.static_key, &[&data, &entry]);
        [&data[..], &counter.to_le_bytes(), &mac].concat()
    }

    /// The reply to a page request.
    ///
    /// | Script | Reply |
    /// |---|---|
    /// | 0 | the page, as the code is served |
    /// | 1 | the page and a proof of no node, as a writeable page is served |
    /// | 2 | a transport error |
    /// | 3 | the page with one bit flipped |
    /// | 4 | bytes without meaning, of a length that the script gives |
    /// | 5 | the page at counter 1, under the key of counter 0 |
    /// | 6 | nothing |
    /// | 7 | the page and a proof of one node |
    fn page_reply(&mut self, addr: u32) -> Reply {
        let page = self.page(addr, 0);
        Ok(match self.next() % 8 {
            0 => {
                self.served.insert(addr);
                page
            }
            1 => [&page[..], &[0]].concat(),
            2 => return Err(TransportError),
            3 => {
                let mut page = page;
                let bit = usize::from(self.next()) * 9;
                tamper::flip(&mut page, bit);
                page
            }
            4 => self.noise(),
            5 => self.page(addr, 1),
            6 => Vec::new(),
            _ => [&page[..], &[1], &filler(u64::from(addr), 33)].concat(),
        })
    }

    /// The reply to any other request.
    ///
    /// | Script | Reply |
    /// |---|---|
    /// | 0 | to a commit, a proof of no node; to the others, nothing |
    /// | 1 | a transport error |
    /// | 2 | bytes without meaning |
    /// | 3 | to a commit, nothing; to the others, one byte |
    fn other_reply(&mut self, commit: bool) -> Reply {
        Ok(match (self.next() % 4, commit) {
            (0, true) | (3, false) => vec![0],
            (0, false) | (3, true) => Vec::new(),
            (1, _) => return Err(TransportError),
            _ => self.noise(),
        })
    }

    /// Bytes without meaning, of a length that the script gives: up to
    /// more than the buffer of the device holds.
    fn noise(&mut self) -> Vec<u8> {
        let len = usize::from(self.next()) * 6;
        filler(len as u64, len)
    }
}

impl Transport for Scripted {
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.exchanges += 1;
        let request = Request::parse(request).expect("a request of the device parses");
        let reply = match request {
            Request::RequestManifest => self.manifest.clone(),
            Request::RequestPage { addr } => self.page_reply(addr),
            Request::CommitPage { .. } => {
                self.commits += 1;
                self.other_reply(true)
            }
            _ => self.other_reply(false),
        }?;
        // A length that the buffer does not hold is the platform's to
        // refuse.
        let held = reply.len().min(response.len());
        response[..held].copy_from_slice(&reply[..held]);
        Ok(reply.len())
    }
}

/// The guest, after a start that succeeded, on the host of the script.
struct Guest {
    pager: Box<Pager<1, 1, 2>>,
    platform: SoftwarePlatform<Scripted>,
    memory: Memory,
    table: Vec<u32>,
    stopped: bool,
}

impl Guest {
    /// The error is one that the host can cause, or the one that the
    /// model gives for what the guest asked.
    fn refused(&self, error: PagerError, model: Option<PagerError>) {
        let of_host = matches!(
            error,
            PagerError::Transport
                | PagerError::Response
                | PagerError::Mac
                | PagerError::Counter
                | PagerError::Proof
        );
        assert!(
            of_host || Some(error) == model,
            "{error:?}, where the model gives {model:?}"
        );
    }

    fn step(&mut self, [kind, p0, p1, arg]: [u8; RECORD]) {
        let place = u16::from_le_bytes([p0, p1]);
        let page = self.table[usize::from(place >> 8) % self.table.len()];
        let addr = page | u32::from(place & 0xff);
        let width = [Width::Byte, Width::Half, Width::Word][usize::from(arg) % 3];
        let (exchanges, commits) = {
            let host = self.platform.transport();
            (host.exchanges, host.commits)
        };
        let (pager, platform) = (&mut self.pager, &mut self.platform);

        // The outcome, without its value, and the model's.
        let (result, model) = match kind % 4 {
            0 => {
                let pc = addr & !u32::from(arg & 1);
                let expected = self.memory.fetch(pc);
                let result = pager.fetch(platform, pc);
                if result.is_ok() {
                    assert_eq!(result, expected, "fetch at {pc:#x}");
                }
                (result.map(drop), expected.map(drop))
            }
            1 => {
                let expected = self.memory.load(addr, width);
                let result = pager.load(platform, addr, width);
                if result.is_ok() {
                    assert_eq!(result, expected, "load at {addr:#x}");
                }
                (result.map(drop), expected.map(drop))
            }
            2 => {
                let value = u32::from(arg) * 0x0101_0101;
                let expected = self.memory.storable(addr, width);
                let result = pager.store(platform, addr, width, value);
                if result.is_ok() {
                    assert_eq!(result, expected, "store at {addr:#x}");
                    self.memory.store(addr, width, value).expect("storable");
                }
                (result, expected)
            }
            _ => {
                let len = usize::from(arg) * 3;
                let plan = self.memory.plan(addr, len, false);
                let mut buf = vec![UNTOUCHED; len];
                let result = pager.read(platform, addr, &mut buf);
                if result.is_ok() {
                    assert_eq!(result, plan.outcome, "read at {addr:#x}");
                    assert_eq!(buf, self.memory.read(&plan, plan.allowed));
                }
                (result, plan.outcome)
            }
        };

        let host = self.platform.transport();
        if self.stopped {
            assert_eq!(result, Err(PagerError::Stopped));
            assert_eq!(host.exchanges, exchanges, "an exchange of a stopped pager");
            return;
        }
        if let Err(error) = result {
            self.refused(error, model.err());
        }
        // A page of the code that was accepted was served as one.
        let committed = host.commits > commits;
        match self.pager.read(&mut self.platform, 0, &mut []) {
            Ok(()) => {}
            Err(PagerError::Stopped) => {
                assert!(result.is_err(), "an operation that succeeded stopped");
                let known = result == Err(PagerError::Inconsistent);
                assert!(committed || known, "a stop without a commit");
                self.stopped = true;
            }
            Err(error) => panic!("a read of nothing is refused with {error:?}"),
        }
    }
}

/// Runs the start that `data` describes, and what follows it.
///
/// | Byte | Field |
/// |---|---|
/// | 0 | the [flags](flag) |
/// | 1 | the length of the reply, in units of 6 bytes, if the flag says so |
/// | 2–3 | the parameters of the signature: the bit that is flipped, or the length and the seed of the bytes |
/// | 4 | the number of operations of the guest after the start, modulo 33 |
/// | 5 | whether the flow of the caller holds a step already: bit 0 |
/// | 6–165 | the manifest: zeros where the input ends |
///
/// Then the operations of the guest, of four bytes each, and the script
/// of the host.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let Some([flags, length, a, b, operations, caller]) = input.array::<HEADER>() else {
        return;
    };
    let valid = valid_manifest().to_bytes();
    let mut manifest = [0; MANIFEST_SIZE];
    let material = input.up_to(MANIFEST_SIZE);
    manifest[..material.len()].copy_from_slice(material);
    if flags & flag::RAW == 0 {
        manifest
            .iter_mut()
            .zip(valid)
            .for_each(|(to, from)| *to ^= from);
    }

    // What the host sends.
    let mut reply = manifest.to_vec();
    if flags & flag::LENGTH != 0 {
        reply.resize(usize::from(length) * 6, length);
    }
    let fails = flags & flag::TRANSPORT != 0;
    let sent: Reply = if fails {
        Err(TransportError)
    } else {
        Ok(reply.clone())
    };

    // What the caller gives.
    let right = hmac_sha256(&TEST_HSM_KEY, &[&reply]);
    let signature = match (flags & flag::SIGNATURE) >> 1 {
        0 => right.to_vec(),
        1 => {
            let mut signature = right.to_vec();
            tamper::flip(&mut signature, usize::from(a) << 8 | usize::from(b));
            signature
        }
        2 => filler(u64::from(b), usize::from(a) % 70),
        _ => hmac_sha256(&TEST_HSM_KEY, &[&valid]).to_vec(),
    };
    let no_seed = flags & flag::NO_SEED != 0;

    // The answer that the documentation gives, in its order.
    let expected = if fails || reply.len() > MAX_RESPONSE_SIZE {
        Err(PagerError::Transport)
    } else if reply.len() != MANIFEST_SIZE {
        Err(PagerError::Response)
    } else if signature != right {
        Err(PagerError::Signature)
    } else if !runs(&reply) {
        Err(PagerError::Manifest)
    } else if no_seed {
        Err(PagerError::NoSeed)
    } else {
        Ok(says(&reply))
    };

    let guest_operations: Vec<[u8; RECORD]> = (0..usize::from(operations) % (MAX_OPERATIONS + 1))
        .map_while(|_| input.array())
        .collect();
    let host = Scripted::new(sent, input.rest());
    let mut platform = SoftwarePlatform::with_test_keys(host).with_deterministic_random(2);
    if no_seed {
        platform = platform.without_seed();
    }
    let mut pager: Box<Pager<1, 1, 2>> = Box::new(Pager::new());
    let mut flow = FlowSig::new();
    let mut granted = Vec::new();
    if caller & 1 != 0 {
        flow.step(STEP_CALLER);
        granted.push((STEP_CALLER, true));
    }
    let started = pager.start(&mut platform, &signature, &mut flow);
    assert_eq!(started.map(said), expected, "the start");
    assert_eq!(platform.transport().exchanges, 1, "a start is one exchange");

    // The answer is in the flow of the caller.
    granted.push((STEP_START, true));
    assert_eq!(
        same_flow(&flow, &flow_after(&granted)),
        started.is_ok(),
        "the flow"
    );
    if started.is_ok() {
        let path: Vec<u32> = granted.iter().map(|(step, _)| *step).collect();
        flow.verify(FlowSig::expect(&path));
    }

    let probe = pager.read(&mut platform, 0, &mut []);
    if started.is_err() {
        // Not started, and as good as new: an honest start starts it.
        assert_eq!(probe, Err(PagerError::NotStarted));
        let host = Scripted::new(Ok(valid.to_vec()), &[]);
        let mut platform = SoftwarePlatform::with_test_keys(host).with_deterministic_random(3);
        let signature = hmac_sha256(&TEST_HSM_KEY, &[&valid]);
        let started = pager.start(&mut platform, &signature, &mut FlowSig::new());
        let expected = says(&valid);
        assert_eq!((expected.0, expected.1), (0x0001_0000, 0x7fff_fff0));
        assert_eq!(
            started.map(said),
            Ok(expected),
            "an honest start after a refusal"
        );
        return;
    }
    assert_eq!(probe, Ok(()));

    // Started: another start is refused, and asks the host nothing.
    let mut flow = FlowSig::new();
    let again = pager.start(&mut platform, &signature, &mut flow);
    assert_eq!(again, Err(PagerError::AlreadyStarted));
    assert!(!same_flow(&flow, &flow_after(&[(STEP_START, true)])));
    assert_eq!(platform.transport().exchanges, 1);

    // The guest, on the manifest that was accepted.
    let parsed = Manifest::parse(&manifest).expect("the size of a manifest");
    let layout = Layout::of(&parsed);
    let mut guest = Guest {
        pager,
        platform,
        memory: Memory::patterned(layout, page_of(parsed.bss)),
        table: page_table(&layout, &[parsed.bss]),
        stopped: false,
    };
    for operation in guest_operations {
        guest.step(operation);
    }
}
