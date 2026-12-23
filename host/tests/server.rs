// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The page server, request by request: a session written by hand, what
//! the server refuses, and the tamper hook. No C code is needed here; the
//! same answers are compared with upstream's in `traffic.rs`.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use glitchshield::{FlowSig, GsBool};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::merkle::{MerkleTree, STEP_INSERT, STEP_UPDATE, STEP_VERIFY};
use vanadium_rs::platform::{Platform, TransportError};
use vanadium_rs::proof::{Entry, MAX_PROOF_SIZE};
use vanadium_rs::wire::{
    COMMIT_REQUEST_SIZE, CommitRequest, MANIFEST_SIZE, MAX_RESPONSE_SIZE, Manifest,
    PAGE_RESPONSE_SIZE, PageResponse, SEND_MAX_SIZE, SEND_REQUEST_MAX_SIZE, SendRequest,
    exit_request, fatal_request, manifest_request, page_request, parse_commit_response,
    recv_request,
};
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform};
use vanadium_rs_host::server::{FEED_MAX, PageServer, SENT_MAX};
use vanadium_rs_host::test_keys::test_static_page_key;

const CODE_START: u32 = 0x0001_0000;
const DATA_START: u32 = 0x0002_0000;
const HEAP_START: u32 = 0x0002_0300;
const STACK_PAGE: u32 = 0x7fff_ff00;

/// Two pages of code and three of data.
fn package() -> Package {
    let code: Vec<u8> = (0..2 * PAGE_SIZE).map(|i| i as u8 ^ 0x13).collect();
    let data: Vec<u8> = (0..3 * PAGE_SIZE).map(|i| (i / 7) as u8).collect();
    let spec = AppSpec {
        name: Some("session"),
        version: Some("1.0"),
        entry_point: CODE_START,
        code_start: CODE_START,
        code: &code,
        data_start: DATA_START,
        data: &data,
        stack_start: 0x7fff_0000,
        stack_end: 0x8000_0000,
        heap_size: 0x1000,
    };
    Package::build(&spec).expect("a valid specification")
}

fn server() -> PageServer {
    PageServer::new(package())
}

/// One exchange with a buffer of the size that the device has.
fn ask(server: &mut PageServer, request: &[u8]) -> Result<Vec<u8>, TransportError> {
    ask_with(server, request, MAX_RESPONSE_SIZE)
}

/// One exchange with a buffer of `capacity` bytes.
fn ask_with(
    server: &mut PageServer,
    request: &[u8],
    capacity: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut response = vec![0xee; capacity];
    let len = server.handle(request, &mut response)?;
    response.truncate(len);
    Ok(response)
}

/// A commit request for `entry`, with a page and a MAC that only say which
/// commit it is: the host stores them without looking.
fn commit(entry: Entry) -> [u8; COMMIT_REQUEST_SIZE] {
    let mut request = [0; COMMIT_REQUEST_SIZE];
    let mut builder = CommitRequest::new(&mut request, entry).expect("the size of a commit");
    builder.data_mut().fill(entry.counter as u8);
    builder.mac_mut().fill(!(entry.counter as u8));
    request
}

fn send(data: &[u8]) -> Vec<u8> {
    let mut buffer = [0; SEND_REQUEST_MAX_SIZE];
    let mut request = SendRequest::new(&mut buffer, data.len()).expect("at most 512 bytes");
    request.push(data).expect("the size announced");
    request.finish().expect("complete").to_vec()
}

/// The device side of the anti-replay tree, started from the manifest.
struct Device {
    platform: SoftwarePlatform<Disconnected>,
    tree: MerkleTree,
}

impl Device {
    fn new(manifest: &Manifest) -> Self {
        glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
        Self {
            platform: SoftwarePlatform::with_test_keys(Disconnected),
            tree: MerkleTree::new(&manifest.tree_root, manifest.tree_size, manifest.last_entry),
        }
    }

    /// Whether the served page is at its current version.
    fn verify(&mut self, entry: Entry, reply: &[u8]) -> bool {
        let (_, proof) = PageResponse::parse_writeable(reply).expect("a page and a proof");
        let mut flow = FlowSig::new();
        let answer = self
            .tree
            .verify_proof(&mut self.platform, entry, proof, &mut flow);
        accepted(answer, &flow, &[STEP_VERIFY])
    }

    /// Follows the first commit of a page.
    fn insert(&mut self, entry: Entry, reply: &[u8]) -> bool {
        let proof = parse_commit_response(reply).expect("a proof");
        let mut flow = FlowSig::new();
        let answer = self
            .tree
            .insert(&mut self.platform, entry, proof, &mut flow);
        accepted(answer, &flow, &[STEP_INSERT])
    }

    /// Follows a later commit of a page.
    fn update(&mut self, old: Entry, new: Entry, reply: &[u8]) -> bool {
        let proof = parse_commit_response(reply).expect("a proof");
        let mut flow = FlowSig::new();
        let answer = self
            .tree
            .update(&mut self.platform, old, new, proof, &mut flow);
        accepted(answer, &flow, &[STEP_VERIFY, STEP_UPDATE])
    }
}

/// Reads an answer of the tree; an acceptance must have left its steps in
/// the flow signature.
fn accepted(answer: GsBool, flow: &FlowSig, steps: &[u32]) -> bool {
    if answer == GsBool::TRUE {
        flow.verify(FlowSig::expect(steps));
        true
    } else {
        assert_eq!(answer, GsBool::FALSE);
        false
    }
}

// ---------------------------------------------------------------------
// A session
// ---------------------------------------------------------------------

#[test]
fn a_session_from_the_manifest_to_the_exit() {
    let mut server = server();
    let signature = *server.signature();
    server.feed(b"from the host");

    // The manifest, and its signature.
    let reply = ask(&mut server, &manifest_request()).unwrap();
    assert_eq!(reply.len(), MANIFEST_SIZE);
    let manifest = Manifest::parse(&reply).unwrap();
    assert_eq!(&manifest, server.manifest());
    let mut device = Device::new(&manifest);
    device
        .platform
        .manifest_verify(&reply, &signature)
        .assert_true();
    assert_eq!(manifest.tree_size, 3);

    // A page of code: in clear, at counter 0, under the static key, and
    // without a proof.
    let static_key = test_static_page_key(&manifest.app_hash);
    let addr = CODE_START + 0x100;
    let reply = ask(&mut server, &page_request(addr)).unwrap();
    let page = PageResponse::parse_read_only(&reply).unwrap();
    assert_eq!(page.counter, 0);
    assert_eq!(page.data[0], 0x13);
    let entry = page.entry(addr);
    let mac = device
        .platform
        .hmac_sha256(&static_key, &[page.data, &entry.to_bytes()]);
    assert_eq!(&mac, page.mac);

    // A page of initialized data: the same, and the proof of its entry.
    let addr = DATA_START + 0x100;
    let reply = ask(&mut server, &page_request(addr)).unwrap();
    let (page, proof) = PageResponse::parse_writeable(&reply).unwrap();
    assert_eq!(page.counter, 0);
    assert_eq!(proof.len(), 2);
    let provisioned = Entry::new(addr, 0);
    let mac = device
        .platform
        .hmac_sha256(&static_key, &[page.data, &provisioned.to_bytes()]);
    assert_eq!(&mac, page.mac);
    assert!(device.verify(provisioned, &reply));

    // The device commits it: the reply proves the entry as it was.
    let committed = Entry::new(addr, 1);
    let reply = ask(&mut server, &commit(committed)).unwrap();
    assert!(device.update(provisioned, committed, &reply));
    let stored = server.page(addr).unwrap();
    assert_eq!(
        (stored.counter, stored.data[0], stored.mac[0]),
        (1, 1, 0xfe)
    );

    // The device creates a page of the stack: the reply proves the last
    // entry.
    let created = Entry::new(STACK_PAGE, 1);
    let reply = ask(&mut server, &commit(created)).unwrap();
    assert!(device.insert(created, &reply));
    assert_eq!(server.tree().len(), 4);
    assert_eq!(server.tree().last(), Some(created));

    // Both come back as they were committed, at their current version.
    for entry in [committed, created] {
        let reply = ask(&mut server, &page_request(entry.addr)).unwrap();
        let (page, _) = PageResponse::parse_writeable(&reply).unwrap();
        assert_eq!(page.entry(entry.addr), entry);
        assert_eq!(page.data, &[1; PAGE_SIZE]);
        assert_eq!(page.mac, &[0xfe; 32]);
        assert!(device.verify(entry, &reply));
    }
    // The version before the commit is not in the tree any more.
    let reply = ask(&mut server, &page_request(addr)).unwrap();
    assert!(!device.verify(provisioned, &reply));

    // The guest receives, sends, and exits.
    assert_eq!(ask(&mut server, &recv_request(8)).unwrap(), b"from the");
    assert_eq!(ask(&mut server, &recv_request(8)).unwrap(), b" host");
    assert_eq!(ask(&mut server, &recv_request(8)).unwrap(), b"");
    assert_eq!(ask(&mut server, &send(b"to the ")).unwrap(), b"");
    assert_eq!(ask(&mut server, &send(b"host")).unwrap(), b"");
    assert_eq!(server.exit_code(), None);
    assert_eq!(ask(&mut server, &exit_request(7)).unwrap(), b"");

    assert_eq!(server.exit_code(), Some(7));
    assert_eq!(server.sent(), b"to the host");
    assert_eq!(server.page_requests(), 5);
    assert_eq!(server.page_commits(), 2);
    assert_eq!(server.pages().len(), 6);
}

#[test]
fn the_first_page_of_an_empty_tree_gets_an_empty_proof() {
    let spec = AppSpec {
        name: None,
        version: None,
        entry_point: CODE_START,
        code_start: CODE_START,
        code: &[0; PAGE_SIZE],
        data_start: DATA_START,
        data: &[],
        stack_start: 0x7fff_0000,
        stack_end: 0x8000_0000,
        heap_size: 0x200,
    };
    let mut server = PageServer::new(Package::build(&spec).unwrap());
    let mut device = Device::new(&server.manifest().clone());
    assert!(server.tree().is_empty());

    let first = Entry::new(DATA_START, 1);
    let reply = ask(&mut server, &commit(first)).unwrap();
    assert_eq!(reply, [0]);
    assert!(device.insert(first, &reply));

    // The proof of the only entry of a tree has no node either.
    let second = Entry::new(STACK_PAGE, 1);
    let reply = ask(&mut server, &commit(second)).unwrap();
    assert_eq!(reply, [0]);
    assert!(device.insert(second, &reply));

    let third = Entry::new(DATA_START + 0x100, 1);
    let reply = ask(&mut server, &commit(third)).unwrap();
    assert_eq!(reply.len(), 1 + 33);
    assert!(device.insert(third, &reply));

    for entry in [first, second, third] {
        let reply = ask(&mut server, &page_request(entry.addr)).unwrap();
        assert!(device.verify(entry, &reply));
    }
}

// ---------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------

#[test]
fn what_is_not_a_request_is_refused() {
    let mut server = server();
    assert_eq!(ask(&mut server, &[]), Err(TransportError));
    assert_eq!(ask(&mut server, &[0x01]), Err(TransportError));
    // not a command
    assert_eq!(ask(&mut server, &[0x01, 0x68]), Err(TransportError));
    assert_eq!(ask(&mut server, &[0x67, 0x01]), Err(TransportError));
    // a command with the wrong length
    for request in [
        &page_request(CODE_START)[..5],
        &commit(Entry::new(DATA_START, 1))[..COMMIT_REQUEST_SIZE - 1],
        &recv_request(1)[..3],
        &exit_request(1)[..5],
        &send(b"abc")[..8],
    ] {
        assert_eq!(ask(&mut server, request), Err(TransportError));
        let mut longer = request.to_vec();
        longer.extend([0, 0]);
        assert_eq!(ask(&mut server, &longer), Err(TransportError));
    }
    // Nothing was counted, stored or recorded.
    assert_eq!((server.page_requests(), server.page_commits()), (0, 0));
    assert_eq!(server.exit_code(), None);
    assert_eq!(server.sent(), b"");
    assert_eq!(server.pages().len(), 5);
}

/// Nothing that a request can contain stops the server, and whatever it
/// accepted, its tree stays the one of the pages that it stores.
#[test]
fn requests_of_any_shape_are_answered_or_refused() {
    let mut server = server();
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) % below
    };
    let lengths = [2, 4, 6, 10, COMMIT_REQUEST_SIZE as u64, 518];
    let pages = [
        CODE_START,
        DATA_START,
        DATA_START + 0x100,
        HEAP_START,
        STACK_PAGE,
        0,
    ];

    let (mut answered, mut refused) = (0, 0);
    for _ in 0..40_000 {
        // Any bytes, of any length: but most often a command that exists,
        // the length of a request, the address of a page and a counter
        // that can be the next, so that the checks behind are reached.
        let len = match random(4) {
            0 => random(600),
            _ => lengths[random(6) as usize] + random(8) / 7,
        } as usize;
        let mut request: Vec<u8> = (0..len).map(|_| random(256) as u8).collect();
        if len >= 2 && random(8) != 0 {
            request[..2].copy_from_slice(&[0x01, 0x60 + random(9) as u8]);
        }
        if len >= 6 && random(4) != 0 {
            let addr = pages[random(6) as usize] + (random(16) / 15) as u32;
            request[2..6].copy_from_slice(&addr.to_le_bytes());
        }
        if len >= 10 && random(4) != 0 {
            request[6..10].copy_from_slice(&(random(5) as u32).to_le_bytes());
        }
        let capacity = match random(4) {
            0 => random(1400) as usize,
            _ => MAX_RESPONSE_SIZE,
        };

        match ask_with(&mut server, &request, capacity) {
            Ok(reply) => {
                assert!(reply.len() <= capacity);
                answered += 1;
            }
            Err(TransportError) => refused += 1,
        }
    }
    // Both happened, and pages were committed.
    assert!(answered > 1_000 && refused > 1_000, "{answered} {refused}");
    assert!(server.tree().len() > 3);
    assert!(
        server
            .tree()
            .entries()
            .iter()
            .any(|entry| entry.counter > 1)
    );

    // A device that starts from the tree as it is now accepts every page
    // that the host serves.
    let tree = server.tree().clone();
    let mut trusted = server.manifest().clone();
    trusted.tree_root = tree.root();
    trusted.tree_size = u32::try_from(tree.len()).unwrap();
    trusted.last_entry = tree.last().unwrap();
    let mut device = Device::new(&trusted);
    for entry in tree.entries() {
        let reply = ask(&mut server, &page_request(entry.addr)).unwrap();
        let (page, _) = PageResponse::parse_writeable(&reply).unwrap();
        assert_eq!(page.counter, entry.counter);
        assert_eq!(server.page(entry.addr).unwrap().counter, entry.counter);
        assert!(device.verify(*entry, &reply), "page {:08x}", entry.addr);
    }
}

#[test]
fn the_manifest_needs_room() {
    let mut server = server();
    let request = manifest_request();
    assert_eq!(
        ask_with(&mut server, &request, MANIFEST_SIZE - 1),
        Err(TransportError)
    );
    let reply = ask_with(&mut server, &request, MANIFEST_SIZE).unwrap();
    assert_eq!(reply, server.manifest().to_bytes());
}

#[test]
fn a_page_request_is_refused_for_what_the_host_does_not_have() {
    let mut server = server();
    // not the address of a page
    assert_eq!(
        ask(&mut server, &page_request(CODE_START + 1)),
        Err(TransportError)
    );
    assert_eq!(
        ask(&mut server, &page_request(DATA_START + 0xff)),
        Err(TransportError)
    );
    // no such page: after the code, in the heap, on the stack
    for addr in [CODE_START + 0x200, HEAP_START, STACK_PAGE, 0] {
        assert_eq!(ask(&mut server, &page_request(addr)), Err(TransportError));
    }
    // Refused or not, a page request is counted.
    assert_eq!(server.page_requests(), 6);
}

#[test]
fn a_page_request_needs_room() {
    let mut server = server();
    // A page of code is 292 bytes.
    let request = page_request(CODE_START);
    assert_eq!(
        ask_with(&mut server, &request, PAGE_RESPONSE_SIZE - 1),
        Err(TransportError)
    );
    let reply = ask_with(&mut server, &request, PAGE_RESPONSE_SIZE).unwrap();
    assert_eq!(reply.len(), PAGE_RESPONSE_SIZE);

    // A writeable page needs room for the largest proof, whatever the
    // size of its own.
    let request = page_request(DATA_START);
    assert_eq!(
        ask_with(&mut server, &request, MAX_RESPONSE_SIZE - 1),
        Err(TransportError)
    );
    let reply = ask_with(&mut server, &request, MAX_RESPONSE_SIZE).unwrap();
    assert_eq!(reply.len(), PAGE_RESPONSE_SIZE + 1 + 2 * 33);
    assert_eq!(server.page_requests(), 4);
}

#[test]
fn a_commit_is_refused_when_the_counter_is_not_the_next() {
    let mut server = server();
    let root = server.tree().root();

    // A page that the host has, at counter 0: the next is 1.
    for counter in [0, 2, 3, u32::MAX] {
        let request = commit(Entry::new(DATA_START, counter));
        assert_eq!(ask(&mut server, &request), Err(TransportError));
    }
    // A new page starts at 1.
    for counter in [0, 2, u32::MAX] {
        let request = commit(Entry::new(HEAP_START, counter));
        assert_eq!(ask(&mut server, &request), Err(TransportError));
    }
    assert_eq!(server.tree().root(), root, "a refusal stores nothing");
    assert_eq!(server.pages().len(), 5);
    assert_eq!(server.page(DATA_START).unwrap().counter, 0);

    // Accepted once, and then the next is 2.
    for addr in [DATA_START, HEAP_START] {
        assert!(ask(&mut server, &commit(Entry::new(addr, 1))).is_ok());
        let again = commit(Entry::new(addr, 1));
        assert_eq!(ask(&mut server, &again), Err(TransportError));
        assert!(ask(&mut server, &commit(Entry::new(addr, 2))).is_ok());
        assert_eq!(server.page(addr).unwrap().counter, 2);
    }
    // Refused or not, a commit is counted.
    assert_eq!(server.page_commits(), 13);
}

#[test]
fn a_commit_is_refused_for_code_and_for_what_is_not_a_page() {
    let mut server = server();
    let request = commit(Entry::new(CODE_START, 1));
    assert_eq!(ask(&mut server, &request), Err(TransportError));
    let request = commit(Entry::new(HEAP_START + 4, 1));
    assert_eq!(ask(&mut server, &request), Err(TransportError));
    assert_eq!(server.page(CODE_START).unwrap().counter, 0);
    assert_eq!(server.pages().len(), 5);
}

#[test]
fn a_commit_needs_room_for_the_largest_proof() {
    let mut server = server();
    let request = commit(Entry::new(DATA_START, 1));
    assert_eq!(
        ask_with(&mut server, &request, MAX_PROOF_SIZE - 1),
        Err(TransportError)
    );
    assert_eq!(server.page(DATA_START).unwrap().counter, 0);
    let reply = ask_with(&mut server, &request, MAX_PROOF_SIZE).unwrap();
    assert_eq!(reply.len(), 1 + 2 * 33);
}

#[test]
fn the_host_stores_a_page_at_any_address() {
    // It does not know the sections: the device does.
    let mut server = server();
    let entry = Entry::new(0xdead_be00, 1);
    assert!(ask(&mut server, &commit(entry)).is_ok());
    assert_eq!(server.page(entry.addr).unwrap().counter, 1);
    assert_eq!(server.tree().last(), Some(entry));
}

#[test]
fn a_send_is_refused_when_the_host_has_kept_enough() {
    let mut server = server();
    let block = [0x5a; SEND_MAX_SIZE];
    for _ in 0..SENT_MAX / SEND_MAX_SIZE {
        assert_eq!(ask(&mut server, &send(&block)).unwrap(), b"");
    }
    assert_eq!(server.sent().len(), SENT_MAX);
    assert_eq!(ask(&mut server, &send(b"x")), Err(TransportError));
    // An empty send still fits.
    assert_eq!(ask(&mut server, &send(b"")).unwrap(), b"");
    assert_eq!(server.sent().len(), SENT_MAX);
}

#[test]
fn a_receive_gives_what_fits() {
    let mut server = server();
    assert_eq!(server.feed(b"0123456789"), 10);
    // at most what is asked
    assert_eq!(ask(&mut server, &recv_request(4)).unwrap(), b"0123");
    assert_eq!(ask(&mut server, &recv_request(0)).unwrap(), b"");
    // at most what the buffer holds
    assert_eq!(ask_with(&mut server, &recv_request(9), 3).unwrap(), b"456");
    assert_eq!(ask_with(&mut server, &recv_request(9), 0).unwrap(), b"");
    // at most what there is
    assert_eq!(ask(&mut server, &recv_request(u16::MAX)).unwrap(), b"789");
    assert_eq!(ask(&mut server, &recv_request(u16::MAX)).unwrap(), b"");
    // and what is fed later comes later
    assert_eq!(server.feed(b"ab"), 2);
    assert_eq!(ask(&mut server, &recv_request(9)).unwrap(), b"ab");
}

#[test]
fn the_feed_takes_64_kib_over_the_run() {
    let mut server = server();
    assert_eq!(server.feed(&[1; 1000]), 1000);
    assert_eq!(ask(&mut server, &recv_request(1000)).unwrap().len(), 1000);
    // What the guest received still counts.
    assert_eq!(server.feed(&vec![2; FEED_MAX]), FEED_MAX - 1000);
    assert_eq!(server.feed(&[3; 10]), 0);
    let mut received = 0;
    loop {
        let reply = ask_with(&mut server, &recv_request(u16::MAX), 70_000).unwrap();
        if reply.is_empty() {
            break;
        }
        assert!(reply.iter().all(|&byte| byte == 2));
        received += reply.len();
    }
    assert_eq!(received, FEED_MAX - 1000);
}

#[test]
fn an_exit_is_recorded_and_the_host_goes_on() {
    let mut server = server();
    assert_eq!(ask(&mut server, &fatal_request()).unwrap(), b"");
    assert_eq!(server.exit_code(), None);
    assert_eq!(ask(&mut server, &exit_request(0)).unwrap(), b"");
    assert_eq!(server.exit_code(), Some(0));
    // the last one is kept
    assert_eq!(ask(&mut server, &exit_request(0xffff_ffd6)).unwrap(), b"");
    assert_eq!(server.exit_code(), Some(0xffff_ffd6));
    // and pages are still served
    assert!(ask(&mut server, &page_request(CODE_START)).is_ok());
}

#[test]
fn where_the_server_refuses_and_upstream_does_not() {
    let mut server = server();
    // bytes after the command of a manifest or of a fatal request
    let mut request = manifest_request().to_vec();
    request.push(0);
    assert_eq!(ask(&mut server, &request), Err(TransportError));
    let mut request = fatal_request().to_vec();
    request.push(0);
    assert_eq!(ask(&mut server, &request), Err(TransportError));
    // a send of more than 512 bytes
    let mut request = send(&[0; SEND_MAX_SIZE]);
    request[2..6].copy_from_slice(&513u32.to_le_bytes());
    request.push(0);
    assert_eq!(ask(&mut server, &request), Err(TransportError));
    assert_eq!(server.sent(), b"");
}

// ---------------------------------------------------------------------
// The tamper hook
// ---------------------------------------------------------------------

/// What a hook was called with.
type Calls = Rc<RefCell<Vec<(Vec<u8>, usize, Result<usize, TransportError>)>>>;

/// Installs a hook that records its calls and changes nothing.
fn record(server: &mut PageServer) -> Calls {
    let calls = Calls::default();
    let seen = Rc::clone(&calls);
    server.set_tamper(move |request, response, honest| {
        seen.borrow_mut()
            .push((request.to_vec(), response.len(), honest));
        honest
    });
    calls
}

#[test]
fn the_hook_sees_every_request_that_has_a_command() {
    let mut server = server();
    let calls = record(&mut server);

    assert_eq!(ask(&mut server, &[]), Err(TransportError));
    assert_eq!(ask(&mut server, &[0x01]), Err(TransportError));
    assert!(calls.borrow().is_empty(), "less than a command: not called");

    // served
    let request = page_request(CODE_START);
    assert_eq!(ask(&mut server, &request).unwrap().len(), 292);
    // refused by the server
    let refused = page_request(CODE_START + 1);
    assert_eq!(ask(&mut server, &refused), Err(TransportError));
    // not a request at all
    assert_eq!(
        ask_with(&mut server, &[0xff, 0xff, 0xff], 10),
        Err(TransportError)
    );

    let calls = calls.borrow();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0], (request.to_vec(), MAX_RESPONSE_SIZE, Ok(292)));
    assert_eq!(
        calls[1],
        (refused.to_vec(), MAX_RESPONSE_SIZE, Err(TransportError))
    );
    assert_eq!(calls[2], (vec![0xff; 3], 10, Err(TransportError)));
}

#[test]
fn the_hook_runs_after_the_honest_handler() {
    let mut server = server();
    // The commit is stored before the hook hides it.
    server.set_tamper(|_, _, _| Err(TransportError));
    let request = commit(Entry::new(DATA_START, 1));
    assert_eq!(ask(&mut server, &request), Err(TransportError));
    assert_eq!(server.page(DATA_START).unwrap().counter, 1);
    assert_eq!(server.page_commits(), 1);

    server.clear_tamper();
    assert!(ask(&mut server, &page_request(DATA_START)).is_ok());
}

#[test]
fn the_hook_rewrites_the_reply_and_its_length() {
    let mut server = server();
    let honest = ask(&mut server, &page_request(CODE_START)).unwrap();

    // one bit
    server.set_tamper(|_, response, honest| {
        response[5] ^= 0x10;
        honest
    });
    let reply = ask(&mut server, &page_request(CODE_START)).unwrap();
    assert_eq!(reply.len(), honest.len());
    assert_eq!(reply[5], honest[5] ^ 0x10);
    assert_eq!(reply[6..], honest[6..]);

    // shorter, and longer
    server.set_tamper(|_, _, honest| honest.map(|len| len - 1));
    let reply = ask(&mut server, &page_request(CODE_START)).unwrap();
    assert_eq!(reply, honest[..291]);
    server.set_tamper(|_, response, honest| {
        let len = honest?;
        response[len] = 0x77;
        Ok(len + 1)
    });
    let reply = ask(&mut server, &page_request(CODE_START)).unwrap();
    assert_eq!(reply[..292], honest[..]);
    assert_eq!(reply[292..], [0x77]);
}

#[test]
fn the_hook_answers_what_the_server_refused() {
    let mut server = server();
    server.set_tamper(|_, response, honest| {
        assert_eq!(honest, Err(TransportError));
        response[..3].copy_from_slice(b"yes");
        Ok(3)
    });
    assert_eq!(ask(&mut server, &page_request(0)).unwrap(), b"yes");
}

#[test]
fn a_hook_cannot_return_more_than_the_buffer_holds() {
    let mut server = server();
    server.set_tamper(|_, response, _| Ok(response.len() + 1));
    assert_eq!(
        ask(&mut server, &page_request(CODE_START)),
        Err(TransportError)
    );
    server.set_tamper(|_, response, _| Ok(response.len()));
    assert_eq!(
        ask_with(&mut server, &page_request(CODE_START), 300)
            .unwrap()
            .len(),
        300
    );
    server.set_tamper(|_, _, _| Ok(usize::MAX));
    assert_eq!(ask(&mut server, &fatal_request()), Err(TransportError));
}

/// The `flip` of upstream's `test_tamper.c`: one bit of the first page
/// served, once.
#[test]
fn one_flipped_bit_in_the_first_page_served() {
    let mut server = server();
    let honest = ask(&mut server, &page_request(CODE_START)).unwrap();
    server.set_tamper(common::flip_first_page());

    // A refused request is not a page served.
    assert_eq!(ask(&mut server, &page_request(0)), Err(TransportError));
    assert_eq!(ask(&mut server, &manifest_request()).unwrap().len(), 160);

    let reply = ask(&mut server, &page_request(CODE_START)).unwrap();
    assert_eq!(reply[0], honest[0] ^ 0x01);
    assert_eq!(reply[1..], honest[1..]);
    // The MAC that the page carries is not that of the page any more.
    let key = test_static_page_key(&server.manifest().app_hash);
    let page = PageResponse::parse_read_only(&reply).unwrap();
    let entry = page.entry(CODE_START).to_bytes();
    let mac = vanadium_rs_host::platform::hmac_sha256(&key, &[page.data, &entry]);
    assert_ne!(&mac, page.mac);

    assert_eq!(ask(&mut server, &page_request(CODE_START)).unwrap(), honest);
}

/// The `replay` of upstream's `test_tamper.c`: the host keeps the first
/// commit of a page, and serves it later in place of the current version,
/// with the honest proof. Only the tree can tell.
#[test]
fn a_stale_page_with_an_honest_proof_is_refused_by_the_tree() {
    let mut server = server();
    let mut device = Device::new(&server.manifest().clone());

    let target = HEAP_START;
    server.set_tamper(common::replay_first_commit(target));

    // First commit: captured. The device follows.
    let first = Entry::new(target, 1);
    let reply = ask(&mut server, &commit(first)).unwrap();
    assert!(device.insert(first, &reply));
    // Not stale yet: served as it is, and accepted.
    let reply = ask(&mut server, &page_request(target)).unwrap();
    assert!(device.verify(first, &reply));

    // Second commit.
    let second = Entry::new(target, 2);
    let reply = ask(&mut server, &commit(second)).unwrap();
    assert!(device.update(first, second, &reply));

    // The host now serves the first version: a page that the device did
    // write, with the MAC that the device computed.
    let reply = ask(&mut server, &page_request(target)).unwrap();
    let (page, _) = PageResponse::parse_writeable(&reply).unwrap();
    assert_eq!(page.entry(target), first);
    assert_eq!((page.data[0], page.mac[0]), (1, 0xfe));
    assert!(!device.verify(first, &reply), "a stale counter");
    // The proof is honest: it is that of the current entry.
    assert!(device.verify(second, &reply));
}
