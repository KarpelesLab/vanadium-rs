// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The page server against upstream's: sessions recorded with upstream's
//! C host (`host/testdata/trace-*.txt`) are given to a server built here
//! from the same specification. Every reply must be upstream's, byte for
//! byte, with the buffer size that upstream's host was given, and so must
//! the exit code, the bytes sent and the counters at the end.

mod common;

use common::{Event, PackageData, Trace, testdata};
use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{MAX_RESPONSE_SIZE, PAGE_RESPONSE_SIZE, Request};
use vanadium_rs_host::server::PageServer;

/// Loads a session and the package that upstream served it from.
fn session(id: &str) -> (Trace, PackageData) {
    let trace = Trace::load(&testdata().join(format!("trace-{id}.txt")));
    let package = PackageData::load(&testdata(), &trace.package);
    (trace, package)
}

/// How many requests of the session start with each command, by the
/// second byte of the command.
fn count(trace: &Trace, command: u8) -> usize {
    let requests = trace.exchanges().map(|(request, _)| request);
    requests
        .filter(|request| request.len() >= 2 && request[..2] == [0x01, command])
        .count()
}

/// Upstream's VM running the allocation application with a heap of 8 KiB:
/// from the manifest request to the exit.
#[test]
fn a_run_of_the_allocation_application() {
    let (trace, package) = session("alloc8k");
    assert_eq!(trace.verdict, Some(0));
    assert_eq!(trace.exit, Some(0));

    // The session is the whole run: it starts with the manifest, ends
    // with the exit, and upstream's host refused nothing.
    let exchanges: Vec<_> = trace.exchanges().collect();
    assert_eq!(exchanges.len(), 132);
    assert_eq!(exchanges[0].0, [0x01, 0x67]);
    assert_eq!(exchanges[131].0, [0x01, 0x65, 0, 0, 0, 0]);
    assert!(exchanges.iter().all(|(_, response)| response.is_some()));
    assert_eq!((count(&trace, 0x61), count(&trace, 0x62)), (35, 94));
    assert_eq!((trace.page_requests, trace.page_commits), (35, 94));

    let server = trace.replay(&package);

    // The checksum that the guest sent is the one of its data page.
    assert_eq!(server.sent(), &package.spec.data[4..8]);
    // The page of data and the 32 pages of the heap: the guest does not
    // use its stack.
    assert_eq!(server.tree().len(), 1 + 32);
}

/// Upstream's VM running a guest that has no initialized data, receives
/// and sends: an empty tree, inserts only, and bytes in both directions.
#[test]
fn a_run_of_the_echo_application() {
    let (trace, package) = session("echo");
    assert_eq!(trace.verdict, Some(7));
    assert_eq!(package.tree_size, 0);

    let fed: Vec<&Vec<u8>> = trace
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Feed { data, .. } => Some(data),
            Event::Exchange { .. } => None,
        })
        .collect();
    assert_eq!(fed.len(), 1);
    assert_eq!(fed[0].len(), 400);
    // The guest was given 384 bytes, then 16, then none.
    assert_eq!((count(&trace, 0x64), count(&trace, 0x63)), (3, 3));

    let server = trace.replay(&package);

    assert_eq!(server.exit_code(), Some(7));
    assert_eq!(server.sent(), fed[0].as_slice());
    // The stack page and the two pages of the buffer.
    assert_eq!(server.tree().len(), 3);
}

/// Requests written by hand: what upstream's host refuses and what it
/// answers, at the edge of each of its checks.
#[test]
fn every_command_and_every_refusal() {
    let (trace, package) = session("raw");
    assert_eq!(trace.verdict, None);

    let exchanges: Vec<_> = trace.exchanges().collect();
    assert_eq!(exchanges.len(), 215);
    let refused = exchanges.iter().filter(|(_, response)| response.is_none());
    assert_eq!(refused.count(), 38);
    // Every command is there, and so are requests that are none.
    for command in 0x61..=0x67 {
        assert!(count(&trace, command) > 0, "no request {command:02x}01");
    }
    let known = (0x61..=0x67).map(|command| count(&trace, command));
    assert!(known.sum::<usize>() < exchanges.len());
    // The host was given buffers of other sizes than the device's.
    let odd_sizes = trace.events.iter().filter(
        |event| matches!(event, Event::Exchange { capacity, .. } if *capacity != MAX_RESPONSE_SIZE),
    );
    assert!(odd_sizes.count() >= 10);

    let server = trace.replay(&package);

    // The last exit code is kept, and the host served after the first.
    assert_eq!(server.exit_code(), Some(0xffff_ffd6));
    // The host kept 64 KiB of what was sent, and no more.
    assert_eq!(server.sent().len(), 64 * 1024);
    // Five pages of data, and four that the requests created. The heap
    // page went to its counter 3 with the commit that followed the exit.
    assert_eq!(server.tree().len(), 9);
    let mut expected = package.build().tree().clone();
    expected.update(0x2_0100, 2).unwrap();
    expected.update(0x2_0400, 1).unwrap();
    for (addr, counter) in [
        (0x2_0500, 3),
        (0x7fff_ff00, 1),
        (0xdead_be00, 1),
        (0x2_0600, 1),
    ] {
        expected.insert(Entry::new(addr, counter)).unwrap();
    }
    assert_eq!(server.tree().entries(), expected.entries());
    assert_eq!(server.tree().root(), expected.root());
}

/// A page of code and a page of data at the same address, which upstream's
/// packager accepts: the host serves the first that it stored, the page
/// of code, and refuses to commit it.
#[test]
fn two_pages_at_one_address() {
    let (trace, package) = session("raw-odd");
    let at_zero: Vec<_> = package.pages.iter().filter(|page| page.addr == 0).collect();
    assert_eq!(at_zero.len(), 2);
    assert!(at_zero[0].read_only && !at_zero[1].read_only);

    let exchanges: Vec<_> = trace.exchanges().collect();
    assert_eq!(exchanges.len(), 13);
    // Address 0 is served without a proof, and its commit is refused.
    assert_eq!(exchanges[0].1.map(<[u8]>::len), Some(PAGE_RESPONSE_SIZE));
    assert_eq!(exchanges[0].1.unwrap()[..256], package.spec.code[..256]);
    assert_eq!(exchanges[4].1, None);

    let server = trace.replay(&package);

    // Three pages of data, and two that the requests created.
    assert_eq!(server.tree().len(), 5);
    assert_eq!(server.page(0).unwrap().mac[..], at_zero[0].mac[..]);
}

/// The requests that upstream's host answers and the server refuses: the
/// parser of the device crate does not take them, and upstream's device
/// never sends them. The session pins what upstream answers, so that the
/// difference is the one that `PageServer::handle` documents and no other.
#[test]
fn what_upstream_answers_and_the_server_refuses() {
    let (trace, package) = session("upstream-only");
    let mut server = PageServer::new(package.build());

    let exchanges: Vec<_> = trace.exchanges().collect();
    assert_eq!(exchanges.len(), 4);
    for (request, upstream) in exchanges {
        assert!(upstream.is_some(), "upstream answers");
        assert!(Request::parse(request).is_err());
        let mut response = [0u8; MAX_RESPONSE_SIZE];
        assert_eq!(server.handle(request, &mut response), Err(TransportError));
    }

    // Upstream kept what the two long sends carried; the server kept
    // nothing of what it refused.
    assert_eq!(trace.sent.len(), 513 + 4096);
    assert!(server.sent().is_empty());
    assert_eq!(server.exit_code(), trace.exit);
    assert_eq!(server.page_requests(), trace.page_requests);
    assert_eq!(server.page_commits(), trace.page_commits);
}
