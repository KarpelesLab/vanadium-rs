// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What the integration tests share: the two dishonest hosts of upstream's
//! `vm/tests/streaming/test_tamper.c`, as tamper hooks.

// Each test binary uses a part of this module.
#![allow(dead_code)]

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::{Entry, ProofNode};
use vanadium_rs::wire::{PAGE_RESPONSE_SIZE, PageResponse, Request};

/// What a tamper hook is given, and what it returns.
pub type Answer = Result<usize, TransportError>;

/// The `flip` host: one flipped bit in the data of the first page that is
/// served. Upstream's `tamper_flip`.
///
/// The device must refuse the page on its MAC.
pub fn flip_first_page() -> impl FnMut(&[u8], &mut [u8], Answer) -> Answer {
    let mut done = false;
    move |request, response, honest| {
        let served = matches!(honest, Ok(len) if len >= PAGE_RESPONSE_SIZE);
        if let (Ok(Request::RequestPage { .. }), true, false) =
            (Request::parse(request), served, done)
        {
            response[0] ^= 0x01;
            done = true;
        }
        honest
    }
}

/// The `replay` host: it keeps the first commit of the page at `target`
/// (data, counter and MAC), and once the page has moved on, serves that
/// version in place of the current one, with the honest proof of the
/// current entry. Upstream's `tamper_replay`.
///
/// The MAC is genuine: the device must refuse the page on the tree.
pub fn replay_first_commit(target: u32) -> impl FnMut(&[u8], &mut [u8], Answer) -> Answer {
    let mut captured: Option<(Entry, [u8; PAGE_SIZE], [u8; 32])> = None;
    move |request, response, honest| {
        match Request::parse(request) {
            Ok(Request::CommitPage { entry, data, mac }) => {
                if entry.addr == target && captured.is_none() {
                    captured = Some((entry, *data, *mac));
                }
            }
            Ok(Request::RequestPage { addr }) if addr == target => {
                if let (Some((stale, data, mac)), Ok(len)) = (&captured, honest) {
                    let stale = PageResponse {
                        data,
                        counter: stale.counter,
                        mac,
                    };
                    return replace_stale_page(response, len, stale);
                }
            }
            _ => {}
        }
        honest
    }
}

/// Puts `stale` in place of the page of the reply `response[..len]` if
/// that page is at a later counter, and keeps the proof that follows it.
/// Returns the length of the reply.
fn replace_stale_page(response: &mut [u8], len: usize, stale: PageResponse<'_>) -> Answer {
    let Some(Ok((current, proof))) = response.get(..len).map(PageResponse::parse_writeable) else {
        return Ok(len);
    };
    if current.counter <= stale.counter {
        return Ok(len);
    }
    // The proof borrows the reply that is about to be written again.
    let proof: Vec<_> = proof.iter().map(|node| (node.side, *node.digest)).collect();
    let nodes = proof.iter().map(|(side, digest)| ProofNode {
        side: *side,
        digest,
    });
    stale
        .write_writeable(response, nodes)
        .map_err(|_| TransportError)
}
