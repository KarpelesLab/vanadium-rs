// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A later commit of a page, reduced to what concerns the anti-replay tree, with no countermeasure:
//! a plain tree, a `bool` for its answer, one branch in front of what the
//! caller does next.
#![no_std]
#![no_main]

use vanadium_campaign_firmware::plain::PlainTree;
use vanadium_campaign_firmware::platform::Soft;
use vanadium_campaign_firmware::request::Request;
use vanadium_campaign_firmware::{Slot, accept, exit, refuse};

/// The trusted state.
static STATE: Slot<PlainTree> = Slot::new();

#[inline(never)]
fn later_commit(tree: &mut PlainTree, platform: &mut Soft, request: &Request) {
    if tree.update(platform, request.entry, request.new, request.proof) {
        accept();
    } else {
        refuse();
    }
}

// SAFETY: the one `main` of the image, called by the reset code.
#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    let Some(request) = Request::read() else {
        exit()
    };
    let state = PlainTree::new(request.root, request.size, request.last);
    let Some(tree) = STATE.put(state) else { exit() };
    later_commit(tree, &mut Soft, &request);
    exit()
}
