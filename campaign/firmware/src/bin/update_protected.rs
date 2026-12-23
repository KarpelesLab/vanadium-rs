// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A later commit of a page, reduced to what concerns the anti-replay tree, on
//! `vanadium_rs::merkle`.
//!
//! The caller acts only if the answer is `TRUE` and the flow signature has
//! the steps of the operation: `gs_if!` on the answer, then
//! `FlowSig::verify` against `FlowSig::expect`, then the action, with its
//! command word in the code.
#![no_std]
#![no_main]

use glitchshield::{FlowSig, Reason, gs_if, set_glitch_handler};
use vanadium_campaign_firmware::platform::Soft;
use vanadium_campaign_firmware::request::Request;
use vanadium_campaign_firmware::{Slot, accept, exit, refuse, report_detected};
use vanadium_rs::merkle::{MerkleTree, STEP_UPDATE, STEP_VERIFY};

/// The signature of a request that the tree accepted.
const ACCEPTED: u32 = FlowSig::expect(&[STEP_VERIFY, STEP_UPDATE]);

/// The trusted state.
static STATE: Slot<MerkleTree> = Slot::new();

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[inline(never)]
fn later_commit(tree: &mut MerkleTree, platform: &mut Soft, request: &Request) {
    let mut flow = FlowSig::new();
    let answer = tree.update(
        platform,
        request.entry,
        request.new,
        request.proof,
        &mut flow,
    );
    gs_if!((answer) {
        flow.verify(ACCEPTED);
        accept();
    } else {
        answer.assert_false(); // a valid refusal, or it is an attack
        refuse();
    });
}

// SAFETY: the one `main` of the image, called by the reset code.
#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let Some(request) = Request::read() else {
        exit()
    };
    let state = MerkleTree::new(request.root, request.size, request.last);
    let Some(tree) = STATE.put(state) else { exit() };
    later_commit(tree, &mut Soft, &request);
    exit()
}
