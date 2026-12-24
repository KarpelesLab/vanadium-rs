// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A page request, reduced to what concerns the anti-replay tree, on
//! `vanadium_rs::merkle`.
//!
//! The caller acts only if the answer is `TRUE`, and what it acts with comes
//! from the flow signature: `gs_if!` on the answer, then the command word
//! of the action from `FlowSig::unseal`. The word is not in the image.
#![no_std]
#![no_main]

#[cfg(feature = "weakened")]
use glitchshield::GsBool;
use glitchshield::{FlowSig, Reason, Sealed, gs_if, set_glitch_handler};
use vanadium_campaign_firmware::abi::ACT_ACCEPT;
use vanadium_campaign_firmware::platform::Soft;
use vanadium_campaign_firmware::request::Request;
use vanadium_campaign_firmware::{Slot, accept_with, exit, refuse, report_detected};
use vanadium_rs::merkle::{MerkleTree, STEP_VERIFY};

/// The command word of the action, sealed under the steps of a request
/// that the tree accepted.
const ACCEPT: Sealed = FlowSig::seal(&[STEP_VERIFY], ACT_ACCEPT);

/// The trusted state.
static STATE: Slot<MerkleTree> = Slot::new();

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[inline(never)]
fn page_request(tree: &MerkleTree, platform: &mut Soft, request: &Request) {
    let mut flow = FlowSig::new();
    let answer = tree.verify_proof(platform, request.entry, request.proof, &mut flow);
    // The sanity check of the gate, never built otherwise: the answer is
    // taken as a `bool` here, and what follows decides on it again.
    #[cfg(feature = "weakened")]
    let answer = {
        let current = answer.to_raw() == GsBool::TRUE.to_raw();
        flow = FlowSig::new();
        flow.grant(STEP_VERIFY, GsBool::from_bool(current));
        GsBool::from_bool(current)
    };
    gs_if!((answer) {
        accept_with(flow.unseal(ACCEPT));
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
    page_request(tree, &mut Soft, &request);
    exit()
}
