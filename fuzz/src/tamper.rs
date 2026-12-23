// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What a dishonest host does to a reply: the edits that the targets
//! apply to the reply of an honest host.
//!
//! A reply of random bytes never has a right MAC nor a right proof, so the
//! replies that say something about the device are the honest one and its
//! neighbours: one bit, one length, one node, the reply of another moment.
//! The fuzzer chooses the edit and its parameters, not the bytes.

use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::PROOF_NODE_SIZE;

/// What the device gets from an exchange.
pub type Reply = Result<Vec<u8>, TransportError>;

/// The side byte that means "left". Any other byte means "right".
const LEFT: u8 = b'L';

/// Where the nodes of the proof that starts at `proof_at` are: the index
/// of each side byte. Empty when there is no count byte there.
fn sides(reply: &[u8], proof_at: usize) -> impl Iterator<Item = usize> + use<> {
    let nodes = reply.len().saturating_sub(proof_at + 1) / PROOF_NODE_SIZE;
    (0..nodes).map(move |node| proof_at + 1 + node * PROOF_NODE_SIZE)
}

/// `reply` with the side of every node of its proof, which starts at
/// `proof_at`, spelled `L` or `R`.
///
/// A proof reads any side byte that is not `L` as right: two replies that
/// are equal once spelled say the same thing to the device.
pub fn spelled(reply: &[u8], proof_at: usize) -> Vec<u8> {
    let mut reply = reply.to_vec();
    for side in sides(&reply, proof_at) {
        if reply[side] != LEFT {
            reply[side] = b'R';
        }
    }
    reply
}

/// Flips the bit `bit` of `reply`, counted modulo its length.
pub fn flip(reply: &mut [u8], bit: usize) {
    if !reply.is_empty() {
        let bit = bit % (8 * reply.len());
        reply[bit / 8] ^= 1 << (bit % 8);
    }
}

/// Sets the byte at `index`, counted modulo the length, to `value`.
pub fn set(reply: &mut [u8], index: usize, value: u8) {
    if !reply.is_empty() {
        let index = index % reply.len();
        reply[index] = value;
    }
}

/// The nodes of the proof that starts at `proof_at`, taken out of `reply`,
/// which is left with what precedes them. `None` if the reply has no
/// count byte there.
fn take_nodes(reply: &mut Vec<u8>, proof_at: usize) -> Option<Vec<[u8; PROOF_NODE_SIZE]>> {
    if reply.len() <= proof_at {
        return None;
    }
    let nodes = reply.split_off(proof_at + 1);
    let (nodes, _) = nodes.as_chunks::<PROOF_NODE_SIZE>();
    Some(nodes.to_vec())
}

/// Puts `nodes` back after the count byte, which is set to their number.
fn put_nodes(reply: &mut Vec<u8>, proof_at: usize, nodes: Vec<[u8; PROOF_NODE_SIZE]>) {
    reply[proof_at] = nodes.len() as u8;
    reply.extend(nodes.into_iter().flatten());
}

/// Changes the nodes of the proof that starts at `proof_at`, and keeps the
/// reply well formed: the count follows.
pub fn edit_nodes(
    reply: &mut Vec<u8>,
    proof_at: usize,
    edit: impl FnOnce(&mut Vec<[u8; PROOF_NODE_SIZE]>),
) {
    if let Some(mut nodes) = take_nodes(reply, proof_at) {
        edit(&mut nodes);
        nodes.truncate(usize::from(u8::MAX));
        put_nodes(reply, proof_at, nodes);
    }
}

/// Sets the side byte of the node `node` of the proof, counted modulo the
/// number of nodes, to `side`.
pub fn set_side(reply: &mut [u8], proof_at: usize, node: usize, side: u8) {
    let sides: Vec<usize> = sides(reply, proof_at).collect();
    if !sides.is_empty() {
        reply[sides[node % sides.len()]] = side;
    }
}

/// The first `split` bytes of `head`, then what `tail` has after its own
/// first `split` bytes: the page of one reply with the proof of another.
pub fn splice(head: &[u8], tail: &[u8], split: usize) -> Vec<u8> {
    let head = &head[..split.min(head.len())];
    let tail = &tail[split.min(tail.len())..];
    [head, tail].concat()
}
