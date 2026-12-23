// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Guest memory in pages that the host keeps: the session keys, the page
//! cache, and the request and commit of a page. Not ported yet (roadmap,
//! milestone 5): the keys and the page cache are there.

mod cache;
mod keys;
