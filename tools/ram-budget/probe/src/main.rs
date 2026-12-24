// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Prints the sizes of `probe::TABLE` for the target this program is
//! built for.

fn main() {
    for (name, size, align) in probe::TABLE {
        println!("{name:<22} {size:>6}  alignment {align}");
    }
}
