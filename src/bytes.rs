// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The copy of bytes that the rest of the crate uses, written so that no
//! build of it has a panic path.

/// Copies `from` to the start of `to`: as many bytes as the shorter of the
/// two has. The callers give two slices of the same length.
///
/// Written with the two iterators and nothing else, because the other
/// ways are free of panics only once the compiler has worked on them:
///
/// * `copy_from_slice` panics when the lengths differ, and leaves it to
///   the compiler to see that they do not;
/// * `zip`, and `for_each` on a slice, ask their iterators for a length.
///   With `debug-assertions`, `core` checks the pointers it computes that
///   length from, and the check ends in a panic that only inlining
///   removes.
pub(crate) fn copy_bytes(to: &mut [u8], from: &[u8]) {
    let mut from = from.iter();
    for to in to {
        let Some(from) = from.next() else {
            return;
        };
        *to = *from;
    }
}

#[cfg(test)]
mod tests {
    use super::copy_bytes;

    #[test]
    fn copies_as_far_as_the_shorter_goes() {
        let mut to = [0u8; 4];
        copy_bytes(&mut to, &[1, 2, 3, 4]);
        assert_eq!(to, [1, 2, 3, 4]);
        copy_bytes(&mut to, &[9, 8]);
        assert_eq!(to, [9, 8, 3, 4]);
        copy_bytes(&mut to, &[5, 5, 5, 5, 5, 5]);
        assert_eq!(to, [5, 5, 5, 5]);
        copy_bytes(&mut to, &[]);
        assert_eq!(to, [5, 5, 5, 5]);
        copy_bytes(&mut [], &[1]);
    }
}
