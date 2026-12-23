#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates src/merkle/vectors.rs: what upstream's C code answers and
# stores for the sequences of harness.c.
#
#   tools/merkle-vectors/generate.sh <ph-vanadium checkout> [build directory]
#
# Nothing is written in the checkout: the harness is compiled in the build
# directory (a temporary one by default), with upstream's merkle.c,
# hsm_sim.c, GlitchShield and std platform. Needs a C compiler ($CC, or
# cc) and rustfmt.

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <ph-vanadium checkout> [build directory]" >&2
    exit 1
fi

upstream=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
output="$here/../../src/merkle/vectors.rs"

if [ $# -eq 2 ]; then
    mkdir -p "$2"
    build=$(cd "$2" && pwd)
else
    build=$(mktemp -d)
    trap 'rm -rf "$build"' EXIT
fi

commit=$(git -C "$upstream" rev-parse HEAD)

# -DNATIVE as upstream's own tests: error.h then needs no device SDK.
# merkle.c and hsm_sim.c are included by harness.c, the rest is linked.
"${CC:-cc}" -std=c99 -O2 -Wall -Wextra -Wno-unused-function -DNATIVE \
    -DUPSTREAM_COMMIT="\"$commit\"" \
    -I"$upstream/vm/src" \
    -I"$upstream/vm/platforms/std" \
    -I"$upstream/glitchshield" \
    -o "$build/merkle-vectors" \
    "$here/harness.c" \
    "$upstream/glitchshield/glitchshield.c" \
    "$upstream/vm/platforms/std/platform_crypto.c" \
    "$upstream/vm/platforms/std/platform_io.c" \
    "$upstream/vm/platforms/std/platform_keystore.c" \
    "$upstream/vm/platforms/std/platform_malloc.c"

"$build/merkle-vectors" >"$build/vectors.rs"
rustfmt --edition 2024 "$build/vectors.rs"
cp "$build/vectors.rs" "$output"
echo "wrote $output (upstream $commit)"
