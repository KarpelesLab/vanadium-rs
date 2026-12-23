#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates src/flat/tests/vectors.rs: what upstream's hardened C
# harness leaves after each of the guest programs of driver.c.
#
#   tools/flat-vectors/generate.sh <ph-vanadium checkout> [build directory]
#
# Nothing is written in the checkout: driver.c is compiled in the build
# directory (a temporary one by default), with upstream's
# mapper_protected.c, ecall_dispatcher.c, cpu.c, system calls and
# GlitchShield, as upstream's own Makefile builds its protected tests. It
# is compiled twice, for two layouts of the sections: the drivers are
# <build directory>/flat-vectors and <build directory>/flat-vectors-edge,
# and `flat-vectors run` is what the ignored test of
# src/flat/tests/property.rs talks to.
#
# Needs rustfmt and a C compiler ($CC, or cc) that builds 32-bit programs
# (-m32): upstream's system calls store their results in the registers of
# the guest through the C types of the host.

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <ph-vanadium checkout> [build directory]" >&2
    exit 1
fi

upstream=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
output="$here/../../src/flat/tests/vectors.rs"

if [ $# -eq 2 ]; then
    mkdir -p "$2"
    build=$(cd "$2" && pwd)
else
    build=$(mktemp -d)
    trap 'rm -rf "$build"' EXIT
fi

commit=$(git -C "$upstream" rev-parse HEAD)

# mapper_protected.c is included by driver.c, the rest is linked.
compile() {
    name=$1
    shift
    "${CC:-cc}" -m32 -std=gnu99 -O2 -Wall -Wextra \
        -Wno-implicit-fallthrough -Wno-unused-parameter "$@" \
        -DUPSTREAM_COMMIT="\"$commit\"" \
        -I"$upstream/vm/tests/hardening" \
        -I"$upstream/vm/src" \
        -I"$upstream/mini-c-sdk" \
        -I"$upstream/vm/thirdparty/sha3" \
        -I"$upstream/glitchshield" \
        -I"$upstream/glitchshield/demos" \
        -o "$build/$name" \
        "$here/driver.c" \
        "$upstream/vm/src/ecall_dispatcher.c" \
        "$upstream/vm/src/cpu.c" \
        "$upstream/vm/src/ecall_keccak256.c" \
        "$upstream/vm/src/ecall_debug.c" \
        "$upstream/vm/src/ecall_demo.c" \
        "$upstream/vm/thirdparty/sha3/sha3.c" \
        "$upstream/vm/thirdparty/sha3/memzero.c" \
        "$upstream/glitchshield/glitchshield.c"
}

compile flat-vectors
compile flat-vectors-edge -DLAYOUT_EDGE

"$build/flat-vectors" vectors >"$build/vectors.rs"
"$build/flat-vectors-edge" vectors >>"$build/vectors.rs"
rustfmt --edition 2024 "$build/vectors.rs"
cp "$build/vectors.rs" "$output"
echo "wrote $output (upstream $commit)"
