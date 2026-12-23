#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates src/ecall/keccak/vectors.rs: what upstream's Keccak-256
# system calls leave in guest memory after each call of the sessions of
# driver.c.
#
#   tools/ecall-vectors/generate.sh <ph-vanadium checkout> [build directory]
#
# Nothing is written in the checkout: driver.c is compiled in the build
# directory (a temporary one by default), with upstream's
# ecall_keccak256.c and its SHA-3 library.
#
# Needs rustfmt and a C compiler ($CC, or cc) that builds 32-bit programs
# (-m32): upstream's system calls take guest addresses and sizes in the C
# types of the host.

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <ph-vanadium checkout> [build directory]" >&2
    exit 1
fi

upstream=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
output="$here/../../src/ecall/keccak/vectors.rs"

if [ $# -eq 2 ]; then
    mkdir -p "$2"
    build=$(cd "$2" && pwd)
else
    build=$(mktemp -d)
    trap 'rm -rf "$build"' EXIT
fi

commit=$(git -C "$upstream" rev-parse HEAD)

# gnu99: memzero.c uses extensions that c99 alone does not have.
"${CC:-cc}" -m32 -std=gnu99 -O2 -Wall -Wextra \
    -DUPSTREAM_COMMIT="\"$commit\"" \
    -I"$upstream/vm/src" \
    -I"$upstream/mini-c-sdk" \
    -I"$upstream/vm/thirdparty/sha3" \
    -o "$build/ecall-vectors" \
    "$here/driver.c" \
    "$upstream/vm/src/ecall_keccak256.c" \
    "$upstream/vm/thirdparty/sha3/sha3.c" \
    "$upstream/vm/thirdparty/sha3/memzero.c"

"$build/ecall-vectors" >"$build/vectors.rs"
rustfmt --edition 2024 "$build/vectors.rs"
cp "$build/vectors.rs" "$output"
echo "wrote $output (upstream $commit)"
