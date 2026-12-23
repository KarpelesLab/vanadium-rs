#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates src/pager/vectors.rs: what upstream's C code computes for a
# page and exchanges with its host in the session of harness.c.
#
#   tools/pager-vectors/generate.sh <ph-vanadium checkout> [build directory]
#
# Nothing is written in the checkout: the harness is compiled in the build
# directory (a temporary one by default), with upstream's device, host,
# GlitchShield and std platform. Needs a C compiler ($CC, or cc) and
# rustfmt.

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <ph-vanadium checkout> [build directory]" >&2
    exit 1
fi

upstream=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
output="$here/../../src/pager/vectors.rs"

if [ $# -eq 2 ]; then
    mkdir -p "$2"
    build=$(cd "$2" && pwd)
else
    build=$(mktemp -d)
    trap 'rm -rf "$build"' EXIT
fi

commit=$(git -C "$upstream" rev-parse HEAD)

# -DNATIVE as upstream's own tests: error.h then needs no device SDK.
# gnu99: the sources use extensions that c99 alone does not have.
cflags="-std=gnu99 -O2 -DNATIVE"
includes="-I$upstream/vm/src -I$upstream/mini-c-sdk -I$upstream/vm/thirdparty/sha3
    -I$upstream/vm/platforms/std -I$upstream/glitchshield"

# The random source of the std platform reads the system's: under another
# name here, so that the harness can give its own, which is the same at
# every run.
# shellcheck disable=SC2086
"${CC:-cc}" $cflags $includes -Dplatform_random=upstream_platform_random \
    -c -o "$build/platform_crypto.o" "$upstream/vm/platforms/std/platform_crypto.c"

# stream.c, memory.c and merkle.c are included by harness.c, which is
# compiled with the warnings on; the rest is linked.
# shellcheck disable=SC2086
"${CC:-cc}" $cflags $includes -Wall -Wextra -Wno-unused-function \
    -DUPSTREAM_COMMIT="\"$commit\"" \
    -c -o "$build/harness.o" "$here/harness.c"

# shellcheck disable=SC2086
"${CC:-cc}" $cflags $includes \
    -o "$build/pager-vectors" \
    "$build/harness.o" \
    "$build/platform_crypto.o" \
    "$upstream/vm/src/keys.c" \
    "$upstream/vm/src/cpu.c" \
    "$upstream/vm/src/ecall_dispatcher.c" \
    "$upstream/vm/src/ecall_keccak256.c" \
    "$upstream/vm/src/ecall_debug.c" \
    "$upstream/vm/src/ecall_demo.c" \
    "$upstream/vm/thirdparty/sha3/sha3.c" \
    "$upstream/vm/thirdparty/sha3/memzero.c" \
    "$upstream/vm/platforms/std/platform_keystore.c" \
    "$upstream/vm/platforms/std/platform_io.c" \
    "$upstream/vm/platforms/std/platform_malloc.c" \
    "$upstream/vm/platforms/std/hsm_sim.c" \
    "$upstream/glitchshield/glitchshield.c"

# The session has operations that the device refuses, and upstream says
# so on its error output: shown only if the harness fails.
if ! "$build/pager-vectors" >"$build/vectors.rs" 2>"$build/log"; then
    cat "$build/log" >&2
    exit 1
fi
grep '^pager-vectors:' "$build/log" >&2 || true
rustfmt --edition 2024 "$build/vectors.rs"
cp "$build/vectors.rs" "$output"
echo "wrote $output (upstream $commit)"
