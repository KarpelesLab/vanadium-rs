#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates src/wire/vectors.rs: the bytes of the manifest and of every
# message of the host protocol, as upstream's C structs lay them out.
#
#   tools/wire-vectors/generate.sh <path to a ph-vanadium checkout>
#
# Needs a C compiler ($CC, default cc) and rustfmt, on a little-endian
# machine. Nothing is written in the upstream checkout: the build happens in
# a temporary directory ($TMPDIR, default /tmp).

set -eu

if [ $# -ne 1 ] || [ ! -f "$1/vm/src/stream.h" ]; then
    echo "usage: $0 <path to a ph-vanadium checkout>" >&2
    exit 2
fi
up=$1
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../.." && pwd)/src/wire/vectors.rs

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Three sizes of the protocol are defined in stream.c, not in a header.
grep -E '^#define (MAX_PROOF_COUNT|IO_RESP_SIZE|SEND_BUFFER_MAX_SIZE) ' \
    "$up/vm/src/stream.c" > "$tmp/stream_defines.h"
if [ "$(wc -l < "$tmp/stream_defines.h")" -ne 3 ]; then
    echo "$0: the sizes defined in $up/vm/src/stream.c were not found" >&2
    exit 1
fi

${CC:-cc} -std=c11 -Wall -Wextra -Werror \
    -I "$tmp" -I "$up/vm/src" -I "$up/glitchshield" -I "$up/mini-c-sdk" \
    -o "$tmp/vectors" "$here/vectors.c"

commit=$(git -C "$up" rev-parse HEAD 2>/dev/null || echo unknown)
"$tmp/vectors" "$commit" > "$tmp/vectors.rs"
rustfmt --edition 2024 "$tmp/vectors.rs"
cp "$tmp/vectors.rs" "$out"
echo "wrote $out"
