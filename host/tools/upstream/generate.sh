#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates the test data of host/testdata/: what upstream's C code
# builds, answers and stores, printed by vectors.c.
#
#   host/tools/upstream/generate.sh <ph-vanadium checkout> [build directory]
#
# Nothing is written in the checkout: build.sh compiles in the build
# directory (a temporary one by default). The output is the same at each
# run: see vectors.c. Needs a C compiler ($CC, or cc).

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <ph-vanadium checkout> [build directory]" >&2
    exit 1
fi

here=$(cd "$(dirname "$0")" && pwd)
output=$(cd "$here/../../testdata" && pwd)

if [ $# -eq 2 ]; then
    mkdir -p "$2"
    build=$(cd "$2" && pwd)
else
    build=$(mktemp -d)
    trap 'rm -rf "$build"' EXIT
fi

"$here/build.sh" "$1" "$build"

"$build/vectors" packages "$output"
# One process for each session: upstream's VM keeps its state in statics.
for id in alloc8k echo raw raw-odd upstream-only; do
    "$build/vectors" trace "$id" "$output/trace-$id.txt"
done
echo "wrote $output"
