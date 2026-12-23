#!/bin/sh
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
#
# Checks the port against upstream's C code:
#
#   1. regenerates every checked-in file that is the output of upstream's
#      code, and fails if one of them changes;
#   2. runs the tests that need upstream's code built.
#
#   tools/check-upstream.sh <ph-vanadium checkout>
#
# The checkout has to be at the commit of tools/upstream-commit. Nothing
# is written in it: everything is compiled in a temporary directory.
# Needs a C compiler ($CC, or cc), rustfmt and cargo.

set -eu

if [ $# -ne 1 ] || [ ! -f "$1/vm/src/stream.h" ]; then
    echo "usage: $0 <ph-vanadium checkout>" >&2
    exit 2
fi
upstream=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

want=$(cat tools/upstream-commit)
have=$(git -C "$upstream" rev-parse HEAD)
if [ "$have" != "$want" ]; then
    echo "$upstream is at $have, the port follows $want" >&2
    exit 1
fi

build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

echo "== regenerating what upstream's code computes"
tools/wire-vectors/generate.sh "$upstream"
tools/merkle-vectors/generate.sh "$upstream" "$build/merkle"
host/tools/upstream/generate.sh "$upstream" "$build/host"
tools/cpu-oracle/build.sh "$upstream" "$build/cpu"
"$build/cpu/cpu-oracle" vectors > testdata/cpu/vectors.txt

generated="src/wire/vectors.rs src/merkle/vectors.rs host/testdata testdata/cpu/vectors.txt"
# shellcheck disable=SC2086 # a list of paths
if ! git diff --stat --exit-code -- $generated; then
    echo "the files above are not what upstream's code gives" >&2
    exit 1
fi

echo "== upstream's VM against the page server of host/"
VANADIUM_UPSTREAM_DIR="$upstream" cargo test -p vanadium-rs-host --test upstream

echo "== the interpreter against upstream's"
CPU_ORACLE="$build/cpu/cpu-oracle" CPU_ORACLE_COUNT="${CPU_ORACLE_COUNT:-1000000}" \
    cargo test --release --test cpu_oracle -- --ignored

echo "== ok"
