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
# Needs a C compiler ($CC, or cc), rustfmt and cargo. The flat machine is
# compared if the compiler builds 32-bit programs (-m32). The guests of sdk/
# are compared too, on upstream's machines and on the streaming VM of
# this repository, if there is a RISC-V GCC with newlib ($RISCV_PREFIX,
# default riscv64-unknown-elf-) and the Rust target
# riscv32imc-unknown-none-elf; without them that part is skipped.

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
tools/pager-vectors/generate.sh "$upstream" "$build/pager"
host/tools/upstream/generate.sh "$upstream" "$build/host"
tools/cpu-oracle/build.sh "$upstream" "$build/cpu"
"$build/cpu/cpu-oracle" vectors > testdata/cpu/vectors.txt

generated="src/wire/vectors.rs src/merkle/vectors.rs src/pager/vectors.rs host/testdata testdata/cpu/vectors.txt"

# The driver of the flat machine is a 32-bit program: upstream's system
# calls store their results through the C types of the host.
flat=no
printf 'int main(void) { return 0; }\n' > "$build/m32.c"
if ${CC:-cc} -m32 -o "$build/m32" "$build/m32.c" 2>/dev/null; then
    flat=yes
    tools/flat-vectors/generate.sh "$upstream" "$build/flat"
    tools/ecall-vectors/generate.sh "$upstream" "$build/ecall"
    generated="$generated src/flat/tests/vectors.rs src/ecall/keccak/vectors.rs"
fi
# shellcheck disable=SC2086 # a list of paths
if ! git diff --stat --exit-code -- $generated; then
    echo "the files above are not what upstream's code gives" >&2
    exit 1
fi

echo "== upstream's VM against the page server of host/"
VANADIUM_UPSTREAM_DIR="$upstream" cargo test -p vanadium-rs-host --test upstream

echo "== the streaming VM against upstream's host"
VANADIUM_UPSTREAM_DIR="$upstream" cargo test -p vanadium-rs-host --test vm_upstream

echo "== upstream's VM, served by the command-line tool of host/"
VANADIUM_UPSTREAM_DIR="$upstream" cargo test -p vanadium-rs-host --test cli run_serves_upstreams_vm

echo "== the interpreter against upstream's"
CPU_ORACLE="$build/cpu/cpu-oracle" CPU_ORACLE_COUNT="${CPU_ORACLE_COUNT:-1000000}" \
    cargo test --release --test cpu_oracle -- --ignored

echo "== the flat machine against upstream's hardened harness"
if [ "$flat" = yes ]; then
    FLAT_VECTORS="$build/flat" cargo test --release --lib random_guests_on_upstream -- --ignored
else
    echo "skipped: ${CC:-cc} does not build 32-bit programs (-m32)"
fi

echo "== the guests of sdk/ on upstream's machines and on the VM of this repository"
riscv_gcc="${RISCV_PREFIX:-riscv64-unknown-elf-}gcc"
riscv_lib=$(rustc --print target-libdir --target riscv32imc-unknown-none-elf 2>/dev/null || true)
if ! command -v "$riscv_gcc" >/dev/null 2>&1; then
    echo "skipped: no $riscv_gcc"
elif [ -z "$riscv_lib" ] || [ ! -d "$riscv_lib" ]; then
    echo "skipped: the Rust target riscv32imc-unknown-none-elf is not installed"
else
    # The SDK is a Cargo project of its own: it gets a build directory of
    # its own too, next to the one this script was given, if any.
    if [ -n "${CARGO_TARGET_DIR:-}" ]; then
        CARGO_TARGET_DIR="$CARGO_TARGET_DIR/sdk"
        export CARGO_TARGET_DIR
    fi
    sdk/tools/compare-upstream.sh "$upstream" "$build/sdk" | tail -n 1
fi

echo "== the guests of sdk/ on upstream's VM, through the packager and the page server"
if [ -z "$riscv_lib" ] || [ ! -d "$riscv_lib" ]; then
    echo "skipped: the Rust target riscv32imc-unknown-none-elf is not installed"
else
    # The build directory of the SDK, whether the comparison above ran
    # or not.
    (
        if [ -n "${CARGO_TARGET_DIR:-}" ]; then
            CARGO_TARGET_DIR="${CARGO_TARGET_DIR%/sdk}/sdk"
            export CARGO_TARGET_DIR
        fi
        VANADIUM_UPSTREAM_DIR="$upstream" cargo test --manifest-path sdk/Cargo.toml \
            -p vanadium-rs-sdk-runner --test upstream
    )
fi

echo "== ok"
