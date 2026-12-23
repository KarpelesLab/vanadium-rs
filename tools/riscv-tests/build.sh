#!/bin/sh
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
#
# Builds the rv32ui, rv32um and rv32uc suites of riscv-tests for this
# machine, and writes their images to testdata/riscv-tests.
#
#   tools/riscv-tests/build.sh <riscv-tests checkout> <build directory>
#
# The checkout has to be at the commit below. Every test of the three
# suites is built: tests/riscv_tests.rs says which ones this machine
# cannot pass, and why. The ELF files stay in the build directory, for
# objdump.
set -eu

commit=d11abcf43810c3f3abcb3e033d4b7de165cd07e7

src=${1:?usage: build.sh <riscv-tests checkout> <build directory>}
build=${2:?usage: build.sh <riscv-tests checkout> <build directory>}
here=$(cd "$(dirname "$0")" && pwd)
out=$here/../../testdata/riscv-tests
prefix=${RISCV_PREFIX:-riscv64-unknown-elf-}

head=$(git -C "$src" rev-parse HEAD)
if [ "$head" != "$commit" ]; then
    echo "build.sh: $src is at $head, not at $commit" >&2
    exit 1
fi

mkdir -p "$build"
rm -f "$out"/*.bin

for suite in rv32ui rv32um rv32uc; do
    case $suite in
        # rvc.S turns compression on around the instructions it tests.
        rv32uc) march=rv32imc ;;
        # fence_i.S needs the assembler to know fence.i.
        *) march=rv32im_zifencei ;;
    esac
    for source in "$src/isa/$suite"/*.S; do
        name=$suite-$(basename "$source" .S)
        "${prefix}gcc" -march="$march" -mabi=ilp32 \
            -static -mcmodel=medany -fvisibility=hidden -nostdlib -nostartfiles \
            -Wl,--no-warn-rwx-segments \
            -I "$here/env" -I "$src/isa/macros/scalar" -T "$here/env/link.ld" \
            "$source" -o "$build/$name.elf"
        "${prefix}objcopy" -O binary "$build/$name.elf" "$out/$name.bin"
        chmod 644 "$out/$name.bin"
    done
done

echo "$(find "$out" -name '*.bin' | wc -l) images in $out"
