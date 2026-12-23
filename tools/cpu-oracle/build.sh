#!/bin/sh
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
#
# Builds the oracle: oracle.c linked with upstream's cpu.c, unmodified.
#
#   tools/cpu-oracle/build.sh <ph-vanadium checkout> <output directory>
#
# The output is <output directory>/cpu-oracle. Nothing is written in the
# checkout, nor in this repository.
set -eu

upstream=${1:?usage: build.sh <ph-vanadium checkout> <output directory>}
out=${2:?usage: build.sh <ph-vanadium checkout> <output directory>}
here=$(dirname "$0")

mkdir -p "$out"
# shellcheck disable=SC2086 # CFLAGS is a list of options
${CC:-cc} -std=gnu11 -O2 -Wall -Wextra ${CFLAGS:-} \
    -I "$upstream/vm/src" -I "$upstream/glitchshield" -I "$upstream/mini-c-sdk" \
    "$here/oracle.c" "$upstream/vm/src/cpu.c" -o "$out/cpu-oracle"
