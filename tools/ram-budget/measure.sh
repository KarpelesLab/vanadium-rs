#!/bin/sh
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
#
# Prints the figures of docs/ram-budget.md for the sources as they are:
#
#   sizes   the size of the VM and of its parts, for the host and for
#           thumbv6m-none-eabi (core::mem::size_of);
#   layout  the fields of the VM and of its parts for thumbv6m-none-eabi,
#           as the compiler lays them out (-Z print-type-sizes);
#   stack   the sections of a bare-metal image with a `static` VM, and
#           the deepest stack of a run, read in the image (stack.py), for
#           several optimization levels, with and without the feature
#           `debug`, for three sizes of the caches, and with the start
#           in a function of its own (`apart`). A summary of one line an
#           image ends this part;
#   traffic what the example guests of sdk/guests ask of their host, for
#           several sizes of the caches.
#
#   tools/ram-budget/measure.sh [sizes|layout|stack|traffic]
#
# Without an argument, the four. Needs cargo with the Rust target
# thumbv6m-none-eabi and llvm-nm; for `stack`, also python3, llvm-size,
# llvm-readobj, llvm-objdump and llvm-cxxfilt; for `traffic`, the Rust
# target riscv32imc-unknown-none-elf.
#
# `-Z print-type-sizes` and `-Z emit-stack-sizes` are not stable flags of
# the compiler: this script sets RUSTC_BOOTSTRAP=1 for the builds of
# `layout` and `stack`, so that the compiler that is asked is the one
# that makes the sizes. Nothing built that way is run.
#
# The build directory is $CARGO_TARGET_DIR, or tools/ram-budget/target.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
target=${CARGO_TARGET_DIR:-$here/target}
part=${1:-all}
device=thumbv6m-none-eabi

case $part in
all | sizes | layout | stack | traffic) ;;
*)
    echo "usage: $0 [sizes|layout|stack|traffic]" >&2
    exit 2
    ;;
esac

# The last commit that changed what is measured: the crate.
sources=$(git log -1 --format=%H -- ../../src ../../Cargo.toml 2>/dev/null || true)
if ! git diff --quiet HEAD -- ../../src ../../Cargo.toml 2>/dev/null; then
    sources="$sources, with changes that are not committed"
fi
echo "sources:  ${sources:-unknown}"
echo "compiler: $(rustc --version)"

if [ "$part" = all ] || [ "$part" = sizes ]; then
    echo
    echo "== sizes for the host ($(rustc --version --verbose | sed -n 's/^host: //p')), bytes"
    cargo run --quiet --release -p probe

    echo
    echo "== sizes for $device, bytes"
    cargo build --quiet --release -p probe --lib --target "$device"
    llvm-nm --print-size --radix=d "$target/$device/release/libprobe.rlib" 2>/dev/null |
        awk '$4 ~ /^SIZE_/ { printf "%-22s %6d\n", $4, $2 }' | sort
fi

if [ "$part" = all ] || [ "$part" = layout ]; then
    echo
    echo "== layout for $device"
    # The compiler prints the layouts when it compiles the crate, and
    # only then.
    cargo clean --quiet --release -p probe --target "$device"
    RUSTC_BOOTSTRAP=1 cargo rustc --quiet --release -p probe --lib --target "$device" \
        -- -Z print-type-sizes | awk '
        /^print-type-size type: / {
            shown = 0
            if ($0 ~ /`vanadium_rs::(vm::Vm<\(\)>|vm::Paged<\(\)>|pager::Pager)`/) shown = 1
            if ($0 ~ /`vanadium_rs::(pager::cache::Slot|pager::keys::Keys)`/) shown = 1
            if ($0 ~ /`vanadium_rs::(pager::sections::Sections|halt::Halt|cpu::Cpu)`/) shown = 1
            if ($0 ~ /vanadium_rs::merkle::MerkleTree>?`/) shown = 1
        }
        shown { sub(/^print-type-size /, ""); print }'
fi

# The handlers of `Syscall::UPSTREAM`, which the dispatcher calls through
# the table.
handlers='ecall::exit::<,ecall::send::<,ecall::recv::<'
handlers="$handlers,demo::host_add::<,demo::reverse::<,debug::debug::<"
handlers="$handlers,keccak256_init::<,keccak256_update::<,keccak256_final::<"

# measure <optimization level> <features>
measure() {
    echo
    echo "== image for $device, opt-level $1, features: ${2:-none}"
    RUSTC_BOOTSTRAP=1 \
        RUSTFLAGS="-Z emit-stack-sizes -C symbol-mangling-version=v0" \
        cargo build --quiet --release -p image --target "$device" \
        --config "profile.release.opt-level=$1" --features "$2"
    image=$target/$device/release/image
    llvm-size -A "$image" |
        awk '$1 ~ /^\.(text|rodata|data|bss)$/ { printf "%-8s %6d\n", $1, $2 }' | tee "$work/sections"
    llvm-nm --print-size --radix=d --demangle "$image" | awk '$4 == "image::VM" {
        printf "%-8s %6d  (the VM, in %s)\n", $4, $2, tolower($3) == "d" ? ".data" : ".bss" }'
    panics=$(llvm-nm --demangle "$image" | grep -c 'core::panicking' || true)
    echo "symbols of core::panicking: $panics"
    # The call to the handler of a detected fault is through a register
    # too, and is not a call through the table.
    python3 "$here/stack.py" "$image" '_start' \
        "--table=$handlers" '--not-table=glitch_trigger' \
        '--outside=<probe::Device as ' '--outside=probe::' | tee "$work/stack"
    awk -v level="$1" -v features="${2:-none}" -v panics="$panics" '
        FILENAME ~ /sections$/ { size[$1] = $2; next }
        /^deepest stack: / { deepest = $3 }
        / as vanadium_rs::platform::Platform>::exchange$/ { exchange = $1 }
        END { printf "%-9s %-8s %6d %6d %6d %8d %9d %6d\n", level, features,
              size[".text"], size[".rodata"], size[".data"] + size[".bss"],
              deepest, exchange, panics }' "$work/sections" "$work/stack" >>"$work/summary"
}

if [ "$part" = all ] || [ "$part" = stack ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    for level in '"s"' '"z"' 2 3; do
        measure "$level" ''
        measure "$level" debug
    done
    measure '"s"' small
    measure '"s"' large
    measure 3 small
    measure 3 large
    for level in '"s"' '"z"' 2 3; do
        measure "$level" apart
    done

    echo
    echo "== summary for $device, bytes"
    echo "opt-level features   text rodata   data  deepest  exchange panics"
    cat "$work/summary"
fi

if [ "$part" = all ] || [ "$part" = traffic ]; then
    echo
    echo "== exchanges of the example guests with their host"
    # The guests are a project of their own, which builds for the guest.
    (cd ../../sdk/guests && cargo build --quiet --release)
    guests=${CARGO_TARGET_DIR:-$here/../../sdk/guests/target}
    cargo run --quiet --release -p traffic -- \
        "$guests/riscv32imc-unknown-none-elf/release"
fi
