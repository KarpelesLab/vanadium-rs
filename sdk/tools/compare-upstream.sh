#!/bin/sh
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
#
# Runs the same guests on upstream's machines, on the runner of this
# directory and on the streaming VM of this repository, and compares what
# they give.
#
#   sdk/tools/compare-upstream.sh <ph-vanadium checkout> <work directory>
#
# It builds, into the work directory and nowhere else:
#
#   - upstream's test VM, vm/tests/vm.c, for this host, as its
#     vm/tests/build.sh does;
#   - upstream's streaming VM with its HSM and host simulator, as
#     vm/tests/streaming/Makefile does, around stream-vm/harness.c, which
#     packages an ELF file as it is, or after its segments are rounded out
#     to pages;
#   - the runner (../runner), and the example guests (../guests) for
#     riscv32imc-unknown-none-elf, a second time with the feature
#     panic-message;
#   - the host simulator and the device of this repository, vanadium-host
#     and vanadium-device (../../host): the packager, the page server and
#     the streaming VM, as two processes;
#   - upstream's C VM as a device for that host, as
#     ../../host/tools/upstream/build.sh builds it;
#   - upstream's C SDK (mini-c-sdk/risc-v) and its test guest
#     (mini-c-sdk/test/test.c), as their build.sh do, for RV32IMC;
#   - c-guest/keccak.c, with upstream's C SDK.
#
# Then every case of the first list runs on upstream's test VM and on the
# runner. A case passes if the two standard outputs are the same (what the
# guest printed and sent, and its exit code) and, where a digest is given,
# if it is in them. The lines that upstream's VM prints when it stops a
# guest are not the guest's, and are left out.
#
# The Rust guests that do not need more than upstream's streaming VM gives
# then run on it too, with the same comparison: this is what shows that
# upstream's packaging takes the images as the linker script makes them.
# The echo guest is not among them: it is written for flat memory. That
# machine reverses a buffer inside one page, and receives into the pages
# that it holds when the call is made.
#
# Last, every guest that a host can serve, in Rust and in C, runs on the
# streaming VM of this repository: vanadium-host packages the file and
# serves it to vanadium-device. A case passes if
#
#   - the output is the one of upstream's test VM: what the guest printed
#     and sent, and its exit code;
#   - where a digest is given, it is in that output;
#   - the manifest and its signature are those that upstream's simulator
#     makes of the same file;
#   - the output and the traffic, page requests and page commits, are
#     those of upstream's streaming VM, for the guests that run on it;
#   - upstream's C VM, served the same package by vanadium-host in place
#     of vanadium-device, sends the same bytes and ends the same, for the
#     same guests, and asks for the same pages when the guest prints
#     nothing.
#
# The guests of upstream's C SDK are not laid out in whole pages, and
# upstream has no tool that packages them. vanadium-host rounds their
# segments out to pages; for upstream's simulator, stream-vm/harness.c
# does the same, in C. The message of a million bytes is not in this
# list: a host keeps 64 KiB for a guest to receive, upstream's as this
# one. The status is 0 if every case passes.
#
# Needs: a C compiler for this host (CC, default cc), a RISC-V GCC with
# newlib (RISCV_PREFIX, default riscv64-unknown-elf-), cargo with the
# target riscv32imc-unknown-none-elf, awk. Nothing is written in the
# checkout.
set -eu

usage='usage: compare-upstream.sh <ph-vanadium checkout> <work directory>'
upstream=$(cd "${1:?$usage}" && pwd)
mkdir -p "${2:?$usage}"
work=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
sdk=$(dirname "$here")
repository=$(dirname "$sdk")
cc=${CC:-cc}
prefix=${RISCV_PREFIX:-riscv64-unknown-elf-}
target=riscv32imc-unknown-none-elf

# A run that does not end is a failure, where `timeout` exists.
if command -v timeout >/dev/null 2>&1; then
    limit='timeout 120'
else
    limit=
fi

echo "== upstream's test VM"
# gnu99: memzero.c declares what C23 took as a keyword.
"$cc" -std=gnu99 -O2 -w -DNATIVE -DHAS_DEBUG -o "$work/upstream-vm" \
    -I "$upstream/mini-c-sdk" -I "$upstream/vm/thirdparty/sha3" \
    -I "$upstream/vm/src" -I "$upstream/glitchshield" \
    "$upstream/vm/src/cpu.c" "$upstream/vm/src/ecall_dispatcher.c" \
    "$upstream/vm/src/ecall_keccak256.c" "$upstream/vm/src/ecall_debug.c" \
    "$upstream/vm/src/ecall_demo.c" "$upstream/vm/thirdparty/sha3/sha3.c" \
    "$upstream/vm/thirdparty/sha3/memzero.c" \
    "$upstream/glitchshield/glitchshield.c" "$upstream/vm/tests/vm.c"

echo "== upstream's streaming VM"
vm=$upstream/vm
"$cc" -std=gnu99 -O2 -w -DNATIVE -DHAS_DEBUG -o "$work/stream-vm" \
    -I "$vm/src" -I "$upstream/mini-c-sdk" -I "$vm/thirdparty/sha3" \
    -I "$upstream/glitchshield" -I "$vm/platforms/std" \
    "$here/stream-vm/harness.c" \
    "$vm/src/cpu.c" "$vm/src/ecall_dispatcher.c" "$vm/src/ecall_keccak256.c" \
    "$vm/src/ecall_debug.c" "$vm/src/ecall_demo.c" "$vm/src/merkle.c" \
    "$vm/src/memory.c" "$vm/src/stream.c" "$vm/src/keys.c" \
    "$vm/thirdparty/sha3/sha3.c" "$vm/thirdparty/sha3/memzero.c" \
    "$vm/platforms/std/platform_crypto.c" "$vm/platforms/std/platform_keystore.c" \
    "$vm/platforms/std/platform_io.c" "$vm/platforms/std/platform_selftest.c" \
    "$vm/platforms/std/platform_malloc.c" "$vm/platforms/std/hsm_sim.c" \
    "$upstream/glitchshield/glitchshield.c"

echo "== the runner and the Rust guests"
cargo build --release --manifest-path "$sdk/Cargo.toml" \
    -p vanadium-rs-sdk-runner --target-dir "$work/runner"
cargo build --release --manifest-path "$sdk/guests/Cargo.toml" \
    --target "$target" --target-dir "$work/guests"
cargo build --release --manifest-path "$sdk/guests/Cargo.toml" \
    --target "$target" --target-dir "$work/guests-panic-message" \
    --features panic-message
runner=$work/runner/release/vanadium-rs-sdk-runner
rust=$work/guests/$target/release
rust_message=$work/guests-panic-message/$target/release

echo "== the host simulator and the device of this repository"
cargo build --release --manifest-path "$repository/host/Cargo.toml" \
    --bins --target-dir "$work/host"
host=$work/host/release/vanadium-host
device=$work/host/release/vanadium-device

echo "== upstream's C VM as a device"
sh "$repository/host/tools/upstream/build.sh" "$upstream" "$work/upstream-device"
upstream_device=$work/upstream-device/vm

echo "== upstream's C SDK and the C guests"
c=$work/c
mkdir -p "$c"
march='-march=rv32imc -mabi=ilp32'
for source in ecall-riscv.c std.c start.S; do
    # shellcheck disable=SC2086 # march is a list of options
    "${prefix}gcc" $march -mstrict-align -Os \
        -I "$upstream/mini-c-sdk" -I "$upstream/mini-c-sdk/risc-v" \
        -c "$upstream/mini-c-sdk/risc-v/$source" -o "$c/${source%.*}.o"
done
# shellcheck disable=SC2086
libc=$("${prefix}gcc" $march -print-file-name=libc.a)
# Upstream's test guest, as its build.sh links it.
# shellcheck disable=SC2086
"${prefix}gcc" -static $march -mcmodel=medany -fvisibility=hidden \
    -nostdlib -nostartfiles -g -I "$upstream/mini-c-sdk" \
    -o "$c/test.elf" "$upstream/mini-c-sdk/test/test.c" \
    "$c/start.o" "$c/std.o" "$c/ecall-riscv.o" "$libc"
# The guest of this directory, the same way, and with a word after its
# code: upstream's test VM reads 32 bits at each instruction, and the
# last instruction of this guest is 16 bits long.
# shellcheck disable=SC2086
printf '\t.text\n\t.word 0\n' |
    "${prefix}gcc" $march -x assembler -c - -o "$c/end.o"
# shellcheck disable=SC2086
"${prefix}gcc" -static $march -mcmodel=medany -fvisibility=hidden \
    -nostdlib -nostartfiles -Os -I "$upstream/mini-c-sdk" \
    -o "$c/keccak.elf" "$here/c-guest/keccak.c" \
    "$c/start.o" "$c/std.o" "$c/ecall-riscv.o" "$libc" "$c/end.o"

echo "== messages"
m=$work/messages
mkdir -p "$m"
: >"$m/empty"
printf 'abc' >"$m/abc"
printf '\314' >"$m/cc"
# The message of 1088 bits of the known-answer tests of Keccak: one block.
block=b32d95b0b9aad2a8816de6d06d1f86008505bd8c14124f6e9a163b5a2ade55f8
block=${block}35d0ec3880ef50700d3b25e42cc0af050ccd1be5e555b23087e04d7bf9813622
block=${block}780c7313a1954f8740b6ee2d3f71f768dd417f520482bd3a08d4f222b4ee9dbd
block=${block}015447b33507dd50f3ab4247c5de9a8abd62a8decea01e3b87c8b927f5b08beb
block=${block}37674c6f8e380c04
: >"$m/block"
while [ -n "$block" ]; do
    rest=${block#??}
    # shellcheck disable=SC2059 # the format is the byte, as an octal escape
    printf "\\$(printf '%03o' "0x${block%"$rest"}")" >>"$m/block"
    block=$rest
done
head -c 1000000 /dev/zero | tr '\0' a >"$m/million-a"
# Bytes that are not text: this script, and the runner.
head -c 255 "$0" >"$m/255"
head -c 1300 "$runner" >"$m/1300"
head -c 4096 "$runner" >"$m/4096"
head -c 4097 "$runner" >"$m/4097"
# With its length, all that a host keeps for a guest to receive.
head -c 65532 "$runner" >"$m/65532"

failures=0
cases=0

# case <name> <digest or -> <program> [<data file>...]
run_case() {
    name=$1
    digest=$2
    shift 2
    cases=$((cases + 1))
    up=$work/out/$name.upstream
    us=$work/out/$name.runner
    # Upstream's VM always ends with status 0; a crash of the VM itself
    # shows as an output that differs.
    $limit "$work/upstream-vm" "$@" 2>"$up.err" |
        grep -a -v -x -e 'mem_read failed 1' -e 'mem_write failed 1' >"$up" || :
    $limit "$runner" "$@" >"$us" 2>"$us.err" || :
    verdict=ok
    cmp -s "$up" "$us" || verdict=DIFFERENT
    if [ "$digest" != - ] && ! grep -a -q -x "$digest" "$us"; then
        verdict='WRONG DIGEST'
    fi
    [ "$verdict" = ok ] || failures=$((failures + 1))
    end=$(grep -a '^Exit ' "$us" | tail -n 1)
    printf '%-13s %-28s %7s bytes  %s\n' "$verdict" "$name" \
        "$(wc -c <"$us" | tr -d ' ')" "${end:-stopped: $(sed 's/^[^:]*: //' "$us.err")}"
}

# stream_case <name> <digest or -> <program> [<data file>...]
stream_case() {
    name=$1
    digest=$2
    shift 2
    cases=$((cases + 1))
    up=$work/out/$name.stream
    us=$work/out/$name.stream-runner
    $limit "$work/stream-vm" "$@" >"$up" 2>"$up.err" || :
    $limit "$runner" "$@" >"$us" 2>"$us.err" || :
    verdict=ok
    cmp -s "$up" "$us" || verdict=DIFFERENT
    if [ "$digest" != - ] && ! grep -a -q -x "$digest" "$up"; then
        verdict='WRONG DIGEST'
    fi
    [ "$verdict" = ok ] || failures=$((failures + 1))
    end=$(grep -a '^Exit ' "$up" | tail -n 1)
    printf '%-13s %-28s %-9s %s\n' "$verdict" "$name" "${end:-stopped}" \
        "$(sed -n 's/^stream-vm: verdict [-0-9]*, //p' "$up.err")"
}

# What upstream's test VM printed, as a host has it. That VM prints a
# `Send` at each call of the guest. A host keeps what a guest sent in one
# buffer, which is printed once the run has ended, after the text of the
# debug calls.
as_a_host() {
    LC_ALL=C awk '
        bytes { sent = sent $0; bytes = 0; next }
        /^Send [0-9]+ $/ { size += $2; bytes = 1; next }
        /^Exit -?[0-9]+$/ { end = $0; next }
        { print }
        END {
            if (size > 0) { print "Send " size " "; print sent }
            if (end != "") print end
        }'
}

# vm_case <name> <digest or -> <file|pages|flat> <program> [<data file>...]
#
# The third argument says what upstream's streaming VM is for the guest:
#   file    its simulator packages the file as it is, and its run is
#           compared;
#   pages   the same, once the segments are rounded out to pages;
#   flat    its simulator packages the file as it is, and only the
#           package is compared: the guest is written for flat memory.
vm_case() {
    name=$1
    digest=$2
    streaming=$3
    program=$4
    shift 4
    cases=$((cases + 1))
    out=$work/out/$name
    verdict=ok
    fail() { [ "$verdict" != ok ] || verdict=$1; }

    $limit "$work/upstream-vm" "$program" "$@" 2>"$out.flat.err" |
        grep -a -v -x -e 'mem_read failed 1' -e 'mem_write failed 1' |
        as_a_host >"$out.flat" || :
    pages=
    [ "$streaming" != pages ] || pages=--pages
    # shellcheck disable=SC2086 # pages is an option, or nothing
    $limit "$work/stream-vm" $pages "$program" "$@" >"$out.stream" 2>"$out.stream.err" || :

    # The same data files, as options of vanadium-host.
    files=$#
    for file in "$@"; do
        set -- "$@" --message "$file"
    done
    shift "$files"
    "$host" info "$program" --name guest --app-version 1.0 \
        >"$out.package" 2>"$out.package.err" || :
    # The device is started with one more argument, the signature. Its
    # standard error has the text of the debug calls.
    : >"$out.device.err"
    $limit "$host" run "$program" --name guest --app-version 1.0 --timeout 100 "$@" -- \
        sh -c 'exec "$1" "$3" 2>"$2"' sh "$device" "$out.device.err" \
        >"$out.sent" 2>"$out.host.err" || :
    # The lines of the device itself are not the guest's.
    grep -a -v '^vanadium-device: ' "$out.device.err" >"$out.debug" || :
    cat "$out.debug" "$out.sent" >"$out.vm"

    cmp -s "$out.flat" "$out.vm" || fail DIFFERENT
    if [ "$digest" != - ] && ! grep -a -q -x "$digest" "$out.vm"; then
        fail 'WRONG DIGEST'
    fi
    for field in manifest signature; do
        theirs=$(sed -n "s/^stream-vm: $field //p" "$out.stream.err")
        ours=$(sed -n "s/^$field: *//p" "$out.package")
        [ -n "$theirs" ] && [ "$theirs" = "$ours" ] || fail 'OTHER PACKAGE'
    done
    traffic=$(sed -n 's/^vanadium-host: verdict //p' "$out.host.err")
    if [ "$streaming" != flat ]; then
        cmp -s "$out.stream" "$out.vm" || fail DIFFERENT
        theirs=$(sed -n 's/^stream-vm: verdict //p' "$out.stream.err")
        [ -n "$theirs" ] && [ "$theirs" = "$traffic" ] || fail 'OTHER TRAFFIC'

        # The same package and the same host, for upstream's C VM. That
        # device is built without HAS_DEBUG: it does not read the text of
        # a debug call, and asks for fewer pages of a guest that prints.
        $limit "$host" run "$program" --name guest --app-version 1.0 --timeout 100 "$@" -- \
            "$upstream_device" >"$out.c-device" 2>"$out.c-device.err" || :
        cmp -s "$out.sent" "$out.c-device" || fail DIFFERENT
        theirs=$(sed -n 's/^vanadium-host: verdict //p' "$out.c-device.err")
        [ -s "$out.debug" ] || [ "$theirs" = "$traffic" ] || fail 'OTHER TRAFFIC'
        # With or without the text, the run ends the same.
        [ "${theirs%%,*}" = "${traffic%%,*}" ] || fail DIFFERENT
    fi

    [ "$verdict" = ok ] || failures=$((failures + 1))
    end=$(grep -a '^Exit ' "$out.vm" | tail -n 1)
    printf '%-13s %-28s %-9s %s\n' "$verdict" "$name" "${end:-stopped}" \
        "${traffic#*, }"
}

echo "== the same guests on upstream's test VM and on the runner"
mkdir -p "$work/out"
empty=c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
cc_=eead6dbfc7340a56caedc044696a168870549a6a7f6f56961e84a54bd9970b8a
abc=4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45
block=e717a7769448abbe5fef8187954a88ac56ded1d22e63940ab80d029585a21921
million=fadae6b49f129bbb812be8407b7b2894f34aecf6dbd1f9b0f0c7e9853098fc96

run_case hello - "$rust/hello"
run_case echo-empty - "$rust/echo" "$m/empty"
run_case echo-abc - "$rust/echo" "$m/abc"
run_case echo-255 - "$rust/echo" "$m/255"
run_case echo-1300 - "$rust/echo" "$m/1300"
run_case echo-4096 - "$rust/echo" "$m/4096"
run_case echo-4097-refused - "$rust/echo" "$m/4097"
run_case keccak-empty "$empty" "$rust/keccak" "$m/empty"
run_case keccak-cc "$cc_" "$rust/keccak" "$m/cc"
run_case keccak-abc "$abc" "$rust/keccak" "$m/abc"
run_case keccak-block "$block" "$rust/keccak" "$m/block"
run_case keccak-255 - "$rust/keccak" "$m/255"
run_case keccak-1300 - "$rust/keccak" "$m/1300"
run_case keccak-million-a "$million" "$rust/keccak" "$m/million-a"
run_case alloc - "$rust/alloc"
run_case debug - "$rust/debug"
run_case fault_panic - "$rust/fault_panic"
run_case fault_panic-message - "$rust_message/fault_panic"
run_case fault_illegal - "$rust/fault_illegal"
run_case fault_store - "$rust/fault_store"
run_case fault_load - "$rust/fault_load"
run_case c-test - "$c/test.elf"
run_case c-keccak-empty "$empty" "$c/keccak.elf" "$m/empty"
run_case c-keccak-abc "$abc" "$c/keccak.elf" "$m/abc"
run_case c-keccak-block "$block" "$c/keccak.elf" "$m/block"
run_case c-keccak-255 - "$c/keccak.elf" "$m/255"
run_case c-keccak-1300 - "$c/keccak.elf" "$m/1300"
run_case c-keccak-million-a "$million" "$c/keccak.elf" "$m/million-a"

# The guests of the two SDKs send the same digest of the same message.
for message in 255 1300; do
    cases=$((cases + 1))
    verdict=ok
    cmp -s "$work/out/keccak-$message.runner" "$work/out/c-keccak-$message.runner" ||
        verdict=DIFFERENT
    [ "$verdict" = ok ] || failures=$((failures + 1))
    printf '%-13s %s\n' "$verdict" "keccak-$message and c-keccak-$message"
done

echo "== the same guests on upstream's streaming VM and on the runner"
stream_case stream-hello - "$rust/hello"
stream_case stream-keccak-empty "$empty" "$rust/keccak" "$m/empty"
stream_case stream-keccak-cc "$cc_" "$rust/keccak" "$m/cc"
stream_case stream-keccak-abc "$abc" "$rust/keccak" "$m/abc"
stream_case stream-keccak-block "$block" "$rust/keccak" "$m/block"
stream_case stream-keccak-255 - "$rust/keccak" "$m/255"
stream_case stream-keccak-1300 - "$rust/keccak" "$m/1300"
stream_case stream-alloc - "$rust/alloc"
stream_case stream-debug - "$rust/debug"
stream_case stream-fault_panic - "$rust/fault_panic"
stream_case stream-fault_panic-message - "$rust_message/fault_panic"
stream_case stream-fault_illegal - "$rust/fault_illegal"
stream_case stream-fault_store - "$rust/fault_store"
stream_case stream-fault_load - "$rust/fault_load"

echo "== the same guests on the streaming VM of this repository"
vm_case vm-hello - file "$rust/hello"
vm_case vm-keccak-empty "$empty" file "$rust/keccak" "$m/empty"
vm_case vm-keccak-cc "$cc_" file "$rust/keccak" "$m/cc"
vm_case vm-keccak-abc "$abc" file "$rust/keccak" "$m/abc"
vm_case vm-keccak-block "$block" file "$rust/keccak" "$m/block"
vm_case vm-keccak-255 - file "$rust/keccak" "$m/255"
vm_case vm-keccak-1300 - file "$rust/keccak" "$m/1300"
vm_case vm-keccak-65532 - file "$rust/keccak" "$m/65532"
vm_case vm-alloc - file "$rust/alloc"
vm_case vm-debug - file "$rust/debug"
vm_case vm-fault_panic - file "$rust/fault_panic"
vm_case vm-fault_panic-message - file "$rust_message/fault_panic"
vm_case vm-fault_illegal - file "$rust/fault_illegal"
vm_case vm-fault_store - file "$rust/fault_store"
vm_case vm-fault_load - file "$rust/fault_load"
vm_case vm-echo-empty - flat "$rust/echo" "$m/empty"
vm_case vm-echo-abc - flat "$rust/echo" "$m/abc"
vm_case vm-echo-255 - flat "$rust/echo" "$m/255"
vm_case vm-echo-1300 - flat "$rust/echo" "$m/1300"
vm_case vm-echo-4096 - flat "$rust/echo" "$m/4096"
vm_case vm-echo-4097-refused - flat "$rust/echo" "$m/4097"
vm_case vm-c-test - pages "$c/test.elf"
vm_case vm-c-keccak-empty "$empty" pages "$c/keccak.elf" "$m/empty"
vm_case vm-c-keccak-abc "$abc" pages "$c/keccak.elf" "$m/abc"
vm_case vm-c-keccak-block "$block" pages "$c/keccak.elf" "$m/block"
vm_case vm-c-keccak-255 - pages "$c/keccak.elf" "$m/255"
vm_case vm-c-keccak-1300 - pages "$c/keccak.elf" "$m/1300"
vm_case vm-c-keccak-65532 - pages "$c/keccak.elf" "$m/65532"

# The guests of the two SDKs send the same digest of the same message
# there too.
for message in 255 1300 65532; do
    cases=$((cases + 1))
    verdict=ok
    grep -a -q '^Send 32 $' "$work/out/vm-keccak-$message.vm" &&
        cmp -s "$work/out/vm-keccak-$message.vm" "$work/out/vm-c-keccak-$message.vm" ||
        verdict=DIFFERENT
    [ "$verdict" = ok ] || failures=$((failures + 1))
    printf '%-13s %s\n' "$verdict" "vm-keccak-$message and vm-c-keccak-$message"
done

echo "$cases cases, $failures failed; outputs in $work/out"
[ "$failures" -eq 0 ]
