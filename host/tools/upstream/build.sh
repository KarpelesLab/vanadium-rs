#!/bin/sh
# Copyright the vanadium-rs contributors.
# SPDX-License-Identifier: Apache-2.0
#
# Builds the programs that run upstream's C code for the host crate:
#
#   vectors       upstream's host and VM, printing the test data of
#                 host/testdata/ (vectors.c);
#   vm            upstream's VM, served over two pipes (vm.c);
#   test_tamper   upstream's own test of two dishonest hosts, as it is:
#                 what the same two hosts must get from `vm`;
#   host          upstream's HSM and host, honest or one of those two,
#                 serving a device over two pipes (host.c).
#
#   host/tools/upstream/build.sh <ph-vanadium checkout> <build directory>
#
# Nothing is written in the checkout: the programs are compiled in the
# build directory, from the sources of the checkout. Needs a C compiler
# ($CC, or cc). generate.sh and the tests host/tests/upstream.rs and
# host/tests/vm_upstream.rs call this.

set -eu

if [ $# -ne 2 ]; then
    echo "usage: $0 <ph-vanadium checkout> <build directory>" >&2
    exit 1
fi

upstream=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2"
build=$(cd "$2" && pwd)

src="$upstream/vm/src"
std="$upstream/vm/platforms/std"
sha3="$upstream/vm/thirdparty/sha3"
gs="$upstream/glitchshield"

commit=$(git -C "$upstream" rev-parse HEAD 2>/dev/null || echo unknown)

# As upstream's own tests: -DNATIVE, so that error.h needs no device SDK.
# gnu99 where upstream says c99: thirdparty/sha3/memzero.c does not compile
# as strict C99 with a recent gcc, and vm.c uses POSIX pipes.
compile() {
    "${CC:-cc}" -std=gnu99 -O2 -DNATIVE \
        -I"$src" -I"$upstream/mini-c-sdk" -I"$sha3" -I"$gs" -I"$std" \
        -I"$upstream/vm/tests/streaming" \
        "$@"
}

# Upstream's VM, GlitchShield, and the parts of the std platform that every
# program uses as they are. Positional parameters, so that a path with a
# space in it stays one argument.
set -- \
    "$src/cpu.c" "$src/ecall_dispatcher.c" "$src/ecall_keccak256.c" \
    "$src/ecall_debug.c" "$src/ecall_demo.c" "$src/merkle.c" "$src/memory.c" \
    "$src/stream.c" "$src/keys.c" "$sha3/sha3.c" "$sha3/memzero.c" \
    "$gs/glitchshield.c" \
    "$std/platform_keystore.c" "$std/platform_malloc.c"

# Warnings are asked for the two files of this directory, not for
# upstream's.

# vm: the transport of vm.c in place of platform_io.c.
compile -Wall -Wextra -c -o "$build/vm.o" "$here/vm.c"
compile -o "$build/vm" "$build/vm.o" "$@" "$std/platform_crypto.c"

# vectors: hsm_sim.c is included by vectors.c, which also has the transport
# and the random generator. platform_crypto.c is compiled apart, with its
# own generator renamed.
compile -Wall -Wextra -DUPSTREAM_COMMIT="\"$commit\"" \
    -c -o "$build/vectors.o" "$here/vectors.c"
compile -Dplatform_random=upstream_platform_random \
    -c -o "$build/platform_crypto.o" "$std/platform_crypto.c"
compile -o "$build/vectors" "$build/vectors.o" "$@" "$build/platform_crypto.o"

# test_tamper: upstream's test and upstream's host, unchanged.
compile -o "$build/test_tamper" "$upstream/vm/tests/streaming/test_tamper.c" "$@" \
    "$std/platform_crypto.c" "$std/platform_io.c" "$std/platform_selftest.c" \
    "$std/hsm_sim.c"

# host: host.c includes upstream's test_tamper.c for its two hosts, and
# is linked with what that test is linked with.
compile -Wall -Wextra -c -o "$build/host.o" "$here/host.c"
compile -o "$build/host" "$build/host.o" "$@" \
    "$std/platform_crypto.c" "$std/platform_io.c" "$std/platform_selftest.c" \
    "$std/hsm_sim.c"
