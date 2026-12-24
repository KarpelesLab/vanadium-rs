#!/bin/sh
# Copyright the vanadium-rs contributors.
# Rust port of ph-vanadium by ZKNox (see NOTICE).
# SPDX-License-Identifier: Apache-2.0
#
# Checks rule 6 of the port, "no panic in the core": no panic path is
# linked in a bare-metal image that uses the device side of the crate.
#
#   tools/no-panic/check.sh
#
# The image is src/main.rs of this directory: it calls the whole device
# side of the crate on inputs that the compiler cannot see through, and
# its panic handler calls a function that is defined nowhere. It is built
# for two targets, at every opt-level, with three settings of the checks
# of the compiler (none; overflow-checks; overflow-checks and
# debug-assertions) and with and without the `debug` feature of the
# crate: 72 configurations. Each is judged twice:
#
#   1. the link. It fails on the name of that function if a panic path
#      is left in what the image uses, and on nothing else;
#   2. the image. The names of the panic machinery of `core` are looked
#      for in it, and the names of the scenarios of src/main.rs, which
#      must all be there: an image from which the linker dropped
#      everything has no panic path either.
#
# Then the positive control: the same image with one deliberate panic
# path (the `control` feature) must fail to link, and, linked all the
# same (the `explain` feature), must be told apart by the second check.
#
# The exit status is 0 if every required configuration has no panic path
# and the control is caught. Which configurations are required, and why
# the others are not, is said by `required` below. For a required
# configuration that has a panic path, the functions that reach the panic
# machinery are listed, with the source line of the call: this needs
# llvm-objdump, from the `llvm-tools` component of the toolchain or from
# the PATH.
#
# A panic path is a property of the machine code, of which `core` is a
# part: the answer is that of the toolchain that built the image, and
# another one can answer otherwise. CI runs this with a pinned toolchain.
#
# Environment:
#
#   CARGO_TARGET_DIR      the build directory (default: target/ here)
#   NO_PANIC_TARGETS      the targets (default: thumbv6m-none-eabi and
#                         riscv32imc-unknown-none-elf)
#   NO_PANIC_OPT_LEVELS   the opt-levels (default: 0 1 2 3 s z)
#   NO_PANIC_CHECKS       the checks of the compiler (default: off
#                         overflow assertions)
#   NO_PANIC_EXPLAIN      whose panic paths are listed: `required`
#                         (default), `all` or `none`
#   RUSTUP_TOOLCHAIN      the toolchain, as for any cargo command
#
# The other settings of the build are cargo's defaults for a release
# profile, and can be changed the same way (CARGO_PROFILE_RELEASE_LTO,
# CARGO_PROFILE_RELEASE_CODEGEN_UNITS, RUSTFLAGS).
#
# Needs cargo with the two targets, and a POSIX shell with grep and awk.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$here"

CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$here/target}
export CARGO_TARGET_DIR
logs=$CARGO_TARGET_DIR/no-panic-logs
mkdir -p "$logs"

targets=${NO_PANIC_TARGETS:-thumbv6m-none-eabi riscv32imc-unknown-none-elf}
levels=${NO_PANIC_OPT_LEVELS:-0 1 2 3 s z}
all_checks=${NO_PANIC_CHECKS:-off overflow assertions}
explain=${NO_PANIC_EXPLAIN:-required}

# The function that the panic handler of the image calls.
marker=a_panic_path_is_linked

# What tells a panic path in the symbols of an image: the panic machinery
# of `core` and the handler. Every panic of `core` ends there. The names
# are looked for as they are mangled, by either scheme of the compiler.
machinery='4core9panicking|rust_begin_unwind'

# The scenarios of src/main.rs. Each is a function that is never inlined:
# its name is in an image that holds it.
scenarios='streaming paging flat tree messages proofs processor calls halting'

# Is a configuration required to have no panic path?
#   $1 opt-level  $2 checks
#
# Without debug-assertions, every one is: the crate is written so that
# there is no panic path for the compiler to remove, at any opt-level.
#
# With debug-assertions, `core` compiles in the checks of its unsafe
# preconditions, each with a panic, wherever one of its functions is
# instantiated in the image: in `ptr::read_volatile`, which glitchshield
# reads every protected value with, in the length of a slice iterator, in
# `split_at`. They go where the compiler inlines the check and sees that
# it holds. It does everywhere at the opt-levels 2 and 3, which are
# required. It does not at the others, for reasons that are not in this
# crate:
#
#   0, z  the check of `read_volatile` and of `write_volatile` stays a
#         function of its own;
#   1, s  so does `Zip::new`, which the `SecBytes` of glitchshield uses.
required() {
    case $2 in
        assertions) [ "$1" = 2 ] || [ "$1" = 3 ] ;;
        *) true ;;
    esac
}

# Builds the image.
#   $1 target  $2 opt-level  $3 checks: `off`, `overflow` or `assertions`
#   $4 features  $5 log  $6 `debug` or `strip`
# An image to judge is stripped of its debug information, so that the
# names that are found in it are those of its symbols. An image to
# explain keeps its line tables, and its names are mangled by the scheme
# that llvm-objdump reads in full, whatever the default of the compiler:
# a flag that is added to RUSTFLAGS for that build only.
#
# The image of the build before is removed first: what is read after a
# build is the image of that build, or nothing.
build() (
    rm -f "$(image "$1")"
    case $3 in
        off) overflow=false assertions=false ;;
        overflow) overflow=true assertions=false ;;
        *) overflow=true assertions=true ;;
    esac
    if [ "$6" = debug ]; then
        strip=none
        debug=line-tables-only
        RUSTFLAGS="${RUSTFLAGS:-} -C symbol-mangling-version=v0"
        export RUSTFLAGS
    else
        strip=debuginfo
        debug=false
    fi
    CARGO_PROFILE_RELEASE_OPT_LEVEL=$2 \
    CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=$overflow \
    CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=$assertions \
    CARGO_PROFILE_RELEASE_STRIP=$strip \
    CARGO_PROFILE_RELEASE_DEBUG=$debug \
        cargo build --release --target "$1" --features "$4" > "$5" 2>&1
)

# The image of a target.
image() {
    echo "$CARGO_TARGET_DIR/$1/release/vanadium-no-panic"
}

# Does the image $1 hold a name of the panic machinery?
has_panic_names() {
    grep -a -q -E "$machinery" "$1"
}

# Does the image $1 hold every scenario? Says which one is missing.
has_scenarios() {
    for scenario in $scenarios; do
        if ! grep -a -q "17vanadium_no_panic${#scenario}$scenario" "$1"; then
            echo "the scenario \`$scenario\` is not in the image" >&2
            return 1
        fi
    done
}

# Judges the build of a configuration: `clean`, `panic` or `error`.
#   $1 target  $2 log  $3 status of the build
judge() {
    if [ "$3" -eq 0 ]; then
        if ! has_scenarios "$(image "$1")"; then
            echo error
        elif has_panic_names "$(image "$1")"; then
            # Linked, with the panic machinery in it: the handler does
            # not do what this script relies on.
            echo "the image links and holds the panic machinery" >&2
            echo error
        else
            echo clean
        fi
    elif grep -q -E "undefined (symbol|reference).*$marker" "$2"; then
        echo panic
    else
        echo error
    fi
}

# llvm-objdump: the one of the toolchain if it has the `llvm-tools`
# component, else the one of the PATH.
objdump=
find_objdump() {
    sysroot=$(rustc --print sysroot)
    host=$(rustc -vV | sed -n 's/^host: //p')
    if [ -x "$sysroot/lib/rustlib/$host/bin/llvm-objdump" ]; then
        objdump=$sysroot/lib/rustlib/$host/bin/llvm-objdump
    elif command -v llvm-objdump > /dev/null 2>&1; then
        objdump=llvm-objdump
    fi
}

# Lists where the panic paths of a configuration start: the functions
# that are not of the panic machinery and that jump into it, each with
# what it reaches and the source line of the jump. The machinery is
# `core::panicking`, the handler, and every function of `core` that
# reaches one of them.
#   $1 target  $2 opt-level  $3 checks  $4 features  $5 name
explain_panic() {
    if ! build "$1" "$2" "$3" "explain,$4" "$logs/$5.explain.log" debug; then
        echo "    (the image with the \`explain\` feature does not build: $logs/$5.explain.log)"
        return
    fi
    if [ -z "$objdump" ]; then
        echo "    (no llvm-objdump to read the image with: add the llvm-tools component)"
        return
    fi
    "$objdump" -d -C -l --no-show-raw-insn "$(image "$1")" 2> /dev/null | awk -v root="$root/" '
        # A function.
        /^[0-9a-f]+ <.*>:$/ {
            current = substr($0, length($1) + 3, length($0) - length($1) - 4)
            known[current] = 1
            next
        }
        # The source line of what follows.
        /^; .*:[0-9]+$/ {
            line = substr($0, 3)
            sub(root, "", line)
            sub(/^.*\/library\//, "", line)
            next
        }
        # An instruction that names a symbol: a jump or a call. The name
        # is what the first `<` opens and the last `>` closes; one that
        # ends with an offset is a place inside a function.
        /^ *[0-9a-f]+:/ {
            sub(/ @ imm = .*$/, "")
            open = index($0, "<")
            if (open == 0 || substr($0, length($0)) != ">") {
                next
            }
            target = substr($0, open + 1, length($0) - open - 1)
            if (target ~ /\+0x[0-9a-f]+$/ || target == current) {
                next
            }
            if (!((current, target) in edge)) {
                edge[current, target] = line
                from[++edges] = current
                to[edges] = target
            }
        }
        END {
            for (f in known) {
                if (f ~ /^core::panicking::|rust_begin_unwind|^a_panic_path_is_linked$/) {
                    machinery[f] = 1
                }
            }
            do {
                grown = 0
                for (e = 1; e <= edges; e++) {
                    f = from[e]
                    if (!(f in machinery) && (to[e] in machinery) \
                        && f ~ /^core::|^<core::|^<[^:]* as core::|^<\[[^:]*\]>::|^<\*(const|mut) [^:]*>::|^<(u|i)(8|16|32|64|128|size)>::/) {
                        machinery[f] = 1
                        grown = 1
                    }
                }
            } while (grown)
            for (e = 1; e <= edges; e++) {
                if (!(from[e] in machinery) && (to[e] in machinery)) {
                    printf "    %s\n        reaches %s\n        at %s\n", \
                        from[e], to[e], edge[from[e], to[e]]
                }
            }
        }
    '
}

find_objdump
failed=0
results=$logs/results
: > "$results"

echo "== the configurations ($(rustc --version))"
for target in $targets; do
    for level in $levels; do
        for checks in $all_checks; do
            for features in "" debug; do
                name=$target-$level-$checks-${features:-plain}
                status=0
                build "$target" "$level" "$checks" "$features" "$logs/$name.log" strip || status=$?
                verdict=$(judge "$target" "$logs/$name.log" "$status")
                if required "$level" "$checks"; then
                    must=required
                else
                    must=optional
                fi
                echo "$target $level $checks ${features:-plain} $verdict $must" >> "$results"
                case $verdict in
                    clean)
                        echo "$name: no panic path"
                        continue
                        ;;
                    error)
                        echo "$name: the build failed, and not on a panic path: $logs/$name.log"
                        failed=1
                        continue
                        ;;
                esac
                if [ "$must" = required ]; then
                    echo "$name: A PANIC PATH"
                    failed=1
                    wanted=$explain
                else
                    echo "$name: a panic path (not required)"
                    wanted=$([ "$explain" = all ] && echo all || echo none)
                fi
                if [ "$wanted" != none ]; then
                    explain_panic "$target" "$level" "$checks" "$features" "$name"
                fi
            done
        done
    done
done

# The positive control, on each target: a build that is not optimized, an
# optimized one and one with the checks, all with a deliberate panic
# path. None may link, and the image that is linked all the same must be
# seen as what it is.
echo "== the positive control"
for target in $targets; do
    for control in "0 off" "3 off" "2 assertions"; do
        level=${control% *}
        checks=${control#* }
        name=$target-$level-$checks-control
        status=0
        build "$target" "$level" "$checks" control "$logs/$name.log" strip || status=$?
        verdict=$(judge "$target" "$logs/$name.log" "$status")
        if [ "$verdict" = panic ]; then
            echo "$name: does not link, as it must"
        else
            echo "$name: THE CONTROL IS NOT CAUGHT ($verdict): $logs/$name.log"
            failed=1
        fi
    done
    name=$target-3-off-control-explain
    if build "$target" 3 off control,explain "$logs/$name.log" strip \
        && has_panic_names "$(image "$target")"; then
        echo "$name: links, and the panic machinery is found in it, as it must"
    else
        echo "$name: THE CONTROL IS NOT CAUGHT IN THE IMAGE: $logs/$name.log"
        failed=1
    fi
done

# The table: one line for each target and opt-level, one column for each
# of the six builds.
echo "== no panic path?"
awk '
    {
        row = $1 " " $2
        if (!(row in seen)) {
            seen[row] = 1
            rows[++count] = row
        }
        if ($5 == "clean") {
            cell = "yes"
        } else if ($5 == "error") {
            cell = "ERROR"
        } else if ($6 == "required") {
            cell = "NO"
        } else {
            cell = "no*"
            starred = 1
        }
        table[row, $3, $4] = cell
    }
    END {
        form = "%-28s %-4s %-7s %-8s %-7s %-8s %-7s %s\n"
        printf form, "", "", "no check", "", "overflow", "", "overflow, assertions", ""
        printf form, "target", "opt", "plain", "debug", "plain", "debug", "plain", "debug"
        for (i = 1; i <= count; i++) {
            split(rows[i], part, " ")
            printf form, part[1], part[2], \
                table[rows[i], "off", "plain"], table[rows[i], "off", "debug"], \
                table[rows[i], "overflow", "plain"], table[rows[i], "overflow", "debug"], \
                table[rows[i], "assertions", "plain"], table[rows[i], "assertions", "debug"]
        }
        print ""
        print "overflow: overflow-checks on. assertions: debug-assertions on."
        print "debug: the `debug` feature of the crate."
        if (starred) {
            print "* a panic path, in a configuration that is not required: see `required`."
        }
    }
' "$results"

if [ "$failed" -ne 0 ]; then
    echo "== FAILED"
    exit 1
fi
echo "== ok"
