# riscv-tests images

The `rv32ui`, `rv32um` and `rv32uc` suites of
[riscv-tests](https://github.com/riscv-software-src/riscv-tests), the
official tests of the RISC-V instruction sets, built for this machine.
`tests/riscv_tests.rs` runs them.

| | |
|---|---|
| Source | riscv-tests, commit `d11abcf43810c3f3abcb3e033d4b7de165cd07e7` (2026-12-18) |
| Files compiled | `isa/rv32ui/*.S`, `isa/rv32um/*.S`, `isa/rv32uc/*.S`, which include `isa/rv64ui/*.S`, `isa/rv64um/*.S`, `isa/rv64uc/rvc.S` and `isa/macros/scalar/test_macros.h` |
| License of the images | BSD 3-Clause, as riscv-tests: see [LICENSE](LICENSE) |
| Environment | [`tools/riscv-tests/env`](../../tools/riscv-tests/env), written for this machine |
| Toolchain | `riscv64-unknown-elf-gcc` 16.2.1 20260926, GNU Binutils 2.47 |

The images are test data of the repository. They are not part of the
published crate.

## What an image is

`<suite>-<test>.bin` is the code and the data of one test, as they are in
memory: it is loaded at address `0x80000000` and started at its first
byte, with every register at zero. A test uses no memory beyond its
image, and needs its whole image to be writable (`rvc` stores into its
own code section).

A test ends with the exit system call of this machine, `ecall` with 2 in
`t0` and the exit code in `a0`: 0 if it passes, otherwise the number of
the test case that failed, which the test keeps in `gp`.

This replaces the environment of riscv-tests (`env/p`), which sets a test
up through machine-mode CSRs and reports through a `tohost` word: this
machine has no CSR. The `env` submodule of riscv-tests is not used.

## Tests that this machine cannot pass

All 52 tests of the three suites are built and listed in
`tests/riscv_tests.rs`. Two of them are expected to be stopped instead of
passing:

| Test | Why |
|---|---|
| `rv32ui-fence` | `fence` stops the guest on this machine |
| `rv32ui-fence_i` | `fence.i` is not an instruction of this machine, and the test modifies its own code |

## Building them again

```sh
git clone https://github.com/riscv-software-src/riscv-tests <checkout>
git -C <checkout> checkout d11abcf43810c3f3abcb3e033d4b7de165cd07e7
tools/riscv-tests/build.sh <checkout> <build directory>
```

For each `<checkout>/isa/<suite>/<test>.S` the script runs, with
`rv32imc` as the architecture for `rv32uc` and `rv32im_zifencei` for the
two other suites:

```sh
riscv64-unknown-elf-gcc -march=<architecture> -mabi=ilp32 \
    -static -mcmodel=medany -fvisibility=hidden -nostdlib -nostartfiles \
    -Wl,--no-warn-rwx-segments \
    -I tools/riscv-tests/env -I <checkout>/isa/macros/scalar \
    -T tools/riscv-tests/env/link.ld \
    <checkout>/isa/<suite>/<test>.S -o <build directory>/<suite>-<test>.elf
riscv64-unknown-elf-objcopy -O binary \
    <build directory>/<suite>-<test>.elf testdata/riscv-tests/<suite>-<test>.bin
```

With the toolchain above, the result is these files, byte for byte.

To read an image:

```sh
riscv64-unknown-elf-objdump -D -b binary -m riscv:rv32 \
    --adjust-vma=0x80000000 testdata/riscv-tests/rv32ui-add.bin
```
