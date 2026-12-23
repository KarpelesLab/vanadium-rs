# cpu-oracle

Upstream's interpreter as an oracle for `src/cpu.rs`: `oracle.c`, linked
with upstream's `vm/src/cpu.c`, unmodified, runs instructions and prints
what each one is and what it did. `tests/cpu_oracle.rs` runs the same
instructions through the port and compares.

The format of the output, and the model of the processor state and of
the machine that both sides share, are specified in
[`testdata/cpu/README.md`](../../testdata/cpu/README.md).

```sh
# Build, from a checkout of ph-vanadium at the commit that NOTICE names.
# Nothing is written in the checkout.
tools/cpu-oracle/build.sh <ph-vanadium checkout> <build directory>

# Write the vectors that are checked in again.
<build directory>/cpu-oracle vectors > testdata/cpu/vectors.txt

# Compare on the oracle itself: every 16-bit encoding on 116 states, and
# CPU_ORACLE_COUNT (3 000 000 if not set) pseudo-random 32-bit words of
# each of three kinds.
CPU_ORACLE=<build directory>/cpu-oracle \
    cargo test --release --test cpu_oracle -- --ignored --nocapture
```
