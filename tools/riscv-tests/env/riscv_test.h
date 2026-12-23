// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

/*
 * riscv_test.h: the environment of riscv-tests for this machine.
 *
 * It takes the place of env/p/riscv_test.h of riscv-tests, which sets a
 * test up through machine-mode CSRs and reports through a `tohost` word.
 * This machine has neither. A test starts at _start, the first byte of
 * the image, with every register at zero, and ends with the exit system
 * call (number 2 in t0, code in a0): code 0 if it passes, the number of
 * the test case that failed otherwise.
 *
 * Only what the user-level integer suites need is defined.
 */
#ifndef VANADIUM_RISCV_TEST_H
#define VANADIUM_RISCV_TEST_H

/* Nothing to set up, for either width. The RV32 tests include the RV64
 * ones after defining RVTEST_RV64U as RVTEST_RV32U. */
#define RVTEST_RV32U
#define RVTEST_RV64U

/* The register that holds the number of the running test case. */
#define TESTNUM gp

#define RVTEST_CODE_BEGIN                                               \
        .section .text.init;                                            \
        .globl _start;                                                  \
_start:

/* Not reached: an instruction that no machine executes. */
#define RVTEST_CODE_END                                                 \
        unimp

#define RVTEST_PASS                                                     \
        li a0, 0;                                                       \
        li t0, 2;                                                       \
        ecall

/* A failure before the first test case would exit with 0, like a pass:
 * it exits with -1. */
#define RVTEST_FAIL                                                     \
        bnez TESTNUM, 1f;                                               \
        li TESTNUM, -1;                                                 \
1:      mv a0, TESTNUM;                                                 \
        li t0, 2;                                                       \
        ecall

#define RVTEST_DATA_BEGIN                                               \
        .align 4

#define RVTEST_DATA_END                                                 \
        .align 4

#endif
