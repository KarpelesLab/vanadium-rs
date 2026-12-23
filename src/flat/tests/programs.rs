// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The guest programs of upstream's `vm/tests/hardening/test_programs.h`:
//! hand-assembled, one instruction a word, for a machine with upstream's
//! sections. The code section is at `0x10000`; the data section is at
//! `0x20000` and has 4096 bytes, so `0x21000` is the first address after
//! it.
//!
//! The number of a system call is in `t0`, its arguments are in `a0` and
//! `a1`, its result is in `a0`.

/// Arithmetic, a store and a load, the host-add call and an exit:
/// `7 + 35 = 42` goes to the data section and back, the host adds 100,
/// and the guest exits with 142.
pub const OK: [u32; 10] = [
    0x0070_0513, // addi a0, x0, 7
    0x0230_0593, // addi a1, x0, 35
    0x00b5_0633, // add  a2, a0, a1
    0x0002_0337, // lui  t1, 0x20       (0x20000)
    0x00c3_2023, // sw   a2, 0(t1)
    0x0003_2503, // lw   a0, 0(t1)
    0x01e0_0293, // addi t0, x0, 30     host_add
    0x0000_0073, // ecall
    0x0020_0293, // addi t0, x0, 2      exit
    0x0000_0073, // ecall
];

/// What [`OK`] exits with.
pub const OK_EXIT: u32 = 142;

/// Writes "ABCD" to the data section, has the host reverse it in place,
/// and exits with its first byte: the host writes to guest memory.
pub const REVERSE: [u32; 16] = [
    0x0002_0337, // lui  t1, 0x20
    0x0410_0513, // addi a0, x0, 0x41   'A'
    0x00a3_0023, // sb   a0, 0(t1)
    0x0420_0513, // addi a0, x0, 0x42   'B'
    0x00a3_00a3, // sb   a0, 1(t1)
    0x0430_0513, // addi a0, x0, 0x43   'C'
    0x00a3_0123, // sb   a0, 2(t1)
    0x0440_0513, // addi a0, x0, 0x44   'D'
    0x00a3_01a3, // sb   a0, 3(t1)
    0x0003_0513, // addi a0, t1, 0
    0x0040_0593, // addi a1, x0, 4
    0x01f0_0293, // addi t0, x0, 31     reverse
    0x0000_0073, // ecall
    0x0003_0503, // lb   a0, 0(t1)
    0x0020_0293, // addi t0, x0, 2      exit
    0x0000_0073, // ecall
];

/// What [`REVERSE`] exits with: 'D'.
pub const REVERSE_EXIT: u32 = 0x44;

/// Receives 4 bytes into the data section and exits with the first one:
/// the guest reads what the host has for it.
pub const RECV: [u32; 8] = [
    0x0002_0337, // lui  t1, 0x20
    0x0003_0513, // addi a0, t1, 0
    0x0040_0593, // addi a1, x0, 4
    0x0150_0293, // addi t0, x0, 21     receive
    0x0000_0073, // ecall
    0x0003_0503, // lb   a0, 0(t1)
    0x0020_0293, // addi t0, x0, 2      exit
    0x0000_0073, // ecall
];

/// What the host has for [`RECV`].
pub const RECV_INPUT: &[u8] = b"WXYZ";

/// What [`RECV`] exits with: 'W'.
pub const RECV_EXIT: u32 = 0x57;

/// Stores `0xdeadbeef` at the first address after the data section. In
/// upstream's arena, this is where the secret of the host is.
pub const OOB_STORE: [u32; 4] = [
    0xdead_c537, // lui  a0, 0xdeadc
    0xeef5_0513, // addi a0, a0, -0x111 (0xdeadbeef)
    0x0002_12b7, // lui  t0, 0x21       (0x21000)
    0x00a2_a023, // sw   a0, 0(t0)
];

/// Loads from the first address after the data section.
pub const OOB_LOAD: [u32; 2] = [
    0x0002_12b7, // lui  t0, 0x21
    0x0002_a503, // lw   a0, 0(t0)
];

/// Stores into the code section.
pub const RO_WRITE: [u32; 2] = [
    0x0001_02b7, // lui  t0, 0x10       (0x10000)
    0x0002_a023, // sw   x0, 0(t0)
];

/// Asks for the system call 55, which no machine serves. A guest that
/// was let through would run on and exit with `0x42`.
pub const BAD_SYSCALL: [u32; 5] = [
    0x0370_0293, // addi t0, x0, 55
    0x0000_0073, // ecall
    0x0420_0513, // addi a0, x0, 0x42
    0x0020_0293, // addi t0, x0, 2      exit
    0x0000_0073, // ecall
];

/// The number that [`BAD_SYSCALL`] asks for.
pub const BAD_SYSCALL_NUMBER: u32 = 55;

/// Sends 64 bytes from the first address after the data section: a
/// system call that reaches for memory the guest must not read. A guest
/// that was let through would have the secret of the host in its output,
/// and exit with 0.
pub const EVIL_SEND: [u32; 7] = [
    0x0002_1537, // lui  a0, 0x21       (0x21000)
    0x0400_0593, // addi a1, x0, 64
    0x0140_0293, // addi t0, x0, 20     send
    0x0000_0073, // ecall
    0x0000_0513, // addi a0, x0, 0
    0x0020_0293, // addi t0, x0, 2      exit
    0x0000_0073, // ecall
];

/// Loops for ever: for the fuel.
pub const LOOP: [u32; 1] = [
    0x0000_006f, // jal  x0, 0
];

/// Not an instruction.
pub const ILLEGAL: [u32; 1] = [0xffff_ffff];

/// A breakpoint.
pub const BREAK: [u32; 1] = [
    0x0010_0073, // ebreak
];
