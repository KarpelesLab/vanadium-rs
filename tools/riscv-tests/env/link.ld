/* Copyright the vanadium-rs contributors. */
/* Rust port of ph-vanadium by ZKNox (see NOTICE). */
/* SPDX-License-Identifier: Apache-2.0 */

/*
 * One image for a test: code, then data, from the address where
 * riscv-tests links its own. The entry point is the first byte.
 */
OUTPUT_ARCH("riscv")
ENTRY(_start)

SECTIONS
{
  . = 0x80000000;
  .text : { *(.text.init) *(.text) }
  . = ALIGN(16);
  .data : { *(.data) *(.sdata) *(.bss) *(.sbss) }
  _end = .;
}
