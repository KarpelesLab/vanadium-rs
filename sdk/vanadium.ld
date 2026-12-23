/* Copyright the vanadium-rs contributors. */
/* Rust port of ph-vanadium by ZKNox (see NOTICE). */
/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Memory layout of a guest. Link with -Tvanadium.ld: the SDK puts this
 * file on the search path of the linker.
 *
 * An image has two loadable segments, which are two of the three sections
 * of an application. The machine cuts memory in pages of 256 bytes: both
 * segments start on a page, and both are a whole number of pages, in the
 * file and in memory.
 *
 *   code   read, execute   from 0x10000   .text, then .rodata
 *   data   read, write     from 0x20000   .data, then .bss
 *
 * These are the addresses of upstream's test applications. Code of more
 * than 64 KiB pushes the data to the page that follows it.
 *
 * The constants are in the code segment because an application has no
 * read-only section other than its code. The bytes of the data segment
 * that are in the file are the initialized data; the rest, .bss, is memory
 * that the machine gives zeroed, and that upstream's packaging calls the
 * heap. A program reserves memory with a static: there is no other heap.
 * A program without data has no data segment.
 *
 * The third section, the stack, is not in the image. The machine places
 * it, and sets the stack pointer before the first instruction.
 *
 * Written for rust-lld, the linker of riscv32imc-unknown-none-elf: it
 * writes the padding of a page to the file, and leaves out a segment that
 * has no section.
 */

ENTRY(_start)

PHDRS
{
    code PT_LOAD FLAGS(5); /* PF_R | PF_X */
    data PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x10000;

    .text :
    {
        /* The entry point is the first instruction of the image. */
        KEEP(*(.text._start))
        *(.text .text.*)
        /* A machine may fetch 32 bits whatever the size of the
         * instruction: the last instruction is followed by a word, which
         * is not an instruction. */
        . = ALIGN(4);
        LONG(0)
    } :code

    .rodata :
    {
        *(.srodata .srodata.*)
        *(.rodata .rodata.*)
    } :code

    /* The rest of the last page of the code, in the file. */
    .code_fill :
    {
        . = ALIGN(256);
    } :code

    . = MAX(., 0x20000);

    /* Small data is addressed from the global pointer, 2 KiB each way. */
    __global_pointer$ = . + 0x800;

    .data :
    {
        *(.sdata .sdata.*)
        *(.data .data.*)
    } :data

    /* The rest of the last page of the initialized data, in the file. */
    .data_fill :
    {
        . = ALIGN(256);
    } :data

    .bss (NOLOAD) :
    {
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /* The rest of the last page of the zeroed memory. */
    .bss_fill (NOLOAD) :
    {
        . = ALIGN(256);
    } :data

    /* Nothing unwinds. */
    /DISCARD/ :
    {
        *(.eh_frame .eh_frame.* .eh_frame_hdr)
    }
}
