/* From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/link-thumb.x: unchanged */
/* ARMv6-M (thumbv6m-none-eabi) flavour of link.x: the same memory map of
 * the simulated device (must match src/abi.rs), with the Cortex-M vector
 * table at the start of the flash. */
MEMORY
{
    FLASH (rx)  : ORIGIN = 0x20000000, LENGTH = 64K
    RAM   (rw)  : ORIGIN = 0x80000000, LENGTH = 8K
}

ENTRY(_start)

SECTIONS
{
    /* Initial stack pointer, reset handler, exception handlers. */
    .vector_table ORIGIN(FLASH) : {
        KEEP(*(.vector_table))
    } > FLASH

    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
    } > FLASH

    .rodata : ALIGN(4) {
        *(.rodata .rodata.*)
    } > FLASH

    /* The simulator loads segments at their run address, so there is no
     * .data copy loop in the startup code. */
    .data : ALIGN(4) {
        *(.data .data.*)
    } > RAM

    .bss (NOLOAD) : ALIGN(4) {
        *(.bss .bss.* COMMON)
    } > RAM

    _stack_top = ORIGIN(RAM) + LENGTH(RAM);

    /DISCARD/ : {
        *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.*)
        *(.eh_frame .eh_frame_hdr)
    }
}
