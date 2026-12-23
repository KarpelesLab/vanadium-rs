/* From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/link.x: unchanged */
/* Memory map of the simulated device. Must match src/abi.rs. */
MEMORY
{
    FLASH (rx)  : ORIGIN = 0x20000000, LENGTH = 64K
    RAM   (rw)  : ORIGIN = 0x80000000, LENGTH = 8K
}

ENTRY(_start)

SECTIONS
{
    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
    } > FLASH

    .rodata : ALIGN(4) {
        *(.rodata .rodata.* .srodata .srodata.*)
    } > FLASH

    /* The simulator loads segments at their run address, so there is no
     * .data copy loop in the startup code. */
    .data : ALIGN(4) {
        *(.data .data.* .sdata .sdata.*)
    } > RAM

    .bss (NOLOAD) : ALIGN(4) {
        *(.bss .bss.* .sbss .sbss.* COMMON)
    } > RAM

    _stack_top = ORIGIN(RAM) + LENGTH(RAM);

    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr)
    }
}
