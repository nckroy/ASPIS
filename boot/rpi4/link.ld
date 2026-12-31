/* SPDX-FileCopyrightText: 2026 Timothy Middelkoop */
/* SPDX-License-Identifier: MPL-2.0 */

/*
 * The loader is linked where the firmware puts a 64-bit kernel, and runs there and nowhere else, so
 * nothing has to relocate it. Trusted Firmware-A is below it. The kernel's place is above, KERNEL_AT
 * in src/lib.rs.
 */
ENTRY(_start)

SECTIONS
{
    . = 0x80000;
    .text : { KEEP(*(.text.start)) *(.text .text.*) }
    .rodata : ALIGN(4096) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) *(.got .got.*) }
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        . = ALIGN(16);
        __bss_end = .;
    }
    .stack (NOLOAD) : ALIGN(16) {
        . += 0x40000;
        __stack_top = .;
    }
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr) }
}

ASSERT(__stack_top <= 0x2000000, "the loader reaches into the kernel's place")
