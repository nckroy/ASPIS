/* SPDX-FileCopyrightText: 2026 Nicole Roy */
/* SPDX-License-Identifier: MPL-2.0 */

/*
 * The kernel interface library (ADR 0059, rule 3; kernel specification,
 * "The kernel interface library"): a position-independent object, linked
 * at virtual address 0, whose every address is an offset from its base.
 *
 *   [0, __kil_code_start)               read-only: the entry table first,
 *                                       at offset 0, then read-only data
 *   [__kil_code_start, __kil_code_end)  code: read-only, executable
 *
 * It has no writable segment, so a mapping of it can be shared by every
 * process and needs nothing written, and no relocations at all, so it
 * runs wherever it is mapped (K60). The ELF headers lie in no segment,
 * so virtual address 0 is the table. `cargo xtask build` checks all of
 * this, and flattens the segments into the bytes the kernel embeds.
 */

ENTRY(__kil_base)

PHDRS
{
    rodata PT_LOAD FLAGS(4);
    text PT_LOAD FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}

SECTIONS
{
    . = 0;
    /* The entry table, its header at offset 0 (K59). */
    .kil_table : { KEEP(*(.kil_table)) } :rodata
    .rodata : { *(.rodata .rodata.*) } :rodata
    /* A PIE has these, read-only here (-z rodynamic), and empty of
     * relocations: xtask refuses any. */
    .dynamic : { *(.dynamic) } :rodata :dynamic
    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .hash : { *(.hash) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .rela.dyn : { *(.rela.dyn) *(.rela.*) *(.relr.dyn) } :rodata

    . = ALIGN(4096);
    .text : {
        __kil_code_start = .;
        *(.text .text.*)
        . = ALIGN(4096);
        __kil_code_end = .;
    } :text

    /* Nothing writable, and no thread-local storage. */
    .data : { *(.data .data.*) *(.data.rel.ro .data.rel.ro.*) }
    .got : { *(.got) *(.got.plt) }
    .bss : { *(.bss .bss.*) *(COMMON) }
    .tdata : { *(.tdata .tdata.*) }
    .tbss : { *(.tbss .tbss.*) }

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
        *(.interp)
    }
}

/* A panic path, a `&str` or `fn` pointer in a static, or a vtable puts a
   pointer in a static: under the PIE relocation model it lands in
   .data.rel.ro, with a dynamic relocation, and these assertions fail the
   link before xtask's symbol check names any panic machinery. */
ASSERT(SIZEOF(.data) == 0, "the library holds no writable data: a pointer in a static (a panic location, a &str, a vtable or a fn pointer) went to .data.rel.ro; look for a panic path or a pointer static")
ASSERT(SIZEOF(.got) == 0, "the library makes no GOT loads: a symbol's address was taken through the GOT; look for a pointer static or an external symbol")
ASSERT(SIZEOF(.bss) == 0, "the library holds no zero-initialized data")
ASSERT(SIZEOF(.tdata) == 0 && SIZEOF(.tbss) == 0, "the library holds no thread-local storage")
ASSERT(SIZEOF(.rela.dyn) == 0, "the library needs no relocations: a pointer in a static (a panic location, a &str, a vtable or a fn pointer) needs one; look for a panic path or a pointer static")
