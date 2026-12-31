// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Entering the kernel in the state ADR 0041, rule 1 fixes: EL1, MMU and
//! data cache off, everything the kernel will read cleaned to the point of
//! coherency, exceptions masked, `x0` holding the boot information's
//! physical address and `x1` to `x3` zero.

use core::arch::{asm, global_asm};

/// The exception level the firmware runs the stub at.
pub fn current_el() -> u32 {
    let el: u64;
    // SAFETY: reading CurrentEL has no side effects.
    unsafe { asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack)) };
    ((el >> 2) & 3) as u32
}

/// Cleans and invalidates `[start, start + len)` to the point of coherency,
/// so the kernel, which starts with the caches off, sees what the stub wrote,
/// and no dirty line can later overwrite what the kernel writes uncached.
pub fn clean_invalidate(start: usize, len: usize) {
    let ctr: u64;
    // SAFETY: reading CTR_EL0 has no side effects.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let line = 4usize << ((ctr >> 16) & 0xf);
    let mut addr = start & !(line - 1);
    while addr < start + len {
        // SAFETY: `addr` lies in memory the stub owns; DC CIVAC only
        // affects caches.
        unsafe { asm!("dc civac, {}", in(reg) addr, options(nostack)) };
        addr += line;
    }
    // SAFETY: barriers only.
    unsafe { asm!("dsb sy", "isb", options(nostack)) };
}

/// Clears the registers that a function may use without putting back what was
/// there: the others have what they had before the disk's passphrase was asked
/// for (ADR 0097, rule 7).
pub fn forget_registers() {
    // SAFETY: it writes only registers that it says it writes.
    unsafe {
        asm!(
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "movi v0.2d, #0",
            "movi v1.2d, #0",
            "movi v2.2d, #0",
            "movi v3.2d, #0",
            "movi v4.2d, #0",
            "movi v5.2d, #0",
            "movi v6.2d, #0",
            "movi v7.2d, #0",
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "movi v20.2d, #0",
            "movi v21.2d, #0",
            "movi v22.2d, #0",
            "movi v23.2d, #0",
            "movi v24.2d, #0",
            "movi v25.2d, #0",
            "movi v26.2d, #0",
            "movi v27.2d, #0",
            "movi v28.2d, #0",
            "movi v29.2d, #0",
            "movi v30.2d, #0",
            "movi v31.2d, #0",
            clobber_abi("C"),
            options(nomem, nostack),
        );
    }
}

/// EL2's debug traps as the firmware left them, and what the EL2 path
/// below writes (test builds; C70). The stub has no output after
/// `ExitBootServices`, so it logs these before.
#[cfg(aspis_test_build)]
pub struct El2Debug {
    /// `MDCR_EL2`, and the value the EL2 path writes: its `HPMN` alone.
    pub mdcr: (u64, u64),
    /// With FEAT_FGT, `HDFGRTR_EL2` and `HDFGWTR_EL2`; the EL2 path writes
    /// 0 to both.
    pub fgt: Option<(u64, u64)>,
}

/// Reads [`El2Debug`]. Call only at EL2.
#[cfg(aspis_test_build)]
pub fn el2_debug() -> El2Debug {
    let (mdcr, mmfr0): (u64, u64);
    // SAFETY: reading EL2 and ID registers at EL2 has no side effects.
    unsafe {
        asm!(
            "mrs {m}, mdcr_el2",
            "mrs {i}, id_aa64mmfr0_el1",
            m = out(reg) mdcr,
            i = out(reg) mmfr0,
            options(nomem, nostack)
        )
    };
    let fgt = ((mmfr0 >> 56) & 0xf != 0).then(|| {
        let (r, w): (u64, u64);
        // SAFETY: as above; the registers exist with FEAT_FGT.
        unsafe {
            asm!(
                "mrs {r}, s3_4_c3_c1_4",
                "mrs {w}, s3_4_c3_c1_5",
                r = out(reg) r,
                w = out(reg) w,
                options(nomem, nostack)
            )
        };
        (r, w)
    });
    El2Debug {
        mdcr: (mdcr, mdcr & 0x1f),
        fgt,
    }
}

unsafe extern "C" {
    fn aspis_enter_kernel(entry: u64, boot_info: u64, el: u64) -> !;
}

/// Turns the MMU and caches off and jumps to the kernel. Must be called
/// after `ExitBootServices`, with the stub's own code identity-mapped, as
/// UEFI guarantees.
///
/// # Safety
///
/// `entry` must be the kernel's physical entry point, loaded and relocated,
/// and `boot_info` valid boot information, both cleaned to the PoC.
pub unsafe fn enter_kernel(entry: u64, boot_info: u64) -> ! {
    // SAFETY: the caller's contract.
    unsafe { aspis_enter_kernel(entry, boot_info, current_el() as u64) }
}

// x0 = physical entry, x1 = boot information, x2 = the current EL.
global_asm!(
    ".global aspis_enter_kernel",
    ".balign 64",
    "aspis_enter_kernel:",
    "    msr daifset, #0xf",
    "    mov x19, x0",
    "    mov x20, x1",
    "    cmp x2, #2",
    "    b.eq 2f",
    // EL1: turn off the MMU and both caches, then branch.
    "    mrs x3, sctlr_el1",
    "    bic x3, x3, #1",
    "    bic x3, x3, #4",
    "    bic x3, x3, #0x1000",
    "    msr sctlr_el1, x3",
    "    isb",
    "    ic iallu",
    "    tlbi vmalle1",
    "    dsb nsh",
    "    isb",
    // Enter through an exception return, so PSTATE is known: EL1h, which
    // uses SP_EL1, with DAIF masked (ADR 0041, rule 1).
    "    mov x3, #0x3c5",
    "    msr spsr_el1, x3",
    "    msr elr_el1, x19",
    "    mov x0, x20",
    "    mov x1, xzr",
    "    mov x2, xzr",
    "    mov x3, xzr",
    "    isb",
    "    eret",
    // EL2: turn off EL2's MMU and caches, make EL1 AArch64 with no traps
    // the kernel would trip over, and drop to EL1h with DAIF masked.
    "2:",
    "    mrs x3, sctlr_el2",
    "    bic x3, x3, #1",
    "    bic x3, x3, #4",
    "    bic x3, x3, #0x1000",
    "    msr sctlr_el2, x3",
    "    isb",
    "    ic iallu",
    "    tlbi alle2",
    "    dsb nsh",
    "    isb",
    // HCR_EL2: RW (EL1 is AArch64), nothing else; this also clears E2H.
    "    movz x3, #0x8000, lsl #16",
    "    msr hcr_el2, x3",
    // The layout of the registers below depends on HCR_EL2.E2H.
    "    isb",
    // EL1 may use the physical counter and timer.
    "    mov x3, #3",
    "    msr cnthctl_el2, x3",
    "    msr cntvoff_el2, xzr",
    // With a GICv3 system-register interface (ID_AA64PFR0_EL1.GIC, bits
    // 27:24, not 0), let EL1 use ICC_*_EL1, as Linux's EL2 setup does:
    // ICC_SRE_EL2.SRE (bit 0) for EL2's own interface, and .Enable (bit 3),
    // without which EL1's accesses to ICC_SRE_EL1 trap to EL2. The ISB is
    // required: the ICH_* registers are undefined at EL2 until SRE takes
    // effect. A higher exception level can keep SRE at 0 (it is then RAZ/WI),
    // and an ICH_* access would trap, so read it back and skip the rest if
    // it didn't stick, as Linux does. ICH_HCR_EL2 = 0 turns the virtual
    // interface off. Generic encodings, so no `.arch` directive is needed
    // (kernel specification, "The timer and deadlines", "The stub at EL2";
    // C13a).
    "    mrs x4, id_aa64pfr0_el1",
    "    ubfx x4, x4, #24, #4",
    "    cbz x4, 4f",
    "    mrs x4, s3_4_c12_c9_5",
    "    orr x4, x4, #1",
    "    orr x4, x4, #8",
    "    msr s3_4_c12_c9_5, x4",
    "    isb",
    "    mrs x4, s3_4_c12_c9_5",
    "    tbz x4, #0, 4f",
    "    msr s3_4_c12_c11_0, xzr",
    "4:",
    // CPTR_EL2: only its RES1 bits, so FP, SIMD and SVE don't trap to EL2.
    // Bit 12 (TSM) is RES1 without SME and traps SME with it: clear it
    // when the CPU has SME.
    "    mov x3, #0x32ff",
    "    mrs x4, id_aa64pfr1_el1",
    "    ubfx x4, x4, #24, #4",
    "    cbz x4, 3f",
    "    bic x3, x3, #0x1000",
    "3:",
    "    msr cptr_el2, x3",
    "    msr hstr_el2, xzr",
    "    msr vttbr_el2, xzr",
    // No debug traps to EL2, whatever the firmware left (ADR 0061, rule 3;
    // C70): MDCR_EL2 keeps the firmware's HPMN (bits 4:0), the event
    // counters EL1 may use, and clears every other field, so TDE, TDA,
    // TDOSA, TDRA, TPM, TPMCR and HPME are clear and debug exceptions and
    // debug-register accesses stay at EL1; E2PB and E2TB stay 0b00, which
    // gives the profiling and trace buffers, unused, to EL2. seL4's
    // `initHDCR` starts from the live HPMN the same way, since writing 0
    // there can be constrained unpredictable, then sets traps for its
    // guests. Linux's `__init_el2_debug` instead builds MDCR_EL2 afresh,
    // with HPMN set to PMCR_EL0.N, and with SPE gives the profiling buffer
    // to EL1. Neither difference touches the debug traps. With FEAT_FGT
    // (ID_AA64MMFR0_EL1.FGT, bits 59:56, not 0), HDFGRTR_EL2 and
    // HDFGWTR_EL2 (S3_4_C3_C1_4 and S3_4_C3_C1_5) are 0, as Linux's
    // `__init_el2_fgt` writes their debug fields, so no fine-grained trap
    // sends EL1's accesses to the slots, MDSCR_EL1 or the OS lock to EL2;
    // their negative-polarity fields trap at 0, for features ASPIS doesn't
    // use. Writing them
    // relies on the firmware having set SCR_EL3.FGTEN, as Linux's boot
    // protocol requires. Generic encodings, so no `.arch` directive is
    // needed.
    "    mrs x3, mdcr_el2",
    "    and x3, x3, #0x1f",
    "    msr mdcr_el2, x3",
    "    mrs x4, id_aa64mmfr0_el1",
    "    ubfx x4, x4, #56, #4",
    "    cbz x4, 5f",
    "    msr s3_4_c3_c1_4, xzr",
    "    msr s3_4_c3_c1_5, xzr",
    "5:",
    // SCTLR_EL1: the RES1 bits, MMU and caches off.
    "    movz x3, #0x0800",
    "    movk x3, #0x30d0, lsl #16",
    "    msr sctlr_el1, x3",
    // EL1h, DAIF masked.
    "    mov x3, #0x3c5",
    "    msr spsr_el2, x3",
    "    msr elr_el2, x19",
    "    mov x0, x20",
    "    mov x1, xzr",
    "    mov x2, xzr",
    "    mov x3, xzr",
    "    isb",
    "    eret",
);
