// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The debug registers' fields the kernel uses (ADR 0061, rule 3; kernel
//! specification K70, "Debugger access to threads and memory").
//!
//! Names follow the Arm Architecture Reference Manual (the Arm ARM, DDI
//! 0487). The positions and encodings were checked against three sources
//! that agree: Linux v6.12's `arch/arm64/tools/sysreg`, which is generated
//! from Arm's machine-readable register data, and its `hw_breakpoint.h`,
//! `debug-monitors.c` and `el2_setup.h`; QEMU 11.1's `target/arm`
//! (`internals.h`'s `DBGWCR` fields, `tcg/debug.c`); and seL4 17.0.0's
//! `machine/debug.h` and `64/machine/debug.c`. `tests/regs.rs` pins every
//! value here.

/// `ID_AA64DFR0_EL1`'s fields.
pub mod dfr0 {
    /// `BRPs`, bits 15:12: breakpoints implemented, less one.
    pub const BRPS_SHIFT: u32 = 12;
    /// `WRPs`, bits 23:20: watchpoints implemented, less one.
    pub const WRPS_SHIFT: u32 = 20;
    /// `DoubleLock`, bits 39:36: 0 when the OS double lock is
    /// implemented, 0b1111 when it isn't.
    pub const DOUBLE_LOCK_SHIFT: u32 = 36;
    /// Each field is 4 bits.
    pub const FIELD: u64 = 0xf;
}

/// `ID_AA64MMFR0_EL1.FGT`, bits 59:56: nonzero with FEAT_FGT, the
/// fine-grained traps.
pub const MMFR0_FGT_SHIFT: u32 = 56;

/// `MDSCR_EL1`'s bits.
pub mod mdscr {
    /// `SS`: software step enabled.
    pub const SS: u64 = 1 << 0;
    /// `TDCC`: EL0's accesses to the debug communications channel trap.
    pub const TDCC: u64 = 1 << 12;
    /// `KDE`: debug exceptions at EL1. The kernel never sets it.
    pub const KDE: u64 = 1 << 13;
    /// `MDE`: breakpoints and watchpoints enabled.
    pub const MDE: u64 = 1 << 15;
}

/// `OSLSR_EL1.OSLK`: the OS lock is locked.
pub const OSLSR_OSLK: u64 = 1 << 1;

/// `MDCR_EL2.HPMN`, bits 4:0: the event counters EL1 and EL0 may use. The
/// stub and the secondary entry keep only this field, so every trap and
/// enable bit (`TDE`, `TDA`, `TDOSA`, `TDRA`, `TPM`, `TPMCR` among them)
/// is clear.
pub const MDCR_EL2_HPMN: u64 = 0x1f;

/// `SPSR_EL1.SS`, bit 21: the software step state the exception saved.
pub const SPSR_SS: u64 = 1 << 21;

/// Exception classes, `ESR_EL1.EC` (bits 31:26), of the debug exceptions
/// taken from EL0.
pub mod ec {
    /// A hardware breakpoint, from a lower exception level.
    pub const BREAKPOINT_LOWER: u64 = 0x30;
    /// A software step, from a lower exception level.
    pub const SOFTWARE_STEP_LOWER: u64 = 0x32;
    /// A watchpoint, from a lower exception level.
    pub const WATCHPOINT_LOWER: u64 = 0x34;
    /// A `BRK` instruction, in AArch64.
    pub const BRK64: u64 = 0x3c;

    /// The class of syndrome `esr`.
    pub const fn of(esr: u64) -> u64 {
        (esr >> 26) & 0x3f
    }
}

/// The control registers' fields, `DBGBCR<n>_EL1` and `DBGWCR<n>_EL1`.
/// Both share the low fields' positions.
pub mod ctrl {
    /// `E`: enabled.
    pub const E: u32 = 1 << 0;
    /// `PMC` (breakpoints) or `PAC` (watchpoints), bits 2:1: which
    /// exception levels match. 0b10 is EL0 only.
    pub const PRIV_SHIFT: u32 = 1;
    pub const PRIV_MASK: u32 = 0b11 << PRIV_SHIFT;
    pub const PRIV_EL0: u32 = 0b10 << PRIV_SHIFT;
    /// `LSC`, bits 4:3 (watchpoints): which accesses match, 0b01 loads,
    /// 0b10 stores, 0b11 both.
    pub const LSC_SHIFT: u32 = 3;
    pub const LSC_MASK: u32 = 0b11 << LSC_SHIFT;
    /// `BAS`, from bit 5: the byte address select, 4 bits for a
    /// breakpoint (bits 8:5) and 8 for a watchpoint (bits 12:5).
    pub const BAS_SHIFT: u32 = 5;
    pub const BAS_MASK_BREAKPOINT: u32 = 0xf << BAS_SHIFT;
    pub const BAS_MASK_WATCHPOINT: u32 = 0xff << BAS_SHIFT;
    /// `HMC`, bit 13: the higher mode control.
    pub const HMC: u32 = 1 << 13;
    /// `SSC`, bits 15:14: the security state control.
    pub const SSC_MASK: u32 = 0b11 << 14;
    /// `LBN`, bits 19:16: the linked breakpoint number.
    pub const LBN_MASK: u32 = 0xf << 16;
    /// `BT`, bits 23:20 (breakpoints): the type. 0 is an unlinked address
    /// match.
    pub const BT_MASK: u32 = 0xf << 20;
    /// `WT`, bit 20 (watchpoints): linked to a breakpoint.
    pub const WT: u32 = 1 << 20;
    /// `MASK`, bits 28:24 (watchpoints): an address range mask.
    pub const MASK_MASK: u32 = 0x1f << 24;
}

/// Virtual addresses of the user half: below 2^48 (ADR 0048, rule 3;
/// `kmem::layout::USER_TOP`).
pub const USER_LIMIT: u64 = 1 << 48;
