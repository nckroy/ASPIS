// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The debug registers' fields (`aspis_kdebug::regs`), pinned against the
//! sources they were checked with: Linux v6.12's `arch/arm64/tools/sysreg`
//! and `hw_breakpoint.h`, QEMU 11.1's `target/arm/internals.h` and seL4
//! 17.0.0's `machine/debug.h`. A change here is a change to what the
//! kernel writes to the hardware.

use aspis_kdebug::compose::BREAKPOINT_CONTROL;
use aspis_kdebug::regs::{
    MDCR_EL2_HPMN, MMFR0_FGT_SHIFT, OSLSR_OSLK, SPSR_SS, USER_LIMIT, ctrl, dfr0, ec, mdscr,
};

#[test]
fn id_register_fields() {
    // sysreg: ID_AA64DFR0_EL1 "Field 15:12 BRPs", "Field 23:20 WRPs",
    // "UnsignedEnum 39:36 DoubleLock"; ID_AA64MMFR0_EL1 "UnsignedEnum
    // 59:56 FGT".
    assert_eq!(dfr0::BRPS_SHIFT, 12);
    assert_eq!(dfr0::WRPS_SHIFT, 20);
    assert_eq!(dfr0::DOUBLE_LOCK_SHIFT, 36);
    assert_eq!(dfr0::FIELD, 0xf);
    assert_eq!(MMFR0_FGT_SHIFT, 56);
}

#[test]
fn mdscr_bits() {
    // sysreg: MDSCR_EL1 "Field 0 SS", "Field 12 TDCC", "Field 13 KDE",
    // "Field 15 MDE"; seL4's MDSCR_SS BIT(0), MDSCR_MDE BIT(15).
    assert_eq!(mdscr::SS, 0x1);
    assert_eq!(mdscr::TDCC, 0x1000);
    assert_eq!(mdscr::KDE, 0x2000);
    assert_eq!(mdscr::MDE, 0x8000);
}

#[test]
fn lock_counter_step_and_user_bits() {
    // Linux's sysreg.h: OSLSR_EL1_OSLK BIT(1). seL4's HDCR_PERFMON_HPMN_MASK
    // MASK(5). Linux's DBG_SPSR_SS (1 << 21).
    assert_eq!(OSLSR_OSLK, 0x2);
    assert_eq!(MDCR_EL2_HPMN, 0x1f);
    assert_eq!(SPSR_SS, 0x20_0000);
    assert_eq!(USER_LIMIT, 1 << 48);
}

#[test]
fn exception_classes() {
    // Linux's esr.h: ESR_ELx_EC_BREAKPT_LOW 0x30, SOFTSTP_LOW 0x32,
    // WATCHPT_LOW 0x34, BRK64 0x3C.
    assert_eq!(ec::BREAKPOINT_LOWER, 0x30);
    assert_eq!(ec::SOFTWARE_STEP_LOWER, 0x32);
    assert_eq!(ec::WATCHPOINT_LOWER, 0x34);
    assert_eq!(ec::BRK64, 0x3c);
    assert_eq!(ec::of(0x3c << 26 | 0xe00), 0x3c);
    assert_eq!(ec::of(1 << 32 | 0x30 << 26), 0x30);
}

#[test]
fn control_fields() {
    // QEMU's FIELD(DBGWCR, E, 0, 1), PAC (1, 2), LSC (3, 2), BAS (5, 8),
    // HMC (13, 1), SSC (14, 2), LBN (16, 4), WT (20, 1), MASK (24, 5); and
    // a breakpoint's BT at bits 23:20 (`extract64(bcr, 20, 4)`).
    assert_eq!(ctrl::E, 1);
    assert_eq!(ctrl::PRIV_MASK, 0b110);
    assert_eq!(ctrl::PRIV_EL0, 0b100);
    assert_eq!(ctrl::LSC_MASK, 0b1_1000);
    assert_eq!(ctrl::BAS_MASK_BREAKPOINT, 0x1e0);
    assert_eq!(ctrl::BAS_MASK_WATCHPOINT, 0x1fe0);
    assert_eq!(ctrl::HMC, 1 << 13);
    assert_eq!(ctrl::SSC_MASK, 0b11 << 14);
    assert_eq!(ctrl::LBN_MASK, 0xf << 16);
    assert_eq!(ctrl::BT_MASK, 0xf << 20);
    assert_eq!(ctrl::WT, 1 << 20);
    assert_eq!(ctrl::MASK_MASK, 0x1f << 24);
    // Linux's encode_ctrl_reg for an EL0 execute breakpoint of length 4:
    // (0xf << 5) | (0 << 3) | (2 << 1) | 1.
    assert_eq!(BREAKPOINT_CONTROL, 0x1e5);
}
