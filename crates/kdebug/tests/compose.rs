// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A slot's registers from a request (`aspis_kdebug::compose`; kernel
//! specification K70), exhaustively over kind, size, access, the low three
//! address bits and the address classes: every composed pair is safe, a
//! watchpoint watches exactly its bytes, and every refusal is the one the
//! specification names.

use aspis_kdebug::compose::{
    Access, BREAKPOINT_CONTROL, Described, Kind, Pair, Refusal, breakpoint, describe, is_safe,
    watchpoint,
};
use aspis_kdebug::regs::{USER_LIMIT, ctrl};

/// Address classes, each with every value of its low three bits: 0, an
/// ordinary user address, the top of the user half, 2^48, and the kernel
/// half.
fn addresses() -> impl Iterator<Item = (u64, bool)> {
    [
        (0, true),
        (0x40_1000, true),
        (USER_LIMIT - 8, true),
        (USER_LIMIT, false),
        (0xffff_8000_0000_0000, false),
        (!7, false),
    ]
    .into_iter()
    .flat_map(|(base, user)| (0..8).map(move |low| (base | low, user)))
}

/// The bytes a watchpoint's pair watches: its value plus each set bit of
/// `BAS`.
fn watched(p: Pair) -> Vec<u64> {
    let bas = (p.control >> ctrl::BAS_SHIFT) & 0xff;
    (0..8)
        .filter(|b| bas & 1 << b != 0)
        .map(|b| p.value + b)
        .collect()
}

#[test]
fn breakpoints_over_every_address() {
    for (a, user) in addresses() {
        let got = breakpoint(a);
        if !user {
            assert_eq!(got, Err(Refusal::InvalidArgument), "{a:#x}");
        } else if a & 3 != 0 {
            assert_eq!(got, Err(Refusal::Misaligned), "{a:#x}");
        } else {
            let p = got.unwrap();
            assert_eq!(p.value, a);
            assert_eq!(p.control, BREAKPOINT_CONTROL);
            assert!(is_safe(Kind::Breakpoint, p.value, p.control));
        }
    }
}

#[test]
fn watchpoints_over_every_size_access_and_address() {
    let mut made = 0;
    for (a, user) in addresses() {
        for size in 0..=9u8 {
            for access in 0..=4u8 {
                let got = watchpoint(a, size, access);
                let valid_size = matches!(size, 1 | 2 | 4 | 8);
                let valid_access = (1..=3).contains(&access);
                if !user || !valid_size || !valid_access {
                    assert_eq!(
                        got,
                        Err(Refusal::InvalidArgument),
                        "{a:#x}, size {size}, access {access}"
                    );
                    continue;
                }
                if (a & 7) + u64::from(size) > 8 {
                    assert_eq!(
                        got,
                        Err(Refusal::Misaligned),
                        "{a:#x}, size {size}, access {access}"
                    );
                    continue;
                }
                let p = got.unwrap();
                made += 1;
                assert_eq!(p.value, a & !7, "the doubleword");
                assert_eq!(
                    watched(p),
                    (a..a + u64::from(size)).collect::<Vec<_>>(),
                    "{a:#x}, size {size}: exactly its bytes"
                );
                assert_eq!(
                    (p.control & ctrl::LSC_MASK) >> ctrl::LSC_SHIFT,
                    u32::from(access)
                );
                assert_eq!(p.control & ctrl::PRIV_MASK, ctrl::PRIV_EL0);
                assert_eq!(
                    p.control
                        & (ctrl::HMC
                            | ctrl::SSC_MASK
                            | ctrl::LBN_MASK
                            | ctrl::WT
                            | ctrl::MASK_MASK),
                    0
                );
                assert!(is_safe(Kind::Watchpoint, p.value, p.control));
            }
        }
    }
    // 1-octet watchpoints at all 8 offsets, 2-octet at 7, 4 at 5, 8 at 1,
    // times three accesses and the three user classes.
    assert_eq!(made, (8 + 7 + 5 + 1) * 3 * 3);
}

#[test]
fn one_and_two_octet_watchpoints_work_at_every_offset() {
    for offset in 0..8 {
        assert!(watchpoint(0x1000 + offset, 1, 3).is_ok());
        assert_eq!(
            watchpoint(0x1000 + offset, 2, 3).is_ok(),
            offset <= 6,
            "offset {offset}"
        );
    }
}

#[test]
fn kinds_and_accesses_by_number() {
    assert_eq!(Kind::from_u8(1), Some(Kind::Breakpoint));
    assert_eq!(Kind::from_u8(2), Some(Kind::Watchpoint));
    for v in [0, 3, 255] {
        assert_eq!(Kind::from_u8(v), None);
    }
    assert_eq!(Access::from_u8(1), Some(Access::Load));
    assert_eq!(Access::from_u8(2), Some(Access::Store));
    assert_eq!(Access::from_u8(3), Some(Access::Both));
    for v in [0, 4, 255] {
        assert_eq!(Access::from_u8(v), None);
    }
}

#[test]
fn is_safe_refuses_every_other_breakpoint() {
    // Every single-bit change of the control is unsafe.
    for bit in 0..32 {
        assert!(
            !is_safe(Kind::Breakpoint, 0x1000, BREAKPOINT_CONTROL ^ 1 << bit),
            "bit {bit}"
        );
    }
    // The value: below 2^48, bits 1:0 clear.
    assert!(is_safe(
        Kind::Breakpoint,
        USER_LIMIT - 4,
        BREAKPOINT_CONTROL
    ));
    for v in [1, 2, 3, USER_LIMIT, 0xffff_8000_0000_0000] {
        assert!(!is_safe(Kind::Breakpoint, v, BREAKPOINT_CONTROL), "{v:#x}");
    }
}

#[test]
fn is_safe_refuses_every_other_watchpoint() {
    let good = watchpoint(0x2003, 2, 2).unwrap();
    // A bit outside LSC and BAS changed is unsafe; so is one that clears
    // E, sets PAC to anything but EL0, or any of HMC, SSC, LBN, WT and
    // MASK.
    for bit in (0..32).filter(|b| !(3..=12).contains(b)) {
        assert!(
            !is_safe(Kind::Watchpoint, good.value, good.control ^ 1 << bit),
            "bit {bit}"
        );
    }
    let with = |lsc: u32, bas: u32| {
        good.control & !(ctrl::LSC_MASK | ctrl::BAS_MASK_WATCHPOINT)
            | lsc << ctrl::LSC_SHIFT
            | bas << ctrl::BAS_SHIFT
    };
    // LSC 0 is reserved.
    assert!(!is_safe(Kind::Watchpoint, good.value, with(0, 0b1100)));
    for lsc in 1..=3 {
        assert!(is_safe(Kind::Watchpoint, good.value, with(lsc, 0b1100)));
    }
    // BAS: one nonzero run of ones, and nothing else.
    for bas in 0..=0xffu32 {
        let run = bas != 0 && {
            let s = bas >> bas.trailing_zeros();
            s & (s + 1) == 0
        };
        assert_eq!(
            is_safe(Kind::Watchpoint, good.value, with(3, bas)),
            run,
            "BAS {bas:#010b}"
        );
    }
    // The value: below 2^48, bits 2:0 clear.
    for v in [1, 4, USER_LIMIT, 0xffff_8000_0000_0000] {
        assert!(!is_safe(Kind::Watchpoint, v, good.control), "{v:#x}");
    }
}

#[test]
fn describe_inverts_every_composed_pair() {
    let mut n = 0;
    for (a, _) in addresses() {
        if let Ok(p) = breakpoint(a) {
            let want = Described {
                address: a,
                size: 0,
                access: 0,
            };
            assert_eq!(describe(Kind::Breakpoint, p), Some(want), "{a:#x}");
            n += 1;
        }
        for size in [1u8, 2, 4, 8] {
            for access in 1..=3u8 {
                if let Ok(p) = watchpoint(a, size, access) {
                    let want = Described {
                        address: a,
                        size,
                        access,
                    };
                    assert_eq!(describe(Kind::Watchpoint, p), Some(want), "{a:#x}");
                    n += 1;
                }
            }
        }
    }
    assert!(n > 100, "{n} pairs");
}

#[test]
fn describe_refuses_an_unsafe_pair() {
    let p = breakpoint(0x40_1000).unwrap();
    assert_eq!(describe(Kind::Watchpoint, p), None);
    assert_eq!(
        describe(
            Kind::Breakpoint,
            Pair {
                value: 0x40_1002,
                control: BREAKPOINT_CONTROL
            }
        ),
        None
    );
    let w = watchpoint(0x40_1000, 2, Access::Store as u8).unwrap();
    assert_eq!(
        describe(
            Kind::Watchpoint,
            Pair {
                value: w.value,
                control: w.control & !ctrl::E
            }
        ),
        None
    );
}
