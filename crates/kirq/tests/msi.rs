// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Naming a device for MSIs through a host bridge's `msi-map`, and
//! GICv2m's SPIs (C13b; kernel specification K35).

use kirq::msi::{self, Block, HostBridge, MAX_MAP, MsiError, Rid};

fn cells(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|c| c.to_be_bytes()).collect()
}

fn rid(bus: u8, device: u8, function: u8) -> Rid {
    Rid {
        segment: 0,
        bus,
        device,
        function,
    }
}

/// QEMU 11.1.3's `pcie@10000000`: `linux,pci-domain` 0, `bus-range` 0 to
/// 255, `msi-map = <0 &its 0 0x10000>`, the identity map, with the ITS's
/// phandle.
fn qemu(phandle: u32) -> HostBridge {
    HostBridge::new(
        Some(&cells(&[0])),
        Some(&cells(&[0, 0xff])),
        Some(&cells(&[0, phandle, 0, 0x10000])),
        None,
        None,
    )
    .unwrap()
}

#[test]
fn qemu_identity_msi_map() {
    let b = [qemu(0x8007)];
    assert_eq!(b[0].mask, 0xffff);
    assert_eq!(msi::translate(&b, rid(0, 0, 0)), Ok((0x8007, 0)));
    assert_eq!(msi::translate(&b, rid(0, 1, 0)), Ok((0x8007, 8)));
    assert_eq!(msi::translate(&b, rid(0xff, 0x1f, 7)), Ok((0x8007, 0xffff)));
    // A segment the bridge doesn't have.
    let other = Rid {
        segment: 1,
        ..rid(0, 0, 0)
    };
    assert_eq!(msi::translate(&b, other), Err(MsiError::NoMatch));
    assert_eq!(msi::largest_device_id(&b, 0x8007), Some(0xffff));
    assert_eq!(msi::largest_device_id(&b, 0x8006), None);
}

#[test]
fn msi_map_offsets_mask_and_multiple_entries() {
    // Buses 0 to 1 to device IDs from 0x100; bus 2 to another controller
    // from 0; the function masked off.
    let b = [HostBridge::new(
        None,
        None,
        Some(&cells(&[0, 1, 0x100, 0x200, 0x200, 2, 0, 0x100])),
        Some(&cells(&[0xfff8])),
        None,
    )
    .unwrap()];
    assert_eq!(b[0].map().len(), 2);
    assert_eq!(msi::translate(&b, rid(0, 2, 5)), Ok((1, 0x110)));
    assert_eq!(msi::translate(&b, rid(1, 0x1f, 7)), Ok((1, 0x100 + 0x1f8)));
    assert_eq!(msi::translate(&b, rid(2, 0, 3)), Ok((2, 0)));
    assert_eq!(msi::largest_device_id(&b, 1), Some(0x2ff));
    assert_eq!(msi::largest_device_id(&b, 2), Some(0xff));
    // One bridge and no domain: segment 0 only.
    let seg1 = Rid {
        segment: 1,
        ..rid(0, 0, 0)
    };
    assert_eq!(msi::translate(&b, seg1), Err(MsiError::NoMatch));
}

#[test]
fn no_match() {
    let b = [HostBridge::new(
        Some(&cells(&[0])),
        Some(&cells(&[0, 1])),
        Some(&cells(&[0, 1, 0, 0x100])),
        None,
        None,
    )
    .unwrap()];
    // Bus 1 is the bridge's, but the map covers only bus 0.
    assert_eq!(msi::translate(&b, rid(1, 0, 0)), Err(MsiError::NoMatch));
    // Bus 2 is no bridge's.
    assert_eq!(msi::translate(&b, rid(2, 0, 0)), Err(MsiError::NoMatch));
    // Neither msi-map nor msi-parent: no MSI controller.
    let bare = [HostBridge::new(None, None, None, None, None).unwrap()];
    assert_eq!(
        msi::translate(&bare, rid(0, 0, 0)),
        Err(MsiError::NoController)
    );
    assert_eq!(msi::largest_device_id(&bare, 1), None);
    // With several bridges, each needs its domain.
    let two = [qemu(5), qemu(6)];
    assert_eq!(msi::translate(&two, rid(0, 0, 0)), Ok((5, 0)));
    let undomained = [
        HostBridge::new(None, None, Some(&cells(&[0, 1, 0, 1])), None, None).unwrap(),
        qemu(6),
    ];
    assert_eq!(msi::translate(&undomained, rid(0, 0, 0)), Ok((6, 0)));
    // One undomained bridge kept of two: the refused one may have been
    // segment 0's, so the kept one takes no segment.
    let kept =
        [HostBridge::new(None, None, Some(&cells(&[0, 1, 0, 0x10000])), None, None).unwrap()];
    assert_eq!(msi::translate_among(&kept, 1, rid(0, 0, 0)), Ok((1, 0)));
    assert_eq!(
        msi::translate_among(&kept, 2, rid(0, 0, 0)),
        Err(MsiError::NoMatch)
    );
}

#[test]
fn length_overflow_refused() {
    assert_eq!(
        HostBridge::new(
            None,
            None,
            Some(&cells(&[0xffff_ff00, 1, 0, 0x100])),
            None,
            None
        ),
        Err(MsiError::Overflow)
    );
    assert_eq!(
        HostBridge::new(
            None,
            None,
            Some(&cells(&[0, 1, 0xffff_ffff, 2])),
            None,
            None
        ),
        Err(MsiError::Overflow)
    );
    // Exactly to 2^32 - 1 is fine.
    assert!(
        HostBridge::new(
            None,
            None,
            Some(&cells(&[0, 1, 0, 0xffff_ffff])),
            None,
            None
        )
        .is_ok()
    );
}

#[test]
fn wrong_cell_count_refused() {
    // An entry of three or five cells: a controller whose #msi-cells isn't
    // 1, which the kernel doesn't read.
    for v in [&[0u32, 1, 0][..], &[0, 1, 0, 0x10, 9]] {
        assert_eq!(
            HostBridge::new(None, None, Some(&cells(v)), None, None),
            Err(MsiError::Malformed)
        );
    }
    // Too many entries.
    let many: Vec<u32> = (0..MAX_MAP as u32 + 1).flat_map(|i| [i, 1, i, 1]).collect();
    assert_eq!(
        HostBridge::new(None, None, Some(&cells(&many)), None, None),
        Err(MsiError::Malformed)
    );
    // Bad bus ranges, domains and masks.
    for br in [&[0u32][..], &[2, 1], &[0, 256], &[0, 1, 2]] {
        assert_eq!(
            HostBridge::new(None, Some(&cells(br)), None, None, None),
            Err(MsiError::Malformed)
        );
    }
    assert_eq!(
        HostBridge::new(Some(&[0, 0, 1]), None, None, None, None),
        Err(MsiError::Malformed)
    );
    assert_eq!(
        HostBridge::new(None, None, None, Some(&cells(&[1, 2])), None),
        Err(MsiError::Malformed)
    );
    assert_eq!(
        HostBridge::new(None, None, None, None, Some(&[])),
        Err(MsiError::Malformed)
    );
    // As Linux's `of_map_id`: an empty msi-map, and an entry whose rid_base
    // has bits outside a given msi-map-mask, which masked IDs could still
    // match.
    assert_eq!(
        HostBridge::new(None, None, Some(&[]), None, Some(&cells(&[1]))),
        Err(MsiError::Malformed)
    );
    for (map, mask) in [
        (&[0x010u32, 1, 0, 1][..], 0xf0f),
        (&[0x1_0000, 1, 0, 1], 0xffff),
    ] {
        assert_eq!(
            HostBridge::new(None, None, Some(&cells(map)), Some(&cells(&[mask])), None),
            Err(MsiError::Malformed),
            "{map:x?}"
        );
    }
    // With no msi-map-mask, Linux checks a base against every bit, so an
    // entry based at 0x10000 or above is accepted. A 16-bit requester ID
    // never reaches it, and the entries below it still translate.
    let b = [HostBridge::new(
        None,
        None,
        Some(&cells(&[0, 1, 0, 0x1_0000, 0x1_0000, 1, 0x1_0000, 0x10])),
        None,
        None,
    )
    .unwrap()];
    assert_eq!(b[0].mask, 0xffff);
    assert_eq!(b[0].map().len(), 2);
    assert_eq!(msi::translate(&b, rid(1, 0, 0)), Ok((1, 0x100)));
    assert_eq!(msi::translate(&b, rid(255, 31, 7)), Ok((1, 0xffff)));
}

#[test]
fn msi_parent_fallback() {
    // No msi-map: the requester ID itself, under msi-parent, with or
    // without a specifier.
    for parent in [&[0x8006u32][..], &[0x8006, 0]] {
        let b = [HostBridge::new(
            None,
            Some(&cells(&[0, 3])),
            None,
            None,
            Some(&cells(parent)),
        )
        .unwrap()];
        assert_eq!(msi::translate(&b, rid(3, 1, 2)), Ok((0x8006, 0x30a)));
        assert_eq!(msi::largest_device_id(&b, 0x8006), Some(0x3ff));
    }
    // An msi-map wins over msi-parent.
    let b = [HostBridge::new(
        None,
        None,
        Some(&cells(&[0, 7, 0x40, 0x10000])),
        None,
        Some(&cells(&[0x8006])),
    )
    .unwrap()];
    assert_eq!(msi::translate(&b, rid(0, 0, 1)), Ok((7, 0x41)));
}

#[test]
fn largest_device_id() {
    let b = [
        qemu(1),
        HostBridge::new(
            Some(&cells(&[1])),
            None,
            Some(&cells(&[0, 1, 0x2_0000, 0x10])),
            None,
            None,
        )
        .unwrap(),
    ];
    assert_eq!(msi::largest_device_id(&b, 1), Some(0x2_000f));
    // An empty entry gives nothing.
    let e = [HostBridge::new(None, None, Some(&cells(&[0, 1, 0, 0])), None, None).unwrap()];
    assert_eq!(msi::largest_device_id(&e, 1), None);
}

#[test]
fn rid_packing() {
    let r = Rid {
        segment: 0x1234,
        bus: 0xab,
        device: 0x1f,
        function: 7,
    };
    assert_eq!(r.word(), 0x1234_abff);
    assert_eq!(r.rid16(), 0xabff);
    assert_eq!(Rid::from_word(0x1234_abff), r);
    assert_eq!(Rid::from_word(0x0000_0108), rid(1, 1, 0));
    for w in [0u32, 1, 0xffff_ffff, 0x0001_0203] {
        assert_eq!(Rid::from_word(w).word(), w);
    }
}

#[test]
fn v2m_typer_and_overrides() {
    // QEMU's v2m: MSI_TYPER gives 64 SPIs from INTID 80.
    let typer = 80 << 16 | 64;
    assert_eq!(msi::v2m_range(typer, None, None, 288), Ok((80, 64)));
    // arm,msi-base-spi and arm,msi-num-spis override it.
    assert_eq!(
        msi::v2m_range(typer, Some(&cells(&[200])), Some(&cells(&[16])), 288),
        Ok((200, 16))
    );
    // Out of range: below the SPIs, past the lines, or none.
    assert_eq!(
        msi::v2m_range(16 << 16 | 4, None, None, 288),
        Err(MsiError::Range)
    );
    assert_eq!(
        msi::v2m_range(280 << 16 | 16, None, None, 288),
        Err(MsiError::Range)
    );
    assert_eq!(
        msi::v2m_range(80 << 16, None, None, 288),
        Err(MsiError::Range)
    );
    // As Linux, only both together, neither 0, override it; the kernel
    // also needs each to be one cell, where Linux would take the first
    // cell of a longer one. Anything else leaves MSI_TYPER's base and
    // count.
    for (base, num) in [
        (Some(cells(&[200])), None),
        (None, Some(cells(&[16]))),
        (Some(cells(&[200])), Some(cells(&[0]))),
        (Some(cells(&[0])), Some(cells(&[16]))),
        (Some(vec![1]), Some(cells(&[16]))),
        (Some(cells(&[200])), Some(cells(&[16, 1]))),
    ] {
        assert_eq!(
            msi::v2m_range(typer, base.as_deref(), num.as_deref(), 288),
            Ok((80, 64)),
            "{base:?} {num:?}"
        );
        assert_eq!(msi::v2m_override(base.as_deref(), num.as_deref()), None);
    }
    assert_eq!(
        msi::v2m_override(Some(&cells(&[200])), Some(&cells(&[16]))),
        Some((200, 16))
    );
    // Overrides out of range leave the frame unused.
    assert_eq!(
        msi::v2m_range(typer, Some(&cells(&[280])), Some(&cells(&[16])), 288),
        Err(MsiError::Range)
    );
    // A frame left unused still reserves the SPIs its doorbell may set
    // pending: MSI_TYPER's, clipped to the SPIs and the lines; none wholly
    // below the SPIs or past the lines, or none at all.
    let unused = |t, b: Option<&[u8]>, n: Option<&[u8]>| msi::v2m_unused_spis(t, b, n, 288);
    assert_eq!(unused(typer, None, None), Some((80, 64)));
    assert_eq!(unused(280 << 16 | 16, None, None), Some((280, 8)));
    assert_eq!(unused(16 << 16 | 32, None, None), Some((32, 16)));
    assert_eq!(unused(16 << 16 | 4, None, None), None);
    assert_eq!(unused(80 << 16, None, None), None);
    assert_eq!(unused(300 << 16 | 4, None, None), None);
    // Or, when the node's overrides are valid, theirs, clipped the same way.
    let (b200, n16) = (cells(&[200]), cells(&[16]));
    assert_eq!(unused(typer, Some(&b200), Some(&n16)), Some((200, 16)));
    let (b280, b20) = (cells(&[280]), cells(&[20]));
    assert_eq!(unused(typer, Some(&b280), Some(&n16)), Some((280, 8)));
    assert_eq!(unused(typer, Some(&b20), Some(&n16)), Some((32, 4)));
    assert_eq!(
        unused(typer, Some(&b200), Some(&cells(&[0]))),
        Some((80, 64))
    );
}

#[test]
fn v2m_plan_used_and_reserved() {
    use msi::V2mPlan;
    let typer = 80 << 16 | 64;
    let plan = |t, b: Option<&[u8]>, n: Option<&[u8]>, c| msi::v2m_plan(t, b, n, 288, c);
    // A controller frame in range is used, and its SPIs reserved.
    let used = |r| V2mPlan {
        used: Some(r),
        reserved: Some(r),
    };
    let unused = |r| V2mPlan {
        used: None,
        reserved: r,
    };
    assert_eq!(plan(typer, None, None, true), used((80, 64)));
    // With valid overrides, theirs.
    let (b200, n16) = (cells(&[200]), cells(&[16]));
    assert_eq!(plan(typer, Some(&b200), Some(&n16), true), used((200, 16)));
    // A controller frame whose override is past the lines is unused, and
    // reserves the override's SPIs below them.
    let b280 = cells(&[280]);
    assert_eq!(
        plan(typer, Some(&b280), Some(&n16), true),
        unused(Some((280, 8)))
    );
    // One whose MSI_TYPER is partly past the lines, the same with its own.
    assert_eq!(
        plan(280 << 16 | 16, None, None, true),
        unused(Some((280, 8)))
    );
    // A frame not marked msi-controller is never used, but reserves its
    // SPIs: the override's when valid, else MSI_TYPER's, never nothing.
    assert_eq!(plan(typer, None, None, false), unused(Some((80, 64))));
    assert_eq!(
        plan(typer, Some(&b200), Some(&n16), false),
        unused(Some((200, 16)))
    );
    assert_eq!(
        plan(typer, Some(&b200), Some(&cells(&[0])), false),
        unused(Some((80, 64)))
    );
    // A frame with no SPIs at all reserves none.
    assert_eq!(plan(16 << 16 | 4, None, None, true), unused(None));
}

#[test]
fn v2m_block_alloc_aligned_power_of_two() {
    use std::cell::RefCell;
    let held = RefCell::new(vec![false; 288]);
    let free = |i: u32| !held.borrow()[i as usize];
    let take = |(b, n): (u32, u32)| {
        for i in b..b + n {
            held.borrow_mut()[i as usize] = true;
        }
    };
    // A frame of SPIs 82 to 145: a request for 3 takes an aligned block of
    // 4, from 84.
    let a = msi::v2m_block(82, 64, 3, Block::PowerOfTwo, free).unwrap();
    assert_eq!(a, (84, 4));
    take(a);
    // Another request of 4 gets the next aligned block.
    let b = msi::v2m_block(82, 64, 4, Block::PowerOfTwo, free).unwrap();
    assert_eq!(b, (88, 4));
    take(b);
    // A request for 1 fits in the frame's unaligned start.
    assert_eq!(
        msi::v2m_block(82, 64, 1, Block::PowerOfTwo, free),
        Some((82, 1))
    );
    // All 4 of the first block are held until each is freed.
    held.borrow_mut()[84] = false;
    assert_eq!(msi::v2m_block(84, 4, 2, Block::PowerOfTwo, free), None);
    for i in 85..88 {
        held.borrow_mut()[i] = false;
    }
    assert_eq!(
        msi::v2m_block(84, 4, 4, Block::PowerOfTwo, free),
        Some((84, 4))
    );
    // 32 needs an aligned 32 inside 82..146: 96.
    assert_eq!(
        msi::v2m_block(82, 64, 32, Block::PowerOfTwo, free),
        Some((96, 32))
    );
    // Too big, or nothing asked.
    assert_eq!(msi::v2m_block(82, 64, 64, Block::PowerOfTwo, free), None);
    assert_eq!(msi::v2m_block(82, 64, 0, Block::PowerOfTwo, free), None);
}

#[test]
fn v2m_block_exact_takes_what_is_asked() {
    use std::cell::RefCell;
    let held = RefCell::new(vec![false; 288]);
    let free = |i: u32| !held.borrow()[i as usize];
    let ask = |want| msi::v2m_block(82, 64, want, Block::Exact, free);
    // Neither rounded nor aligned: 3 from the frame's odd start, then 5
    // right after them.
    assert_eq!(ask(3), Some((82, 3)));
    held.borrow_mut()[82..85].fill(true);
    assert_eq!(ask(5), Some((85, 5)));
    held.borrow_mut()[85..90].fill(true);
    // A freed run is used again only by what fits in it.
    held.borrow_mut()[82..85].fill(false);
    assert_eq!(ask(4), Some((90, 4)));
    assert_eq!(ask(3), Some((82, 3)));
    // Up to the frame's last SPI, 145, and no further.
    assert_eq!(ask(56), Some((90, 56)));
    assert_eq!(ask(57), None);
    held.borrow_mut()[145] = true;
    assert_eq!(ask(56), None);
    assert_eq!(ask(55), Some((90, 55)));
    // Nothing asked, and ranges at the end of the numbers.
    assert_eq!(ask(0), None);
    let all = |want| msi::v2m_block(u32::MAX - 4, 4, want, Block::Exact, |_| true);
    assert_eq!(all(4), Some((u32::MAX - 4, 4)));
    assert_eq!(all(5), None);
    assert_eq!(all(u32::MAX), None);
    // The whole frame of 64, which no aligned block can be.
    assert_eq!(
        msi::v2m_block(82, 64, 64, Block::Exact, |_| true),
        Some((82, 64))
    );
}

#[test]
fn v2m_share_is_a_quarter_and_at_least_one() {
    // QEMU's frame of 64 SPIs, then small ones and the largest.
    for (count, share) in [(64, 16), (7, 1), (4, 1), (1, 1), (988, 247)] {
        assert_eq!(msi::v2m_share(count), share, "{count} SPIs");
    }
}

#[test]
fn nth_core_cycles() {
    assert_eq!(msi::nth_core(0b1011, 0), Some(0));
    assert_eq!(msi::nth_core(0b1011, 1), Some(1));
    assert_eq!(msi::nth_core(0b1011, 2), Some(3));
    assert_eq!(msi::nth_core(0b1011, 3), Some(0));
    assert_eq!(msi::nth_core(0x80, 5), Some(7));
    assert_eq!(msi::nth_core(0, 0), None);
}

#[test]
fn empty_bridge_serves_nothing() {
    // The kernel's fixed-size list of bridges fills its unused places with
    // `HostBridge::EMPTY`, which has neither `msi-map` nor `msi-parent`.
    let e = HostBridge::EMPTY;
    assert!(e.map().is_empty());
    assert_eq!(e.parent, None);
    assert_eq!(
        msi::translate(&[e], rid(0, 0, 0)),
        Err(MsiError::NoController)
    );
    assert_eq!(msi::largest_device_id(&[e], 0x8006), None);
    // Beside QEMU's bridge, it changes nothing: with two bridges, one with
    // no domain serves no segment.
    assert_eq!(
        msi::translate(&[qemu(0x8006), e], rid(0, 1, 0)),
        Ok((0x8006, 0x08))
    );
    assert_eq!(
        msi::translate(&[e, e], rid(0, 0, 0)),
        Err(MsiError::NoMatch)
    );
}

#[test]
fn route_to_the_kernels_controllers() {
    use msi::{Controller, RouteError};
    let its = |p: u32| p == 0x8006;
    let v2m = |p: u32| p == 0x8007;
    // QEMU's bridge reaches the ITS, or a GICv2m frame.
    assert_eq!(
        msi::route(&[qemu(0x8006)], 1, rid(0, 1, 0), its, v2m),
        Ok((Controller::Its, 0x8006, 0x08))
    );
    assert_eq!(
        msi::route(&[qemu(0x8007)], 1, rid(0, 1, 0), its, v2m),
        Ok((Controller::V2m, 0x8007, 0x08))
    );
    // The BCM2711's bridge is its own MSI controller (msi-parent pointing
    // at itself), which the kernel doesn't drive: "unavailable".
    let pi4 = [HostBridge::new(
        None,
        Some(&cells(&[0, 1])),
        None,
        None,
        Some(&cells(&[0x0042])),
    )
    .unwrap()];
    assert_eq!(
        msi::route(&pi4, 1, rid(1, 0, 0), its, v2m),
        Err(RouteError::NotDriven)
    );
    // A bus outside every bus-range, or a requester ID the msi-map doesn't
    // map, reaches no controller: "invalid argument".
    assert_eq!(
        msi::route(&pi4, 1, rid(2, 0, 0), its, v2m),
        Err(RouteError::Unserved)
    );
    let partial =
        [HostBridge::new(None, None, Some(&cells(&[0, 0x8006, 0, 0x100])), None, None).unwrap()];
    assert_eq!(
        msi::route(&partial, 1, rid(1, 0, 0), its, v2m),
        Err(RouteError::Unserved)
    );
    // A bridge with neither msi-map nor msi-parent names no MSI
    // controller, as QEMU's with a GICv3 and no ITS: "unavailable" (K30).
    assert_eq!(
        msi::route(&[HostBridge::EMPTY], 1, rid(0, 0, 0), its, v2m),
        Err(RouteError::NotDriven)
    );
    // No host bridge at all serves nothing.
    assert_eq!(
        msi::route(&[], 0, rid(0, 0, 0), its, v2m),
        Err(RouteError::Unserved)
    );
    // An undomained bridge beside one the kernel refused serves no
    // segment, rather than take segment 0.
    assert_eq!(
        msi::route(&[qemu_undomained(0x8006)], 2, rid(0, 1, 0), its, v2m),
        Err(RouteError::Unserved)
    );
    assert_eq!(
        msi::route(&[qemu_undomained(0x8006)], 1, rid(0, 1, 0), its, v2m),
        Ok((Controller::Its, 0x8006, 0x08))
    );
}

/// [`qemu`]'s bridge without its `linux,pci-domain`.
fn qemu_undomained(phandle: u32) -> HostBridge {
    HostBridge::new(
        None,
        Some(&cells(&[0, 0xff])),
        Some(&cells(&[0, phandle, 0, 0x10000])),
        None,
        None,
    )
    .unwrap()
}
