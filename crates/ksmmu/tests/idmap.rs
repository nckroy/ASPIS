// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `iommu-map`, `dma-ranges` and routing, with QEMU's own values and
//! hostile ones: what the kernel can't read must never look untranslated.

use aspis_ksmmu::idmap::{
    DmaRanges, IdMap, MAX_MAP, MAX_RANGES, Malformed, Properties, RootComplex, Route, route,
};
use kirq::msi::Rid;

/// A property's raw bytes.
fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// QEMU 11.1.3's `iommu-map` on `virt,iommu=smmuv3`: requester IDs 0 to
/// 0xffff are the same stream IDs of the SMMU, phandle 0x8007.
const QEMU: [u32; 4] = [0x00, 0x8007, 0x00, 0x1_0000];

fn rid(word: u32) -> Rid {
    Rid::from_word(word)
}

/// QEMU's bridge, with these changes.
fn bridge(change: impl FnOnce(&mut Owned)) -> RootComplex {
    let mut p = Owned {
        domain: Some(be(&[0])),
        bus_range: Some(be(&[0, 0xff])),
        iommu_map: Some(be(&QEMU)),
        iommu_map_mask: None,
        dma_ranges: None,
    };
    change(&mut p);
    RootComplex::new(
        &Properties {
            domain: p.domain.as_deref(),
            bus_range: p.bus_range.as_deref(),
            iommu_map: p.iommu_map.as_deref(),
            iommu_map_mask: p.iommu_map_mask.as_deref(),
            dma_ranges: p.dma_ranges.as_deref(),
        },
        2,
    )
}

struct Owned {
    domain: Option<Vec<u8>>,
    bus_range: Option<Vec<u8>>,
    iommu_map: Option<Vec<u8>>,
    iommu_map_mask: Option<Vec<u8>>,
    dma_ranges: Option<Vec<u8>>,
}

const EVERY_RID: std::ops::RangeInclusive<u32> = 0..=0xffff;

#[test]
fn qemus_map_is_the_identity() {
    let b = bridge(|_| ());
    assert!(!b.is_broken());
    assert!(b.names(0x8007) && !b.names(0x8006));
    assert_eq!(b.largest_stream(0x8007), Some(0xffff));
    assert_eq!(b.largest_stream(0x8006), None);
    for r in EVERY_RID {
        assert_eq!(
            route(&[b], 1, rid(r)),
            Route::Stream {
                phandle: 0x8007,
                sid: r
            }
        );
    }
    // Another segment has no bridge.
    assert_eq!(route(&[b], 1, rid(0x1_0008)), Route::Unserved);
}

#[test]
fn a_bridge_with_no_map_is_untranslated() {
    let b = bridge(|p| p.iommu_map = None);
    assert!(!b.is_broken());
    assert_eq!(b.largest_stream(0x8007), None);
    assert_eq!(
        route(&[b], 1, rid(8)),
        Route::Untranslated(DmaRanges::IDENTITY)
    );
}

#[test]
fn entries_translate_and_the_first_match_wins() {
    let map = be(&[
        0x0100,
        7,
        0x1000,
        0x100, // bus 1
        0x0180,
        8,
        0x9000,
        0x100, // from the middle of bus 1
        0x0300,
        9,
        0x5000,
        0, // nothing
        0x0300,
        9,
        0xffff_ff00,
        0x100, // to the last stream ID
    ]);
    let m = IdMap::parse(&map, None).unwrap();
    assert_eq!(m.stream(0x00ff), None);
    assert_eq!(m.stream(0x0100), Some((7, 0x1000)));
    assert_eq!(m.stream(0x01ff), Some((7, 0x10ff)));
    assert_eq!(m.stream(0x0200), Some((8, 0x9080)));
    assert_eq!(m.stream(0x027f), Some((8, 0x90ff)));
    assert_eq!(m.stream(0x0280), None);
    assert_eq!(m.stream(0x0300), Some((9, 0xffff_ff00)));
    assert_eq!(m.stream(0x03ff), Some((9, 0xffff_ffff)));
    assert_eq!(m.stream(0x0400), None);
    let b = bridge(|p| p.iommu_map = Some(map));
    // A requester the map doesn't hold is refused, not let through.
    assert_eq!(route(&[b], 1, rid(0)), Route::Unserved);
    assert_eq!(b.largest_stream(7), Some(0x10ff));
    assert_eq!(b.largest_stream(9), Some(0xffff_ffff));
}

#[test]
fn a_mask_joins_requesters() {
    // Function bits ignored: a device's functions share one stream.
    let b = bridge(|p| p.iommu_map_mask = Some(be(&[0xfff8])));
    for r in EVERY_RID {
        assert_eq!(
            route(&[b], 1, rid(r)),
            Route::Stream {
                phandle: 0x8007,
                sid: r & !7
            }
        );
    }
    assert_eq!(b.largest_stream(0x8007), Some(0xfff8));
    // A mask of 0: every requester is ID 0.
    let b = bridge(|p| p.iommu_map_mask = Some(be(&[0])));
    assert_eq!(
        route(&[b], 1, rid(0xffff)),
        Route::Stream {
            phandle: 0x8007,
            sid: 0
        }
    );
}

#[test]
fn malformed_maps() {
    let refused = |map: Vec<u8>, mask: Option<Vec<u8>>| {
        assert_eq!(IdMap::parse(&map, mask.as_deref()), Err(Malformed));
        // The bridge still serves its requesters, and gives them nothing.
        let b = bridge(|p| {
            p.iommu_map = Some(map);
            p.iommu_map_mask = mask;
        });
        assert!(b.is_broken() && !b.names(0x8007));
        assert_eq!(b.largest_stream(0x8007), None);
        for r in [0, 8, 0xffff] {
            assert_eq!(route(&[b], 1, rid(r)), Route::Broken);
        }
    };
    // Every length that isn't whole entries, the empty property included.
    let two = be(&[0, 0x8007, 0, 0x100, 0x100, 0x8007, 0x100, 0x100]);
    for n in 0..two.len() {
        if n != 16 {
            refused(two[..n].to_vec(), None);
        }
    }
    // Requester IDs past 2^32, and stream IDs.
    refused(be(&[0xffff_ff00, 0x8007, 0, 0x101]), None);
    refused(be(&[0, 0x8007, 0xffff_ff00, 0x101]), None);
    // A good entry doesn't save a bad one, before it or after.
    refused(be(&[0, 0x8007, 0, 0x1_0000, 1, 0x8007, u32::MAX, 2]), None);
    refused(be(&[1, 0x8007, u32::MAX, 2, 0, 0x8007, 0, 0x1_0000]), None);
    // A first requester ID with bits outside the mask.
    refused(be(&[0x0101, 0x8007, 0, 1]), Some(be(&[0xff00])));
    // Masks that aren't one cell.
    refused(be(&QEMU), Some(vec![]));
    refused(be(&QEMU), Some(vec![0xff, 0xff]));
    refused(be(&QEMU), Some(be(&[0, 0xffff])));
    // Too many entries.
    let many = be(&[0, 0x8007, 0, 1].repeat(MAX_MAP + 1));
    assert!(IdMap::parse(&many[..16 * MAX_MAP], None).is_ok());
    refused(many, None);
}

#[test]
fn ranges_may_end_at_the_last_number() {
    let m = IdMap::parse(&be(&[0, 1, 1, u32::MAX]), None).unwrap();
    assert_eq!(m.stream(0xffff), Some((1, 0x1_0000)));
    assert!(IdMap::parse(&be(&[u32::MAX, 1, u32::MAX, 1]), None).is_ok());
}

#[test]
fn the_largest_stream_is_one_a_requester_can_reach() {
    // An entry longer than requester IDs go.
    let b = bridge(|p| p.iommu_map = Some(be(&[0, 5, 0x100, 0x100_0000])));
    assert_eq!(b.largest_stream(5), Some(0x1_00ff));
    // Bounded by the last bus.
    let b = bridge(|p| p.bus_range = Some(be(&[0, 1])));
    assert_eq!(b.largest_stream(0x8007), Some(0x1ff));
    // An entry past every requester ID.
    let b = bridge(|p| p.iommu_map = Some(be(&[0x1_0000, 5, 0, 1])));
    assert_eq!(b.largest_stream(5), None);
    // It bounds every stream a requester gets, whatever the mask.
    for mask in [0xffff, 0x00ff, 0xf0f0, 0x1234, 0] {
        for last_bus in [0, 1, 0x12, 0xff] {
            let b = bridge(|p| {
                p.iommu_map_mask = Some(be(&[mask]));
                p.bus_range = Some(be(&[0, last_bus]));
            });
            let largest = b.largest_stream(0x8007).unwrap();
            for r in 0..=(last_bus << 8 | 0xff) {
                match route(&[b], 1, rid(r)) {
                    Route::Stream { sid, .. } => assert!(sid <= largest),
                    other => panic!("{other:?}"),
                }
            }
        }
    }
}

#[test]
fn a_mask_with_no_map_is_broken() {
    let b = bridge(|p| {
        p.iommu_map = None;
        p.iommu_map_mask = Some(be(&[0xffff]));
    });
    assert_eq!(route(&[b], 1, rid(8)), Route::Broken);
}

#[test]
fn a_bridge_of_unknown_scope_might_serve_anything() {
    for change in [
        (|p: &mut Owned| p.domain = Some(vec![0; 3])) as fn(&mut Owned),
        |p| p.domain = Some(vec![]),
        |p| p.domain = Some(vec![0; 8]),
        |p| p.bus_range = Some(vec![]),
        |p| p.bus_range = Some(be(&[0])),
        |p| p.bus_range = Some(be(&[0, 1, 2])),
        |p| p.bus_range = Some(be(&[2, 1])),
        |p| p.bus_range = Some(be(&[0, 0x100])),
    ] {
        let bad = bridge(change);
        assert!(bad.is_broken() && !bad.names(0x8007));
        assert_eq!(bad.largest_stream(0x8007), None);
        assert_eq!(route(&[bad], 1, rid(0x5_0008)), Route::Broken);
        // One that plainly serves the requester still does.
        let good = bridge(|_| ());
        assert!(matches!(
            route(&[bad, good], 2, rid(8)),
            Route::Stream { .. }
        ));
    }
    assert_eq!(route(&[RootComplex::BROKEN], 1, rid(8)), Route::Broken);
}

#[test]
fn a_bridge_that_was_not_kept_might_serve_anything() {
    let b = bridge(|_| ());
    assert_eq!(route(&[b], 2, rid(0x1_0008)), Route::Broken);
    assert!(matches!(route(&[b], 2, rid(8)), Route::Stream { .. }));
    assert_eq!(route(&[], 1, rid(8)), Route::Broken);
    assert_eq!(route(&[], 0, rid(8)), Route::Unserved);
}

#[test]
fn bridges_are_told_apart_by_segment_and_bus() {
    let low = bridge(|p| p.bus_range = Some(be(&[0, 0x7f])));
    let high = bridge(|p| {
        p.bus_range = Some(be(&[0x80, 0xff]));
        p.iommu_map = Some(be(&[0, 3, 0x2_0000, 0x1_0000]));
    });
    let other = bridge(|p| {
        p.domain = Some(be(&[1]));
        p.iommu_map = None;
    });
    let all = [low, high, other];
    assert_eq!(
        route(&all, 3, rid(0x7fff)),
        Route::Stream {
            phandle: 0x8007,
            sid: 0x7fff
        }
    );
    assert_eq!(
        route(&all, 3, rid(0x8000)),
        Route::Stream {
            phandle: 3,
            sid: 0x2_8000
        }
    );
    assert!(matches!(
        route(&all, 3, rid(0x1_0000)),
        Route::Untranslated(_)
    ));
    assert_eq!(route(&all, 3, rid(0x2_0000)), Route::Unserved);
}

#[test]
fn two_bridges_that_claim_one_requester_are_broken() {
    // The second names no IOMMU: whichever were asked first would decide
    // whether the device is isolated.
    let mapped = bridge(|_| ());
    let plain = bridge(|p| p.iommu_map = None);
    assert_eq!(route(&[mapped, plain], 2, rid(8)), Route::Broken);
    assert_eq!(route(&[plain, mapped], 2, rid(8)), Route::Broken);
}

#[test]
fn a_bridge_with_no_domain_serves_segment_0_only_when_alone() {
    let b = bridge(|p| p.domain = None);
    assert!(matches!(route(&[b], 1, rid(8)), Route::Stream { .. }));
    assert_eq!(route(&[b], 1, rid(0x1_0008)), Route::Unserved);
    assert_eq!(route(&[b, b], 2, rid(8)), Route::Unserved);
}

#[test]
fn absent_or_empty_dma_ranges_are_the_identity() {
    for prop in [None, Some(&[][..])] {
        let r = DmaRanges::parse(prop, 2).unwrap();
        assert_eq!(r, DmaRanges::IDENTITY);
        assert_eq!(r.bus(0x4000_1000, 0x1000), Some(0x4000_1000));
        assert_eq!(r.bus(u64::MAX - 0xfff, 0x1000), Some(u64::MAX - 0xfff));
        assert_eq!(r.bus(u64::MAX - 0xfff, 0x1001), None);
        assert_eq!(r.bus(0x1000, 0), None);
    }
}

#[test]
fn dma_ranges_give_bus_addresses() {
    // The Raspberry Pi 4's form: 3 GiB of memory from 0 at bus address 0;
    // and a second range, moved, in 64-bit prefetchable space.
    let prop = be(&[
        0x0200_0000,
        0,
        0,
        0,
        0,
        0,
        0xc000_0000, //
        0x4300_0000,
        0x4,
        0,
        0x1,
        0,
        0x2,
        0,
    ]);
    let r = DmaRanges::parse(Some(&prop), 2).unwrap();
    assert_eq!(r.bus(0x1234_5000, 0x1000), Some(0x1234_5000));
    assert_eq!(r.bus(0xbfff_f000, 0x1000), Some(0xbfff_f000));
    // Past the first range, across its end, and before the second.
    assert_eq!(r.bus(0xc000_0000, 0x1000), None);
    assert_eq!(r.bus(0xbfff_f000, 0x1001), None);
    assert_eq!(r.bus(0xffff_f000, 0x1000), None);
    assert_eq!(r.bus(0x1_0000_0000, 0x1000), Some(0x4_0000_0000));
    assert_eq!(r.bus(0x2_ffff_f000, 0x1000), Some(0x5_ffff_f000));
    assert_eq!(r.bus(0x3_0000_0000, 1), None);
    assert_eq!(r.bus(0x1_0000_0000, 0), None);
    assert_eq!(r.bus(0x1_0000_0000, u64::MAX), None);
    // A parent of one address cell.
    let one = be(&[0x0200_0000, 0, 0x8000_0000, 0x4000_0000, 0, 0x1000_0000]);
    let r = DmaRanges::parse(Some(&one), 1).unwrap();
    assert_eq!(r.bus(0x4000_0000, 0x1000), Some(0x8000_0000));
    // Through a bridge.
    let b = bridge(|p| {
        p.iommu_map = None;
        p.dma_ranges = Some(prop);
    });
    match route(&[b], 1, rid(8)) {
        Route::Untranslated(r) => {
            assert_eq!(r.bus(0x1_0000_0000, 8), Some(0x4_0000_0000));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn entries_that_give_no_memory_reach_none() {
    // Size 0, configuration space, and I/O space. The property isn't
    // empty, so nothing is reachable: never the identity.
    let prop = be(&[
        0x0200_0000,
        0,
        0,
        0,
        0,
        0,
        0, //
        0x0000_0000,
        0,
        0,
        0,
        0,
        0,
        0x1000, //
        0x0100_0000,
        0,
        0,
        0,
        0,
        0,
        0x1000,
    ]);
    let r = DmaRanges::parse(Some(&prop), 2).unwrap();
    assert_ne!(r, DmaRanges::IDENTITY);
    assert_eq!(r.bus(0, 1), None);
}

#[test]
fn malformed_dma_ranges_break_the_bridge() {
    let refused = |prop: Vec<u8>| {
        assert_eq!(DmaRanges::parse(Some(&prop), 2), Err(Malformed));
        // With an IOMMU or without.
        for mapped in [false, true] {
            let b = bridge(|p| {
                p.dma_ranges = Some(prop.clone());
                if !mapped {
                    p.iommu_map = None;
                }
            });
            assert_eq!(route(&[b], 1, rid(8)), Route::Broken);
        }
    };
    let entry = [0x0200_0000, 0, 0, 0, 0, 0, 0x1000];
    let good = be(&entry);
    for n in 1..good.len() {
        refused(good[..n].to_vec());
    }
    // Past 2^64 on the bus, and in memory.
    refused(be(&[0x0300_0000, u32::MAX, u32::MAX, 0, 0, 0, 2]));
    refused(be(&[0x0300_0000, 0, 0, u32::MAX, u32::MAX, 0, 2]));
    let many = be(&entry.repeat(MAX_RANGES + 1));
    assert!(DmaRanges::parse(Some(&many[..28 * MAX_RANGES]), 2).is_ok());
    refused(many);
    // A parent whose address the kernel can't read.
    for cells in [0, 3, u32::MAX] {
        assert_eq!(DmaRanges::parse(Some(&good), cells), Err(Malformed));
    }
}

/// Arbitrary bytes in every property: nothing panics, and a bridge that
/// has an `iommu-map` never gives bus addresses.
#[test]
fn hostile_properties_never_look_untranslated() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut streams = 0;
    for _ in 0..20_000 {
        let mut prop = |unit: u64, most: u64| {
            // Whole entries of `unit` cells, or, one time in eight, not.
            let n = next() % (most + 1) * unit + (next() % 8 == 0) as u64;
            let cut = (next() % 16 == 0) as usize;
            // Mostly small numbers, so that some properties are good.
            (0..n)
                .flat_map(|_| {
                    let r = next();
                    let c = match r % 4 {
                        0 => (r >> 32) as u32,
                        1 => u32::MAX - (r >> 60) as u32,
                        _ => (r >> 32) as u32 & 0xff,
                    };
                    c.to_be_bytes()
                })
                .skip(cut)
                .collect::<Vec<u8>>()
        };
        let (map, mask, ranges) = (prop(4, 3), prop(1, 1), prop(7, 2));
        let b = bridge(|p| {
            p.iommu_map = Some(map);
            p.iommu_map_mask = Some(mask).filter(|m| !m.is_empty());
            p.dma_ranges = Some(ranges);
        });
        for r in [0, 0x08, 0x100, 0xffff] {
            match route(&[b], 1, rid(r)) {
                Route::Untranslated(_) => panic!("untranslated behind {b:?}"),
                Route::Stream { phandle, sid } => {
                    streams += 1;
                    assert!(b.largest_stream(phandle).unwrap() >= sid);
                }
                Route::Unserved | Route::Broken => (),
            }
        }
    }
    assert!(
        streams > 100,
        "{streams} streams: the properties are too bad"
    );
}
