// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Untyped memory: decomposition, retype and reset.

mod common;

use common::Lcg;
use kmem::untyped::{BootPlacer, Placement};
use kmem::untyped::{
    EVENTCOUNT_BITS, MAX_BITS, MAX_DMA_DEVICE_BITS, MAX_ITS_DEVICE_BITS, MAX_ITS_TABLE_BITS,
    MAX_RADIX, MAX_SCHED_CONTEXT_BITS, MAX_SMMU_TABLE_BITS, MAX_WAIT_SET_BITS,
    MAX_WAIT_SET_ENTRIES, MIN_BITS, MIN_DMA_DEVICE_BITS, MIN_ITS_DEVICE_BITS, MIN_ITS_TABLE_BITS,
    MIN_SCHED_CONTEXT_BITS, MIN_SMMU_TABLE_BITS, MIN_WAIT_SET_BITS, ObjectType, RAM_PIECE_BITS,
    RetypeError, STORE_PIECE_BITS, THREAD_BITS, Untyped, boot_ranges, decompose, decompose_max,
    piece_at, split, store_piece, wait_set_entries,
};

const KIB: u64 = 1024;

#[test]
fn decomposition_tiles_the_range_with_aligned_pieces() {
    let mut rng = Lcg(0xdec0);
    let mut cases = vec![
        (0, 1 << 32),
        (0x4000_0000, 0x7f00_0000),
        (0x1000, 0x2000),
        (0x4a00_3000, 0x5000_0000),
        (0, 1 << 48),
    ];
    for _ in 0..500 {
        let a = rng.below(1 << 36) << 12;
        let b = a + (rng.below(1 << 24) << 12);
        cases.push((a, b));
    }
    for (start, end) in cases {
        let mut at = start;
        for (base, bits) in decompose(start, end) {
            assert_eq!(base, at, "pieces of [{start:#x}, {end:#x}) leave a gap");
            assert!((MIN_BITS..=MAX_BITS).contains(&bits));
            assert_eq!(base % (1 << bits), 0, "piece at {base:#x} misaligned");
            // Largest first: the piece twice the size wouldn't fit or align.
            if bits < MAX_BITS {
                let twice = 1u64 << (bits + 1);
                assert!(base % twice != 0 || base + twice > end);
            }
            at = base + (1 << bits);
        }
        assert_eq!(at, end.max(start));
    }
    // An unaligned range is rounded inward.
    let v: Vec<_> = decompose(0x800, 0x3800).collect();
    assert_eq!(v, [(0x1000, 12), (0x2000, 12)]);
    assert_eq!(decompose(0x1800, 0x1c00).count(), 0);
}

#[test]
fn ram_pieces_are_at_most_64_mib_and_cover_every_page_once() {
    // ADR 0074, rule 1. A device range is not divided so.
    assert_eq!(RAM_PIECE_BITS, 26);
    let v: Vec<_> = split(0x4000_0000, 0x5400_0000, false).collect();
    let want: Vec<_> = (0..5).map(|i| (0x4000_0000 + (i << 26), 26)).collect();
    assert_eq!(v, want);
    let v: Vec<_> = split(0x4000_0000, 0x5400_0000, true).collect();
    assert_eq!(v, [(0x4000_0000, 28), (0x5000_0000, 26)]);
    let mut rng = Lcg(0x64_317b);
    let mut full = 0;
    for _ in 0..300 {
        let start = rng.below(1 << 36) << 12;
        let end = start + (rng.below(1 << 18) << 12);
        for (device, max) in [(false, RAM_PIECE_BITS), (true, MAX_BITS)] {
            let mut at = start;
            for (base, bits) in split(start, end, device) {
                assert_eq!(base, at, "a gap or an overlap");
                assert!((MIN_BITS..=max).contains(&bits));
                assert_eq!(base % (1 << bits), 0);
                // As large as its place and the limit allow.
                if bits < max {
                    let twice = 1u64 << (bits + 1);
                    assert!(base % twice != 0 || base + twice > end);
                }
                full += u32::from(!device && bits == max);
                at = base + (1 << bits);
            }
            assert_eq!(at, end);
        }
    }
    assert!(full > 100, "only {full} pieces of 64 MiB");
    // A limit out of range is held to what a piece can be.
    assert_eq!(
        decompose_max(0, 0x3000, 0).collect::<Vec<_>>(),
        [(0, 12), (0x1000, 12), (0x2000, 12)]
    );
    assert_eq!(decompose_max(0, 1 << 48, 60).count(), 2);
}

#[test]
fn a_range_split_around_one_of_its_pieces_keeps_the_others() {
    // Kernel specification K91: the ranges the root server gets leave the
    // store's piece out, and still give every other piece, in order.
    let mut rng = Lcg(0x91);
    for _ in 0..200 {
        let ram = rng.below(1 << 30) << 12;
        let ranges = [
            (ram, ram + ((1 + rng.below(1 << 18)) << 12), false),
            (1 << 45, (1 << 45) + ((1 + rng.below(1 << 20)) << 12), true),
        ];
        let all: Vec<(u64, u8, bool)> = ranges
            .iter()
            .flat_map(|&(s, e, d)| split(s, e, d).map(move |(b, bits)| (b, bits, d)))
            .collect();
        for (k, &p) in all.iter().enumerate() {
            assert_eq!(piece_at(ranges, k), Some(p));
        }
        assert_eq!(piece_at(ranges, all.len()), None);
        for (i, &(base, bits, device)) in all.iter().enumerate() {
            let around: Vec<(u64, u64, bool)> = ranges
                .iter()
                .flat_map(|&(s, e, d)| {
                    if d == device && (s..e).contains(&base) {
                        vec![(s, base, d), (base + (1 << bits), e, d)]
                    } else {
                        vec![(s, e, d)]
                    }
                })
                .collect();
            let rest: Vec<_> = (0..all.len() - 1)
                .map(|k| piece_at(around.iter().copied(), k))
                .collect();
            let want: Vec<_> = all
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, &p)| Some(p))
                .collect();
            assert_eq!(rest, want);
            assert_eq!(piece_at(around.iter().copied(), all.len() - 1), None);
        }
    }
    assert_eq!(piece_at([], 0), None);
}

/// The ranges the kernel tells the root server (K91) give the untyped
/// CNodes' pieces, as the boot placed them, and no more.
#[test]
fn the_boot_ranges_give_the_untyped_cnodes_pieces() {
    let mut rng = Lcg(0x9191);
    let mut cut_in_two = 0;
    for round in 0..400 {
        // Ranges in address order, some not whole pages, some empty once
        // rounded; RAM, then device memory at lower addresses.
        let ranges = |rng: &mut Lcg, mut at: u64| -> Vec<(u64, u64)> {
            (0..1 + rng.below(6))
                .map(|_| {
                    let s = at + rng.below(1 << 14);
                    let most = 1 << (12 + rng.below(16));
                    let e = s + rng.below(most);
                    at = e + 0x2000;
                    (s, e)
                })
                .collect()
        };
        let ram = ranges(&mut rng, 0x4000_0000);
        let device = ranges(&mut rng, 0x0800_0000);
        let store = store_piece(ram.iter().copied(), 12 + (round % 12) as u8);
        let mut placer = BootPlacer::new(store, usize::MAX, 0);
        let want: Vec<(u64, u8, bool)> = ram
            .iter()
            .map(|r| (r, false))
            .chain(device.iter().map(|r| (r, true)))
            .flat_map(|(&(s, e), d)| split(s, e, d).map(move |(b, bits)| (b, bits, d)))
            .filter(|&(b, bits, d)| placer.place(b, bits, d) == Placement::Space)
            .collect();
        let told: Vec<_> =
            boot_ranges(ram.iter().copied(), device.iter().copied(), store, u64::MAX).collect();
        for (k, &p) in want.iter().enumerate() {
            assert_eq!(piece_at(told.iter().copied(), k), Some(p), "piece {k}");
        }
        assert_eq!(piece_at(told.iter().copied(), want.len()), None);
        // Whole pages, none empty, ascending and disjoint within each
        // class, RAM first: what the startup block takes.
        for w in told.windows(2) {
            assert!((!w[0].2 && w[1].2) || (w[0].2 == w[1].2 && w[0].1 <= w[1].0));
        }
        for &(s, e, _) in &told {
            assert!(s < e && (s | e) % 4096 == 0);
        }
        if let Some((base, bits)) = store {
            let end = base + (1 << bits);
            assert!(told.iter().all(|&(s, e, d)| d || e <= base || end <= s));
            cut_in_two +=
                u32::from(told.iter().any(|r| r.1 == base) && told.iter().any(|r| r.0 == end));
        }
    }
    assert!(cut_in_two > 20, "only {cut_in_two} ranges cut in two");
    assert_eq!(boot_ranges([], [], None, u64::MAX).count(), 0);
}

#[test]
fn retype_aligns_each_object_to_its_size() {
    let mut u = Untyped::new(0x4000_0000, 16, false).unwrap();
    assert_eq!(u.retype(ObjectType::Frame4K, 1), Ok(0x4000_0000));
    // An address space is 8 KiB, aligned to 8 KiB.
    assert_eq!(u.retype(ObjectType::AddressSpace, 1), Ok(0x4000_2000));
    assert_eq!(u.watermark(), 16 * KIB);
    assert_eq!(u.retype(ObjectType::PageTable, 3), Ok(0x4000_4000));
    assert_eq!(u.retype(ObjectType::Untyped(14), 1), Ok(0x4000_8000));
    assert_eq!(u.watermark(), 48 * KIB);
    assert_eq!(u.free(), 16 * KIB);
}

#[test]
fn retype_refuses_what_doesnt_fit() {
    let mut u = Untyped::new(0x4000_0000, 16, false).unwrap();
    assert_eq!(
        u.retype(ObjectType::Frame4K, 0),
        Err(RetypeError::ZeroCount)
    );
    assert_eq!(u.retype(ObjectType::Frame2M, 1), Err(RetypeError::TooBig));
    assert_eq!(
        u.retype(ObjectType::Untyped(11), 1),
        Err(RetypeError::BadSize)
    );
    assert_eq!(
        u.retype(ObjectType::Untyped(48), 1),
        Err(RetypeError::BadSize)
    );
    assert_eq!(u.retype(ObjectType::Frame4K, 17), Err(RetypeError::NoRoom));
    assert_eq!(
        u.retype(ObjectType::Frame4K, u64::MAX),
        Err(RetypeError::NoRoom)
    );
    assert_eq!(u.watermark(), 0, "a refused retype changed the watermark");
    assert!(u.retype(ObjectType::Frame4K, 15).is_ok());
    // 4 KiB left, but an address space must be 8 KiB aligned.
    assert_eq!(
        u.retype(ObjectType::AddressSpace, 1),
        Err(RetypeError::NoRoom)
    );
    assert_eq!(u.watermark(), 60 * KIB);
    assert!(u.retype(ObjectType::PageTable, 1).is_ok());
    assert_eq!(u.retype(ObjectType::PageTable, 1), Err(RetypeError::NoRoom));
}

#[test]
fn device_untyped_makes_only_frames_and_device_untyped() {
    let mut u = Untyped::new(0x900_0000, 21, true).unwrap();
    assert!(u.is_device());
    assert_eq!(
        u.retype(ObjectType::PageTable, 1),
        Err(RetypeError::DeviceMemory)
    );
    assert_eq!(
        u.retype(ObjectType::AddressSpace, 1),
        Err(RetypeError::DeviceMemory)
    );
    assert_eq!(u.retype(ObjectType::Frame4K, 1), Ok(0x900_0000));
    assert_eq!(u.retype(ObjectType::Untyped(12), 1), Ok(0x900_1000));
    assert_eq!(u.retype(ObjectType::Frame2M, 1), Err(RetypeError::NoRoom));
    // The kernel keeps no slots or endpoints in MMIO (C11).
    assert_eq!(
        u.retype(ObjectType::CNode(1), 1),
        Err(RetypeError::DeviceMemory)
    );
    assert_eq!(
        u.retype(ObjectType::Endpoint, 1),
        Err(RetypeError::DeviceMemory)
    );
}

#[test]
fn cnodes_and_endpoints_have_their_sizes() {
    // A CNode is 2^(radix + 5) bytes; an endpoint is 64 bytes for now.
    assert_eq!(ObjectType::CNode(1).size_bits(), 6);
    assert_eq!(ObjectType::CNode(7).size_bits(), 12);
    assert_eq!(ObjectType::CNode(MAX_RADIX).size_bits(), MAX_BITS);
    assert_eq!(ObjectType::Endpoint.size_bits(), 6);
    let mut u = Untyped::new(0x4000_0000, 14, false).unwrap();
    assert_eq!(u.retype(ObjectType::Endpoint, 1), Ok(0x4000_0000));
    // A CNode of 4 KiB is aligned to 4 KiB, past the endpoint.
    assert_eq!(u.retype(ObjectType::CNode(7), 1), Ok(0x4000_1000));
    assert_eq!(u.retype(ObjectType::CNode(1), 2), Ok(0x4000_2000));
    assert_eq!(u.watermark(), 0x2080);
    // A radix out of range is refused before anything changes.
    for radix in [0, MAX_RADIX + 1, u8::MAX] {
        assert_eq!(
            u.retype(ObjectType::CNode(radix), 1),
            Err(RetypeError::BadSize)
        );
    }
    assert_eq!(u.retype(ObjectType::CNode(10), 1), Err(RetypeError::TooBig));
    assert_eq!(u.watermark(), 0x2080);
}

#[test]
fn threads_contexts_and_replies_have_their_sizes() {
    // C12: a thread is 2 KiB, a scheduling context 256 bytes to 4 KiB, and
    // a reply object 128 bytes (kernel specification K07 and K15).
    assert_eq!(ObjectType::Thread.size_bits(), THREAD_BITS);
    assert_eq!(THREAD_BITS, 11);
    assert_eq!(ObjectType::Reply.size_bits(), 7);
    for bits in MIN_SCHED_CONTEXT_BITS..=MAX_SCHED_CONTEXT_BITS {
        assert_eq!(ObjectType::SchedContext(bits).size_bits(), bits);
        assert!(ObjectType::SchedContext(bits).size_ok());
    }
    let mut u = Untyped::new(0x4000_0000, 14, false).unwrap();
    for bits in [0, 7, 13, u8::MAX] {
        assert_eq!(
            u.retype(ObjectType::SchedContext(bits), 1),
            Err(RetypeError::BadSize)
        );
    }
    assert_eq!(u.retype(ObjectType::Reply, 1), Ok(0x4000_0000));
    // Aligned to its size, past the reply.
    assert_eq!(u.retype(ObjectType::Thread, 1), Ok(0x4000_0800));
    assert_eq!(u.retype(ObjectType::SchedContext(8), 2), Ok(0x4000_1000));
    assert_eq!(u.retype(ObjectType::SchedContext(12), 1), Ok(0x4000_2000));
    assert_eq!(u.watermark(), 0x3000);
    // The kernel keeps none of them in MMIO.
    let mut d = Untyped::new(0x900_0000, 21, true).unwrap();
    for ty in [
        ObjectType::Thread,
        ObjectType::SchedContext(8),
        ObjectType::Reply,
    ] {
        assert_eq!(d.retype(ty, 1), Err(RetypeError::DeviceMemory));
    }
}

#[test]
fn eventcounts_and_wait_sets_have_their_sizes() {
    // C14: an eventcount and an endpoint are 64 bytes; a wait set is 128
    // bytes to 4 KiB, holding 1, 3, 7, 15, 31 or 60 entries (kernel
    // specification K07 and K33).
    assert_eq!(ObjectType::Eventcount.size_bits(), EVENTCOUNT_BITS);
    assert_eq!(EVENTCOUNT_BITS, 6);
    assert_eq!(ObjectType::Endpoint.size_bits(), 6);
    assert!(ObjectType::Eventcount.size_ok());
    let entries: Vec<u64> = (MIN_WAIT_SET_BITS..=MAX_WAIT_SET_BITS)
        .map(|bits| {
            assert_eq!(ObjectType::WaitSet(bits).size_bits(), bits);
            assert!(ObjectType::WaitSet(bits).size_ok());
            wait_set_entries(bits)
        })
        .collect();
    assert_eq!(entries, [1, 3, 7, 15, 31, 60]);
    assert_eq!(wait_set_entries(MAX_WAIT_SET_BITS), MAX_WAIT_SET_ENTRIES);
    for bits in [0, 6, 13, u8::MAX] {
        assert!(!ObjectType::WaitSet(bits).size_ok());
        assert_eq!(wait_set_entries(bits), 0);
    }
    let mut u = Untyped::new(0x4000_0000, 14, false).unwrap();
    for bits in [0, 6, 13, u8::MAX] {
        assert_eq!(
            u.retype(ObjectType::WaitSet(bits), 1),
            Err(RetypeError::BadSize)
        );
    }
    assert_eq!(u.retype(ObjectType::Eventcount, 3), Ok(0x4000_0000));
    // Each wait set is aligned to its size, past the eventcounts.
    assert_eq!(u.retype(ObjectType::WaitSet(7), 1), Ok(0x4000_0100));
    assert_eq!(u.retype(ObjectType::WaitSet(12), 2), Ok(0x4000_1000));
    assert_eq!(u.retype(ObjectType::WaitSet(9), 1), Ok(0x4000_3000));
    assert_eq!(u.watermark(), 0x3200);
    // The kernel keeps none of them in MMIO.
    let mut d = Untyped::new(0x900_0000, 21, true).unwrap();
    for ty in [ObjectType::Eventcount, ObjectType::WaitSet(7)] {
        assert_eq!(d.retype(ty, 1), Err(RetypeError::DeviceMemory));
    }
}

#[test]
fn its_tables_and_devices_have_their_sizes() {
    // C13b: an ITS shared table is 4 KiB to 2 MiB, an ITS device 512 bytes
    // to 4 KiB (kernel specification K38).
    assert_eq!((MIN_ITS_TABLE_BITS, MAX_ITS_TABLE_BITS), (12, 21));
    assert_eq!((MIN_ITS_DEVICE_BITS, MAX_ITS_DEVICE_BITS), (9, 12));
    for bits in MIN_ITS_TABLE_BITS..=MAX_ITS_TABLE_BITS {
        assert!(ObjectType::ItsTable(bits).size_ok());
        assert_eq!(ObjectType::ItsTable(bits).size_bits(), bits);
    }
    for bits in MIN_ITS_DEVICE_BITS..=MAX_ITS_DEVICE_BITS {
        assert!(ObjectType::ItsDevice(bits).size_ok());
        assert_eq!(ObjectType::ItsDevice(bits).size_bits(), bits);
    }
    for bits in [0, 11, 22, u8::MAX] {
        assert!(!ObjectType::ItsTable(bits).size_ok());
    }
    for bits in [0, 8, 13, u8::MAX] {
        assert!(!ObjectType::ItsDevice(bits).size_ok());
    }
    // QEMU's tables in a 1 MiB piece, largest first, each aligned.
    let mut u = Untyped::new(0x4010_0000, 20, false).unwrap();
    assert_eq!(u.retype(ObjectType::ItsTable(19), 1), Ok(0x4010_0000));
    assert_eq!(u.retype(ObjectType::ItsTable(16), 2), Ok(0x4018_0000));
    assert_eq!(u.retype(ObjectType::ItsDevice(9), 1), Ok(0x401a_0000));
    // Never from device memory: the ITS reads them from RAM.
    let mut d = Untyped::new(0x900_0000, 21, true).unwrap();
    for ty in [ObjectType::ItsTable(12), ObjectType::ItsDevice(9)] {
        assert!(!ty.allowed_from_device());
        assert_eq!(d.retype(ty, 1), Err(RetypeError::DeviceMemory));
    }
}

#[test]
fn smmu_tables_and_devices_have_their_sizes() {
    // C20a: an SMMUv3 shared table is 4 KiB to 4 MiB, a device 8 KiB to
    // 2 MiB (kernel specification K85).
    assert_eq!((MIN_SMMU_TABLE_BITS, MAX_SMMU_TABLE_BITS), (12, 22));
    assert_eq!((MIN_DMA_DEVICE_BITS, MAX_DMA_DEVICE_BITS), (13, 21));
    for bits in 0..=u8::MAX {
        let t = ObjectType::SmmuTable(bits);
        assert_eq!(t.size_ok(), (12..=22).contains(&bits), "table {bits}");
        assert_eq!(t.size_bits(), bits);
        let d = ObjectType::DmaDevice(bits);
        assert_eq!(d.size_ok(), (13..=21).contains(&bits), "device {bits}");
        assert_eq!(d.size_bits(), bits);
    }
    // QEMU's tables in an 8 MiB piece, largest first, each aligned.
    let mut u = Untyped::new(0x4080_0000, 23, false).unwrap();
    assert_eq!(u.retype(ObjectType::SmmuTable(22), 1), Ok(0x4080_0000));
    assert_eq!(u.retype(ObjectType::SmmuTable(12), 1), Ok(0x40c0_0000));
    assert_eq!(u.retype(ObjectType::SmmuTable(12), 1), Ok(0x40c0_1000));
    assert_eq!(u.retype(ObjectType::DmaDevice(13), 1), Ok(0x40c0_2000));
    // Never from device memory: the SMMU reads them from RAM.
    let mut d = Untyped::new(0x900_0000, 23, true).unwrap();
    for ty in [ObjectType::SmmuTable(12), ObjectType::DmaDevice(13)] {
        assert!(!ty.allowed_from_device());
        assert!(!ty.device_only());
        assert_eq!(d.retype(ty, 1), Err(RetypeError::DeviceMemory));
    }
}

#[test]
fn a_piece_round_trips_through_its_parts() {
    let mut u = Untyped::new(0x4000_0000, 16, false).unwrap();
    u.retype(ObjectType::Frame4K, 3).unwrap();
    let back = Untyped::from_parts(u.base(), u.bits(), u.is_device(), u.watermark());
    assert_eq!(back, Some(u));
    // A watermark past the end, or a misaligned base, is refused.
    assert!(Untyped::from_parts(0x4000_0000, 16, false, 64 * KIB + 1).is_none());
    assert!(Untyped::from_parts(0x4000_0000, 16, false, 64 * KIB).is_some());
    assert!(Untyped::from_parts(0x4000_1000, 16, false, 0).is_none());
    // Full: nothing more can be made until a reset.
    u.set_full();
    assert_eq!(u.watermark(), 64 * KIB);
    assert_eq!(u.retype(ObjectType::Frame4K, 1), Err(RetypeError::NoRoom));
    u.begin_reset();
    let mut cleared = 0;
    while let Some((_, len)) = u.reset_step(64 * KIB) {
        cleared += len;
    }
    assert_eq!(cleared, 64 * KIB);
    assert_eq!(u.retype(ObjectType::Frame4K, 1), Ok(0x4000_0000));
}

#[test]
fn pieces_must_be_aligned_and_sized() {
    assert!(Untyped::new(0x1000, 13, false).is_none());
    assert!(Untyped::new(0, 11, false).is_none());
    assert!(Untyped::new(0, 48, false).is_none());
    assert!(Untyped::new(1 << 47, 47, false).is_some());
}

#[test]
fn reset_clears_from_the_top_down_and_ends_at_zero() {
    let mut u = Untyped::new(0x4000_0000, 20, false).unwrap();
    u.retype(ObjectType::Frame4K, 1).unwrap();
    u.retype(ObjectType::Untyped(17), 1).unwrap();
    assert_eq!(u.watermark(), 256 * KIB);
    u.begin_reset();
    let mut steps = Vec::new();
    while let Some(r) = u.reset_step(64 * KIB) {
        steps.push(r);
        // The watermark records progress: what is left to clear.
        assert_eq!(u.watermark(), r.0 - 0x4000_0000);
    }
    let want: Vec<_> = (0..4)
        .rev()
        .map(|i| (0x4000_0000 + i * 64 * KIB, 64 * KIB))
        .collect();
    assert_eq!(steps, want);
    assert_eq!(u.watermark(), 0);
    // An unaligned watermark clears the partial chunk first.
    u.retype(ObjectType::Frame4K, 17).unwrap();
    u.begin_reset();
    assert_eq!(u.reset_step(64 * KIB), Some((0x4001_0000, 4 * KIB)));
    assert_eq!(u.reset_step(64 * KIB), Some((0x4000_0000, 64 * KIB)));
    assert_eq!(u.reset_step(64 * KIB), None);
    // The piece is whole again.
    assert_eq!(u.retype(ObjectType::Untyped(20), 1), Ok(0x4000_0000));
}

#[test]
fn a_device_piece_is_never_cleared() {
    let mut u = Untyped::new(0x900_0000, 16, true).unwrap();
    u.retype(ObjectType::Frame4K, 3).unwrap();
    u.begin_reset();
    assert_eq!(u.watermark(), 0);
    assert_eq!(u.reset_step(64 * KIB), None);
    // Even without begin_reset, a step yields nothing to clear.
    u.retype(ObjectType::Frame4K, 1).unwrap();
    assert_eq!(u.reset_step(4 * KIB), None);
    assert_eq!(u.watermark(), 0);
}

#[test]
fn memory_objects_have_their_sizes_and_sources() {
    // C15: a memory object's or a pager object's record is 512 bytes, from
    // RAM only; a device memory object is a range of device memory, from
    // device untyped only (ADR 0057, rule 1).
    use kmem::untyped::MEMORY_OBJECT_BITS;
    assert_eq!(MEMORY_OBJECT_BITS, 9);
    assert_eq!(ObjectType::MemoryObject.size_bits(), 9);
    assert_eq!(ObjectType::PagerObject.size_bits(), 9);
    let mut ram = Untyped::new(0x4000_0000, 16, false).unwrap();
    assert_eq!(ram.retype(ObjectType::MemoryObject, 2), Ok(0x4000_0000));
    assert_eq!(ram.retype(ObjectType::PagerObject, 1), Ok(0x4000_0400));
    assert_eq!(
        ram.retype(ObjectType::DeviceMemory(12), 1),
        Err(RetypeError::NotDevice)
    );
    let mut dev = Untyped::new(0x900_0000, 21, true).unwrap();
    assert_eq!(
        dev.retype(ObjectType::MemoryObject, 1),
        Err(RetypeError::DeviceMemory)
    );
    assert_eq!(
        dev.retype(ObjectType::PagerObject, 1),
        Err(RetypeError::DeviceMemory)
    );
    assert_eq!(dev.retype(ObjectType::DeviceMemory(12), 1), Ok(0x900_0000));
    // Each aligned to its size.
    assert_eq!(dev.retype(ObjectType::DeviceMemory(16), 1), Ok(0x901_0000));
    for bits in [MIN_BITS - 1, MAX_BITS + 1] {
        assert_eq!(
            dev.retype(ObjectType::DeviceMemory(bits), 1),
            Err(RetypeError::BadSize)
        );
    }
    assert_eq!(
        dev.retype(ObjectType::DeviceMemory(22), 1),
        Err(RetypeError::TooBig)
    );
}

#[test]
fn the_store_takes_the_smallest_piece_of_8_mib_lowest_first() {
    const MIB: u64 = 1 << 20;
    // A 4 MiB piece is too small; two 8 MiB pieces tie, and the lower one
    // wins over a 16 MiB one between them.
    let ram = [
        (0x4000_0000, 0x4000_0000 + 4 * MIB),
        (0x4100_0000, 0x4100_0000 + 16 * MIB),
        (0x4280_0000, 0x4280_0000 + 8 * MIB),
        (0x4380_0000, 0x4380_0000 + 8 * MIB),
    ];
    assert_eq!(STORE_PIECE_BITS, 23);
    assert_eq!(store_piece(ram, STORE_PIECE_BITS), Some((0x4280_0000, 23)));
    // Only larger pieces: the smallest of them.
    assert_eq!(
        store_piece([(0, 1 << 30), (1 << 31, (1 << 31) + (32 << 20))], 23),
        Some((1 << 31, 25))
    );
    // Of a large range, one of its 64 MiB pieces, never all of it.
    assert_eq!(store_piece([(1 << 30, 1 << 31)], 23), Some((1 << 30, 26)));
    // None large enough.
    assert_eq!(
        store_piece([(0x4000_0000, 0x4000_0000 + 8 * MIB - 4096)], 23),
        None
    );
    assert_eq!(store_piece([], 23), None);
}

#[test]
fn the_store_piece_is_placed_before_the_capacity_and_leaves_no_gap() {
    // Ten pieces, room for four in the CNodes, the store's piece the
    // eighth: it still reaches the store, the first four fill the CNodes
    // with no gap, and the rest are dropped.
    let pieces: Vec<(u64, u8)> = (0..10).map(|i| (i << 23, 23)).collect();
    let store = Some(pieces[7]);
    let mut p = BootPlacer::new(store, 4, 0);
    let got: Vec<Placement> = pieces
        .iter()
        .map(|&(b, bits)| p.place(b, bits, false))
        .collect();
    use Placement::*;
    assert_eq!(
        got,
        [
            Space, Space, Space, Space, Dropped, Dropped, Dropped, Store, Dropped, Dropped
        ]
    );
    assert_eq!(p.placed(), 4);
    // The store's piece first: it takes no CNode slot either.
    let mut p = BootPlacer::new(Some(pieces[0]), 4, 0);
    let got: Vec<Placement> = pieces
        .iter()
        .map(|&(b, bits)| p.place(b, bits, false))
        .collect();
    assert_eq!(
        got,
        [
            Store, Space, Space, Space, Space, Dropped, Dropped, Dropped, Dropped, Dropped
        ]
    );
    // A device piece at the same place is never the store's, and the store
    // takes its piece once.
    let mut p = BootPlacer::new(Some(pieces[0]), 4, 0);
    assert_eq!(p.place(0, 23, true), Space);
    assert_eq!(p.place(0, 23, false), Store);
    assert_eq!(p.place(0, 23, false), Space);
    // No store piece: only the capacity counts.
    let mut p = BootPlacer::new(None, 1, 0);
    assert_eq!(p.place(0, 23, false), Space);
    assert_eq!(p.place(1 << 23, 23, false), Dropped);
}

#[test]
fn ram_past_the_capacity_is_dropped_and_never_device_memory() {
    // The untyped CNodes hold 2048 pieces, and RAM comes in 64 MiB pieces,
    // so 128 GiB fills them alone. Two device ranges, as QEMU's maps have
    // them below RAM, one of many pieces.
    const CAPACITY: usize = 2048;
    const GIB: u64 = 1 << 30;
    let device = [(0x0800_0000, 0x0a00_3000), (0x1000_0000, 0x3eff_0000)];
    let devices: Vec<(u64, u8, bool)> = device
        .iter()
        .flat_map(|&(s, e)| split(s, e, true).map(|(b, bits)| (b, bits, true)))
        .collect();
    for (gib, some_dropped) in [(1, false), (126, false), (128, true), (256, true)] {
        // Two RAM ranges, the first small, the last to the end of RAM.
        let ram = [
            (0x4000_0000, 0x4800_1000),
            (0x4a00_3000, 0x4000_0000 + gib * GIB),
        ];
        // The usual store piece, one RAM keeps, and one past what it keeps.
        let last = split(ram[1].0, ram[1].1, false).last();
        for store in [store_piece(ram, STORE_PIECE_BITS), None, last] {
            let mut placer = BootPlacer::new(store, CAPACITY, devices.len());
            let all: Vec<(u64, u8, bool)> = ram
                .iter()
                .flat_map(|&(s, e)| split(s, e, false).map(|(b, bits)| (b, bits, false)))
                .chain(devices.iter().copied())
                .collect();
            let (mut placed, mut dropped) = (vec![], vec![]);
            for &p in &all {
                match placer.place(p.0, p.1, p.2) {
                    Placement::Space => placed.push(p),
                    Placement::Dropped => dropped.push(p),
                    Placement::Store => assert_eq!(Some((p.0, p.1)), store),
                }
            }
            // Every device piece has a place, and RAM all that is left.
            assert!(placed.ends_with(&devices), "{gib} GiB: a device piece lost");
            assert!(dropped.iter().all(|p| !p.2));
            assert_eq!(!dropped.is_empty(), some_dropped, "{gib} GiB");
            assert!(placed.len() == CAPACITY || dropped.is_empty());
            // The dropped RAM is the highest, the store's piece aside.
            let end = dropped.first().map_or(u64::MAX, |p| p.0);
            assert_eq!(placer.ram_end(), end);
            assert!(placed.iter().all(|p| p.2 || p.0 < end));
            // The ranges the root server is told give each piece placed, at
            // its own place, and no more (K91).
            let told: Vec<_> = boot_ranges(ram, device, store, placer.ram_end()).collect();
            let given: Vec<_> = told
                .iter()
                .flat_map(|&(s, e, d)| split(s, e, d).map(move |(b, bits)| (b, bits, d)))
                .collect();
            assert_eq!(given, placed, "{gib} GiB");
        }
    }
    // Device pieces past the capacity are dropped too, and leave RAM none.
    let mut p = BootPlacer::new(None, 1, 2);
    assert_eq!(p.place(0, 12, false), Placement::Dropped);
    assert_eq!(p.place(0x1000, 12, true), Placement::Space);
    assert_eq!(p.place(0x2000, 12, true), Placement::Dropped);
    assert_eq!(p.ram_end(), 0);
}
