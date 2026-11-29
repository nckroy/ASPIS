// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interrupt calls' packed arguments: every reserved bit refused
//! (C13b).

use kirq::MAX_CORES;
use kirq::abi::{
    GetArgs, Invalid, MsiAllocArgs, decode_get, decode_msi_alloc, encode_get, encode_msi_alloc,
};
use kirq::intid::Intid;
use kirq::msi::Rid;

#[test]
fn get_args_reserved_bits_refused() {
    assert_eq!(
        decode_get(40, 1 | 3 << 8),
        Ok(GetArgs {
            intid: Intid(40),
            edge: true,
            core: 3
        })
    );
    for bit in 32..64 {
        assert_eq!(decode_get(40 | 1 << bit, 0), Err(Invalid), "x1 bit {bit}");
    }
    for bit in (1..8).chain(16..64) {
        assert_eq!(decode_get(40, 1 << bit), Err(Invalid), "x2 bit {bit}");
    }
}

#[test]
fn msi_alloc_args_reserved_bits_refused() {
    let ok = decode_msi_alloc(0x0000_0108, 3 | 0b101 << 32).unwrap();
    assert_eq!(ok.count, 3);
    assert_eq!(ok.cores, 0b101);
    assert_eq!(ok.rid.bus, 1);
    assert_eq!(ok.rid.device, 1);
    for bit in 32..64 {
        assert_eq!(
            decode_msi_alloc(1 << bit, 1 | 1 << 32),
            Err(Invalid),
            "x1 bit {bit}"
        );
    }
    // A count of 0 or 65, or past 32 bits.
    for count in [0u64, 65, 1 << 31] {
        assert_eq!(
            decode_msi_alloc(0, count | 1 << 32),
            Err(Invalid),
            "{count}"
        );
    }
    // Core-set bits at or past MAX_CORES, and an empty set.
    for core in MAX_CORES..32 {
        assert_eq!(
            decode_msi_alloc(0, 1 | 1 << (32 + core)),
            Err(Invalid),
            "core {core}"
        );
    }
    assert_eq!(decode_msi_alloc(0, 1), Err(Invalid));
}

#[test]
fn args_round_trip() {
    for intid in [32, 1019, 0, u32::MAX] {
        for edge in [false, true] {
            for core in [0, 7, 255] {
                let a = GetArgs {
                    intid: Intid(intid),
                    edge,
                    core,
                };
                let (x1, x2) = encode_get(a);
                assert_eq!(decode_get(x1, x2), Ok(a));
            }
        }
    }
    for w in [0, 0x0000_0108, 0xffff_ffff] {
        for count in [1, 3, 64] {
            for cores in [1u8, 0b1010, 0xff] {
                let a = MsiAllocArgs {
                    rid: Rid::from_word(w),
                    count,
                    cores,
                };
                let (x1, x2) = encode_msi_alloc(a);
                assert_eq!(decode_msi_alloc(x1, x2), Ok(a));
            }
        }
    }
}
