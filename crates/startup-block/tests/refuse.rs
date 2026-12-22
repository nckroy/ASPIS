// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every refusal, from the decoder or the writer, with at least one input
//! each; every kind is reached.

mod common;

use std::collections::HashSet;

use aspis_startup_block::{
    Block, Cap, Environment, Error, Id, Image, Library, MainThread, MemoryRange, PAGE, Piece,
    Prefix, RANGE_LIMIT, SelfRecord, Systype, Writer, fuzz, kind,
};
use common::*;

/// The minimum block's records: LIBRARY at 32, SELF at 56, ID at 136,
/// MAIN_THREAD at 192, IMAGE at 272; 312 octets.
const LIBRARY_AT: usize = 32;
const SELF_AT: usize = 56;
const MAIN_AT: usize = 192;
const IMAGE_AT: usize = 272;

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// The minimum block, changed by `f`, decoded.
#[track_caller]
fn mutated(f: impl FnOnce(&mut Vec<u8>)) -> Error {
    let mut b = minimum();
    f(&mut b);
    let e = Block::decode(&b).unwrap_err();
    // The fuzz entry refuses it the same way.
    assert_eq!(fuzz::decode(&b), Err(e));
    e
}

/// A block written with the required records and `extra`'s, or the
/// writer's refusal.
fn written(
    s: &SelfRecord,
    m: &MainThread,
    i: &Image,
    l: Library,
    extra: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(l)?;
    extra(&mut w)?;
    w.self_record(s)?;
    w.id(&Id::absent(0))?;
    w.main_thread(m)?;
    w.image(i)?;
    let n = w.finish()?.len;
    Ok(page[..n].to_vec())
}

#[track_caller]
/// The writer's refusal of a block with `s`, `m`, `i` and `l`.
fn writer_refuses(s: &SelfRecord, m: &MainThread, i: &Image, l: Library) -> Error {
    written(s, m, i, l, |_| Ok(())).unwrap_err()
}

/// The layout comment above matches the minimum block.
#[test]
fn the_minimum_layout() {
    let b = minimum();
    assert_eq!(b.len(), 312);
    for (at, ty) in [
        (LIBRARY_AT, kind::LIBRARY),
        (SELF_AT, kind::SELF),
        (136, kind::ID),
        (MAIN_AT, kind::MAIN_THREAD),
        (IMAGE_AT, kind::IMAGE),
    ] {
        assert_eq!(&b[at..at + 4], &ty.to_le_bytes());
    }
}

#[test]
fn every_kind_is_reached() {
    let mut seen = HashSet::new();
    let mut see = |e: Error, want: Error| {
        assert_eq!(e, want);
        seen.insert(e);
    };

    // The header.
    see(
        Block::decode(&minimum()[..20]).unwrap_err(),
        Error::Truncated,
    );
    see(
        Block::decode(&minimum()[..300]).unwrap_err(),
        Error::Truncated,
    );
    see(mutated(|b| b[0] = b'X'), Error::BadMagic);
    see(mutated(|b| b[8] = 2), Error::BadMajor);
    see(mutated(|b| b[12] = 40), Error::BadHeaderLength);
    see(mutated(|b| b[14] = 1), Error::BadFlags);
    see(mutated(|b| put32(b, 16, 24)), Error::BadTotalLength);
    see(mutated(|b| put32(b, 16, 4104)), Error::BadTotalLength);
    see(mutated(|b| put32(b, 16, 316)), Error::BadTotalLength);
    see(mutated(|b| b[20] += 1), Error::BadRecordCount);
    see(mutated(|b| b[24] = 1), Error::NonzeroReserved);
    see(mutated(|b| b[31] = 1), Error::NonzeroReserved);
    // Octets past the block.
    see(mutated(|b| b.push(1)), Error::NonzeroPadding);

    // Records' framing.
    see(
        mutated(|b| put32(b, LIBRARY_AT + 4, 4)),
        Error::BadRecordLength,
    );
    see(
        mutated(|b| put32(b, LIBRARY_AT + 4, 16)),
        Error::BadRecordLength,
    );
    see(
        mutated(|b| put32(b, LIBRARY_AT + 4, 0x1_0000)),
        Error::BadRecordLength,
    );
    see(mutated(|b| put32(b, LIBRARY_AT, 0)), Error::BadRecordType);
    see(mutated(|b| put32(b, IMAGE_AT, 3)), Error::OutOfOrder);
    see(
        mutated(|b| put32(b, IMAGE_AT, kind::MAIN_THREAD)),
        Error::Repeated,
    );
    see(
        mutated(|b| put32(b, IMAGE_AT, 0x8000_0010)),
        Error::UnknownCritical,
    );
    // IMAGE turned into an unknown record: IMAGE is missing.
    see(
        mutated(|b| put32(b, IMAGE_AT, UNKNOWN_TYPE)),
        Error::Missing,
    );
    // A record's padding: an unknown record of 3 octets, padded to 8.
    let mut u = written(&child_self(), &main_thread(), &image(), library(), |_| {
        Ok(())
    })
    .unwrap();
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    let b = Block::decode(&u).unwrap();
    b.write_known(&mut w).unwrap();
    w.record(UNKNOWN_TYPE, &[1, 2, 3]).unwrap();
    let n = w.finish().unwrap().len;
    u = page[..n].to_vec();
    assert_eq!(fuzz::decode(&u), Ok(()));
    let last = u.len() - 1;
    u[last] = 9;
    see(Block::decode(&u).unwrap_err(), Error::NonzeroPadding);
    see(mutated(|b| b[SELF_AT + 8 + 10] = 1), Error::NonzeroReserved);
    // The ID's present word, 0 or 1.
    see(mutated(|b| b[136 + 8] = 2), Error::BadId);
    see(mutated(|b| b[136 + 8 + 7] = 1), Error::BadId);

    // CAPS.
    let mut max = maximum();
    let caps_at = 32 + 24 + 8;
    let entry = |i: usize| caps_at + 8 + i * 48;
    let max0 = max.clone();
    max[entry(1) + 9] = b'X';
    see(Block::decode(&max).unwrap_err(), Error::BadName);
    max = max0.clone();
    max[entry(1) + 8] = 0;
    see(Block::decode(&max).unwrap_err(), Error::BadName);
    max = max0.clone();
    max[entry(1) + 8] = 33;
    see(Block::decode(&max).unwrap_err(), Error::BadName);
    max = max0.clone();
    // Entry 1's name made entry 0's.
    let name0 = max[entry(0) + 9..entry(0) + 41].to_vec();
    max[entry(1) + 9..entry(1) + 41].copy_from_slice(&name0);
    see(Block::decode(&max).unwrap_err(), Error::DuplicateName);
    max = max0.clone();
    max[entry(2) + 41] = 1;
    see(Block::decode(&max).unwrap_err(), Error::NonzeroReserved);
    max = max0.clone();
    put64(&mut max, entry(3), 0);
    see(Block::decode(&max).unwrap_err(), Error::ZeroAddress);
    max = max0.clone();
    max[caps_at + 4] = 1;
    see(Block::decode(&max).unwrap_err(), Error::NonzeroReserved);
    max = max0.clone();
    max[caps_at] = 65;
    see(Block::decode(&max).unwrap_err(), Error::TooManyCaps);
    // A short name with octets after it.
    let short = written(&child_self(), &main_thread(), &image(), library(), |w| {
        w.caps([Cap {
            address: 16,
            name: b"log",
        }])
    })
    .unwrap();
    let mut s = short.clone();
    s[caps_at + 8 + 9 + 3] = b'x';
    see(Block::decode(&s).unwrap_err(), Error::NonzeroPadding);

    // UNTYPED.
    let mut root = root_server();
    let at = root
        .windows(4)
        .enumerate()
        .skip(32)
        .step_by(8)
        .find(|(_, w)| *w == kind::UNTYPED.to_le_bytes())
        .unwrap()
        .0
        + 8;
    let root0 = root.clone();
    root[at + 8..at + 12].copy_from_slice(&2049u32.to_le_bytes());
    see(Block::decode(&root).unwrap_err(), Error::TooManyPieces);
    root = root0.clone();
    root[at + 16] = 11;
    see(Block::decode(&root).unwrap_err(), Error::BadPiece);
    root = root0.clone();
    root[at + 16] = 48;
    see(Block::decode(&root).unwrap_err(), Error::BadPiece);
    root = root0.clone();
    root[at + 16] = 0x40 | 12;
    see(Block::decode(&root).unwrap_err(), Error::BadPiece);
    root = root0.clone();
    put64(&mut root, at, 0);
    see(Block::decode(&root).unwrap_err(), Error::ZeroAddress);
    root = root0.clone();
    put64(&mut root, at, u64::MAX - 5);
    see(Block::decode(&root).unwrap_err(), Error::BadRange);
    root = root0.clone();
    root[at + 12] = 1;
    see(Block::decode(&root).unwrap_err(), Error::NonzeroReserved);

    // RANGES, REQUEST_ID_PREFIX and CPU_FEATURES (1.1).
    let ranged = ranges();
    let ranges_at = record_payload(&ranged, kind::RANGES);
    let entry = |i: usize| ranges_at + 8 + 16 * i;
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = ranged.clone();
        f(&mut b);
        let e = Block::decode(&b).unwrap_err();
        assert_eq!(fuzz::decode(&b), Err(e));
        e
    };
    see(bad(&|b| put32(b, ranges_at, 49)), Error::TooManyRanges);
    see(bad(&|b| put32(b, ranges_at, 2)), Error::BadRecordLength);
    see(bad(&|b| put32(b, ranges_at, 4)), Error::BadRecordLength);
    see(bad(&|b| b[ranges_at + 4] = 1), Error::NonzeroReserved);
    // None at all: the record cut to its head.
    see(
        bad(&|b| {
            b.truncate(ranges_at + 8);
            put32(b, ranges_at, 0);
            put32(b, ranges_at - 4, 16);
            let n = b.len() as u32;
            put32(b, 16, n);
        }),
        Error::BadRanges,
    );
    // Unaligned: the base past its device bit, and the size.
    see(bad(&|b| b[entry(0)] = 2), Error::BadRanges);
    see(bad(&|b| b[entry(0) + 1] = 8), Error::BadRanges);
    see(bad(&|b| b[entry(1) + 8] = 1), Error::BadRanges);
    // Empty; past 2^48; past 2^64.
    see(bad(&|b| put64(b, entry(1) + 8, 0)), Error::BadRanges);
    see(
        bad(&|b| put64(b, entry(2), (1 << 48) | 1)),
        Error::BadRanges,
    );
    see(bad(&|b| put64(b, entry(2) + 8, 1 << 48)), Error::BadRanges);
    see(bad(&|b| put64(b, entry(2) + 8, !0xfff)), Error::BadRanges);
    // Overlapping by a page; descending; RAM after device memory.
    see(
        bad(&|b| put64(b, entry(0) + 8, 0x20_1000)),
        Error::BadRanges,
    );
    see(bad(&|b| put64(b, entry(1), 0x3000_0000)), Error::BadRanges);
    see(
        bad(&|b| put64(b, entry(0), 0x0700_0000 | 1)),
        Error::BadRanges,
    );
    for (b, ty) in [
        (request_id_prefix(), kind::REQUEST_ID_PREFIX),
        (cpu_features(), kind::CPU_FEATURES),
    ] {
        let at = record_payload(&b, ty);
        // A shorter payload, still padded to the same total.
        let mut short = b.clone();
        put32(&mut short, at - 4, 15);
        short[at + 7] = 0;
        see(Block::decode(&short).unwrap_err(), Error::BadRecordLength);
        // The record twice.
        let mut twice = b.clone();
        twice.extend_from_slice(&b[at - 8..]);
        let n = twice.len() as u32;
        put32(&mut twice, 16, n);
        twice[20] += 1;
        see(Block::decode(&twice).unwrap_err(), Error::Repeated);
    }

    // SELF, through the writer, which makes the decoder's checks.
    let (m, i, l) = (main_thread(), image(), library());
    let bad = |f: fn(&mut SelfRecord)| {
        let mut s = child_self();
        f(&mut s);
        writer_refuses(&s, &m, &i, l)
    };
    see(bad(|s| s.radix = 0), Error::BadSelf);
    see(bad(|s| s.guard_size = 57), Error::BadSelf);
    see(
        bad(|s| {
            s.guard_size = 4;
            s.guard = 16
        }),
        Error::BadSelf,
    );
    see(bad(|s| s.first_free = 256), Error::BadSelf);
    see(bad(|s| s.root_cnode = 0), Error::ZeroAddress);
    // The main scheduling context is required (K64): only the fault
    // endpoint and the manager session may be 0.
    see(bad(|s| s.main_sc = 0), Error::ZeroAddress);
    see(bad(|s| s.first_free = 0), Error::ZeroAddress);
    // The root server's first free slot must be a root slot itself.
    let mut r = root_self();
    r.first_free = (35 << 7) | 1;
    see(writer_refuses(&r, &m, &i, l), Error::BadSelf);
    // And the decoder agrees.
    see(mutated(|b| b[SELF_AT + 8 + 8] = 0), Error::BadSelf);

    // MAIN_THREAD.
    let s = child_self();
    let bad = |f: fn(&mut MainThread)| {
        let mut m = main_thread();
        f(&mut m);
        writer_refuses(&s, &m, &i, l)
    };
    see(bad(|m| m.stack_size = 0), Error::BadMainThread);
    see(bad(|m| m.stack_base += 8), Error::Misaligned);
    see(bad(|m| m.thread_pointer += 8), Error::Misaligned);
    see(bad(|m| m.ipc_buffer = 0), Error::ZeroAddress);
    see(bad(|m| m.stack_base = !0xfff), Error::BadMainThread);
    see(
        bad(|m| {
            m.tls_template = 0x40_1000;
            m.tls_filesz = 9;
            m.tls_memsz = 8;
            m.tls_align = 8
        }),
        Error::BadMainThread,
    );
    see(
        bad(|m| {
            m.tls_template = 0x40_1000;
            m.tls_memsz = 8;
            m.tls_align = 3
        }),
        Error::BadMainThread,
    );
    see(bad(|m| m.tls_memsz = 8), Error::ZeroAddress);
    see(
        bad(|m| {
            m.tls_template = 0x40_1000;
            m.tls_memsz = 8;
            m.tls_align = 1 << 20
        }),
        Error::Misaligned,
    );
    see(
        mutated(|b| put64(b, MAIN_AT + 8 + 8, 0)),
        Error::BadMainThread,
    );

    // IMAGE.
    let bad = |f: fn(&mut Image)| {
        let mut i = image();
        f(&mut i);
        writer_refuses(&s, &m, &i, l)
    };
    see(bad(|i| i.phnum = 0), Error::BadImage);
    see(bad(|i| i.phdrs = 0), Error::BadImage);
    see(bad(|i| i.phnum = u64::MAX), Error::BadImage);
    see(bad(|i| i.base = 0), Error::ZeroAddress);
    see(bad(|i| i.base = 0x40_0800), Error::Misaligned);
    see(mutated(|b| put64(b, IMAGE_AT + 8, 0)), Error::ZeroAddress);

    // LIBRARY and ENVIRONMENT.
    let i = image();
    let bad_l = |l: Library| writer_refuses(&s, &m, &i, l);
    see(
        bad_l(Library {
            base: 0,
            size: 4096,
        }),
        Error::ZeroAddress,
    );
    see(
        bad_l(Library {
            base: 0x1000,
            size: 0,
        }),
        Error::BadRange,
    );
    see(
        bad_l(Library {
            base: 0x1800,
            size: 4096,
        }),
        Error::Misaligned,
    );
    see(
        bad_l(Library {
            base: !0xfff,
            size: 0x2000,
        }),
        Error::BadRange,
    );
    see(mutated(|b| put64(b, LIBRARY_AT + 8, 0)), Error::ZeroAddress);
    let env = |e: Environment| {
        written(&s, &m, &i, l, |w| {
            w.caps([])?;
            w.memory_endpoint(8)?;
            Ok(())
        })
        .and_then(|_| {
            let mut page = [0u8; PAGE];
            let mut w = Writer::new(&mut page);
            w.library(l)?;
            w.self_record(&s)?;
            w.environment(e)
        })
        .unwrap_err()
    };
    see(
        env(Environment {
            address: 0,
            length: 1,
        }),
        Error::ZeroAddress,
    );
    see(
        env(Environment {
            address: 0x1000,
            length: 0,
        }),
        Error::BadRange,
    );
    see(
        env(Environment {
            address: 0x1001,
            length: 1,
        }),
        Error::Misaligned,
    );

    // The writer's own refusals.
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    see(w.memory_endpoint(0).unwrap_err(), Error::ZeroAddress);
    w.self_record(&s).unwrap();
    see(w.library(l).unwrap_err(), Error::WriteOrder);
    see(w.record(5, &[]).unwrap_err(), Error::WriteOrder);
    see(
        w.record(0x8000_0020, &[]).unwrap_err(),
        Error::UnknownCritical,
    );
    see(
        w.caps([Cap {
            address: 1,
            name: b"a",
        }])
        .unwrap_err(),
        Error::WriteOrder,
    );
    see(
        w.untyped(
            80,
            (0..2049).map(|_| Piece {
                bits: 12,
                device: false,
            }),
        )
        .unwrap_err(),
        Error::TooManyPieces,
    );
    see(
        w.untyped(
            80,
            [
                Piece {
                    bits: 12,
                    device: false,
                },
                Piece {
                    bits: 9,
                    device: false,
                },
            ]
            .into_iter(),
        )
        .unwrap_err(),
        Error::BadPiece,
    );
    // The refusal took the record back: UNTYPED can be written after all.
    w.untyped(
        80,
        [Piece {
            bits: 12,
            device: true,
        }]
        .into_iter(),
    )
    .unwrap();
    see(w.finish().unwrap_err(), Error::Missing);
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(l).unwrap();
    see(
        w.caps([
            Cap {
                address: 1,
                name: b"log",
            },
            Cap {
                address: 2,
                name: b"log",
            },
        ])
        .unwrap_err(),
        Error::DuplicateName,
    );
    see(
        w.caps([Cap {
            address: 1,
            name: b"self",
        }])
        .unwrap_err(),
        Error::BadName,
    );
    see(
        w.caps([Cap {
            address: 0,
            name: b"log",
        }])
        .unwrap_err(),
        Error::ZeroAddress,
    );
    let names: Vec<String> = (0..64).map(long_name).collect();
    w.caps(names.iter().map(|n| Cap {
        address: 9,
        name: n.as_bytes(),
    }))
    .unwrap();
    w.self_record(&s).unwrap();
    see(
        w.untyped(
            80,
            (0..2048).map(|_| Piece {
                bits: 12,
                device: false,
            }),
        )
        .unwrap_err(),
        Error::TooLarge,
    );
    see(w.record(20, &[0; 1024]).unwrap_err(), Error::TooLarge);
    // RANGES: the decoder's checks, then the room.
    w.id(&Id::absent(0)).unwrap();
    w.main_thread(&m).unwrap();
    w.image(&image()).unwrap();
    let one = |base, size| {
        [MemoryRange {
            base,
            size,
            device: false,
        }]
    };
    see(w.ranges([]).unwrap_err(), Error::BadRanges);
    see(w.ranges(one(1, 4096)).unwrap_err(), Error::BadRanges);
    see(w.ranges(one(0x1000, 0)).unwrap_err(), Error::BadRanges);
    see(w.ranges(one(1 << 48, 4096)).unwrap_err(), Error::BadRanges);
    see(
        w.ranges(some_ranges(4).chain(some_ranges(1))).unwrap_err(),
        Error::BadRanges,
    );
    see(w.ranges(some_ranges(48)).unwrap_err(), Error::TooLarge);
    // Each refusal took the record back.
    w.ranges(some_ranges(8)).unwrap();
    see(w.ranges(some_ranges(1)).unwrap_err(), Error::WriteOrder);
    see(w.request_prefix([0; 8]).unwrap_err(), Error::WriteOrder);
    w.cpu_features(1).unwrap();
    see(w.cpu_features(1).unwrap_err(), Error::WriteOrder);
    see(w.record(kind::RANGES, &[]).unwrap_err(), Error::WriteOrder);
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    see(w.ranges(some_ranges(49)).unwrap_err(), Error::TooManyRanges);
    w.ranges(some_ranges(48)).unwrap();

    // NAMESPACE (1.2). The golden block has `/` and `//`, both of capability
    // 1, and `/tmp`, of capability 2, the last.
    let named = namespace();
    let at = record_payload(&named, kind::NAMESPACE);
    let entry = |i: usize| at + 8 + 56 * i;
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = named.clone();
        f(&mut b);
        let e = Block::decode(&b).unwrap_err();
        assert_eq!(fuzz::decode(&b), Err(e));
        e
    };
    // An entry's prefix, zero past its length.
    let path = |b: &mut Vec<u8>, i: usize, path: &[u8]| {
        b[entry(i) + 2] = path.len() as u8;
        b[entry(i) + 8..entry(i) + 56].fill(0);
        b[entry(i) + 8..][..path.len()].copy_from_slice(path);
    };
    see(bad(&|b| put32(b, at, 9)), Error::TooManyPrefixes);
    see(bad(&|b| put32(b, at, u32::MAX)), Error::TooManyPrefixes);
    see(bad(&|b| put32(b, at, 2)), Error::BadRecordLength);
    see(bad(&|b| put32(b, at, 4)), Error::BadRecordLength);
    for i in 5..8 {
        see(bad(&|b| b[at + i] = 1), Error::NonzeroReserved);
    }
    see(bad(&|b| b[at + 4] = 3), Error::BadNamespace);
    see(bad(&|b| b[at + 4] = 0xff), Error::BadNamespace);
    // None at all: the record cut to its head.
    see(
        bad(&|b| {
            b.truncate(at + 8);
            put32(b, at, 0);
            put32(b, at - 4, 16);
            let n = b.len() as u32;
            put32(b, 16, n);
        }),
        Error::BadNamespace,
    );
    for i in 0..3 {
        for flag in 1..8 {
            see(
                bad(&|b| b[entry(i) + 1] |= 1 << flag),
                Error::NonzeroReserved,
            );
        }
        for r in 3..8 {
            see(bad(&|b| b[entry(i) + r] = 1), Error::NonzeroReserved);
        }
        see(bad(&|b| b[entry(i) + 2] = 49), Error::BadPrefix);
        see(bad(&|b| b[entry(i) + 2] = 0xff), Error::BadPrefix);
        see(bad(&|b| b[entry(i) + 55] = b'x'), Error::NonzeroPadding);
        see(bad(&|b| path(b, i, b"")), Error::BadPrefix);
        see(bad(&|b| path(b, i, b"tmp")), Error::BadPrefix);
        see(bad(&|b| path(b, i, b"/tmp/")), Error::BadPrefix);
        see(bad(&|b| path(b, i, b"/a/../tmp")), Error::BadPrefix);
        see(bad(&|b| path(b, i, b"///")), Error::BadPrefix);
        // A length past the name takes in its zeros.
        see(bad(&|b| b[entry(i) + 2] += 1), Error::BadPrefix);
        see(bad(&|b| b[entry(i)] = 3), Error::BadPrefixCap);
        see(bad(&|b| b[entry(i)] = 0xff), Error::BadPrefixCap);
    }
    see(bad(&|b| path(b, 1, b"/")), Error::PrefixOrder);
    see(bad(&|b| path(b, 2, b"/")), Error::PrefixOrder);
    see(bad(&|b| path(b, 1, b"/tmp")), Error::PrefixOrder);
    see(bad(&|b| path(b, 1, b"/tmp/a")), Error::PrefixOrder);
    // No CAPS, so no capability to name.
    let start = SELF_AT;
    see(
        bad(&|b| {
            let len = u32::from_le_bytes(b[start + 4..start + 8].try_into().unwrap());
            b.drain(start..start + len as usize);
            let n = b.len() as u32;
            put32(b, 16, n);
            b[20] -= 1;
        }),
        Error::BadPrefixCap,
    );

    // The writer: the decoder's checks, then the room.
    let prefix = |path, cap| Prefix {
        path,
        cap,
        grant: false,
    };
    let caps = [Cap {
        address: 16,
        name: b"names",
    }];
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(library()).unwrap();
    // Before CAPS, there is nothing to name.
    see(
        w.namespace(None, [prefix(b"/", 0)]).unwrap_err(),
        Error::BadPrefixCap,
    );
    w.caps(caps).unwrap();
    w.self_record(&child_self()).unwrap();
    w.id(&Id::absent(0)).unwrap();
    w.main_thread(&m).unwrap();
    w.image(&image()).unwrap();
    see(w.namespace(None, []).unwrap_err(), Error::BadNamespace);
    for path in [&b""[..], b"tmp", b"/tmp/", b"/..", b"/a\0", &[b'/'; 49]] {
        let e = w.namespace(None, [prefix(path, 0)]).unwrap_err();
        see(e, Error::BadPrefix);
    }
    let e = w.namespace(None, [prefix(b"/", 1)]).unwrap_err();
    see(e, Error::BadPrefixCap);
    for two in [[&b"/tmp"[..], b"/"], [b"/", b"/"]] {
        let e = w.namespace(None, two.map(|p| prefix(p, 0))).unwrap_err();
        see(e, Error::PrefixOrder);
    }
    let paths: Vec<String> = (0..9).map(long_prefix).collect();
    let nine = paths.iter().map(|p| prefix(p.as_bytes(), 0));
    let e = w.namespace(None, nine.clone()).unwrap_err();
    see(e, Error::TooManyPrefixes);
    w.namespace(Some(Systype::Native), nine.clone().take(8))
        .unwrap();
    see(
        w.namespace(None, nine.clone().take(1)).unwrap_err(),
        Error::WriteOrder,
    );
    see(
        w.record(kind::NAMESPACE, &[]).unwrap_err(),
        Error::WriteOrder,
    );
    // The most capabilities, and an eighth prefix that has no room: no order
    // of records leaves less, so the pieces take what a spawner's never do.
    let names: Vec<String> = (0..64).map(long_name).collect();
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.caps(names.iter().map(|n| Cap {
        address: 16,
        name: n.as_bytes(),
    }))
    .unwrap();
    let pieces = |n| {
        (0..n).map(|_| Piece {
            bits: 12,
            device: false,
        })
    };
    // 3,088 octets are taken; 536 more leave 440, which seven prefixes'
    // 408 fit and eight's 464 don't.
    w.untyped(80, pieces(536 - 24)).unwrap();
    let e = w.namespace(None, nine.clone().take(8)).unwrap_err();
    see(e, Error::TooLarge);
    w.namespace(None, nine.take(7)).unwrap();

    let missing: Vec<&str> = Error::ALL
        .iter()
        .filter(|e| !seen.contains(e))
        .map(|e| e.name())
        .collect();
    assert!(missing.is_empty(), "never reached: {missing:?}");
}

#[test]
fn kinds_have_distinct_names() {
    let names: HashSet<&str> = Error::ALL.iter().map(|e| e.name()).collect();
    assert_eq!(names.len(), Error::ALL.len());
}

/// A CAPS, UNTYPED, RANGES or NAMESPACE payload too short for its reserved
/// field is a length error, not a reserved one: the minimum block with a record inserted
/// raw, its count 0 and nothing after it.
#[test]
fn a_head_too_short_for_its_reserved_field_is_a_length_error() {
    // (where, kind, payload length): CAPS after LIBRARY, UNTYPED after
    // SELF, RANGES and NAMESPACE after IMAGE.
    for (at, ty, len) in [
        (SELF_AT, kind::CAPS, 4usize),
        (136, kind::UNTYPED, 12),
        (312, kind::RANGES, 4),
        (312, kind::NAMESPACE, 4),
        (312, kind::NAMESPACE, 7),
    ] {
        let mut b = minimum();
        let padded = (8 + len).next_multiple_of(8);
        let mut r = vec![0u8; padded];
        put32(&mut r, 0, ty);
        put32(&mut r, 4, (8 + len) as u32);
        b.splice(at..at, r);
        let total = u32::from_le_bytes(b[16..20].try_into().unwrap()) + padded as u32;
        put32(&mut b, 16, total);
        b[20] += 1;
        assert_eq!(
            Block::decode(&b).unwrap_err(),
            Error::BadRecordLength,
            "{ty}"
        );
        assert_eq!(fuzz::decode(&b), Err(Error::BadRecordLength));
    }
}

#[test]
fn a_refused_ranges_record_leaves_nothing_behind() {
    // `Writer`'s promise: a refusal leaves the page as it was, so a block
    // finished after one decodes. Each refusal comes once some entries are
    // in the page, and what follows takes less room than they did.
    let page_u64 = PAGE as u64;
    let past_the_limit = MemoryRange {
        base: 1 << 48,
        size: page_u64,
        device: true,
    };
    type Fill<'a> = &'a dyn Fn(&mut Writer<'_>) -> Result<(), Error>;
    let none: Fill = &|_| Ok(());
    // 2048 pieces leave no room for 48 ranges after the other records.
    let full: Fill = &|w| {
        w.untyped(
            80,
            (0..2048).map(|_| Piece {
                bits: 12,
                device: false,
            }),
        )
    };
    let caps: Fill = &|w| {
        let names: Vec<String> = (0..20).map(long_name).collect();
        w.caps(names.iter().map(|n| Cap {
            address: 16,
            name: n.as_bytes(),
        }))
    };
    let cases: [(Fill, Fill, Vec<MemoryRange>, Error); 3] = [
        (none, none, some_ranges(49).collect(), Error::TooManyRanges),
        (
            none,
            none,
            some_ranges(8).chain([past_the_limit]).collect(),
            Error::BadRanges,
        ),
        (caps, full, some_ranges(48).collect(), Error::TooLarge),
    ];
    for (first, second, ranges, want) in cases {
        let block = |refused: bool| {
            let mut page = [0u8; PAGE];
            let mut w = Writer::new(&mut page);
            w.library(library()).unwrap();
            first(&mut w).unwrap();
            w.self_record(&child_self()).unwrap();
            second(&mut w).unwrap();
            w.id(&Id::absent(0)).unwrap();
            w.main_thread(&main_thread()).unwrap();
            w.image(&image()).unwrap();
            if refused {
                assert_eq!(w.ranges(ranges.iter().copied()), Err(want));
            }
            w.cpu_features(1).unwrap();
            w.finish().unwrap();
            page
        };
        // The whole page, past the block's end too.
        let page = block(true);
        let got = Block::decode(&page).map(|b| b.cpu_features);
        assert_eq!(got, Ok(Some(1)), "{want:?}");
        assert_eq!(page, block(false), "{want:?}");
    }
}

#[test]
fn a_range_may_end_at_the_limit_and_not_past_it() {
    let page_u64 = PAGE as u64;
    let with = |size: u64| {
        let mut page = [0u8; PAGE];
        let mut w = Writer::new(&mut page);
        w.library(library()).unwrap();
        w.self_record(&child_self()).unwrap();
        w.id(&Id::absent(0)).unwrap();
        w.main_thread(&main_thread()).unwrap();
        w.image(&image()).unwrap();
        w.ranges([MemoryRange {
            base: RANGE_LIMIT - page_u64,
            size,
            device: true,
        }])?;
        w.finish().map(|_| page)
    };
    let page = with(page_u64).unwrap();
    let last = Block::decode(&page)
        .unwrap()
        .ranges
        .unwrap()
        .iter()
        .last()
        .unwrap();
    assert_eq!((last.end(), last.device), (RANGE_LIMIT, true));
    assert_eq!(with(2 * page_u64), Err(Error::BadRanges));
}

#[test]
fn a_refused_namespace_leaves_nothing_behind() {
    // As for RANGES: each refusal comes once entries are in the page.
    let paths: Vec<String> = (0..9).map(long_prefix).collect();
    let prefix = |i: usize, cap| Prefix {
        path: paths[i].as_bytes(),
        cap,
        grant: true,
    };
    let cases = [
        (
            (0..9).map(|i| prefix(i, 0)).collect(),
            Error::TooManyPrefixes,
        ),
        (vec![prefix(0, 0), prefix(1, 1)], Error::BadPrefixCap),
        (vec![prefix(1, 0), prefix(0, 0)], Error::PrefixOrder),
    ];
    for (prefixes, want) in cases {
        let block = |refused: bool| {
            let mut page = [0u8; PAGE];
            let mut w = Writer::new(&mut page);
            w.library(library()).unwrap();
            w.caps([Cap {
                address: 16,
                name: b"names",
            }])
            .unwrap();
            w.self_record(&child_self()).unwrap();
            w.id(&Id::absent(0)).unwrap();
            w.main_thread(&main_thread()).unwrap();
            w.image(&image()).unwrap();
            if refused {
                let r = w.namespace(Some(Systype::Posix), prefixes.iter().copied());
                assert_eq!(r, Err(want));
            }
            w.finish().unwrap();
            page
        };
        // The whole page, past the block's end too.
        let page = block(true);
        assert!(Block::decode(&page).unwrap().namespace.is_none());
        assert_eq!(page, block(false), "{want:?}");
    }
}
