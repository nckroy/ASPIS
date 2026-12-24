// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ceremony's disk: what is written reads back, and nothing else reads.

mod common;

use aspis_ceremony::{
    disk::{Area, Body, DiskError, HEADER, RECOVERY_KEY, RecoveryKey, SECTOR, digest, read, write},
    types,
};
use aspis_crypto::hash::sha3_256;
use common::{Broken, MemDisk, SECTORS};
use idl_rt::view::{Array, Bytes, Seq, Str};

/// **A TEST key.** It protects nothing.
const TEST_KEY: [u8; RECOVERY_KEY] = *b"TEST recovery key, not a secret!";

type Failure = DiskError<Broken>;

fn answers() -> types::Answers<'static> {
    types::Answers {
        session: None,
        name: Some(types::NameAnswer {
            facts: Bytes::Borrowed(b"facts"),
            domain: Str::Borrowed("realm.test"),
            again: Str::Borrowed("realm.test"),
        }),
        time: None,
        administrator: None,
        number: None,
        leftovers: None,
        file: None,
        before: None,
    }
}

fn results<'a>(files: &'a [types::File], octets: &'a [u8]) -> types::Results<'a> {
    types::Results {
        kind: types::SessionKind::Found,
        realm: [1; 32],
        domain: Str::Borrowed("realm.test"),
        node: [2; 32],
        administrator: Some([3; 32]),
        administrators: Some([4; 32]),
        service: Some([5; 32]),
        fingerprint: Array(Seq::Slice(&[6; 32])),
        epoch: 1,
        crl_number: 1,
        root: Bytes::Borrowed(b"root"),
        files: Seq::Slice(files),
        octets: Bytes::Borrowed(octets),
    }
}

/// A header by hand, from the comments of `aspis.ceremony.record`.
fn header(magic: &[u8; 8], format: u16, length: u32, hash: [u8; 32]) -> Vec<u8> {
    let out = [
        &magic[..],
        &format.to_be_bytes(),
        &length.to_be_bytes(),
        &hash,
    ]
    .concat();
    assert_eq!(out.len(), HEADER);
    out
}

/// A disk whose `area` holds these octets from its start.
fn holding(area: Area, octets: &[u8]) -> MemDisk {
    let mut disk = MemDisk::new();
    let at = area.first() as usize * SECTOR;
    disk.octets[at..at + octets.len()].copy_from_slice(octets);
    disk
}

/// A disk whose `area` holds this body with a right header.
fn with_body(area: Area, body: &[u8]) -> MemDisk {
    let head = header(area.magic(), 1, body.len() as u32, sha3_256(body));
    holding(area, &[&head, body].concat())
}

fn refused(disk: &mut MemDisk, area: Area) -> Failure {
    read(disk, area).expect_err("this must be refused")
}

#[test]
fn the_areas_are_where_the_format_says() {
    let all: Vec<_> = Area::ALL
        .iter()
        .map(|a| (a.magic(), a.first(), a.sectors()))
        .collect();
    assert_eq!(
        all,
        [
            (b"ASPISCEA", 0, 128),
            (b"ASPISCEK", 128, 8),
            (b"ASPISCEY", 136, 1),
            (b"ASPISCER", 256, 512),
        ]
    );
    // None reaches into the next one.
    for pair in all.windows(2) {
        assert!(pair[0].1 + pair[0].2 <= pair[1].1);
    }
    assert_eq!(SECTORS, 256 + 512);
}

#[test]
fn an_empty_area_holds_nothing() {
    let mut disk = MemDisk::new();
    for area in Area::ALL {
        assert!(read(&mut disk, area).unwrap().is_none());
        assert_eq!(digest(&mut disk, area).unwrap(), None);
    }
}

#[test]
fn what_is_written_is_what_the_format_says_and_reads_back() {
    let mut disk = MemDisk::new();
    let key = RecoveryKey::copied(&TEST_KEY).unwrap();
    let octets = [7; 5_000];
    let files = [types::File {
        kind: types::FileKind::CRL,
        length: 5_000,
    }];
    let bodies = [
        Body::of_answers(&answers()).unwrap(),
        Body::of_file(&[9; 2_899]),
        Body::of_recovery_key(&key).unwrap(),
        Body::of_results(&results(&files, &octets)).unwrap(),
    ];
    for (area, body) in Area::ALL.into_iter().zip(&bodies) {
        write(&mut disk, area, body).unwrap();
        assert_eq!(disk.octets, {
            let mut want = disk.clone();
            let hand = with_body(area, body.octets());
            let at = area.first() as usize * SECTOR;
            let end = at + area.sectors() as usize * SECTOR;
            want.octets[at..end].copy_from_slice(&hand.octets[at..end]);
            want.octets
        });
        // The header is written last.
        assert_eq!(*disk.written.last().unwrap(), area.first());
    }
    for (area, body) in Area::ALL.into_iter().zip(&bodies) {
        let found = read(&mut disk, area).unwrap().unwrap();
        assert_eq!(found.octets(), body.octets());
    }
    let found = read(&mut disk, Area::Answers).unwrap().unwrap();
    assert_eq!(found.as_answers(), Some(answers()));
    let found = read(&mut disk, Area::Results).unwrap().unwrap();
    assert_eq!(found.as_results(), Some(results(&files, &octets)));
    let found = read(&mut disk, Area::RecoveryKey).unwrap().unwrap();
    assert_eq!(*found.as_recovery_key().unwrap().octets(), TEST_KEY);
}

/// Bodies whose ends are on, before and after the end of a sector, and the
/// longest.
#[test]
fn every_length_reads_back() {
    let most = Area::RootFile.capacity();
    let first = SECTOR - HEADER;
    let ends = [first, first + SECTOR, first + 2 * SECTOR, most];
    for length in ends
        .into_iter()
        .flat_map(|n| [n - 1, n, n + 1])
        .chain([1, 2])
    {
        let file: Vec<_> = (0..length).map(|i| (i % 251) as u8 + 1).collect();
        let mut disk = MemDisk::new();
        let written = write(&mut disk, Area::RootFile, &Body::of_file(&file));
        if length > most {
            assert_eq!(written, Err(DiskError::Length));
            assert!(disk.written.is_empty());
            continue;
        }
        written.unwrap();
        let found = read(&mut disk, Area::RootFile).unwrap().unwrap();
        assert_eq!(found.octets(), file, "{length}");
    }
    // An empty one can't be told from none.
    let empty = Body::of_file(&[]);
    let written = write(&mut MemDisk::new(), Area::RootFile, &empty);
    assert_eq!(written, Err(DiskError::Length));
}

/// The longest results: every file as long as they may be together.
#[test]
fn the_longest_results_fit() {
    let octets = vec![1; 98_304];
    let root = [1; 3_898];
    let domain = common::longest_name();
    let kinds: Vec<_> = (1..=8)
        .map(|n| types::File {
            kind: types::FileKind(n),
            length: 12_288,
        })
        .collect();
    let longest = types::Results {
        domain: Str::Borrowed(&domain),
        root: Bytes::Borrowed(&root),
        ..results(&kinds, &octets)
    };
    let body = Body::of_results(&longest).unwrap();
    assert!(body.octets().len() <= Area::Results.capacity());
    let mut disk = MemDisk::new();
    write(&mut disk, Area::Results, &body).unwrap();
    let found = read(&mut disk, Area::Results).unwrap().unwrap();
    assert_eq!(found.as_results(), Some(longest));
}

/// The kinds are the authorization service's, whose list is open. So this
/// reader refuses what it doesn't know, and what a list can't be.
#[test]
fn results_with_an_unknown_or_repeated_file_are_refused() {
    let octets = [7; 10];
    let read_back = |list: &[(u8, u32)]| {
        let files: Vec<_> = list
            .iter()
            .map(|(kind, length)| types::File {
                kind: types::FileKind(*kind),
                length: *length,
            })
            .collect();
        let body = Body::of_results(&results(&files, &octets)).unwrap();
        let written = write(&mut MemDisk::new(), Area::Results, &body);
        let found = read(&mut with_body(Area::Results, body.octets()), Area::Results);
        assert_eq!(written.is_ok(), found.is_ok());
        found.map(|_| ())
    };
    assert_eq!(read_back(&[(1, 4), (8, 6)]), Ok(()));
    // The order is the writer's.
    assert_eq!(read_back(&[(6, 4), (2, 6)]), Ok(()));
    for list in [
        &[(0, 10)][..],
        &[(9, 10)],
        &[(255, 10)],
        &[(1, 4), (1, 6)],
        &[(6, 4), (2, 1), (6, 5)],
        // Lengths that don't use the octets up.
        &[(1, 9)],
        &[(1, 11)],
        &[(1, u32::MAX), (2, 11)],
        &[],
    ] {
        assert_eq!(read_back(list), Err(DiskError::Body), "{list:?}");
    }
}

#[test]
fn each_flipped_bit_of_a_header_is_refused() {
    for area in Area::ALL {
        let body = match area {
            Area::Answers => Body::of_answers(&answers()).unwrap(),
            Area::RootFile => Body::of_file(&[9; 700]),
            Area::RecoveryKey => {
                Body::of_recovery_key(&RecoveryKey::copied(&TEST_KEY).unwrap()).unwrap()
            }
            Area::Results => Body::of_results(&results(&[], &[])).unwrap(),
        };
        let mut good = MemDisk::new();
        write(&mut good, area, &body).unwrap();
        let at = area.first() as usize * SECTOR;
        for bit in 0..HEADER * 8 {
            let mut disk = good.clone();
            disk.octets[at + bit / 8] ^= 1 << (bit % 8);
            let error = refused(&mut disk, area);
            let expected: &[Failure] = match bit / 8 {
                0..8 => &[DiskError::Magic],
                8..10 => &[DiskError::Format(
                    1 ^ (1 << (bit % 8)) << (8 * (9 - bit / 8)),
                )],
                // A shorter body leaves something after it. A longer one
                // takes in zeros, so its hash is another.
                10..14 => &[DiskError::Length, DiskError::Padding, DiskError::Hash],
                _ => &[DiskError::Hash],
            };
            assert!(expected.contains(&error), "{area:?}, bit {bit}: {error:?}");
        }
        // And of what follows it, to the end of the last sector.
        let end = (HEADER + body.octets().len()).next_multiple_of(SECTOR);
        for octet in HEADER..end {
            let mut disk = good.clone();
            disk.octets[at + octet] ^= 0x10;
            let error = refused(&mut disk, area);
            assert!(
                [DiskError::Hash, DiskError::Padding].contains(&error),
                "{area:?}, octet {octet}: {error:?}"
            );
        }
    }
}

#[test]
fn a_length_past_the_area_is_refused_before_anything_is_read_by_it() {
    for area in Area::ALL {
        let most = area.sectors() * 512 - 46;
        for length in [0, most + 1, most + 512, 1 << 31, u32::MAX] {
            let mut disk = holding(area, &header(area.magic(), 1, length, [1; 32]));
            assert_eq!(refused(&mut disk, area), DiskError::Length);
            assert_eq!(disk.read, 1, "{area:?}, {length}: only the first sector");
        }
        // The longest is read, and no further than the area.
        let mut disk = holding(area, &header(area.magic(), 1, most, [1; 32]));
        assert_eq!(refused(&mut disk, area), DiskError::Hash);
        assert_eq!(disk.read, area.sectors() as usize);
    }
}

#[test]
fn another_areas_record_is_refused() {
    for area in Area::ALL {
        for other in Area::ALL.into_iter().filter(|o| *o != area) {
            let body = [1; 36];
            let head = header(other.magic(), 1, 36, sha3_256(&body));
            let mut disk = holding(area, &[&head[..], &body].concat());
            assert_eq!(refused(&mut disk, area), DiskError::Magic);
        }
    }
    // Neither is something that only begins with zeros.
    let mut disk = MemDisk::new();
    disk.octets[5 * SECTOR] = 1;
    assert_eq!(refused(&mut disk, Area::Answers), DiskError::Magic);
}

/// 64 KiB of anything, with a right header: only the root key's file may be
/// anything, and that one is shorter.
#[test]
fn a_body_that_is_no_record_is_refused() {
    let garbage: Vec<_> = (0..65_536_u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    for area in [Area::Answers, Area::Results] {
        let body = &garbage[..area.capacity().min(garbage.len())];
        assert_eq!(refused(&mut with_body(area, body), area), DiskError::Body);
    }
    let body = &garbage[..36];
    let mut disk = with_body(Area::RecoveryKey, body);
    assert_eq!(refused(&mut disk, Area::RecoveryKey), DiskError::Body);
    let file = &garbage[..Area::RootFile.capacity()];
    let found = read(&mut with_body(Area::RootFile, file), Area::RootFile);
    assert_eq!(found.unwrap().unwrap().octets(), file);
}

#[test]
fn a_record_in_another_encoding_is_refused() {
    let good = Body::of_answers(&answers()).unwrap();
    let good = good.octets();
    // An octet more, one less, and a presence octet that is neither 0 nor 1.
    let mut odd = good.to_vec();
    assert_eq!(odd[0], 0, "the first question has no answer");
    odd[0] = 2;
    for body in [&[good, &[0]].concat()[..], &good[..good.len() - 1], &odd] {
        let mut disk = with_body(Area::Answers, body);
        assert_eq!(refused(&mut disk, Area::Answers), DiskError::Body);
    }
}

#[test]
fn a_write_that_is_cut_short_leaves_no_record() {
    let file = [9; 2_899];
    let old = [8; 2_000];
    for before in [None, Some(&old[..])] {
        let mut start = MemDisk::new();
        if let Some(old) = before {
            write(&mut start, Area::RootFile, &Body::of_file(old)).unwrap();
        }
        let sectors = (HEADER + file.len()).div_ceil(SECTOR);
        for writes in 0..sectors {
            let mut disk = start.clone();
            disk.writes_left = writes;
            let error = write(&mut disk, Area::RootFile, &Body::of_file(&file));
            assert_eq!(error, Err(DiskError::Disk(Broken)));
            match (before, writes) {
                (Some(old), 0) => {
                    let found = read(&mut disk, Area::RootFile).unwrap().unwrap();
                    assert_eq!(found.octets(), old);
                }
                (None, 0) => assert!(read(&mut disk, Area::RootFile).unwrap().is_none()),
                _ => assert!(read(&mut disk, Area::RootFile).is_err()),
            }
        }
    }
}

#[test]
fn a_body_is_written_only_to_its_own_area() {
    let mut disk = MemDisk::new();
    let answers = Body::of_answers(&answers()).unwrap();
    for area in [Area::RecoveryKey, Area::Results] {
        assert_eq!(write(&mut disk, area, &answers), Err(DiskError::Body));
    }
    assert!(disk.written.is_empty());
}

#[test]
fn the_digest_is_of_whole_sectors() {
    let mut disk = holding(Area::RootFile, b"not a file");
    let at = 128 * SECTOR;
    let want = sha3_256(&disk.octets[at..at + 8 * SECTOR]);
    assert_eq!(digest(&mut disk, Area::RootFile).unwrap(), Some(want));
}

#[test]
fn zeros_are_no_recovery_key() {
    assert!(RecoveryKey::copied(&[0; RECOVERY_KEY]).is_none());
    let mut disk = with_body(Area::RecoveryKey, &[0; RECOVERY_KEY]);
    assert_eq!(refused(&mut disk, Area::RecoveryKey), DiskError::Body);
}

#[test]
fn nothing_prints_the_recovery_key() {
    let key = RecoveryKey::copied(&TEST_KEY).unwrap();
    let body = Body::of_recovery_key(&key).unwrap();
    let record = types::RecoveryKey {
        key: Array(Seq::Slice(&TEST_KEY)),
    };
    assert_eq!(format!("{key:?}"), "RecoveryKey(..)");
    assert_eq!(format!("{body:?}"), "Body(32 octets)");
    assert_eq!(format!("{record:?}"), "RecoveryKey { key: .. }");
}
