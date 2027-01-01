// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The format, against octets that `data/golden.py` works out apart from the
//! crate, with each key and with both.

mod common;

use aspis_crash_copy::derive::{Moment, Secrets};
use aspis_crash_copy::eschatology::{Head, Seen, partition_len};
use aspis_crash_copy::types::{CrashHead, Date, EndKind, KeyKind, Method, SealedKey};
use aspis_crash_copy::{
    About, CORE_LIMIT, Eschatology, MAX_SEQUENCE, Medium, Name, PAGE, PIECES, PLACES, Place, copy,
    page,
};
use aspis_crypto::hash::sha3_256;
use common::cores::{Fixture, two_threads, write_core};
use common::{BOTH, Memory, RANDOM, large, opened, recipients, room, spare};
use idl_rt::view::{Array, Bytes, Seq, Str};
use idl_rt::wire::{EncodeCx, Writer};

/// The golden octets called `name` of a case.
fn golden(case: &str, name: &str) -> Vec<u8> {
    let hex = include_str!("data/golden.txt")
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{case} {name} ")))
        .unwrap_or_else(|| panic!("no golden {case} {name}"));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A case: its name, the server, who can open it, what the head says, and the
/// sequence number and the clock's count.
type Case = (&'static str, Fixture, Vec<KeyKind>, About, (u64, u64));

/// The inputs of the three cases, as `golden.py` has them.
fn cases() -> [Case; 3] {
    let about = |server, run, ended, time: Option<(i64, u32)>, threads_left_out| About {
        server: Name::new(server).unwrap(),
        run,
        ended,
        time: time.map(|(seconds, nanos)| Date { seconds, nanos }),
        threads_left_out,
        image: [0x11; 32],
        program: [0x22; 32],
    };
    [
        (
            "administrator",
            two_threads(),
            vec![KeyKind::Administrator],
            about("storage-server", 3, EndKind::Fault, None, 0),
            (7, 0x01_2345_6789),
        ),
        (
            "emergency",
            two_threads(),
            vec![KeyKind::Emergency],
            about("e", 0, EndKind::Hang, Some((-1, 999_999_999)), 5),
            (MAX_SEQUENCE, 0),
        ),
        (
            "both",
            large(),
            BOTH.to_vec(),
            about(
                "a-name-of-thirty-two-octets-long",
                u32::MAX,
                EndKind::NotReady,
                Some((1_800_000_000, 5)),
                1,
            ),
            (1, u64::MAX),
        ),
    ]
}

#[test]
fn a_second_encoder_makes_the_same_octets() {
    let (core, _) = write_core(&mut large()).unwrap();
    if let Some(path) = std::env::var_os("CRASH_COPY_CORE") {
        std::fs::write(path, &core).unwrap();
        return;
    }
    for (case, mut server, kinds, about, (sequence, clock)) in cases() {
        let (core, _) = write_core(&mut server.clone()).unwrap();
        assert_eq!(sha3_256(&core)[..], golden(case, "core_sha3"), "{case}");
        let secrets = Secrets::draw(
            &RANDOM,
            &Moment {
                server: &about.server,
                run: about.run,
                sequence,
                clock,
            },
        );
        assert_eq!(secrets.octets()[..], golden(case, "secrets"), "{case}");

        let mut memory = Memory::default();
        let done = copy(
            &mut server,
            &mut Place::first(&mut memory),
            &about,
            &recipients(&kinds),
            (sequence, clock),
            &mut spare(),
            &mut room(),
        )
        .unwrap();
        let written = memory.page();
        assert_eq!(done.head[..], written[PAGE - 32..], "{case}");
        // A and each wrap by themselves, so that a difference shows where.
        let head = page::read(&written).unwrap().unwrap();
        let mut bare = [0; PAGE];
        assert_eq!(
            page::associated_data(&head, &mut bare).unwrap(),
            golden(case, "associated_data"),
            "{case}"
        );
        assert_eq!(head.keys.len(), kinds.len());
        for (key, kind) in head.keys.iter().zip(&kinds) {
            assert_eq!(key.kind, *kind);
            let name = format!("wrapped_{}", kind.value());
            assert_eq!(key.wrapped[..], golden(case, &name), "{case} {name}");
        }
        assert_eq!(written[..], golden(case, "page"), "{case}");
        let body = memory.octets(PAGE as u64, head.body_length as usize);
        assert_eq!(sha3_256(&body)[..], golden(case, "body_sha3"), "{case}");
        assert_eq!(body[body.len() - 64..], golden(case, "body_end"), "{case}");
        for kind in kinds {
            assert!(opened(&mut memory, kind) == core, "{case} {kind:?}");
        }
    }
}

/// The longest head has 2,565 octets, and what a page has room for is 4,052.
#[test]
fn the_longest_head_fits_its_page() {
    let core_length = u32::try_from(CORE_LIMIT).unwrap();
    let keys = BOTH.map(|kind| SealedKey {
        kind,
        ciphertext: Array(Seq::Slice(&[0xff; 1120])),
        wrapped: Bytes::Borrowed(&[0xff; 48]),
    });
    let head = CrashHead {
        format: 1,
        method: Method::XWing,
        sequence: MAX_SEQUENCE,
        server: Str::Borrowed("a-name-of-thirty-two-octets-long"),
        run: u32::MAX,
        ended: EndKind::NotReady,
        time: Some(Date {
            seconds: i64::MAX,
            nanos: 999_999_999,
        }),
        core_length,
        body_length: core_length + 16 * PIECES as u32,
        pieces: PIECES as u16,
        pages_left_out: u64::MAX,
        holes: u64::MAX,
        threads_left_out: u32::MAX,
        image: Array(Seq::Slice(&[0xff; 32])),
        program: Array(Seq::Slice(&[0xff; 32])),
        salt: Array(Seq::Slice(&[0xff; 16])),
        memory_kib: u32::MAX,
        passes: u32::MAX,
        keys: Seq::Slice(&keys),
        body_hash: Array(Seq::Slice(&[0xff; 32])),
    };
    let mut writer = Writer::measure();
    head.encode(&mut writer, &EncodeCx::ANY).unwrap();
    assert_eq!((writer.len(), page::MAX_HEAD), (2565, 4052));
    let mut octets = [0; PAGE];
    page::write(&head, &mut octets).unwrap();
    assert_eq!(page::read(&octets), Ok(Some(head)));
}

/// The number in the disk's order lies in the 8 octets before the page's hash.
/// It changes neither the head nor what tells the copy from others.
#[test]
fn a_page_with_a_number_in_the_disks_order() {
    let mut octets: [u8; PAGE] = golden("both", "page").try_into().unwrap();
    let before = octets;
    let digest = page::digest(&before);
    assert_eq!(
        (page::order(&before), &digest[..]),
        (0, &before[PAGE - 32..])
    );
    page::set_order(&mut octets, 0x0102_0304_0506_0708);
    assert_eq!(octets[..PAGE - 40], before[..PAGE - 40]);
    assert_eq!(octets[PAGE - 40..PAGE - 32], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(octets[PAGE - 32..], sha3_256(&octets[..PAGE - 32]));
    assert_eq!(page::order(&octets), 0x0102_0304_0506_0708);
    assert_eq!(page::digest(&octets), digest);
    assert_eq!(page::read(&octets), page::read(&before));
    page::set_order(&mut octets, 0);
    assert!(octets == before);
}

/// The head of the partition itself, by the second encoder too.
#[test]
fn the_partitions_head() {
    let page = golden("both", "page");
    let copy: [u8; 16] = page[PAGE - 32..][..16].try_into().unwrap();
    let other: [u8; 16] = sha3_256(b"63")[..16].try_into().unwrap();
    let seen = |which: &[(usize, [u8; 16], i64)]| {
        let mut seen = [None; PLACES];
        for (place, copy, first) in which {
            seen[*place] = Some(Seen {
                copy: *copy,
                first: *first,
            });
        }
        seen
    };
    for (case, head) in [
        (
            "partition",
            Head {
                number: 0x0102_0304_0506_0708,
                days: Some(365),
                seen: seen(&[(0, copy, 1_800_000_000), (63, other, -2)]),
            },
        ),
        (
            "partition-least",
            Head {
                number: u64::MAX,
                days: None,
                seen: seen(&[(1, copy, 0)]),
            },
        ),
    ] {
        let golden: [u8; PAGE] = golden(case, "page").try_into().unwrap();
        let mut written = [0xee; PAGE];
        head.encode(&mut written);
        assert!(written == golden, "{case}");
        assert_eq!(Head::decode(&golden), Some(head), "{case}");
    }
}

/// The medium is what the traits' documentation says of it.
#[test]
fn a_place_ends_where_the_next_begins() {
    let mut memory = Memory::default();
    let mut octets = [0; 16];
    let end = aspis_crash_copy::PLACE_LEN - 16;
    let length = partition_len(16);
    let mut partition = Eschatology::new(&mut memory, length).unwrap();
    let mut place = partition.place(15).unwrap();
    assert_eq!(place.read(end, &mut octets), Ok(()));
    assert!(place.read(end + 1, &mut octets).is_err());
    assert!(place.read(u64::MAX, &mut octets).is_err());
    assert!(partition.place(16).is_none());
    memory.flush().unwrap();
}
