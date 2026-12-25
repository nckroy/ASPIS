// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The golden blocks (kernel specification K65; C17b): each file in
//! tests/data is what the writer writes for its values, decodes to those
//! values, and re-encodes to its own octets. The fuzz target's seeds are
//! copies of them. `ASPIS_WRITE_GOLDEN=1` writes the files again.

mod common;

use std::fs;

use aspis_startup_block::{
    Block, CAP_ENTRY_LEN, Error, ID_EVENTCOUNT, ID_OCTETS, ID_PRESENT, Id, MAX_CAPS, MAX_PREFIXES,
    MAX_RANGES, MINOR, PAGE, Prefix, Systype, Writer, feature, fuzz, kind, spawn_prefix,
};
use common::*;

#[test]
fn the_files_are_the_writers() {
    let write = std::env::var_os("ASPIS_WRITE_GOLDEN").is_some();
    for (name, about, make) in GOLDEN {
        let b = make();
        let path = data_dir().join(format!("{name}.hex"));
        if write {
            fs::write(&path, to_hex(about, &b)).unwrap();
        }
        assert_eq!(read_golden(name), b, "{name}: the file isn't the writer's");
        assert_eq!(from_hex(&to_hex(about, &b)), b, "{name}: hex round trip");
    }
}

#[test]
fn every_accepted_golden_round_trips() {
    for (name, _, _) in GOLDEN {
        let b = read_golden(name);
        let r = fuzz::decode(&b);
        if name == "unknown-critical" {
            assert_eq!(r, Err(Error::UnknownCritical), "{name}");
        } else {
            assert_eq!(r, Ok(()), "{name}");
            // And as a whole page, zero past the block.
            let mut page = b.clone();
            page.resize(PAGE, 0);
            assert_eq!(fuzz::decode(&page), Ok(()), "{name} as a page");
        }
    }
}

#[test]
fn the_minimum_decodes_to_its_values() {
    let data = read_golden("minimum");
    let b = Block::decode(&data).unwrap();
    assert_eq!((b.minor, MINOR), (2, 2));
    assert_eq!(b.library, library());
    assert_eq!(b.self_, child_self());
    assert_eq!(b.main_thread, main_thread());
    assert_eq!(b.image, image());
    assert_eq!(b.id, Id::absent(7));
    assert!(b.caps.is_none() && b.untyped.is_none() && b.environment.is_none());
    assert!(b.memory_endpoint.is_none());
    assert!(b.request_prefix.is_none() && b.ranges.is_none() && b.cpu_features.is_none());
    assert!(b.namespace.is_none() && b.prefixes().next().is_none());
    assert_eq!(
        (b.request_prefix_offset(), b.cpu_features_offset()),
        (None, None)
    );
    assert_eq!(b.unknown_count(), 0);
    // Header 32, LIBRARY 24, SELF 80, ID 56, MAIN_THREAD 80, IMAGE 40.
    assert_eq!(data.len(), 32 + 24 + 80 + 56 + 80 + 40);
}

#[test]
fn the_tls_template_decodes_to_its_values() {
    let data = read_golden("tls");
    let b = Block::decode(&data).unwrap();
    assert_eq!(b.main_thread, tls_main_thread());
    assert!(b.main_thread.has_tls());
    // A thread pointer on 16 octets but not on the template's 64 is
    // misaligned (K65): the decoder's own check, not the stack's.
    let main = record_payload(&data, kind::MAIN_THREAD);
    let mut bad = data.clone();
    let tp = u64::from_le_bytes(bad[main + 32..main + 40].try_into().unwrap());
    bad[main + 32..main + 40].copy_from_slice(&(tp + 16).to_le_bytes());
    assert_eq!(Block::decode(&bad).err(), Some(Error::Misaligned));
    assert_eq!(fuzz::decode(&bad), Err(Error::Misaligned));
}

#[test]
fn the_worst_cases_fit_a_page() {
    // A spawned process: 1.0's 3,512 octets, 16 each for the request-ID
    // prefix and the feature word, and NAMESPACE's 464.
    let max = read_golden("maximum");
    assert_eq!(max.len(), 3512 + 16 + 16 + 464);
    assert_eq!(max.len(), 4008);
    assert!(max.len() <= PAGE);
    let b = Block::decode(&max).unwrap();
    let caps = b.caps.unwrap();
    assert_eq!(caps.len(), MAX_CAPS);
    for (i, c) in caps.iter().enumerate() {
        assert_eq!(c.name.len(), 32);
        assert_eq!(c.name_str(), long_name(i));
        assert_eq!(c.address, 16 + i as u64);
    }
    assert_eq!(b.cap(&long_name(5)), Some(21));
    assert_eq!(b.cap("absent"), None);
    assert_eq!(b.memory_endpoint, Some(8));
    let u = b.untyped.unwrap();
    assert_eq!(u.len(), 48);
    assert_eq!(u.iter().next().unwrap().0, 80);
    assert_eq!(u.iter().last().unwrap().0, 80 + 47);
    assert_eq!(b.environment.unwrap().length, 300);
    assert_eq!(b.request_prefix, Some(*b"SPWN\0\0\0\x01"));
    assert_eq!(b.cpu_features, Some(feature::RNG));
    assert!(b.ranges.is_none(), "only the root server has ranges");
    let n = b.namespace.unwrap();
    assert_eq!(n.len(), MAX_PREFIXES);
    assert_eq!(n.systype, Some(Systype::Posix));
    for (i, (p, address)) in b.prefixes().enumerate() {
        assert_eq!(p.path, long_prefix(i).as_bytes());
        assert_eq!(p.path.len(), 48);
        assert_eq!((p.cap, p.grant), (63 - i as u8, i % 2 == 0));
        assert_eq!(address, 16 + 63 - i as u64);
    }

    // The root server: 1.0's 3,168 octets, the same two records and 784
    // for 48 ranges, and 48 each for the 17th name (C73) and the 18th (C22).
    // No more fit.
    let root = read_golden("root-server");
    assert_eq!(root.len(), 3168 + 16 + 16 + 784 + 2 * 48);
    assert_eq!(root.len(), 4080);
    assert!(root.len() <= PAGE && root.len() + 48 > PAGE);
    let b = Block::decode(&root).unwrap();
    assert_eq!(b.self_, root_self());
    let u = b.untyped.unwrap();
    assert_eq!(u.len(), 2048);
    for (k, (address, p)) in u.iter().enumerate() {
        // Piece k at (16 << 7) + k, which is (16 + k / 128) << 7 | k % 128.
        assert_eq!(address, (16 << 7) + k as u64);
        assert_eq!(address, ((16 + k as u64 / 128) << 7) | (k as u64 % 128));
        assert_eq!(p.bits, 12 + (k % 30) as u8);
        assert_eq!(p.device, k % 7 == 3);
    }
    // CAPS: the kernel's names, each through the bridge (K65, "What the
    // root server receives").
    let caps: Vec<(&str, u64)> = b
        .caps
        .unwrap()
        .iter()
        .map(|c| (c.name_str(), c.address))
        .collect();
    let want: Vec<(&str, u64)> = aspis_startup_block::root_server::CAPS
        .iter()
        .map(|&(n, r)| (n, (34 << 7) | r))
        .collect();
    assert_eq!(caps, want);
    // The page with the genesis slot's key has a slot before the free ones and
    // no name: there is no room for one.
    let slot_key = aspis_startup_block::root_server::SLOT_KEY;
    assert_eq!((slot_key + 1) << 7, b.self_.first_free);
    assert!(caps.iter().all(|c| c.1 != (34 << 7) | slot_key));
    assert_eq!(b.cap("root_job"), Some((34 << 7) | 7));
    assert_eq!(b.request_prefix, Some(*b"SPWN\0\0\0\0"));
    assert_eq!(b.cpu_features, Some(0));
    assert!(b.namespace.is_none(), "the kernel gives it none");
    let r = b.ranges.unwrap();
    assert_eq!(r.len(), MAX_RANGES);
    assert!(r.iter().eq(some_ranges(48)));
}

/// 1.0 blocks still decode, with none of 1.1's records, and re-encode to
/// their own octets, the minor included (C19a).
#[test]
fn a_1_0_block_decodes_as_before() {
    let old = read_golden("maximum-1-0");
    assert_eq!(old.len(), 3512);
    let b = Block::decode(&old).unwrap();
    assert_eq!(b.minor, 0);
    assert_eq!((b.request_prefix, b.cpu_features), (None, None));
    assert!(b.ranges.is_none());
    assert_eq!(
        (b.request_prefix_offset(), b.cpu_features_offset()),
        (None, None)
    );
    let mut out = [0u8; PAGE];
    let w = b.encode(&mut out).unwrap();
    assert_eq!(&out[..w.len], &old[..]);
    assert_eq!(
        (w.request_prefix_offset, w.cpu_features_offset),
        (None, None)
    );

    // 1.1's largest block is the same records and two more: the octets
    // between the header and them are 1.0's.
    let new = read_golden("maximum-1-1");
    assert_eq!(new[32..3512], old[32..]);

    // Every other golden block that has no new record, at minors 0 and 1.
    for name in ["minimum", "id-present", "tls", "unknown-record"] {
        let mut b = read_golden(name);
        assert_eq!(b[10], 2);
        for minor in [0, 1] {
            b[10] = minor;
            assert_eq!(Block::decode(&b).unwrap().minor, minor.into(), "{name}");
            assert_eq!(fuzz::decode(&b), Ok(()), "{name}");
        }
    }
}

/// 1.1 blocks still decode, with no namespace, and re-encode to their own
/// octets, the minor included (C23).
#[test]
fn a_1_1_block_decodes_as_before() {
    let old = read_golden("maximum-1-1");
    assert_eq!(old.len(), 3544);
    let b = Block::decode(&old).unwrap();
    assert_eq!(b.minor, 1);
    assert_eq!(b.request_prefix, Some(spawn_prefix(1)));
    assert_eq!(b.cpu_features, Some(feature::RNG));
    assert!(b.namespace.is_none());
    let mut out = [0u8; PAGE];
    let w = b.encode(&mut out).unwrap();
    assert_eq!(&out[..w.len], &old[..]);

    // 1.2's largest block is the same records and NAMESPACE.
    let new = read_golden("maximum");
    assert_eq!(new[32..3544], old[32..]);
    assert_eq!(record_payload(&new, kind::NAMESPACE), 3544 + 8);

    // Each record of 1.1 alone, at minor 1.
    for name in ["request-id-prefix", "ranges", "cpu-features", "root-server"] {
        let mut b = read_golden(name);
        b[10] = 1;
        assert_eq!(fuzz::decode(&b), Ok(()), "{name}");
    }
}

/// 1.2's record: its octets and its values.
#[test]
fn the_namespace_record() {
    let data = read_golden("namespace");
    let b = Block::decode(&data).unwrap();
    let n = b.namespace.unwrap();
    assert_eq!((n.len(), n.systype), (3, Some(Systype::Native)));
    let prefix = |path, cap, grant| Prefix { path, cap, grant };
    let want = [
        (prefix(b"/", 1, true), 17),
        (prefix(b"//", 1, true), 17),
        (prefix(b"/tmp", 2, false), 18),
    ];
    assert!(b.prefixes().eq(want));

    let p = &data[record_payload(&data, kind::NAMESPACE)..];
    assert_eq!(p.len(), 8 + 3 * 56, "the block's last octets");
    assert_eq!(p[..8], [3, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(p[8..18], [1, 1, 1, 0, 0, 0, 0, 0, b'/', 0]);
    assert_eq!(p[64..75], [1, 1, 2, 0, 0, 0, 0, 0, b'/', b'/', 0]);
    assert_eq!(p[120..133], *b"\x02\0\x04\0\0\0\0\0/tmp\0");
    for (systype, text) in [(Systype::Native, "native"), (Systype::Posix, "posix")] {
        assert_eq!(systype.text(), text);
    }
}

/// What a clean path is, and a prefix: the one rule for the record, the boot
/// manifest and the resolver.
#[test]
fn clean_paths() {
    use aspis_startup_block::namespace::{is_clean_path, is_prefix};
    for path in [
        "/",
        "//",
        "/a",
        "//a",
        "/a/b",
        "//realm/x",
        "/...",
        "/.a",
        "/a.",
        "/a../b",
    ] {
        assert!(is_clean_path(path.as_bytes()), "{path}");
        assert!(is_prefix(path.as_bytes()), "{path}");
    }
    for path in [
        "", "a", "a/b", "///", "///a", "////", "/a/", "//a/", "/a//b", "/.", "/..", "//.", "//..",
        "/a/.", "/a/..", "/./a", "/../a", "/a/./b", "/a/../b", "/a\0", "/\0/b", "\0",
    ] {
        assert!(!is_clean_path(path.as_bytes()), "{path:?}");
        assert!(!is_prefix(path.as_bytes()), "{path:?}");
    }
    // A name's octets are any others.
    assert!(is_clean_path(b"/\xff \n/\x01"));
    // A prefix has 48 octets at most, and a path any number.
    let long = |n: usize| format!("/{}", "x".repeat(n - 1)).into_bytes();
    assert!(is_prefix(&long(48)));
    assert!(!is_prefix(&long(49)) && is_clean_path(&long(49)) && is_clean_path(&long(600)));
}

/// 1.1's records, one block each: their octets, their values and where
/// their words lie.
#[test]
fn the_records_of_1_1() {
    let data = read_golden("request-id-prefix");
    let b = Block::decode(&data).unwrap();
    let at = record_payload(&data, kind::REQUEST_ID_PREFIX);
    assert_eq!(b.request_prefix, Some(spawn_prefix(3)));
    assert_eq!(b.request_prefix_offset(), Some(at));
    assert_eq!(&data[at..], b"SPWN\0\0\0\x03", "the block's last octets");
    assert_eq!(spawn_prefix(0x0102_0304), *b"SPWN\x01\x02\x03\x04");

    let data = read_golden("ranges");
    let b = Block::decode(&data).unwrap();
    let r = b.ranges.unwrap();
    assert_eq!(r.len(), 3);
    assert!(r.iter().eq(some_ranges(3)));
    let at = record_payload(&data, kind::RANGES);
    let words: Vec<u64> = data[at..]
        .chunks(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
        .collect();
    assert_eq!(
        words,
        [
            3,
            0x4000_0000,
            0x20_0000,
            0x4020_0000,
            0x3000,
            0x0800_0000 | 1,
            0x20_0000
        ]
    );

    let data = read_golden("cpu-features");
    let b = Block::decode(&data).unwrap();
    // The bit this minor doesn't define is kept.
    assert_eq!(b.cpu_features, Some(1 | 1 << 63));
    let at = record_payload(&data, kind::CPU_FEATURES);
    assert_eq!(b.cpu_features_offset(), Some(at));

    // The writer says where the words lie, as the decoder does.
    let root = read_golden("root-server");
    let mut page = [0u8; PAGE];
    let w = Block::decode(&root).unwrap().encode(&mut page).unwrap();
    assert_eq!(
        w.request_prefix_offset,
        Some(record_payload(&root, kind::REQUEST_ID_PREFIX))
    );
    assert_eq!(
        w.cpu_features_offset,
        Some(record_payload(&root, kind::CPU_FEATURES))
    );
}

#[test]
fn sixty_five_capabilities_are_refused() {
    let names: Vec<String> = (0..65).map(long_name).collect();
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(library()).unwrap();
    let caps = names.iter().map(|n| aspis_startup_block::Cap {
        address: 9,
        name: n.as_bytes(),
    });
    assert_eq!(w.caps(caps), Err(Error::TooManyCaps));
    // The refusal left the writer as it was: CAPS can still be written.
    w.caps(names.iter().take(3).map(|n| aspis_startup_block::Cap {
        address: 9,
        name: n.as_bytes(),
    }))
    .unwrap();

    // The decoder refuses a count past 64 too.
    let mut b = read_golden("maximum");
    let at = 32 + 24 + 8;
    assert_eq!(&b[at..at + 4], &64u32.to_le_bytes());
    b[at] = 65;
    assert_eq!(Block::decode(&b).unwrap_err(), Error::TooManyCaps);
    let _ = CAP_ENTRY_LEN;
}

#[test]
fn the_id_record_is_reserved_at_full_size_and_kept_as_read() {
    let absent = read_golden("id-absent");
    let present = read_golden("id-present");
    assert_eq!(absent.len(), present.len(), "reserved at full size");
    let a = Block::decode(&absent).unwrap();
    let p = Block::decode(&present).unwrap();
    assert_eq!(a.id_offset(), p.id_offset());
    let at = p.id_offset();
    assert_eq!(&present[at - 8..at - 4], &kind::ID.to_le_bytes());
    assert_eq!(&present[at + ID_PRESENT..at + 8], &1u64.to_le_bytes());
    assert_eq!(&present[at + ID_OCTETS..at + ID_OCTETS + 32], &an_id());
    assert_eq!(&present[at + ID_EVENTCOUNT..at + 48], &7u64.to_le_bytes());
    assert_eq!(p.id, Id::present(an_id(), 7));

    // A K67 write may race the child's copy: an absent ID with the ID's
    // octets already there decodes, and re-encodes unchanged.
    let mut racing = present.clone();
    racing[at + ID_PRESENT] = 0;
    let r = Block::decode(&racing).unwrap();
    assert!(!r.id.present);
    assert_eq!(r.id.id, an_id());
    assert_eq!(fuzz::decode(&racing), Ok(()));

    // The present word is 0 or 1.
    racing[at + ID_PRESENT] = 2;
    assert_eq!(Block::decode(&racing).unwrap_err(), Error::BadId);
}

#[test]
fn unknown_records_and_minors() {
    let u = read_golden("unknown-record");
    let b = Block::decode(&u).unwrap();
    assert_eq!(b.unknown_count(), 1);
    assert_eq!(b.unknown().collect::<Vec<_>>(), [(UNKNOWN_TYPE, UNKNOWN)]);
    assert_eq!(b.known(), Block::decode(&minimum()).unwrap());

    let h = read_golden("higher-minor");
    let b = Block::decode(&h).unwrap();
    assert_eq!(b.minor, 3);
    assert_eq!(b.unknown_count(), 2);
    let mut out = [0u8; PAGE];
    let w = b.encode(&mut out).unwrap();
    assert_eq!(&out[..w.len], &h[..], "the minor and the records are kept");

    // An unknown type may repeat (K65, "Versions"): both records are
    // kept, and the block re-encodes to its own octets.
    let r = read_golden("repeated-unknown");
    let b = Block::decode(&r).unwrap();
    assert_eq!(b.unknown_count(), 2);
    assert_eq!(
        b.unknown().collect::<Vec<_>>(),
        [(UNKNOWN_TYPE, UNKNOWN), (UNKNOWN_TYPE, &[1u8, 2, 3][..])]
    );
    assert_eq!(b.known(), Block::decode(&minimum()).unwrap());
    let mut out = [0u8; PAGE];
    let w = b.encode(&mut out).unwrap();
    assert_eq!(&out[..w.len], &r[..], "both records are kept");
    // A repeated known type is still refused, by the writer too.
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(library()).unwrap();
    assert_eq!(w.library(library()), Err(Error::WriteOrder));
    // So is a repeated unknown type marked critical.
    let mut c = r.clone();
    let at = c.len() - 16;
    assert_eq!(&c[at..at + 4], &UNKNOWN_TYPE.to_le_bytes());
    c[at + 3] |= 0x80;
    assert_eq!(Block::decode(&c).unwrap_err(), Error::UnknownCritical);

    // Another major is refused.
    let mut m = minimum();
    m[8] = 2;
    assert_eq!(Block::decode(&m).unwrap_err(), Error::BadMajor);
}

/// Every single-octet change to every golden block: no panic, and each
/// accepted change round trips (the fuzz entry's checks).
#[test]
fn single_octet_mutations() {
    let mut accepted = 0;
    let mut refused = 0;
    for (name, _, _) in GOLDEN {
        let b = read_golden(name);
        for i in 0..b.len() {
            for v in [0x00, 0x01, 0x80, 0xff, b[i] ^ 0x40] {
                if v == b[i] {
                    continue;
                }
                let mut m = b.clone();
                m[i] = v;
                match fuzz::decode(&m) {
                    Ok(()) => accepted += 1,
                    Err(_) => refused += 1,
                }
            }
        }
    }
    assert!(accepted > 1000 && refused > 1000, "{accepted} {refused}");
}
