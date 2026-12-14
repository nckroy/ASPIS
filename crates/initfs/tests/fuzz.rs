// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fuzz entry, `initfs::fuzz::parse`: its round trip by value on
//! images the builder can't write back octet for octet, each outcome it
//! names, and no false finding on mutated images (ADR 0068, rule 5).

mod common;

use common::*;
use initfs::{
    BuildError, Builder, Error, Kind,
    fuzz::{self, Rebuild},
};

#[test]
fn builder_images_rebuild_the_same() {
    assert_eq!(fuzz::parse(&sample()), Ok(Rebuild::Same));
    let mut b = Builder::default();
    b.add("root-server", Kind::Executable, b"\x7fELF".to_vec())
        .unwrap();
    b.manifest(Vec::new());
    assert_eq!(fuzz::parse(&b.build().unwrap()), Ok(Rebuild::Same));
}

/// Padding the reader ignores, and names out of the builder's order, read
/// back to the same values once rebuilt.
#[test]
fn a_non_canonical_image_rebuilds_by_value() {
    // Nonzero padding between the table and the first entry, and
    // between two entries.
    let mut img = sample();
    let table_end = entry_at(4);
    img[table_end..4096].fill(0xaa);
    let bootfb_end = get_u64(&img, entry_at(0) + E_OFFSET) as usize + 5000;
    let atlas = get_u64(&img, entry_at(1) + E_OFFSET) as usize;
    assert!(bootfb_end < atlas);
    img[bootfb_end..atlas].fill(0x55);
    assert_eq!(fuzz::parse(&img), Ok(Rebuild::Same));

    // `root` renamed `aaaa`: the table is no longer in name order.
    let mut img = sample();
    img[entry_at(3) + E_NAME..entry_at(3) + E_NAME + 4].copy_from_slice(b"aaaa");
    assert_eq!(fuzz::parse(&img), Ok(Rebuild::Same));

    // The manifest named something else.
    let mut img = sample();
    img[entry_at(2) + E_NAME..entry_at(2) + E_NAME + 8].copy_from_slice(b"zzzzzzzz");
    assert_eq!(fuzz::parse(&img), Ok(Rebuild::Same));
}

/// The two names the reader accepts and the builder refuses.
#[test]
fn names_the_builder_refuses() {
    // A data entry named root-server: build it as an executable, then
    // change its kind.
    let mut b = Builder::new(4096);
    b.add("root-server", Kind::Executable, vec![1; 10]).unwrap();
    b.manifest(vec![2; 10]);
    let mut img = b.build().unwrap();
    // Entries sorted by name: manifest, root-server.
    img[entry_at(1) + E_KIND] = Kind::Data.as_u8();
    assert_eq!(
        fuzz::parse(&img),
        Ok(Rebuild::Refused(BuildError::ReservedName(
            "root-server".into()
        )))
    );

    // A non-manifest entry named manifest, beside the manifest under
    // another name.
    let mut img = sample();
    img[entry_at(2) + E_NAME..entry_at(2) + E_NAME + 8].copy_from_slice(b"zzzzzzzz");
    // `font.atlas` (10 octets) becomes `manifest` (8).
    put_u16(&mut img, entry_at(1) + E_NAME_LEN, 8);
    img[entry_at(1) + E_NAME..entry_at(1) + E_NAME + 10].copy_from_slice(b"manifest\0\0");
    assert_eq!(
        fuzz::parse(&img),
        Ok(Rebuild::Refused(BuildError::DuplicateName(
            "manifest".into()
        )))
    );
}

/// Empty entries at offset 0 with a 1 GiB alignment: the reader accepts
/// them, and the builder would put each at a multiple of 1 GiB.
#[test]
fn a_rebuild_past_the_bound_is_skipped() {
    let mut b = Builder::new(4096);
    b.add("a", Kind::Data, Vec::new()).unwrap();
    b.manifest(Vec::new());
    let mut img = b.build().unwrap();
    for i in 0..2 {
        put_u64(&mut img, entry_at(i) + E_OFFSET, 0);
    }
    put_u32(&mut img, H_ALIGNMENT, 1 << 30);
    assert_eq!(fuzz::parse(&img), Ok(Rebuild::TooLarge));
    assert_eq!(fuzz::rebuild_kind(&Rebuild::TooLarge), "not-rebuilt-size");
}

#[test]
fn refusals_are_the_reader_s() {
    let mut img = sample();
    img[0] = b'a';
    assert_eq!(fuzz::parse(&img), Err(Error::BadMagic));
    assert_eq!(fuzz::kind(&Error::BadMagic), "bad-magic");
    // The list and the match come from one table (`kinds!`): a kind the
    // match names is in the list.
    assert!(fuzz::ERROR_KINDS.contains(&fuzz::kind(&Error::ManifestMisplaced { index: 0 })));
    assert_eq!(fuzz::ERROR_KINDS.first(), Some(&"truncated"));
    assert_eq!(fuzz::ERROR_KINDS.len(), 24);
    assert_eq!(
        fuzz::ERROR_KINDS.len(),
        fuzz::ERROR_KINDS
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    );
}

/// Mutated images never fail the entry's own checks: a failure here is
/// a false finding the fuzzer would report.
#[test]
fn mutations_pass_the_checks() {
    let original = sample();
    let metadata = entry_at(4);
    let mut rng = Rng(0x1f75_f022_0000_0001);
    let mut kinds = std::collections::BTreeSet::new();
    for _ in 0..5_000 {
        let mut img = original.clone();
        for _ in 0..1 + rng.below(4) {
            let at = if rng.below(4) == 0 {
                rng.below(img.len())
            } else {
                rng.below(metadata)
            };
            img[at] = match rng.below(3) {
                0 => img[at] ^ (1 << rng.below(8)),
                1 => rng.next() as u8,
                _ => [0, 0xff, 1, 0x80, b'm', b'-'][rng.below(6)],
            };
        }
        let k = match fuzz::parse(&img) {
            Ok(r) => fuzz::rebuild_kind(&r),
            Err(e) => fuzz::kind(&e),
        };
        kinds.insert(k);
    }
    assert!(kinds.contains("ok"), "{kinds:?}");
    assert!(kinds.len() > 8, "{kinds:?}");
}
