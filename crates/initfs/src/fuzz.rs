// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz target `initfs-parse` wraps [`parse`] in libFuzzer inside
//! `fuzz/`, its own workspace; nothing here depends on a fuzz crate. The
//! function is plain and public, so this crate's tests run it over every
//! image they build. It needs the builder, so it comes with the `std`
//! feature.
//!
//! [`parse`] runs [`Image::parse`] and, for an accepted image, checks with
//! `assert!`, so a broken property is a panic:
//!
//! - **what the reader gives:** the entries lie inside the image at
//!   aligned offsets, in ascending order without overlap, with valid
//!   names; the manifest is the entry at the manifest index and the only
//!   one of its kind; the names are unique; [`Image::entry`] agrees with
//!   a scan of the table, for every entry of a short table and for
//!   [`ENTRY_LOOKUPS`] entries spread over a long one;
//! - **the round trip by value** (ADR 0068, rule 5; ADR 0037, rule 2): the
//!   grammar makes every octet outside the header, the table and the
//!   entries padding that "a reader ignores", so the format isn't
//!   canonical and the image can't be written back octet for octet.
//!   Instead the image is rebuilt with [`Builder`] from what was read, and
//!   the rebuilt image reads back to the same values: the major version,
//!   the alignment, every entry's name, kind and contents, and the
//!   manifest's contents. The builder names the manifest
//!   [`MANIFEST_NAME`], since readers find it by index, and writes its
//!   own minor version. On the builder's own output the round trip is
//!   exact: rebuilding a rebuilt image gives the same octets.
//!
//! Two kinds of accepted image can't be rebuilt, and the check says
//! which before it tries: one whose names the builder refuses, which are
//! a non-manifest entry named [`MANIFEST_NAME`] and an entry with a name
//! of [`EXECUTABLES`] that isn't one (ADR 0037, rule 3), where the builder
//! must refuse with exactly that error; and one whose rebuilt layout,
//! with every entry at an aligned offset, would pass [`REBUILD_MAX`]
//! octets, as a large alignment and many short entries make it.

use std::vec::Vec;

use crate::{
    BuildError, Builder, ENTRY_LEN, EXECUTABLES, Error, HEADER_LEN, Image, Kind, MANIFEST_NAME,
    VERSION_MAJOR, is_valid_name,
};

/// The largest image the round trip rebuilds: 8 MiB, so the target's
/// copies stay well inside its memory bound. A rebuilt image can be far
/// larger than the one read, since the builder puts each entry at an
/// aligned offset, even an empty one.
pub const REBUILD_MAX: u64 = 8 << 20;

/// The most entries whose names the check looks up with [`Image::entry`].
/// A longer table has this many looked up, spread evenly from its first
/// entry to its last. A lookup is a scan, which decodes the entries up to
/// the one it finds, so looking up every entry of a long table is
/// quadratic: the 8,191 entries a 1 MiB image holds took 0.55 s in a
/// release build, and timed out in the fuzz binary (C17b's coverage
/// review; `initfs-parse`'s seed `max-entries`). 256 lookups there took
/// 75 ms more than 64. The names' uniqueness is checked for every entry,
/// by sorting them.
pub const ENTRY_LOOKUPS: usize = 64;

/// What the round trip did with an accepted image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rebuild {
    /// It rebuilt the image, and the values read back the same.
    Same,
    /// The builder refuses the image's names, as predicted.
    Refused(BuildError),
    /// The rebuilt image would pass [`REBUILD_MAX`] octets.
    TooLarge,
}

/// Parses `data` and, if it is accepted, checks it (module docs).
/// Returns what the round trip did, or the refusal, for the gate's kinds.
pub fn parse(data: &[u8]) -> Result<Rebuild, Error> {
    let image = Image::parse(data)?;
    // Deterministic.
    let again = Image::parse(data).expect("a second parse accepts");
    assert!(
        again.entries().eq(image.entries()),
        "a second parse reads other entries"
    );
    check_image(data, &image);
    Ok(round_trip(&image))
}

/// Generates a kind function and its list of every kind from one table,
/// so the match, which names every variant, and the list can't drift
/// apart (ADR 0068, rule 5: every outcome is in the gate's table).
macro_rules! kinds {
    (
        $(#[$fm:meta])* fn $f:ident($t:ident);
        $(#[$cm:meta])* const $c:ident;
        { $($variant:ident => $name:literal,)* }
    ) => {
        $(#[$fm])*
        pub fn $f(e: &$t) -> &'static str {
            match e {
                $($t::$variant { .. } => $name,)*
            }
        }

        $(#[$cm])*
        pub const $c: &[&str] = &[$($name,)*];
    };
}

kinds! {
    /// The kind name of a refusal, for the fuzz target's kinds.
    fn kind(Error);
    /// Every refusal's kind name, in [`Error`]'s order.
    const ERROR_KINDS;
    {
        Truncated => "truncated",
        BadMagic => "bad-magic",
        UnsupportedVersion => "unsupported-version",
        BadHeaderLength => "bad-header-length",
        BadAlignment => "bad-alignment",
        ReservedNotZero => "reserved-not-zero",
        LengthMismatch => "length-mismatch",
        BadTableOffset => "bad-table-offset",
        TableOutOfBounds => "table-out-of-bounds",
        BadManifestIndex => "bad-manifest-index",
        BadNameLength => "bad-name-length",
        NameNotUtf8 => "name-not-utf8",
        BadNameCharacter => "bad-name-character",
        NamePaddingNotZero => "name-padding-not-zero",
        DuplicateName => "duplicate-name",
        UnknownKind => "unknown-kind",
        FlagsNotZero => "flags-not-zero",
        EntryReservedNotZero => "entry-reserved-not-zero",
        Misaligned => "misaligned",
        EntryOutOfBounds => "entry-out-of-bounds",
        EntryOverlapsHeader => "entry-overlaps-header",
        EntryOverlapsTable => "entry-overlaps-table",
        EntryOutOfOrder => "entry-out-of-order",
        ManifestMisplaced => "manifest-misplaced",
    }
}

kinds! {
    /// The kind name of an accepted image's round trip.
    fn rebuild_kind(Rebuild);
    /// Every round trip's kind name.
    const REBUILD_KINDS;
    {
        Same => "ok",
        Refused => "not-rebuilt-names",
        TooLarge => "not-rebuilt-size",
    }
}

/// Whether `part` is a subslice of `whole`, and where it starts.
fn offset_in(whole: &[u8], part: &[u8]) -> Option<u64> {
    let start = whole.as_ptr() as usize;
    let at = part.as_ptr() as usize;
    let end = at.checked_add(part.len())?;
    (at >= start && end <= start + whole.len()).then(|| (at - start) as u64)
}

/// What the reader gives for an accepted image (module docs).
fn check_image(data: &[u8], image: &Image<'_>) {
    let len = data.len() as u64;
    assert_eq!(image.as_bytes().len(), data.len());
    assert_eq!(image.version().major, VERSION_MAJOR);
    let align = u64::from(image.alignment());
    assert!(align.is_power_of_two() && align >= u64::from(crate::MIN_ALIGNMENT));
    let table = image.table_offset();
    let table_end = table + u64::from(image.entry_count()) * u64::from(ENTRY_LEN);
    assert!(table >= u64::from(HEADER_LEN) && table.is_multiple_of(8) && table_end <= len);
    assert!(image.manifest_index() < image.entry_count());

    let entries: Vec<_> = image.entries().collect();
    assert_eq!(entries.len() as u64, u64::from(image.entry_count()));
    let mut prev_end = 0u64;
    for (i, e) in entries.iter().enumerate() {
        assert!(is_valid_name(e.name), "entry {i}'s name");
        assert!(e.offset.is_multiple_of(align), "entry {i} misaligned");
        // The contents are the image's own octets at the offset (an
        // empty entry's slice too: it is the image's, sliced there).
        let n = e.data.len() as u64;
        assert_eq!(
            offset_in(data, e.data),
            Some(e.offset),
            "entry {i}'s contents"
        );
        assert!(e.offset + n <= len, "entry {i} past the image");
        assert!(e.offset >= prev_end, "entry {i} out of order");
        if n > 0 {
            assert!(e.offset >= u64::from(HEADER_LEN), "entry {i} on the header");
            assert!(
                e.offset + n <= table || e.offset >= table_end,
                "entry {i} on the table"
            );
        }
        prev_end = e.offset + n;
        let is_manifest = i as u64 == u64::from(image.manifest_index());
        assert_eq!(e.kind == Kind::Manifest, is_manifest, "entry {i}'s kind");
        let _ = e.verify();
    }
    // The names are unique: sorted, no two neighbors are equal.
    let mut names: Vec<&str> = entries.iter().map(|e| e.name).collect();
    names.sort_unstable();
    if let Some(w) = names.windows(2).find(|w| w[0] == w[1]) {
        panic!("{:?} twice", w[0]);
    }
    // A scan finds the same entry, for each entry looked up (ENTRY_LOOKUPS).
    let n = entries.len();
    let looked_up = n.min(ENTRY_LOOKUPS);
    for k in 0..looked_up {
        let i = if n <= ENTRY_LOOKUPS {
            k
        } else {
            k * (n - 1) / (ENTRY_LOOKUPS - 1)
        };
        let e = entries[i];
        assert_eq!(image.entry(e.name), Some(e), "entry({:?})", e.name);
    }
    assert_eq!(
        Some(image.manifest()),
        entries.get(image.manifest_index() as usize).copied()
    );
    for name in EXECUTABLES.into_iter().chain([MANIFEST_NAME, ""]) {
        assert_eq!(
            image.entry(name),
            entries.iter().find(|e| e.name == name).copied(),
            "entry({name:?})"
        );
    }
}

/// The builder's refusal of `image`'s names, if it refuses them: the
/// first entry, in table order, that it would refuse.
fn predicted_refusal(image: &Image<'_>) -> Option<BuildError> {
    image
        .entries()
        .filter(|e| e.kind != Kind::Manifest)
        .find_map(|e| {
            if e.name == MANIFEST_NAME {
                Some(BuildError::DuplicateName(e.name.into()))
            } else if EXECUTABLES.contains(&e.name) && e.kind != Kind::Executable {
                Some(BuildError::ReservedName(e.name.into()))
            } else {
                None
            }
        })
}

/// The length of the image the builder would write for `image`, if it
/// is at most [`REBUILD_MAX`]: the builder's layout, sorted by name, each
/// entry at an aligned offset after the table.
fn rebuilt_len(image: &Image<'_>) -> Option<u64> {
    let align = u64::from(image.alignment());
    let mut files: Vec<(&str, u64)> = image
        .entries()
        .map(|e| {
            let name = if e.kind == Kind::Manifest {
                MANIFEST_NAME
            } else {
                e.name
            };
            (name, e.data.len() as u64)
        })
        .collect();
    files.sort();
    let table_end = u64::from(HEADER_LEN) + files.len() as u64 * u64::from(ENTRY_LEN);
    let mut cursor = table_end;
    let mut len = table_end;
    for (_, n) in files {
        let offset = cursor.checked_add(align - 1)? & !(align - 1);
        let end = offset.checked_add(n)?;
        len = len.max(end);
        cursor = end;
        if len > REBUILD_MAX {
            return None;
        }
    }
    Some(len)
}

/// Rebuilds `image` from its values.
fn rebuild(image: &Image<'_>) -> Result<Vec<u8>, BuildError> {
    let mut b = Builder::new(image.alignment());
    for e in image.entries() {
        if e.kind == Kind::Manifest {
            b.manifest(e.data.to_vec());
        } else {
            b.add(e.name, e.kind, e.data.to_vec())?;
        }
    }
    b.build()
}

/// The values the round trip keeps: the major version, the alignment,
/// the manifest's contents, and every other entry's name, kind and
/// contents, sorted by name.
type Values<'a> = (u16, u32, &'a [u8], Vec<(&'a str, Kind, &'a [u8])>);

fn values<'a>(image: &Image<'a>) -> Values<'a> {
    let mut rest: Vec<_> = image
        .entries()
        .filter(|e| e.kind != Kind::Manifest)
        .map(|e| (e.name, e.kind, e.data))
        .collect();
    rest.sort_by(|a, b| a.0.cmp(b.0));
    (
        image.version().major,
        image.alignment(),
        image.manifest().data,
        rest,
    )
}

/// The round trip by value (module docs).
fn round_trip(image: &Image<'_>) -> Rebuild {
    if let Some(want) = predicted_refusal(image) {
        assert_eq!(
            rebuild(image).err(),
            Some(want.clone()),
            "the builder's refusal"
        );
        return Rebuild::Refused(want);
    }
    let Some(len) = rebuilt_len(image) else {
        return Rebuild::TooLarge;
    };
    let built = rebuild(image).expect("the builder writes what the reader read");
    assert_eq!(built.len() as u64, len, "the predicted layout");
    let back = Image::parse(&built).expect("the reader reads what the builder wrote");
    assert_eq!(values(&back), values(image), "the values changed");
    assert_eq!(back.manifest().name, MANIFEST_NAME);
    assert!(back.entries().all(|e| e.verify()), "a rebuilt digest");
    // On the builder's own output the round trip is exact.
    let twice = rebuild(&back).expect("the builder rewrites its own image");
    assert!(
        twice == built,
        "the builder's image didn't write back the same"
    );
    Rebuild::Same
}
