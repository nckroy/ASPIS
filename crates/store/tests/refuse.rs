// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every refusal of every decoder, each reached by one change to a block
//! that is accepted, which is then sealed again: a tag isn't what holds a
//! hostile block back. And every octet of a block that was changed after it
//! was sealed.

mod common;

use std::collections::BTreeSet;

use aspis_store::BLOCK_SIZE;
use aspis_store::format::{
    Refusal, Volume,
    key::{Key, Part},
    log::{LogRef, LogWriter, MAX_SET, Position, Transaction},
    node::{self, HEADER_LEN, MIN_FILL, NodeMut, NodeRef, Place, belongs},
    record::{NO_FLOOR, Value},
    root::{Fields, LogStart, MAX_GENESIS, ROOT_BLOCKS, ROOT_LEN, Root},
};
use aspis_store::testing::{KEY, LOCK, roundtrip};
use common::*;

/// A change to a block: octets to write at an offset.
type Change = (usize, &'static [u8]);

const LONGEST: Value<'static> = Value::Attribute(&[1; 512]);

const ONE: &[u8] = &[1];
const HIGH: &[u8] = &[0xff; 8];

fn changed<const N: usize>(from: &[u8; N], changes: &[Change]) -> Box<[u8; N]> {
    let mut out = Box::new(*from);
    for (at, octets) in changes {
        out[*at..at + octets.len()].copy_from_slice(octets);
    }
    assert!(*out != *from, "no change: {changes:?}");
    out
}

fn seen(cases: impl IntoIterator<Item = Refusal>) -> BTreeSet<&'static str> {
    cases.into_iter().map(Refusal::name).collect()
}

/// The refusals of [`NodeRef::check`]. In the sample leaf the records are
/// at 64 (112 octets, a header), 176 and 272 (96, pages), 368 (52, an
/// attribute), 420 (112), 532 (96), 628 (48) and 676 (112), and end at 788.
fn nodes() -> BTreeSet<&'static str> {
    use Refusal::*;
    let leaves: &[(&[Change], Refusal)] = &[
        // Where the number and the tag are on the disk.
        (&[(0, ONE)], Reserved),
        (&[(31, ONE)], Reserved),
        (&[(32, &[0])], Kind),
        (&[(32, &[3])], Kind),
        (&[(32, &[1])], Level),
        (&[(33, &[1])], Level),
        (&[(34, &[0, 7])], Count),
        (&[(34, &[0, 9])], Count),
        (&[(34, &[0xff, 0xff])], Count),
        (&[(36, &[2, 0xd3])], Count),
        (&[(36, &[2, 0xd5])], Count),
        (&[(36, &[0xff, 0xff])], Count),
        (&[(38, ONE)], Reserved),
        (&[(39, ONE)], Reserved),
        (&[(40, &[0; 8])], Generation),
        (&[(55, &[2])], Owner),
        // The first reserved block's address, and one past any volume.
        (&[(63, &[127])], Address),
        (&[(56, HIGH)], Address),
        (&[(788, ONE)], Reserved),
        (&[(4095, ONE)], Reserved),
        // The object's ID: its version, and an authority that is Nil or
        // Max.
        (&[(64 + 24, &[2])], Key),
        (&[(64, &[0; 16])], Key),
        (&[(64, &[0xff; 16])], Key),
        // Reserved attributes, and offsets that a header, a page and an
        // attribute don't have.
        (&[(176 + 32, &[0, 0, 0, 2])], Key),
        (&[(368 + 32, &[0, 0, 0, 0xff])], Key),
        (&[(64 + 43, ONE)], Key),
        (&[(176 + 43, ONE)], Key),
        (&[(176 + 36, &[0, 1, 0, 0])], Key),
        (&[(368 + 43, ONE)], Key),
        // The same key twice, and one too low.
        (&[(272 + 42, &[0])], Order),
        (&[(420 + 32, &[0])], Flags),
        (&[(628 + 32, &[0])], Kind),
        (&[(676, &[0])], Order),
        // Record kinds: unknown, or another's.
        (&[(64 + 44, &[0])], Kind),
        (&[(64 + 44, &[5])], Kind),
        (&[(64 + 44, &[3])], Kind),
        (&[(368 + 44, &[4])], Value),
        (&[(176 + 44, &[1])], Value),
        (&[(64 + 44, &[2])], Value),
        (&[(64 + 45, ONE)], Reserved),
        // A header's fields.
        (&[(112, &[0, 1, 0, 0, 0, 0, 0, 1])], Value),
        (&[(112, HIGH)], Value),
        (&[(112 + 8, &[0])], Value),
        (&[(112 + 31, ONE)], Flags),
        (&[(420 + 48 + 31, &[4])], Flags),
        (&[(420 + 48 + 8, &[0, 0, 0, 0x10, 0, 0, 0, 1])], Value),
        (&[(112 + 32, ONE)], Reserved),
        (&[(112 + 63, ONE)], Reserved),
        // A page's pointer: its address, and its birth, none or after the
        // node's.
        (&[(176 + 48, &[0; 8])], Pointer),
        (&[(176 + 48, HIGH)], Pointer),
        (&[(176 + 56, &[0; 8])], Generation),
        (&[(176 + 63, &[8])], Generation),
    ];
    let interiors: &[(&[Change], Refusal)] = &[
        (&[(32, &[2])], Level),
        (&[(33, &[0])], Level),
        (&[(33, &[12])], Level),
        (&[(34, &[0, 0]), (36, &[0, 0])], Count),
        (&[(34, &[0, 2])], Count),
        (&[(37, &[0x15])], Count),
        (&[(64, ONE)], Key),
        (&[(64 + 92, &[0; 44])], Key),
        (&[(64 + 92 + 35, &[2])], Key),
        (&[(64 + 92, &[0x11])], Order),
        (&[(64 + 44 + 7, &[127])], Pointer),
        (&[(64 + 44 + 15, &[9])], Generation),
        (&[(340, ONE)], Reserved),
    ];
    let mut met = Vec::new();
    for (block, cases) in [(leaf(), leaves), (interior(), interiors)] {
        assert!(NodeRef::check(&*block).is_ok());
        for (changes, want) in cases {
            let got = NodeRef::check(&*changed(&block, changes)).err();
            assert_eq!(got, Some(*want), "{changes:?}");
            met.push(*want);
        }
        for len in [0, 1, 64, 4095] {
            assert_eq!(NodeRef::check(&block[..len]).err(), Some(Length));
            met.push(Length);
        }
    }
    // An attribute a little too long.
    let mut long = blank();
    let mut node = NodeMut::init(&mut long, 0, 200, 7);
    let key = common_key(Part::Attribute(0x100), false);
    node.put_record(&key, &LONGEST).unwrap();
    let longer = changed(&long, &[(36, &[2, 0x31]), (64 + 46, &[2, 1]), (624, ONE)]);
    assert_eq!(NodeRef::check(&*longer).err(), Some(Value));
    seen(met)
}

fn common_key(part: Part, working: bool) -> Key {
    Key::new(a(), part, working)
}

/// The refusals of [`belongs`] and of [`node::open`]: a sound node that
/// isn't the one its parent names.
fn places() -> BTreeSet<&'static str> {
    let place = |block: &Octets, level, root| {
        let node = NodeRef::new(block);
        Place {
            pointer: seal_node(block, node.address(), 1).1,
            level,
            lower: Key::MIN,
            upper: None,
            root,
        }
    };
    let (leaf, inner) = (leaf(), interior());
    let (l, i) = (place(&leaf, 0, true), place(&inner, 1, true));
    let first = common_key(Part::Header, false);
    let last = Key::new(b(), Part::Header, false);
    let mut met = Vec::new();
    let mut case = |block: &Octets, volume: Volume, place: Place, want: Option<Refusal>| {
        let got = belongs(&**block, &volume, &place).err();
        assert_eq!(got, want, "{place:?}");
        met.extend(got);
        let (mut sealed, pointer) = seal_node(block, NodeRef::new(block).address(), 1);
        let got = node::open(&mut sealed, &KEY, &volume, &place).err();
        // Another address has another key, so the block doesn't open there.
        let moved = pointer.address != place.pointer.address;
        let want = if moved { Some(Refusal::Checksum) } else { want };
        assert_eq!(got, want, "{place:?}");
        met.extend(got);
    };
    case(&leaf, VOLUME, l, None);
    case(&inner, VOLUME, i, None);
    let other = Volume {
        uuid: AUTHORITY,
        ..VOLUME
    };
    // Whose volume a node is of is bound to it, and no octet of it says so.
    let open = |volume: Volume, place: Place| {
        let mut sealed = seal_node(&leaf, 200, 1).0;
        let was = sealed.clone();
        let got = node::open(&mut sealed, &KEY, &volume, &place).err();
        // Nothing in it is open then.
        assert!(sealed[..32] == was[..32] && NodeRef::check(&*sealed).is_err());
        got
    };
    assert_eq!(open(other, l), Some(Refusal::Checksum));
    for at in [0, 15, 16, 31] {
        let mut p = l;
        let mut octets = p.pointer.seal.octets();
        octets[at] ^= 1;
        p.pointer.seal = aspis_store::seal::Seal::from_octets(&octets);
        assert_eq!(open(VOLUME, p), Some(Refusal::Checksum));
    }
    let mut p = l;
    p.pointer.address += 1;
    case(&leaf, VOLUME, p, Some(Refusal::Address));
    let mut p = l;
    p.pointer.birth += 1;
    case(&leaf, VOLUME, p, Some(Refusal::Generation));
    case(&leaf, VOLUME, Place { level: 1, ..l }, Some(Refusal::Level));
    case(
        &leaf,
        VOLUME,
        Place { root: false, ..l },
        Some(Refusal::Fill),
    );

    // A leaf's first key may be past its bound, and an interior node's may
    // not.
    let low = |lower, p| Place { lower, ..p };
    let up = |upper, p| Place {
        upper: Some(upper),
        ..p
    };
    case(&leaf, VOLUME, low(first, l), None);
    let after = common_key(Part::Page(0), false);
    case(&leaf, VOLUME, low(after, l), Some(Refusal::Range));
    case(&inner, VOLUME, low(first, i), Some(Refusal::Range));
    let past = Key::new(b(), Part::Page(0), false);
    case(&leaf, VOLUME, up(past, l), None);
    case(&leaf, VOLUME, up(last, l), Some(Refusal::Range));
    case(&inner, VOLUME, up(last, i), Some(Refusal::Range));

    // Pointers that some volume has room for, and not this one: the last
    // is at 303 in the leaf and 203 in the interior node.
    let small = |blocks| Volume { uuid: UUID, blocks };
    case(&leaf, small(303), l, None);
    case(&leaf, small(302), l, Some(Refusal::Pointer));
    case(&inner, small(203), i, Some(Refusal::Pointer));

    // An empty leaf is a tree's root and nothing else.
    let mut empty = blank();
    NodeMut::init(&mut empty, 0, 200, 7);
    let p = place(&empty, 0, true);
    case(&empty, VOLUME, p, None);
    case(&empty, VOLUME, up(first, p), None);
    case(
        &empty,
        VOLUME,
        Place { root: false, ..p },
        Some(Refusal::Fill),
    );
    const { assert!(MIN_FILL > 0 && HEADER_LEN + MIN_FILL < 4096) };
    seen(met)
}

fn roots() -> BTreeSet<&'static str> {
    use Refusal::*;
    let cases: &[(&[Change], Refusal)] = &[
        (&[(0, b"X")], Magic),
        (&[(8, &[0, 2])], Unsupported),
        (&[(8, &[0, 0])], Unsupported),
        (&[(12, &[13])], Unsupported),
        // The algorithm before anything was encrypted, and a later one.
        (&[(13, &[1])], Unsupported),
        (&[(13, &[3])], Unsupported),
        (&[(14, ONE)], Reserved),
        (&[(23, ONE)], Unsupported),
        (&[(16, &[0x80])], Unsupported),
        (&[(31, ONE)], Unsupported),
        (&[(56, &[0; 8])], Generation),
        // The next generation belongs in the other slot.
        (&[(63, &[10]), (175, &[10])], Address),
        // The volume's size, and where its data starts.
        (&[(64, &[0, 0, 0, 0, 0, 0, 7, 0xff])], Size),
        (&[(64, &[0, 0, 1, 0, 0, 0, 0, 1])], Size),
        (&[(64, HIGH)], Size),
        (&[(79, &[129])], Size),
        // The tree's pointer and level.
        (&[(112, HIGH)], Pointer),
        (&[(112, &[0, 0, 0, 0, 0, 0, 0x10, 0])], Pointer),
        (&[(120, &[0; 8])], Generation),
        (&[(127, &[10])], Generation),
        (&[(160, &[12])], Level),
        (&[(161, ONE)], Reserved),
        (&[(167, ONE)], Reserved),
        // The log: at a bad address, on top of the tree, past its own
        // record, or an earlier one's with nothing to follow.
        (&[(176, &[0; 8])], Pointer),
        (&[(176, HIGH)], Pointer),
        (&[(182, &[0x10, 0])], Pointer),
        (&[(182, &[0, 201])], Pointer),
        (&[(175, &[10])], Log),
        (&[(175, &[8])], Log),
        (&[(191, ONE)], Log),
        (&[(192, ONE)], Log),
        (&[(168, &[0; 8]), (192, ONE)], Log),
        // The counters.
        (&[(224, &[0, 65])], Count),
        (&[(224, HIGH.first_chunk::<2>().unwrap())], Count),
        (&[(224, &[0, 1])], Reserved),
        (&[(226, ONE)], Reserved),
        (&[(224, &[0, 3])], Counter),
        (&[(256, &[0xff; 16])], Counter),
        (&[(280, ONE)], Reserved),
        (&[(1767, ONE)], Reserved),
        // The seed and the genesis record.
        (&[(1768, &[2])], Flags),
        (&[(1768, &[0])], Reserved),
        (&[(1769, ONE)], Reserved),
        (&[(1840, &[0x20, 1])], Value),
        (&[(1841, &[4])], Reserved),
        (&[(1842, ONE)], Reserved),
        (&[(1853, ONE)], Reserved),
        (&[(10039, ONE)], Reserved),
        // A second lock, and what is after it.
        (&[(10168, ONE)], Unsupported),
        (&[(10295, ONE)], Unsupported),
        (&[(10296, ONE)], Reserved),
        (&[(16319, ONE)], Reserved),
    ];
    let mut met = Vec::new();
    let good = root();
    // What both checks say of a record with these open octets, once it is
    // sealed.
    let check = |octets: &[u8; ROOT_LEN], slot| {
        let mut root = Box::new(Root::ZERO);
        *root.octets_mut() = *octets;
        let disk = seal_root(&mut root, 1);
        // The two checks alone: the round trip checks the record again.
        *root.octets_mut() = *disk;
        let opened = root.check(slot).and_then(|()| root.open(&KEY));
        assert_eq!(roundtrip::disk_root(&*disk, slot), opened);
        *root.octets_mut() = *octets;
        assert_eq!(root.check_opened(slot), opened);
        opened
    };
    for (changes, want) in cases {
        let octets = changed(good.octets(), changes);
        assert_eq!(check(&octets, 1), Err(*want), "{changes:?}");
        met.push(*want);
    }
    // The second counter's authority the same as the first's.
    let mut twice = *good.octets();
    twice.copy_within(232..248, 256);
    assert_eq!(check(&twice, 1), Err(Counter));
    assert_eq!(check(good.octets(), 0), Err(Address));
    // A kept log can't be past the last block.
    let kept = root_kept();
    let octets = changed(kept.octets(), &[(191, &[64])]);
    assert_eq!(check(&octets, 1), Ok(()));
    let octets = changed(kept.octets(), &[(191, &[65])]);
    assert_eq!(check(&octets, 1), Err(Log));
    // Another key's.
    let octets = changed(good.octets(), &[(80, ONE)]);
    let mut other = Box::new(Root::ZERO);
    *other.octets_mut() = *octets;
    assert!(good.is_of(&KEY) && !good.is_of(&[7; 32]) && !other.is_of(&KEY));
    seen(met)
}

/// The refusals of [`LogRef::check`]. In the first sample block the items
/// are at 64 (36 octets, an object), 100 (80, a header), 180 (64, a page)
/// and 244 (16, a tombstone), and end at 260.
fn log_blocks() -> BTreeSet<&'static str> {
    use Refusal::*;
    let [
        (first, at_first),
        (second, at_second),
        (counter, at_counter),
    ] = logs();
    let of_first: &[(&[Change], Refusal)] = &[
        (&[(16, &[4])], Flags),
        (&[(17, ONE)], Reserved),
        (&[(18, &[0, 0])], Count),
        (&[(18, &[0, 0]), (20, &[0, 0])], Count),
        (&[(18, &[0, 3])], Count),
        (&[(18, &[0, 5])], Count),
        (&[(18, &[0xff, 0xff])], Count),
        (&[(20, &[0, 195])], Count),
        (&[(20, &[0, 197])], Count),
        (&[(20, &[0xff, 0xff])], Count),
        (&[(22, ONE)], Reserved),
        (&[(23, ONE)], Reserved),
        (&[(31, &[8])], Generation),
        (&[(39, &[1])], Log),
        (&[(47, &[0])], Address),
        // The next block's address: reserved, past the volume, and this
        // one's own.
        (&[(48, &[0; 8])], Pointer),
        (&[(48, HIGH)], Pointer),
        (&[(54, &[0x10, 0])], Pointer),
        (&[(55, &[0x90])], Pointer),
        (&[(56, ONE)], Reserved),
        (&[(63, ONE)], Reserved),
        // Items: of no type, with a detail or a length they don't have,
        // and records of no object.
        (&[(64, &[0])], Kind),
        (&[(64, &[4])], Kind),
        (&[(65, ONE)], Reserved),
        (&[(67, &[31])], Value),
        (&[(102, &[0xff, 0xff])], Count),
        (&[(103, &[63])], Value),
        (&[(101, &[9])], Kind),
        (&[(180, &[1])], Value),
        // Keys: a bad object, a committed record, and out of order.
        (&[(68 + 24, &[2])], Key),
        (
            &[(104, &[0]), (104 + 12 + 31, &[0]), (104 + 12 + 8, HIGH)],
            Key,
        ),
        (&[(184 + 3, &[2])], Key),
        (&[(184 + 11, ONE)], Key),
        (&[(248 + 2, &[0, 2])], Key),
        // A page: another volume's block, and younger than its commit.
        (&[(196, HIGH)], Pointer),
        (&[(202, &[0x10, 0])], Pointer),
        (&[(211, &[11])], Generation),
        (&[(260, ONE)], Reserved),
        (&[(4063, ONE)], Reserved),
    ];
    // Items at 64 (an object), 100 (17, an attribute), 117 (an object) and
    // 153 (80, a header).
    let of_second: &[(&[Change], Refusal)] = &[
        (&[(117 + 4, &[0])], Order),
        (&[(117 + 4 + 21, &[0])], Order),
        (&[(18, &[0, 3]), (20, &[0, 89])], Order),
        (&[(18, &[0, 1]), (20, &[0, 36])], Order),
    ];
    let of_counter: &[(&[Change], Refusal)] = &[
        (&[(16, &[1])], Transaction),
        (&[(16, &[2])], Transaction),
        (&[(65, ONE)], Reserved),
        (&[(67, &[23])], Value),
        (&[(68, &[0xff; 16])], Counter),
        (&[(68, &[0; 16])], Counter),
        (&[(64, &[2, 1, 0, 12])], Transaction),
        (&[(18, &[0, 2])], Transaction),
    ];
    let mut met = Vec::new();
    for (block, position, cases) in [
        (&first, at_first, of_first),
        (&second, at_second, of_second),
        (&counter, at_counter, of_counter),
    ] {
        for (changes, want) in cases {
            let octets = changed(block, changes);
            let got = LogRef::check(&*octets, &VOLUME, &position).err();
            assert_eq!(got, Some(*want), "{changes:?}");
            let mut sealed = seal_log(&octets, &position, 1).0;
            let got = LogRef::open(&mut sealed, &KEY, &VOLUME, &position).err();
            assert_eq!(got, Some(*want), "{changes:?}");
            met.push(*want);
        }
    }
    // Two records with the same key.
    let mut twice = first.clone();
    twice.copy_within(180..244, 260);
    twice.copy_within(180..244, 244);
    let mut short = [0u8; 4096];
    short[..308].copy_from_slice(&twice[..308]);
    short[21] = 244;
    assert_eq!(LogRef::check(&short, &VOLUME, &at_first).err(), Some(Order));
    // A block that follows another log: of the same generation, address
    // and index, after another root record.
    let stale = Position {
        chain: [9; 32],
        ..at_first
    };
    let mut sealed = seal_log(&first, &at_first, 1).0;
    assert_eq!(
        LogRef::open(&mut sealed, &KEY, &VOLUME, &stale).err(),
        Some(Checksum)
    );
    met.push(Checksum);
    // Nothing in it is open then.
    assert!(sealed[16..4064].iter().all(|&o| o == 0));
    assert_eq!(
        LogRef::check(&first[..4095], &VOLUME, &at_first).err(),
        Some(Length)
    );
    // A log longer than one is.
    let far = Position {
        index: 64,
        ..at_first
    };
    let octets = changed(&first, &[(39, &[64])]);
    assert_eq!(LogRef::check(&*octets, &VOLUME, &far).err(), Some(Log));
    seen(met)
}

/// The records of a block.
type Records<'a> = &'a [(Key, Value<'a>)];
/// A log's blocks: whether each is a transaction's first and last one, and
/// its records.
type Blocks<'a> = &'a [(bool, bool, Records<'a>)];

/// The refusals of [`Transaction`], between blocks that are sound.
fn transactions() -> BTreeSet<&'static str> {
    let head = Value::Header(header(0, NO_FLOOR, 0, 1));
    let end = Position {
        base: 9,
        address: 400,
        index: 0,
        chain: [1; 32],
    };
    // What a transaction says of these blocks, or of the first it refuses.
    let add = |blocks: Blocks<'_>| {
        let mut t = Transaction::new();
        let mut result = Ok(false);
        for (first, last, records) in blocks {
            let mut block = blank();
            let mut w = LogWriter::new(&mut block, &end, *first);
            for (key, value) in *records {
                w.record(key, value).unwrap();
            }
            w.finish(401, *last).unwrap();
            let log = LogRef::check(&*block, &VOLUME, &end).unwrap();
            result = t.add(&log);
            if result.is_err() {
                break;
            }
        }
        result
    };
    let key = |object, part| Key::new(object, part, true);
    let name = |n: u32| Part::Attribute(0x100 + n);
    let ha = (key(a(), Part::Header), head);
    let hb = (key(b(), Part::Header), head);
    let na = |n| (key(a(), name(n)), Value::Tombstone);
    let nb = (key(b(), name(0)), Value::Tombstone);
    let idle = Value::Header(header(0, NO_FLOOR, 0, 0));
    let two = Value::Header(header(4097, NO_FLOOR, 0, 1));
    let pa = |n| (key(a(), Part::Page(n)), Value::Page(pointer(300, 5, 1)));

    let pages = [(key(a(), Part::Header), two), pa(0), pa(1), hb];
    assert_eq!(add(&[(true, true, &pages)]), Ok(true));
    assert_eq!(add(&[(true, true, &[ha, na(0), hb])]), Ok(true));
    assert_eq!(add(&[(true, false, &[ha]), (false, true, &[hb])]), Ok(true));
    assert_eq!(
        add(&[(true, false, &[ha, na(0)]), (false, true, &[na(1), hb])]),
        Ok(true)
    );
    let cases: &[(Blocks<'_>, Refusal)] = &[
        // It starts or ends in the wrong place.
        (&[(false, true, &[ha])], Refusal::Transaction),
        (
            &[(true, false, &[ha]), (true, true, &[hb])],
            Refusal::Transaction,
        ),
        (
            &[(true, true, &[ha]), (false, true, &[hb])],
            Refusal::Transaction,
        ),
        // An object without its header.
        (&[(true, true, &[na(0)])], Refusal::Transaction),
        (&[(true, true, &[ha, nb])], Refusal::Transaction),
        (
            &[(true, false, &[ha]), (false, true, &[nb])],
            Refusal::Transaction,
        ),
        // One that nobody committed.
        (
            &[(true, true, &[(key(a(), Part::Header), idle)])],
            Refusal::Flags,
        ),
        // A page past the object's end, in the header's block or not.
        (&[(true, true, &[ha, pa(0)])], Refusal::Key),
        (
            &[(true, true, &[(key(a(), Part::Header), two), pa(2)])],
            Refusal::Key,
        ),
        (
            &[
                (true, false, &[(key(a(), Part::Header), two)]),
                (false, true, &[pa(2)]),
            ],
            Refusal::Key,
        ),
        // Out of order between blocks.
        (
            &[(true, false, &[hb]), (false, true, &[ha])],
            Refusal::Order,
        ),
        (
            &[(true, false, &[ha, na(1)]), (false, true, &[na(1)])],
            Refusal::Order,
        ),
    ];
    let mut met = Vec::new();
    for (blocks, want) in cases {
        assert_eq!(add(blocks), Err(*want));
        met.push(*want);
    }
    // Too many objects, and too many blocks.
    let set: Vec<_> = (0..=MAX_SET as u64)
        .map(|n| (key(object(0x10000 + n, [0; 5]), Part::Header), head))
        .collect();
    assert_eq!(add(&[(true, true, &set[..MAX_SET])]), Ok(true));
    assert_eq!(add(&[(true, true, &set)]), Err(Refusal::Transaction));
    let start = [ha];
    let names: Vec<_> = (0..16).map(|n| [na(n)]).collect();
    let mut blocks: Vec<(bool, bool, Records<'_>)> = vec![(true, false, &start)];
    blocks.extend(names[..15].iter().map(|n| (false, false, &n[..])));
    assert_eq!(add(&blocks), Ok(false));
    blocks.push((false, true, &names[15]));
    assert_eq!(add(&blocks), Err(Refusal::Transaction));
    seen(met)
}

/// Each decoder refuses as it should, and no refusal is left that nothing
/// reaches.
#[test]
fn every_refusal() {
    let mut met = nodes();
    met.extend(places());
    met.extend(roots());
    met.extend(log_blocks());
    met.extend(transactions());
    let all: BTreeSet<_> = Refusal::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(met, all);
}

/// A root record whose write was torn, at any of its four blocks, is
/// refused: it has some blocks of the new record and some of the one that
/// was in the slot before.
#[test]
fn a_torn_root_record() {
    let record = |generation, genesis| {
        let mut root = Box::new(Root::ZERO);
        root.init(&KEY, &LOCK);
        let fields = Fields {
            generation,
            ..fields(LogStart::Here(400))
        };
        root.set_fields(&fields).unwrap();
        // Long enough that every block of the two differs.
        root.set_genesis(&[genesis; MAX_GENESIS]).unwrap();
        let mut sealed = Box::new(Root::ZERO);
        *sealed.octets_mut() = *seal_root(&mut root, generation as u32);
        sealed
    };
    let (old, new) = (record(9, 1), record(11, 2));
    let blocks = ROOT_BLOCKS as usize;
    for landed in 0..1_u32 << blocks {
        let mut torn = Box::new(Root::ZERO);
        *torn.octets_mut() = *old.octets();
        for i in (0..blocks).filter(|i| landed & 1 << i != 0) {
            let block = i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE;
            assert_ne!(old.octets()[block.clone()], new.octets()[block.clone()]);
            torn.octets_mut()[block.clone()].copy_from_slice(&new.octets()[block]);
        }
        let whole = landed == 0 || landed + 1 == 1 << blocks;
        let want = if whole {
            Ok(())
        } else {
            Err(Refusal::Checksum)
        };
        assert_eq!(torn.check(1), want, "{landed:04b}");
    }
}

/// A bit flipped in any octet of a sealed block is found out. What a
/// refused block had inside is zeros after, or was never opened.
#[test]
fn every_bit() {
    let step = 7;
    let (sealed, pointer) = seal_node(&interior(), 201, 2);
    let place = Place {
        pointer,
        level: 1,
        lower: Key::MIN,
        upper: None,
        root: true,
    };
    let page = aspis_store::Block([0x5a; 4096]);
    let (sealed_page, page_pointer) = seal_page(&page, 0, (300, 7), 8);
    let [(log, position), ..] = logs();
    let (sealed_log, _) = seal_log(&log, &position, 5);
    for bit in (0..4096 * 8).step_by(step) {
        let flipped = |block: &Octets| {
            let mut block = block.clone();
            block[bit / 8] ^= 1 << (bit % 8);
            block
        };
        let mut block = flipped(&sealed);
        assert!(node::open(&mut block, &KEY, &VOLUME, &place).is_err());
        let mut block = flipped(&sealed);
        assert!(node::scan(&mut block, &KEY, &UUID, 201).is_err());
        assert!(block[32..].iter().all(|&o| o == 0));
        let mut block = flipped(&sealed_page);
        let opened = page_pointer.open_page(&KEY, &UUID, &a(), 0, &mut block);
        assert_eq!(opened, Err(Refusal::Checksum));
        assert!(block.iter().all(|&o| o == 0));
        let mut block = flipped(&sealed_log);
        let got = LogRef::open(&mut block, &KEY, &VOLUME, &position).err();
        assert_eq!(got, Some(Refusal::Checksum));
    }
    let disk = seal_root(&mut root(), 3);
    let mut changed = Box::new(Root::ZERO);
    *changed.octets_mut() = *disk;
    // Damage to what says the version isn't taken for another version.
    let head = 0..32 * 8;
    for bit in head.chain((32 * 8..ROOT_LEN * 8).step_by(step)) {
        changed.octets_mut()[bit / 8] ^= 1 << (bit % 8);
        let magic = bit / 8 < 8;
        let want = [Refusal::Checksum, Refusal::Magic][usize::from(magic)];
        assert_eq!(changed.check(1), Err(want), "bit {bit}");
        changed.octets_mut()[bit / 8] ^= 1 << (bit % 8);
    }
    assert_eq!(changed.check(1), Ok(()));
}

/// Somebody without the key who changes a root record can make its checksum
/// right again. Its tag tells: of every field, open or not.
#[test]
fn a_root_record_changed_without_the_key() {
    let disk = seal_root(&mut root(), 3);
    let read = |octets: &[u8; ROOT_LEN]| {
        let mut root = Box::new(Root::ZERO);
        *root.octets_mut() = *octets;
        root
    };
    let fields = [
        10, 32, 39, 40, 55, 62, 63, 66, 71, 80, 111, 112, 160, 168, 176, 184, 192, 224, 232, 1768,
        1776, 1839, 1841, 1848, 1852, 10040, 10041, 10167, 16320, 16335, 16336, 16351,
    ];
    let mut outer = 0;
    for at in fields.into_iter().chain((0..16352).step_by(16)) {
        let mut octets = disk.clone();
        octets[at] ^= 1;
        let sum = aspis_crypto::hash::sha3_256(&octets[..16352]);
        octets[16352..].copy_from_slice(&sum);
        let mut root = read(&octets);
        // Some changes are no record of this version at all.
        if root.check(1).is_err() {
            assert!(!(112..1840).contains(&at), "{at}");
            outer += 1;
            continue;
        }
        assert_eq!(root.open(&KEY), Err(Refusal::Checksum), "octet {at}");
        // The private octets are zeros then.
        assert!(root.octets()[112..1840].iter().all(|&o| o == 0));
    }
    assert!(outer > 100, "{outer}");
    // With the same checksum again, the record itself is whole.
    let mut root = read(&disk);
    assert_eq!((root.check(1), root.open(&KEY)), (Ok(()), Ok(())));
}
