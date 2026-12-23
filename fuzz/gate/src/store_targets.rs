// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The object store's targets (C22): `store-format` for the codecs of its
//! blocks, and `store-mount` for a whole volume (ADR 0068, rules 1, 4 and
//! 5; ADR 0077, rules 2, 3, 5 and 10).
//!
//! The formats have no grammar: they are binary, and `docs/design/` gives
//! them as tables. A tag stops the fuzzer at the door. It doesn't stop
//! somebody who has the key, nor a store with a bug. So both targets also
//! take what is inside a block, which they seal with the test key.
//!
//! - **`store-format`** reads one block, or a few blocks of a log. Octet 0
//!   picks the codec ([`Codec`]), and says whether to pad the input with
//!   zeros to a whole block and whether the block is open. Two of them need
//!   no key: a root record as a loader reads it before anybody typed a
//!   passphrase, and the two places for a lock. A block that is
//!   accepted must encode again, from what was decoded, to the same octets,
//!   and open to them once it is sealed
//!   ([`aspis_store::testing::roundtrip`]). A node that is
//!   accepted in its place must also have only keys and pointers that
//!   belong there.
//! - **`store-mount`** changes a small volume that an honest store wrote,
//!   mounts it, and makes calls on it, some while the device fails, some
//!   without a number to seal with, and some after a crash. The changes are
//!   inside the blocks, or, in one of eight values of a flag, to what is on
//!   the disk. The input is a script of fixed records ([`Script`]). It
//!   checks that:
//!   - mount takes the volume, or says why not, and reads each block at
//!     most a few times; if there is no volume to take, the store doesn't
//!     write on what is there;
//!   - a store that was only restarted takes the disk that it left, and
//!     never one from before. Whatever was done to that disk without the
//!     key, it holds what it held, but for pages that don't open;
//!   - no number is given twice, which the crate's ledger sees to;
//!   - a volume that was taken is whole by the audit of the crate's own
//!     tests, before the calls and after them;
//!   - every object can then be read, changed and committed, and a page
//!     that can't be read is one that doesn't open;
//!   - each later mount, after a crash too, takes the volume, and its
//!     newest root record;
//!   - the last mount gives what was committed before it, object by object.

use std::{cell::Cell, rc::Rc, sync::OnceLock};

use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    Answer, BLOCK_SIZE, Block, Error, LOCK_LEN, Numbers, Source, Stat, Store, WITNESS_LEN,
    format::{
        Refusal, Volume,
        key::{Key, Part},
        log::{LogRef, Position, Transaction},
        node::{self, Content, HEADER_LEN, NodeRef, Place, belongs},
        pointer::Pointer,
        record::{COMMITTED, ObjectHeader, Value},
        root::{ROOT_LEN, SLOTS},
    },
    memory::MIN_FRAMES,
    mount::{self, MountReport, Probe, probe},
    seal::Seal,
    testing::{
        self, Image, KEY, LOCK, Loss, Model, Op, Room, Seeded, Shape, SimDisk, Workload, format,
        objects::{check_volume, device, fill, unfinished},
        plant, restart, roundtrip, samples,
    },
};

// ---- store-format ------------------------------------------------------

/// What `store-format`'s octet 0 picks, modulo their number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Codec {
    /// A tree node, by itself.
    Node,
    /// A root record in slot 0, and in slot 1.
    Root(usize),
    /// A log: its first position ([`POSITION`] octets), and its blocks.
    Log,
    /// A tree node in its place: the place ([`PLACE`] octets), and the
    /// node.
    Placed,
    /// A root record in slot 0 and in slot 1, as it is on the disk, for
    /// somebody without the key. If it is open, its checksum is made right.
    Outer(usize),
    /// The two places for a lock.
    Locks,
}

/// Octet 0's bits: the blocks are open, and not as they are on the disk; and
/// pad with zeros. A tree node by itself is always open, and so are locks.
const OPEN: u8 = 0x80;
const PAD: u8 = 0x40;

/// A log position's octets: the base, the address, the index and the
/// chain.
const POSITION: usize = 8 + 8 + 8 + 32;
/// A place's octets: the level, bit 0 for a tree's root and bit 1 for an
/// upper bound, the address, the birth, the volume's blocks, and the
/// bounds.
const PLACE: usize = 2 + 8 + 8 + 8 + 2 * Key::LEN;

/// The most blocks of a log that one input has, as many as a root record.
const LOG_BLOCKS: usize = ROOT_LEN / BLOCK_SIZE;

/// The longest input: a log's.
pub const FORMAT_MAX: usize = 1 + POSITION + LOG_BLOCKS * BLOCK_SIZE;

kinds! {
    /// The kinds `store-format` reaches: what was accepted, a log's block
    /// and the end of its transaction apart, and every refusal.
    pub const FORMAT_KINDS = ["node", "root", "log", "committed", "placed", "outer", "locks"];
    /// A refusal's name, which is the crate's ([`Refusal::name`]).
    pub fn refusal_kind(r: &Refusal) {
        Refusal::Length => "length",
        Refusal::Magic => "magic",
        Refusal::Unsupported => "unsupported",
        Refusal::Checksum => "checksum",
        Refusal::Reserved => "reserved",
        Refusal::Address => "address",
        Refusal::Generation => "generation",
        Refusal::Owner => "owner",
        Refusal::Kind => "kind",
        Refusal::Level => "level",
        Refusal::Count => "count",
        Refusal::Order => "order",
        Refusal::Key => "key",
        Refusal::Value => "value",
        Refusal::Flags => "flags",
        Refusal::Pointer => "pointer",
        Refusal::Fill => "fill",
        Refusal::Range => "range",
        Refusal::Size => "size",
        Refusal::Log => "log-position",
        Refusal::Counter => "counter",
        Refusal::Transaction => "transaction",
    }
}

/// The `N` octets at `at`, or zeros where there are fewer.
fn array<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    for (to, from) in out.iter_mut().zip(from.iter().skip(at)) {
        *to = *from;
    }
    out
}

fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(array(from, at))
}

/// `octets`, padded to `len` if the input asks for it.
fn padded(octets: &[u8], len: usize, flags: u8) -> Vec<u8> {
    let mut out = octets.to_vec();
    if flags & PAD != 0 && out.len() < len {
        out.resize(len, 0);
    }
    out
}

/// Runs `store-format`'s checks and returns its kinds.
fn run_format(data: &[u8]) -> Vec<&'static str> {
    let Some((&first, rest)) = data.split_first() else {
        return vec![refusal_kind(&Refusal::Length)];
    };
    let codec = match first & 7 {
        0 => Codec::Node,
        1 => Codec::Root(0),
        2 => Codec::Root(1),
        3 => Codec::Log,
        4 => Codec::Placed,
        5 => Codec::Outer(0),
        6 => Codec::Outer(1),
        _ => Codec::Locks,
    };
    let (kinds, result) = match codec {
        Codec::Node => {
            let octets = padded(rest, BLOCK_SIZE, first);
            if let Ok(block) = octets.as_slice().try_into() {
                // What a node that nobody checked gives doesn't matter.
                let node = NodeRef::new(block);
                let _ = (node.entries().count(), node.search(&Key::MIN));
                let _ = node::scan(&mut block.clone(), &KEY, &samples::UUID, 200);
            }
            (vec!["node"], roundtrip::node(&octets))
        }
        Codec::Root(slot) => {
            let octets = padded(rest, ROOT_LEN, first);
            let result = match first & OPEN {
                0 => roundtrip::disk_root(&octets, slot),
                _ => roundtrip::root(&octets, slot),
            };
            (vec!["root"], result)
        }
        Codec::Log => log(first, rest),
        Codec::Placed => (vec!["placed"], placed(first, rest, belongs)),
        Codec::Outer(slot) => {
            let octets = padded(rest, ROOT_LEN, first);
            let result = roundtrip::outer(&octets, slot, first & OPEN != 0);
            (vec!["outer"], result)
        }
        Codec::Locks => {
            let octets = padded(rest, 2 * LOCK_LEN, first);
            (vec!["locks"], roundtrip::locks(&octets))
        }
    };
    match result {
        Ok(()) => kinds,
        // The kinds of a log that is refused later.
        Err(why) if codec == Codec::Log => {
            let mut kinds = kinds;
            kinds.push(refusal_kind(&why));
            kinds
        }
        Err(why) => vec![refusal_kind(&why)],
    }
}

/// Reads a log's blocks, each at the position that the one before it gives,
/// and the transactions they make.
fn log(first: u8, rest: &[u8]) -> (Vec<&'static str>, Result<(), Refusal>) {
    let mut at = Position {
        base: u64_at(rest, 0),
        address: u64_at(rest, 8),
        index: u64_at(rest, 16),
        chain: array(rest, 24),
    };
    let mut kinds = Vec::new();
    let mut transaction = Transaction::new();
    let blocks = rest.get(POSITION..).unwrap_or(&[]);
    // One of no octets, if there is none.
    let blocks = blocks.chunks(BLOCK_SIZE).take(LOG_BLOCKS);
    let blocks = blocks.chain([&[][..]].into_iter().filter(|_| rest.len() <= POSITION));
    for block in blocks {
        let mut octets = padded(block, BLOCK_SIZE, first);
        if let Ok(whole) = <&mut [u8; BLOCK_SIZE]>::try_from(octets.as_mut_slice()) {
            let _ = LogRef::claims(whole, &KEY, &at);
            if first & OPEN == 0
                && let Err(why) = LogRef::open(whole, &KEY, &samples::VOLUME, &at)
            {
                return (kinds, Err(why));
            }
        }
        if let Err(why) = roundtrip::log(&octets, &samples::VOLUME, &at) {
            return (kinds, Err(why));
        }
        let log = LogRef::check(&octets, &samples::VOLUME, &at).expect("accepted");
        kinds.push("log");
        match transaction.add(&log) {
            Ok(false) => {}
            Ok(true) => {
                kinds.push("committed");
                transaction = Transaction::new();
            }
            Err(why) => return (kinds, Err(why)),
        }
        at = log.next();
    }
    (kinds, Ok(()))
}

/// What checks an open node in its place: [`belongs`], or a broken one
/// (`tests/oracles.rs`).
pub type Verify = for<'a> fn(&'a [u8], &Volume, &Place) -> Result<NodeRef<'a>, Refusal>;

/// `store-format`'s checks of a node in its place, on an input for that
/// codec.
pub fn check_placed(data: &[u8], verify: Verify) -> Result<(), Refusal> {
    let (first, rest) = data.split_first().expect("an input");
    placed(*first, rest, verify)
}

/// Checks a node in its place, and that what the check lets through does
/// belong there.
fn placed(first: u8, rest: &[u8], verify: Verify) -> Result<(), Refusal> {
    let octets = padded(rest.get(PLACE..).unwrap_or(&[]), BLOCK_SIZE, first);
    let flags = array::<1>(rest, 1)[0];
    let upper = Key::from_octets(&array(rest, 26 + Key::LEN));
    let place = Place {
        pointer: Pointer {
            address: u64_at(rest, 2),
            birth: u64_at(rest, 10),
            seal: Seal::NONE,
        },
        level: array::<1>(rest, 0)[0],
        lower: Key::from_octets(&array(rest, 26)),
        upper: (flags & 2 != 0).then_some(upper),
        root: flags & 1 != 0,
    };
    let volume = Volume {
        uuid: samples::UUID,
        blocks: u64_at(rest, 18),
    };
    if first & OPEN == 0 {
        // Nobody sealed it with this number and tag.
        let mut block = octets.try_into().map_err(|_| Refusal::Length)?;
        return node::open(&mut block, &KEY, &volume, &place).map(|_| ());
    }
    let node = verify(&octets, &volume, &place)?;
    roundtrip::node(&octets).expect("a node that belongs somewhere");
    assert_eq!(node.address(), place.pointer.address);
    assert_eq!(node.generation(), place.pointer.birth);
    assert_eq!(node.level(), place.level);
    for (key, content) in node.entries() {
        assert!(place.lower <= key && place.upper.is_none_or(|u| key < u));
        let pointer = match content {
            Content::Child(p) | Content::Record(Value::Page(p)) => p,
            Content::Record(_) => continue,
        };
        assert!((128..volume.blocks).contains(&pointer.address));
        assert!(pointer.birth <= place.pointer.birth);
    }
    // It belongs there once it is sealed, and in no other volume.
    let open = octets.as_slice().try_into().expect("a block");
    let (sealed, pointer) = samples::seal_node(open, place.pointer.address, 1);
    let place = Place {
        pointer: Pointer {
            seal: pointer.seal,
            ..place.pointer
        },
        ..place
    };
    let opens = |volume| node::open(&mut sealed.clone(), &KEY, &volume, &place).map(|_| ());
    assert_eq!(opens(volume), Ok(()));
    let other = Volume {
        uuid: samples::AUTHORITY,
        ..volume
    };
    assert_eq!(opens(other), Err(Refusal::Checksum));
    Ok(())
}

/// `store-format`: the store's codecs on any input (module docs).
pub fn store_format(data: &[u8]) {
    let _ = run_format(data);
}

/// The kinds an input reaches in `store-format`.
pub fn store_format_kinds(data: &[u8]) -> Vec<&'static str> {
    run_format(data)
}

/// A position's octets.
fn position(p: &Position) -> Vec<u8> {
    let numbers = [p.base, p.address, p.index].map(u64::to_be_bytes);
    [numbers.as_flattened(), &p.chain].concat()
}

/// A place's octets.
fn place(level: u8, node: &NodeRef<'_>, blocks: u64, lower: Key, upper: Option<Key>) -> Vec<u8> {
    let flags = 1 | if upper.is_some() { 2 } else { 0 };
    let numbers = [node.address(), node.generation(), blocks].map(u64::to_be_bytes);
    let upper = upper.unwrap_or(Key::MIN).octets();
    [
        &[level, flags],
        numbers.as_flattened(),
        &lower.octets(),
        &upper,
    ]
    .concat()
}

/// `octets` without the zeros at its end, for an input that asks to be
/// padded.
fn trimmed(octets: &[u8]) -> &[u8] {
    let end = octets.iter().rposition(|o| *o != 0).map_or(0, |at| at + 1);
    &octets[..end]
}

/// `store-format`'s generated seeds: the sample blocks of the crate's own
/// tests, whole and padded; and for each codec, one change for each
/// refusal it gives. The offsets are `crates/store/tests/refuse.rs`'s.
pub fn store_format_seeds() -> Vec<(String, Vec<u8>)> {
    let (leaf, inner) = (samples::leaf(), samples::interior());
    let (mut root, mut kept) = (samples::root(), samples::root_kept());
    // The same numbers as the samples have, so the same octets.
    let (disk, disk_kept) = (
        samples::seal_root(&mut root, 3),
        samples::seal_root(&mut kept, 4),
    );
    let logs = samples::logs();
    let open = OPEN | PAD;
    let mut out: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), Vec::new()),
        ("leaf-whole".into(), [&[0], &leaf[..]].concat()),
        ("interior-whole".into(), [&[0], &inner[..]].concat()),
        ("root-whole".into(), [&[2], &disk[..]].concat()),
        ("root-kept".into(), [&[2], &disk_kept[..]].concat()),
        ("root-long".into(), [&[2], &disk[..], &[0]].concat()),
        ("node-short".into(), vec![0, b'A']),
        (
            "log-short".into(),
            [&[3], &position(&logs[0].1)[..]].concat(),
        ),
    ];
    let mut whole = [&[3], &position(&logs[0].1)[..]].concat();
    for ((block, at), n) in logs.iter().zip(5..) {
        whole.extend_from_slice(&samples::seal_log(block, at, n).0[..]);
    }
    out.push(("log-whole".into(), whole));
    let last = &logs[2];
    let full: Vec<u8> = (0..LOG_BLOCKS).flat_map(|_| *last.0).collect();
    let full = [&[3 | OPEN], &position(&last.1)[..], &full].concat();
    assert_eq!(full.len(), FORMAT_MAX);
    out.push(("max-len".into(), full));

    let mut add = |name: &str, first: u8, head: &[u8], block: &[u8], changes: &[Change]| {
        let mut octets = block.to_vec();
        for (at, new) in changes {
            octets[*at..at + new.len()].copy_from_slice(new);
        }
        let input = [&[first], head, trimmed(&octets)].concat();
        out.push((name.into(), input));
    };

    let nodes: &[(&str, &[Change])] = &[
        ("leaf", &[]),
        ("leaf-seal", &[(0, b"X")]),
        ("leaf-kind", &[(32, &[3])]),
        ("leaf-level", &[(33, &[1])]),
        ("leaf-count", &[(34, &[0, 9])]),
        ("leaf-used", &[(36, &[0xff, 0xff])]),
        ("leaf-reserved", &[(38, &[1])]),
        ("leaf-address", &[(63, &[127])]),
        ("leaf-generation", &[(40, &[0; 8])]),
        ("leaf-owner", &[(55, &[2])]),
        ("leaf-tail", &[(4095, &[1])]),
        ("leaf-key", &[(64 + 24, &[2])]),
        ("leaf-page-offset", &[(176 + 43, &[1])]),
        ("leaf-order", &[(272 + 42, &[0])]),
        ("leaf-record-kind", &[(64 + 44, &[5])]),
        ("leaf-size", &[(112, &[0xff; 8])]),
        ("leaf-flags", &[(112 + 31, &[1])]),
        ("leaf-pointer", &[(176 + 48, &[0; 8])]),
        ("leaf-birth", &[(176 + 63, &[8])]),
    ];
    for (name, changes) in nodes {
        add(name, PAD, &[], &*leaf, changes);
    }
    let nodes: &[(&str, &[Change])] = &[
        ("interior", &[]),
        ("interior-level", &[(33, &[12])]),
        ("interior-count", &[(34, &[0, 2])]),
        ("interior-key", &[(64 + 92, &[0; 44])]),
        ("interior-order", &[(64 + 92, &[0x11])]),
        ("interior-pointer", &[(64 + 44 + 7, &[127])]),
        ("interior-birth", &[(64 + 44 + 15, &[9])]),
    ];
    for (name, changes) in nodes {
        add(name, PAD, &[], &*inner, changes);
    }

    add("root-unsealed", PAD | 2, &[], &disk[..], &[(300, &[1])]);
    add("root-other-slot", open | 1, &[], root.octets(), &[]);
    let roots: &[(&str, &[Change])] = &[
        ("root", &[]),
        ("root-magic", &[(0, b"X")]),
        ("root-major", &[(8, &[0, 2])]),
        ("root-minor", &[(11, &[7])]),
        ("root-feature", &[(23, &[1])]),
        ("root-reserved", &[(10296, &[1])]),
        ("root-generation", &[(56, &[0; 8])]),
        ("root-size", &[(64, &[0xff; 8])]),
        ("root-tree", &[(112, &[0xff; 8])]),
        ("root-level", &[(160, &[12])]),
        ("root-log", &[(175, &[10])]),
        ("root-log-address", &[(176, &[0; 8])]),
        ("root-counters", &[(224, &[0, 65])]),
        ("root-counter", &[(256, &[0xff; 16])]),
        ("root-seed-flag", &[(1768, &[2])]),
        ("root-genesis", &[(1840, &[0x20, 1])]),
    ];
    for (name, changes) in roots {
        add(name, open | 2, &[], root.octets(), changes);
    }

    // The same record for somebody without the key. What is encrypted may be
    // anything.
    out_of_key(&mut add, &disk);

    let [(first, at_first), _, (counter, at_counter)] = &logs;
    let (head, blocks) = (position(at_first), &**first);
    let on_disk = samples::seal_log(first, at_first, 5).0;
    let changed: &[Change] = &[(4063, &[0]), (4062, &[0])];
    add("log-unsealed", PAD | 3, &head, &*on_disk, changed);
    let of_first: &[(&str, &[Change])] = &[
        ("log", &[]),
        ("log-flags", &[(16, &[4])]),
        ("log-reserved", &[(17, &[1])]),
        ("log-count", &[(18, &[0xff, 0xff])]),
        ("log-address", &[(47, &[0])]),
        ("log-generation", &[(31, &[8])]),
        ("log-index", &[(39, &[1])]),
        ("log-next", &[(48, &[0; 8])]),
        ("log-item-kind", &[(64, &[4])]),
        ("log-item-length", &[(67, &[31])]),
        ("log-object", &[(68 + 24, &[2])]),
        ("log-page", &[(196, &[0xff; 8])]),
        // The transaction's first block starts none.
        ("log-not-first", &[(16, &[0])]),
    ];
    for (name, changes) in of_first {
        add(name, open | 3, &head, blocks, changes);
    }
    let head = position(at_counter);
    let of_counter: &[(&str, &[Change])] = &[
        ("log-counter", &[]),
        ("log-counter-flags", &[(16, &[1])]),
        ("log-counter-authority", &[(68, &[0xff; 16])]),
    ];
    for (name, changes) in of_counter {
        add(name, open | 3, &head, &**counter, changes);
    }

    let (l, i) = (NodeRef::new(&leaf), NodeRef::new(&inner));
    let header = Key::new(samples::a(), Part::Header, false);
    let last = Key {
        object: samples::b(),
        ..header
    };
    let page = Key::new(samples::a(), Part::Page(0), false);
    let right = place(0, &l, 4096, Key::MIN, None);
    type Placed<'a> = (&'a str, Vec<u8>, &'a [u8], &'a [Change]);
    let places: &[Placed<'_>] = &[
        ("placed-leaf", right.clone(), &*leaf, &[]),
        (
            "placed-interior",
            place(1, &i, 4096, Key::MIN, None),
            &*inner,
            &[],
        ),
        ("placed-address", right.clone(), &*leaf, &[(63, &[201])]),
        ("placed-birth", right.clone(), &*leaf, &[(47, &[8])]),
        (
            "placed-level",
            place(1, &l, 4096, Key::MIN, None),
            &*leaf,
            &[],
        ),
        ("placed-low", place(0, &l, 4096, page, None), &*leaf, &[]),
        (
            "placed-high",
            place(0, &l, 4096, Key::MIN, Some(last)),
            &*leaf,
            &[],
        ),
        (
            "placed-interior-low",
            place(1, &i, 4096, header, None),
            &*inner,
            &[],
        ),
        (
            "placed-small",
            place(0, &l, 302, Key::MIN, None),
            &*leaf,
            &[],
        ),
    ];
    for (name, head, block, changes) in places {
        add(name, open | 4, head, block, changes);
    }
    let mut below = right;
    below[1] = 0;
    add("placed-fill", open | 4, &below, &*leaf, &[]);
    add("placed-unsealed", PAD | 4, &below, &*leaf, &[]);
    out
}

/// A change of a block: where, and the octets there.
type Change = (usize, &'static [u8]);
/// Adds a seed: its name, octet 0, what comes before the block, the block,
/// and the changes of it.
type Add<'a> = dyn FnMut(&str, u8, &[u8], &[u8], &[Change]) + 'a;

/// The seeds that need no key, from a root record as it is on the disk.
fn out_of_key(add: &mut Add<'_>, disk: &[u8; ROOT_LEN]) {
    let right = OPEN | PAD;
    let outer: &[(&str, u8, &[Change])] = &[
        ("outer", PAD | 6, &[]),
        ("outer-torn", PAD | 6, &[(300, &[1])]),
        ("outer-forged", right | 6, &[(300, &[1])]),
        ("outer-lock-changed", right | 6, &[(10041, &[1])]),
        ("outer-second-lock", right | 6, &[(10295, &[1])]),
        ("outer-other-slot", right | 5, &[]),
        ("outer-slot-0", right | 5, &[(63, &[8])]),
        ("outer-another-key", right | 6, &[(80, &[1])]),
        ("outer-algorithm", right | 6, &[(13, &[1])]),
        ("outer-genesis", right | 6, &[(1840, &[0x20, 1])]),
        ("outer-size", right | 6, &[(64, &[0; 8])]),
        ("outer-reserved", right | 6, &[(16319, &[1])]),
        ("outer-minor", right | 6, &[(11, &[7])]),
    ];
    for (name, first, changes) in outer {
        add(name, *first, &[], disk, changes);
    }
    let mut locks = [0; 2 * LOCK_LEN];
    add("locks-empty", PAD | 7, &[], &locks, &[]);
    add("locks-short", 7, &[], &LOCK, &[]);
    locks[..LOCK_LEN].copy_from_slice(&LOCK);
    add("locks", PAD | 7, &[], &locks, &[]);
    locks[LOCK_LEN..].copy_from_slice(&LOCK);
    add("locks-both", PAD | 7, &[], &locks, &[]);
}

// ---- store-mount -------------------------------------------------------

/// The volumes' size in blocks, the least that a volume has.
const BLOCKS: u64 = 2048;

/// A script's first octets: the volume, the flags, and what the crash of a
/// mount, if there is one, leaves.
const HEAD: usize = 4;
/// A record's length: what, which, at (big-endian) and a big-endian number.
const RECORD: usize = 12;
/// The most records of a script.
const RECORDS: usize = 96;

/// The longest input.
pub const MOUNT_MAX: usize = HEAD + RECORD * RECORDS;

/// The flags of octet 1:
///
/// - the storage server was only restarted, so its witness is there, and
///   names what the volume was before the changes. Each later mount but the
///   ones after a crash has the last one's then;
/// - lose the root record of the newer or the older generation;
/// - give too few frames;
/// - make the checksum of a root record that was changed on the disk right
///   again, which needs no key.
const KEEP: u8 = 1;
const LOSE_NEWER: u8 = 2;
const LOSE_OLDER: u8 = 4;
const FEW_FRAMES: u8 = 8;
const FORGE: u8 = 0x10;
/// With all three of these, the changes are to what is on the disk. With
/// less, so in seven of eight values, they are inside the blocks, which are
/// sealed again after: the fuzzer would never get past a tag.
const SEALED: u8 = 0xe0;

/// A record's bit for a call, which comes after the mount. Without it the
/// record is a change of the volume before it.
const CALL: u8 = 0x80;

/// The most objects and pages that one input reads and changes at the end.
const MOST_OBJECTS: usize = 12;
const MOST_PAGES: u64 = 6;

/// The most reads of a mount: every block of the volume twice. An honest
/// mount reads the tree of each root record once, and a log and its pages
/// twice.
const MOST_READS: u64 = 2 * BLOCKS;

/// The kinds `store-mount` reaches: what the mount did, what a refused
/// volume was to a probe, and every error, of the mount, of a root record or
/// a log that it gave up, or of a call.
pub const MOUNT_KINDS: &[&str] = &[
    "mounted",
    "refused",
    "fell-back",
    "passed-over",
    "cut",
    "replayed",
    "finished",
    "dropped",
    "remounted",
    "crashed",
    "went-back",
    "wrong-page",
    "empty",
    "formatted",
    "foreign",
    "exists",
    "no-such-object",
    "invalid",
    "past-end",
    "no-space",
    "media",
    "checksum",
    "corrupt",
    "unsupported",
    "offline",
    "no-authority",
    "exhausted",
    "full",
    "wrong-key",
    "older",
    "no-number",
];

/// An error's name, which is the crate's ([`Error::name`]).
pub fn store_kind(e: &Error) -> &'static str {
    e.name()
}

/// A volume that an honest store wrote.
struct Base {
    image: Image,
    /// The same with its root records, its nodes and its logs open.
    inside: Image,
    /// The slot of the newer root record.
    newer: usize,
    /// The blocks that records change: the root records', the live tree's,
    /// the pages' and the logs'.
    places: Vec<u64>,
    /// The blocks of the log of each slot's root record.
    logs: [Vec<u64>; 2],
    /// The objects' IDs.
    ids: Vec<ObjectId>,
    /// The witness that the store left, of this very image.
    witness: [u8; WITNESS_LEN],
    /// What a mount of the image gives.
    held: Held,
}

/// The volumes that octet 0 picks from.
fn bases() -> &'static [Base] {
    static BASES: OnceLock<Vec<Base>> = OnceLock::new();
    BASES.get_or_init(|| {
        vec![
            // Nothing in it.
            base(&|_, _| {}),
            // Objects after a checkpoint, and a log of commits.
            base(&|store, model| {
                let shape = Shape {
                    objects: 5,
                    pages: 4,
                    commits: 4,
                };
                let authority = Uuid::from_octets([1; 16]);
                must(model, store, &Op::AddAuthority(authority));
                let mut calls = Workload::new(6, shape);
                for n in 0..90 {
                    let op = match calls.next(model) {
                        Op::Checkpoint if n > 40 => Op::Reserve(authority, 9),
                        op => op,
                    };
                    let _ = model.apply(store, &op);
                }
            }),
            // Objects whose commit is to be finished, and others with
            // changes that nobody committed.
            base(&|store, model| {
                for n in 1..=4 {
                    must(model, store, &Op::Create(id(n), 9, 9000));
                    must(model, store, &Op::Write(id(n), 1, n));
                    must(model, store, &Op::Commit(vec![id(n)]));
                }
                for op in unfinished(model, 2) {
                    must(model, store, &op);
                }
            }),
            // A tree of several leaves.
            base(&|store, model| {
                for n in 1..=2 {
                    must(model, store, &Op::Create(id(n), 9, 5000));
                    for a in 0..12 {
                        must(
                            model,
                            store,
                            &Op::SetAttribute(id(n), 0x100 + a, vec![a as u8; 400]),
                        );
                    }
                    must(model, store, &Op::Write(id(n), 0, n));
                    must(model, store, &Op::Commit(vec![id(n)]));
                }
                while store.work(8).expect("work") {}
                must(model, store, &Op::Checkpoint);
            }),
        ]
    })
}

/// An object's ID. That of 0 is of nobody's.
fn id(n: u64) -> ObjectId {
    match n {
        0 => ObjectId::from_octets([0; ObjectId::LEN]),
        n => samples::object(0x10000 + n, [n as u8; 5]),
    }
}

/// Prefixes for the volume of an input: seeded ones, until there are to be
/// no more numbers.
struct Ends {
    seeded: Seeded,
    left: Rc<Cell<u64>>,
}

impl Source for Ends {
    fn ask(&mut self, sealed: Option<u32>) -> Answer {
        let left = self.left.get();
        self.left.set(left.saturating_sub(1));
        match left {
            0 => Answer::Stop,
            _ => self.seeded.ask(sealed),
        }
    }
}

/// What makes the volumes' numbers.
struct Giver {
    /// The prefixes' next seed. The volumes were made with others.
    next: u64,
    /// How often the source answers before it says to stop.
    left: Rc<Cell<u64>>,
}

type Mounted<'a, 'd> = Store<'a, &'d mut SimDisk, Ends>;

impl Giver {
    fn new() -> Self {
        // The ledger watches every prefix from here on.
        restart(0);
        Self {
            next: 1 << 32,
            left: Rc::new(Cell::new(u64::MAX)),
        }
    }

    /// The numbers have no end again.
    fn mend(&self) {
        self.left.set(u64::MAX);
    }

    /// Mounts a volume, with new numbers. With `again`, the storage server
    /// restarted, and its witness is there. Without it, the computer did.
    fn mount<'a, 'd>(
        &mut self,
        disk: &'d mut SimDisk,
        room: &'a mut Room,
        again: bool,
    ) -> Result<(Mounted<'a, 'd>, MountReport), Error> {
        let source = Ends {
            seeded: Seeded::new(self.next),
            left: Rc::clone(&self.left),
        };
        self.next += 1;
        let memory = if again {
            room.memory_again()
        } else {
            room.memory()
        };
        mount::mount(disk, memory, &KEY, Numbers::new(source)?)
    }
}

fn must(model: &mut Model, store: &mut Store<'_, &mut SimDisk, Seeded>, op: &Op) {
    let done = model.apply(store, op);
    assert_eq!(done, Ok(true), "{op:?}");
}

/// Makes a volume, with what these calls leave in it.
fn base(calls: &dyn Fn(&mut Store<'_, &mut SimDisk, Seeded>, &mut Model)) -> Base {
    // Each volume's prefixes are the same in every run.
    restart(0);
    let mut disk = SimDisk::new(BLOCKS);
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    format(&mut disk, room.work(), samples::UUID).expect("a format");
    let (mut store, _) = testing::mount(&mut disk, room.memory()).expect("a mount");
    let mut model = Model::default();
    calls(&mut store, &mut model);
    let newer = (store.info().generation & 1) as usize;

    let image = disk.image().clone();
    let witness = *room.witness();
    let mut copy = SimDisk::from_image(image.clone());
    let again = testing::mount(&mut copy, room.memory_again());
    let held = held(&mut again.expect("a mount again").0);
    let inside = plant::inside(&image);
    let logs = [0, 1].map(|slot| {
        let log = plant::log(&image, slot);
        log.iter().map(|p| p.address).collect::<Vec<u64>>()
    });
    // The newer root record's first.
    let mut places: Vec<u64> = SLOTS.iter().flat_map(|s| *s..s + 4).collect();
    for slot in [newer, 1 - newer] {
        let tree = plant::read(&image, slot).fields().tree.address;
        let of_tree = plant::blocks(&image, tree).into_iter().map(|b| b.0);
        let of_log = logs[slot].iter().flat_map(|b| {
            let log = plant::pages(&LogRef::new(inside.block(*b)));
            [*b].into_iter().chain(log)
        });
        for block in of_tree.chain(of_log) {
            if !places.contains(&block) {
                places.push(block);
            }
        }
    }
    assert!(places.len() <= 256, "{} places", places.len());
    Base {
        image,
        inside,
        newer,
        places,
        logs,
        ids: model.objects.keys().copied().collect(),
        witness,
        held,
    }
}

/// A record of a script.
struct Record {
    what: u8,
    which: usize,
    at: usize,
    number: u64,
}

/// An input, taken apart. Octets that make no whole record are left.
struct Script<'a> {
    base: &'static Base,
    flags: u8,
    seed: u64,
    records: &'a [[u8; RECORD]],
}

impl<'a> Script<'a> {
    fn new(data: &'a [u8]) -> Self {
        let [volume, flags, high, low] = array(data, 0);
        let records = data.get(HEAD..).unwrap_or(&[]).as_chunks().0;
        let bases = bases();
        Self {
            base: &bases[usize::from(volume) % bases.len()],
            flags,
            seed: u64::from(u16::from_be_bytes([high, low])),
            records: &records[..records.len().min(RECORDS)],
        }
    }

    /// The changes of the volume, or the calls.
    fn records(&self, calls: bool) -> impl Iterator<Item = Record> + use<'a> {
        let records = self.records.iter().map(|r| Record {
            what: r[0],
            which: r[1].into(),
            at: u16::from_be_bytes([r[2], r[3]]).into(),
            number: u64_at(r, 4),
        });
        records.filter(move |r| (r.what & CALL != 0) == calls)
    }

    /// Whether the changes are to what is on the disk, and need no key.
    fn sealed(&self) -> bool {
        self.flags & SEALED == SEALED
    }
}

/// Makes a call of the disk fail: which sort, after how many, and whether
/// each later one fails too. Or lets the numbers end after so many.
fn fail(disk: &mut SimDisk, numbers: &Cell<u64>, r: &Record) {
    let (after, lasts) = (r.number % 64, r.at & 1 != 0);
    match r.which % 5 {
        0 => disk.fail_read(after, lasts),
        1 => disk.fail_write(after, lasts),
        2 => disk.fail_flush(after, lasts),
        3 => disk.break_block(r.number % BLOCKS),
        _ => numbers.set(after),
    }
}

/// The disk that a script makes of its volume, which doesn't fail yet.
fn changed(script: &Script<'_>) -> SimDisk {
    let base = script.base;
    let mut image = base.image.clone();
    if script.sealed() {
        damage(script, &mut image);
        for slot in [0, 1].into_iter().filter(|_| script.flags & FORGE != 0) {
            if plant::raw(&image, slot).octets() != plant::raw(&base.image, slot).octets() {
                plant::forge(&mut image, slot, |_| {});
            }
        }
    } else if script.records(false).any(|r| r.what % 8 != FAULT) {
        plant::change(&mut image, |inside| damage(script, inside));
    }
    let lose = [(LOSE_NEWER, base.newer), (LOSE_OLDER, 1 - base.newer)];
    for (_, slot) in lose.iter().filter(|(f, _)| script.flags & f != 0) {
        for block in SLOTS[*slot]..SLOTS[*slot] + 4 {
            image.set_block(block, &[0; BLOCK_SIZE]);
        }
    }
    SimDisk::from_image(image)
}

/// A change's kind that makes the disk or the numbers fail, and changes no
/// octet.
const FAULT: u8 = 7;

/// Makes the changes that a script says.
fn damage(script: &Script<'_>, image: &mut Image) {
    let base = script.base;
    for r in script.records(false).filter(|r| r.what % 8 != FAULT) {
        let at = r.at % BLOCK_SIZE;
        let address = base.places[r.which % base.places.len()];
        let mut block = Box::new(*image.block(address));
        let number = r.number.to_be_bytes();
        let mut put = |octets: &[u8]| {
            let at = at.min(BLOCK_SIZE - octets.len());
            block[at..at + octets.len()].copy_from_slice(octets);
        };
        match r.what % 8 {
            0 => put(&number[7..]),
            1 => block[at] ^= number[7],
            2 => put(&number),
            3 => put(&number[4..]),
            4 => {
                // The rest of the block as another one has it.
                let other = r.number as usize % base.places.len();
                block[at..].copy_from_slice(&image.block(base.places[other])[at..]);
            }
            5 => block.fill(0),
            _ => {
                // As many octets as a record may have, from elsewhere.
                let from = (r.number >> 16) as usize % BLOCK_SIZE;
                let len = r.number as usize % 600;
                let len = len.min(BLOCK_SIZE - at.max(from));
                block.copy_within(from..from + len, at);
            }
        }
        image.set_block(address, &block);
    }
}

/// The kinds that a mount's report has.
fn report_kinds(report: &MountReport, kinds: &mut Vec<&'static str>) {
    for (kind, why) in [
        ("fell-back", report.fell_back),
        ("passed-over", report.passed_over),
        ("cut", report.cut),
    ] {
        if let Some(why) = why {
            kinds.extend([kind, store_kind(&why)]);
        }
    }
    for (kind, count) in [
        ("replayed", report.replayed),
        ("finished", report.finished),
        ("dropped", report.dropped),
    ] {
        kinds.extend((count > 0).then_some(kind));
    }
}

/// What a store says of the volume that mount refused.
fn refused(disk: &mut SimDisk, room: &mut Room, kinds: &mut Vec<&'static str>) {
    disk.mend();
    disk.settle();
    let there = probe(disk, room.work()).expect("a device that works");
    let formatted = format(disk, room.work(), samples::UUID);
    match there {
        Probe::Empty => {
            kinds.push("empty");
            assert_eq!(formatted, Ok(()));
            testing::mount(&mut *disk, room.memory()).expect("the new volume");
        }
        Probe::Formatted => {
            kinds.push("formatted");
            assert_eq!((formatted, disk.events()), (Err(Error::Exists), 0));
        }
        Probe::Foreign => {
            kinds.push("foreign");
            assert_eq!((formatted, disk.events()), (Err(Error::Invalid), 0));
        }
    }
}

/// Makes a call that a record says. The errors are for the caller to count.
fn call(
    store: &mut Mounted<'_, '_>,
    numbers: &Cell<u64>,
    r: &Record,
    ids: &[ObjectId],
) -> Result<(), Error> {
    let id = ids[r.which % ids.len()];
    let n = r.number;
    let authority = Uuid::from_octets([r.which as u8; 16]);
    let mut block = Box::new(Block::ZERO);
    match (r.what & !CALL) % CALLS {
        0 => store.create(id, 9, n),
        1 => {
            fill(r.at as u64, &mut block);
            store.write_page(id, n, &block)
        }
        2 => store.resize(id, n),
        3 => store.delete(id),
        4 => {
            let value = vec![r.at as u8; n as usize % 520];
            store.set_attribute(id, 0xfe + r.at as u32 % 16, &value)
        }
        5 => store
            .remove_attribute(id, 0xfe + r.at as u32 % 16)
            .map(|_| ()),
        6 => store.revert(id),
        7 => {
            let named = ids.iter().enumerate().take(64);
            let named = named.filter(|(i, _)| n >> i & 1 != 0);
            let set: Vec<ObjectId> = named.map(|(_, id)| *id).collect();
            store.commit(&set)
        }
        8 => store.work(n % 64).map(|_| ()),
        9 => store.checkpoint(),
        10 => store.add_authority(&authority),
        11 => store.reserve_block(&authority, n as u32).map(|_| ()),
        12 => store.read_page(id, n, &mut block),
        13 => store.replace_seed(&[r.at as u8; 64]),
        14 => {
            // Every other one brings a lock, of which one is all zeros.
            let lock = [r.which as u8 / 2; LOCK_LEN];
            let relock = (r.which % 2 == 1).then_some(&lock);
            store.set_genesis(&vec![r.at as u8; n as usize % 8200], relock)
        }
        _ => {
            fail(device::<&mut SimDisk, _>(store), numbers, r);
            Ok(())
        }
    }
}

/// How many calls there are in [`call`], and the three that take the volume
/// from its store: a mount again, first of the disk as it was before the
/// last mount; a mount again; and one after a crash.
const CALLS: u8 = 16;
const BACK: u8 = 0xfd;
const REMOUNT: u8 = 0xfe;
const CRASH: u8 = 0xff;

/// What a volume holds, as calls see it: each object's ID, its size and
/// state, a sum of some of its pages, and its attributes.
pub type Held = Vec<(
    ObjectId,
    Stat,
    Vec<Result<u64, Error>>,
    Vec<Option<Vec<u8>>>,
)>;

/// Reads the volume's objects: every one's size and state, some of its
/// pages, and the attributes that [`call`] sets.
fn held<S: Source>(store: &mut Store<'_, &mut SimDisk, S>) -> Held {
    let mut out: Held = Vec::new();
    let mut block = Box::new(Block::ZERO);
    while let Some((id, stat)) = store
        .next_object(out.last().map(|o| o.0))
        .expect("the next object")
    {
        let count = stat.size.div_ceil(BLOCK_SIZE as u64);
        let first = 0..count.min(MOST_PAGES);
        let last = (count > MOST_PAGES).then(|| count - 1);
        let pages = first.chain(last).map(|page| {
            let read = store.read_page(id, page, &mut block);
            // Pages that differ in one octet have other sums.
            read.map(|()| {
                let add = |sum: u64, o: &u8| (sum ^ u64::from(*o)).wrapping_mul(0x100_0000_01b3);
                block.0.iter().fold(0xcbf2_9ce4_8422_2325, add)
            })
        });
        let pages: Vec<Result<u64, Error>> = pages.collect();
        assert!(
            pages
                .iter()
                .all(|p| matches!(p, Ok(_) | Err(Error::Checksum))),
            "{pages:?}"
        );
        let mut buffer = [0; 512];
        let attributes = (0x100..0x110).map(|a| {
            let value = store.attribute(id, a, &mut buffer).expect("an attribute");
            value.map(<[u8]>::to_vec)
        });
        let attributes = attributes.collect();
        out.push((id, stat, pages, attributes));
    }
    out
}

/// Reads, changes and commits what the volume holds, and gives what it
/// then holds.
fn exercise(store: &mut Mounted<'_, '_>, ids: &[ObjectId], kinds: &mut Vec<&'static str>) -> Held {
    let mut block = Box::new(Block::ZERO);
    for (id, stat, pages, _) in held(store).into_iter().take(MOST_OBJECTS) {
        if pages.iter().any(|p| p.is_err()) {
            kinds.push("wrong-page");
        }
        if stat.size > 0 {
            fill(stat.size, &mut block);
            store.write_page(id, 0, &block).expect("a page of its own");
        }
        // Growing may have to read a damaged page.
        let grown = store.resize(id, stat.size.saturating_add(5));
        assert!(
            matches!(
                grown,
                Ok(()) | Err(Error::Checksum | Error::NoSpace | Error::Invalid)
            ),
            "{grown:?}"
        );
        store.resize(id, stat.size / 2).expect("less");
        store.commit(&[id]).expect("a commit");
    }
    // What the calls changed and nobody committed yet.
    for id in ids {
        let done = store.commit(&[*id]);
        assert!(
            matches!(done, Ok(()) | Err(Error::NoSuchObject)),
            "{done:?}"
        );
    }
    let mut steps = 0;
    while store.work(1000).expect("work") {
        steps += 1;
        assert!(steps < 100, "work without an end");
    }
    check_volume(store);
    held(store)
}

/// Whether a volume holds what it held before somebody without the key
/// changed its disk. A page that doesn't open any more says so.
pub fn still_holds(now: &Held, before: &Held) -> bool {
    let same = |(a, b): (&Result<u64, Error>, &Result<u64, Error>)| a.is_err() || a == b;
    now.len() == before.len()
        && now.iter().zip(before).all(|(now, before)| {
            (now.0, now.1, &now.3) == (before.0, before.1, &before.3)
                && now.2.len() == before.2.len()
                && now.2.iter().zip(&before.2).all(same)
        })
}

/// The first mount of the disk that a script made.
fn first_mount(
    script: &Script<'_>,
    disk: &mut SimDisk,
    room: &mut Room,
    giver: &mut Giver,
) -> Result<MountReport, Error> {
    let (reads, writes, _) = disk.calls();
    let result = giver.mount(disk, room, true).map(|(mut store, report)| {
        let kept = script.flags & KEEP != 0;
        assert!(
            !kept || report.fell_back.is_none(),
            "a mount that went back"
        );
        if kept && script.sealed() {
            device(&mut store).mend();
            let now = held(&mut store);
            assert!(still_holds(&now, &script.base.held), "another state");
        }
        report
    });
    let (after, wrote, _) = disk.calls();
    if let Err(Error::WrongKey | Error::Older | Error::Unsupported | Error::Invalid) = result {
        assert_eq!(wrote, writes, "a write to a volume that was refused");
    }
    // The pages that were compared are few.
    assert!(after - reads <= MOST_READS, "{} reads", after - reads);
    result
}

/// Runs `store-mount`'s checks and returns its kinds. `meddle` gets the
/// disk before the last mount, to be what a broken store would leave
/// (`tests/oracles.rs`).
pub fn check_mount(data: &[u8], meddle: fn(&mut SimDisk)) -> Vec<&'static str> {
    let script = Script::new(data);
    let mut giver = Giver::new();
    let numbers = Rc::clone(&giver.left);
    let mut disk = changed(&script);
    for r in script.records(false).filter(|r| r.what % 8 == FAULT) {
        fail(&mut disk, &numbers, &r);
    }
    let frames = MIN_FRAMES - usize::from(script.flags & FEW_FRAMES != 0);
    let mut room = Room::new(BLOCKS, frames);
    let keeps = script.flags & KEEP != 0;
    if keeps {
        *room.witness() = script.base.witness;
    }
    let mut kinds = Vec::new();
    let mut result = first_mount(&script, &mut disk, &mut room, &mut giver);
    if result == Err(Error::NoNumber) {
        // The server ends, and its next run gets numbers.
        kinds.extend(["refused", store_kind(&Error::NoNumber)]);
        giver.mend();
        result = first_mount(&script, &mut disk, &mut room, &mut giver);
        assert_ne!(result, Err(Error::NoNumber));
    }
    let report = match result {
        Ok(report) => report,
        Err(e) => {
            kinds.extend(["refused", store_kind(&e)]);
            let mut room = Room::new(BLOCKS, MIN_FRAMES);
            refused(&mut disk, &mut room, &mut kinds);
            return kinds;
        }
    };
    kinds.push("mounted");
    report_kinds(&report, &mut kinds);
    disk.mend();
    giver.mend();

    // The volume is an honest store's from here on.
    let mut ids = script.base.ids.clone();
    ids.extend((0..=6).map(id).filter(|i| !script.base.ids.contains(i)));
    let mut calls = script.records(true).peekable();
    let mut crashes = script.seed;
    let mut again = keeps;
    loop {
        let began = disk.image().clone();
        let mounted = giver.mount(&mut disk, &mut room, again);
        let (mut store, report) = mounted.expect("a mount again");
        // What the store wrote last is whole, whatever it was made of.
        assert_eq!(report.fell_back, None, "a tree the store wrote");
        assert_eq!(report.passed_over, None, "a root record the store wrote");
        report_kinds(&report, &mut kinds);
        check_volume(&mut store);
        device(&mut store).settle();
        let mut end = None;
        for r in calls.by_ref() {
            if let BACK | REMOUNT | CRASH = r.what {
                end = Some(r);
                break;
            }
            device(&mut store).settle();
            if let Err(e) = call(&mut store, &numbers, &r, &ids) {
                kinds.push(store_kind(&e));
                // No block may go out under a number that isn't new.
                assert!(e != Error::NoNumber || store.info().offline);
            }
        }
        device(&mut store).mend();
        giver.mend();
        if end.is_none() && !store.info().offline {
            check_volume(&mut store);
            let before = exercise(&mut store, &ids, &mut kinds);
            meddle(&mut disk);
            let mounted = giver.mount(&mut disk, &mut room, keeps);
            let (mut store, _) = mounted.expect("the last mount");
            assert!(
                held(&mut store) == before,
                "a commit isn't what was mounted"
            );
            check_volume(&mut store);
            return kinds;
        }
        again = keeps;
        match end {
            Some(r) if r.what == CRASH => {
                // Within the last call, or after it.
                crashes = crashes.wrapping_add(r.number);
                let point = r.number as usize % (disk.events() + 1);
                disk = SimDisk::from_image(disk.crash(point, Loss::Random(crashes)));
                again = false;
                kinds.push("crashed");
            }
            Some(r) if r.what == BACK => {
                // The disk's driver shows the store's next run what was
                // there before this one. That one ends, and wrote nothing.
                let mut old = SimDisk::from_image(began);
                let shown = giver.mount(&mut old, &mut room, true).map(|_| ());
                assert_eq!((shown, old.calls().1), (Err(Error::Older), 0));
                again = true;
                kinds.extend(["went-back", store_kind(&Error::Older)]);
            }
            _ => kinds.push("remounted"),
        }
    }
}

/// `store-mount`: a changed volume, mounted and used (module docs).
pub fn store_mount(data: &[u8]) {
    let _ = check_mount(data, |_| {});
}

/// The kinds an input reaches in `store-mount`.
pub fn store_mount_kinds(data: &[u8]) -> Vec<&'static str> {
    check_mount(data, |_| {})
}

/// A record of a seed: what, which, at and the number.
type Line = (u8, u8, u16, u64);

/// A script, for a seed: the volume, the flags, and its records.
fn script(volume: u8, flags: u8, records: &[Line]) -> Vec<u8> {
    let mut out = vec![volume, flags, 0, 1];
    for (what, which, at, number) in records {
        out.extend([*what, *which]);
        out.extend(at.to_be_bytes());
        out.extend(number.to_be_bytes());
    }
    out
}

/// The node that a block of a volume is, if it is one.
fn node_at(b: &Base, block: u64) -> Result<NodeRef<'_>, Refusal> {
    NodeRef::check(b.inside.block(block))
}

/// `store-mount`'s generated seeds: each volume as it is; damage to what is
/// on the disk, and to what is inside; and calls for each error.
pub fn store_mount_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, volume, flags, records: &[Line]| {
        out.push((name.into(), script(volume, flags, records)));
    };
    // The changes are inside, or to what is on the disk.
    let (inside, sealed) = (0, SEALED);
    for volume in 0..bases().len() as u8 {
        for (name, flags) in [
            ("", inside),
            ("-older", LOSE_NEWER),
            ("-newer", LOSE_OLDER),
            ("-kept", KEEP),
            ("-kept-older", KEEP | LOSE_NEWER),
            ("-kept-newer", KEEP | LOSE_OLDER),
        ] {
            add(&format!("volume-{volume}{name}"), volume, flags, &[]);
        }
    }
    // The places of a volume: 8 blocks of root records, and then the
    // tree's, its pages' and its logs' by their addresses.
    let of = |volume: usize, wanted: &dyn Fn(&Base, u64) -> bool| -> u8 {
        let base = &bases()[volume];
        let mut found = base.places.iter().skip(8);
        let found = found.position(|b| wanted(base, *b));
        8 + found.expect("a block of this sort") as u8
    };
    let leaf = |b: &Base, block: u64| node_at(b, block).is_ok_and(|n| n.is_leaf() && n.count() > 0);
    let inner = |b: &Base, block: u64| node_at(b, block).is_ok_and(|n| !n.is_leaf());
    let logged = |b: &Base, block: u64| b.logs[b.newer].first() == Some(&block);
    // A page of the tree, and one that only the log names.
    let named = |b: &Base, block: u64| {
        let logs = b.logs[b.newer].iter();
        logs.flat_map(|l| plant::pages(&LogRef::new(b.inside.block(*l))))
            .any(|p| p == block)
    };
    let page = |b: &Base, block: u64| {
        node_at(b, block).is_err()
            && !named(b, block)
            && !b.logs.iter().flatten().any(|l| *l == block)
    };
    let (leaf1, leaf3) = (of(1, &leaf), of(3, &leaf));
    let (inner3, log1) = (of(3, &inner), of(1, &logged));
    let (page1, page3) = (of(1, &named), of(3, &page));
    let (octet, flip, wide) = (0, 1, 2);
    let (blank, fault) = (5, FAULT);
    let newer = |volume: usize| 4 * bases()[volume].newer as u8;

    add("no-roots", 1, LOSE_NEWER | LOSE_OLDER, &[]);
    let zeroed: Vec<_> = (0..8).map(|n| (blank, n, 0, 0)).collect();
    add("empty-disk", 0, sealed, &zeroed);
    // Something that isn't a volume, though it has two root slots.
    add("foreign", 1, sealed, &[(flip, 0, 0, 1), (flip, 4, 0, 1)]);
    add("few-frames", 1, FEW_FRAMES, &[]);
    add("version", 1, inside, &[(octet, newer(1), 9, 2)]);
    add(
        "another-key",
        1,
        inside | LOSE_OLDER,
        &[(flip, newer(1), 80, 1)],
    );
    // One root record is somebody else's, so the other one counts.
    add("another-keys-root", 1, inside, &[(flip, newer(1), 80, 1)]);
    let forged = sealed | FORGE;
    add("root-forged", 1, forged, &[(flip, newer(1), 200, 1)]);
    add(
        "root-forged-alone",
        1,
        forged | LOSE_OLDER,
        &[(flip, newer(1), 200, 1)],
    );
    // The third block of a record has the locks: another lock, and one more.
    add("root-relocked", 1, forged, &[(flip, newer(1) + 2, 1848, 1)]);
    add(
        "root-two-locks",
        1,
        forged,
        &[(flip, newer(1) + 2, 1976, 1)],
    );
    // The store was only restarted, and its witness is there.
    let kept = sealed | KEEP;
    add(
        "kept-root-forged",
        1,
        kept | FORGE,
        &[(flip, newer(1), 200, 1)],
    );
    add("kept-log-cut", 1, kept, &[(blank, log1, 0, 0)]);
    add("kept-leaf-unsealed", 3, kept, &[(flip, leaf3, 100, 1)]);
    add("kept-page-damaged", 3, kept, &[(flip, page3, 9, 1)]);
    // The newer root record's tree alone is damaged. The witness lets no
    // mount go back to the older one, whose tree is whole.
    let tree1 = of(1, &|b: &Base, block: u64| {
        let tree = |slot| plant::read(&b.image, slot).fields().tree.address;
        assert_ne!(tree(0), tree(1), "two trees");
        block == tree(b.newer)
    });
    add("tree-damaged", 1, sealed, &[(flip, tree1, 100, 1)]);
    add("kept-tree-damaged", 1, kept, &[(flip, tree1, 100, 1)]);
    add("kept-few-frames", 1, KEEP | FEW_FRAMES, &[]);
    add(
        "root-torn",
        1,
        sealed,
        &[(blank, newer(1) + 3, 0, 0), (flip, newer(1), 200, 1)],
    );
    add("leaf-unsealed", 1, sealed, &[(flip, leaf1, 100, 1)]);
    add(
        "leaf-unsealed-alone",
        1,
        sealed | LOSE_OLDER,
        &[(flip, leaf1, 100, 1)],
    );
    add("leaf-key", 3, inside, &[(octet, leaf3, 64 + 24, 2)]);
    add(
        "leaf-of-another",
        3,
        inside,
        &[(4, leaf3, 0, u64::from(inner3))],
    );
    add(
        "leaf-moved-record",
        3,
        inside,
        &[(6, leaf3, 300, (112 << 16) | 200)],
    );
    add(
        "inner-pointer",
        3,
        inside,
        &[(wide, inner3, 64 + 44, u64::MAX)],
    );
    add(
        "inner-itself",
        3,
        inside | LOSE_OLDER,
        &[(wide, inner3, 64 + 44, bases()[3].places[inner3 as usize])],
    );
    // A committed shrink without a floor: the header of a version that is to
    // be promoted, whose size becomes 0.
    let (at, promoting) = {
        let base = &bases()[2];
        let headers = base.places.iter().enumerate().skip(8);
        let mut headers = headers.filter_map(|(n, block)| {
            let node = node_at(base, *block).ok().filter(NodeRef::is_leaf)?;
            let mut at = HEADER_LEN;
            for i in 0..node.count() {
                let (_, value) = node.record(i)?;
                let len = NodeRef::record_len(&value);
                if matches!(value, Value::Header(h) if h.flags & COMMITTED != 0) {
                    return Some((at + len - ObjectHeader::LEN, n));
                }
                at += len;
            }
            None
        });
        headers.next().expect("a version to promote")
    };
    add(
        "shrink-without-a-floor",
        2,
        inside,
        &[(wide, promoting as u8, at as u16, 0)],
    );
    add("log-cut", 1, sealed, &[(flip, log1, 100, 1)]);
    add("log-item", 1, inside, &[(octet, log1, 64, 4)]);
    add("log-next", 1, inside, &[(wide, log1, 48, 128)]);
    add("page-of-the-log", 1, sealed, &[(flip, page1, 9, 1)]);
    add("page-damaged", 3, sealed, &[(flip, page3, 9, 1)]);
    add("media-mount", 1, 0, &[(fault, 0, 1, 0)]);
    add("media-mount-write", 1, 0, &[(fault, 1, 0, 0)]);
    // No number at all, and none after the first few blocks of a recovery.
    for number in [0, 1, 2, 5] {
        add(
            &format!("numbers-end-{number}"),
            1,
            KEEP * (number as u8 % 2),
            &[(fault, 4, 0, number)],
        );
    }
    add("media-mount-flush", 1, 0, &[(fault, 2, 1, 0)]);
    add(
        "media-block",
        1,
        0,
        &[(fault, 3, 0, bases()[1].places[leaf1 as usize])],
    );

    let [create, write, resize, delete, set, remove, revert, commit] =
        [0, 1, 2, 3, 4, 5, 6, 7].map(|c| CALL | c);
    let [
        work,
        checkpoint,
        authority,
        reserve,
        read,
        seed,
        genesis,
        fails,
    ] = [8, 9, 10, 11, 12, 13, 14, 15].map(|c| CALL | c);
    // In the empty volume the IDs are 0, which is nobody's, and 1 to 6.
    let first = [
        (create, 1, 0, 9000),
        (write, 1, 7, 1),
        (set, 1, 5, 100),
        (commit, 0, 0, 2),
    ];
    let with = |more: &[Line]| [&first[..], more].concat();
    add("calls-commit", 0, 0, &with(&[(read, 1, 0, 1)]));
    add(
        "calls-refused",
        0,
        0,
        &with(&[
            (create, 1, 0, 1),
            (create, 0, 0, 1),
            (create, 2, 0, u64::MAX),
            (create, 2, 0, 1 << 30),
            (read, 1, 0, 3),
            (resize, 3, 0, 3),
            (commit, 0, 0, 0),
            (set, 1, 0, 1),
            (set, 1, 5, 519),
        ]),
    );
    add(
        "calls-all",
        0,
        0,
        &with(&[
            (resize, 1, 0, 4000),
            (remove, 1, 5, 0),
            (create, 2, 0, 1),
            (commit, 0, 0, 0b110),
            (work, 0, 0, 1),
            (delete, 1, 0, 0),
            (revert, 1, 0, 0),
            (delete, 2, 0, 0),
            (commit, 0, 0, 0b100),
            (checkpoint, 0, 0, 0),
            (seed, 0, 3, 0),
            (genesis, 0, 4, 8192),
            (genesis, 0, 4, 8193),
            // With a new lock, and with one of zeros.
            (genesis, 7, 4, 100),
            (genesis, 1, 4, 100),
        ]),
    );
    add(
        "calls-sequences",
        0,
        0,
        &[
            (reserve, 1, 0, 5),
            (authority, 1, 0, 0),
            (authority, 1, 0, 0),
            (authority, 0, 0, 0),
            (reserve, 1, 0, 5),
            (reserve, 1, 0, 0),
            (reserve, 1, 0, 1 << 16),
            (reserve, 1, 0, 1 << 17),
        ],
    );
    let many: Vec<_> = (1..=65).map(|n| (authority, n, 0, 0)).collect();
    add("calls-full", 0, 0, &many);
    // The first counter's mark, just before its end.
    add(
        "calls-exhausted",
        1,
        inside | LOSE_OLDER,
        &[(wide, newer(1), 248, u64::MAX), (reserve, 1, 0, 1)],
    );
    for (name, which) in [("read", 0), ("write", 1), ("flush", 2)] {
        add(
            &format!("calls-media-{name}"),
            3,
            0,
            &[
                (fails, which, 1, 0),
                (read, 0, 0, 0),
                (write, 1, 7, 0),
                (commit, 0, 0, 0b11),
                (checkpoint, 0, 0, 0),
                (checkpoint, 0, 0, 0),
            ],
        );
    }
    add(
        "remount",
        1,
        0,
        &[
            (create, 6, 0, 5000),
            (REMOUNT, 0, 0, 0),
            (resize, 1, 0, 1),
            (REMOUNT, 0, 0, 0),
        ],
    );
    // The numbers end, which stops the volume, and the next mount has new
    // ones.
    add(
        "calls-without-a-number",
        0,
        0,
        &with(&[
            (fails, 4, 0, 1),
            (write, 1, 9, 0),
            (commit, 0, 0, 2),
            (write, 1, 10, 0),
        ]),
    );
    // The disk goes back between two mounts, twice.
    for (name, flags) in [("went-back", inside), ("kept-went-back", KEEP)] {
        add(
            name,
            1,
            flags,
            &[
                (create, 6, 0, 5000),
                (BACK, 0, 0, 0),
                (commit, 0, 0, u64::MAX),
                (REMOUNT, 0, 0, 0),
                (checkpoint, 0, 0, 0),
                (BACK, 0, 0, 0),
                (CRASH, 0, 0, 1),
                (BACK, 0, 0, 0),
            ],
        );
    }
    for n in 0..4 {
        add(
            &format!("crash-{n}"),
            0,
            0,
            &with(&[
                (write, 1, 9, 0),
                (commit, 0, 0, 2),
                (CRASH, 0, 0, n),
                (write, 1, 10, 0),
                (checkpoint, 0, 0, 0),
                (CRASH, 0, 0, n * 3 + 1),
            ]),
        );
    }
    // As many calls as a script has, each a costly one: every page of the
    // objects changed, and a commit.
    let mut costly = vec![(create, 1, 0, 7 * 4096), (create, 2, 0, 7 * 4096)];
    while costly.len() < RECORDS {
        let n = costly.len() as u64;
        costly.push(match n % 3 {
            0 => (commit, 0, 0, 0b110),
            1 => (genesis, 0, n as u16, 8192),
            _ => (write, 1 + (n % 2) as u8, n as u16, n % 7),
        });
    }
    add("max-len", 0, 0, &costly);
    out
}
