// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every block decodes to the values it was made from, and encodes again
//! to its octets (ADR 0068, rule 5).

mod common;

use aspis_store::{
    Block, Error, IoError,
    format::{
        EditError, Refusal,
        key::{FIRST_ATTRIBUTE, Key, LAST_ATTRIBUTE, MAX_PAGES, MAX_SIZE, Part},
        log::{
            Item, LogRef, LogSize, LogWriter, MAX_LOG_BLOCKS, MAX_TRANSACTION_BLOCKS, PAYLOAD,
            Position, Transaction,
        },
        node::NodeRef,
        pointer::Pointer,
        record::{COMMITTED, MAX_ATTRIBUTE, NO_FLOOR, Value},
        root::{LogStart, MAX_COUNTERS, MAX_GENESIS, ROOT_LEN, Root, slot_of},
    },
    testing::{KEY, LOCK, Rng, roundtrip},
};
use common::*;

#[test]
fn keys() {
    let parts = [
        Part::Header,
        Part::Page(0),
        Part::Page(MAX_PAGES - 1),
        Part::Attribute(FIRST_ATTRIBUTE),
        Part::Attribute(LAST_ATTRIBUTE),
    ];
    let mut all = Vec::new();
    for object in [a(), b()] {
        for working in [false, true] {
            for part in parts {
                let key = Key::new(object, part, working);
                assert_eq!(key.part(), Ok(part));
                assert_eq!(key.is_working(), working);
                assert_eq!(key.with_working(!working).with_working(working), key);
                assert_eq!(key.with_working(false), Key::new(object, part, false));
                assert_eq!(Key::from_octets(&key.octets()), key);
                all.push(key);
            }
        }
    }
    // The order: an object's working records come right after its committed
    // ones, and the fields' order is the octets'.
    assert!(all.is_sorted_by(|x, y| x < y && x.octets() < y.octets()));
    assert_eq!(Key::MIN.part(), Err(Refusal::Key));
    assert!(Key::MIN < all[0]);
    // A page number past the last, even one whose offset overflows.
    for n in [MAX_PAGES, u64::MAX / 4096 + 1, u64::MAX] {
        assert_eq!(
            Key::new(a(), Part::Page(n), false).part(),
            Err(Refusal::Key)
        );
    }
    assert_eq!(MAX_PAGES * 4096, MAX_SIZE);
}

#[test]
fn nodes() {
    for block in [leaf(), interior()] {
        assert_eq!(roundtrip::node(&*block), Ok(()));
    }
    let block = leaf();
    let node = NodeRef::new(&block);
    let key = Key::new(a(), Part::Attribute(0x100), false);
    let at = node.search(&key).unwrap();
    assert_eq!(node.record(at), Some((key, Value::Attribute(b"name"))));
    assert_eq!(node.child(at), None);
    assert_eq!(node.route(&key), None);
    let block = interior();
    let node = NodeRef::new(&block);
    assert_eq!(node.record(1), None);
    assert_eq!(node.child(3), None);
    assert_eq!((node.address(), node.generation()), (201, 8));
}

#[test]
fn roots() {
    for root in [root(), root_kept()] {
        assert_eq!(roundtrip::root(root.octets(), 1), Ok(()));
    }
    for mut root in [root(), root_kept()] {
        let disk = seal_root(&mut root, 1);
        assert_eq!(roundtrip::disk_root(&*disk, 1), Ok(()));
    }
    let r = root();
    assert_eq!(r.lock(), LOCK);
    assert_eq!(r.seed(), Some(&seed()));
    assert_eq!(r.genesis(), b"opaqu");
    assert_eq!(
        r.counters().collect::<Vec<_>>(),
        [(AUTHORITY, 0x1ffff), (UUID, 0)]
    );
    assert_eq!(r.fields(), fields(LogStart::Here(400)));
    // The chain of a log that starts here is this record's checksum.
    let log = r.log();
    assert_eq!((log.base, log.address, log.index), (9, 400, 0));
    assert_eq!(log.chain, r.checksum());
    assert_eq!(root_kept().log().chain, [0x61; 32]);
    assert_eq!((slot_of(1), slot_of(2)), (1, 0));
}

/// What a root record can be filled with, and emptied of.
#[test]
fn full_roots() {
    let mut r = root();
    for i in 0..MAX_COUNTERS as u64 - 2 {
        let id = object(i, [1; 5]).octets();
        let uuid = aspis_object_id::Uuid::from_octets(id[8..24].try_into().unwrap());
        r.set_mark(&uuid, u64::MAX - i).unwrap();
    }
    assert_eq!(r.counters().count(), MAX_COUNTERS);
    let more = aspis_object_id::Uuid::from_octets([7; 16]);
    assert_eq!(r.set_mark(&more, 1), Err(EditError::NoRoom));
    r.set_mark(&UUID, 5).unwrap();
    assert_eq!(r.counters().nth(1), Some((UUID, 5)));
    r.set_genesis(&[0xee; MAX_GENESIS]).unwrap();
    assert_eq!(r.set_genesis(&[0; MAX_GENESIS + 1]), Err(EditError::NoRoom));
    assert_eq!(roundtrip::root(r.octets(), 1), Ok(()));
    assert_eq!(r.genesis(), [0xee; MAX_GENESIS]);

    // Nothing of the longer record or the old seed stays.
    r.set_genesis(b"x").unwrap();
    r.set_seed(None);
    r.set_lock(&[0xdd; 128]);
    assert_eq!(roundtrip::root(r.octets(), 1), Ok(()));
    assert_eq!((r.genesis(), r.seed()), (&b"x"[..], None));
    assert_eq!(r.lock(), [0xdd; 128]);
    r.set_genesis(b"").unwrap();
    assert_eq!(roundtrip::root(r.octets(), 1), Ok(()));

    // What nobody may set.
    for nobody in [aspis_object_id::Uuid::NIL, aspis_object_id::Uuid::MAX] {
        assert_eq!(r.set_mark(&nobody, 1), Err(EditError::Misuse));
    }
    let mut bad = fields(LogStart::Here(400));
    bad.generation = 0;
    assert_eq!(r.set_fields(&bad), Err(EditError::Misuse));
}

/// A later minor version and unknown compatible features are kept.
#[test]
fn later_minors() {
    let mut r = root();
    let mut f = r.fields();
    (f.minor, f.compatible) = (7, 1 << 63 | 1);
    r.set_fields(&f).unwrap();
    assert_eq!(roundtrip::root(r.octets(), 1), Ok(()));
    assert_eq!(r.fields(), f);
}

#[test]
fn log_blocks() {
    let logs = logs();
    let mut t = Transaction::new();
    for (i, (block, position)) in logs.iter().enumerate() {
        assert_eq!(roundtrip::log(&**block, &VOLUME, position), Ok(()));
        let log = LogRef::check(&**block, &VOLUME, position).unwrap();
        if i == 2 {
            t = Transaction::new();
        }
        assert_eq!(t.add(&log), Ok(i > 0));
        if let Some((_, next)) = logs.get(i + 1) {
            assert_eq!(log.next(), *next);
        }
    }
    let (block, position) = &logs[1];
    let items: Vec<_> = LogRef::check(&**block, &VOLUME, position)
        .unwrap()
        .items()
        .collect();
    let Item::Record(key, value) = items[0] else {
        panic!("a record")
    };
    assert_eq!(key, Key::new(a(), Part::Attribute(0x101), true));
    assert_eq!(value, Value::Attribute(b"v"));
    assert_eq!(items.len(), 2);
}

/// A log block takes what fits, and says so when no more does.
#[test]
fn full_log_blocks() {
    let position = root().log();
    let mut block = blank();
    let mut w = LogWriter::new(&mut block, &position, true);
    let head = Value::Header(header(0, NO_FLOOR, 0, COMMITTED));
    w.record(&Key::new(a(), Part::Header, true), &head).unwrap();
    let mut n = 0;
    let long = [0xab; MAX_ATTRIBUTE];
    loop {
        let key = Key::new(a(), Part::Attribute(0x100 + n), true);
        match w.record(&key, &Value::Attribute(&long)) {
            Ok(()) => n += 1,
            Err(e) => {
                assert_eq!(e, EditError::NoRoom);
                break;
            }
        }
    }
    assert_eq!(n as usize, (PAYLOAD - 36 - 80) / 528);
    // The rest, to the last octet.
    let room = PAYLOAD - 36 - 80 - n as usize * 528 - 16;
    let key = Key::new(a(), Part::Attribute(0x200), true);
    let over = &long[..room + 1];
    assert_eq!(
        w.record(&key, &Value::Attribute(over)),
        Err(EditError::NoRoom)
    );
    w.record(&key, &Value::Attribute(&long[..room])).unwrap();
    w.finish(401, true).unwrap();
    assert_eq!(roundtrip::log(&*block, &VOLUME, &position), Ok(()));
}

/// The size of a commit is counted by the rules that blocks are filled
/// with, whatever its records are.
#[test]
fn log_sizes() {
    let mut rng = Rng::new(5);
    let long = [0xab; MAX_ATTRIBUTE];
    let head = Value::Header(header(0, NO_FLOOR, 0, COMMITTED));
    let mut most = 0;
    for _ in 0..400 {
        let mut size = LogSize::new();
        assert_eq!(size.blocks(), 0);
        let (mut block, mut blocks) = (blank(), 1);
        let mut position = root().log();
        let mut w = LogWriter::new(&mut block, &position, true);
        let largest = [1, 40, 513][rng.below(3) as usize];
        for n in 0..1 + rng.below(16) {
            let object = object(0x10000 + n, [1; 5]);
            for a in 0..1 + rng.below(80) as u32 {
                let value = match a {
                    0 => head,
                    _ => Value::Attribute(&long[..rng.below(largest) as usize]),
                };
                let part = match a {
                    0 => Part::Header,
                    _ => Part::Attribute(0x100 + a),
                };
                let key = Key::new(object, part, true);
                size.add(object, value.octets_len());
                if w.record(&key, &value) == Err(EditError::NoRoom) {
                    let next = position.address + 1;
                    w.finish(next, false).unwrap();
                    // The index is no part of the size.
                    position.address = next;
                    blocks += 1;
                    w = LogWriter::new(&mut block, &position, false);
                    w.record(&key, &value).unwrap();
                }
                assert_eq!(size.blocks(), blocks);
            }
        }
        most = most.max(blocks);
    }
    assert!(most > MAX_TRANSACTION_BLOCKS, "{most}");
}

/// A block that a crash tore, or that was damaged, says whose it was.
#[test]
fn log_claims() {
    let (block, position) = &logs()[1];
    let says = |block: &[u8; 4096], at: &Position| LogRef::claims(block, &KEY, at);
    let mut torn = block.clone();
    torn[512..].fill(0);
    assert!(says(block, position) && says(&torn, position));
    for at in 0..16 {
        let mut other = block.clone();
        other[at] ^= 1;
        assert!(!says(&other, position), "{at}");
    }
    // Another place in the log, another log, another address, another key.
    for other in [
        Position {
            index: position.index + 1,
            ..*position
        },
        Position {
            base: position.base + 1,
            ..*position
        },
        Position {
            address: position.address + 1,
            ..*position
        },
    ] {
        assert!(!says(block, &other), "{other:?}");
    }
    assert!(!LogRef::claims(block, &[7; 32], position));
    // What went before is no part of it: a log that a crash cut off is one
    // whatever its root record is.
    let chain = [9; 32];
    assert!(says(block, &Position { chain, ..*position }));
    assert!(!says(&wiped(position.address, 1), position));
    assert!(!says(&blank(), position));
}

/// What a log's writer refuses to write.
#[test]
fn log_misuse() {
    let position = root().log();
    let head = Value::Header(header(0, NO_FLOOR, 0, COMMITTED));
    let key = Key::new(a(), Part::Header, true);
    let mut block = blank();
    let mut w = LogWriter::new(&mut block, &position, true);
    let committed = key.with_working(false);
    let plain = Value::Header(header(0, NO_FLOOR, 0, 0));
    assert_eq!(w.record(&committed, &plain), Err(EditError::Misuse));
    assert_eq!(w.record(&key, &Value::Tombstone), Err(EditError::Misuse));
    w.record(&key, &head).unwrap();
    assert_eq!(w.record(&key, &head), Err(EditError::Misuse));
    assert_eq!(w.counter(&AUTHORITY, 1), Err(EditError::Misuse));
    assert_eq!(w.finish(position.address, true), Err(EditError::Misuse));

    let w = LogWriter::new(&mut block, &position, true);
    assert_eq!(w.finish(401, true), Err(EditError::Misuse), "empty");
    let mut w = LogWriter::new(&mut block, &position, true);
    w.counter(&AUTHORITY, 1).unwrap();
    assert_eq!(w.record(&key, &head), Err(EditError::Misuse));
    assert_eq!(w.finish(401, false), Err(EditError::Misuse));
    let full = Position {
        index: MAX_LOG_BLOCKS,
        ..position
    };
    let mut w = LogWriter::new(&mut block, &full, true);
    w.counter(&AUTHORITY, 1).unwrap();
    assert_eq!(w.finish(401, true), Err(EditError::Misuse));
}

/// Whose a page is, where in it, when it was written and where it lies are
/// bound to it, so that a page in another's place is found out. A page that
/// doesn't open is zeros after.
#[test]
fn sealed_pages() {
    let page = Block([0x5a; 4096]);
    let (sealed, p) = seal_page(&page, 4096, (300, 7), 1);
    assert_eq!((p.address, p.birth), (300, 7));
    assert_eq!(Pointer::from_octets(&p.octets()), p);
    let open = |p: &Pointer, uuid, id, offset, sealed: &Octets| {
        let mut block = sealed.clone();
        let opened = p.open_page(&KEY, &uuid, &id, offset, &mut block);
        let want = if opened.is_ok() { page.0 } else { [0; 4096] };
        assert!(*block == want);
        opened
    };
    assert_eq!(open(&p, UUID, a(), 4096, &sealed), Ok(()));
    let no = Err(Refusal::Checksum);
    assert_eq!(open(&p, AUTHORITY, a(), 4096, &sealed), no);
    assert_eq!(open(&p, UUID, b(), 4096, &sealed), no);
    assert_eq!(open(&p, UUID, a(), 0, &sealed), no);
    assert_eq!(
        open(&Pointer { birth: 6, ..p }, UUID, a(), 4096, &sealed),
        no
    );
    let elsewhere = Pointer { address: 301, ..p };
    assert_eq!(open(&elsewhere, UUID, a(), 4096, &sealed), no);
    let mut torn = sealed.clone();
    torn[4095] ^= 1;
    assert_eq!(open(&p, UUID, a(), 4096, &torn), no);
}

/// `Debug` prints neither the seed nor the genesis record, whatever holds
/// them (ADR 0077, rule 4).
#[test]
fn debug_prints_no_secrets() {
    let mut r = root();
    r.set_seed(Some(&[0xc7; 64]));
    r.set_genesis(&[0xd9; 100]).unwrap();
    let mut block = Block::ZERO;
    block.0.copy_from_slice(&r.octets()[..4096]);
    for text in [
        format!("{r:?}"),
        format!("{r:#?}"),
        format!("{block:?}"),
        format!("{block:#?}"),
    ] {
        let lower = text.to_lowercase().replace([' ', '\n'], "");
        for secret in ["c7c7", "d9d9", "199,199", "217,217"] {
            assert!(!lower.contains(secret), "{secret} in {text}");
        }
    }
    let text = format!("{r:?}");
    assert!(text.contains("seed: present") && text.contains("100 octets"));
    assert!(format!("{:?}", root_kept()).contains("seed: none"));
}

#[test]
fn names() {
    let mut names: Vec<_> = Refusal::ALL.iter().map(|r| r.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), Refusal::ALL.len());
    let mut names: Vec<_> = Error::ALL.iter().map(|e| e.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), Error::ALL.len());
    assert_eq!(Error::from(IoError::Device), Error::Media);
    assert_eq!(Error::from(Refusal::Checksum), Error::Checksum);
    assert_eq!(Error::from(Refusal::Unsupported), Error::Unsupported);
    assert_eq!(Error::from(Refusal::Order), Error::Corrupt);
    assert_eq!(Root::ZERO.check(0), Err(Refusal::Magic));
    assert_eq!(ROOT_LEN, 16384);
}
