// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stream messages: opening prefixes, batches whose positions rise, and
//! ends (docs/design/call-language.md, "Stream messages").

mod common;

use aspis_call::{
    Error,
    stream::{
        BatchWriter, EndReason, ITEM_OVERHEAD, StreamBatch, StreamEnd, StreamEntry, StreamOpen,
    },
};
use common::{encoded, mutants};
use idl_rt::{
    envelope::{Fields, MAX_ENVELOPE},
    error::{Disposition, ErrorKey, Outcome},
    wire::{EncodeError, Writer},
};

/// One entry of each kind.
const ENTRIES: [StreamEntry<'static>; 3] = [
    StreamEntry::Item {
        position: 5,
        item: b"abc",
    },
    StreamEntry::Progress { position: 9 },
    StreamEntry::Lost {
        position: 300,
        count: 2,
    },
];

fn add(w: &mut BatchWriter<'_>, e: &StreamEntry<'_>) -> Result<(), EncodeError> {
    match *e {
        StreamEntry::Item { position, item } => w.item(position, &mut |w| w.put(item)),
        StreamEntry::Progress { position } => w.progress(position),
        StreamEntry::Lost { position, count } => w.lost(position, count),
    }
}

fn batch(entries: &[StreamEntry<'_>]) -> Vec<u8> {
    let mut buf = vec![0xAA; 4096];
    let mut w = BatchWriter::new(&mut buf).unwrap();
    for e in entries {
        add(&mut w, e).unwrap();
    }
    assert_eq!(w.len() as usize, entries.len());
    let n = w.finish().unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn batch_layout() {
    let mut want = vec![0, 0, 0, 3];
    want.extend([1, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 3]);
    want.extend(b"abc");
    want.extend([2, 0, 0, 0, 0, 0, 0, 0, 9]);
    want.extend([3, 0, 0, 0, 0, 0, 0, 1, 44, 0, 0, 0, 0, 0, 0, 0, 2]);
    assert_eq!(batch(&ENTRIES), want);

    let b = StreamBatch::decode(&want).unwrap();
    assert_eq!((b.len(), b.last_position()), (3, Some(300)));
    assert_eq!(b.iter().collect::<Vec<_>>(), ENTRIES);
    assert_eq!(encoded(|w| b.encode(w)).unwrap(), want);

    let empty = batch(&[]);
    assert_eq!(empty, [0; 4]);
    let b = StreamBatch::decode(&empty).unwrap();
    assert!(b.is_empty());
    assert_eq!((b.last_position(), b.iter().count()), (None, 0));
}

#[test]
fn positions_rise() {
    let one = |position| StreamEntry::Progress { position };
    // Position 0 may come first, and gaps are fine.
    for good in [&[0, 1][..], &[0, u64::MAX], &[7, 8, 100]] {
        let b = batch(&good.iter().map(|&p| one(p)).collect::<Vec<_>>());
        assert!(StreamBatch::decode(&b).is_ok());
    }
    for bad in [[0, 0], [5, 5], [5, 4], [u64::MAX, 0]] {
        let mut b = batch(&[one(1), one(2)]);
        b[5..13].copy_from_slice(&bad[0].to_be_bytes());
        b[14..22].copy_from_slice(&bad[1].to_be_bytes());
        assert_eq!(StreamBatch::decode(&b), Err(Error::Position), "{bad:?}");

        let mut buf = [0; 64];
        let mut w = BatchWriter::new(&mut buf).unwrap();
        w.progress(bad[0]).unwrap();
        for e in [
            one(bad[1]),
            StreamEntry::Lost {
                position: bad[1],
                count: 1,
            },
            StreamEntry::Item {
                position: bad[1],
                item: b"",
            },
        ] {
            assert_eq!(add(&mut w, &e), Err(EncodeError::Bounds));
        }
        assert_eq!(w.len(), 1);
    }
}

#[test]
fn malformed_batches() {
    let good = batch(&ENTRIES);
    for n in 0..good.len() {
        assert_eq!(StreamBatch::decode(&good[..n]), Err(Error::Truncated));
    }
    let with = |at: usize, v: u8| {
        let mut b = good.clone();
        b[at] = v;
        StreamBatch::decode(&b).err()
    };
    // The count: fewer than there are, one more, and 2^24 times as many.
    assert_eq!(with(3, 2), Some(Error::Trailing));
    assert_eq!(with(3, 4), Some(Error::Truncated));
    assert_eq!(with(0, 255), Some(Error::Truncated));
    for kind in (0..=255).filter(|k| !(1..=3).contains(k)) {
        assert_eq!(with(4, kind), Some(Error::EntryKind));
    }
    // An item longer than what is left.
    assert_eq!(with(13, 255), Some(Error::Truncated));
}

/// A server fills a buffer until an entry doesn't fit, and sends what it
/// has: a refused entry changes nothing.
#[test]
fn a_full_batch_keeps_what_it_has() {
    let entry = ITEM_OVERHEAD + 10;
    let mut buf = vec![0xAA; 4 + 3 * entry + entry - 1];
    let mut w = BatchWriter::new(&mut buf).unwrap();
    assert!(w.is_empty());
    let item = |w: &mut Writer<'_>| w.put(&[7; 10]);
    for p in 1..=3 {
        w.item(p, &mut { item }).unwrap();
    }
    assert_eq!(w.item(4, &mut { item }), Err(EncodeError::Overflow));
    // An item that its own encoder refuses, after it wrote some of it.
    let refused = w.item(4, &mut |w| {
        w.put(&[8; 4])?;
        Err(EncodeError::Bounds)
    });
    assert_eq!(refused, Err(EncodeError::Bounds));
    assert_eq!(w.len(), 3);
    // Position 4 is still free, and a smaller entry fits.
    w.progress(4).unwrap();
    let n = w.finish().unwrap();
    let b = StreamBatch::decode(&buf[..n]).unwrap();
    let want: Vec<_> = (1..=3)
        .map(|position| StreamEntry::Item {
            position,
            item: &[7; 10],
        })
        .chain([StreamEntry::Progress { position: 4 }])
        .collect();
    assert_eq!(b.iter().collect::<Vec<_>>(), want);

    let small = BatchWriter::new(&mut [0; 3]).map(|_| ());
    assert_eq!(small, Err(EncodeError::Overflow));
}

#[test]
fn opening_prefix() {
    let open = StreamOpen {
        stream: 3,
        start: 0x0102,
    };
    let mut b = encoded(|w| open.encode(w)).unwrap();
    assert_eq!(b, [0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 1, 2]);
    assert_eq!(b.len(), StreamOpen::LEN);
    assert_eq!(StreamOpen::decode(&b), Ok((open, &[][..])));
    for n in 0..b.len() {
        assert_eq!(StreamOpen::decode(&b[..n]), Err(Error::Truncated));
    }
    b.extend(b"results");
    assert_eq!(StreamOpen::decode(&b), Ok((open, &b"results"[..])));
    b[3] = 0;
    assert_eq!(StreamOpen::decode(&b), Err(Error::StreamId));
    let zero = StreamOpen {
        stream: 0,
        start: 0,
    };
    assert_eq!(encoded(|w| zero.encode(w)), Err(EncodeError::Bounds));
}

/// An error end, whose detail is `n` zero octets after an empty struct.
fn error_end(n: usize) -> Result<Vec<u8>, EncodeError> {
    let fields = Fields {
        outcome: Outcome::Failed,
        disposition: Disposition::HIGHER,
        key: ErrorKey {
            interface: [7; 32],
            major: 1,
            code: 3,
        },
        cause: None,
        retry_after: None,
    };
    encoded(|w| StreamEnd::encode_error(w, &fields, &mut |w| w.put(&vec![0; n])))
}

/// Every reason: the known ones read as themselves, and the rest as
/// closed, each kept as it came. Only an error carries an envelope.
#[test]
fn end_reasons() {
    let envelope = &error_end(4).unwrap()[1..];
    for v in 0..=255u8 {
        let mut with = vec![v];
        with.extend(envelope);
        let one = [v];
        let alone = StreamEnd::decode(&one);
        if v == 4 {
            assert_eq!(alone, Err(Error::Envelope));
            let e = StreamEnd::decode(&with).unwrap();
            let error = e.error.as_ref().unwrap();
            assert_eq!((error.key.code, error.octets), (3, envelope));
            assert_eq!(e.reason.read(), EndReason::ERROR);
            assert_eq!(encoded(|w| e.encode(w)).unwrap(), with);
            continue;
        }
        let e = alone.unwrap();
        assert_eq!(e, StreamEnd::new(EndReason(v)));
        let read = if v <= 5 { v } else { 1 };
        assert_eq!(e.reason.read(), EndReason(read));
        assert_eq!(encoded(|w| e.encode(w)).unwrap(), [v]);
        assert_eq!(StreamEnd::decode(&with), Err(Error::Trailing));
    }
    assert_eq!(StreamEnd::decode(&[]), Err(Error::Truncated));
}

#[test]
fn error_ends() {
    let good = error_end(4).unwrap();
    for n in 1..good.len() {
        assert_eq!(StreamEnd::decode(&good[..n]), Err(Error::Envelope));
    }
    let mut long = good.clone();
    long.push(0);
    assert_eq!(StreamEnd::decode(&long), Err(Error::Envelope));
    // The largest envelope fits after the reason octet.
    let fixed = 46;
    let most = error_end(MAX_ENVELOPE - fixed).unwrap();
    assert_eq!(most.len(), 1 + MAX_ENVELOPE);
    assert!(StreamEnd::decode(&most).is_ok());
    assert_eq!(
        error_end(MAX_ENVELOPE - fixed + 1),
        Err(EncodeError::Bounds)
    );
    // The reason and the envelope go together.
    let lone = StreamEnd::new(EndReason::ERROR);
    assert_eq!(encoded(|w| lone.encode(w)), Err(EncodeError::Bounds));
    let mut wrong = StreamEnd::decode(&good).unwrap();
    wrong.reason = EndReason::CLOSED;
    assert_eq!(encoded(|w| wrong.encode(w)), Err(EncodeError::Bounds));
}

/// Mutated batches: whatever is accepted re-encodes to the same octets,
/// kept whole and entry by entry.
#[test]
fn mutated_batches_round_trip() {
    let many: Vec<_> = (0..20)
        .map(|position| StreamEntry::Progress { position })
        .collect();
    let seeds = [batch(&ENTRIES), batch(&[]), batch(&many)];
    mutants(&seeds, |d| match StreamBatch::decode(d) {
        Ok(b) => {
            assert_eq!(encoded(|w| b.encode(w)).unwrap(), d);
            let entries: Vec<_> = b.iter().collect();
            assert_eq!(entries.len(), b.len() as usize);
            assert_eq!(entries.last().map(|e| e.position()), b.last_position());
            assert_eq!(batch(&entries), d);
            true
        }
        Err(_) => false,
    });
}

/// Mutated ends, likewise.
#[test]
fn mutated_ends_round_trip() {
    let seeds = [error_end(4).unwrap(), vec![0], vec![9]];
    mutants(&seeds, |d| match StreamEnd::decode(d) {
        Ok(e) => {
            assert_eq!(encoded(|w| e.encode(w)).unwrap(), d);
            true
        }
        Err(_) => false,
    });
}
