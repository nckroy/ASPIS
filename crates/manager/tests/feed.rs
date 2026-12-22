// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Pages and pulls of one collection, and where a watch may start (ADR
//! 0079, rules 3 and 4).

#[path = "common/table.rs"]
mod table;

use aspis_interfaces::aspis::collection::v1::methods::list;
use aspis_manager::feed::{Cookie, Expired, History, Page, Start, Watched, start};
use idl_rt::{
    error::RpcError,
    wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all},
};
use table::{Batch, Entry, Table, positions};

/// The only collection.
const C: u64 = 7;

fn table() -> Table {
    let mut t = Table::starting_at(100, usize::MAX);
    t.make(C, false);
    t
}

/// The cookie of a stream that starts there.
fn cookie(start: Start) -> Cookie {
    struct Free;
    impl aspis_manager::feed::Signal for Free {
        type Cap = ();
        fn copy(&self, (): &()) -> Result<(), idl_rt::error::LocalError> {
            Ok(())
        }
        fn advance(&self, (): &()) {}
    }
    let mut raw = 0;
    let mut one = Watched::new([()]);
    let open = |c, ()| {
        raw = c;
        Ok(1)
    };
    one.watch(&Free, C, start, open).unwrap();
    Cookie::from_raw(raw)
}

fn begin(t: &Table, after: Option<u64>) -> Result<Start, Expired> {
    start(&t.histories[&C], after)
}

/// A page as its client reads it: the keys, the position and whether there
/// are more.
fn page(t: &Table, after: Option<&[u8]>, limit: Option<u32>) -> (Vec<Vec<u8>>, u64, bool) {
    let mut p = Page::new();
    t.fill(&mut p, C, after, limit);
    let mut buf = [0; 952];
    let mut w = Writer::new(&mut buf);
    p.reply().encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let r = decode_all(&buf[..n], &mut cx, list::Reply::decode).unwrap();
    let keys = r.rows.iter().map(|r| r.key.to_vec()).collect();
    (keys, r.position, r.more)
}

#[test]
fn a_page_has_the_next_keys_in_order() {
    let mut t = table();
    assert_eq!(page(&t, None, None), (vec![], 100, false));
    for k in ["d", "b", "e", "a", "c"] {
        assert!(t.put(C, k.as_bytes(), None));
    }
    let keys = |s: &str| s.bytes().map(|b| vec![b]).collect::<Vec<_>>();
    assert_eq!(page(&t, None, None), (keys("abc"), 105, true));
    assert_eq!(page(&t, Some(b"c"), None), (keys("de"), 105, false));
    assert_eq!(page(&t, Some(b"b"), None), (keys("cde"), 105, false));
    // A key that isn't there is a place like any other.
    assert_eq!(page(&t, Some(b"bb"), Some(1)), (keys("c"), 105, true));
    assert_eq!(page(&t, Some(b"e"), None), (vec![], 105, false));
    assert_eq!(page(&t, None, Some(0)), (vec![], 105, true));
    assert_eq!(page(&t, None, Some(u32::MAX)), (keys("abc"), 105, true));
    // A tombstone isn't listed. Its position still counts.
    t.remove(C, b"b");
    assert_eq!(page(&t, None, None), (keys("acd"), 106, true));
}

#[test]
fn the_longest_page_fits_a_message() {
    let mut t = table();
    for k in 0..4 {
        assert!(t.put(C, &[k; 255], Some([k; 32])));
    }
    let (keys, _, more) = page(&t, None, None);
    assert_eq!((keys.len(), more), (3, true));
}

#[test]
fn a_pull_has_the_oldest_changes_that_fit() {
    let mut t = table();
    // Positions 101 to 120, in the table in another order.
    for k in 0..20 {
        assert!(t.put(C, &[k], None));
    }
    t.rows.sort_by_key(|r| r.position % 7);
    let from_0 = cookie(begin(&t, Some(0)).unwrap());
    let first = t.pull(C, from_0, 0, u32::MAX).entries();
    assert_eq!(positions(&first), (101..=116).collect::<Vec<_>>());
    let rest = t.pull(C, from_0, 116, u32::MAX).entries();
    assert_eq!(positions(&rest), [117, 118, 119, 120]);
    assert_eq!(t.pull(C, from_0, 120, 8), Batch::Entries(vec![]));
    // The client's credit is a limit too.
    assert_eq!(positions(&t.pull(C, from_0, 103, 2).entries()), [104, 105]);

    // Long keys: only so many fit, and the next pull goes on from there.
    let mut t = table();
    for k in 0..5 {
        assert!(t.put(C, &[k; 255], Some([k; 32])));
    }
    let from_0 = cookie(begin(&t, Some(0)).unwrap());
    let got = positions(&t.pull(C, from_0, 0, u32::MAX).entries());
    assert_eq!(got, [101, 102, 103]);
    let got = positions(&t.pull(C, from_0, 103, u32::MAX).entries());
    assert_eq!(got, [104, 105]);
}

/// Of a member that changed more than once, a reader gets the last state
/// only, and a removal as a tombstone.
#[test]
fn only_the_last_change_of_a_member_is_told() {
    let mut t = table();
    let now = begin(&t, None).unwrap();
    assert_eq!(now.position(), 100);
    t.put(C, b"a", None);
    t.put(C, b"b", None);
    t.put(C, b"a", Some([1; 32]));
    t.remove(C, b"b");
    let change = |position, key: &[u8], object, gone| Entry::Change {
        position,
        key: key.into(),
        object,
        gone,
    };
    let a = change(103, b"a", Some([1; 32]), false);
    let got = t.pull(C, cookie(now), 100, 8).entries();
    assert_eq!(got, [a, change(104, b"b", None, true)]);
}

/// `after` below, at and above the floor, and at and past the last change,
/// at the open and at a later pull.
#[test]
fn a_reader_below_the_floor_is_told() {
    let mut t = table();
    for k in [b"a", b"b", b"c"] {
        t.put(C, k, None);
    }
    t.remove(C, b"a"); // 104
    t.put(C, b"d", None); // 105
    let open = begin(&t, Some(103)).unwrap();
    assert!(t.purge());
    assert_eq!(t.histories[&C].floor(), 104);

    let too_old = Err(Expired { oldest: 104 });
    assert_eq!(begin(&t, Some(1)), too_old);
    assert_eq!(begin(&t, Some(103)), too_old);
    assert_eq!(begin(&t, Some(104)).map(|s| s.position()), Ok(104));
    assert_eq!(begin(&t, Some(105)).map(|s| s.position()), Ok(105));
    assert_eq!(begin(&t, Some(106)), too_old, "nobody gave this position");
    assert_eq!(begin(&t, Some(u64::MAX)), too_old);
    assert_eq!(begin(&t, None).map(|s| s.position()), Ok(105));
    assert_eq!(begin(&t, Some(0)).map(|s| s.position()), Ok(0));
    let RpcError::StreamExpired(e) = (Expired { oldest: 104 }).error() else {
        panic!("another error");
    };
    assert_eq!(e.oldest, Some(104));

    // The stream was opened before the purge.
    let c = cookie(open);
    assert_eq!(t.pull(C, c, 103, 8), Batch::Expired);
    assert_eq!(positions(&t.pull(C, c, 104, 8).entries()), [105]);
    assert_eq!(t.pull(C, c, 105, 8), Batch::Entries(vec![]));
    assert_eq!(t.pull(C, c, 106, 8), Batch::Expired);
}

/// A new row that takes its tombstone's place raises no floor: the reader
/// gets the row.
#[test]
fn a_member_that_is_made_again_expires_nobody() {
    let mut t = table();
    t.put(C, b"a", None); // 101
    let c = cookie(begin(&t, Some(101)).unwrap());
    t.remove(C, b"a");
    t.put(C, b"a", None); // 103
    assert_eq!(positions(&t.pull(C, c, 101, 8).entries()), [103]);
}

/// After a purge, live rows may be older than the floor. A watch from 0
/// still gets all of them, over more than one pull, unless there is another
/// purge in between.
#[test]
fn a_watch_from_0_outlives_older_purges() {
    let mut t = table();
    for k in 0..40 {
        t.put(C, &[k], None);
    }
    t.remove(C, &[39]);
    assert!(t.purge());
    assert_eq!(t.histories[&C].floor(), 141);

    let c = cookie(begin(&t, Some(0)).unwrap());
    let mut got = Vec::new();
    let mut after = 0;
    let mut left = 10;
    while after < 141 {
        assert!(left > 0, "the stream doesn't come to its end");
        left -= 1;
        let batch = t.pull(C, c, after, u32::MAX).entries();
        after = batch.last().unwrap().position();
        got.extend(batch);
    }
    // The last entry says that there is nothing more up to the floor, so
    // this reader isn't below it from here on.
    assert_eq!(got.pop(), Some(Entry::Mark(141)));
    assert_eq!(positions(&got), (101..=139).collect::<Vec<_>>());

    // Another one, with a purge half way.
    let c = cookie(begin(&t, Some(0)).unwrap());
    assert_eq!(t.pull(C, c, 0, 8).entries().len(), 8);
    t.remove(C, &[38]);
    assert!(t.purge());
    assert_eq!(t.pull(C, c, 108, 8), Batch::Expired);
}

/// Its bookmark doesn't pass over a change that didn't fit.
#[test]
fn a_bookmark_comes_after_the_last_change() {
    let mut t = table();
    t.put(C, b"a", None); // 101
    t.put(C, b"b", None); // 102
    t.remove(C, b"b"); // 103
    assert!(t.purge());
    let c = cookie(begin(&t, Some(0)).unwrap());
    assert_eq!(positions(&t.pull(C, c, 0, 1).entries()), [101]);
    let got = t.pull(C, c, 101, 1).entries();
    assert_eq!(got, [Entry::Mark(103)]);
    assert_eq!((t.histories[&C].last(), t.last(C)), (103, 103));
}

/// A manager whose rows are in memory alone starts again: a reader of the
/// time before is told so, in a collection that is there from the start and
/// in one that is made later, even while neither has changed.
#[test]
fn a_position_of_the_time_before_a_restart_has_expired() {
    let mut t = table();
    t.put(C, b"a", None);
    t.put(C, b"b", None);
    let old = t.last(C);

    let mut t = Table::starting_at(5_000, usize::MAX);
    t.make(C, false);
    let later = C + 1;
    t.make(later, true);
    for c in [C, later] {
        let floor = t.histories[&c].floor();
        for after in [1, old - 1, old, floor - 1] {
            let r = start(&t.histories[&c], Some(after));
            assert_eq!(r, Err(Expired { oldest: floor }), "{c}, {after}");
        }
        let r = start(&t.histories[&c], Some(floor));
        assert_eq!(r.map(|s| s.position()), Ok(floor));
        // Once it has changed, the old position is no longer above
        // everything there is. It has expired all the same.
        t.put(c, b"a", None);
        let r = start(&t.histories[&c], Some(old));
        assert_eq!(r, Err(Expired { oldest: floor }));
    }
    // One that is made later has no position that another had before it.
    assert!(t.histories[&later].floor() > t.histories[&C].floor());
}

/// A stored collection's readers go on after a restart from any position
/// that was still good before it, and from no other.
#[test]
fn a_stored_collection_goes_on() {
    let mut t = table();
    for k in [b"a", b"b", b"c"] {
        t.put(C, k, None); // 101 to 103
    }
    t.remove(C, b"a"); // 104
    assert!(t.purge());
    t.put(C, b"d", None); // 105
    t.remove(C, b"d"); // 106
    let before = t.histories[&C];
    let after = History::stored(before.last(), before.floor());
    assert_eq!((after.last(), after.floor()), (106, 104));
    for p in 0..=107 {
        assert_eq!(
            start(&after, Some(p)).is_ok(),
            p == 0 || (104..=106).contains(&p)
        );
    }
    assert_eq!(start(&after, None).unwrap().position(), 106);
    // One whose numbers are damaged is still no worse than a new one.
    let h = History::stored(0, 0);
    assert_eq!((h.last(), h.floor()), (1, 1));
    assert_eq!(History::stored(3, 9).last(), 9);
}

/// Even when the count is 0, 0 stays the position of nothing.
#[test]
fn positions_start_above_0() {
    let mut t = Table::starting_at(0, usize::MAX);
    t.make(C, false);
    assert_eq!(t.histories[&C].floor(), 1);
    assert_eq!(begin(&t, None).map(|s| s.position()), Ok(1));
    t.put(C, b"a", None);
    assert_eq!(t.last(C), 2);
    let mut end = aspis_manager::feed::Position::starting_at(u64::MAX - 1);
    assert_eq!((end.next(), end.next()), (Some(u64::MAX), None));
    assert_eq!(end.current(), u64::MAX);
}
