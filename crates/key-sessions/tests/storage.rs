// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Stored`] with a storage server that answers: what each call does, what
//! each refusal means, and what comes of a server that started again.

mod common;

use aspis_keys::{
    ROWS,
    row::PAGE,
    world::{Facts, PIECE, Piece, SECOND, Storage, StoreError as E, Time},
};
use aspis_session::{Kernel, testing::Op};
use common::{CLEARED, NEW, OLD, TABLE, World, page, record};

/// Reads the whole slot.
fn read_all<S: Storage>(s: &mut S, until: Time) -> Result<Vec<u8>, E> {
    let mut all = Vec::new();
    loop {
        let mut part = [0xAA; PIECE];
        let piece = s.read(all.len(), &mut part, until)?;
        all.extend_from_slice(&part[..piece.len]);
        if all.len() >= piece.record {
            return Ok(all);
        }
    }
}

fn put_all<S: Storage>(s: &mut S, record: &[u8], until: Time) -> Result<(), E> {
    for (n, part) in record.chunks(PIECE).enumerate() {
        s.put(n * PIECE, part, until)?;
    }
    Ok(())
}

#[test]
fn the_facts_are_the_volumes() {
    let w = World::new();
    let mut s = w.stored();
    let facts = |counters, serial: Option<&[u8]>| {
        Ok(Facts {
            counters,
            serial: serial.map(<[u8]>::to_vec),
        })
    };
    assert_eq!(s.facts(w.until()), facts(true, Some(b"0123456789abcdef")));
    *w.c.serial.borrow_mut() = None;
    w.c.disk.borrow_mut().counters.clear();
    assert_eq!(s.facts(w.until()), facts(false, None));
    // A driver that doesn't answer never means that there is no serial.
    w.c.silent.set(true);
    assert_eq!(s.facts(w.until()), Err(E::Offline));
    drop(s);
    w.check();
}

#[test]
fn the_slot_goes_through_in_pieces() {
    let w = World::new();
    let mut s = w.stored();
    let until = w.until();
    CLEARED.set(0);
    assert_eq!(read_all(&mut s, until), Ok(record(1, 1500)));
    assert_eq!(w.asked(), ["read"; 3]);
    let new = record(2, 1400);
    put_all(&mut s, &new, until).unwrap();
    // The same piece again changes nothing.
    s.put(2 * PIECE, &new[2 * PIECE..], until).unwrap();
    assert_eq!(CLEARED.get(), 7, "the stack, after each piece");
    assert_eq!(s.replace(new.len(), until), Ok(()));
    assert_eq!(read_all(&mut s, until), Ok(new.clone()));
    // The staging area is empty after each change.
    assert_eq!(s.replace(new.len(), until), Err(E::Staging));

    put_all(&mut s, &new, until).unwrap();
    assert_eq!(s.renew(new.len(), OLD, until), Err(E::HasRow));
    let newer = record(3, 700);
    put_all(&mut s, &newer, until).unwrap();
    assert_eq!(s.renew(newer.len(), NEW, until), Ok(()));
    assert_eq!(w.disk().slot, newer);
    assert_eq!(s.reserve(NEW, 64, until), Ok((1, 64)));
    assert_eq!(s.reserve(OLD, 64, until), Ok((65, 128)));
    // An empty slot.
    w.c.disk.borrow_mut().slot.clear();
    let mut part = [9; PIECE];
    let empty = Piece { len: 0, record: 0 };
    assert_eq!(s.read(0, &mut part, until), Ok(empty));
    drop(s);
    w.check();
}

#[test]
fn a_refusal_changes_nothing_and_says_so() {
    let w = World::new();
    let mut s = w.stored();
    let until = w.until();
    let new = record(2, 1400);
    let before = w.disk();
    // A gap.
    assert_eq!(s.put(PIECE, &new[..5], until), Err(E::Staging));
    put_all(&mut s, &new, until).unwrap();
    assert_eq!(s.replace(5, until), Err(E::Staging));
    // Lengths that no message has.
    assert_eq!(s.replace(70_000, until), Err(E::Offline));
    assert_eq!(s.renew(70_000, NEW, until), Err(E::Offline));
    assert_eq!(s.put(70_000, &new[..5], until), Err(E::Offline));
    let mut part = [9; PIECE];
    assert_eq!(s.read(70_000, &mut part, until), Err(E::Offline));
    assert_eq!(s.read(2_000, &mut part, until), Err(E::Offline));
    assert_eq!(part, [0; PIECE]);
    assert_eq!(s.reserve(NEW, 64, until), Err(E::Offline));
    assert_eq!(w.disk(), before);

    w.c.offline.set(true);
    put_all(&mut s, &new, until).unwrap();
    assert_eq!(s.replace(new.len(), until), Err(E::Offline));
    put_all(&mut s, &new, until).unwrap();
    assert_eq!(s.renew(new.len(), NEW, until), Err(E::Offline));
    assert_eq!(s.reserve(OLD, 64, until), Err(E::Offline));
    assert_eq!(s.read(0, &mut part, until), Err(E::Offline));
    assert_eq!(s.make_table(&TABLE, until), Err(E::Offline));
    assert_eq!(w.disk(), before);

    w.c.offline.set(false);
    let used_up = u64::MAX;
    let full = [(OLD.octets(), used_up), ([1; 16], 0), ([2; 16], 0)];
    w.c.disk.borrow_mut().counters = full.into();
    put_all(&mut s, &new, until).unwrap();
    assert_eq!(s.renew(new.len(), NEW, until), Err(E::Full));
    assert_eq!(s.reserve(OLD, 64, until), Err(E::Full));
    drop(s);
    w.check();
}

/// The disk fails in the middle of a change: nobody knows what it has.
#[test]
fn a_change_that_breaks_is_unknown() {
    for made in [false, true] {
        let w = World::with_table();
        let new = record(2, 1400);
        type Change = fn(&mut dyn Storage, &World, usize) -> Result<(), E>;
        let changes: [Change; 4] = [
            |s, w, len| s.replace(len, w.until()),
            |s, w, len| s.renew(len, NEW, w.until()),
            |s, w, _| s.write_row(&TABLE, 3, &page(0x77), w.until()),
            |s, w, _| s.make_table(&aspis_object_id::ObjectId::from_octets([7; 32]), w.until()),
        ];
        for change in changes {
            let mut s = w.stored();
            put_all(&mut s, &new, w.until()).unwrap();
            let before = w.disk();
            w.c.breaks.set(Some(made));
            assert_eq!(change(&mut s, &w, new.len()), Err(E::Unknown));
            assert_eq!(w.disk() != before, made);
            // It takes no more changes until it starts again.
            w.restart();
            w.c.offline.set(false);
        }
    }
}

// ---- The key table ----------------------------------------------------------

#[test]
fn a_table_is_made_once_and_has_rows() {
    let w = World::new();
    let mut s = w.stored();
    let until = w.until();
    let mut got = [9; PAGE];
    assert_eq!(s.read_row(&TABLE, 0, &mut got, until), Err(E::Gone));
    assert_eq!(got, [0; PAGE]);
    assert_eq!(s.make_table(&TABLE, until), Ok(()));
    assert_eq!(s.make_table(&TABLE, until), Ok(()));
    for n in 0..ROWS {
        assert_eq!(s.read_row(&TABLE, n, &mut got, until), Ok(()));
        assert_eq!(got, [0; PAGE]);
    }
    assert_eq!(s.write_row(&TABLE, 7, &page(5), until), Ok(()));
    assert_eq!(s.read_row(&TABLE, 7, &mut got, until), Ok(()));
    assert_eq!(got, page(5));
    // The other rows are as they were, on the disk too.
    let pages = w.disk().objects[&TABLE.octets()].clone();
    assert_eq!(pages[7 * PAGE..], page(5));
    assert!(pages[..7 * PAGE].iter().all(|octet| *octet == 0));
    assert_eq!(
        s.read_row(&TABLE, ROWS, &mut got, until),
        Err(E::Unreadable)
    );
    assert_eq!(
        s.write_row(&TABLE, usize::MAX, &got, until),
        Err(E::Unreadable)
    );
    drop(s);
    w.check();
}

/// What a run of the key service wrote and couldn't commit isn't there for
/// the next one, nor for a later call, and no later commit makes it durable.
#[test]
fn a_write_that_was_not_committed_is_dropped() {
    let w = World::with_table();
    let until = w.until();
    let mut got = [0; PAGE];
    // As many as the runtime tries again by itself, and one more.
    let refuse = |w: &World| w.c.unfinished.set(4);

    let mut s = w.stored();
    refuse(&w);
    assert_eq!(s.write_row(&TABLE, 2, &page(0x55), until), Err(E::Offline));
    assert_eq!(s.read_row(&TABLE, 2, &mut got, until), Ok(()));
    assert_eq!(got, page(3));

    refuse(&w);
    assert_eq!(s.write_row(&TABLE, 2, &page(0x55), until), Err(E::Offline));
    assert_eq!(s.write_row(&TABLE, 4, &page(0x66), until), Ok(()));
    let on_disk =
        |w: &World, n: usize| w.disk().objects[&TABLE.octets()][n * PAGE..][..PAGE].to_vec();
    assert_eq!(on_disk(&w, 2), page(3));
    assert_eq!(on_disk(&w, 4), page(0x66));

    refuse(&w);
    assert_eq!(s.write_row(&TABLE, 2, &page(0x55), until), Err(E::Offline));
    drop(s);
    let mut next = w.stored();
    assert_eq!(next.read_row(&TABLE, 2, &mut got, until), Ok(()));
    assert_eq!(got, page(3));
    // Once is enough.
    w.asked();
    assert_eq!(next.read_row(&TABLE, 2, &mut got, until), Ok(()));
    assert_eq!(w.asked(), ["open", "page_error"]);
    drop(next);
    w.check();
}

/// The disk can't read a page, or what leads to all of them. Another page is
/// as good as before, and nothing faults.
#[test]
fn a_page_that_cannot_be_read_is_not_touched() {
    let w = World::with_table();
    let until = w.until();
    let mut s = w.stored();
    let mut got = [9; PAGE];
    w.c.bad.borrow_mut().insert(3);
    assert_eq!(s.read_row(&TABLE, 3, &mut got, until), Err(E::Unreadable));
    assert_eq!(got, [0; PAGE]);
    assert_eq!(s.write_row(&TABLE, 3, &page(1), until), Err(E::Unreadable));
    assert_eq!(s.read_row(&TABLE, 4, &mut got, until), Ok(()));
    assert_eq!(got, page(5));
    // The driver doesn't answer, which says nothing of the disk.
    w.c.silent.set(true);
    assert_eq!(s.read_row(&TABLE, 4, &mut got, until), Err(E::Offline));
    w.c.silent.set(false);
    w.c.lost_table.set(true);
    assert_eq!(s.read_row(&TABLE, 4, &mut got, until), Err(E::Unreadable));
    w.c.lost_table.set(false);
    // The process has no memory for the mapping.
    w.refuses.set(true);
    assert_eq!(s.read_row(&TABLE, 4, &mut got, until), Err(E::Offline));
    let before = w.disk();
    assert_eq!(s.write_row(&TABLE, 4, &page(1), until), Err(E::Offline));
    assert_eq!(w.disk(), before);
    drop(s);
    w.check();
}

// ---- Times --------------------------------------------------------------------

/// A client's deadline doesn't bound the call, and the limit does.
#[test]
fn a_call_has_its_own_limit() {
    let w = World::with_table();
    let mut s = w.stored();
    let mut got = [0; PAGE];
    let mut part = [0; PIECE];
    let hurry = Some(w.node.now() + 5);
    {
        let _serving = w.client.k.serve(hurry);
        w.c.takes.set(10);
        let until = w.until();
        s.facts(until).unwrap();
        s.read(0, &mut part, until).unwrap();
        s.put(0, &part, until).unwrap();
        s.replace(PIECE, until).unwrap();
        s.reserve(OLD, 1, until).unwrap();
        s.read_row(&TABLE, 0, &mut got, until).unwrap();
        s.write_row(&TABLE, 0, &got, until).unwrap();
        assert_eq!(w.client.k.served_deadline(), hurry);
        // 1,000 counts a second.
        let limit = until.0 / 1_000_000;
        let deadlines = w.c.deadlines.take();
        assert!(deadlines.len() > 9);
        assert!(deadlines.iter().all(|d| *d == Some(limit)), "{deadlines:?}");
    }
    // A server that takes longer than the limit.
    w.c.takes.set(3_000);
    let soon = Time(w.node.now() * 1_000_000 + 2 * SECOND);
    let began = w.node.now();
    assert_eq!(s.replace(PIECE, soon), Err(E::Unknown));
    assert!(w.node.now() - began <= 3_000);
    // One that has passed: nothing is sent.
    w.c.takes.set(0);
    w.asked();
    assert_eq!(s.replace(PIECE, soon), Err(E::Offline));
    assert_eq!(s.write_row(&TABLE, 1, &got, soon), Err(E::Offline));
    assert!(w.asked().is_empty());
}

// ---- A storage server that started again --------------------------------------

/// Every call but `reserve` finds the new run by itself. What was staged is
/// gone, and is said to be.
#[test]
fn a_new_run_is_found() {
    let w = World::with_table();
    let until = w.until();
    let mut s = w.stored();
    let (new, mut got, mut part) = (record(2, 1400), [0; PAGE], [0; PIECE]);
    put_all(&mut s, &new, until).unwrap();
    s.read_row(&TABLE, 0, &mut got, until).unwrap();
    s.reserve(OLD, 1, until).unwrap();

    w.restart();
    assert!(s.facts(until).is_ok());
    w.restart();
    assert!(s.read(0, &mut part, until).is_ok());
    put_all(&mut s, &new[..PIECE], until).unwrap();
    w.restart();
    // Between two pieces, and between the last one and the change.
    assert_eq!(s.put(PIECE, &new[PIECE..][..PIECE], until), Err(E::Staging));
    put_all(&mut s, &new, until).unwrap();
    w.restart();
    assert_eq!(s.replace(new.len(), until), Err(E::Staging));
    put_all(&mut s, &new, until).unwrap();
    w.restart();
    assert_eq!(s.renew(new.len(), NEW, until), Err(E::Staging));
    assert_eq!(w.disk().slot, record(1, 1500));
    w.restart();
    assert_eq!(s.read_row(&TABLE, 5, &mut got, until), Ok(()));
    assert_eq!(got, page(6));
    w.restart();
    assert_eq!(s.write_row(&TABLE, 5, &page(0x44), until), Ok(()));
    w.restart();
    assert_eq!(s.make_table(&TABLE, until), Ok(()));
    // The session that a run offers is that run's.
    assert_eq!(s.reserve(OLD, 1, until), Err(E::Offline));
    assert_eq!(s.reserve(OLD, 1, until), Err(E::Offline));
    drop(s);
    w.check();
}

/// The run ends between the write and the commit: the new one commits
/// nothing, and doesn't say that it did.
#[test]
fn a_write_that_went_with_its_run_is_not_reported_as_made() {
    const COMMIT: u16 = 5;
    let w = World::with_table();
    let until = w.until();
    let mut s = w.stored();
    let mut got = [0; PAGE];
    s.read_row(&TABLE, 5, &mut got, until).unwrap();
    let before = w.disk();
    w.restart_before(
        |op| matches!(op, Op::Call(sent) if sent.method() == COMMIT),
        None,
    );
    let written = s.write_row(&TABLE, 5, &page(0x44), until);
    assert_eq!(w.disk(), before);
    assert_eq!(written, Err(E::Offline));
    assert_eq!(s.write_row(&TABLE, 5, &page(0x44), until), Ok(()));
}

// ---- Secrets --------------------------------------------------------------------

/// Nothing prints what went through it. That a session forgets its messages
/// is `aspis-session`'s to test.
#[test]
fn it_prints_nothing() {
    let w = World::new();
    let mut s = w.stored();
    let mut part = [0; PIECE];
    s.read(0, &mut part, w.until()).unwrap();
    s.put(0, &part, w.until()).unwrap();
    assert_eq!(format!("{s:?}"), "Stored { .. }");
}
