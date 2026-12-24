// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Everything that can go wrong, at every operation of every call to the
//! storage server. **An error that says that nothing changed is right**, one
//! that got lost is an unknown outcome, and the same call works afterwards.

mod common;

use aspis_key_sessions::Stored;
use aspis_keys::{
    row::PAGE,
    world::{PIECE, Storage, StoreError as E},
};
use aspis_object_id::ObjectId;
use aspis_session::testing::{Fault, Op, Thread};
use common::{Disk, Hands, NEW, OLD, TABLE, World, page, record};

type S = Stored<'static, Thread, Hands>;
type Call = fn(&mut S, &World) -> Result<(), E>;

const OTHER: ObjectId = ObjectId::from_octets([7; 32]);
const LEN: usize = 700;

/// One call, what goes before it, and what the disk is like once it is done.
struct Case {
    name: &'static str,
    /// It works again and again. False for one that needs the staging area
    /// filled first.
    before: Call,
    call: Call,
    done: fn(&mut Disk),
    /// How many operations it makes at least, so that no case is empty.
    least: usize,
}

fn nothing(_: &mut S, _: &World) -> Result<(), E> {
    Ok(())
}

fn fill(s: &mut S, w: &World) -> Result<(), E> {
    let new = record(2, LEN);
    for (n, part) in new.chunks(PIECE).enumerate() {
        s.put(n * PIECE, part, w.until())?;
    }
    Ok(())
}

fn set_row(disk: &mut Disk, row: usize, to: &[u8; PAGE]) {
    let pages = disk.objects.get_mut(&TABLE.octets()).unwrap();
    pages[row * PAGE..][..PAGE].copy_from_slice(to);
}

const CASES: [Case; 9] = [
    Case {
        name: "facts",
        before: nothing,
        call: |s, w| {
            let facts = s.facts(w.until())?;
            assert!(facts.counters);
            assert_eq!(facts.serial.as_deref(), Some(&b"0123456789abcdef"[..]));
            Ok(())
        },
        done: |_| {},
        least: 1,
    },
    Case {
        name: "read",
        before: nothing,
        call: |s, w| {
            let mut part = [9; PIECE];
            let read = s.read(PIECE, &mut part, w.until());
            match read {
                Ok(piece) => {
                    assert_eq!((piece.len, piece.record), (PIECE, 1500));
                    assert_eq!(part[..], record(1, 1500)[PIECE..][..PIECE]);
                }
                Err(_) => assert_eq!(part, [0; PIECE]),
            }
            read.map(drop)
        },
        done: |_| {},
        least: 1,
    },
    Case {
        name: "put",
        before: nothing,
        call: |s, w| s.put(0, &[1; 5], w.until()),
        done: |_| {},
        least: 1,
    },
    Case {
        name: "replace",
        before: fill,
        call: |s, w| s.replace(LEN, w.until()),
        done: |disk| disk.slot = record(2, LEN),
        least: 1,
    },
    Case {
        name: "renew",
        before: fill,
        call: |s, w| s.renew(LEN, NEW, w.until()),
        done: |disk| {
            disk.slot = record(2, LEN);
            disk.counters.insert(NEW.octets(), 0);
        },
        least: 1,
    },
    Case {
        name: "make_table",
        before: nothing,
        call: |s, w| s.make_table(&OTHER, w.until()),
        done: |disk| {
            disk.objects.insert(OTHER.octets(), vec![0; 8 * PAGE]);
        },
        least: 4,
    },
    Case {
        name: "read_row",
        before: nothing,
        call: |s, w| {
            let mut got = [9; PAGE];
            let read = s.read_row(&TABLE, 6, &mut got, w.until());
            let wanted = if read.is_ok() { page(7) } else { [0; PAGE] };
            assert_eq!(got, wanted);
            read
        },
        done: |_| {},
        least: 5,
    },
    Case {
        name: "write_row",
        before: nothing,
        call: |s, w| s.write_row(&TABLE, 6, &page(0x99), w.until()),
        done: |disk| set_row(disk, 6, &page(0x99)),
        least: 6,
    },
    Case {
        // Not the first use of the table, so nothing is reverted before it.
        name: "write_row again",
        before: |s, w| s.write_row(&TABLE, 5, &page(0x88), w.until()),
        call: |s, w| s.write_row(&TABLE, 6, &page(0x99), w.until()),
        done: |disk| set_row(disk, 6, &page(0x99)),
        least: 5,
    },
];

/// Whether an operation is one that a fault of this kind can be of. The
/// kernel never refuses to delete.
fn fits(op: &Op, fault: Fault) -> bool {
    match op {
        Op::Call(_) => true,
        Op::Delete(_) => false,
        _ => fault == Fault::Refuse,
    }
}

/// The operations that a case makes when all goes well, without a session
/// and with one.
fn operations(case: &Case, bound: bool) -> Vec<Op> {
    let w = World::with_table();
    let mut s = w.stored();
    prepare(case, bound, &mut s, &w);
    w.client.k.take_ops();
    (case.call)(&mut s, &w).unwrap();
    w.client.k.take_ops()
}

fn prepare(case: &Case, bound: bool, s: &mut S, w: &World) {
    if bound {
        s.facts(w.until()).unwrap();
        s.make_table(&TABLE, w.until()).unwrap();
    }
    (case.before)(s, w).unwrap();
}

/// What is wrong at the operation: a fault, a new run of the server, or both.
#[derive(Clone, Copy, Debug)]
struct Wrong {
    fault: Option<Fault>,
    restart: bool,
}

/// Makes the call with one operation gone wrong, and then again.
fn one(case: &Case, bound: bool, n: usize, wrong: Wrong) -> Result<(), E> {
    let w = World::with_table();
    let what = format!("{}, operation {n}, bound {bound}: {wrong:?}", case.name);
    let mut s = w.stored();
    prepare(case, bound, &mut s, &w);
    let before = w.disk();
    let mut wanted = before.clone();
    (case.done)(&mut wanted);

    at(&w, n, wrong);
    let first = (case.call)(&mut s, &w);
    w.client.k.no_faults();
    let after = w.disk();
    assert!(after == before || after == wanted, "{what}: it is torn");
    match first {
        Ok(()) => assert!(after == wanted, "{what}: it isn't done"),
        Err(E::Unknown) => {}
        // It is there, and it can be read.
        Err(e @ (E::Gone | E::Unreadable | E::Full | E::HasRow)) => panic!("{what}: {e:?}"),
        Err(E::Offline | E::Staging) => assert!(after == before, "{what}: it is done"),
    }

    // The runtime may close what is left first. Then all is as if nothing had
    // gone wrong, but that a change may be there already.
    (case.before)(&mut s, &w).unwrap();
    match (case.call)(&mut s, &w) {
        Ok(()) => {}
        Err(E::HasRow) if after == wanted => {}
        r => panic!("{what}: then {r:?}"),
    }
    assert!(w.disk() == wanted, "{what}: then it isn't done");
    drop(s);
    assert_eq!(w.client.k.mappings(), 0, "{what}");
    let lost = w.client.all - w.client.space.available();
    assert_eq!(lost, w.client.space.unclosed() as u64, "{what}: slots");
    first
}

fn at(w: &World, n: usize, wrong: Wrong) {
    if wrong.restart {
        // Every operation passes here, and the n-th one runs it.
        COUNT.set(n);
        let count = |_: &Op| {
            let left = COUNT.get();
            COUNT.set(left.wrapping_sub(1));
            left == 0
        };
        w.restart_before(count, wrong.fault);
    } else if let Some(fault) = wrong.fault {
        w.client.k.fault_at(n, fault);
    }
}

thread_local! {
    static COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn a_lost_answer_is_never_taken_for_a_refusal() {
    let mut unknown = std::collections::BTreeMap::<_, u32>::new();
    let mut tried = 0;
    for case in &CASES {
        for bound in [false, true] {
            let ops = operations(case, bound);
            assert!(ops.len() >= case.least, "{}: {ops:?}", case.name);
            for (n, op) in ops.iter().enumerate() {
                for fault in Fault::ALL.into_iter().filter(|f| fits(op, *f)) {
                    let fault = Some(fault);
                    let restart = false;
                    let first = one(case, bound, n, Wrong { fault, restart });
                    *unknown.entry(case.name).or_default() += u32::from(first == Err(E::Unknown));
                    tried += 1;
                }
            }
        }
    }
    // Each call has an answer to lose.
    for case in &CASES {
        assert!(unknown[case.name] > 0, "{}", case.name);
    }
    assert!(tried > 300, "{tried}");
}

/// The server starts again just before an operation, and the message that is
/// sent there is answered, lost, or never sent.
#[test]
fn a_new_run_at_any_moment_leaves_no_false_word() {
    let faults = [None, Some(Fault::TimeOutBefore), Some(Fault::Exit)];
    for case in &CASES {
        for bound in [false, true] {
            for (n, op) in operations(case, bound).iter().enumerate() {
                for fault in faults {
                    if fault.is_some_and(|f| !fits(op, f)) {
                        continue;
                    }
                    let restart = true;
                    let _ = one(case, bound, n, Wrong { fault, restart });
                }
            }
        }
    }
}

/// The answer gets lost since the server ended after it had done it, and the
/// runtime asks the next run.
#[test]
fn a_run_that_ends_after_a_change_leaves_it_unknown() {
    const REPLACE: u16 = 4;
    let w = World::new();
    let mut s = w.stored();
    fill(&mut s, &w).unwrap();
    let is = |op: &Op| matches!(op, Op::Call(sent) if sent.method() == REPLACE);
    w.client.k.before(is, || Some(Fault::Exit));
    assert_eq!(s.replace(LEN, w.until()), Err(E::Unknown));
    assert_eq!(w.disk().slot, record(2, LEN));
}

/// Numbers whose answer got lost are never given again.
#[test]
fn lost_numbers_are_skipped() {
    let w = World::new();
    let mut s = w.stored();
    let mut highest = 64;
    for fault in Fault::ALL {
        w.client.k.fault([fault]);
        for _ in 0..2 {
            match s.reserve(OLD, 8, w.until()) {
                Ok((first, last)) => {
                    assert!(first > highest && last == first + 7, "{fault:?}");
                    highest = last;
                }
                // The session is there still, though it can't be bound anew.
                Err(e) => assert!(matches!(e, E::Unknown | E::Offline), "{fault:?}: {e:?}"),
            }
            w.client.k.no_faults();
        }
        assert_eq!(w.disk().counters[&OLD.octets()], highest, "{fault:?}");
    }
    assert!(highest >= 64 + 9 * 8);
}
