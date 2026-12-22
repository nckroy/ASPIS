// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The readiness eventcounts: a collection has one while it is watched, and
//! none is made or lost.

use std::cell::{Cell, RefCell};

use aspis_call::{limits::Limits, session::Limit};
use aspis_manager::feed::{Cookie, Floor, NotOpened, Signal, Start, Watched, start};
use idl_rt::{
    error::{LocalError, Outcome, RpcError},
    rpc::v1::{errors::detail, types::LimitKind},
    view::Unknown,
};

const SLOTS: usize = 8;

/// The kernel's part: how often each eventcount was advanced, and how many
/// copies there are now.
#[derive(Default)]
struct Kernel {
    advanced: RefCell<[u32; SLOTS]>,
    copies: Cell<u32>,
    refuses: Cell<bool>,
}

impl Signal for Kernel {
    type Cap = usize;

    fn copy(&self, eventcount: &usize) -> Result<usize, LocalError> {
        if self.refuses.get() {
            return Err(LocalError {
                outcome: Outcome::Failed,
                error: RpcError::NoMemory(detail::NoMemory {
                    unknown_: Unknown::default(),
                }),
            });
        }
        self.copies.set(self.copies.get() + 1);
        Ok(*eventcount)
    }

    fn advance(&self, eventcount: &usize) {
        self.advanced.borrow_mut()[*eventcount] += 1;
    }
}

fn slots() -> Watched<usize, SLOTS> {
    Watched::new(core::array::from_fn(|i| i))
}

fn now() -> Start {
    start(core::iter::empty(), &Floor::new(50), None).unwrap()
}

/// Opens a stream, and gives its cookie and its eventcount.
fn open(
    k: &Kernel,
    w: &mut Watched<usize, SLOTS>,
    collection: u64,
) -> Result<(Cookie, usize), NotOpened<usize>> {
    let mut got = None;
    let opened = w.watch(k, collection, now(), |cookie, eventcount| {
        got = Some((Cookie::from_raw(cookie), eventcount));
        Ok(3)
    })?;
    assert_eq!((opened.id, opened.start), (3, 50));
    Ok(got.unwrap())
}

/// The runtime ends a stream: it deletes its copy and says so.
fn end(k: &Kernel, w: &mut Watched<usize, SLOTS>, cookie: Cookie) {
    k.copies.set(k.copies.get() - 1);
    w.ended(cookie);
}

/// 9 directories and 8 slots, each watched and left 1,000 times over: no
/// slot is lost, and no copy is left behind.
#[test]
fn a_slot_comes_back_when_the_last_stream_ends() {
    let (k, mut w) = (Kernel::default(), slots());
    for round in 0..1_000_u64 {
        let directory = round % 9;
        // Two streams on one, which share its slot.
        let (a, first) = open(&k, &mut w, directory).unwrap();
        let (b, second) = open(&k, &mut w, directory).unwrap();
        assert_eq!((first, w.free()), (second, SLOTS - 1), "round {round}");
        assert_eq!(w.collection(a), Some(directory));
        end(&k, &mut w, a);
        assert_eq!(w.free(), SLOTS - 1, "one stream is still open");
        assert_eq!(w.collection(b), Some(directory));
        end(&k, &mut w, b);
        assert_eq!((w.free(), w.collection(b)), (SLOTS, None));
    }
    assert_eq!(k.copies.get(), 0);
}

#[test]
fn a_ninth_collection_waits_for_a_free_slot() {
    let (k, mut w) = (Kernel::default(), slots());
    let mut open_now: Vec<_> = (0..8).map(|d| open(&k, &mut w, d).unwrap()).collect();
    let no = open(&k, &mut w, 8).unwrap_err();
    assert_eq!(no, NotOpened::Full);
    assert!(matches!(no.error(), RpcError::Overloaded(_)));
    assert_eq!(k.copies.get(), 8, "nothing was copied for it");
    // One that is watched already needs no slot.
    let (again, _) = open(&k, &mut w, 5).unwrap();
    end(&k, &mut w, again);
    let (left, eventcount) = open_now.remove(5);
    end(&k, &mut w, left);
    assert_eq!(open(&k, &mut w, 8).unwrap().1, eventcount);
}

/// A change wakes those who watch that collection, and nobody else.
#[test]
fn a_change_advances_its_own_slot() {
    let (k, mut w) = (Kernel::default(), slots());
    let (a, ea) = open(&k, &mut w, 10).unwrap();
    let (_, eb) = open(&k, &mut w, 11).unwrap();
    w.changed(&k, 10);
    w.changed(&k, 10);
    w.changed(&k, 11);
    w.changed(&k, 12);
    assert_eq!(k.advanced.borrow()[ea], 2);
    assert_eq!(k.advanced.borrow()[eb], 1);
    assert_eq!(k.advanced.borrow().iter().sum::<u32>(), 3);
    // Once nobody watches it, a change advances nothing, though the slot
    // had it last.
    end(&k, &mut w, a);
    w.changed(&k, 10);
    assert_eq!(k.advanced.borrow().iter().sum::<u32>(), 3);
}

/// A watch that can't be opened keeps nothing.
#[test]
fn a_refused_watch_leaves_its_slot() {
    let (k, mut w) = (Kernel::default(), slots());
    let limit = Limit {
        kind: LimitKind::STREAMS_PER_SESSION,
        maximum: Limits::DEFAULT.streams_per_session.into(),
    };
    let r = w.watch(&k, 1, now(), |_, _| Err(limit));
    let Err(no @ NotOpened::Refused(_, copy)) = r else {
        panic!("{r:?}");
    };
    // The copy is the server's to delete.
    assert_eq!((copy, k.copies.get()), (0, 1));
    assert_eq!(no.error(), limit.error());
    k.copies.set(0);

    k.refuses.set(true);
    let no = open(&k, &mut w, 1).unwrap_err();
    assert!(matches!(no.error(), RpcError::NoMemory(_)));
    assert_eq!((w.free(), k.copies.get()), (SLOTS, 0));
}
