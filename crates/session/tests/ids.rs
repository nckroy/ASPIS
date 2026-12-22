// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's request IDs (ADR 0071, rule 1): one counter for all its
//! threads, which are `IdSource`'s IDs, and which never come round again.

mod common;

use std::collections::BTreeSet;

use aspis_call::ids::IdSource;
use aspis_session::ids::Ids;
use common::{PREFIX, World, methods, prefix};
use idl_rt::{channel::CallOptions, error::Outcome};

#[test]
fn they_are_the_protocols() {
    let ids = Ids::new();
    let mut one = IdSource::new();
    for _ in 0..300 {
        assert_eq!(ids.next(PREFIX), one.next(PREFIX));
    }
    // A process that is named gets another prefix, and counts on.
    let id = ids.next([9; 8]).unwrap().0;
    assert_eq!(
        (&id[..8], &id[8..]),
        (&[9; 8][..], &301u64.to_be_bytes()[..])
    );
}

#[test]
fn threads_never_share_one() {
    static IDS: Ids = Ids::new();
    let threads = [(); 4].map(|()| {
        std::thread::spawn(|| {
            (0..5_000)
                .map(|_| IDS.next(PREFIX).unwrap().0)
                .collect::<Vec<_>>()
        })
    });
    let all: Vec<_> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), 20_000);
    let last = IDS.next(PREFIX).unwrap().0;
    assert_eq!(last[8..], 20_001u64.to_be_bytes());
}

#[test]
fn the_counter_stops_at_its_top() {
    let (ids, mut one) = (Ids::at(u64::MAX - 1), IdSource::at(u64::MAX - 1));
    for _ in 0..3 {
        assert_eq!(ids.next(PREFIX), one.next(PREFIX));
    }
    let ids = Ids::at(u64::MAX - 2);
    let n = |i: u64| Some(i.to_be_bytes());
    let next = || {
        let id = ids.next(PREFIX)?.0;
        id[8..].try_into().ok()
    };
    assert_eq!((next(), next()), (n(u64::MAX - 2), n(u64::MAX - 1)));
    for _ in 0..3 {
        assert_eq!(next(), None);
    }
}

#[test]
fn every_channel_draws_from_one_counter() {
    let w = World::new();
    let (mut a, mut b) = (w.session(), w.session());
    for _ in 0..3 {
        common::call(&mut a, common::RUN, &CallOptions::default(), 0, &[]).unwrap();
        common::call(&mut b, common::RUN, &CallOptions::default(), 0, &[]).unwrap();
    }
    let ids: BTreeSet<_> = w.sent().iter().map(|s| s.id()).collect();
    assert_eq!(ids.len(), 6);
    assert!(ids.iter().all(|id| id[..8] == prefix().unwrap()));
}

#[test]
fn without_a_prefix_nothing_is_sent() {
    let w = World::new();
    let mut c = w.caller();
    c.prefix = || None;
    let mut s: aspis_session::Session<'_, _> = aspis_session::Session::new(&c, w.cap(), 0);
    let e = common::call(&mut s, common::RUN, &CallOptions::default(), 0, &[]).unwrap_err();
    e.is("internal", Outcome::Refused);
    assert_eq!(e.sent, None);
    // The badge can't be closed either, and stays until its session ends.
    drop(s);
    assert_eq!(methods(&w.sent()), [0u16; 0]);
    assert_eq!(w.open(), 1);
    w.done();
}
