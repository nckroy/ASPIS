// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Handoff`]: each value goes from one thread to one other, once.

use std::sync::atomic::{AtomicBool, Ordering};

use aspis_rt::handoff::Handoff;

#[test]
fn a_value_goes_once() {
    static PLACE: Handoff<Vec<u8>> = Handoff::new();
    assert_eq!(PLACE.take(), None);
    assert_eq!(PLACE.put(vec![1]), Ok(()));
    assert_eq!(PLACE.put(vec![2]), Err(vec![2]), "one is there already");
    let taken = std::thread::spawn(|| PLACE.take()).join().unwrap();
    assert_eq!(taken, Some(vec![1]));
    assert_eq!(PLACE.take(), None);
    assert_eq!(PLACE.put(vec![3]), Ok(()), "the place is free again");
    assert_eq!(PLACE.take(), Some(vec![3]));
}

/// Two takers and two givers: every value arrives, once, and whole.
#[test]
fn no_value_is_lost_or_doubled() {
    const EACH: u64 = 2_000;
    let place: Handoff<Box<[u64; 4]>> = Handoff::new();
    let done = AtomicBool::new(false);
    let taken: Vec<u64> = std::thread::scope(|s| {
        let givers: Vec<_> = (0..2u64)
            .map(|g| {
                let place = &place;
                s.spawn(move || {
                    for i in 0..EACH {
                        let mut v = Box::new([g * EACH + i; 4]);
                        while let Err(back) = place.put(v) {
                            v = back;
                            std::thread::yield_now();
                        }
                    }
                })
            })
            .collect();
        let takers: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        // Read first: a value put before it was set is
                        // still found.
                        let last = done.load(Ordering::Acquire);
                        match place.take() {
                            Some(v) => {
                                assert_eq!(*v, [v[0]; 4]);
                                mine.push(v[0]);
                            }
                            None if last => return mine,
                            None => std::thread::yield_now(),
                        }
                    }
                })
            })
            .collect();
        for g in givers {
            g.join().unwrap();
        }
        done.store(true, Ordering::Release);
        takers.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    let mut taken = taken;
    taken.sort_unstable();
    assert_eq!(taken, (0..2 * EACH).collect::<Vec<_>>());
}
