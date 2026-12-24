// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Questions and answers between threads.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aspis_network_server::desk::Desk;

#[test]
fn a_place_is_taken_until_its_answer_is() {
    let desk: Desk<u32, u32, 3> = Desk::new();
    let mut asker = desk.asker();
    assert_eq!(asker.answer(), None);
    assert_eq!(
        (0..3).map(|i| asker.ask(i)).collect::<Vec<_>>(),
        [Ok(0), Ok(1), Ok(2)]
    );
    assert_eq!(asker.ask(9), Err(9), "there is no fourth");
    assert_eq!(
        (desk.take(1), desk.take(1), desk.take(7)),
        (Some(1), None, None)
    );
    // Taken, but not answered.
    assert_eq!((asker.ask(9), asker.ask_at(1, 9)), (Err(9), Err(9)));
    assert_eq!(desk.answer(1, 11), Ok(()));
    assert_eq!(asker.ask(9), Err(9), "nor before the answer is taken");
    assert_eq!(asker.answer(), Some((1, 11)));
    assert_eq!(asker.answer(), None);
    assert_eq!(asker.ask(4), Ok(1));
    assert_eq!(asker.ask_at(3, 5), Err(5));
    assert_eq!(desk.answer(3, 5), Err(5));
}

/// Nobody is left behind while another place always has an answer.
#[test]
fn every_place_has_its_turn() {
    let desk: Desk<u32, u32, 4> = Desk::new();
    let mut asker = desk.asker();
    let mut turns = [0; 4];
    for _ in 0..400 {
        while let Ok(place) = asker.ask(0) {
            assert!(desk.take(place).is_some() && desk.answer(place, 0).is_ok());
        }
        let (place, _) = asker.answer().unwrap();
        turns[place] += 1;
    }
    assert_eq!(turns, [100; 4]);
}

/// Each question gets its own answer, from two threads.
#[test]
fn threads() {
    static DESK: Desk<u64, u64, 4> = Desk::new();
    static ENDS: AtomicBool = AtomicBool::new(false);
    let work = |mine: [usize; 2]| {
        std::thread::spawn(move || {
            while !ENDS.load(Ordering::Relaxed) {
                for place in mine {
                    if let Some(q) = DESK.take(place) {
                        DESK.answer(place, q * 3 + 1).unwrap();
                    }
                }
                std::thread::yield_now();
            }
        })
    };
    let others = [work([0, 1]), work([2, 3])];
    let mut asker = DESK.asker();
    let mut asked = [None; 4];
    let end = Instant::now() + Duration::from_secs(60);
    let (mut next, mut got) = (0, 0);
    while got < 20_000 {
        assert!(Instant::now() < end, "{got} answers");
        while let Ok(place) = asker.ask(next) {
            assert_eq!(asked[place].replace(next), None);
            next += 1;
        }
        while let Some((place, answer)) = asker.answer() {
            assert_eq!(asked[place].take().map(|q| q * 3 + 1), Some(answer));
            got += 1;
        }
        std::thread::yield_now();
    }
    ENDS.store(true, Ordering::Relaxed);
    others.into_iter().for_each(|t| t.join().unwrap());
}
