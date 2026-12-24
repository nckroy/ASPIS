// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program and a restore of its machine (ADR 0090, rule 8).
//!
//! A machine that is restored, or copied, has the same memory as the one it
//! comes from, and so the same secret key in its hash maps. Whoever learns
//! something of it from one learns it of both. So a [`Life`] lasts from the
//! draw of the key to the next restore. After that it gives no answer, the
//! process ends, and whoever starts it again gets a new key.
//!
//! **The count that counts is the one from before the key was drawn,** not
//! the one before a decision. Otherwise a restore between the draw and the
//! first decision would go unseen.
//!
//! **A resume from sleep ends a life too.** It moves the same count, and a
//! saved state that is resumed twice gives two machines.

/// Octets of the secret key.
pub const KEY: usize = 16;

/// What a [`Life`] needs of the machine that it is on.
pub trait Machine {
    /// How often it was restored or resumed since it booted. None when nobody
    /// can say any more, which is as good as a restore.
    fn restores(&mut self) -> Option<u64>;
    /// Fills `key` from the process's own generator. False when there is
    /// nothing to be had within the limit.
    fn draw(&mut self, key: &mut [u8; KEY]) -> bool;
}

/// The machine was restored or resumed since the key was drawn, or nobody
/// knows. The process has to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restored;

/// The time from the draw of the key to the next restore.
#[derive(Debug)]
pub struct Life<M> {
    machine: M,
    /// The count from before the key was drawn. None once it was another.
    drawn_at: Option<u64>,
}

impl<M: Machine> Life<M> {
    /// Fills `key`, and begins there. None when no key was to be had.
    pub fn begin(mut machine: M, key: &mut [u8; KEY]) -> Option<Self> {
        let before = machine.restores()?;
        machine.draw(key).then_some(Life {
            machine,
            drawn_at: Some(before),
        })
    }

    /// What `decide` says, if no restore came since the key was drawn: not
    /// before it, and not until it was done. Once this has refused, it always
    /// does.
    pub fn answer<T>(&mut self, decide: impl FnOnce() -> T) -> Result<T, Restored> {
        self.look()?;
        let answer = decide();
        self.look()?;
        Ok(answer)
    }

    fn look(&mut self) -> Result<(), Restored> {
        let now = self.machine.restores();
        self.drawn_at = self.drawn_at.filter(|&drawn| now == Some(drawn));
        self.drawn_at.map(drop).ok_or(Restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Engine;
    use std::cell::Cell;
    use std::rc::Rc;

    /// The count, which a test moves at the point that it is about.
    type Count = Rc<Cell<Option<u64>>>;

    /// What may happen to a machine.
    #[derive(Clone, Copy, Debug)]
    enum Event {
        Restore,
        /// The power code reports it on the same count (ADR 0076, rule 9).
        Resume,
        /// The entropy service is gone, and nobody would see a restore.
        Gone,
    }
    const EVENTS: [Event; 3] = [Event::Restore, Event::Resume, Event::Gone];

    fn happens(event: Event, count: &Count) {
        count.set(match event {
            Event::Restore | Event::Resume => count.get().map(|n| n + 1),
            Event::Gone => None,
        });
    }

    struct Fake {
        count: Count,
        /// What happens before the key is drawn, and right after.
        around: [Option<Event>; 2],
        gives: bool,
    }

    impl Machine for Fake {
        fn restores(&mut self) -> Option<u64> {
            self.count.get()
        }

        fn draw(&mut self, key: &mut [u8; KEY]) -> bool {
            let [before, after] = self.around;
            before.into_iter().for_each(|e| happens(e, &self.count));
            key.fill(7);
            after.into_iter().for_each(|e| happens(e, &self.count));
            self.gives
        }
    }

    /// A life that began at a count of 3, with these events around its draw.
    fn life(around: [Option<Event>; 2]) -> (Life<Fake>, Count) {
        let count = Count::new(Cell::new(Some(3)));
        let fake = Fake {
            count: count.clone(),
            around,
            gives: true,
        };
        let mut key = [0; KEY];
        let life = Life::begin(fake, &mut key).expect("a key");
        assert_eq!(key, [7; KEY]);
        (life, count)
    }

    /// Whether Ada may read the plans, which she may.
    fn asks(life: &mut Life<Fake>, engine: &Engine) -> Result<bool, Restored> {
        life.answer(|| engine.decide("ada", "read", "plans").permit)
    }

    #[test]
    fn it_answers_as_long_as_nothing_happens() {
        let engine = Engine::fixed().unwrap();
        let (mut life, _) = life([None; 2]);
        for _ in 0..3 {
            assert_eq!(asks(&mut life, &engine), Ok(true));
        }
    }

    #[test]
    fn nothing_that_happens_between_the_draw_and_the_first_decision_is_missed() {
        let engine = Engine::fixed().unwrap();
        for e in EVENTS {
            for around in [[Some(e), None], [None, Some(e)]] {
                let (mut life, _) = life(around);
                assert_eq!(asks(&mut life, &engine), Err(Restored), "{around:?}");
            }
            let (mut life, count) = life([None; 2]);
            happens(e, &count);
            assert_eq!(asks(&mut life, &engine), Err(Restored), "{e:?}");
        }
    }

    #[test]
    fn nor_before_a_later_decision() {
        let engine = Engine::fixed().unwrap();
        for e in EVENTS {
            let (mut life, count) = life([None; 2]);
            assert_eq!(asks(&mut life, &engine), Ok(true));
            happens(e, &count);
            let decided = Cell::new(false);
            assert_eq!(life.answer(|| decided.set(true)), Err(Restored), "{e:?}");
            assert!(!decided.get(), "it didn't even begin");
        }
    }

    #[test]
    fn nor_during_one() {
        let engine = Engine::fixed().unwrap();
        for e in EVENTS {
            for first in [false, true] {
                let (mut life, count) = life([None; 2]);
                let answer = life.answer(|| {
                    if first {
                        happens(e, &count);
                    }
                    let answer = engine.decide("ada", "read", "plans");
                    if !first {
                        happens(e, &count);
                    }
                    assert!(answer.permit, "an answer was there");
                    answer
                });
                assert_eq!(answer, Err(Restored), "{e:?}");
            }
        }
    }

    /// The answer from before is given, and there is no other one.
    #[test]
    fn nor_after_one() {
        let engine = Engine::fixed().unwrap();
        for e in EVENTS {
            let (mut life, count) = life([None; 2]);
            assert_eq!(asks(&mut life, &engine), Ok(true));
            happens(e, &count);
            for _ in 0..3 {
                assert_eq!(asks(&mut life, &engine), Err(Restored), "{e:?}");
            }
        }
    }

    /// A session that is there again, with the count from before, doesn't
    /// bring the life back: nobody looked in between.
    #[test]
    fn what_is_over_stays_over() {
        let engine = Engine::fixed().unwrap();
        let (mut life, count) = life([None; 2]);
        count.set(None);
        assert_eq!(asks(&mut life, &engine), Err(Restored));
        count.set(Some(3));
        assert_eq!(asks(&mut life, &engine), Err(Restored));
    }

    #[test]
    fn there_is_none_without_a_key_or_a_count() {
        for (count, gives) in [(Some(0), false), (None, true)] {
            let fake = Fake {
                count: Count::new(Cell::new(count)),
                around: [None; 2],
                gives,
            };
            assert!(Life::begin(fake, &mut [0; KEY]).is_none());
        }
    }
}
