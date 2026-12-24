// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Desk`]: what one thread asks of others that may wait, and their answers:
//! the engine's questions, and the jobs of its workers.
//!
//! **A place holds one matter from its question to its answer.** Whoever asks
//! uses it again only once it has taken the answer. So an answer always finds
//! room, and neither side ever waits for the other's place. Whoever leaves
//! something wakes the other thread afterwards.

use aspis_rt::handoff::Handoff;

/// `N` places (module docs).
#[derive(Debug)]
pub struct Desk<Q, A, const N: usize> {
    asked: [Handoff<Q>; N],
    answered: [Handoff<A>; N],
}

impl<Q, A, const N: usize> Default for Desk<Q, A, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Q, A, const N: usize> Desk<Q, A, N> {
    pub const fn new() -> Self {
        Desk {
            asked: [const { Handoff::new() }; N],
            answered: [const { Handoff::new() }; N],
        }
    }

    /// The side of the thread that asks. There is one, made once.
    pub const fn asker(&self) -> Asker<'_, Q, A, N> {
        Asker {
            desk: self,
            waits: [false; N],
            next: 0,
        }
    }

    /// What was asked at a place. The answer goes to the same one. Each place
    /// has one thread that takes from it.
    pub fn take(&self, place: usize) -> Option<Q> {
        self.asked.get(place)?.take()
    }

    /// Gives the answer to what was taken from `place`. It comes back if
    /// nothing was.
    pub fn answer(&self, place: usize, answer: A) -> Result<(), A> {
        match self.answered.get(place) {
            Some(at) => at.put(answer),
            None => Err(answer),
        }
    }
}

/// Who asks.
#[derive(Debug)]
pub struct Asker<'d, Q, A, const N: usize> {
    desk: &'d Desk<Q, A, N>,
    /// The places whose answer it hasn't taken yet.
    waits: [bool; N],
    /// Where it looks first for an answer, so that every place has its turn.
    next: usize,
}

impl<Q, A, const N: usize> Asker<'_, Q, A, N> {
    /// Asks at any place that is free, and says which. The question comes
    /// back when there is none.
    pub fn ask(&mut self, question: Q) -> Result<usize, Q> {
        match self.waits.iter().position(|w| !w) {
            Some(place) => self.ask_at(place, question).map(|()| place),
            None => Err(question),
        }
    }

    /// Asks at this place.
    pub fn ask_at(&mut self, place: usize, question: Q) -> Result<(), Q> {
        let free = self.waits.get_mut(place).filter(|w| !**w);
        let (Some(waits), Some(at)) = (free, self.desk.asked.get(place)) else {
            return Err(question);
        };
        at.put(question)?;
        *waits = true;
        Ok(())
    }

    /// The next answer that is there, and its place.
    pub fn answer(&mut self) -> Option<(usize, A)> {
        for i in 0..N {
            let place = (self.next + i) % N;
            let answer = self.desk.answered.get(place).and_then(Handoff::take);
            if let (Some(answer), Some(waits)) = (answer, self.waits.get_mut(place)) {
                *waits = false;
                self.next = place + 1;
                return Some((place, answer));
            }
        }
        None
    }
}
