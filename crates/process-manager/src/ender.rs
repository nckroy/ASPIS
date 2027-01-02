// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second thread: it ends jobs, which takes as long as there is memory to
//! clear. Nobody waits for it.
//!
//! **A program's job goes before its login's.** The end of a job may come back half
//! done, or be refused. Then it is called again until the job is gone, and another
//! one comes first meanwhile if there is one.

use crate::limits::{LOGINS, ROOMS};

/// Something to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// The job of the program in this room, which is this login's. There may be
    /// none, if a start went wrong early.
    Program { room: usize, login: usize },
    /// The job of a login. All that its rooms were made of comes back.
    Login(usize),
}

/// How one try went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tried {
    /// The job is gone.
    Gone,
    /// A part of it is done. The same again does more.
    Further,
    /// Nothing was done.
    Refused,
}

/// What ends jobs.
pub trait Ends {
    fn end(&mut self, work: Work) -> Tried;
}

/// What came of a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// There is nothing to do.
    Idle,
    /// This is done. The first thread has to hear of it
    /// ([`Machine::is_back`](crate::machine::Machine::is_back)).
    Back(Work),
    /// There is more to do.
    More,
    /// Everything was refused, one after another. It is worth a short wait.
    Wait,
}

/// As much as there can be to do at once: each room is cleared once, and each
/// login's job ends once, before they are used again.
pub const WORKS: usize = ROOMS + LOGINS;

/// What is to be done, in the order in which it came.
#[derive(Debug, Default)]
pub struct Ender {
    works: [Option<Work>; WORKS],
    /// How many were refused since something was done.
    refused: usize,
}

impl Ender {
    pub const fn new() -> Self {
        Ender {
            works: [None; WORKS],
            refused: 0,
        }
    }

    /// Takes one more. False if there is no room, which never happens if the
    /// machine gave it.
    pub fn take(&mut self, work: Work) -> bool {
        let free = self.works.iter_mut().find(|w| w.is_none());
        free.map(|free| *free = Some(work)).is_some()
    }

    pub fn len(&self) -> usize {
        self.works.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// One try at one job.
    pub fn step(&mut self, ends: &mut impl Ends) -> Step {
        let Some((nth, work)) = self.next() else {
            self.refused = 0;
            return Step::Idle;
        };
        match ends.end(work) {
            Tried::Gone => {
                self.remove(nth);
                self.refused = 0;
                Step::Back(work)
            }
            Tried::Further => {
                self.refused = 0;
                Step::More
            }
            Tried::Refused => {
                // To the end of the row.
                self.remove(nth);
                self.take(work);
                self.refused += 1;
                if self.refused < self.len() {
                    return Step::More;
                }
                self.refused = 0;
                Step::Wait
            }
        }
    }

    /// The first that can be done: no login's job while a program's in it is there.
    fn next(&self) -> Option<(usize, Work)> {
        let all = || self.works.iter().flatten();
        let waits = |login: usize| {
            all().any(|w| matches!(w, Work::Program { login: its, .. } if *its == login))
        };
        let mut works = all().copied().enumerate();
        works.find(|(_, work)| !matches!(work, Work::Login(login) if waits(*login)))
    }

    /// The rest moves up, so there is never a gap.
    fn remove(&mut self, nth: usize) {
        if let Some(from) = self.works.get_mut(nth..) {
            from.rotate_left(1);
        }
        if let Some(last) = self.works.last_mut() {
            *last = None;
        }
    }
}
