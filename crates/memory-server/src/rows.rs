// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The registered jobs, a row for each.
//!
//! **A row's states.** Its two sessions are made before a job needs them, so
//! that `register` never waits for another thread:
//!
//! | State | Means | Leaves when |
//! |---|---|---|
//! | stocked | C has issued the row's two sessions | [`Rows::register`] takes it |
//! | used | a job has it | [`Rows::end`]: its manager unregistered it, or S saw that it has ended |
//! | ending | C ends the sessions, and then W deletes the row's capabilities | both are done, and C has issued new sessions |
//! | worn | every generation was used | never |
//!
//! State and generation are one atomic word, the only thing that S and C
//! share of a row ([`Word`]). S alone takes a row and ends it. The last of
//! the two to finish with an ending row stocks it.
//!
//! **W comes after C.** C moves a pager's endpoint into its fixed slot after
//! S has registered it, and the job may end in between. If W went first, it
//! would find the slot empty, and the endpoint would wait there for the
//! row's next job. So W gets a row only once C is done with its sessions
//! ([`Rows::next_delete`]). From then on C puts nothing into the row's
//! slots: S answers each call of the old sessions with "not registered". C
//! wakes S when it is done.
//!
//! **A job's number** is its row and the row's generation, `row |
//! generation << 8`. It is also the payload of the badge that the kernel's
//! memory requests carry. No number is 0 and none comes twice, so one that
//! comes late finds nothing.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::settings::ROWS;

/// The most pagers of one job.
pub const PAGERS: usize = 2;

const STATE: u32 = 0b11;
const ENDING: u32 = 0;
const STOCKED: u32 = 1;
const USED: u32 = 2;
const WORN: u32 = 3;
const GENERATION_AT: u32 = 8;
const MAX_GENERATION: u32 = u32::MAX >> GENERATION_AT;

/// What must be done with an ending row before a job can have it again.
/// Each waits for the other thread's news: S tells C of rows that end
/// ([`crate::shared::News`]), and C wakes S.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Part {
    /// C ended the old sessions, handed their badges to E, and issued new
    /// ones. It has also moved every endpoint that S gave it a place for. E
    /// may still be at the old badges: their sessions are over, so nothing
    /// that comes on one reaches the row.
    /// C wakes S after this, since W's part waits for it.
    Sessions = 1 << 2,
    /// W deleted the job-memory capability and the pagers' endpoints.
    Capabilities = 1 << 3,
}

/// A row's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ending,
    Stocked,
    Used,
    Worn,
}

/// A row's shared word (module docs).
#[derive(Debug)]
pub struct Word(AtomicU32);

impl Default for Word {
    fn default() -> Word {
        Word::new()
    }
}

impl Word {
    /// A row that nothing was in: it ends once C has issued its sessions.
    pub const fn new() -> Word {
        Word(AtomicU32::new(ENDING | Part::Capabilities as u32))
    }

    /// One that has got as far as this generation, for tests.
    pub fn at_generation(generation: u32) -> Word {
        let g = generation.min(MAX_GENERATION);
        Word(AtomicU32::new(
            ENDING | Part::Capabilities as u32 | g << GENERATION_AT,
        ))
    }

    /// The state, and the generation it is of: an ending row's is the last
    /// job's.
    pub fn read(&self) -> (State, u32) {
        let w = self.0.load(Ordering::Acquire);
        let state = match w & STATE {
            ENDING => State::Ending,
            STOCKED => State::Stocked,
            USED => State::Used,
            _ => State::Worn,
        };
        (state, w >> GENERATION_AT)
    }

    /// Whether this part of an ending row is still to do.
    pub fn waits_for(&self, part: Part) -> bool {
        let w = self.0.load(Ordering::Acquire);
        w & STATE == ENDING && w & part as u32 == 0
    }

    /// S: moves the row on, and returns its generation. None when it isn't
    /// in the state `from`.
    fn go(&self, from: u32, to: u32) -> Option<u32> {
        let step = |w: u32| (w & STATE == from).then_some(w & !STATE | to);
        let done = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, step);
        done.ok().map(|w| w >> GENERATION_AT)
    }

    /// C for the sessions, S for what W did: this part is done. The last of
    /// the two stocks the row, under the next generation, or finds it worn.
    /// Says which generation is stocked, if one is now.
    ///
    /// It is one atomic step, so exactly one of two threads that finish at
    /// once is the last. A part that isn't to do changes nothing.
    pub fn finish(&self, part: Part) -> Option<u32> {
        let both = Part::Sessions as u32 | Part::Capabilities as u32;
        let next = |w: u32| {
            if w & STATE != ENDING || w & part as u32 != 0 {
                return None;
            }
            let (done, generation) = (w | part as u32, w >> GENERATION_AT);
            Some(match generation {
                _ if done & both != both => done,
                MAX_GENERATION => WORN | generation << GENERATION_AT,
                g => STOCKED | (g + 1) << GENERATION_AT,
            })
        };
        let old = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, next)
            .ok()?;
        let now = next(old)?;
        (now & STATE == STOCKED).then_some(now >> GENERATION_AT)
    }
}

/// The rows' shared words, by row.
#[derive(Debug, Default)]
pub struct Words([Word; ROWS]);

impl Words {
    /// Rows that nothing was in.
    pub const fn new() -> Words {
        Words([const { Word::new() }; ROWS])
    }

    /// Rows that have got as far as these generations, for tests.
    pub fn at_generations(of: impl FnMut(usize) -> u32) -> Words {
        let mut of = of;
        Words(core::array::from_fn(|row| Word::at_generation(of(row))))
    }

    pub fn get(&self, row: usize) -> Option<&Word> {
        self.0.get(row)
    }

    /// The number of a row's job, while it has one. For C, which knows a
    /// caller's row by its session: the job may end at any moment after, and
    /// then S doesn't find the number any more.
    pub fn number(&self, row: usize) -> Option<Number> {
        match self.get(row)?.read() {
            (State::Used, generation) => Some(Number::of(row, generation)),
            _ => None,
        }
    }

    /// The rows whose sessions C has to renew ([`Part::Sessions`]).
    pub fn to_renew(&self) -> impl Iterator<Item = usize> + '_ {
        let all = self.0.iter().enumerate();
        all.filter(|(_, w)| w.waits_for(Part::Sessions))
            .map(|(row, _)| row)
    }
}

/// A registered job's number (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Number(pub u32);

impl Number {
    fn of(row: usize, generation: u32) -> Number {
        Number(row as u32 | generation << GENERATION_AT)
    }

    /// Its row, whether or not that still has the job.
    pub fn row(self) -> usize {
        (self.0 & ((1 << GENERATION_AT) - 1)) as usize
    }
}

/// Why a job isn't registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRegistered {
    /// No row is stocked.
    Full,
    /// `within` names no registered job.
    NoSuchJob,
}

/// Why a job stays registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotEnded {
    NoSuchJob,
    JobRunning,
}

/// A place for a pager's endpoint, one of a row's two.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Pager {
    #[default]
    Free,
    Used,
    /// W is to delete the endpoint. The place isn't free before.
    Leaving,
}

/// Capabilities in fixed slots that W deletes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixed {
    /// A row's job-memory capability and its pagers' endpoints, those that
    /// are there.
    Row(usize),
    /// One pager's endpoint, the row's first or second.
    Pager(usize, usize),
}

/// What S alone knows of a row.
#[derive(Clone, Copy, Debug, Default)]
struct Own {
    /// The registered job that this one is inside.
    within: Option<Number>,
    pagers: [Pager; PAGERS],
    /// How many pagers the job has registered, so that no pager's number
    /// comes twice.
    registered: u32,
    /// The number of each pager.
    numbers: [u32; PAGERS],
    /// W is to delete the row's capabilities.
    leaving: bool,
    /// The kernel didn't delete one, which is a bug. No job gets the row
    /// again.
    stuck: bool,
}

/// All rows, as S has them.
#[derive(Debug)]
pub struct Rows<'w> {
    words: &'w Words,
    own: [Own; ROWS],
}

impl<'w> Rows<'w> {
    pub fn new(words: &'w Words) -> Rows<'w> {
        Rows {
            words,
            own: [Own::default(); ROWS],
        }
    }

    /// Takes a stocked row for a job, inside the job of number `within`
    /// unless that is 0. The caller copies the row's two sessions, and mints
    /// the kernel's badge from the number.
    pub fn register(&mut self, within: u32) -> Result<Number, NotRegistered> {
        let within = match within {
            0 => None,
            n => {
                let n = Number(n);
                self.find(n).ok_or(NotRegistered::NoSuchJob)?;
                Some(n)
            }
        };
        for (row, own) in self.own.iter_mut().enumerate() {
            let taken = self.words.get(row).and_then(|w| w.go(STOCKED, USED));
            if let Some(generation) = taken {
                *own = Own {
                    within,
                    ..Own::default()
                };
                return Ok(Number::of(row, generation));
            }
        }
        Err(NotRegistered::Full)
    }

    /// The row of a registered job.
    pub fn find(&self, n: Number) -> Option<usize> {
        let row = n.row();
        (self.number(row)? == n).then_some(row)
    }

    /// The number of a row's job, while it has one.
    pub fn number(&self, row: usize) -> Option<Number> {
        self.words.number(row)
    }

    /// The rows that have a job.
    pub fn used(&self) -> impl Iterator<Item = usize> + '_ {
        (0..ROWS).filter(|&r| self.number(r).is_some())
    }

    /// A manager unregisters a job. `ended` is what the kernel says of the
    /// job now. Returns the row, whose end has begun as with
    /// [`end`](Rows::end).
    pub fn unregister(&mut self, number: u32, ended: bool) -> Result<usize, NotEnded> {
        let row = self.find(Number(number)).ok_or(NotEnded::NoSuchJob)?;
        if !ended {
            return Err(NotEnded::JobRunning);
        }
        self.end(row);
        Ok(row)
    }

    /// The row's job has ended. C and W do the rest. The caller tells the
    /// allocator too ([`crate::pieces::Pieces::job_ended`]). Says whether the
    /// row had a job.
    pub fn end(&mut self, row: usize) -> bool {
        let ended = self.words.get(row).and_then(|w| w.go(USED, ENDING));
        if ended.is_none() {
            return false;
        }
        if let Some(own) = self.own.get_mut(row) {
            own.leaving = true;
        }
        true
    }

    /// The row of the nearest registered job that this row's job is inside.
    pub fn above(&self, row: usize) -> Option<usize> {
        self.number(row)?;
        self.find(self.own.get(row)?.within?)
    }

    /// The registered jobs of `row`'s subtree, its own row first: those that
    /// name it, or one inside it, as the job they are inside.
    pub fn subtree(&self, row: usize) -> impl Iterator<Item = usize> + '_ {
        let top = self.number(row);
        let below = move |r: usize| {
            let mut at = r;
            // A job only ever names one that was registered before it, so
            // the way up has no more steps than there are rows.
            for _ in 0..ROWS {
                match self.own.get(at).and_then(|o| o.within) {
                    Some(n) if Some(n) == top => return true,
                    Some(n) => match self.find(n) {
                        Some(up) => at = up,
                        None => return false,
                    },
                    None => return false,
                }
            }
            false
        };
        let itself = top.map(|_| row);
        itself
            .into_iter()
            .chain(self.used().filter(move |&r| below(r)))
    }

    /// Registers a pager of the row's job. Returns which of the row's two
    /// places its endpoint goes into, and the pager's number. None when both
    /// are taken, or have an endpoint still that W is to delete.
    pub fn add_pager(&mut self, row: usize) -> Option<(usize, u32)> {
        self.number(row)?;
        let own = self.own.get_mut(row)?;
        let place = own.pagers.iter().position(|&p| p == Pager::Free)?;
        // A job that registers a pager four billion times gets no more.
        own.registered = own.registered.checked_add(1)?;
        *own.pagers.get_mut(place)? = Pager::Used;
        *own.numbers.get_mut(place)? = own.registered;
        Some((place, own.registered))
    }

    /// Ends the registration of the pager of this number. Says whether the
    /// job has it.
    pub fn remove_pager(&mut self, row: usize, number: u32) -> bool {
        let Some(place) = self.pager(row, number) else {
            return false;
        };
        let own = self.own.get_mut(row);
        if let Some(p) = own.and_then(|o| o.pagers.get_mut(place)) {
            *p = Pager::Leaving;
        }
        true
    }

    /// The place of the pager of this number.
    pub fn pager(&self, row: usize, number: u32) -> Option<usize> {
        self.pagers(row).find(|&(_, n)| n == number).map(|(p, _)| p)
    }

    /// The registered pagers of a row's job: each one's place and number.
    pub fn pagers(&self, row: usize) -> impl Iterator<Item = (usize, u32)> + '_ {
        let own = self.own.get(row).filter(|_| self.number(row).is_some());
        own.into_iter().flat_map(|o| {
            let all = o.pagers.iter().zip(o.numbers).enumerate();
            all.filter(|(_, (p, _))| **p == Pager::Used)
                .map(|(place, (_, n))| (place, n))
        })
    }

    /// What W is to delete next. A row waits until C is done with its
    /// sessions (module docs).
    pub fn next_delete(&self) -> Option<Fixed> {
        self.own.iter().enumerate().find_map(|(row, own)| {
            if own.stuck {
                return None;
            }
            if own.leaving {
                let word = self.words.get(row)?;
                return (!word.waits_for(Part::Sessions)).then_some(Fixed::Row(row));
            }
            let leaving = own.pagers.iter().position(|&p| p == Pager::Leaving);
            leaving.map(|place| Fixed::Pager(row, place))
        })
    }

    /// W has deleted it, or the kernel refused, which only a bug can cause:
    /// then the place, or the row, stays as it is for good.
    pub fn deleted(&mut self, what: Fixed, ok: bool) {
        let (Fixed::Row(row) | Fixed::Pager(row, _)) = what;
        let Some(own) = self.own.get_mut(row) else {
            return;
        };
        if !ok {
            own.stuck = true;
            return;
        }
        match what {
            Fixed::Row(_) if own.leaving => {
                *own = Own::default();
                if let Some(w) = self.words.get(row) {
                    w.finish(Part::Capabilities);
                }
            }
            Fixed::Row(_) => {}
            Fixed::Pager(_, place) => {
                if let Some(p) = own.pagers.get_mut(place)
                    && *p == Pager::Leaving
                {
                    *p = Pager::Free;
                }
            }
        }
    }
}
