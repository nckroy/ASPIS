// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service: its phases, and its turns.
//!
//! **Each public method is one turn.** The program calls one for a message,
//! and [`Authz::background`] when no message waits: at once after every
//! message, and then at the time that it names.

mod read;
mod set;
mod start;

use alloc::{boxed::Box, vec::Vec};

use aspis_object_id::ObjectId;
use aspis_tree::{Link, root::RootBody, root::TreeKey};

pub use read::{Answer, Info, Newest, Proved};
pub use set::Trust;

use crate::{
    disk::{Disk, Sizes, Trouble},
    error::{SetError, WaitsFor},
    limits::*,
    rates::Rates,
    scheme::{Composite, Scheme},
    state::State,
    world::{Note, Time, World},
};
use start::Stage;

/// What the service is doing (`aspis.authz`'s `phase`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// It hasn't read its state yet, or reads back what its last commit did.
    Starting,
    /// There is no realm.
    NoRealm,
    /// It takes sets.
    Serving,
    /// The newest epoch waits for its signature.
    Unsigned,
    /// The disk was restored, and a new key must come first.
    Restored,
    /// There is no state, and there may have been a realm.
    Unknown,
    /// The state or the tree is damaged. Nothing is written any more.
    Damaged,
}

/// `status`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    /// The phase.
    pub phase: Phase,
    /// The realm, if there is one and it is known.
    pub realm: Option<ObjectId>,
    /// The newest epoch that is stored, or 0.
    pub epoch: u64,
    /// The newest that is signed, or 0.
    pub signed_epoch: u64,
    /// The generation of the key, or 0.
    pub generation: u32,
    /// The number of the newest CRL, or 0.
    pub crl_number: u64,
    /// Three quarters of the audit log are used.
    pub log_filling: bool,
    /// Three quarters of the room for the tree are used.
    pub tree_filling: bool,
}

/// When the program should call [`Authz::background`] again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    /// As soon as no message waits.
    Now,
    /// At this time, or after the next message.
    At(Time),
    /// After the next message.
    Idle,
}

/// The newest root whose signature was found right.
struct Signed<V> {
    body: RootBody,
    /// The signed root's octets, as readers get them.
    octets: Vec<u8>,
    verified: V,
    top: Option<Link>,
    /// Whether the tree under it can still be read. A set that is made on an
    /// epoch which was never signed may use this tree's slots again.
    whole: bool,
}

/// A wait between tries, which doubles.
#[derive(Clone, Copy)]
struct Retry {
    at: Time,
    wait: u64,
}

impl Retry {
    const NONE: Self = Self {
        at: Time(0),
        wait: 0,
    };

    fn failed(&mut self, now: Time) {
        let (first, longest) = SIGN_AGAIN;
        self.wait = self.wait.saturating_mul(2).clamp(first, longest);
        self.at = now.after(self.wait);
    }
}

/// The authorization service.
pub struct Authz<W: World, S: Scheme = Composite> {
    w: W,
    phase: Phase,
    /// How far a start has come, in [`Phase::Starting`].
    stage: Stage,
    /// The state that a start has read and not yet compared with the files.
    loading: Option<Box<State>>,
    /// The state as it was last committed, once it was read.
    state: Option<Box<State>>,
    sizes: Sizes,
    /// Whether a file has something in it that wasn't committed. The next turn
    /// puts the files back before anything else.
    dirty: bool,
    /// The key that signed the newest root, or that the key service was last
    /// seen to hold.
    key: Option<TreeKey>,
    signed: Option<Signed<S::Verified>>,
    /// The next try of a start or of a signature.
    retry: Retry,
    rates: Rates,
}

impl<W: World, S: Scheme> Authz<W, S> {
    /// A service that has just started. It has read nothing.
    pub fn new(w: W) -> Self {
        Self {
            w,
            phase: Phase::Starting,
            stage: Stage::Revert,
            loading: None,
            state: None,
            sizes: Sizes::default(),
            dirty: false,
            key: None,
            signed: None,
            retry: Retry::NONE,
            rates: Rates::default(),
        }
    }

    /// What is outside.
    pub const fn world(&mut self) -> &mut W {
        &mut self.w
    }

    /// The phase.
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// The state as it was last committed, if it is known. Tests compare it
    /// with the disk.
    pub fn state(&self) -> Option<&State> {
        self.state.as_deref()
    }

    /// `status`.
    pub fn status(&self) -> Status {
        let state = self.state.as_deref();
        let realm = state.and_then(|s| s.realm);
        // Three quarters.
        let most = |used: u64, all: u64| used >= all / 4 * 3;
        Status {
            phase: self.phase,
            realm: realm.map(|r| r.id),
            epoch: realm.map_or(0, |r| r.body.epoch().get()),
            signed_epoch: self.signed().map_or(0, |s| s.body.epoch().get()),
            generation: realm.map_or(0, |r| r.body.generation().get()),
            crl_number: realm.map_or(0, |r| r.crl_number),
            log_filling: state.is_some_and(|s| {
                let links = realm.map_or(0, |r| r.newest.number - r.folded.number);
                most(s.contents(), CONTENTS) || most(links, LINKS)
            }),
            tree_filling: state.is_some_and(|s| {
                most(s.nodes.used().into(), NODES.into())
                    || most(s.records.used().into(), UNITS.into())
            }),
        }
    }

    /// The newest signed root, if one may be served.
    fn signed(&self) -> Option<&Signed<S::Verified>> {
        match self.phase {
            Phase::Serving | Phase::Unsigned | Phase::Starting => self.signed.as_ref(),
            _ => None,
        }
    }

    /// Does at most one piece of work of the service's own.
    pub fn background(&mut self) -> Next {
        let turn = self.turn();
        if self.phase == Phase::Damaged {
            return Next::Idle;
        }
        // A start begins with a revert of its own.
        if self.dirty && self.phase != Phase::Starting {
            return match self.revert(turn) {
                Ok(()) => Next::Now,
                Err(_) => self.in_a_while(),
            };
        }
        let now = self.w.now();
        match self.phase {
            Phase::Starting | Phase::Unsigned if self.retry.at > now => Next::At(self.retry.at),
            Phase::Starting => self.start(turn),
            Phase::Unsigned => self.sign_again(turn),
            _ => self.close_one(turn),
        }
    }

    fn turn(&mut self) -> Turn {
        Turn::new(self.w.now())
    }

    fn in_a_while(&mut self) -> Next {
        Next::At(self.w.now().after(START_AGAIN))
    }

    const fn disk(&mut self, turn: Turn) -> Disk<'_, W> {
        Disk {
            w: &mut self.w,
            turn,
            sizes: &mut self.sizes,
            dirty: &mut self.dirty,
            reads: 0,
        }
    }

    fn enter(&mut self, phase: Phase) {
        if self.phase != phase {
            self.phase = phase;
            self.w.changed();
        }
    }

    /// Something on the disk isn't what it must be. Nothing is written any
    /// more, and no root is served.
    fn damaged(&mut self, what: &'static str) {
        self.w.note(Note::Damaged(what));
        self.enter(Phase::Damaged);
    }

    /// Puts the files back to what was last committed, if anything was
    /// written since. It is the first work of the turn after a set that was
    /// refused.
    fn revert(&mut self, turn: Turn) -> Result<(), Trouble> {
        if !self.dirty {
            return Ok(());
        }
        let until = self.disk(turn).until()?;
        self.w.revert(until)?;
        self.dirty = false;
        Ok(())
    }

    /// Closes a segment that nobody needs, if there is one.
    fn close_one(&mut self, turn: Turn) -> Next {
        let Some(row) = self.sizes.leaving.last().copied() else {
            return Next::Idle;
        };
        let file = crate::world::File::Segment(row);
        let until = turn.call(self.w.now(), STORAGE_LIMIT);
        match self.w.close(file, until) {
            Ok(()) => {
                self.sizes.leaving.pop();
                Next::Now
            }
            Err(_) => self.in_a_while(),
        }
    }

    /// What a set is told about trouble with the files.
    fn refused(&mut self, trouble: Trouble) -> SetError {
        match trouble {
            Trouble::Late => SetError::NotNow(WaitsFor::TIME),
            Trouble::Storage => SetError::NotNow(WaitsFor::STORAGE),
            Trouble::Full => SetError::NoSpace,
            Trouble::Spread => SetError::Spread,
            Trouble::LogFull => SetError::LogFull,
            Trouble::Damaged(what) => {
                self.damaged(what);
                SetError::NotNow(WaitsFor::PERSON)
            }
        }
    }
}
