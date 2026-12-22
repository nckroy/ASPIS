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
mod trust;
mod upkeep;

use alloc::{boxed::Box, vec::Vec};

use aspis_object_id::{ObjectId, Uuid};
use aspis_tree::{
    Link,
    root::{Date, RootBody, TreeKey},
};

use aspis_x509::EnterpriseNumber;

pub use read::{Answer, Info, Newest, Proved, TrustNow};

use crate::{
    disk::{Disk, Sizes, Trouble},
    error::{SetError, WaitsFor},
    limits::*,
    rates::Rates,
    scheme::{Composite, Scheme},
    state::State,
    trust::{Dates, Ends, Tried},
    world::{Note, SECOND, Time, World},
};
use start::Stage;
use upkeep::Upkeep;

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
    /// The root's certificate, the tree's or the CRL ends within 60 days.
    pub ends_soon: bool,
    /// One of them has ended. Nothing that runs stops for that.
    pub expired: bool,
    /// The node has no date, so nobody has compared them with one.
    pub undated: bool,
    /// The audit log comes near the end of its room ([`LOG_FILLING`]).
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
    /// After the next message, or at this time if none comes before.
    Idle(Option<Time>),
}

/// The newest root whose signature was found right.
struct Signed<V> {
    body: RootBody,
    /// The signed root's octets, as readers get them.
    octets: Vec<u8>,
    verified: V,
    top: Option<Link>,
    /// The number of the CRL that is stored with it.
    crl_number: u64,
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
    /// ASPIS's enterprise number, without which no certificate can be checked
    /// (ADR 0083, rule 9).
    number: Option<EnterpriseNumber>,
    /// The node's authority, once the key service said it.
    node: Option<Uuid>,
    /// The dates of the certificates and the CRL that were accepted.
    dates: Option<Dates>,
    /// What the date was when it was last asked for, in seconds since 1970.
    today: Option<i64>,
    /// A date, and when it was, from which on every later one has gone on
    /// evenly.
    even_from: Option<(i64, Time)>,
    /// When to ask for it again.
    look_at: Time,
    /// The last papers that somebody brought, and how far their check came.
    tried: Tried,
    rates: Rates,
    /// How far the service's own work has come.
    upkeep: Upkeep,
}

impl<W: World, S: Scheme> Authz<W, S> {
    /// A service that has just started. It has read nothing.
    ///
    /// Without an enterprise `number` it founds no realm and takes no new
    /// key and no CRL. ASPIS has none yet.
    pub fn new(w: W, number: Option<EnterpriseNumber>) -> Self {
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
            number,
            node: None,
            dates: None,
            today: None,
            even_from: None,
            look_at: Time(0),
            tried: Tried::default(),
            rates: Rates::default(),
            upkeep: Upkeep::default(),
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
        let Ends { soon, expired } = self.ends();
        Status {
            phase: self.phase,
            realm: realm.map(|r| r.id),
            epoch: realm.map_or(0, |r| r.body.epoch().get()),
            signed_epoch: self.signed().map_or(0, |s| s.body.epoch().get()),
            generation: realm.map_or(0, |r| r.body.generation().get()),
            crl_number: realm.map_or(0, |r| r.crl_number),
            ends_soon: soon,
            expired,
            undated: realm.is_some() && self.today.is_none(),
            log_filling: state.is_some_and(|s| {
                let links = realm.map_or(0, |r| r.newest.number - r.folded.number);
                s.contents() >= LOG_FILLING.contents || links >= LOG_FILLING.links
            }),
            tree_filling: state.is_some_and(|s| {
                most(s.nodes.used().into(), NODES.into())
                    || most(s.records.used().into(), UNITS.into())
            }),
        }
    }

    /// What the dates are, as far as the date is known.
    fn ends(&self) -> Ends {
        let dates = self.dates.as_ref().filter(|_| self.has_realm());
        let ends = dates.zip(self.today).map(|(dates, now)| dates.ends(now));
        ends.unwrap_or_default()
    }

    fn has_realm(&self) -> bool {
        self.state.as_ref().is_some_and(|s| s.realm.is_some())
    }

    /// The newest signed root, if one may be served.
    fn signed(&self) -> Option<&Signed<S::Verified>> {
        match self.phase {
            Phase::Serving | Phase::Unsigned | Phase::Starting => self.signed.as_ref(),
            _ => None,
        }
    }

    /// Does at most one piece of work of the service's own: a start's; else
    /// the signature that is missing; else a look at the date once a minute;
    /// else what a revocation cut off, what has expired, and the log's oldest
    /// part, in this order.
    pub fn background(&mut self) -> Next {
        let turn = self.turn();
        if self.phase == Phase::Damaged {
            return Next::Idle(None);
        }
        // A start begins with a revert of its own.
        if self.dirty && self.phase != Phase::Starting {
            return match self.revert(turn) {
                Ok(()) => Next::Now,
                Err(_) => self.in_a_while(),
            };
        }
        let now = self.w.now();
        let waits = self.retry.at > now;
        match self.phase {
            Phase::Starting if waits => Next::At(self.retry.at),
            Phase::Starting => self.start(turn),
            Phase::Unsigned if !waits => self.sign_again(turn),
            _ if !self.sizes.leaving.is_empty() => self.close_one(turn),
            // It tells the work after it what has expired.
            _ if self.has_realm() && self.look_at <= now => self.look_at_the_date(),
            Phase::Serving if self.sweeps(now) => self.sweep(turn),
            Phase::Serving if self.collects(now) => self.collect(turn),
            Phase::Serving if self.upkeep.erase_at <= now => self.erase(turn),
            Phase::Unsigned => Next::At(self.retry.at.min(self.look_at)),
            Phase::Serving => Next::Idle(Some(self.look_at.min(self.next_upkeep(now)))),
            _ => Next::Idle(self.has_realm().then_some(self.look_at)),
        }
    }

    /// Asks for the date, and says so if a certificate or the CRL ends soon
    /// or has ended.
    fn look_at_the_date(&mut self) -> Next {
        let was = self.status();
        let now = self.w.now();
        let date = self.w.date(now.after(SMALL_LIMIT));
        self.hear(date);
        self.look_at = self.w.now().after(LOOK_AGAIN);
        self.tell(&was);
        Next::Now
    }

    /// Takes this for the date, and compares it with those before.
    fn hear(&mut self, date: Option<Date>) {
        self.today = date.map(|d| d.seconds());
        let now = self.w.now();
        if let Some(date) = self.today {
            let even = self.even_from.is_some_and(|(from, at)| {
                // In seconds, a u64 of nanoseconds fits.
                let passed = (now.since(at) / SECOND) as i64;
                date.abs_diff(from.saturating_add(passed)) <= DATE_DRIFT as u64
            });
            if !even {
                self.even_from = Some((date, now));
            }
        }
    }

    /// The date, if it has gone on evenly for long enough to delete something
    /// by it.
    fn sure_of_today(&self, now: Time) -> Option<i64> {
        let even = self
            .even_from
            .is_some_and(|(_, at)| now.since(at) >= DATE_HOLDS);
        self.today.filter(|_| even)
    }

    /// Tells whoever waits that `status` would say something else now than
    /// it `was`.
    fn tell(&mut self, was: &Status) {
        let now = self.status();
        for (is, before, note) in [
            (now.ends_soon, was.ends_soon, Note::EndsSoon),
            (now.expired, was.expired, Note::Expired),
        ] {
            if is && !before {
                self.w.note(note);
            }
        }
        if now != *was {
            self.w.changed();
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
            return Next::Now;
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
