// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service itself, as one thread runs it (ADR 0086, rules 8 to 14;
//! ADR 0087, rules 3 to 7).
//!
//! The program calls [`Keys::work`] at its start, after each message, and
//! whenever the time that it gave has come or the searching thread is done.
//! Each call does one thing, so messages are answered in between. The other
//! methods are the interfaces' own, `aspis.keys`'s, `aspis.keys.manage`'s and
//! `aspis.keys.root`'s.
//!
//! **Nothing signs but in [`Phase::Serving`]:** not before it is known that
//! the disk is this machine's, not while a new identity is being made,
//! however long that takes, and not after a new machine was noticed. So a
//! copy of the disk never signs with a key that the original has.
//!
//! **A change that nobody answered for is read back** before another is
//! made. Until then the key it is about doesn't sign.
//!
//! **A key signs until its end is certain to have begun.** `destroy` closes
//! the key, takes its wrapping key out of the slot, and only then clears its
//! row. `create` puts a new wrapping key into the slot first, and then writes
//! the row.
//!
//! **There is one operational key that signs.** The slot says which row holds
//! the one that is to take its place, and `switch_key` is one write of the
//! slot: it takes the old key's wrapping key out, and the name of the row.
//!
//! **At most seven keys are ever open:** those of the six purposes, and one
//! more, which is the genesis key, the realm's root key, the next operational
//! key or a former one. Each call opens such a key for itself and closes it
//! before it returns, but for the root key. While that is there, the calls that
//! would open another wait.

mod calls;
mod root;
mod rotate;
mod start;
mod store;

use alloc::{boxed::Box, vec::Vec};

use aspis_interfaces::aspis::keys::{manage::v1::types as manage, v1::types as keys};
use aspis_object_id::{Block, ObjectId, Uuid};
use aspis_x509::RealmDomain;

pub use calls::{ManageError, SignError, Which};
pub use root::{Client, ROOT_LIFE, ROOT_PIECE, ROOT_SIGNATURES, RootError, RootPublic, STAGED};
use store::Unsettled;

use crate::{
    Composite, Purpose, ROWS, Row, Scheme, Slot,
    decide::Seen,
    emergency::{EmergencyDigest, EmergencyKey},
    job::Found,
    row::{About, Date},
    world::{
        ENTROPY_LIMIT, EntropyError, Machine, Note, SECOND, STORAGE_LIMIT, Shortage, StoreError,
        TURN_LIMIT, Time, World,
    },
};

/// The longest that the thread sleeps: how often it looks for a new machine
/// when nobody asks for anything.
pub const WAKE: u64 = 5 * SECOND;
/// Searches in a row that may find nothing.
pub const SEARCHES: u32 = 8;
/// Sequence numbers taken at a time.
pub const NUMBERS: u32 = 64;
/// After this long, a search is slower than any that was seen.
pub const SLOW_SEARCH: u64 = 20 * 60 * SECOND;
/// Tries to mark the slot of a machine that turned out to be a copy.
pub const MARKS: u32 = 3;
/// While keys sign, a storage server that didn't answer is left alone for
/// this many times as long as it was waited for. So waiting for it takes
/// less than a tenth of the time.
pub const REST: u64 = 10;

/// What the service is doing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// It finds out whether the disk is this machine's.
    Deciding,
    /// It makes a new identity, or reads the keys that the last one left.
    Renewing,
    /// It signs, and makes and changes keys.
    Serving,
    /// This machine is a copy, or its identity was given up. The next start
    /// makes a new identity.
    Stopping,
    /// It can't go on in this boot.
    Failed,
}

impl Phase {
    /// Its number on the wire.
    pub const fn number(self) -> manage::Phase {
        match self {
            Phase::Deciding => manage::Phase::DECIDING,
            Phase::Renewing => manage::Phase::RENEWING,
            Phase::Serving => manage::Phase::SERVING,
            Phase::Stopping => manage::Phase::STOPPING,
            Phase::Failed => manage::Phase::FAILED,
        }
    }
}

/// Why the service doesn't go on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    /// The machine was restored or copied while it ran.
    NewMachine,
    /// The slot is damaged.
    Damaged,
    /// The slot is of a format that this version doesn't know.
    UnknownFormat,
    /// [`SEARCHES`] in a row found nothing. In [`Phase::Serving`] the keys
    /// that are there go on signing.
    NoKeyFound,
    /// The volume has no room for another authority.
    AuthoritiesFull,
    /// Somebody gave the node's identity up.
    Renounced,
}

impl Problem {
    /// Its number on the wire.
    pub const fn number(self) -> manage::Problem {
        match self {
            Problem::NewMachine => manage::Problem::NEW_MACHINE,
            Problem::Damaged => manage::Problem::DAMAGED,
            Problem::UnknownFormat => manage::Problem::UNKNOWN_FORMAT,
            Problem::NoKeyFound => manage::Problem::NO_KEY_FOUND,
            Problem::AuthoritiesFull => manage::Problem::AUTHORITIES_FULL,
            Problem::Renounced => manage::Problem::RENOUNCED,
        }
    }
}

/// What something waits for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitsFor {
    /// Whether the disk is this machine's.
    Deciding,
    /// A new identity.
    Renewing,
    /// A new seed of the entropy service, after a restore or a resume.
    Reseed,
    /// Physical entropy, or an answer of the entropy service.
    Entropy,
    /// An answer of the storage server.
    Storage,
    /// The end of the root key's session.
    RootKey,
}

impl WaitsFor {
    /// Its number on the wire.
    pub const fn number(self) -> keys::WaitsFor {
        match self {
            WaitsFor::Deciding => keys::WaitsFor::DECIDING,
            WaitsFor::Renewing => keys::WaitsFor::RENEWING,
            WaitsFor::Reseed => keys::WaitsFor::RESEED,
            WaitsFor::Entropy => keys::WaitsFor::ENTROPY,
            WaitsFor::Storage => keys::WaitsFor::STORAGE,
            WaitsFor::RootKey => keys::WaitsFor::ROOT_KEY,
        }
    }
}

/// Whether a key can be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyState {
    /// It signs.
    Live,
    /// It belongs to an identity that the node no longer has. A person may
    /// confirm it.
    Locked,
    /// An operational key of a former identity.
    Former,
    /// It can't be read or opened. Nothing writes over it, but whoever
    /// destroys it.
    Damaged,
    /// It was destroyed, and its row isn't cleared yet.
    Destroyed,
    /// A later version may have written it. Nothing writes over it.
    Unknown,
    /// The operational key that is to take the present one's place.
    Next,
}

impl KeyState {
    /// Its number on the wire.
    pub const fn number(self) -> keys::KeyState {
        match self {
            KeyState::Live => keys::KeyState::LIVE,
            KeyState::Locked => keys::KeyState::LOCKED,
            KeyState::Former => keys::KeyState::FORMER,
            KeyState::Damaged => keys::KeyState::DAMAGED,
            KeyState::Destroyed => keys::KeyState::DESTROYED,
            KeyState::Unknown => keys::KeyState::UNKNOWN,
            KeyState::Next => keys::KeyState::NEXT,
        }
    }
}

/// `status`'s answer. The slot is never sealed yet.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Status {
    /// What it is doing.
    pub phase: Phase,
    /// Whether the disk has a serial number.
    pub disk_serial: bool,
    /// Whether the hypervisor numbers the machine's generations.
    pub vm_generation: bool,
    /// Whether a key is ready for the next `create`.
    pub spare: bool,
    /// How many keys are locked.
    pub locked: u8,
    /// How many authorities the volume has had, or 0 if `node` is absent.
    pub incarnation: u32,
    /// How often this machine has started with this identity, as the slot has
    /// it, or 0 if `node` is absent.
    pub boots: u64,
    /// Whether `boots` is known to include this start. It isn't if the count
    /// couldn't be stored, nor in a later run in the same boot, which can't
    /// know what the first one did.
    pub counted: bool,
    /// What it can't go on without.
    pub waits_for: Option<WaitsFor>,
    /// Why it doesn't go on.
    pub problem: Option<Problem>,
    /// The node's authority. It is stored, with its counter, before it is
    /// here.
    pub node: Option<Uuid>,
    /// The authority that the node had before, if it had one and `node` is
    /// there.
    pub former: Option<Uuid>,
    /// The realm that this identity is certified for, once that is stored.
    pub realm: Option<RealmDomain>,
    /// Whether a realm's root key is there.
    pub root_key: bool,
    /// The digest of the emergency public key that is stored, if there is one.
    pub emergency: Option<EmergencyDigest>,
}

/// A row of `list`'s answer.
#[derive(Clone, PartialEq, Debug)]
pub struct Listed {
    /// The row's number.
    pub row: usize,
    /// Whether its key can be used.
    pub state: KeyState,
    /// What it says of the key, if it can be read. A damaged row's may be
    /// wrong.
    pub about: Option<About>,
}

/// Why something can't be done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Trouble {
    /// Not yet.
    NotNow(WaitsFor),
    /// Not in this boot.
    Stopped,
    /// The storage server didn't make the change.
    Offline,
    /// Whether it did isn't known.
    Unfinished,
}

/// What the thread is at. It gives the [`Phase`].
enum Stage {
    /// Asks the entropy service whether the machine is new.
    Ask,
    /// Asks the storage server for what it knows.
    Facts,
    /// Reads the slot, and decides.
    Read,
    /// Counts the start, and takes in signs that are new.
    Count { adopt: bool },
    /// Makes a new identity: the slot that will hold it, once there is a
    /// key.
    Renew { next: Option<Box<Slot>> },
    /// Reads this row of the key table.
    Load { row: usize, renewed: bool },
    /// Serves.
    Serve,
    /// Marks the slot, so that the next start makes a new identity.
    Mark { tries: u32 },
    /// Has done what there was to do before a reboot.
    Over,
    /// Has failed.
    Failed,
}

/// A key as a row holds it.
struct Entry<K> {
    row: Row,
    /// Open, if it is live. A live key that isn't open is being destroyed or
    /// replaced, and nobody knows yet whether that was stored.
    key: Option<Box<K>>,
}

/// What is known of a row of the key table.
enum Place<K> {
    Empty,
    Destroyed,
    Unknown,
    Damaged(Option<Box<Row>>),
    Key(Box<Entry<K>>),
}

impl<K> Place<K> {
    fn about(&self) -> Option<&About> {
        match self {
            Place::Damaged(Some(row)) => Some(row.about()),
            Place::Key(entry) => Some(entry.row.about()),
            _ => None,
        }
    }
}

/// The key service.
///
/// `W` is what is outside, and `S` the kind of keys, which a program leaves
/// as it is.
pub struct Keys<W, S: Scheme = Composite> {
    world: W,
    /// Whether this is the service's first run in this boot.
    first_run: bool,
    stage: Stage,
    problem: Option<Problem>,
    waits_for: Option<WaitsFor>,
    /// The restore eventcount, up to which everything was looked at. Without
    /// it the next look asks the entropy service, whatever the eventcount is.
    restores: Option<u64>,
    seen: Seen,
    /// The slot as the disk has it, but for a change in `unsettled`.
    slot: Option<Slot>,
    /// Whether this run has written the slot. Until then one of the disk's
    /// copies may be older than the other, and so again after a write that
    /// nobody answered for.
    slot_written: bool,
    /// The slot's count of starts once it includes this one, if this run is
    /// to count it.
    counted_as: Option<u64>,
    unsettled: Option<Unsettled>,
    /// The key table, once it is there and the slot names it.
    table: Option<ObjectId>,
    /// The key table that is being made.
    making: Option<ObjectId>,
    places: [Place<S::Key>; ROWS],
    block: Option<Block>,
    spare: Option<Found>,
    /// The realm's root key, while a client has a session with it.
    root: Option<root::Session<S::Key>>,
    /// The emergency public key of the last root key that `end` erased. A
    /// `certify_node` that names it stores it. It is no secret.
    emergency: Option<EmergencyKey>,
    /// Whether a search is under way whose key is wanted.
    asked: bool,
    /// When the last search began.
    began: Time,
    /// Searches in a row that found nothing.
    nothing: u32,
    /// Work of its own waits until then.
    due: Time,
    /// The storage server is left alone until then.
    rest: Time,
    /// When the calls of the turn under way must have ended, if the program
    /// says when turns begin.
    turn_ends: Option<Time>,
    /// What the watchers know.
    told: (Status, [Option<Told>; ROWS]),
}

/// What `list` said last of a row.
type Told = (KeyState, Option<ObjectId>);

const NOBODY: Status = Status {
    phase: Phase::Deciding,
    disk_serial: false,
    vm_generation: false,
    spare: false,
    locked: 0,
    incarnation: 0,
    boots: 0,
    counted: false,
    waits_for: None,
    problem: None,
    node: None,
    former: None,
    realm: None,
    root_key: false,
    emergency: None,
};

impl<W: World, S: Scheme> Keys<W, S> {
    /// A service that has done nothing yet. `first_run` is whether it is the
    /// first in this boot: a start counts once in a boot.
    pub fn new(world: W, first_run: bool) -> Self {
        Self {
            world,
            first_run,
            stage: Stage::Ask,
            problem: None,
            waits_for: None,
            restores: None,
            seen: Seen::default(),
            slot: None,
            slot_written: false,
            counted_as: None,
            unsettled: None,
            table: None,
            making: None,
            places: [const { Place::Empty }; ROWS],
            block: None,
            spare: None,
            root: None,
            emergency: None,
            asked: false,
            began: Time(0),
            nothing: 0,
            due: Time(0),
            rest: Time(0),
            turn_ends: None,
            told: (NOBODY, [const { None }; ROWS]),
        }
    }

    /// What is outside.
    pub fn world(&mut self) -> &mut W {
        &mut self.world
    }

    /// A turn of the program's thread begins: a message, or the service's own
    /// work, or both, one after the other. All calls to others from here to
    /// the next turn end within [`TURN_LIMIT`] together. One that would begin
    /// later fails at once, and what it was for is tried again in a later
    /// turn. A program that never says it has no such limit.
    pub fn begin_turn(&mut self) {
        self.turn_ends = Some(self.world.now().after(TURN_LIMIT));
    }

    /// When a call that begins now must have ended, if it may take `most` by
    /// itself.
    fn limit(&mut self, most: u64) -> Time {
        let alone = self.world.now().after(most);
        self.turn_ends.map_or(alone, |turn| alone.min(turn))
    }

    /// What it is doing.
    pub fn phase(&self) -> Phase {
        match self.stage {
            Stage::Ask | Stage::Facts | Stage::Read | Stage::Count { .. } => Phase::Deciding,
            Stage::Load { renewed: false, .. } => Phase::Deciding,
            Stage::Renew { .. } | Stage::Load { renewed: true, .. } => Phase::Renewing,
            Stage::Serve => Phase::Serving,
            Stage::Mark { .. } | Stage::Over => Phase::Stopping,
            Stage::Failed => Phase::Failed,
        }
    }

    /// Whether this machine is a copy, or its identity was given up, and all
    /// that could be done about it is done. The program then asks for a
    /// reboot, and ends.
    pub fn wants_reboot(&self) -> bool {
        let new_identity = matches!(self.problem, Some(Problem::NewMachine | Problem::Renounced));
        matches!(self.stage, Stage::Over) && new_identity
    }

    /// Whether a search takes so long that something must be wrong with it. One
    /// that was given up counts too, since no other can begin before it ends.
    pub fn is_degraded(&mut self) -> bool {
        let now = self.world.now();
        !self.world.job().is_idle() && now.since(self.began) > SLOW_SEARCH
    }

    /// `aspis.keys.manage`'s `status`.
    pub fn status(&self) -> Status {
        let slot = self.identity();
        let locked = (0..ROWS).filter(|n| self.state(*n) == Some(KeyState::Locked));
        Status {
            phase: self.phase(),
            disk_serial: self.seen.signs.disk_serial.is_some(),
            vm_generation: self.seen.signs.vm_generation.is_some(),
            spare: self.spare.is_some(),
            locked: u8::try_from(locked.count()).unwrap_or(u8::MAX),
            incarnation: slot.map_or(0, |s| s.incarnation.get()),
            boots: slot.map_or(0, |s| s.boots),
            counted: slot.is_some_and(|s| self.counted_as == Some(s.boots)),
            waits_for: self.waits_for,
            problem: self.problem,
            node: slot.map(Slot::authority),
            former: slot.and_then(|s| s.former.first().copied()),
            realm: slot.and_then(|s| s.realm.clone()),
            root_key: self.has_root_key(),
            emergency: slot
                .and_then(|s| s.emergency.as_ref())
                .map(|e| *e.key.digest()),
        }
    }

    /// `aspis.keys.manage`'s `list`: the rows that aren't empty.
    pub fn list(&self) -> Vec<Listed> {
        (0..)
            .zip(&self.places)
            .filter_map(|(row, place)| {
                Some(Listed {
                    row,
                    state: self.state(row)?,
                    about: place.about().cloned(),
                })
            })
            .collect()
    }

    /// Forgets every key at once, for an orderly shutdown (C72). Nothing
    /// signs after it.
    ///
    /// Nothing more is stored, but for one thing: if this machine was just
    /// noticed to be a copy, and the slot isn't marked yet, that is tried
    /// once more. The next start might not notice it.
    pub fn clear(&mut self) {
        self.forget();
        if self.seen.new_machine && matches!(self.stage, Stage::Read) && self.decide().is_err() {
            // The slot can't even be read.
            self.stop();
            self.world.note(Note::MarkNotStored);
        }
        // A slot that turns out to be damaged is noted, and dropped, by
        // `settle`.
        if matches!(self.stage, Stage::Mark { .. })
            && self.try_mark().is_err()
            && self.slot.is_some()
        {
            self.world.note(Note::MarkNotStored);
        }
        self.slot = None;
        self.unsettled = None;
        self.stage = Stage::Over;
        self.tell();
    }

    /// The slot, if it is this node's own identity, and stored.
    fn identity(&self) -> Option<&Slot> {
        match self.stage {
            Stage::Serve | Stage::Load { renewed: true, .. } => self.slot.as_ref(),
            _ => None,
        }
    }

    /// Whether a key can be used, or None for an empty row.
    fn state(&self, row: usize) -> Option<KeyState> {
        match self.places.get(row)? {
            Place::Empty => None,
            Place::Destroyed => Some(KeyState::Destroyed),
            Place::Unknown => Some(KeyState::Unknown),
            Place::Damaged(_) => Some(KeyState::Damaged),
            Place::Key(entry) => {
                let about = entry.row.about();
                let now = self.slot.as_ref().map(|s| s.incarnation);
                Some(if Some(about.incarnation) == now {
                    if self.slot.as_ref().is_some_and(|s| is_next(s, row, about)) {
                        KeyState::Next
                    } else {
                        KeyState::Live
                    }
                } else if about.purpose == Purpose::Operational {
                    KeyState::Former
                } else {
                    KeyState::Locked
                })
            }
        }
    }

    /// The row of the live key for a purpose.
    fn live(&self, purpose: Purpose) -> Option<usize> {
        self.row_of(purpose, KeyState::Live)
    }

    fn row_of(&self, purpose: Purpose, state: KeyState) -> Option<usize> {
        (0..ROWS).find(|n| {
            self.state(*n) == Some(state)
                && self
                    .places
                    .get(*n)
                    .and_then(Place::about)
                    .is_some_and(|a| a.purpose == purpose)
        })
    }

    /// The row of a key. A row that is sound comes before a damaged one,
    /// which may only say that it has this key.
    fn find(&self, key: &ObjectId) -> Option<usize> {
        let find = |sound: bool| {
            self.places.iter().position(|p| {
                matches!(p, Place::Key(_)) == sound && p.about().is_some_and(|a| a.key == *key)
            })
        };
        find(true).or_else(|| find(false))
    }

    /// The slot again, to be changed. A next key that isn't one, since its row
    /// was never written or is cleared, isn't named any more. A row that can't
    /// be read may hold one.
    fn edited(&self) -> Result<Box<Slot>, Trouble> {
        let mut slot = Box::new(self.slot.as_ref().ok_or(Trouble::Stopped)?.again());
        if matches!(self.stage, Stage::Serve)
            && let Some(row) = slot.next
        {
            let state = self.state(row.into());
            if !matches!(
                state,
                Some(KeyState::Next | KeyState::Damaged | KeyState::Unknown)
            ) {
                slot.next = None;
            }
        }
        Ok(slot)
    }

    /// Clears everything that is secret but the slot, with what a root key's
    /// session left, and gives a search up.
    fn forget(&mut self) {
        self.places = [const { Place::Empty }; ROWS];
        self.spare = None;
        self.root = None;
        self.emergency = None;
        self.world.job().cancel();
        self.asked = false;
        self.table = None;
        self.making = None;
        self.block = None;
        self.waits_for = None;
    }

    /// This machine is a copy.
    fn stop(&mut self) {
        self.forget();
        // No row matters any more, and what the slot holds still does.
        if matches!(self.unsettled, Some(Unsettled::Row(_))) {
            self.unsettled = None;
        }
        self.problem = Some(Problem::NewMachine);
        self.stage = Stage::Mark { tries: 0 };
        self.due = Time(0);
        self.world.note(Note::Stopped(Problem::NewMachine));
    }

    /// The service can't go on in this boot.
    fn fail(&mut self, problem: Problem) {
        self.forget();
        self.slot = None;
        self.unsettled = None;
        self.problem = Some(problem);
        self.stage = Stage::Failed;
        self.world.note(Note::Stopped(problem));
    }

    /// Tells the watchers, if there is something new.
    fn tell(&mut self) {
        let rows = core::array::from_fn(|n| {
            let key = self.places.get(n).and_then(Place::about).map(|a| a.key);
            self.state(n).map(|state| (state, key))
        });
        let now = (self.status(), rows);
        if now != self.told {
            self.told = now;
            self.world.changed();
        }
    }

    /// Asks the entropy service for the machine. **The eventcount is read
    /// before that,** so that an advance after it is seen at the next look.
    ///
    /// Without the eventcount no answer is good enough, since nothing would
    /// say how long it holds. A request is what brings it, so the entropy
    /// service is asked twice then.
    fn machine(&mut self) -> Result<Machine, Trouble> {
        self.restores = None;
        for _ in 0..2 {
            let count = self.world.restores();
            let until = self.limit(ENTROPY_LIMIT);
            let machine = self
                .world
                .machine(until)
                .map_err(|_| Trouble::NotNow(WaitsFor::Entropy))?;
            if count.is_some() || machine.new_machines > 0 {
                self.restores = count;
                return Ok(machine);
            }
        }
        Err(Trouble::NotNow(WaitsFor::Entropy))
    }

    /// Looks whether the restore eventcount moved, and handles that. True if
    /// the machine was resumed since the last look, so that octets drawn
    /// before now may have been drawn by another copy too. The keys that
    /// aren't stored are dropped then, the root key too, **whether the
    /// entropy service answers or not.**
    ///
    /// **An eventcount that isn't there may have moved.** It never counts as
    /// the same as before, however often it is missing, and until it is back
    /// this is an error.
    fn watch(&mut self) -> Result<bool, Trouble> {
        // The first look is `ask`'s. And a new machine is known already, if
        // only the slot is still to be read.
        if matches!(self.stage, Stage::Ask) || self.seen.new_machine {
            return Ok(false);
        }
        let count = self.world.restores();
        if count.is_some() && count == self.restores {
            return Ok(false);
        }
        // Before anybody is asked: the entropy service may not answer for a
        // long time, and what must not outlast a resume must not wait for it.
        // Each try does it again, which changes nothing more.
        self.resumed();
        let machine = self.machine()?;
        if machine.new_machines > 0 {
            match self.stage {
                // The slot must be read before anything is written to it.
                Stage::Ask | Stage::Facts | Stage::Read => {
                    self.seen.new_machine = true;
                    self.stage = Stage::Read;
                }
                _ => self.stop(),
            }
            return Err(Trouble::Stopped);
        }
        Ok(true)
    }

    /// Fills `out` with octets of the entropy service, **which looks for a
    /// new machine before it answers,** and then reads the restore
    /// eventcount. So the octets are no copy's. `parts` are the lengths of
    /// the values in `out`, none of which may be all zeros.
    fn fresh(&mut self, out: &mut [u8], physical: bool, parts: &[usize]) -> Result<(), Trouble> {
        for _ in 0..3 {
            let until = self.limit(ENTROPY_LIMIT);
            let drawn = if physical {
                self.world.generate_pr(out, until)
            } else {
                self.world.generate(out, until)
            };
            // A refusal may come from a new machine too, so this is first.
            if self.watch()? {
                return Err(Trouble::NotNow(WaitsFor::Reseed));
            }
            drawn.map_err(|e| {
                Trouble::NotNow(match e {
                    EntropyError::NotYet(Shortage::Reseed) => WaitsFor::Reseed,
                    EntropyError::NotYet(Shortage::Physical) | EntropyError::NoAnswer => {
                        WaitsFor::Entropy
                    }
                })
            })?;
            let mut rest = &*out;
            let sound = parts.iter().all(|len| {
                let (part, after) = rest.split_at_checked(*len).unwrap_or((&[], &[]));
                rest = after;
                part.iter().fold(0, |all, b| all | b) != 0
            });
            if sound {
                return Ok(());
            }
        }
        Err(Trouble::NotNow(WaitsFor::Entropy))
    }

    /// Makes one call to the storage server, with a limit of its own.
    fn storage<T>(
        &mut self,
        call: impl FnOnce(&mut W, Time) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let began = self.world.now();
        let until = self.limit(STORAGE_LIMIT);
        let answer = call(&mut self.world, until);
        if matches!(answer, Err(StoreError::Unknown | StoreError::Offline)) {
            let now = self.world.now();
            let rest = match self.stage {
                Stage::Serve => now.since(began).saturating_mul(REST).max(WAKE),
                _ => WAKE,
            };
            self.rest = now.after(rest);
            self.due = self.due.max(self.rest);
        }
        answer
    }
}

/// Whether this key, in this row, is the one that is to take the operational
/// key's place.
fn is_next(slot: &Slot, row: usize, about: &About) -> bool {
    slot.next.map(usize::from) == Some(row)
        && about.incarnation == slot.incarnation
        && about.purpose == Purpose::Operational
}

/// It says what the service is doing, and nothing of any key.
impl<W, S: Scheme> core::fmt::Debug for Keys<W, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keys")
            .field("told", &self.told.0)
            .finish_non_exhaustive()
    }
}

/// The creation date that a row gets. The service has no clock that knows
/// the date (C34a brings one).
const UNDATED: Option<Date> = None;
