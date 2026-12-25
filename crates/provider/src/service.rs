// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider as a state machine, and what everything else rests on: how it
//! starts, how slots are stored, and how a set of changes is handed to the
//! authorization service.
//!
//! **A person's own row comes first, with a mark, and the tree second.** So
//! after a crash whoever finds the mark looks at the tree: it has the person,
//! or the row is erased.
//!
//! **What isn't known to be stored isn't used.** If the store doesn't say
//! whether it has a change, the provider reads its whole object again before
//! it goes on.

use alloc::{vec, vec::Vec};

use aspis_crypto::{Zeroizing, mac::HmacSha256};
use aspis_interfaces::aspis::login::v1::types::Ending;
use aspis_object_id::ObjectId;
use aspis_policy::No;
use aspis_seal::SealCost;
use aspis_tree_replica::{Damaged, Time, tree::Held};
use aspis_x509::RealmDomain;

use crate::{
    logins::Logins,
    look::{self, At},
    numbers::SECOND,
    outside::{Change, Epoch, NoAnswer, NotMade, Note, Outside, Set, Trouble},
    passphrase::{Salt, new_cost},
    rows::{KEY, Old, PAD_SLOT, Rows, SLOT, SLOTS, Slot},
    waits::Count,
};

/// How often a set is worked out again, at most, while others come first.
pub const LOOKS: usize = 4;
/// How often a call is made, at most, whose answer was lost.
pub const TRIES: usize = 3;
/// How long a change of the tree may take.
pub const SET_LIMIT: u64 = 30 * SECOND;
/// How long an epoch that is stored may wait for its signature, and how long
/// the provider waits for its own copy of the tree.
pub const SIGNED_LIMIT: u64 = 15 * SECOND;
/// How long another service has for an answer.
pub const CALL_LIMIT: u64 = 10 * SECOND;
/// How long the tree is watched for a set whose answer was lost, before it is
/// sent again.
const LOST_LIMIT: u64 = 5 * SECOND;
/// From when on a set that was sent before a crash isn't carried out any more.
const LATE: u64 = 2 * SET_LIMIT;
/// How many slots are read at once.
const READ: usize = 64;
/// How many counts that have fallen, or codes that have ended, are stored at
/// once.
const FELL: usize = 16;
/// The first wait before something is tried again that nobody waits for, and
/// the longest.
const AGAIN: (u64, u64) = (2 * SECOND, 60 * SECOND);
/// How often the provider looks around by itself, at the least.
const LOOK: u64 = 60 * SECOND;
/// How often it looks for a tree that was confirmed late enough.
const LOOK_AT_TREE: u64 = 15 * SECOND;

// What the pad's key makes of a typed name, by label.
const NAME_LABEL: &[u8] = b"aspis.login.name/1\0";
const SALT_LABEL: &[u8] = b"aspis.login.salt/1\0";

/// The realm, as the node knows it.
#[derive(Clone, Debug)]
pub struct Realm {
    /// Its domain name, which issues its tokens.
    pub domain: RealmDomain,
}

/// A program that may act for a person who logs in through it (ADR 0099,
/// rule 21): the role of its grant, and the principal that the grant stands
/// for. **It gets tokens of its own for that principal and no other.**
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Program {
    /// The role, as the boot manifest has it.
    pub role: u32,
    /// The program's principal, a service in the realm's tree.
    pub principal: ObjectId,
}

/// Which program calls. **Both come from its session, and never from what it
/// says.**
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caller {
    /// The number of its session with the provider's program, which no other
    /// session of this run ever has.
    pub client: u64,
    /// The role of its grant.
    pub role: Option<u32>,
}

/// Something that is tried again after a wait, which doubles.
#[derive(Clone, Copy, Debug)]
struct Again {
    at: Time,
    wait: u64,
}

impl Again {
    const NOW: Self = Self {
        at: Time(0),
        wait: AGAIN.0,
    };

    fn failed(&mut self, now: Time) {
        self.at = now.after(self.wait);
        self.wait = (2 * self.wait).min(AGAIN.1);
    }
}

/// The provider, over what is outside of it.
#[derive(Debug)]
pub struct Provider<O> {
    pub(crate) outside: O,
    pub(crate) realm: Realm,
    pub(crate) programs: Vec<Program>,
    /// What a new passphrase's hash costs.
    pub(crate) cost: SealCost,
    pub(crate) rows: Rows,
    /// Slots with somebody's row from before their newest code. They are erased.
    replaced: Vec<usize>,
    /// The wrong tries that make somebody wait, by slot, as the store has them.
    pub(crate) counts: Vec<Count>,
    pub(crate) logins: Logins,
    /// The slot that is read next, or None once it serves.
    start: Option<usize>,
    /// The epoch that this node's tree has to come to before anything is
    /// decided on it, since the provider knows that it is stored.
    behind: Option<u64>,
    /// From when on no set is carried out any more of which nobody knows. **What
    /// became of them is in a tree that was confirmed after that,** and maybe
    /// not in an earlier one, which is also allowed.
    known_from: Time,
    /// The epoch in which everybody's rows and logins were last compared with
    /// the tree.
    compared: Option<u64>,
    again: Again,
}

/// Why nothing can be done now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotReady {
    /// It hasn't read what it stores.
    Start,
    /// There is no tree to decide on.
    Tree,
}

/// Whether slots were stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotStored {
    /// The old ones are still there.
    No,
    /// Nobody knows. The provider reads all of them again.
    Unknown,
}

/// What became of a set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Sent {
    /// It made this epoch.
    Made(u64),
    /// Another set came first, and this one was never made.
    Moved,
}

/// Why nobody can say that a set was made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotSent {
    /// Nobody knows.
    Unknown,
    /// Not now. Nothing was changed.
    NotNow,
    /// Nothing was changed: there is no room.
    NoSpace,
    /// Nothing was changed: it was refused.
    Fault,
}

/// What a typed name is known by.
pub(crate) struct Typed {
    /// Its keyed hash.
    pub name: Zeroizing<[u8; KEY]>,
    /// The salt that its passphrase is hashed with if nobody has the name.
    pub salt: Salt,
}

impl<O: Outside> Provider<O> {
    /// A provider that has read nothing yet. `programs` are those that may act
    /// for a person. None if [`numbers`](crate::numbers) has a cost that isn't
    /// within the bounds.
    pub fn new(outside: O, realm: Realm, programs: Vec<Program>) -> Option<Self> {
        Some(Self::with_cost(outside, realm, programs, new_cost()?))
    }

    /// The same, with another cost for new passphrases. The bounds of
    /// [`SealCost`] hold, so only a test build can have a weak one.
    pub fn with_cost(outside: O, realm: Realm, programs: Vec<Program>, cost: SealCost) -> Self {
        Self {
            outside,
            realm,
            programs,
            cost,
            rows: Rows::new(),
            replaced: Vec::new(),
            counts: vec![Count::stored(0, Time(0)); SLOTS],
            logins: Logins::new(),
            start: Some(0),
            behind: None,
            known_from: Time(0),
            compared: None,
            again: Again::NOW,
        }
    }

    /// What is outside.
    pub fn outside(&self) -> &O {
        &self.outside
    }

    /// The same, to change it.
    pub fn outside_mut(&mut self) -> &mut O {
        &mut self.outside
    }

    /// Ends it, and gives back what is outside.
    pub fn into_outside(self) -> O {
        self.outside
    }

    /// The rows, for whoever looks at the provider from outside.
    pub fn rows(&self) -> &Rows {
        &self.rows
    }

    /// Whether it has read all that it needs.
    pub fn serves(&self) -> bool {
        self.start.is_none()
    }

    // ---- What it does by itself -------------------------------------------------

    /// Does the next thing, and says when it wants to be called again. It is
    /// also called after each request that was taken, and when the tree has
    /// changed. A step makes a few calls at most.
    pub fn work(&mut self) -> Time {
        let now = self.outside.now();
        if now < self.again.at {
            return self.again.at;
        }
        let done = match self.start {
            Some(next) => self.read_on(next),
            None => self.look_around(now),
        };
        match done {
            Ok(at) => {
                self.again.at = Time(0);
                // An object that can be read and not used is read again later
                // and later.
                if self.serves() {
                    self.again = Again::NOW;
                }
                at.unwrap_or(now)
            }
            Err(trouble) => {
                self.outside.note(Note::Trouble(trouble));
                self.again.failed(now);
                self.again.at
            }
        }
    }

    /// Reads the next slots. After the last it serves, if the pad is there.
    fn read_on(&mut self, first: usize) -> Result<Option<Time>, Trouble> {
        if first == 0 {
            self.rows = Rows::new();
            self.replaced.clear();
        }
        let count = READ.min(SLOTS.saturating_sub(first));
        let octets = self.outside.read(first, count);
        let octets = octets.map_err(|NoAnswer| Trouble::Storage)?;
        if octets.len() != count * SLOT {
            return Err(Trouble::Storage);
        }
        for (n, slot) in (first..).zip(octets.as_chunks::<SLOT>().0) {
            let slot = Slot::read(n, slot, self.cost);
            if slot == Slot::Damaged {
                self.outside.note(Note::DamagedSlot(n));
            }
            match self.rows.load(n, slot) {
                None => {}
                Some(Old::Replaced(old)) => {
                    self.outside.note(Note::OldSlot(old));
                    self.replaced.push(old);
                }
                Some(Old::Unclear(one, other)) => {
                    self.outside.note(Note::DamagedSlot(one));
                    self.outside.note(Note::DamagedSlot(other));
                }
            }
        }
        if first + count < SLOTS {
            self.start = Some(first + count);
            return Ok(None);
        }
        if self.rows.pad().is_none() {
            // It begins anew after a while: there is nothing else to do.
            self.start = Some(0);
            self.outside.note(Note::NotFounded);
            return Err(Trouble::Storage);
        }
        // The last wait of each begins again, since nobody knows how long ago
        // it began.
        let now = self.outside.now();
        self.counts = (0..SLOTS)
            .map(|n| Count::stored(self.rows.get(n).wait_tries(), now))
            .collect();
        self.known_from = self.known_from.max(now.after(LATE));
        self.compared = None;
        self.start = None;
        let people = self.rows.people().count();
        self.outside.note(Note::Serves(people));
        Ok(None)
    }

    /// Compares rows and logins with the tree, ends the codes that are over, and
    /// stores what time has left of the counts. It gives when there is something
    /// to do again.
    fn look_around(&mut self, now: Time) -> Result<Option<Time>, Trouble> {
        self.logins.prune(now);
        while let Some(old) = self.replaced.last() {
            // What it had must never count again, whatever becomes of the newer.
            self.store([(*old, Slot::Empty)])
                .map_err(|_| Trouble::Storage)?;
            self.replaced.pop();
        }
        let ready = self.catch_up(now.after(CALL_LIMIT));
        if ready {
            self.compare()?;
        }
        self.store_what_fell(now)?;
        let more = self.end_codes()?;
        let pending = self.rows.people().any(|(_, person)| person.pending);
        let next = [
            Some(if more { now } else { now.after(LOOK) }),
            self.counts.iter().filter_map(Count::falls_at).min(),
            pending.then_some(self.known_from.max(now.after(LOOK_AT_TREE))),
        ];
        Ok(next.into_iter().flatten().min())
    }

    /// Stores the counts that time has lowered, a few in one change.
    fn store_what_fell(&mut self, now: Time) -> Result<(), Trouble> {
        let counts = self.counts.iter().enumerate();
        let fell: Vec<_> = counts
            .map(|(n, count)| (n, count, count.fallen(now)))
            .filter(|(_, count, fallen)| fallen.wrong() < count.wrong())
            .map(|(n, _, fallen)| (n, fallen))
            .take(FELL)
            .collect();
        if fell.is_empty() {
            return Ok(());
        }
        let slots = fell.iter().map(|(n, fallen)| {
            let slot = self.rows.get(*n).clone();
            (*n, slot.with_wait_tries(fallen.wrong()))
        });
        let slots: Vec<_> = slots.collect();
        self.store(slots).map_err(|_| Trouble::Storage)?;
        for (n, fallen) in fell {
            self.set_count(n, fallen);
        }
        Ok(())
    }

    /// Ends the codes that are over at this date, a few in one change, and says
    /// whether there may be more. **So a code that is over once stays so:** the
    /// date can go back, if somebody corrects it.
    fn end_codes(&mut self) -> Result<bool, Trouble> {
        if !(self.rows.people()).any(|(_, person)| person.has_code_that_ends()) {
            return Ok(false);
        }
        let Some(date) = self.outside.date() else {
            return Ok(false);
        };
        let mut over = Vec::new();
        for (n, person) in self.rows.people() {
            if person.has_code_that_ends() && over.len() < FELL {
                let mut person = person.clone();
                if let Some(code) = person.code.as_mut().filter(|code| code.is_over(date)) {
                    code.end();
                    over.push((n, Slot::Person(person.into())));
                }
            }
        }
        let more = over.len() >= FELL;
        if !over.is_empty() {
            self.store(over).map_err(|_| Trouble::Storage)?;
        }
        Ok(more)
    }

    /// Erases the rows of those who were removed, settles the pending ones,
    /// and ends the logins of whoever isn't active any more.
    fn compare(&mut self) -> Result<(), Trouble> {
        let Some(tree) = self.outside.tree() else {
            return Ok(());
        };
        let epoch = tree.epoch;
        let is_settled = tree.confirmed >= self.known_from;
        let has_pending = self.rows.people().any(|(_, person)| person.pending);
        if self.compared == Some(epoch) && !has_pending {
            return Ok(());
        }
        let mut changed = Vec::new();
        for (n, person) in self.rows.people() {
            match look::at(tree.records, &person.id).map_err(|Damaged| Trouble::Tree)? {
                At::Removed => changed.push((n, Slot::Empty)),
                // A set that would make them may still be under way.
                At::Absent if person.pending && is_settled => {
                    changed.push((n, Slot::Empty));
                }
                At::Person(..) if person.pending => {
                    let mut person = person.clone();
                    person.pending = false;
                    changed.push((n, Slot::Person(person.into())));
                }
                _ => {}
            }
        }
        for change in changed {
            self.store([change]).map_err(|_| Trouble::Storage)?;
        }
        self.end_the_inactive().map_err(|_| Trouble::Tree)?;
        self.compared = Some(epoch);
        Ok(())
    }

    /// Ends the logins of whoever isn't an active person any more.
    pub(crate) fn end_the_inactive(&mut self) -> Result<(), No> {
        let Some(tree) = self.outside.tree() else {
            return Ok(());
        };
        for person in self.logins.people() {
            if !look::is_active(tree.records, &person)? {
                self.logins.end(&person, Ending::PERSON, None);
            }
        }
        Ok(())
    }

    // ---- The tree -----------------------------------------------------------

    /// Whether anything can be decided.
    pub(crate) fn ready(&mut self, until: Time) -> Result<(), NotReady> {
        if !self.serves() {
            return Err(NotReady::Start);
        }
        if !self.catch_up(until) {
            return Err(NotReady::Tree);
        }
        Ok(())
    }

    /// Waits until the tree has all that this provider knows of. False if it
    /// hasn't by then.
    fn catch_up(&mut self, until: Time) -> bool {
        if let Some(epoch) = self.behind {
            let limit = self.outside.now().after(SIGNED_LIMIT);
            if !self.outside.reach(epoch, until.min(limit)) {
                return false;
            }
            self.behind = None;
        }
        self.outside.tree().is_some()
    }

    /// The tree. Only after [`Self::ready`].
    pub(crate) fn tree(&self) -> Result<Epoch<'_>, NotReady> {
        self.outside.tree().ok_or(NotReady::Tree)
    }

    /// Hands a set in. If the answer is lost, the tree is asked, and the same
    /// set is sent again: it can't be made twice.
    pub(crate) fn send(&mut self, set: &Set, until: Time) -> Result<Sent, NotSent> {
        let mut is_lost = false;
        for _ in 0..TRIES {
            let now = self.outside.now();
            if now >= until {
                break;
            }
            let why = match self.outside.submit(set, until) {
                Ok(epoch) => {
                    self.behind = Some(epoch);
                    return Ok(Sent::Made(epoch));
                }
                Err(NotMade::Unsigned(epoch)) => {
                    self.behind = Some(epoch);
                    // It is stored, and only its signature is missing.
                    return if self.catch_up(now.after(SET_LIMIT + SIGNED_LIMIT)) {
                        Ok(Sent::Made(epoch))
                    } else {
                        Err(NotSent::Unknown)
                    };
                }
                Err(NotMade::Moved(next)) => {
                    self.behind = Some(next.saturating_sub(1));
                    if !is_lost {
                        return Ok(Sent::Moved);
                    }
                    if !self.catch_up(until) {
                        return Err(NotSent::Unknown);
                    }
                    return self.was_made(set);
                }
                Err(NotMade::Unknown) => {
                    is_lost = true;
                    let limit = until.min(self.outside.now().after(LOST_LIMIT));
                    if self.outside.reach(set.next, limit) {
                        return self.was_made(set);
                    }
                    continue;
                }
                Err(NotMade::NotNow) => NotSent::NotNow,
                Err(NotMade::NoSpace) => NotSent::NoSpace,
                Err(NotMade::Fault) => NotSent::Fault,
            };
            // An earlier one may be stored all the same.
            return Err(if is_lost { NotSent::Unknown } else { why });
        }
        Err(if is_lost {
            NotSent::Unknown
        } else {
            NotSent::NotNow
        })
    }

    /// The tree has the set's epoch, or a later one. Whether that epoch is the
    /// set's.
    fn was_made(&self, set: &Set) -> Result<Sent, NotSent> {
        let tree = self.tree().map_err(|_| NotSent::Unknown)?;
        let (Change::Put { path, .. } | Change::Revoke { path }) = &set.change;
        let held = tree.records.get(path).map_err(|_| NotSent::Unknown)?;
        let is_there = match (held, &set.change) {
            (Held::Revoked { .. }, Change::Revoke { .. }) => true,
            (Held::Record(octets), Change::Put { record, .. }) => octets == record,
            _ => false,
        };
        Ok(if is_there {
            Sent::Made(set.next)
        } else {
            Sent::Moved
        })
    }

    /// Whether the tree has all sets that this provider ever sent, those too of
    /// which nobody knows: it was confirmed when none could come any more.
    pub(crate) fn is_settled(&self) -> bool {
        let tree = self.outside.tree();
        tree.is_some_and(|tree| tree.confirmed >= self.known_from)
    }

    /// A set may have been sent of which nobody knows. Until it can't be
    /// carried out any more, no pending row is erased.
    pub(crate) fn may_come_late(&mut self) {
        let late = self.outside.now().after(LATE);
        self.known_from = self.known_from.max(late);
    }

    // ---- The rows ---------------------------------------------------------------

    /// Stores slots in one change, and takes them.
    pub(crate) fn store(&mut self, slots: impl Into<Vec<(usize, Slot)>>) -> Result<(), NotStored> {
        let slots = slots.into();
        let written: Option<Vec<_>> = slots.iter().map(|(n, slot)| slot.write(*n)).collect();
        // What this library made has an encoding.
        let written = written.ok_or(NotStored::No)?;
        if self.outside.commit(&written).is_err() {
            let (mut new, mut old) = (true, true);
            for write in &written {
                let there = self.outside.read(write.slot, 1);
                let before = self.rows.get(write.slot).write(write.slot);
                new &= there.as_ref() == Ok(&write.octets);
                old &= there.is_ok() && there.ok() == before.map(|before| before.octets);
            }
            if !new {
                self.outside.note(Note::Trouble(Trouble::Storage));
                if old {
                    return Err(NotStored::No);
                }
                self.start = Some(0);
                return Err(NotStored::Unknown);
            }
        }
        let now = self.outside.now();
        for (n, slot) in slots {
            // A slot that is somebody else's now has a count of its own.
            if self.count_of(n).wrong() != slot.wait_tries() {
                self.set_count(n, Count::stored(slot.wait_tries(), now));
            }
            // No other slot has the person: they were looked for before.
            if !self.rows.put(n, slot) {
                self.start = Some(0);
                return Err(NotStored::Unknown);
            }
        }
        Ok(())
    }

    /// The pad's slot with this count. It serves only if there is one.
    pub(crate) fn pad_with(&self, count: Count) -> (usize, Slot) {
        let pad = self.rows.get(PAD_SLOT).clone();
        (PAD_SLOT, pad.with_wait_tries(count.wrong()))
    }

    /// The pad's slot with one code more, and that code's number.
    pub(crate) fn pad_with_code(&self) -> ((usize, Slot), u32) {
        let mut slot = self.rows.get(PAD_SLOT).clone();
        let mut turn = 0;
        if let Slot::Pad(pad) = &mut slot {
            pad.codes = pad.codes.saturating_add(1);
            turn = pad.codes;
        }
        ((PAD_SLOT, slot), turn)
    }

    /// The count of a slot.
    pub(crate) fn count_of(&self, n: usize) -> Count {
        let count = self.counts.get(n).copied();
        count.unwrap_or(Count::stored(0, Time(0)))
    }

    /// Takes a count that the store has.
    pub(crate) fn set_count(&mut self, n: usize, count: Count) {
        if let Some(of) = self.counts.get_mut(n) {
            *of = count;
        }
    }

    /// What a typed name is known by. It is worked out for everybody.
    pub(crate) fn typed(&self, name: &[u8]) -> Typed {
        let none = Zeroizing::new([0; KEY]);
        let key = self.rows.pad().map_or(&none, |pad| &pad.key);
        let keyed = |label: &[u8]| {
            let mut mac = HmacSha256::new(&key[..]);
            mac.update(label);
            mac.update(name);
            Zeroizing::new(mac.finalize())
        };
        let mut salt = Salt::default();
        for (to, octet) in salt.iter_mut().zip(keyed(SALT_LABEL).iter()) {
            *to = *octet;
        }
        Typed {
            name: keyed(NAME_LABEL),
            salt,
        }
    }
}
