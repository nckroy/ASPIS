// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Making and changing accounts, groups and codes (ADR 0099, rules 17 and
//! 23, proposed). No interface has these methods yet: step L10 of the login's
//! plan gives them one.
//!
//! **Each asks the policy decision point first,** and then the library refuses
//! what no policy may allow:
//!
//! - Only an active administrator touches an administrator, the
//!   administrators' group, or a group in it. This check can only refuse.
//! - Nobody becomes an administrator with a code, or a passphrase, that they
//!   have from somebody who is none. **Otherwise whoever makes accounts could
//!   keep the code of one, and wait until its person is made an
//!   administrator.** An active administrator makes a new code first, which
//!   also ends the passphrase.
//! - After each change an administrator is left who may act, **and one who can
//!   log in:** with a passphrase, or with an unused code that has no end.
//! - A group is never in itself, at any level, and nobody has more than
//!   [`GROUP_LEVELS`](aspis_policy::limits::GROUP_LEVELS) levels above them.
//!   Only an empty group is removed.
//!
//! **What was checked is what is written:** a set names the epoch that comes
//! after the tree in which its provider looked. If another set comes in
//! between, everything is checked again.

use alloc::vec::Vec;

use aspis_ceremony::code::Code;
use aspis_interfaces::aspis::{
    login::v1::types::Ending, people::v1::consts::MAX_GROUP_NAME,
    tree::record::v1::consts::MAX_GROUPS,
};
use aspis_names::name::is_node_name;
use aspis_object_id::{Class, ObjectId};
use aspis_policy::{After, No, People, administrators, keeps_an_administrator};
use aspis_tree::{
    hash::Hash,
    key::Key,
    record::{self, Entry, GroupRecord, PrincipalKind, PrincipalRecord, PrincipalState},
};
use idl_rt::view::{Seq, Str, Unknown};

use crate::{
    actions,
    look::{self, At},
    numbers::CODE_S,
    outside::{Change, Epoch, NoAnswer, Note, Outside, Question, Set, Trouble},
    rows::{Person, Slot, StoredCode},
    service::{CALL_LIMIT, LOOKS, NotReady, NotSent, NotStored, Provider, SET_LIMIT, Sent},
};

/// A code for somebody, to pass on. **It is shown once and stored nowhere.**
#[derive(Debug)]
pub struct Made {
    /// Whose it is.
    pub person: ObjectId,
    /// The code. It prints nothing of itself, and clears itself.
    pub code: Code,
    /// From when on it is over, in seconds since 1970.
    pub ends: i64,
}

/// Why something wasn't done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotDone {
    /// The provider hasn't read what it stores.
    Start,
    /// There is no tree to decide on.
    Tree,
    /// The provider's store doesn't answer.
    Storage,
    /// There are no random octets, or no new object ID.
    Entropy,
    /// A code needs a date, for its end.
    NoDate,
    /// The authorization service doesn't answer, or others keep coming first.
    Authorization,
    /// The PDP gives no answer.
    NoDecision,
    /// Policy doesn't allow it.
    Denied,
    /// It touches the administrators, and only an active one may do that.
    NotAdministrator,
    /// This person would become an administrator, and the code that they log in
    /// with, or started with, isn't from an active one. Make them a new code
    /// first. It is the first such person, if a group brings several.
    NeedsNewCode(ObjectId),
    /// Nobody would be left who may change the realm's rules and can log in.
    LastAdministrator,
    /// A change of the administrators may still be under way, of which nobody
    /// knows whether it comes. Ask again in a minute, or once the authorization
    /// service answers again.
    NotYet,
    /// It is for others, and not for oneself.
    Yourself,
    /// There is no such person, or not any more.
    NotAPerson,
    /// There is no such group, or not any more.
    NotAGroup,
    /// The name has the wrong form.
    BadName,
    /// Somebody, or another group, has the name.
    NameTaken,
    /// The group would be in itself.
    Circle,
    /// Somebody would have too many levels of groups above them.
    TooDeep,
    /// Nobody is directly in more groups.
    TooManyGroups,
    /// Somebody is still in the group.
    HasMembers,
    /// The administrators' group stays.
    Needed,
    /// The provider has no slot for one more person.
    TooManyPeople,
    /// The tree or its log is full.
    NoSpace,
    /// Nobody knows whether it was done. Look before you ask again.
    Unfinished,
    /// The authorization service refused what was checked here.
    Internal,
}

impl From<NotReady> for NotDone {
    fn from(why: NotReady) -> Self {
        match why {
            NotReady::Start => Self::Start,
            NotReady::Tree => Self::Tree,
        }
    }
}

impl From<NotStored> for NotDone {
    fn from(why: NotStored) -> Self {
        match why {
            NotStored::No => Self::Storage,
            NotStored::Unknown => Self::Unfinished,
        }
    }
}

impl From<NotSent> for NotDone {
    fn from(why: NotSent) -> Self {
        match why {
            NotSent::Unknown => Self::Unfinished,
            NotSent::NotNow => Self::Authorization,
            NotSent::NoSpace => Self::NoSpace,
            NotSent::Fault => Self::Internal,
        }
    }
}

/// What can't be read of the tree gives no answer.
impl From<aspis_tree_replica::Damaged> for NotDone {
    fn from(_: aspis_tree_replica::Damaged) -> Self {
        Self::Tree
    }
}

impl From<No> for NotDone {
    fn from(_: No) -> Self {
        Self::Tree
    }
}

/// What a plan makes of the tree: a change of one principal or group, or None
/// if it is as it should be already.
type Planned = Result<Option<Change>, NotDone>;

impl<O: Outside> Provider<O> {
    // ---- People -------------------------------------------------------------

    /// Makes an account, which is in no group, and the code that its person
    /// starts with.
    pub fn create_person(&mut self, actor: &ObjectId, name: &str) -> Result<Made, NotDone> {
        if !is_node_name(name.as_bytes()) {
            return Err(NotDone::BadName);
        }
        // Refused before anything is stored.
        self.allowed(actor)?;
        if look::has_person(self.tree()?.records, name)? {
            return Err(NotDone::NameTaken);
        }
        let slot = self.rows.free().ok_or(NotDone::TooManyPeople)?;
        let person = self.new_id(Class::PRINCIPAL)?;
        let (code, stored, ends) = self.new_code(actor, &person)?;
        let (pad, turn) = self.pad_with_code();
        let mut row = Person::new(person, stored, turn);
        row.pending = true;
        self.store([(slot, Slot::Person(row.clone().into())), pad])?;
        let record = encoded(Entry::Principal(PrincipalRecord {
            principal: person.octets(),
            kind: PrincipalKind::PERSON,
            state: PrincipalState::ACTIVE,
            groups: Seq::Slice(&[]),
            issuer: None,
            genesis_key: None,
            genesis_proof: None,
            name: Some(Str::Borrowed(name)),
            expires: None,
            lock_s: None,
            unknown_: Unknown::default(),
        }));
        let made = record.and_then(|record| {
            self.change(actor, &[person], |_, tree| {
                match look::at(tree.records, &person)? {
                    At::Absent => {}
                    // Nobody else ever gets this ID.
                    _ => return Err(NotDone::Internal),
                }
                if look::has_person(tree.records, name)? {
                    return Err(NotDone::NameTaken);
                }
                Ok(Some(put(&person, record.clone(), None)))
            })
        });
        match made {
            Ok(_) => {
                row.pending = false;
                // If this isn't stored, `work` finds the mark, and the person
                // in the tree.
                if self.store([(slot, Slot::Person(row.into()))]).is_err() {
                    self.outside.note(Note::Trouble(Trouble::Storage));
                }
                self.outside.note(Note::Made(person));
                Ok(Made { person, code, ends })
            }
            // The person may still come. `work` looks for them later.
            Err(NotDone::Unfinished) => Err(NotDone::Unfinished),
            Err(why) => {
                // The same, if this isn't stored.
                let _ = self.store([(slot, Slot::Empty)]);
                Err(why)
            }
        }
    }

    /// Makes a new code for somebody. **Their passphrase and their open logins
    /// end at once,** so it is also the answer to a stolen passphrase. The
    /// count of wrong tries stays.
    ///
    /// **For an administrator it isn't made while a set may still come late, or
    /// may be stored and not in this node's tree yet:** that set was checked
    /// while the person could log in. So it isn't in the first minute after a
    /// start either, and only once a tree was confirmed after that. The same
    /// holds for everybody if the one who makes the code is no administrator.
    pub fn make_code(&mut self, actor: &ObjectId, person: &ObjectId) -> Result<Made, NotDone> {
        if actor == person {
            return Err(NotDone::Yourself);
        }
        self.allowed(actor)?;
        let is_settled = self.is_settled();
        let tree = self.tree()?;
        let At::Person(..) = look::at(tree.records, person)? else {
            return Err(NotDone::NotAPerson);
        };
        self.may_touch(actor, tree.records, &[*person])?;
        // A set that comes late may also make an administrator of somebody.
        // It was checked against the code that they had.
        if !is_settled
            && (look::is_of_administrators(tree.records, person)?
                || !look::is_administrator(tree.records, actor)?)
        {
            return Err(NotDone::NotYet);
        }
        // The new code ends, so this person can't be the last who can log in.
        let can = |id: &ObjectId| self.can_log_in(id);
        let can_after = |id: &ObjectId| id != person && self.can_log_in(id);
        if look::somebody_can(tree.records, &can)? && !look::somebody_can(tree.records, &can_after)?
        {
            return Err(NotDone::LastAdministrator);
        }
        let row = self.rows.person(person).map(|(n, row)| (n, row.clone()));
        let slot = match &row {
            Some((slot, _)) => *slot,
            None => self.rows.free().ok_or(NotDone::TooManyPeople)?,
        };
        let (code, stored, ends) = self.new_code(actor, person)?;
        let (pad, turn) = self.pad_with_code();
        let mut new = Person::new(*person, stored, turn);
        if let Some((_, row)) = row {
            new.wrong_tries = row.wrong_tries;
            new.told = row.told;
            new.wait_tries = row.wait_tries;
        }
        let stored = self.store([(slot, Slot::Person(new.into())), pad]);
        if stored != Err(NotStored::No) {
            self.logins.end(person, Ending::REPLACED, None);
        }
        stored?;
        self.outside.note(Note::CodeMade(*person, *actor));
        Ok(Made {
            person: *person,
            code,
            ends,
        })
    }

    /// Suspends an account. Its logins end, and nobody gets a token for it.
    pub fn suspend(&mut self, actor: &ObjectId, person: &ObjectId) -> Result<(), NotDone> {
        let done = self.set_state(actor, person, PrincipalState::SUSPENDED);
        if is_done(&done) {
            self.logins.end(person, Ending::PERSON, None);
        }
        if done? {
            self.outside.note(Note::Suspended(*person));
        }
        Ok(())
    }

    /// Makes a suspended account active again. The passphrase is as it was.
    pub fn resume(&mut self, actor: &ObjectId, person: &ObjectId) -> Result<(), NotDone> {
        if self.set_state(actor, person, PrincipalState::ACTIVE)? {
            self.outside.note(Note::Resumed(*person));
        }
        Ok(())
    }

    fn set_state(
        &mut self,
        actor: &ObjectId,
        person: &ObjectId,
        state: PrincipalState,
    ) -> Result<bool, NotDone> {
        self.change(actor, &[*person], |_, tree| {
            let At::Person(mut record, was) = look::at(tree.records, person)? else {
                return Err(NotDone::NotAPerson);
            };
            if record.state == state {
                return Ok(None);
            }
            record.state = state;
            let record = encoded(Entry::Principal(record))?;
            Ok(Some(put(person, record, Some(was))))
        })
    }

    /// Removes an account, for good: its ID and its rights never come back.
    /// What the person made stays.
    pub fn remove_person(&mut self, actor: &ObjectId, person: &ObjectId) -> Result<(), NotDone> {
        let done = self.change(actor, &[*person], |_, tree| {
            match look::at(tree.records, person)? {
                At::Person(..) => Ok(Some(revoke(person))),
                At::Removed => Ok(None),
                _ => Err(NotDone::NotAPerson),
            }
        });
        if is_done(&done) {
            self.logins.end(person, Ending::PERSON, None);
        }
        let is_new = done?;
        // If this isn't stored, `work` finds the row, and nobody in the tree.
        if let Some((slot, _)) = self.rows.person(person) {
            let _ = self.store([(slot, Slot::Empty)]);
        }
        if is_new {
            self.outside.note(Note::Removed(*person));
        }
        Ok(())
    }

    // ---- Groups -------------------------------------------------------------

    /// Makes a group, with nobody in it.
    pub fn create_group(&mut self, actor: &ObjectId, name: &str) -> Result<ObjectId, NotDone> {
        let is_long = name.len() > MAX_GROUP_NAME as usize;
        if name.is_empty() || is_long || name.chars().any(char::is_control) {
            return Err(NotDone::BadName);
        }
        self.allowed(actor)?;
        let group = self.new_id(Class::GROUP)?;
        let record = encoded(Entry::Group(GroupRecord {
            group: group.octets(),
            name: Str::Borrowed(name),
            groups: Seq::Slice(&[]),
            unknown_: Unknown::default(),
        }))?;
        self.change(actor, &[group], |_, tree| {
            if look::has_group(tree.records, name)? {
                return Err(NotDone::NameTaken);
            }
            match look::at(tree.records, &group)? {
                At::Absent => Ok(Some(put(&group, record.clone(), None))),
                _ => Err(NotDone::Internal),
            }
        })?;
        self.outside.note(Note::GroupMade(group));
        Ok(group)
    }

    /// Removes a group, for good. Nobody may be in it. **What it was allowed
    /// stays in the tree, for nobody.**
    pub fn remove_group(&mut self, actor: &ObjectId, group: &ObjectId) -> Result<(), NotDone> {
        let is_new = self.change(actor, &[*group], |_, tree| {
            match look::at(tree.records, group)? {
                At::Group(..) => {}
                At::Removed if group.class() == Class::GROUP => return Ok(None),
                _ => return Err(NotDone::NotAGroup),
            }
            if administrators::group(tree.records) == Ok(*group) {
                return Err(NotDone::Needed);
            }
            if look::has_members(tree.records, group)? {
                return Err(NotDone::HasMembers);
            }
            Ok(Some(revoke(group)))
        })?;
        if is_new {
            self.outside.note(Note::GroupRemoved(*group));
        }
        Ok(())
    }

    /// Puts a person, or a group, into a group.
    pub fn join(
        &mut self,
        actor: &ObjectId,
        member: &ObjectId,
        group: &ObjectId,
    ) -> Result<(), NotDone> {
        let is_new = self.change(actor, &[*member, *group], |_, tree| {
            let At::Group(..) = look::at(tree.records, group)? else {
                return Err(NotDone::NotAGroup);
            };
            let mut people = People::new(tree.records);
            let is_circle = match people.group(group) {
                Ok(above) => member == group || above.contains(member),
                Err(No::Damaged) => return Err(NotDone::Tree),
                // It is too deep already, or in one that is gone.
                Err(_) => return Err(NotDone::TooDeep),
            };
            if is_circle {
                return Err(NotDone::Circle);
            }
            change_groups(tree, member, |groups| {
                if groups.contains(group) {
                    return Ok(false);
                }
                if groups.len() >= MAX_GROUPS as usize {
                    return Err(NotDone::TooManyGroups);
                }
                groups.push(*group);
                Ok(true)
            })
        })?;
        if is_new {
            self.outside.note(Note::Joined(*member, *group));
        }
        Ok(())
    }

    /// Takes a person, or a group, out of a group.
    pub fn leave(
        &mut self,
        actor: &ObjectId,
        member: &ObjectId,
        group: &ObjectId,
    ) -> Result<(), NotDone> {
        let is_new = self.change(actor, &[*member, *group], |_, tree| {
            change_groups(tree, member, |groups| {
                let before = groups.len();
                groups.retain(|id| id != group);
                Ok(groups.len() != before)
            })
        })?;
        if is_new {
            self.outside.note(Note::Left(*member, *group));
        }
        Ok(())
    }

    // ---- What they share ----------------------------------------------------

    /// Whether the PDP lets somebody manage people, in the tree as it is.
    fn allowed(&mut self, actor: &ObjectId) -> Result<(), NotDone> {
        let until = self.outside.now().after(CALL_LIMIT);
        self.ready(until)?;
        let question = Question {
            who: *actor,
            action: actions::MANAGE,
            min_epoch: self.tree()?.epoch,
        };
        match self.outside.may(&question, until) {
            Ok(true) => Ok(()),
            Ok(false) => Err(NotDone::Denied),
            Err(NoAnswer) => {
                self.outside.note(Note::Trouble(Trouble::Policy));
                Err(NotDone::NoDecision)
            }
        }
    }

    /// Only an active administrator touches one, or their group, or one in it.
    /// So nobody else makes one either, since that touches such a group.
    fn may_touch(
        &self,
        actor: &ObjectId,
        records: &dyn aspis_policy::Records,
        touched: &[ObjectId],
    ) -> Result<(), NotDone> {
        for id in touched {
            let is_there = !matches!(look::at(records, id)?, At::Absent);
            if is_there
                && look::is_of_administrators(records, id)?
                && !look::is_administrator(records, actor)?
            {
                return Err(NotDone::NotAdministrator);
            }
        }
        Ok(())
    }

    fn can_log_in(&self, person: &ObjectId) -> bool {
        let row = self.rows.person(person);
        row.is_some_and(|(_, row)| row.can_log_in())
    }

    /// Asks, plans, checks and sends, and does all of it again if another set
    /// comes first. It gives whether anything was changed. `touched` are the
    /// people and groups that it is about.
    fn change(
        &mut self,
        actor: &ObjectId,
        touched: &[ObjectId],
        plan: impl Fn(&Self, Epoch<'_>) -> Planned,
    ) -> Result<bool, NotDone> {
        let until = self.outside.now().after(SET_LIMIT);
        for _ in 0..LOOKS {
            self.allowed(actor)?;
            let tree = self.tree()?;
            self.may_touch(actor, tree.records, touched)?;
            let Some(change) = plan(self, tree)? else {
                return Ok(false);
            };
            self.check(tree, &change)?;
            let set = Set {
                change,
                next: tree.epoch.saturating_add(1),
                actor: Some(*actor),
            };
            match self.send(&set, until) {
                Ok(Sent::Made(_)) => return Ok(true),
                Ok(Sent::Moved) => {}
                Err(why) => {
                    if why == NotSent::Unknown {
                        self.may_come_late();
                    }
                    self.outside.note(Note::Trouble(match why {
                        NotSent::NoSpace => Trouble::NoSpace,
                        NotSent::Fault => Trouble::Fault,
                        NotSent::Unknown | NotSent::NotNow => Trouble::Authorization,
                    }));
                    return Err(why.into());
                }
            }
        }
        Err(NotDone::Authorization)
    }

    /// What no policy may allow.
    fn check(&self, tree: Epoch<'_>, change: &Change) -> Result<(), NotDone> {
        let changes = [change.over()];
        let after = After::new(tree.records, u64::MAX, &changes).map_err(|_| NotDone::Internal)?;
        let before = look::too_deep(tree.records)?;
        let too_deep = look::too_deep(&after)?;
        if too_deep.iter().any(|id| !before.contains(id)) {
            return Err(NotDone::TooDeep);
        }
        self.new_ones_have_good_codes(tree, &after)?;
        // A realm that has none already loses none.
        if !matches!(administrators::active(tree.records, 1), Ok(some) if !some.is_empty()) {
            return Ok(());
        }
        if keeps_an_administrator(tree.records, &changes) != Ok(true) {
            return Err(NotDone::LastAdministrator);
        }
        let can = |id: &ObjectId| self.can_log_in(id);
        if look::somebody_can(tree.records, &can)? && !look::somebody_can(&after, &can)? {
            return Err(NotDone::LastAdministrator);
        }
        Ok(())
    }

    /// Whether everybody whom this makes an administrator has their code from
    /// an active one, or from the realm ceremony. **It counts who made the
    /// code, used or not:** whoever used it chose the passphrase. Somebody
    /// without a row has nothing to log in with, but a slot that can't be read
    /// now may be theirs, so they need a code too.
    fn new_ones_have_good_codes(&self, tree: Epoch<'_>, after: &After<'_>) -> Result<(), NotDone> {
        let before = look::people_of_administrators(tree.records)?;
        for person in look::people_of_administrators(after)? {
            if before.contains(&person) {
                continue;
            }
            let code = self
                .rows
                .person(&person)
                .and_then(|(_, row)| row.code.as_ref());
            let is_good = match code.map(|code| code.by) {
                None => false,
                Some(None) => true,
                Some(Some(by)) => look::is_administrator(tree.records, &by)?,
            };
            if !is_good {
                return Err(NotDone::NeedsNewCode(person));
            }
        }
        Ok(())
    }

    fn new_id(&mut self, class: Class) -> Result<ObjectId, NotDone> {
        self.outside.new_id(class).map_err(|NoAnswer| {
            self.outside.note(Note::Trouble(Trouble::Entropy));
            NotDone::Entropy
        })
    }

    /// A new code for somebody, what is stored of it, and its end.
    fn new_code(
        &mut self,
        by: &ObjectId,
        person: &ObjectId,
    ) -> Result<(Code, StoredCode, i64), NotDone> {
        let date = self.date().ok_or(NotDone::NoDate)?;
        let ends = date.checked_add(CODE_S).ok_or(NotDone::NoDate)?;
        let octets = self.random().map_err(|NoAnswer| NotDone::Entropy)?;
        let code = Code::copied(&octets).ok_or(NotDone::Entropy)?;
        let stored = StoredCode::new(&code, person, Some(*by), Some(date), Some(ends));
        Ok((code, stored, ends))
    }
}

/// Changes the groups that a person or a group is directly in. `edit` says
/// whether anything is different.
fn change_groups(
    tree: Epoch<'_>,
    member: &ObjectId,
    edit: impl FnOnce(&mut Vec<ObjectId>) -> Result<bool, NotDone>,
) -> Planned {
    let ids = |groups: &Seq<'_, _>| groups.iter().map(ObjectId::from_octets).collect();
    // A record has them in ascending order.
    let octets = |groups: &[ObjectId]| {
        let mut octets: Vec<_> = groups.iter().map(ObjectId::octets).collect();
        octets.sort_unstable();
        Seq::Owned(octets)
    };
    let (entry, was) = match look::at(tree.records, member)? {
        At::Person(mut record, was) => {
            let mut groups = ids(&record.groups);
            if !edit(&mut groups)? {
                return Ok(None);
            }
            record.groups = octets(&groups);
            (Entry::Principal(record), was)
        }
        At::Group(mut record, was) => {
            let mut groups = ids(&record.groups);
            if !edit(&mut groups)? {
                return Ok(None);
            }
            record.groups = octets(&groups);
            (Entry::Group(record), was)
        }
        _ if member.class() == Class::GROUP => return Err(NotDone::NotAGroup),
        _ => return Err(NotDone::NotAPerson),
    };
    Ok(Some(put(member, encoded(entry)?, Some(was))))
}

/// A record that this library made has an encoding.
fn encoded(entry: Entry<'_>) -> Result<Vec<u8>, NotDone> {
    record::encode(&entry).map_err(|_| NotDone::Internal)
}

fn put(id: &ObjectId, record: Vec<u8>, was: Option<Hash>) -> Change {
    Change::Put {
        path: Key::Principal(*id).path(),
        record,
        was,
    }
}

fn revoke(id: &ObjectId) -> Change {
    Change::Revoke {
        path: Key::Principal(*id).path(),
    }
}

/// Whether it may have been done: then what was open is over.
fn is_done(done: &Result<bool, NotDone>) -> bool {
    matches!(done, Ok(_) | Err(NotDone::Unfinished))
}
