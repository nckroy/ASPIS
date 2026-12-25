// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reading methods of `aspis.people/1`: `logins`, `accounts` and `me`
//! (ADR 0099, rule 23, proposed). **Each asks the policy decision point,** and
//! none gives any of what the provider stores.

use alloc::{string::String, vec::Vec};
use core::ops::ControlFlow;

use aspis_interfaces::aspis::people::v1::types::AccountState;
use aspis_object_id::ObjectId;
use aspis_tree::record::{Entry, PrincipalKind, PrincipalState};

use crate::{
    actions,
    logins::Login,
    look::{self, At},
    numbers::{GROUPS_PAGE, PAGE},
    outside::{NoAnswer, Note, Outside, Question, Trouble},
    rows::Person,
    service::{CALL_LIMIT, NotReady, Provider},
};

/// An open login of anybody, as `open_login`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OpenLogin {
    /// Whose.
    pub person: ObjectId,
    /// Their name.
    pub name: Option<String>,
    /// Since when, if there was a date.
    pub since: Option<i64>,
}

/// An account, as `account`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Account {
    /// Who.
    pub person: ObjectId,
    /// Their name.
    pub name: Option<String>,
    /// How it stands.
    pub state: AccountState,
}

/// A group that somebody is in, as `group`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Group {
    /// Which.
    pub group: ObjectId,
    /// Its name.
    pub name: String,
}

/// Who the caller is, as the reply of `me`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Me {
    /// Their ID.
    pub person: ObjectId,
    /// Their name.
    pub name: Option<String>,
    /// Since when each of their open logins is, in the order in which they
    /// were opened.
    pub logins: Vec<Option<i64>>,
    /// The groups that they are directly in, from after the given one.
    pub groups: Vec<Group>,
    /// Whether there are others after these.
    pub more: bool,
}

/// Why nothing is shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotShown {
    /// The provider hasn't read what it stores.
    Start,
    /// There is no tree to decide on.
    Tree,
    /// The PDP gives no answer. It isn't an error of the interface, but of
    /// the whole call.
    NoDecision,
    /// Policy doesn't allow it. Likewise.
    Denied,
    /// Whoever asks is no person.
    NotAPerson,
}

impl From<NotReady> for NotShown {
    fn from(why: NotReady) -> Self {
        match why {
            NotReady::Start => Self::Start,
            NotReady::Tree => Self::Tree,
        }
    }
}

impl<O: Outside> Provider<O> {
    /// `logins`: the open ones after that number, in the order in which they
    /// were opened, and what to ask with for the next page.
    pub fn logins(
        &mut self,
        caller: &ObjectId,
        after: u64,
    ) -> Result<(Vec<OpenLogin>, Option<u64>), NotShown> {
        self.asks(caller, actions::LOGINS)?;
        self.end_the_inactive().map_err(|_| NotShown::Tree)?;
        let now = self.outside.now();
        self.logins.prune(now);
        let all = self.logins.all().filter(|login| login.serial > after);
        let page: Vec<Login> = all.copied().take(PAGE + 1).collect();
        let more = page.len() > PAGE;
        let mut logins = Vec::with_capacity(page.len().min(PAGE));
        let mut last = after;
        for login in page.iter().take(PAGE) {
            last = login.serial;
            logins.push(OpenLogin {
                person: login.person,
                name: self.shown_name(&login.person)?,
                since: login.since,
            });
        }
        Ok((logins, more.then_some(last)))
    }

    /// `accounts`: those after that person, by ascending ID, and whether there
    /// are others after these. Who was removed is in no list.
    pub fn accounts(
        &mut self,
        caller: &ObjectId,
        after: Option<&ObjectId>,
    ) -> Result<(Vec<Account>, bool), NotShown> {
        self.asks(caller, actions::ACCOUNTS)?;
        let tree = self.tree()?;
        let mut accounts = Vec::new();
        let mut more = false;
        look::walk(tree.records, after, &mut |person, entry| {
            let Entry::Principal(record) = entry else {
                return ControlFlow::Continue(());
            };
            if record.kind != PrincipalKind::PERSON {
                return ControlFlow::Continue(());
            }
            if accounts.len() >= PAGE {
                more = true;
                return ControlFlow::Break(());
            }
            let row = self.rows.person(&person).map(|(_, row)| row);
            accounts.push(Account {
                person,
                name: record.name.as_deref().map(String::from),
                state: account_state(record.state, row),
            });
            ControlFlow::Continue(())
        })
        .map_err(|_| NotShown::Tree)?;
        Ok((accounts, more))
    }

    /// `me`: about the caller alone. `after` is a group's, for the next page
    /// of those.
    pub fn me(&mut self, caller: &ObjectId, after: Option<&ObjectId>) -> Result<Me, NotShown> {
        self.asks(caller, actions::ME)?;
        let now = self.outside.now();
        self.logins.prune(now);
        let tree = self.tree()?;
        let At::Person(record, _) = look::at(tree.records, caller).map_err(|_| NotShown::Tree)?
        else {
            return Err(NotShown::NotAPerson);
        };
        let mut ids: Vec<_> = record.groups.iter().map(ObjectId::from_octets).collect();
        ids.sort_unstable();
        ids.retain(|id| after.is_none_or(|after| id > after));
        let more = ids.len() > GROUPS_PAGE;
        let mut groups = Vec::new();
        for group in ids.into_iter().take(GROUPS_PAGE) {
            // One that was removed isn't shown. Nobody is in it any more.
            if let At::Group(record, _) =
                look::at(tree.records, &group).map_err(|_| NotShown::Tree)?
            {
                let name = String::from(&*record.name);
                groups.push(Group { group, name });
            }
        }
        Ok(Me {
            person: *caller,
            name: record.name.as_deref().map(String::from),
            logins: self.logins.of(caller).map(|login| login.since).collect(),
            groups,
            more,
        })
    }

    /// Whether the PDP lets somebody do this.
    fn asks(&mut self, who: &ObjectId, action: &'static str) -> Result<(), NotShown> {
        let until = self.outside.now().after(CALL_LIMIT);
        self.ready(until)?;
        let question = Question {
            who: *who,
            action,
            min_epoch: self.tree()?.epoch,
        };
        match self.outside.may(&question, until) {
            Ok(true) => Ok(()),
            Ok(false) => Err(NotShown::Denied),
            Err(NoAnswer) => {
                self.outside.note(Note::Trouble(Trouble::Policy));
                Err(NotShown::NoDecision)
            }
        }
    }

    fn shown_name(&self, person: &ObjectId) -> Result<Option<String>, NotShown> {
        look::name(self.tree()?.records, person).map_err(|_| NotShown::Tree)
    }
}

/// How an account stands: by the tree, and by whether there is something to
/// log in with.
fn account_state(state: PrincipalState, row: Option<&Person>) -> AccountState {
    match state {
        PrincipalState::ACTIVE if row.is_some_and(|row| row.passphrase.is_some()) => {
            AccountState::ACTIVE
        }
        PrincipalState::ACTIVE => AccountState::WAITING,
        // A state that this version doesn't know lets nobody log in.
        _ => AccountState::SUSPENDED,
    }
}
