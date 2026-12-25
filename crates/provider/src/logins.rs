// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The open logins (ADR 0099, rule 21, proposed). **They are in memory
//! alone,** so all of them end when the provider starts again.

use alloc::{collections::VecDeque, vec::Vec};

use aspis_interfaces::aspis::login::v1::types::Ending;
use aspis_object_id::ObjectId;
use aspis_tree_replica::Time;

use crate::numbers::{ENDED, LOGIN_S, LOGINS, OWN_LOGINS, SECOND};

/// An open login.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Login {
    /// The random number that the program has for it.
    pub(crate) number: u64,
    /// Its place in the order in which they were opened, from 1 on. **It is no
    /// secret,** so a list may name it.
    pub serial: u64,
    /// The session of the program that opened it.
    pub client: u64,
    /// Whose it is.
    pub person: ObjectId,
    /// When the passphrase was last typed.
    pub typed: Time,
    /// The date when it was opened, if there was one.
    pub since: Option<i64>,
}

impl Login {
    /// When it is over.
    pub fn ends(&self) -> Time {
        self.typed.after(LOGIN_S * SECOND)
    }
}

/// All of them, and why the last ones that are over ended.
#[derive(Debug, Default)]
pub(crate) struct Logins {
    /// In the order in which they were opened.
    open: Vec<Login>,
    ended: VecDeque<(u64, u64, Ending)>,
    last: u64,
}

impl Logins {
    pub const fn new() -> Self {
        Self {
            open: Vec::new(),
            ended: VecDeque::new(),
            last: 0,
        }
    }

    /// Whether there is room for one more, whosever it is.
    pub fn has_room(&self) -> bool {
        self.open.len() < LOGINS
    }

    /// Whether this person may have one more.
    pub fn has_room_for(&self, person: &ObjectId) -> bool {
        self.of(person).count() < OWN_LOGINS
    }

    /// Whether a new one may have this number.
    pub fn is_free(&self, number: u64) -> bool {
        number != 0
            && self.open.iter().all(|login| login.number != number)
            && self.ended.iter().all(|(ended, ..)| *ended != number)
    }

    /// Opens one. There is room for it, and its number is free.
    pub fn open(
        &mut self,
        number: u64,
        client: u64,
        person: ObjectId,
        typed: Time,
        since: Option<i64>,
    ) {
        self.last += 1;
        self.open.push(Login {
            number,
            serial: self.last,
            client,
            person,
            typed,
            since,
        });
    }

    /// The program's login with this number, or why there is none.
    pub fn get(&mut self, client: u64, number: u64, now: Time) -> Result<Login, Ending> {
        self.prune(now);
        let mut open = self.open.iter();
        if let Some(login) = open.find(|l| l.number == number && l.client == client) {
            return Ok(*login);
        }
        let mut ended = self.ended.iter();
        let why = ended.find(|(n, c, _)| (*n, *c) == (number, client));
        Err(why.map_or(Ending::UNKNOWN, |(.., why)| *why))
    }

    /// Everybody's, in the order in which they were opened.
    pub fn all(&self) -> impl Iterator<Item = &Login> {
        self.open.iter()
    }

    /// Somebody's.
    pub fn of(&self, person: &ObjectId) -> impl Iterator<Item = &Login> {
        self.open.iter().filter(move |l| l.person == *person)
    }

    /// Everybody who has one, each once.
    pub fn people(&self) -> Vec<ObjectId> {
        let mut people: Vec<_> = self.open.iter().map(|login| login.person).collect();
        people.sort_unstable();
        people.dedup();
        people
    }

    /// Ends those that are too old.
    pub fn prune(&mut self, now: Time) {
        self.end_where(Some(Ending::TOO_OLD), |login| now >= login.ends());
    }

    /// Ends somebody's, but for one.
    pub fn end(&mut self, person: &ObjectId, why: Ending, but: Option<u64>) {
        self.end_where(Some(why), |login| {
            login.person == *person && Some(login.number) != but
        });
    }

    /// Ends one that its program doesn't want any more. Nobody asks why.
    pub fn log_out(&mut self, client: u64, number: u64) {
        self.end_where(None, |l| l.client == client && l.number == number);
    }

    /// Ends all those of a program that is gone, and forgets it.
    pub fn gone(&mut self, client: u64) {
        self.end_where(None, |login| login.client == client);
        self.ended.retain(|(_, of, _)| *of != client);
    }

    /// Its passphrase was typed again.
    pub fn typed_again(&mut self, number: u64, now: Time) {
        for login in self.open.iter_mut().filter(|l| l.number == number) {
            login.typed = now;
        }
    }

    fn end_where(&mut self, why: Option<Ending>, is_over: impl Fn(&Login) -> bool) {
        let ended = &mut self.ended;
        self.open.retain(|login| {
            let is_over = is_over(login);
            if let (true, Some(why)) = (is_over, why) {
                if ended.len() >= ENDED {
                    ended.pop_front();
                }
                ended.push_back((login.number, login.client, why));
            }
            !is_over
        });
    }
}
