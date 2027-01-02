// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a person proves who they are: `log_in`, `first_passphrase` and
//! `change_passphrase` of `aspis.login/1`, and `confirm_time` (ADR 0099, rules
//! 15 to 18 and 20).
//!
//! **A try is counted before it is checked.** So no crash hides a try whose
//! result somebody saw. One that turns out right is taken back in a second
//! change, and a crash between the two counts one try too many. So does a store
//! that fails between them, and then the answer is [`Refused::Unfinished`].
//! **[`Refused::NotNow`] says that nothing was changed, and that is always so.**
//!
//! **Whoever fails learns nothing more.** A name that nobody has, a person who
//! has no passphrase and a wrong passphrase take the same calls in the same
//! order, the same work and the same writes, and get the same answer. There is
//! one difference in the work: a hash with an older, lower cost takes less
//! time, until that person logs in again. **What makes a name wait is a count
//! that a good login doesn't lower** ([`waits`](crate::waits)), so the seconds
//! in the answer tell nothing either. They tell of two things: whoever has
//! tried a name sees its count begin anew when an account with it is made or
//! removed, and when 32 other names have pushed it out.
//!
//! **What is typed isn't copied,** but where a function that clears its copy
//! needs one. Whoever hands it in clears it.

use alloc::{boxed::Box, string::String};

use aspis_ceremony::code::Code;
use aspis_crypto::{Zeroizing, argon2::Memory};
use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor, Weakness};
use aspis_object_id::{ObjectId, well_known};
use aspis_seal::SealCost;
use aspis_tree::record::PrincipalState;
use subtle::{Choice, ConstantTimeEq};

use crate::{
    logins::Login,
    look,
    numbers::{NAME, PAD},
    outside::{Clock, Date, NoAnswer, NoMemory, NotConfirmed, Note, Outside, Trouble},
    passphrase::{Hashed, Salt, check_new},
    rows::{PAD_SLOT, Person, Slot, UnknownName},
    service::{CALL_LIMIT, Caller, NotReady, NotStored, Provider},
    waits::{Count, seconds},
};

/// An ID that no person has: the key service's.
const NOBODY: ObjectId = well_known::key_service();

/// A login that has begun, as `opened` of the interface.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Opened {
    /// Its number, for the other methods. The program keeps it to itself.
    pub login: u64,
    /// Who it is.
    pub person: ObjectId,
    /// Their name.
    pub name: String,
    /// Wrong tries with this name since the last good login.
    pub wrong_tries: u32,
    /// The code that was used for this login.
    pub new_code: Option<NewCode>,
    /// The node has no date.
    pub no_date: bool,
    /// There if this person may confirm one.
    pub ask: Option<Clock>,
}

/// Who made a code.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewCode {
    /// None if it was the realm ceremony.
    pub by: Option<ObjectId>,
    /// Their name, if they are still there and have one.
    pub name: Option<String>,
    /// When, if there was a date.
    pub made: Option<i64>,
}

/// Why something at the login pad is refused: the errors of `aspis.login/1`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Not at the moment. Nothing was changed, and no try was counted.
    NotNow(WaitsFor),
    /// It failed after it had begun. No login was opened, the try may still
    /// count, and nobody knows whether a new passphrase was stored.
    Unfinished,
    /// The name or its proof is wrong. The next try is checked after so many
    /// seconds.
    Wrong(u32),
    /// There were too many wrong tries, and this one wasn't checked.
    Wait(u32),
    /// The account is suspended.
    Suspended,
    /// The realm's keys are locked.
    Restored,
    /// The new passphrase can't be taken.
    BadPassphrase(Weakness),
    /// The code is right, and was used.
    CodeUsed,
    /// The code is right, and too old.
    CodeEnded,
    /// The login is over.
    Ended(Ending),
    /// There is no date for a token.
    NoDate,
    /// Only an active administrator may.
    NotAdministrator,
    /// The time is before the time service was built.
    BeforeBuild(Date),
    /// It is before one that the node had already.
    BeforeFloor(Date),
    /// The hardware clock has moved. It says this now.
    ClockMoved(Clock),
    /// The scopes have the wrong form, or a token with them would be good for
    /// no bind.
    BadScopes,
    /// The octets aren't a key, or are the realm's own.
    BadKey,
    /// The caller may not act for a person.
    NotAProgram,
    /// The caller's own time for this was over, and it had given up. Nothing
    /// was changed, and the try was taken back. The call protocol says it, and
    /// not `aspis.login/1`.
    Late,
}

impl From<NotReady> for Refused {
    fn from(why: NotReady) -> Self {
        Self::NotNow(match why {
            NotReady::Start => WaitsFor::START,
            NotReady::Tree => WaitsFor::TREE,
        })
    }
}

impl From<NoAnswer> for Refused {
    fn from(_: NoAnswer) -> Self {
        Self::NotNow(WaitsFor::RANDOM)
    }
}

/// Why somebody whose proof was right gets nothing.
enum Not {
    /// They are suspended. The try was taken back.
    Suspended,
    /// They were removed in the meantime. The try still counts.
    Removed,
    /// This, for whoever asks.
    Refused(Refused),
}

/// Whose count a try goes to, and what it was before.
struct Try {
    slot: usize,
    /// None if nobody has the name, or the provider knows nothing of them.
    person: Option<Box<Person>>,
    /// What the slot has before the try.
    before: Slot,
    /// What makes this name wait, before the try.
    count: Count,
    /// The same for the pad.
    pad: Count,
    /// Wrong tries with this name before, as the person hears of them.
    wrong: u32,
}

impl<O: Outside> Provider<O> {
    /// `log_in`: a person's name and passphrase, as they were typed.
    pub fn log_in(
        &mut self,
        caller: &Caller,
        name: &str,
        passphrase: &str,
    ) -> Result<Opened, Refused> {
        self.may_check()?;
        let (a_try, made_up) = self.whose(name)?;
        self.has_waited(&a_try)?;
        if !self.logins.has_room() {
            return Err(Refused::NotNow(WaitsFor::LOGINS));
        }
        let number = self.number()?;
        let new_salt = self.salt()?;
        // What is checked against: their own hash, or one that nothing has.
        let person = a_try.person.as_deref();
        let stored = person.and_then(|person| person.passphrase.clone());
        let (salt, cost) = match &stored {
            Some(hashed) => (hashed.salt, hashed.cost),
            None => (made_up, self.cost),
        };
        let mut memory = self.memory(larger(self.cost, cost))?;
        self.count(&a_try)?;
        let hash = self.derive(&a_try, passphrase, &salt, cost, &mut memory)?;
        let is_right = match &stored {
            Some(hashed) => hashed.is(&hash),
            None => Choice::from(0),
        };
        if !bool::from(is_right) {
            return Err(self.wrong(&a_try));
        }
        let mut person = self.may_log_in(&a_try)?;
        if (stored.as_ref()).is_some_and(|stored| stored.is_cheaper_than(self.cost)) {
            let (salt, cost) = (new_salt, self.cost);
            let hash = self.derive(&a_try, passphrase, &salt, cost, &mut memory)?;
            person.passphrase = Some(Hashed { salt, hash, cost });
        }
        drop(memory);
        let opened = self.open(caller, &a_try, person, number)?;
        let note = Note::LoggedIn(opened.person, opened.wrong_tries);
        self.outside.note(note);
        Ok(opened)
    }

    /// `first_passphrase`: a person's name, their code, and the passphrase
    /// that they choose.
    pub fn first_passphrase(
        &mut self,
        caller: &Caller,
        name: &str,
        code: &str,
        passphrase: &str,
    ) -> Result<Opened, Refused> {
        check_new(passphrase).map_err(Refused::BadPassphrase)?;
        self.may_check()?;
        let (a_try, _) = self.whose(name)?;
        self.has_waited(&a_try)?;
        if !self.logins.has_room() {
            return Err(Refused::NotNow(WaitsFor::LOGINS));
        }
        let number = self.number()?;
        let (salt, cost) = (self.salt()?, self.cost);
        let mut memory = self.memory(cost)?;
        self.count(&a_try)?;
        // The new passphrase is hashed for everybody, before the code is
        // looked at. So this takes the same work whether the code is right.
        let hash = self.derive(&a_try, passphrase, &salt, cost, &mut memory)?;
        drop(memory);
        let stored = a_try.person.as_deref().and_then(|p| p.code.clone());
        let whose = a_try.person.as_deref().map_or(NOBODY, |p| p.id);
        let typed = Code::read(code.as_bytes()).map(|code| Zeroizing::new(code.hash(&whose)));
        let is_right = match (&stored, &typed) {
            (Some(stored), Some(typed)) => stored.hash.ct_eq(&typed[..]),
            _ => Choice::from(0),
        };
        let (true, Some(mut code)) = (bool::from(is_right), stored) else {
            return Err(self.wrong(&a_try));
        };
        let mut person = self.may_log_in(&a_try)?;
        // Only now, since the code was right, is anything said about it.
        if code.used {
            self.take_back(&a_try)?;
            self.outside.note(Note::CodeCameAgain(person.id));
            return Err(Refused::CodeUsed);
        }
        if code.ends.is_some() {
            let Some(date) = self.date() else {
                self.take_back(&a_try)?;
                return Err(Refused::NotNow(WaitsFor::TIME));
            };
            if code.is_over(date) {
                // It never works again, also if the date goes back.
                code.end();
                person.code = Some(code);
                let done = self.finish(&a_try, person);
                done.map_err(|_| Refused::Unfinished)?;
                return Err(Refused::CodeEnded);
            }
        }
        code.used = true;
        let new_code = NewCode {
            by: code.by,
            name: self.name_of(code.by.as_ref()),
            made: code.made,
        };
        person.code = Some(code);
        person.passphrase = Some(Hashed { salt, hash, cost });
        let mut opened = self.open(caller, &a_try, person, number)?;
        opened.new_code = Some(new_code);
        let note = Note::CodeUsed(opened.person, opened.wrong_tries);
        self.outside.note(note);
        Ok(opened)
    }

    /// `change_passphrase` of whoever is logged in.
    pub fn change_passphrase(
        &mut self,
        caller: &Caller,
        login: u64,
        old: &str,
        new: &str,
    ) -> Result<(), Refused> {
        check_new(new).map_err(Refused::BadPassphrase)?;
        let login = self.login(caller, login)?;
        self.is_not_restored()?;
        let row = self.rows.person(&login.person);
        let Some((slot, person)) = row.map(|(n, person)| (n, person.clone())) else {
            return Err(Refused::Ended(Ending::PERSON));
        };
        let Some(stored) = person.passphrase.clone() else {
            return Err(Refused::Ended(Ending::REPLACED));
        };
        let a_try = self.try_of(slot, person);
        self.has_waited(&a_try)?;
        let salt = self.salt()?;
        let mut memory = self.memory(larger(self.cost, stored.cost))?;
        self.count(&a_try)?;
        let hash = self.derive(&a_try, old, &stored.salt, stored.cost, &mut memory)?;
        if !bool::from(stored.is(&hash)) {
            return Err(self.wrong(&a_try));
        }
        let mut person = match self.still_there(&a_try) {
            Ok(person) => person,
            Err(Not::Refused(why)) => return Err(why),
            // They have an open login, and no right to one any more.
            Err(gone) => {
                self.logins.end(&login.person, Ending::PERSON, None);
                if let Not::Removed = gone {
                    self.take_back(&a_try)?;
                }
                return Err(Refused::Ended(Ending::PERSON));
            }
        };
        let cost = self.cost;
        let hash = self.derive(&a_try, new, &salt, cost, &mut memory)?;
        drop(memory);
        self.is_awaited(caller, &a_try)?;
        person.passphrase = Some(Hashed { salt, hash, cost });
        // The next login still tells of the wrong tries before this one.
        person.wrong_tries = a_try.wrong;
        let id = person.id;
        let done = self.finish(&a_try, person);
        // If nobody knows, the passphrase may be the new one.
        if done != Err(NotStored::No) {
            (self.logins).end(&id, Ending::REPLACED, Some(login.number));
        }
        done.map_err(|_| Refused::Unfinished)?;
        let now = self.outside.now();
        self.logins.typed_again(login.number, now);
        self.outside.note(Note::PassphraseChanged(id));
        Ok(())
    }

    /// `log_out`. One that is over already is no error.
    pub fn log_out(&mut self, caller: &Caller, login: u64) {
        self.logins.log_out(caller.client, login);
    }

    /// The program's session is over, so its logins are too.
    pub fn gone(&mut self, client: u64) {
        self.logins.gone(client);
    }

    /// `confirm_time`: the administrator who is logged in vouches that it was
    /// `time` at the count `at`. **`go_back` is what they answered to a
    /// question of its own.**
    pub fn confirm_time(
        &mut self,
        caller: &Caller,
        login: u64,
        time: Date,
        at: u64,
        go_back: bool,
    ) -> Result<(), Refused> {
        let person = self.login(caller, login)?.person;
        let tree = self.tree()?;
        if !look::is_administrator(tree.records, &person).map_err(|_| NotReady::Tree)? {
            return Err(Refused::NotAdministrator);
        }
        // **The mark comes first:** a crash after the date went back must not
        // leave a provider that signs with the same key.
        let was_marked = self.needs_new_key();
        if go_back {
            self.mark().map_err(|why| match why {
                NotStored::No => Refused::NotNow(WaitsFor::STORAGE),
                NotStored::Unknown => Refused::Unfinished,
            })?;
        }
        let until = self.outside.now().after(CALL_LIMIT);
        let done = self.outside.confirm(time, at, go_back, until);
        let is_unchanged = !matches!(done, Ok(()) | Err(NotConfirmed::Unknown));
        if go_back && !was_marked && is_unchanged {
            // Nothing went back. If this can't be stored, there is another key
            // for nothing.
            let _ = self.unmark();
        }
        let no_time = Refused::NotNow(WaitsFor::TIME);
        match done {
            Ok(()) => {
                self.outside.note(Note::TimeConfirmed(person, go_back));
                Ok(())
            }
            Err(NotConfirmed::BeforeBuild(build)) => Err(Refused::BeforeBuild(build)),
            Err(NotConfirmed::BeforeFloor(floor)) => Err(Refused::BeforeFloor(floor)),
            Err(NotConfirmed::Moved) => match self.outside.clock() {
                Ok(clock) => Err(Refused::ClockMoved(clock)),
                Err(NoAnswer) => Err(no_time),
            },
            Err(why @ (NotConfirmed::NotNow | NotConfirmed::Unknown)) => {
                self.outside.note(Note::Trouble(Trouble::TimeService));
                Err(match why {
                    NotConfirmed::Unknown => Refused::Unfinished,
                    _ => no_time,
                })
            }
        }
    }

    // ---- Before a try -----------------------------------------------------------

    /// Whether anybody's passphrase may be checked now.
    fn may_check(&mut self) -> Result<(), Refused> {
        let now = self.outside.now();
        if let Err(why) = self.ready(now.after(CALL_LIMIT)) {
            // A disk that was moved gives no tree, and that is no reason to
            // wait: a person has to do something.
            return Err(match self.outside.is_restored() {
                Ok(true) => Refused::Restored,
                _ => why.into(),
            });
        }
        self.logins.prune(now);
        self.is_not_restored()
    }

    pub(crate) fn is_not_restored(&mut self) -> Result<(), Refused> {
        match self.outside.is_restored() {
            Ok(false) => Ok(()),
            Ok(true) => Err(Refused::Restored),
            Err(NoAnswer) => {
                self.outside.note(Note::Trouble(Trouble::Keys));
                Err(Refused::NotNow(WaitsFor::KEYS))
            }
        }
    }

    /// The caller's login, whose person is active. One whose person isn't ends
    /// here.
    pub(crate) fn login(&mut self, caller: &Caller, login: u64) -> Result<Login, Refused> {
        let now = self.outside.now();
        self.ready(now.after(CALL_LIMIT))?;
        let now = self.outside.now();
        let login = (self.logins.get(caller.client, login, now)).map_err(Refused::Ended)?;
        let tree = self.tree()?;
        if !look::is_active(tree.records, &login.person).map_err(|_| NotReady::Tree)? {
            self.logins.end(&login.person, Ending::PERSON, None);
            return Err(Refused::Ended(Ending::PERSON));
        }
        Ok(login)
    }

    /// Whom a typed name means, and the salt for one that nobody has. The
    /// steps are the same for every name.
    fn whose(&mut self, name: &str) -> Result<(Try, Salt), Refused> {
        let tree = self.tree()?;
        let found = look::person_named(tree.records, name.as_bytes());
        let found = found.map_err(|_| NotReady::Tree)?;
        let typed = self.typed(name.as_bytes());
        let id = found.map_or(NOBODY, |(id, _)| id);
        let row = self.rows.person(&id).map(|(n, row)| (n, row.clone()));
        let (n, unknown, highest) = self.rows.unknown(&typed.name);
        let wrong = unknown.map_or(0, |row| row.wrong_tries);
        let now = self.outside.now();
        let a_try = match row {
            Some((slot, person)) => self.try_of(slot, person),
            None => Try {
                slot: n,
                person: None,
                before: Slot::Unknown(UnknownName {
                    name: typed.name,
                    wrong_tries: wrong,
                    turn: highest.saturating_add(1),
                }),
                // The slot may still be another name's.
                count: match unknown {
                    Some(_) => self.count_of(n),
                    None => Count::stored(0, now),
                },
                pad: self.count_of(PAD_SLOT),
                wrong,
            },
        };
        Ok((a_try, typed.salt))
    }

    fn try_of(&self, slot: usize, person: Person) -> Try {
        Try {
            slot,
            before: Slot::Person(Box::new(person.clone())),
            wrong: person.wrong_tries,
            person: Some(Box::new(person)),
            count: self.count_of(slot),
            pad: self.count_of(PAD_SLOT),
        }
    }

    /// Whether the waits of this name and of the pad are over. Nothing is
    /// written, and the try doesn't count.
    fn has_waited(&mut self, a_try: &Try) -> Result<(), Refused> {
        match self.wait(a_try.count, a_try.pad) {
            0 => Ok(()),
            left => Err(Refused::Wait(left)),
        }
    }

    /// What is left to wait, in seconds.
    fn wait(&mut self, name: Count, pad: Count) -> u32 {
        let now = self.outside.now();
        seconds(name.left(&NAME, now).max(pad.left(&PAD, now)))
    }

    // ---- The try ------------------------------------------------------------------

    /// Random octets, or why not.
    pub(crate) fn random<const N: usize>(&mut self) -> Result<Zeroizing<[u8; N]>, NoAnswer> {
        let mut octets = Zeroizing::new([0; N]);
        // All zeros are an entropy service that doesn't work.
        if self.outside.random(&mut octets[..]).is_err() || *octets == [0; N] {
            self.outside.note(Note::Trouble(Trouble::Entropy));
            return Err(NoAnswer);
        }
        Ok(octets)
    }

    fn number(&mut self) -> Result<u64, NoAnswer> {
        let number = u64::from_ne_bytes(*self.random()?);
        if self.logins.is_free(number) {
            Ok(number)
        } else {
            Err(NoAnswer)
        }
    }

    fn salt(&mut self) -> Result<Salt, NoAnswer> {
        Ok(*self.random()?)
    }

    fn memory(&mut self, cost: SealCost) -> Result<Memory, Refused> {
        self.outside.reserve(cost).map_err(|NoMemory| {
            self.outside.note(Note::Trouble(Trouble::Memory));
            Refused::NotNow(WaitsFor::MEMORY)
        })
    }

    /// **Counts the try, for the name and for the pad, in one change.** Only
    /// then is anything checked.
    fn count(&mut self, a_try: &Try) -> Result<(), Refused> {
        let now = self.outside.now();
        let (count, pad) = (a_try.count.and_one(now), a_try.pad.and_one(now));
        let mut counted = a_try.before.clone().with_wait_tries(count.wrong());
        if let Slot::Person(person) = &mut counted {
            person.wrong_tries = a_try.wrong.saturating_add(1);
        }
        let stored = self.store([(a_try.slot, counted), self.pad_with(pad)]);
        stored.map_err(|why| match why {
            NotStored::No => Refused::NotNow(WaitsFor::STORAGE),
            NotStored::Unknown => Refused::Unfinished,
        })?;
        self.set_count(a_try.slot, count);
        self.set_count(PAD_SLOT, pad);
        Ok(())
    }

    /// Hashes what was typed. It fails only if the library has a fault, and
    /// then the try stays counted.
    fn derive(
        &mut self,
        a_try: &Try,
        typed: &str,
        salt: &Salt,
        cost: SealCost,
        memory: &mut Memory,
    ) -> Result<Zeroizing<[u8; 32]>, Refused> {
        let hash = (self.outside).derive(typed.as_bytes(), salt, cost, memory);
        hash.map_err(|_| {
            self.wait_from_now(a_try);
            self.outside.note(Note::Trouble(Trouble::Memory));
            Refused::Unfinished
        })
    }

    /// The answer to a wrong try. The wait begins now, not when it was
    /// counted.
    fn wrong(&mut self, a_try: &Try) -> Refused {
        self.wait_from_now(a_try);
        let wrong = a_try.wrong.saturating_add(1);
        let who = a_try.person.as_deref().map(|person| person.id);
        self.outside.note(Note::Wrong(who, wrong));
        Refused::Wrong(self.wait(self.count_of(a_try.slot), self.count_of(PAD_SLOT)))
    }

    fn wait_from_now(&mut self, a_try: &Try) {
        let now = self.outside.now();
        for n in [a_try.slot, PAD_SLOT] {
            self.set_count(n, self.count_of(n).from_now(now));
        }
    }

    /// The proof was right. Whether the person may still log in, as the pad
    /// hears it.
    fn may_log_in(&mut self, a_try: &Try) -> Result<Person, Refused> {
        self.still_there(a_try).map_err(|why| match why {
            Not::Suspended => Refused::Suspended,
            // As with a name that nobody has.
            Not::Removed => self.wrong(a_try),
            Not::Refused(why) => why,
        })
    }

    /// The proof was right. Whether the person is still active: the tree may
    /// have changed since.
    fn still_there(&mut self, a_try: &Try) -> Result<Person, Not> {
        let Some(person) = a_try.person.as_deref() else {
            return Err(Not::Removed);
        };
        let until = self.outside.now().after(CALL_LIMIT);
        let state = match self.ready(until).and_then(|()| self.tree()) {
            Ok(tree) => look::state(tree.records, &person.id).map_err(|_| NotReady::Tree),
            Err(why) => Err(why),
        };
        match state {
            Ok(Some(PrincipalState::ACTIVE)) => Ok(person.clone()),
            Ok(Some(_)) => {
                self.take_back(a_try).map_err(Not::Refused)?;
                Err(Not::Suspended)
            }
            Ok(None) => Err(Not::Removed),
            Err(why) => {
                self.take_back(a_try).map_err(Not::Refused)?;
                Err(Not::Refused(why.into()))
            }
        }
    }

    /// Whether the caller's time is over.
    fn is_late(&mut self, caller: &Caller) -> bool {
        let now = self.outside.now();
        caller.until.is_some_and(|until| now >= until)
    }

    /// The proof was right. If nobody waits for the answer any more, the try is
    /// taken back, and nothing comes of it. **A wrong one counts all the same,**
    /// or somebody who never waits could try for nothing.
    fn is_awaited(&mut self, caller: &Caller, a_try: &Try) -> Result<(), Refused> {
        if self.is_late(caller) {
            self.take_back(a_try)?;
            return Err(Refused::Late);
        }
        Ok(())
    }

    /// Takes a try back that was right, and that opens no login. If that can't
    /// be stored, it still counts.
    fn take_back(&mut self, a_try: &Try) -> Result<(), Refused> {
        let done = self.leave_behind(a_try, a_try.before.clone(), None);
        done.map_err(|_| Refused::Unfinished)
    }

    /// Stores what a good try changes, and takes the try off the pad's count.
    fn finish(&mut self, a_try: &Try, person: Person) -> Result<(), NotStored> {
        self.leave_behind(a_try, Slot::Person(Box::new(person)), None)
    }

    /// Stores what a try that was right leaves in its slot. **Both counts are
    /// what they were before it, and no lower.** With `login`, the date of a
    /// good login, the pad has that too, unless it has a higher one.
    fn leave_behind(
        &mut self,
        a_try: &Try,
        slot: Slot,
        login: Option<i64>,
    ) -> Result<(), NotStored> {
        let now = self.outside.now();
        let (count, pad) = (a_try.count.fallen(now), a_try.pad.fallen(now));
        let slot = slot.with_wait_tries(count.wrong());
        let (n, mut pad_slot) = self.pad_with(pad);
        if let Slot::Pad(pad) = &mut pad_slot {
            pad.last_login = pad.last_login.max(login);
        }
        self.store([(a_try.slot, slot), (n, pad_slot)])?;
        self.set_count(a_try.slot, count);
        self.set_count(PAD_SLOT, pad);
        Ok(())
    }

    /// Opens the login of somebody who proved who they are. **None is opened
    /// that the caller doesn't wait for any more:** nobody would have its number,
    /// so it would take one of the person's places for a day.
    fn open(
        &mut self,
        caller: &Caller,
        a_try: &Try,
        mut person: Person,
        number: u64,
    ) -> Result<Opened, Refused> {
        person.pending = false;
        person.wrong_tries = 0;
        person.told = a_try.wrong;
        let id = person.id;
        self.is_awaited(caller, a_try)?;
        if !self.logins.has_room_for(&id) {
            self.take_back(a_try)?;
            return Err(Refused::NotNow(WaitsFor::LOGINS));
        }
        let date = self.date();
        let done = self.leave_behind(a_try, Slot::Person(Box::new(person)), date);
        done.map_err(|_| Refused::Unfinished)?;
        // It is stored that the try was right, and maybe a new passphrase too.
        if self.is_late(caller) {
            return Err(Refused::Unfinished);
        }
        let now = self.outside.now();
        self.logins.open(number, caller.client, id, now, date);
        let ask = match date {
            Some(_) => None,
            None => self.question_of_time(&id),
        };
        Ok(Opened {
            login: number,
            person: id,
            name: self.name_of(Some(&id)).unwrap_or_default(),
            wrong_tries: a_try.wrong,
            new_code: None,
            no_date: date.is_none(),
            ask,
        })
    }

    /// What the clock says, if this person may say whether that is right.
    fn question_of_time(&mut self, person: &ObjectId) -> Option<Clock> {
        let tree = self.outside.tree()?;
        if look::is_administrator(tree.records, person) != Ok(true) {
            return None;
        }
        let clock = self.outside.clock();
        if clock.is_err() {
            self.outside.note(Note::Trouble(Trouble::TimeService));
        }
        clock.ok()
    }

    /// Somebody's name, for an answer that can do without it.
    fn name_of(&self, id: Option<&ObjectId>) -> Option<String> {
        let tree = self.outside.tree()?;
        look::name(tree.records, id?).ok().flatten()
    }
}

/// The cost that takes more memory, or the first if both take the same.
fn larger(one: SealCost, other: SealCost) -> SealCost {
    if one.memory_kib() >= other.memory_kib() {
        one
    } else {
        other
    }
}
