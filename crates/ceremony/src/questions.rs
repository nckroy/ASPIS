// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the ceremony asks a person, and which answers count.
//!
//! [`ask`] takes what the ceremony has found ([`Look`]) and the answers on
//! its disk. It gives everything that is still to be asked, or a [`Plan`]
//! once nothing is. **It changes nothing,** and the ceremony makes, ends and
//! writes nothing before it has a plan.
//!
//! **An answer counts only for the facts that it was given for.** Each
//! question has a struct of facts, whose octets the ceremony logs and the
//! answer repeats. The two are compared as octets. So an answer for another
//! node, or one given before something changed, is no answer.
//!
//! All that can be asked is asked at once. Two questions name the realm, so
//! they wait for its name.
//!
//! **A [`Question`] prints itself in plain words,** with its facts, what
//! can't be undone and what the default is. The program logs that beside the
//! facts' octets.

mod text;

use alloc::{string::String, vec::Vec};

pub use aspis_interfaces::aspis::ceremony::record::v1::types::{KeyState, Purpose};
use aspis_interfaces::aspis::ceremony::record::v1::{consts, types};
use aspis_names::name::is_node_name;
use aspis_object_id::{ObjectId, Uuid};
use aspis_time::Date;
use aspis_x509::{NameError, RealmDomain};
use idl_rt::{
    view::{Array, Bytes, Seq, Str},
    wire::{EncodeCx, EncodeError, Writer},
};

use crate::{disk::encode, world::Network};

/// The rows of the key table.
pub const ROWS: usize = consts::MAX_ROWS as usize;
/// The keys that a new realm needs rows for: its two certificate
/// authorities' (CAs') and the tree's.
pub const NEW_KEYS: usize = 3;
/// The longest window that a time may be given as, in seconds.
pub const LONGEST_WINDOW: i64 = 3_600;

/// A row of the key table that isn't empty, as the key service lists it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Row {
    /// Its number.
    pub row: u8,
    /// Whether its key can be used.
    pub state: KeyState,
    /// The key, if the row shows it.
    pub key: Option<ObjectId>,
    /// What the key is for, if the row shows it.
    pub purpose: Option<Purpose>,
}

/// What the authorization service says of a realm on this node's disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Standing {
    /// There is none, and it is certain that there was none.
    NoRealm,
    /// There is this one.
    Realm(ObjectId),
    /// There is none now, and there may have been one.
    NotKnown,
}

/// What the ceremony has found before it asks.
#[derive(Clone, PartialEq, Debug)]
pub struct Look<'a> {
    /// The node's authority.
    pub node: Uuid,
    /// The authority that the node had before this one, if it had one.
    pub former: Option<Uuid>,
    /// Whether there is a realm.
    pub standing: Standing,
    /// The name that the node's identity is bound to already.
    pub bound: Option<RealmDomain>,
    /// Whether somebody vouched for the clock already.
    pub trusted: bool,
    /// The key table's rows that aren't empty.
    pub rows: &'a [Row],
    /// The SHA3-256 of the sectors for the root key's file
    /// ([`digest`](crate::disk::digest)), or None if they are zeros.
    pub root_file: Option<[u8; 32]>,
    /// The same of the recovery key's sector. Somebody may have moved the
    /// file elsewhere, and the key that opens it is still here.
    pub recovery_key: Option<[u8; 32]>,
    /// What public time servers have said of the clock.
    pub said: Said,
}

/// What public time servers have said, if the ceremony waited for them.
///
/// **It is never one of a question's facts.** It changes from start to start,
/// so an answer that repeated it would soon count no more.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Said {
    /// Nobody waited for them.
    NotAsked,
    /// They don't vouch for the clock, and this has become of asking them. It
    /// stands beside question 3.
    Only(Network),
    /// They vouch for the clock. So question 3 isn't asked, and an answer to
    /// it isn't used.
    Vouches,
}

/// A question, by its number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum Number {
    /// Which session is this?
    Session = 1,
    /// What is the realm called? It can never change.
    Name = 2,
    /// What time is it?
    Time = 3,
    /// Who is the first administrator?
    Administrator = 4,
    /// Which policy number?
    PolicyNumber = 5,
    /// May these leftover keys be destroyed? They may be the keys of a
    /// realm whose tree was lost.
    Leftovers = 6,
    /// May the root key that is saved on this disk be replaced, its file and
    /// its recovery key? Either may be another realm's only copy.
    RootFile = 7,
    /// Was there ever a realm on this node's disk? If a wrong no is given,
    /// the old tree stays on the disk for good, unread, with up to 49 MiB of
    /// room, and the leftover keys may be that realm's.
    Before = 8,
}

/// Something to ask.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Question {
    /// Which question it is.
    pub number: Number,
    /// The octets of its facts, which the answer must repeat.
    pub facts: Vec<u8>,
    /// What public time servers have said, for question 3 alone. It is no
    /// fact.
    pub said: Option<Network>,
    /// Why there is no answer yet.
    pub why: Why,
}

/// Why a question has no answer that counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// It wasn't answered.
    Missing,
    /// The answer is for other facts: another node's, or older ones.
    OtherFacts,
    /// The answer is for these facts, and can't be taken.
    Wrong(Wrong),
}

/// What is wrong with an answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrong {
    /// This session can't be held: a realm is founded where there is none,
    /// and a list needs one.
    Session,
    /// The name isn't one that a realm may have.
    Domain(NameError),
    /// The name was given in two ways.
    Again,
    /// The node is bound to another name already.
    Bound,
    /// The window ends before it begins, or is longer than an hour, or one
    /// of its ends is no date.
    Window,
    /// The clock is trusted already, and the window is no shorter than the
    /// offset, so it might be added twice.
    Offset,
    /// The first administrator's name isn't in the form of `node-name` (ADR
    /// 0078, rule 2).
    Administrator,
    /// Only yes is an answer.
    No,
    /// An authority is named exactly when there was a realm, and it isn't
    /// the one that the node has now.
    Authority,
}

/// Why the ceremony stops before it asks anything.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Stop {
    /// Even without the leftovers, the key table would have too few free
    /// rows. These are in the way, by number.
    NoRoom(Vec<u8>),
    /// The key service gave a table that can't be: too many rows, or one
    /// twice.
    Table,
}

/// What [`ask`] gives.
#[derive(Clone, PartialEq, Debug)]
pub enum Outcome {
    /// These are still to be asked, by number.
    Open(Vec<Question>),
    /// Nothing is.
    Ready(Plan),
}

/// What a person has decided.
#[derive(Clone, PartialEq, Debug)]
pub enum Plan {
    /// To found a realm.
    Found(Founding),
    /// To make a new revocation list with the saved root key.
    Crl(Vouched),
}

/// Who says what time it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Vouched {
    /// A person, with question 3's answer.
    Person(Time),
    /// Public time servers, to the time service.
    Servers,
}

/// How a realm is founded.
#[derive(Clone, PartialEq, Debug)]
pub struct Founding {
    /// The realm's name, for good.
    pub domain: RealmDomain,
    /// Who says what time it is.
    pub time: Vouched,
    /// The first administrator's name, in the form of `node-name`.
    pub administrator: String,
    /// Where the policy numbers come from.
    pub number: types::PolicyNumber,
    /// The keys to destroy first, by ascending row.
    pub leftovers: Vec<Row>,
    /// Whether the root key's file or its recovery key replaces one, which a
    /// person has agreed to.
    pub replaces_saved: bool,
    /// What the person says of an earlier realm, where the authorization
    /// service doesn't know.
    pub before: Option<Before>,
}

/// Whether there was a realm on the disk before.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Before {
    /// There never was one.
    Never,
    /// There was one, when the node had this authority.
    Under(Uuid),
}

/// Asks for what `look` needs and `answers` doesn't have.
pub fn ask(look: &Look<'_>, answers: Option<&types::Answers<'_>>) -> Result<Outcome, Stop> {
    let none = types::Answers {
        session: None,
        name: None,
        time: None,
        administrator: None,
        number: None,
        leftovers: None,
        file: None,
        before: None,
    };
    let mut asking = Asking {
        look,
        answers: answers.unwrap_or(&none),
        open: Vec::new(),
    };
    let plan = match look.standing {
        Standing::Realm(_) => asking.crl()?,
        Standing::NoRealm | Standing::NotKnown => asking.found()?,
    };
    asking.open.sort_by_key(|q| q.number);
    // Without a plan something is open.
    Ok(plan.map_or(Outcome::Open(asking.open), Outcome::Ready))
}

/// The questions so far.
struct Asking<'a, 'b> {
    look: &'a Look<'a>,
    answers: &'a types::Answers<'b>,
    /// Those with no answer that counts.
    open: Vec<Question>,
}

/// The one error in writing facts: something is out of its bounds, which
/// only a table can be.
fn written(facts: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>) -> Result<Vec<u8>, Stop> {
    let facts = encode(facts).ok_or(Stop::Table)?;
    Ok(facts.to_vec())
}

impl Asking<'_, '_> {
    /// A session with a new revocation list, for a realm that is there.
    fn crl(&mut self) -> Result<Option<Plan>, Stop> {
        let session = self.session(types::SessionKind::Crl)?;
        let time = self.time()?;
        Ok(session.and(time).map(Plan::Crl))
    }

    /// The founding of a realm.
    fn found(&mut self) -> Result<Option<Plan>, Stop> {
        let table = Table::of(self.look.rows)?;
        let blocking = table.blocking();
        if !blocking.is_empty() {
            return Err(Stop::NoRoom(blocking));
        }
        let session = self.session(types::SessionKind::Found)?;
        let domain = self.name()?;
        let time = self.time()?;
        // The name that the node is bound to is the realm's, answered or not.
        let named = domain.as_ref().or(self.look.bound.as_ref()).cloned();
        let (mut administrator, mut number) = (None, None);
        if let Some(domain) = &named {
            administrator = self.administrator(domain)?;
            number = self.policy_number(domain)?;
        }
        let leftovers = self.leftovers(&table)?;
        let file = self.root_file()?;
        let before = self.before()?;
        // Each `?` is of a question that is open.
        Ok((|| {
            session?;
            leftovers?;
            Some(Plan::Found(Founding {
                domain: domain?,
                time: time?,
                administrator: administrator?,
                number: number?,
                leftovers: table.leftovers,
                replaces_saved: file?,
                before: before?,
            }))
        })())
    }

    fn session(&mut self, kind: types::SessionKind) -> Result<Option<()>, Stop> {
        let (standing, realm) = match self.look.standing {
            Standing::NoRealm => (types::Standing::NoRealm, None),
            Standing::Realm(realm) => (types::Standing::Realm, Some(realm.octets())),
            Standing::NotKnown => (types::Standing::NotKnown, None),
        };
        let facts = types::SessionFacts {
            node: self.look.node.octets(),
            standing,
            realm,
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.session.as_ref();
        Ok(
            self.count(Number::Session, facts, given.map(|a| (&a.facts, a)), |a| {
                (a.kind == kind).then_some(()).ok_or(Wrong::Session)
            }),
        )
    }

    fn name(&mut self) -> Result<Option<RealmDomain>, Stop> {
        let bound = self.look.bound.as_ref();
        let facts = types::NameFacts {
            node: self.look.node.octets(),
            bound: bound.map(|domain| Str::Borrowed(domain.as_str())),
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.name.as_ref();
        Ok(
            self.count(Number::Name, facts, given.map(|a| (&a.facts, a)), |a| {
                if a.domain != a.again {
                    return Err(Wrong::Again);
                }
                let domain = RealmDomain::parse(&a.domain).map_err(Wrong::Domain)?;
                match bound {
                    Some(bound) if *bound != domain => Err(Wrong::Bound),
                    _ => Ok(domain),
                }
            }),
        )
    }

    fn time(&mut self) -> Result<Option<Vouched>, Stop> {
        let said = match self.look.said {
            Said::Vouches => return Ok(Some(Vouched::Servers)),
            Said::Only(network) => Some(network),
            Said::NotAsked => None,
        };
        let trusted = self.look.trusted;
        let facts = types::TimeFacts {
            node: self.look.node.octets(),
            trusted,
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.time.as_ref();
        let time = self.count(Number::Time, facts, given.map(|a| (&a.facts, a)), |a| {
            Time::of(a, trusted).map(Vouched::Person)
        });
        if time.is_none()
            && let Some(open) = self.open.last_mut()
        {
            open.said = said;
        }
        Ok(time)
    }

    fn administrator(&mut self, domain: &RealmDomain) -> Result<Option<String>, Stop> {
        let facts = types::AdministratorFacts {
            node: self.look.node.octets(),
            domain: Str::Borrowed(domain.as_str()),
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.administrator.as_ref();
        let given = given.map(|a| (&a.facts, a));
        Ok(self.count(Number::Administrator, facts, given, |a| {
            // They type it to log in, and their record holds it, which takes
            // no other form.
            if !is_node_name(a.name.as_bytes()) {
                return Err(Wrong::Administrator);
            }
            Ok(String::from(&*a.name))
        }))
    }

    fn policy_number(&mut self, domain: &RealmDomain) -> Result<Option<types::PolicyNumber>, Stop> {
        let facts = types::NumberFacts {
            domain: Str::Borrowed(domain.as_str()),
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.number.as_ref();
        let given = given.map(|a| (&a.facts, a));
        Ok(self.count(Number::PolicyNumber, facts, given, |a| Ok(a.number)))
    }

    /// Asked only if there are leftovers.
    fn leftovers(&mut self, table: &Table) -> Result<Option<()>, Stop> {
        if table.leftovers.is_empty() {
            return Ok(Some(()));
        }
        let list: Vec<_> = table.leftovers.iter().map(Row::fact).collect();
        let facts = types::LeftoversFacts {
            node: self.look.node.octets(),
            leftovers: Seq::Slice(&list),
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.leftovers.as_ref();
        let given = given.map(|a| (&a.facts, a));
        Ok(self.count(Number::Leftovers, facts, given, |a| yes(a.yes)))
    }

    /// Asked only if there is a file or a recovery key. Gives whether there
    /// is.
    fn root_file(&mut self) -> Result<Option<bool>, Stop> {
        let (file, recovery_key) = (&self.look.root_file, &self.look.recovery_key);
        if file.is_none() && recovery_key.is_none() {
            return Ok(Some(false));
        }
        let facts = types::FileFacts {
            file: file.as_ref().map(|hash| Array(Seq::Slice(hash))),
            recovery_key: recovery_key.as_ref().map(|hash| Array(Seq::Slice(hash))),
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.file.as_ref();
        Ok(self
            .count(Number::RootFile, facts, given.map(|a| (&a.facts, a)), |a| {
                yes(a.yes)
            })
            .map(|()| true))
    }

    /// Asked only if the authorization service doesn't know.
    fn before(&mut self) -> Result<Option<Option<Before>>, Stop> {
        if self.look.standing != Standing::NotKnown {
            return Ok(Some(None));
        }
        let node = self.look.node.octets();
        let facts = types::BeforeFacts {
            node,
            former: self.look.former.map(|former| former.octets()),
        };
        let facts = written(|w| facts.encode(w, &EncodeCx::ANY))?;
        let given = self.answers.before.as_ref();
        let found = self.count(
            Number::Before,
            facts,
            given.map(|a| (&a.facts, a)),
            |a| match (a.was, a.authority) {
                (false, None) => Ok(Before::Never),
                (true, Some(authority)) if authority != node => {
                    Ok(Before::Under(Uuid::from_octets(authority)))
                }
                _ => Err(Wrong::Authority),
            },
        );
        Ok(found.map(Some))
    }

    /// The answer `given`, if its facts are `facts` and `take` takes it. If
    /// not, the question is open.
    fn count<A, T>(
        &mut self,
        number: Number,
        facts: Vec<u8>,
        given: Option<(&Bytes<'_>, &A)>,
        take: impl FnOnce(&A) -> Result<T, Wrong>,
    ) -> Option<T> {
        let why = match given {
            None => Why::Missing,
            Some((repeated, _)) if **repeated != *facts => Why::OtherFacts,
            Some((_, answer)) => match take(answer) {
                Ok(taken) => return Some(taken),
                Err(wrong) => Why::Wrong(wrong),
            },
        };
        self.open.push(Question {
            number,
            facts,
            said: None,
            why,
        });
        None
    }
}

fn yes(yes: bool) -> Result<(), Wrong> {
    yes.then_some(()).ok_or(Wrong::No)
}

/// The key table before a realm is founded.
struct Table {
    /// The keys that no realm has, by ascending row. An interrupted
    /// ceremony left them, or a tree was lost.
    leftovers: Vec<Row>,
    /// The rows that stay, by number.
    staying: Vec<u8>,
    /// Whether the node has its operational key.
    is_operational: bool,
}

impl Table {
    fn of(rows: &[Row]) -> Result<Self, Stop> {
        let mut rows = rows.to_vec();
        rows.sort_by_key(|row| row.row);
        let twice = rows
            .iter()
            .zip(rows.iter().skip(1))
            .any(|(a, b)| a.row == b.row);
        if twice || rows.iter().any(|row| usize::from(row.row) >= ROWS) {
            return Err(Stop::Table);
        }
        let mut table = Self {
            leftovers: Vec::new(),
            staying: Vec::new(),
            is_operational: false,
        };
        for row in rows {
            match row.fate() {
                Fate::Leftover => table.leftovers.push(row),
                Fate::Stays => table.staying.push(row.row),
                Fate::Going => {}
            }
            let is_operational = row.purpose == Some(Purpose::OPERATIONAL);
            table.is_operational |= row.state == KeyState::LIVE && is_operational;
        }
        Ok(table)
    }

    /// The rows that stay, if they leave too few free. The node's
    /// operational key needs one as well, if the node has none yet.
    fn blocking(&self) -> Vec<u8> {
        let needed = NEW_KEYS + usize::from(!self.is_operational);
        if self.staying.len() + needed > ROWS {
            self.staying.clone()
        } else {
            Vec::new()
        }
    }
}

/// What becomes of a row when a realm is founded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    /// Its key is destroyed, after a person has agreed.
    Leftover,
    /// It is left alone: the node's own key, or a row that this version
    /// doesn't know, which nobody may clear.
    Stays,
    /// The key service clears it by itself.
    Going,
}

impl Row {
    /// What becomes of the row.
    ///
    /// A damaged row is a leftover whatever it says of itself. A disk that
    /// couldn't read it may read it later, and the key would sign again
    /// (ADR 0086, rule 5).
    pub fn fate(&self) -> Fate {
        let is_realms = matches!(
            self.purpose,
            Some(
                Purpose::RPC_CA
                    | Purpose::HTTPS_CA
                    | Purpose::TREE
                    | Purpose::TOKEN
                    | Purpose::SESSION
            )
        );
        match self.state {
            KeyState::DAMAGED => Fate::Leftover,
            KeyState::DESTROYED => Fate::Going,
            KeyState::LIVE | KeyState::LOCKED if is_realms => Fate::Leftover,
            _ => Fate::Stays,
        }
    }

    fn fact(&self) -> types::Leftover {
        types::Leftover {
            row: self.row,
            state: self.state,
            key: self.key.map(|key| key.octets()),
            purpose: self.purpose,
        }
    }
}

/// What a person says of the time: a window that it is in, and how far the
/// clock is off.
///
/// The time isn't the same when the answer is read as when it was given, so
/// it is a window. How far a clock is off is the same, since a wrong clock
/// runs on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Time {
    earliest: Date,
    latest: Date,
    offset: i64,
    go_back: bool,
    trusted: bool,
}

/// The clock's time isn't in the window that a person gave. It holds what
/// the clock would have been right to say, or None if that is no date.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outside(pub Option<Date>);

const NANOS: i128 = 1_000_000_000;

impl Time {
    /// The answer, if it can be taken with a clock that is `trusted`.
    fn of(answer: &types::TimeAnswer<'_>, trusted: bool) -> Result<Self, Wrong> {
        let date =
            |date: &types::Date| Date::new(date.seconds, date.nanos).map_err(|_| Wrong::Window);
        let (earliest, latest) = (date(&answer.earliest)?, date(&answer.latest)?);
        // Dates are below 2^38 seconds, so nothing here overflows.
        let window = latest.as_nanos() - earliest.as_nanos();
        if !(0..=i128::from(LONGEST_WINDOW) * NANOS).contains(&window) {
            return Err(Wrong::Window);
        }
        let offset = answer.offset_s;
        if trusted && offset != 0 && window >= i128::from(offset).abs() * NANOS {
            return Err(Wrong::Offset);
        }
        Ok(Self {
            earliest,
            latest,
            offset,
            go_back: answer.go_back,
            trusted,
        })
    }

    /// The time when the clock says `clock`, if it is in the window.
    ///
    /// **No offset is added twice.** Once a clock is corrected it is
    /// trusted. If it wasn't before, the facts have changed, and the answer
    /// no longer counts. If it was, the window is shorter than the offset,
    /// so the sum is outside it the second time. There is one gap, for which
    /// see [`Self::is_for_one_use`].
    pub fn moment(&self, clock: Date) -> Result<Date, Outside> {
        let sum = clock.as_nanos() + i128::from(self.offset) * NANOS;
        let date = Date::from_nanos(sum).map_err(|_| Outside(None))?;
        if (self.earliest..=self.latest).contains(&date) {
            Ok(date)
        } else {
            Err(Outside(Some(date)))
        }
    }

    /// Whether the answer must be taken off the disk before it is used
    /// ([`without_time`]).
    ///
    /// A clock that was trusted and ran ahead is set back. When as much time
    /// has passed as it was set back by, it says again what it said before
    /// the correction, and nothing tells the two moments apart. The old
    /// answer would then set it back once more.
    pub const fn is_for_one_use(&self) -> bool {
        self.trusted && self.offset < 0
    }

    /// Whether the time may be before the clock's floor.
    pub const fn may_go_back(&self) -> bool {
        self.go_back
    }

    /// The seconds to add to what the clock says.
    pub const fn offset(&self) -> i64 {
        self.offset
    }
}

/// The answers without the one on the time, to be written before that one is
/// used, if it [is for one use](Time::is_for_one_use).
pub fn without_time<'a>(answers: &types::Answers<'a>) -> types::Answers<'a> {
    types::Answers {
        time: None,
        ..answers.clone()
    }
}
