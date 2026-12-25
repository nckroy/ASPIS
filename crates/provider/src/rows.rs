// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider's own object in the encrypted store: [`SLOTS`] slots of
//! [`SLOT`] octets.
//!
//! | Slots | What | Record of `aspis.people/1` |
//! |---|---|---|
//! | 0 | [`Pad`]: all wrong tries together, and a key | `stored_pad` |
//! | the next [`UNKNOWN`] | [`UnknownName`]: wrong tries with a name that nobody has | `stored_unknown_name` |
//! | the last [`PEOPLE`] | [`Person`]: what somebody logs in with | `stored_person` |
//!
//! **A slot** has the record's length as a `u32` in the network's order, the
//! record, and zeros. A record has one form of octets and no other. Slots that
//! belong together are written in one change, and the object store
//! authenticates every page that it gives out (ADR 0077), so there is no
//! checksum here.
//!
//! **What a slot can't mean is refused.** A person's that can't be read stays
//! as it is: they can't log in until somebody makes a new code for them. The
//! pad's has the key, and without it nobody can log in.
//!
//! **A person has one row: the one that was written for their newest code.** A
//! slot that couldn't be read for a while, and can be again, may hold an older
//! one, with a passphrase that the new code was meant to end. The pad counts
//! the codes, and each row has the number of its own.

use alloc::{boxed::Box, vec, vec::Vec};
use core::{cmp::Ordering, fmt};

use aspis_ceremony::code::Code;
use aspis_crypto::Zeroizing;
use aspis_interfaces::aspis::people::v1::{
    MINOR,
    types::{self, u1::Date},
};
use aspis_object_id::ObjectId;
use aspis_seal::SealCost;
use idl_rt::{
    view::{Array, Seq, Unknown},
    wire::{DecodeCx, EncodeCx, EncodeError, Mode, Writer, decode_all},
};

use crate::{
    numbers::{CODE_BACK_S, PEOPLE, UNKNOWN},
    outside::Write,
    passphrase::Hashed,
};

/// A slot's room, in octets.
pub const SLOT: usize = 512;
/// The slot of the pad.
pub const PAD_SLOT: usize = 0;
/// The first slot of a name that nobody has.
pub const FIRST_UNKNOWN: usize = PAD_SLOT + 1;
/// The first slot of a person.
pub const FIRST_PERSON: usize = FIRST_UNKNOWN + UNKNOWN;
/// How many slots there are.
pub const SLOTS: usize = FIRST_PERSON + PEOPLE;
/// The object's length, in octets.
pub const OBJECT: usize = SLOTS * SLOT;

/// The octets of the length.
const HEAD: usize = 4;
/// The records' version.
const FORMAT: u16 = 1;

/// The octets of the pad's key, and of the hash of a name.
pub const KEY: usize = 32;

/// What is stored of a code.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCode {
    /// `Code::hash` of it.
    pub(crate) hash: Zeroizing<[u8; 32]>,
    /// Who made it. None if it was the realm ceremony.
    pub by: Option<ObjectId>,
    /// When, in seconds since 1970. None if there was no date.
    pub made: Option<i64>,
    /// From when on it is over. None if it has no end.
    pub ends: Option<i64>,
    /// Whether somebody has used it.
    pub used: bool,
}

impl StoredCode {
    /// A new one.
    pub fn new(
        code: &Code,
        person: &ObjectId,
        by: Option<ObjectId>,
        made: Option<i64>,
        ends: Option<i64>,
    ) -> Self {
        Self {
            hash: Zeroizing::new(code.hash(person)),
            by,
            made,
            ends,
            used: false,
        }
    }

    /// Whether it is over at this date: past its end, or well before it was
    /// made. One without an end never is.
    pub fn is_over(&self, date: i64) -> bool {
        let is_before = |made: i64| date < made.saturating_sub(CODE_BACK_S);
        (self.ends).is_some_and(|ends| date >= ends || self.made.is_some_and(is_before))
    }

    /// Ends it for good, whatever the date is later.
    pub(crate) fn end(&mut self) {
        self.ends = Some(LONG_AGO);
    }

    /// Whether somebody may still use it, and it can end.
    fn can_end(&self) -> bool {
        !self.used && self.ends.is_some_and(|ends| ends != LONG_AGO)
    }
}

/// The end of a code that was found to be over: before every date of a node.
const LONG_AGO: i64 = 0;

/// What the provider stores of somebody.
#[derive(Clone, PartialEq, Eq)]
pub struct Person {
    /// Who it is.
    pub id: ObjectId,
    /// The tree may not have them yet.
    pub pending: bool,
    /// Their passphrase. None until they have used a code.
    pub passphrase: Option<Hashed>,
    /// Their newest code.
    pub code: Option<StoredCode>,
    /// Wrong tries since the last good login.
    pub wrong_tries: u32,
    /// How many the last good login's answer told.
    pub told: u32,
    /// Wrong tries that still make them wait. Only time lowers it.
    pub wait_tries: u32,
    /// Which of all codes the row was written for.
    pub turn: u32,
}

impl Person {
    /// Somebody who has this code and nothing else. It is the `turn`-th of all.
    pub fn new(id: ObjectId, code: StoredCode, turn: u32) -> Self {
        Self {
            id,
            pending: false,
            passphrase: None,
            code: Some(code),
            wrong_tries: 0,
            told: 0,
            wait_tries: 0,
            turn,
        }
    }

    /// Whether they can log in for as long as they like: with a passphrase, or
    /// with a code that has no end.
    pub fn can_log_in(&self) -> bool {
        self.passphrase.is_some()
            || (self.code.as_ref()).is_some_and(|code| !code.used && code.ends.is_none())
    }

    /// Whether they have a code that nobody has used, and that can end.
    pub(crate) fn has_code_that_ends(&self) -> bool {
        self.code.as_ref().is_some_and(StoredCode::can_end)
    }

    /// Who has a passphrase has used their code, and the tree has them.
    fn is_sound(&self) -> bool {
        self.passphrase.is_none()
            || !self.pending && self.code.as_ref().is_none_or(|code| code.used)
    }
}

/// Wrong tries with a name that nobody has.
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownName {
    /// The keyed hash of what was typed.
    pub(crate) name: Zeroizing<[u8; KEY]>,
    /// How many still make it wait.
    pub wrong_tries: u32,
    /// Higher in a row that was written later.
    pub turn: u64,
}

/// All wrong tries together.
#[derive(Clone, PartialEq, Eq)]
pub struct Pad {
    /// What names are hashed with.
    pub(crate) key: Zeroizing<[u8; KEY]>,
    /// How many still make everybody wait.
    pub wrong_tries: u32,
    /// How many codes were made.
    pub codes: u32,
}

macro_rules! quiet {
    ($($type:ident),*) => {$(
        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($type), "(..)"))
            }
        }
    )*};
}
quiet!(StoredCode, UnknownName, Pad);

impl fmt::Debug for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Person({}, ..)", self.id)
    }
}

/// What a slot holds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Slot {
    /// Nothing: it is all zeros.
    Empty,
    /// The pad.
    Pad(Pad),
    /// A name that nobody has.
    Unknown(UnknownName),
    /// Somebody.
    Person(Box<Person>),
    /// Something that doesn't belong there.
    Damaged,
}

impl Slot {
    /// The wrong tries that still make somebody wait.
    pub fn wait_tries(&self) -> u32 {
        match self {
            Self::Pad(pad) => pad.wrong_tries,
            Self::Unknown(row) => row.wrong_tries,
            Self::Person(person) => person.wait_tries,
            Self::Empty | Self::Damaged => 0,
        }
    }

    /// The same slot with so many of them. A name that nobody has is forgotten
    /// with the last.
    #[must_use]
    pub(crate) fn with_wait_tries(mut self, tries: u32) -> Self {
        match &mut self {
            Self::Pad(pad) => pad.wrong_tries = tries,
            Self::Unknown(_) if tries == 0 => return Self::Empty,
            Self::Unknown(row) => row.wrong_tries = tries,
            Self::Person(person) => person.wait_tries = tries,
            Self::Empty | Self::Damaged => {}
        }
        self
    }

    /// Reads the slot `n`. The cost of a passphrase counts if it is within the
    /// bounds of [`SealCost`], or if it is `own`, that of a new one.
    pub fn read(n: usize, octets: &[u8], own: SealCost) -> Self {
        let Some((record, true)) = parts(octets) else {
            return Self::Damaged;
        };
        if record.is_empty() {
            return Self::Empty;
        }
        let read = match n {
            PAD_SLOT => read_pad(record).map(Self::Pad),
            FIRST_UNKNOWN..FIRST_PERSON => read_unknown(record).map(Self::Unknown),
            FIRST_PERSON..SLOTS => read_person(record, own).map(|p| Self::Person(Box::new(p))),
            _ => None,
        };
        read.unwrap_or(Self::Damaged)
    }

    /// The slot `n` with this in it. None if it can't be there.
    pub fn write(&self, n: usize) -> Option<Write> {
        let mut octets = Zeroizing::new(vec![0; SLOT]);
        match (self, n) {
            (Self::Empty, 0..SLOTS) => {}
            (Self::Pad(pad), PAD_SLOT) => {
                let record = types::StoredPad {
                    format: FORMAT,
                    key: array(&pad.key),
                    wrong_tries: pad.wrong_tries,
                    codes: pad.codes,
                    unknown_: Unknown::default(),
                };
                fill(&mut octets, |w| record.encode(w, &EncodeCx::ANY))?;
            }
            (Self::Unknown(row), FIRST_UNKNOWN..FIRST_PERSON) => {
                let record = types::StoredUnknownName {
                    format: FORMAT,
                    name: array(&row.name),
                    wrong_tries: row.wrong_tries,
                    turn: row.turn,
                    unknown_: Unknown::default(),
                };
                fill(&mut octets, |w| record.encode(w, &EncodeCx::ANY))?;
            }
            (Self::Person(person), FIRST_PERSON..SLOTS) if person.is_sound() => {
                let record = write_person(person);
                fill(&mut octets, |w| record.encode(w, &EncodeCx::ANY))?;
            }
            _ => return None,
        }
        Some(Write { slot: n, octets })
    }
}

/// The record in a slot, and whether nothing but zeros follows it.
fn parts(octets: &[u8]) -> Option<(&[u8], bool)> {
    if octets.len() != SLOT {
        return None;
    }
    let (head, rest) = octets.split_first_chunk::<HEAD>()?;
    let len = usize::try_from(u32::from_be_bytes(*head)).ok()?;
    let (record, zeros) = rest.split_at_checked(len)?;
    Some((record, zeros.iter().all(|octet| *octet == 0)))
}

fn fill(
    octets: &mut [u8],
    encode: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Option<()> {
    let (head, rest) = octets.split_first_chunk_mut::<HEAD>()?;
    let mut writer = Writer::new(rest);
    encode(&mut writer).ok()?;
    *head = u32::try_from(writer.len()).ok()?.to_be_bytes();
    Some(())
}

fn strict() -> DecodeCx {
    DecodeCx::new(MINOR, Mode::Strict, 0)
}

fn read_pad(record: &[u8]) -> Option<Pad> {
    let read = decode_all(record, &mut strict(), types::StoredPad::decode).ok()?;
    let pad = Pad {
        key: secret(&read.key),
        wrong_tries: read.wrong_tries,
        codes: read.codes,
    };
    // A key that nobody drew is none.
    (read.format == FORMAT && *pad.key != [0; KEY]).then_some(pad)
}

fn read_unknown(record: &[u8]) -> Option<UnknownName> {
    let read = decode_all(record, &mut strict(), types::StoredUnknownName::decode).ok()?;
    (read.format == FORMAT).then(|| UnknownName {
        name: secret(&read.name),
        wrong_tries: read.wrong_tries,
        turn: read.turn,
    })
}

fn write_person(person: &Person) -> types::StoredPerson<'_> {
    types::StoredPerson {
        format: FORMAT,
        person: person.id.octets(),
        pending: person.pending,
        credential: person.passphrase.as_ref().map(|hashed| {
            types::Credential::Passphrase(types::StoredPassphrase {
                salt: array(&hashed.salt),
                hash: array(&hashed.hash),
                memory_kib: hashed.cost.memory_kib(),
                passes: hashed.cost.passes(),
                unknown_: Unknown::default(),
            })
        }),
        code: person.code.as_ref().map(|code| types::StoredCode {
            hash: array(&code.hash),
            by: code.by.map(|by| by.octets()),
            made: code.made.map(date),
            ends: code.ends.map(date),
            used: code.used,
            unknown_: Unknown::default(),
        }),
        wrong_tries: person.wrong_tries,
        told: person.told,
        wait_tries: person.wait_tries,
        turn: person.turn,
        unknown_: Unknown::default(),
    }
}

fn read_person(record: &[u8], own: SealCost) -> Option<Person> {
    let read = decode_all(record, &mut strict(), types::StoredPerson::decode).ok()?;
    let passphrase = match &read.credential {
        None => None,
        Some(types::Credential::Passphrase(stored)) => {
            let (memory, passes) = (stored.memory_kib, stored.passes);
            let is_own = (memory, passes) == (own.memory_kib(), own.passes());
            Some(Hashed {
                salt: *secret(&stored.salt),
                hash: secret(&stored.hash),
                cost: if is_own {
                    own
                } else {
                    SealCost::check(memory, passes).ok()?
                },
            })
        }
        // Another kind of credential is a later version's.
        Some(_) => return None,
    };
    let code = match &read.code {
        None => None,
        Some(code) => Some(StoredCode {
            hash: secret(&code.hash),
            by: code.by.map(ObjectId::from_octets),
            made: maybe(code.made.as_ref())?,
            ends: maybe(code.ends.as_ref())?,
            used: code.used,
        }),
    };
    let person = Person {
        id: ObjectId::from_octets(read.person),
        pending: read.pending,
        passphrase,
        code,
        wrong_tries: read.wrong_tries,
        told: read.told,
        wait_tries: read.wait_tries,
        turn: read.turn,
    };
    (read.format == FORMAT && person.is_sound()).then_some(person)
}

/// A stored date is whole seconds. None if this one isn't.
fn maybe(from: Option<&Date>) -> Option<Option<i64>> {
    match from {
        Some(date) if date.nanos != 0 => None,
        from => Some(from.map(|date| date.seconds)),
    }
}

/// Whole seconds as a date.
pub(crate) fn date(seconds: i64) -> Date {
    Date { seconds, nanos: 0 }
}

fn array<const M: usize, const N: u32>(octets: &[u8; M]) -> Array<'_, u8, N> {
    const { assert!(M == N as usize) };
    Array(Seq::Slice(octets))
}

fn secret<const M: usize, const N: u32>(from: &Array<'_, u8, N>) -> Zeroizing<[u8; M]> {
    const { assert!(M == N as usize) };
    let mut octets = Zeroizing::new([0; M]);
    for (to, octet) in octets.iter_mut().zip(from.iter()) {
        *to = octet;
    }
    octets
}

/// **The object's first contents,** which the realm's ceremony stores: the
/// first administrator with their code, which has no end, and a fresh `key` of
/// the entropy service. `made` is the date, if there is one. None if the key
/// is all zeros.
pub fn first_contents(
    administrator: &ObjectId,
    code: &Code,
    made: Option<i64>,
    key: &[u8; KEY],
) -> Option<Zeroizing<Vec<u8>>> {
    if *key == [0; KEY] {
        return None;
    }
    let pad = Slot::Pad(Pad {
        key: Zeroizing::new(*key),
        wrong_tries: 0,
        codes: 1,
    });
    let code = StoredCode::new(code, administrator, None, made, None);
    let first = Slot::Person(Box::new(Person::new(*administrator, code, 1)));
    let mut object = Zeroizing::new(vec![0; OBJECT]);
    for (n, slot) in [(PAD_SLOT, pad), (FIRST_PERSON, first)] {
        let written = slot.write(n)?;
        let to = object.get_mut(n * SLOT..(n + 1) * SLOT)?;
        to.copy_from_slice(&written.octets);
    }
    Some(object)
}

/// What a start finds if two slots have one person.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Old {
    /// This one has a row from before their newest code.
    Replaced(usize),
    /// Nobody can say which of these two is the newer.
    Unclear(usize, usize),
}

/// All slots, as they are in the store.
#[derive(Debug)]
pub struct Rows {
    slots: Vec<Slot>,
}

impl Default for Rows {
    fn default() -> Self {
        Self::new()
    }
}

impl Rows {
    /// With every slot empty.
    pub fn new() -> Self {
        Self {
            slots: vec![Slot::Empty; SLOTS],
        }
    }

    /// What a slot holds.
    pub fn get(&self, n: usize) -> &Slot {
        self.slots.get(n).unwrap_or(&Slot::Damaged)
    }

    /// Takes what was read at a start. If another slot has the person already,
    /// the row of the newer code is theirs, and the other one is given: it
    /// counts as damaged from now on. **Two of one code are no good, and
    /// neither counts:** then it gives the one that came later.
    pub(crate) fn load(&mut self, n: usize, slot: Slot) -> Option<Old> {
        let Slot::Person(new) = &slot else {
            self.set(n, slot);
            return None;
        };
        let there = self.person(&new.id).map(|(at, row)| (at, row.turn));
        let Some((at, turn)) = there else {
            self.set(n, slot);
            return None;
        };
        let old = match turn.cmp(&new.turn) {
            Ordering::Less => {
                self.set(at, Slot::Damaged);
                self.set(n, slot);
                return Some(Old::Replaced(at));
            }
            Ordering::Equal => {
                self.set(at, Slot::Damaged);
                Old::Unclear(at, n)
            }
            Ordering::Greater => Old::Replaced(n),
        };
        self.set(n, Slot::Damaged);
        Some(old)
    }

    fn set(&mut self, n: usize, slot: Slot) {
        if let Some(to) = self.slots.get_mut(n) {
            *to = slot;
        }
    }

    /// Takes what was stored. False if there is no such slot, or if
    /// another one has the person already: then this one counts as damaged.
    #[must_use = "a slot may not have been taken"]
    pub fn put(&mut self, n: usize, slot: Slot) -> bool {
        let is_double = match &slot {
            Slot::Person(new) => self.person(&new.id).is_some_and(|(at, _)| at != n),
            _ => false,
        };
        let Some(to) = self.slots.get_mut(n) else {
            return false;
        };
        *to = if is_double { Slot::Damaged } else { slot };
        !is_double
    }

    /// The pad.
    pub fn pad(&self) -> Option<&Pad> {
        match self.get(PAD_SLOT) {
            Slot::Pad(pad) => Some(pad),
            _ => None,
        }
    }

    /// Everybody, each with their slot.
    pub fn people(&self) -> impl Iterator<Item = (usize, &Person)> {
        let slots = self.slots.iter().enumerate();
        slots.filter_map(|(n, slot)| match slot {
            Slot::Person(person) => Some((n, &**person)),
            _ => None,
        })
    }

    /// Somebody, and their slot. **It looks at every slot,** also after it has
    /// found them.
    pub fn person(&self, id: &ObjectId) -> Option<(usize, &Person)> {
        self.people().filter(|(_, person)| person.id == *id).last()
    }

    /// The first slot that is free for somebody.
    pub fn free(&self) -> Option<usize> {
        let mut people = self.slots.iter().enumerate().skip(FIRST_PERSON);
        people.find_map(|(n, slot)| (*slot == Slot::Empty).then_some(n))
    }

    /// The slot for a name that nobody has, by its hash: its own, or else a
    /// free one, or else the oldest. With it comes the highest turn. It looks
    /// at every slot in any case.
    pub(crate) fn unknown(&self, name: &[u8; KEY]) -> (usize, Option<&UnknownName>, u64) {
        use subtle::ConstantTimeEq;
        let (mut own, mut oldest, mut highest) = (None, (FIRST_UNKNOWN, None::<u64>, true), 0);
        let slots = self.slots.iter().enumerate();
        for (n, slot) in slots.skip(FIRST_UNKNOWN).take(UNKNOWN) {
            // An empty slot, or one that can't be read, is older than any.
            let turn = match slot {
                Slot::Unknown(row) => {
                    highest = highest.max(row.turn);
                    if bool::from(row.name.ct_eq(name)) {
                        own = Some((n, row));
                    }
                    Some(row.turn)
                }
                _ => None,
            };
            if oldest.2 || turn < oldest.1 {
                oldest = (n, turn, false);
            }
        }
        match own {
            Some((n, row)) => (n, Some(row), highest),
            None => (oldest.0, None, highest),
        }
    }
}
