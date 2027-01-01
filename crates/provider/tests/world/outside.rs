// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A world for the provider: a realm's tree and the service that changes it,
//! a decision point, a store that keeps slots, a key service, clocks and a
//! log. **Every call to it can fail, and before and after each the node can
//! crash.** Everything follows from a seed.
//!
//! A crash is a panic that no hook sees. The world lives on in its [`Rc`],
//! with what is durable, and a new provider starts over it.
//!
//! aspis-rt's test `login_secrets` has this file too.
#![allow(dead_code)] // Each test file uses its own part of it.

use std::{
    any::Any,
    cell::RefCell,
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
    sync::LazyLock,
};

use aspis_ceremony::code::Code;
use aspis_crypto::{
    Error, Zeroizing,
    argon2::Memory,
    composite::{CompositeSigningKey, CompositeVerifyingKey, PREHASH_LEN, RANDOMNESS_LEN},
};
use aspis_interfaces::aspis::people::v1::{MINOR, types as stored};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_policy::{People, Records, administrators, shipped::ADMINISTRATORS_CHANGE};
use aspis_provider::{
    Caller, Program, Provider, actions,
    outside::{
        Change, Clock, Date, Epoch, NoAnswer, NoMemory, NotConfirmed, NotMade, NotReplaced,
        NotSigned, Note, Outside, Question, Set, Write,
    },
    passphrase::{self, Salt},
    rows::{FIRST_PERSON, FIRST_UNKNOWN, PAD_SLOT, SLOT, SLOTS, first_contents},
};
use aspis_seal::SealCost;
use aspis_tree::{
    Hash, Key, Path, Prefix, hash,
    key::TokenSlot,
    record::{
        Entry, GroupRecord, PrincipalKind, PrincipalRecord, PrincipalState, TokenKey, encode,
    },
};
use aspis_tree_replica::{Time, source::SECOND, tree::Held};
use aspis_x509::RealmDomain;
use idl_rt::{
    view::{Array, Bytes, Seq, Unknown},
    wire::{DecodeCx, Mode, decode_all},
};

/// aspis-policy's test tree and its makers of records.
#[path = "../../../policy/tests/common/mod.rs"]
pub mod tree;
/// aspis-crypto's test reader: hex, base64 and the JSON vector files.
#[path = "../../../crypto/tests/common/mod.rs"]
pub mod vectors;

pub use tree::{Flat, Rng};

/// 2026-12-24T12:00:00Z.
pub const NOW: i64 = 1_798_113_600;
pub const MINUTE: u64 = 60 * SECOND;
pub const DAY: u64 = 24 * 60 * MINUTE;
/// For how long a node may decide on a tree that nothing confirms again.
pub const STALE: u64 = 600 * SECOND;

/// The role of the program that shows the pad.
pub const PAD_ROLE: u32 = 3;
pub const PAD: Caller = Caller {
    client: 1,
    role: Some(PAD_ROLE),
    until: None,
};

/// Committed test keys of aspis-x509, which protect nothing.
static KEYS: LazyLock<BTreeMap<String, (Vec<u8>, CompositeVerifyingKey)>> = LazyLock::new(|| {
    vectors::vectors(include_str!("../../../x509/tests/data/keys.json"))
        .get("keys")
        .as_array()
        .iter()
        .map(|k| {
            let octets = |field| vectors::hex(k.get(field).as_str());
            let public = CompositeVerifyingKey::from_bytes(&octets("public")).unwrap();
            (k.get("name").as_str().into(), (octets("private"), public))
        })
        .collect()
});

/// The scope without which no token is made.
pub const DISCOVER: &str = aspis_token::DISCOVER;

/// The realm's key for tokens, its next one, and a program's.
pub const TOKEN_KEY: &str = "spare";
pub const NEXT_TOKEN_KEY: &str = "next-root";
pub const PROGRAM_KEY: &str = "workload";
/// The keys that come one after another in the key service's token slot, and
/// from the first again after the last.
const TOKEN_KEYS: [&str; 5] = [TOKEN_KEY, NEXT_TOKEN_KEY, "peer", "server", "node"];

pub fn public(name: &str) -> &'static CompositeVerifyingKey {
    &KEYS[name].1
}

/// The realm, and its domain name, as its record has them.
pub fn realm() -> ObjectId {
    tree::id(1, Class::REALM)
}

pub fn domain() -> RealmDomain {
    RealmDomain::parse("realm.test").unwrap()
}

/// The administrators' group.
pub fn administrators() -> ObjectId {
    tree::group(1)
}

/// The group that may see and manage people, in the model of the PDP.
pub fn helpers() -> ObjectId {
    tree::group(2)
}

/// A group that nobody is in.
pub fn empty_group() -> ObjectId {
    tree::group(3)
}

/// The first administrator, with the name `ada`.
pub fn ada() -> ObjectId {
    tree::person(1)
}

/// The principal of the program that shows the pad.
pub fn program() -> ObjectId {
    tree::person(900)
}

/// The program, as the provider knows it, in a realm with this ID.
pub fn pad_program(realm: &ObjectId) -> Program {
    Program {
        role: PAD_ROLE,
        place: program().sequence() - realm.sequence(),
    }
}

pub fn first_code() -> Code {
    Code::copied(&[0xc0; 16]).unwrap()
}

/// What `call` was, as far as somebody could measure it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Call {
    Reach,
    Submit,
    May(&'static str),
    IsRestored,
    TokenKey,
    ReplaceKey,
    Sign,
    Read(usize, usize),
    /// Kinds of slots, in their order, and not which.
    Commit(Vec<Kind>),
    Now,
    Date,
    Clock,
    Confirm(bool),
    Random(usize),
    NewId,
    Reserve(u32, u32),
    /// With how many octets were hashed.
    Derive(usize, u32, u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Pad,
    /// A person's or an unknown name's. They look alike from outside.
    Name,
}

/// How a call fails.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// It fails, and nothing was done.
    Refused,
    /// It is done, and its answer is lost.
    Lost,
    /// Its answer is lost, and it is done later, if that is still possible.
    Late,
    /// Somebody else's change of the tree comes first.
    Others,
}

/// What happens to the world in a call.
pub type Meanwhile = Box<dyn FnOnce(&mut World)>;

/// The payload of a crash.
struct Crash;

pub struct World {
    pub rng: Rng,
    /// The realm's tree, as the authorization service has it.
    pub flat: Rc<Flat>,
    pub epoch: u64,
    /// Whether this node may decide on its tree.
    pub tree_is_fresh: bool,
    /// The tree that this node goes on with, and when it was last confirmed,
    /// while it hears nothing of the authorization service. It may decide on it
    /// for 600 seconds.
    pub behind: Option<(Rc<Flat>, u64, Time)>,
    pub store: Vec<u8>,
    pub commits: u64,
    pub now: Time,
    /// The date at the node's first moment, or None.
    pub date: Option<i64>,
    /// By how much the count runs faster than the date, in millionths. Somebody
    /// holds the date right, a second at a time.
    pub drift_ppm: u64,
    pub restored: bool,
    /// Whether the key service signs at all, and with which key.
    pub signs: bool,
    pub key: &'static str,
    /// Whether the key service has a spare key, and how often it took another
    /// one's place.
    pub has_spare: bool,
    pub replaced: u32,
    /// The highest date of a token that the present key signed, and the moment.
    /// After a start the provider knows of the last good login's alone.
    pub signed: Option<(i64, Time)>,
    /// The provider has started, and hasn't done anything yet.
    begins: bool,
    pub has_memory: bool,
    pub random_fails: bool,
    /// The entropy service says yes, and fills in nothing.
    pub random_is_empty: bool,
    next_id: u64,
    pub calls: Vec<Call>,
    pub notes: Vec<Note>,
    /// The call after which the node crashes, counted from now, in half
    /// steps: before a call and after it.
    pub crash_in: Option<u32>,
    /// The call that fails, counted from now, and how.
    pub fault_in: Option<(u32, Fault)>,
    /// The commit that fails so, counted from the next as 1, and after which
    /// nothing can be read for ten seconds.
    pub blind_at: Option<(u32, Fault)>,
    blind_until: Time,
    /// How many calls of 100 fail by themselves.
    pub faults: usize,
    late: Vec<(Set, Time)>,
    pub confirms: Vec<(Date, u64, bool)>,
    pub confirm: Result<(), NotConfirmed>,
    /// What each passphrase was hashed to, for the provider's hashes that
    /// aren't worth their time twice.
    pub weak: bool,
    /// The person that somebody else makes, one each time.
    others: u64,
    /// Runs in place of the next submit, if there is one.
    pub before_submit: Option<Meanwhile>,
    /// Somebody else's set comes before each.
    pub others_always: bool,
    /// The next sets are lost, each with its answer. One with a time comes
    /// that much later.
    pub loses: Vec<Option<u64>>,
    /// Every set is refused like this.
    pub refuses: Option<NotMade>,
    /// Runs while the next passphrase is hashed.
    pub during_derive: Option<Meanwhile>,
    /// Runs before the key service signs.
    pub during_sign: Option<Meanwhile>,
}

impl World {
    pub fn new(seed: u64) -> Self {
        let mut flat = Flat::default();
        let mut record = GroupRecord {
            group: helpers().octets(),
            name: "helpers".into(),
            groups: Seq::Slice(&[]),
            unknown_: Unknown::default(),
        };
        flat.put(entry(&Entry::Group(record.clone())));
        record.group = empty_group().octets();
        record.name = "empty".into();
        flat.put(entry(&Entry::Group(record.clone())));
        record.group = administrators().octets();
        record.name = "administrators".into();
        flat.put(entry(&Entry::Group(record)))
            .put(tree::shipped(&ADMINISTRATORS_CHANGE, administrators()))
            .put(tree::realm_record(realm()))
            .put(person_record(
                ada(),
                Some("ada"),
                PrincipalKind::PERSON,
                &[administrators()],
            ))
            .put(person_record(program(), None, PrincipalKind::SERVICE, &[]))
            .put(token_key(1, TOKEN_KEY));
        let first = first_contents(&ada(), &first_code(), None, &[7; 32]).unwrap();
        Self {
            rng: Rng(seed),
            flat: flat.into(),
            epoch: 1,
            tree_is_fresh: true,
            behind: None,
            store: first.to_vec(),
            commits: 0,
            now: Time(5 * SECOND),
            date: Some(NOW),
            drift_ppm: 0,
            restored: false,
            signs: true,
            key: TOKEN_KEY,
            has_spare: true,
            replaced: 0,
            signed: None,
            begins: true,
            has_memory: true,
            random_fails: false,
            random_is_empty: false,
            next_id: 1,
            calls: Vec::new(),
            notes: Vec::new(),
            crash_in: None,
            fault_in: None,
            blind_at: None,
            blind_until: Time(0),
            faults: 0,
            late: Vec::new(),
            confirms: Vec::new(),
            confirm: Ok(()),
            weak: true,
            others: 0,
            before_submit: None,
            others_always: false,
            loses: Vec::new(),
            refuses: None,
            during_derive: None,
            during_sign: None,
        }
    }

    /// A step in which the node may crash.
    fn step(&mut self) {
        if let Some(left) = &mut self.crash_in {
            if *left == 0 {
                self.crash_in = None;
                resume_unwind(Box::new(Crash));
            }
            *left -= 1;
        }
    }

    /// A call begins. It takes a millisecond.
    fn begin(&mut self, call: Call) -> Option<Fault> {
        self.step();
        let is_submit = call == Call::Submit;
        self.calls.push(call);
        let fault = self.fault();
        if fault == Some(Fault::Others) && !is_submit {
            self.somebody_else();
            return None;
        }
        fault
    }

    fn fault(&mut self) -> Option<Fault> {
        self.now = self.now.after(SECOND / 1_000);
        self.come_late();
        if let Some((left, fault)) = &mut self.fault_in {
            if *left == 0 {
                let fault = *fault;
                self.fault_in = None;
                return Some(fault);
            }
            *left -= 1;
        }
        let all = [Fault::Refused, Fault::Lost, Fault::Late, Fault::Others];
        (self.rng.below(100) < self.faults).then(|| all[self.rng.below(4)])
    }

    pub fn wait(&mut self, nanos: u64) {
        self.now = self.now.after(nanos);
        self.come_late();
    }

    fn come_late(&mut self) {
        let now = self.now;
        let (due, later) = self.late.drain(..).partition(|(_, at)| now >= *at);
        self.late = later;
        let due: Vec<_> = due;
        for (set, _) in due {
            let _ = self.make(&set);
        }
    }

    /// From now on this node hears nothing of the authorization service's tree.
    pub fn falls_behind(&mut self) {
        self.behind = Some((self.flat.clone(), self.epoch, self.now));
    }

    /// The tree that this node has read, if it may decide on it.
    pub fn shown(&self) -> Option<(Rc<Flat>, u64, Time)> {
        if !self.tree_is_fresh {
            return None;
        }
        match &self.behind {
            None => Some((self.flat.clone(), self.epoch, self.now)),
            Some(old) => Some(old.clone()).filter(|old| self.now.since(old.2) < STALE),
        }
    }

    pub fn tree_now(&mut self) -> &mut Flat {
        self.epoch += 1;
        Rc::make_mut(&mut self.flat)
    }

    /// Somebody else changes the tree.
    pub fn somebody_else(&mut self) {
        self.others += 1;
        let id = tree::person(10_000 + self.others);
        let record = person_record(id, None, PrincipalKind::SERVICE, &[]);
        self.tree_now().put(record);
    }

    /// What the authorization service does with a set.
    fn make(&mut self, set: &Set) -> Result<u64, NotMade> {
        if set.next != self.epoch + 1 {
            return Err(NotMade::Moved(self.epoch + 1));
        }
        // The request that the program sends has the same in it.
        set.request(|request| {
            assert_eq!(request.next, Some(set.next));
            assert_eq!(request.actor, set.actor.map(|actor| actor.octets()));
            assert_eq!(request.changes.len(), 1);
        });
        let before = self.flat.clone();
        let could_log_in = self.somebody_can_log_in();
        match &set.change {
            Change::Put { path, record, was } => {
                let now = match self.flat.get(path).unwrap() {
                    Held::Record(octets) => Some(hash::record(octets)),
                    Held::Absent => None,
                    Held::Revoked { .. } => return Err(NotMade::Fault),
                };
                if now != *was || aspis_tree::record::check(path, record).is_err() {
                    return Err(NotMade::Fault);
                }
                self.tree_now().put((*path, record.clone()));
            }
            Change::Revoke { path } => {
                if !matches!(self.flat.get(path).unwrap(), Held::Record(_)) {
                    return Err(NotMade::Fault);
                }
                self.tree_now().revoke(Prefix::whole(path));
            }
        }
        check_groups(&self.flat);
        // What a set does is right in the very tree that it changes.
        let (Change::Put { path, .. } | Change::Revoke { path }) = &set.change;
        let id = match Key::parse(path) {
            Some(Key::Principal(id)) => id,
            Some(Key::TokenKey(_)) => {
                self.is_a_new_key(set, &before);
                return Ok(self.epoch);
            }
            _ => panic!("the provider changes people, groups and its key alone"),
        };
        if is_of_administrators(&before, &id) || is_of_administrators(&self.flat, &id) {
            let active = administrators::active(&*before, usize::MAX).unwrap();
            assert!(
                active.contains(&set.actor.unwrap()),
                "somebody else touched one"
            );
        }
        assert!(
            !could_log_in || self.somebody_can_log_in(),
            "nobody can log in"
        );
        // Who becomes an administrator has their code from one.
        for (id, ..) in people_of(&self.flat) {
            let (was, is) = (is_in(&before, &id), is_in(&self.flat, &id));
            if is && !was {
                let row = self.person(&id).expect("no row");
                let by = row.code.expect("no code").by;
                let active = administrators::active(&*before, usize::MAX).unwrap();
                let is_good = by.is_none_or(|by| active.contains(&ObjectId::from_octets(by)));
                assert!(is_good, "a code from somebody else");
            }
        }
        if !is_empty(&before) {
            assert!(!is_empty(&self.flat), "nobody is left");
        }
        Ok(self.epoch)
    }

    /// A key gets into the tree in another one's place, while the provider's
    /// mark says that the old one has to go. It is the key service's.
    fn is_a_new_key(&self, set: &Set, before: &Flat) {
        let Change::Put { path, was, .. } = &set.change else {
            panic!("a token key is never revoked")
        };
        assert!(was.is_some() && set.actor.is_none());
        assert!(matches!(before.get(path).unwrap(), Held::Record(_)));
        assert!(self.pad().mark.is_some(), "no mark");
        assert!(self.tree_has(self.key), "somebody else's key");
    }

    /// Whether the realm's tree has this key for tokens.
    pub fn tree_has(&self, name: &str) -> bool {
        let key = public(name).to_bytes();
        TokenSlot::all().any(|slot| {
            let held = self.flat.get(&Key::TokenKey(slot).path()).unwrap();
            let Held::Record(octets) = held else {
                return false;
            };
            let Ok(Entry::TokenKey(record)) = aspis_tree::record::decode(octets) else {
                panic!("not a key")
            };
            record.key.iter().eq(&key[..])
        })
    }

    fn date_now(&self) -> Option<i64> {
        let too_much = self.now.0 / 1_000_000 * self.drift_ppm;
        let running = i64::try_from((self.now.0 - too_much) / SECOND).unwrap();
        self.date.map(|date| date + running)
    }

    /// The provider starts again, and knows what is stored.
    fn starts(&mut self) {
        // With a mark the next key to sign is one that never has.
        let pad = Some(self.pad()).filter(|pad| pad.mark.is_none());
        let last = pad.and_then(|pad| pad.last_login.map(|date| date.seconds));
        self.signed = last.map(|last| (last, self.now));
        self.begins = true;
    }

    // ---- What a test looks up ------------------------------------------------

    pub fn slot(&self, n: usize) -> &[u8] {
        &self.store[n * SLOT..(n + 1) * SLOT]
    }

    fn record(&self, n: usize) -> &[u8] {
        let slot = self.slot(n);
        let len = u32::from_be_bytes(slot[..4].try_into().unwrap()) as usize;
        &slot[4..4 + len]
    }

    /// The rows of people, each with its slot, read by the interface's
    /// binding and not by the library. A slot that a test damaged begins with
    /// 0xff.
    pub fn people(&self) -> Vec<(usize, stored::StoredPerson<'_>)> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        (FIRST_PERSON..SLOTS)
            .filter(|n| self.slot(*n)[0] != 0xff && !self.record(*n).is_empty())
            .map(|n| {
                let row = decode_all(self.record(n), &mut cx, stored::StoredPerson::decode);
                (n, row.unwrap())
            })
            .collect()
    }

    pub fn person(&self, id: &ObjectId) -> Option<stored::StoredPerson<'_>> {
        let mut people = self.people().into_iter();
        people
            .find(|(_, p)| p.person == id.octets())
            .map(|(_, p)| p)
    }

    pub fn unknown(&self) -> Vec<(usize, stored::StoredUnknownName<'_>)> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        (FIRST_UNKNOWN..FIRST_PERSON)
            .filter(|n| !self.record(*n).is_empty())
            .map(|n| {
                let row = decode_all(self.record(n), &mut cx, stored::StoredUnknownName::decode);
                (n, row.unwrap())
            })
            .collect()
    }

    pub fn pad(&self) -> stored::StoredPad<'_> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        decode_all(self.record(PAD_SLOT), &mut cx, stored::StoredPad::decode).unwrap()
    }

    /// The person in the tree with this name.
    pub fn named(&self, name: &str) -> Option<(ObjectId, PrincipalState, Vec<ObjectId>)> {
        people_of(&self.flat)
            .into_iter()
            .find(|(_, n, ..)| n == name)
            .map(|(id, _, state, groups)| (id, state, groups))
    }

    /// Whether an active administrator can log in for as long as they like.
    pub fn somebody_can_log_in(&self) -> bool {
        let active = administrators::active(&*self.flat, usize::MAX).unwrap();
        active.iter().any(|id| {
            self.person(id).is_some_and(|row| {
                let has_code = |c: &stored::StoredCode<'_>| !c.used && c.ends.is_none();
                row.credential.is_some() || row.code.as_ref().is_some_and(has_code)
            })
        })
    }

    pub fn is_administrator(&self, id: &ObjectId) -> bool {
        let active = administrators::active(&*self.flat, usize::MAX).unwrap();
        active.contains(id)
    }
}

/// Whether the realm has no administrator who may act.
fn is_empty(flat: &Flat) -> bool {
    administrators::active(flat, 1).unwrap().is_empty()
}

/// Whether it is the administrators' group, or in it at any level.
pub fn is_of_administrators(flat: &Flat, id: &ObjectId) -> bool {
    let mut people = People::new(flat);
    let all = match id.class() {
        Class::GROUP => people.group(id).cloned(),
        _ => people.about(id).map(|who| who.all.clone()),
    };
    *id == administrators() || all.is_ok_and(|all| all.contains(&administrators()))
}

/// Whether a person is in the administrators' group, at any level.
fn is_in(flat: &Flat, id: &ObjectId) -> bool {
    let mut people = People::new(flat);
    let who = people.about(id);
    who.is_ok_and(|who| who.all.contains(&administrators()))
}

/// No group is in itself, and nobody has too many levels above them.
fn check_groups(flat: &Flat) {
    let mut people = People::new(flat);
    for octets in flat.records.values() {
        let Ok(entry) = aspis_tree::record::decode(octets) else {
            continue;
        };
        match entry {
            Entry::Group(group) => {
                let id = ObjectId::from_octets(group.group);
                assert!(!people.group(&id).unwrap().contains(&id), "in itself");
            }
            Entry::Principal(person) => {
                let id = ObjectId::from_octets(person.principal);
                people.about(&id).unwrap();
            }
            _ => {}
        }
    }
}

/// Every person of a tree.
pub fn people_of(flat: &Flat) -> Vec<(ObjectId, String, PrincipalState, Vec<ObjectId>)> {
    let mut found = Vec::new();
    for (path, octets) in &flat.records {
        if let Ok(Entry::Principal(p)) = aspis_tree::record::check(path, octets)
            && p.kind == PrincipalKind::PERSON
        {
            let name = p.name.as_deref().unwrap_or_default().to_owned();
            let groups = p.groups.iter().map(ObjectId::from_octets).collect();
            found.push((ObjectId::from_octets(p.principal), name, p.state, groups));
        }
    }
    found
}

pub fn entry(entry: &Entry<'_>) -> (Path, Vec<u8>) {
    let key = match entry {
        Entry::Principal(p) => Key::Principal(ObjectId::from_octets(p.principal)),
        Entry::Group(g) => Key::Principal(ObjectId::from_octets(g.group)),
        Entry::TokenKey(k) => Key::TokenKey(TokenSlot::new(k.slot).unwrap()),
        _ => panic!("no such maker"),
    };
    (key.path(), encode(entry).unwrap())
}

pub fn person_record(
    id: ObjectId,
    name: Option<&str>,
    kind: PrincipalKind,
    groups: &[ObjectId],
) -> (Path, Vec<u8>) {
    let mut groups: Vec<_> = groups.iter().map(ObjectId::octets).collect();
    groups.sort_unstable();
    entry(&Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&groups),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: name.map(Into::into),
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }))
}

pub fn group_record(id: ObjectId, name: &str, groups: &[ObjectId]) -> (Path, Vec<u8>) {
    let mut groups: Vec<_> = groups.iter().map(ObjectId::octets).collect();
    groups.sort_unstable();
    entry(&Entry::Group(GroupRecord {
        group: id.octets(),
        name: name.into(),
        groups: Seq::Slice(&groups),
        unknown_: Unknown::default(),
    }))
}

pub fn token_key(slot: u8, name: &str) -> (Path, Vec<u8>) {
    let key = public(name).to_bytes();
    entry(&Entry::TokenKey(TokenKey {
        slot,
        key: Bytes::from(&key[..]),
        unknown_: Unknown::default(),
    }))
}

pub fn octets<const M: usize, const N: u32>(array: &Array<'_, u8, N>) -> [u8; M] {
    let octets: Vec<u8> = array.iter().collect();
    octets.try_into().unwrap()
}

impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Node")
    }
}

/// The provider's side of the world. It has the tree that the node has read.
pub struct Node {
    pub world: Rc<RefCell<World>>,
    shown: Option<(Rc<Flat>, u64, Time)>,
}

impl Node {
    fn follow(&mut self) {
        self.shown = self.world.borrow().shown();
    }
}

impl Outside for Node {
    fn tree(&self) -> Option<Epoch<'_>> {
        self.shown.as_ref().map(|(flat, epoch, confirmed)| Epoch {
            records: &**flat,
            epoch: *epoch,
            confirmed: *confirmed,
        })
    }

    fn reach(&mut self, epoch: u64, until: Time) -> bool {
        let fault = self.world.borrow_mut().begin(Call::Reach);
        self.follow();
        let mut world = self.world.borrow_mut();
        world.step();
        let is_there = fault.is_none() && self.shown.as_ref().is_some_and(|(_, e, _)| *e >= epoch);
        if !is_there && world.now < until {
            let left = until.since(world.now);
            world.wait(left);
        }
        is_there
    }

    fn submit(&mut self, set: &Set, _: Time) -> Result<u64, NotMade> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::Submit);
        if let Some(before) = world.before_submit.take() {
            before(&mut world);
        }
        if world.others_always {
            world.somebody_else();
        }
        if let Some(why) = world.refuses {
            return Err(why);
        }
        if !world.loses.is_empty() {
            if let Some(later) = world.loses.remove(0) {
                let at = world.now.after(later);
                world.late.push((set.clone(), at));
            }
            return Err(NotMade::Unknown);
        }
        let done = match fault {
            None => world.make(set),
            Some(Fault::Refused) => Err([NotMade::NotNow, NotMade::NoSpace][world.rng.below(2)]),
            Some(Fault::Lost) => match world.make(set) {
                Ok(epoch) if world.rng.below(2) == 0 => Err(NotMade::Unsigned(epoch)),
                Ok(_) => Err(NotMade::Unknown),
                no => no,
            },
            Some(Fault::Late) => {
                let at = world.now.after(world.rng.next() % (30 * SECOND));
                world.late.push((set.clone(), at));
                Err(NotMade::Unknown)
            }
            Some(Fault::Others) => {
                world.somebody_else();
                world.make(set)
            }
        };
        world.step();
        done
    }

    fn may(&mut self, question: &Question, _: Time) -> Result<bool, NoAnswer> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::May(question.action));
        world.step();
        if matches!(fault, Some(Fault::Refused | Fault::Lost)) {
            return Err(NoAnswer);
        }
        // It has read no newer tree than the provider, and hears which one that
        // is. An older one may still have somebody in a group.
        let (flat, epoch, _) = self.shown.as_ref().expect("asked without a tree");
        assert_eq!(
            question.min_epoch, *epoch,
            "it may answer from an older one"
        );
        let mut people = People::new(&**flat);
        let Ok(who) = people.about(&question.who) else {
            return Ok(false);
        };
        let is_in = |group| who.all.contains(&group);
        Ok(who.state == PrincipalState::ACTIVE
            && (question.action == actions::ME || is_in(administrators()) || is_in(helpers())))
    }

    fn is_restored(&mut self) -> Result<bool, NoAnswer> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::IsRestored);
        world.step();
        match fault {
            Some(Fault::Refused | Fault::Lost) => Err(NoAnswer),
            _ => Ok(world.restored),
        }
    }

    fn token_key(&mut self, _: Time) -> Result<Vec<u8>, NoAnswer> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::TokenKey);
        world.step();
        match fault {
            Some(Fault::Refused | Fault::Lost) => Err(NoAnswer),
            _ => Ok(public(world.key).to_bytes().to_vec()),
        }
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN], _: Time) -> Result<Vec<u8>, NotSigned> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::Sign);
        if let Some(during) = world.during_sign.take() {
            during(&mut world);
        }
        world.step();
        drop(world);
        self.follow();
        let world = self.world.borrow();
        if world.restored {
            return Err(NotSigned::Locked);
        }
        if fault.is_some() || !world.signs {
            return Err(NotSigned::NoAnswer);
        }
        // **Whatever crashed before:** the realm knows the key, and no token of
        // this key is from a date that is still to come.
        assert!(world.tree_has(world.key), "a key that isn't in the tree");
        assert!(world.pad().mark.is_none(), "the key has to go");
        let key = world.key;
        drop(world);
        let mut world = self.world.borrow_mut();
        let (date, now) = (world.date_now().unwrap(), world.now);
        let mut highest = (date, now);
        if let Some((last, at)) = world.signed {
            // The count may be too fast by the clock's own bound.
            let passed = now.since(at) - now.since(at) / 1_000_000 * 100;
            let last = last + i64::try_from(passed / SECOND).unwrap();
            assert!(date >= last - 121, "{date}, and {last} before");
            highest = highest.max((last, now));
        }
        world.signed = Some(highest);
        drop(world);
        Ok(signed(key, digest))
    }

    fn replace_key(&mut self, old: &[u8], _: Time) -> Result<Vec<u8>, NotReplaced> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::ReplaceKey);
        if world.restored || fault == Some(Fault::Refused) {
            return Err(NotReplaced::NoAnswer);
        }
        if old == &public(world.key).to_bytes()[..] {
            if !world.has_spare {
                return Err(NotReplaced::NoSpare);
            }
            assert!(world.pad().mark.is_some(), "no mark");
            let at = TOKEN_KEYS.iter().position(|key| *key == world.key).unwrap();
            world.key = TOKEN_KEYS[(at + 1) % TOKEN_KEYS.len()];
            world.replaced += 1;
            world.signed = None;
        }
        world.step();
        match fault {
            Some(Fault::Lost | Fault::Late) => Err(NotReplaced::NoAnswer),
            _ => Ok(public(world.key).to_bytes().to_vec()),
        }
    }

    fn read(&mut self, first: usize, count: usize) -> Result<Zeroizing<Vec<u8>>, NoAnswer> {
        let mut world = self.world.borrow_mut();
        if std::mem::take(&mut world.begins) {
            // A program does this as soon as it is started, and a test may let
            // time pass before. From here on the provider's clock runs.
            let now = world.now;
            world.signed = world.signed.map(|(last, _)| (last, now));
        }
        let fault = world.begin(Call::Read(first, count));
        world.step();
        let is_blind = world.now < world.blind_until;
        match fault {
            _ if is_blind => Err(NoAnswer),
            Some(Fault::Refused | Fault::Lost) => Err(NoAnswer),
            _ => {
                let octets = &world.store[first * SLOT..(first + count) * SLOT];
                Ok(Zeroizing::new(octets.to_vec()))
            }
        }
    }

    fn commit(&mut self, slots: &[Write]) -> Result<(), NoAnswer> {
        let kinds = slots.iter().map(|write| match write.slot {
            PAD_SLOT => Kind::Pad,
            _ => Kind::Name,
        });
        let mut world = self.world.borrow_mut();
        let mut fault = world.begin(Call::Commit(kinds.collect()));
        if let Some((left, blind)) = &mut world.blind_at {
            *left -= 1;
            if *left == 0 {
                fault = Some(*blind);
                world.blind_at = None;
                world.blind_until = world.now.after(10 * SECOND);
            }
        }
        if fault == Some(Fault::Refused) {
            return Err(NoAnswer);
        }
        for write in slots {
            assert_eq!(write.octets.len(), SLOT);
            let at = write.slot * SLOT;
            world.store[at..at + SLOT].copy_from_slice(&write.octets);
        }
        world.commits += 1;
        world.step();
        match fault {
            Some(Fault::Lost) => Err(NoAnswer),
            _ => Ok(()),
        }
    }

    fn now(&mut self) -> Time {
        self.world.borrow().now
    }

    fn date(&mut self) -> Option<i64> {
        let mut world = self.world.borrow_mut();
        world.begin(Call::Date);
        world.date_now()
    }

    fn clock(&mut self) -> Result<Clock, NoAnswer> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::Clock);
        world.step();
        if matches!(fault, Some(Fault::Refused | Fault::Lost)) {
            return Err(NoAnswer);
        }
        Ok(Clock {
            time: Some(Date {
                seconds: NOW,
                nanos: 5,
            }),
            at: world.now.0,
        })
    }

    fn confirm(&mut self, time: Date, at: u64, back: bool, _: Time) -> Result<(), NotConfirmed> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::Confirm(back));
        world.step();
        if fault == Some(Fault::Refused) {
            return Err(NotConfirmed::NotNow);
        }
        world.confirms.push((time, at, back));
        if world.confirm.is_ok() {
            world.date = Some(time.seconds - i64::try_from(world.now.0 / SECOND).unwrap());
        }
        match fault {
            Some(_) => Err(NotConfirmed::Unknown),
            None => world.confirm,
        }
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), NoAnswer> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::Random(out.len()));
        world.step();
        if world.random_fails || matches!(fault, Some(Fault::Refused | Fault::Lost)) {
            return Err(NoAnswer);
        }
        if !world.random_is_empty {
            out.fill_with(|| world.rng.next() as u8);
        }
        Ok(())
    }

    fn new_id(&mut self, class: Class) -> Result<ObjectId, NoAnswer> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::NewId);
        // A number that nobody heard of is lost, and never comes again.
        world.next_id += 1;
        world.step();
        if fault.is_some() {
            return Err(NoAnswer);
        }
        Ok(ObjectId::from_parts(
            Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
            ObjectId::FIRST_MINTED + world.next_id,
            ObjectId::VERSION_1,
            class,
            Random::from_octets([1, 2, 3, 4, 5]),
        ))
    }

    fn reserve(&mut self, cost: SealCost) -> Result<Memory, NoMemory> {
        let mut world = self.world.borrow_mut();
        let fault = world.begin(Call::Reserve(cost.memory_kib(), cost.passes()));
        if !world.has_memory || fault == Some(Fault::Refused) {
            return Err(NoMemory);
        }
        cost.reserve().map_err(|_| NoMemory)
    }

    fn derive(
        &mut self,
        typed: &[u8],
        salt: &Salt,
        cost: SealCost,
        memory: &mut Memory,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let call = Call::Derive(typed.len(), cost.memory_kib(), cost.passes());
        let mut world = self.world.borrow_mut();
        world.begin(call);
        world.wait(70 * SECOND / 1_000);
        if let Some(during) = world.during_derive.take() {
            during(&mut world);
        }
        world.step();
        drop(world);
        self.follow();
        passphrase::derive(typed, salt, cost, memory)
    }

    fn note(&mut self, note: Note) {
        self.world.borrow_mut().notes.push(note);
    }
}

/// A node with a provider, that can crash and start again.
pub struct Stand {
    pub world: Rc<RefCell<World>>,
    pub provider: Provider<Node>,
    pub cost: SealCost,
}

/// The node crashed in a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Crashed;

impl Stand {
    pub fn over(world: World, cost: SealCost) -> Self {
        let world = Rc::new(RefCell::new(world));
        let mut stand = Self {
            provider: provider(&world, cost),
            world,
            cost,
        };
        stand.settle();
        stand
    }

    /// The node starts again. Everything but the durable things is gone.
    pub fn restart(&mut self) {
        self.world.borrow_mut().crash_in = None;
        self.world.borrow_mut().starts();
        self.provider = provider(&self.world, self.cost);
    }

    /// Lets the provider do what it does by itself, for a while: at most 200
    /// steps, up to the point where it wants to be called much later.
    pub fn settle(&mut self) {
        for _ in 0..200 {
            self.provider.outside_mut().follow();
            let at = self.provider.work();
            let mut world = self.world.borrow_mut();
            if at > world.now.after(10 * SECOND) {
                return;
            }
            let left = at.since(world.now);
            world.wait(left);
        }
        panic!("it never rests");
    }

    /// Runs one call of the provider, in which the node may crash. Then it is
    /// started again.
    pub fn run<T>(&mut self, call: impl FnOnce(&mut Provider<Node>) -> T) -> Result<T, Crashed> {
        self.provider.outside_mut().follow();
        let provider = &mut self.provider;
        let done = catch_unwind(AssertUnwindSafe(|| call(provider)));
        done.map_err(|payload: Box<dyn Any + Send>| {
            if payload.downcast_ref::<Crash>().is_none() {
                resume_unwind(payload);
            }
            self.restart();
            Crashed
        })
    }

    /// The same where nothing crashes.
    pub fn call<T>(&mut self, call: impl FnOnce(&mut Provider<Node>) -> T) -> T {
        self.run(call).unwrap()
    }

    pub fn wait(&mut self, nanos: u64) {
        self.world.borrow_mut().wait(nanos);
    }

    /// The calls to the outside in `call`, and what it gave.
    pub fn watch<T>(&mut self, call: impl FnOnce(&mut Provider<Node>) -> T) -> (T, Vec<Call>) {
        self.world.borrow_mut().calls.clear();
        let done = self.call(call);
        (done, self.world.borrow().calls.clone())
    }

    /// Changes the tree from outside, as another service does.
    pub fn tree(&mut self, change: impl FnOnce(&mut Flat)) {
        change(self.world.borrow_mut().tree_now());
        self.provider.outside_mut().follow();
    }

    /// Ada has used her code, and has this passphrase.
    pub fn founded_over(world: World, cost: SealCost) -> Self {
        let mut stand = Self::over(world, cost);
        let code = first_code().text().as_str().to_owned();
        stand
            .call(|p| p.first_passphrase(&PAD, "ada", &code, ADAS))
            .unwrap();
        // Now no set from before the start can come any more.
        stand.wait(2 * MINUTE);
        stand
    }

    /// A new person with a passphrase, whom Ada made.
    pub fn person(&mut self, name: &str, passphrase: &str) -> ObjectId {
        let made = self.call(|p| p.create_person(&ada(), name)).unwrap();
        let code = made.code.text().as_str().to_owned();
        let opened = self
            .call(|p| p.first_passphrase(&PAD, name, &code, passphrase))
            .unwrap();
        self.call(|p| p.log_out(&PAD, opened.login));
        made.person
    }

    /// What holds whenever the provider has done what it does by itself, and
    /// nothing is under way: a row for each person, and none for anybody else.
    pub fn is_sound(&self) {
        let world = self.world.borrow();
        let mut there: Vec<_> = people_of(&world.flat).into_iter().map(|p| p.0).collect();
        there.sort_unstable();
        let mut rows = Vec::new();
        for (n, row) in world.people() {
            assert!(!row.pending, "slot {n} is half made");
            rows.push(ObjectId::from_octets(row.person));
        }
        rows.sort_unstable();
        assert_eq!(rows, there, "a row for each");
        assert!(world.somebody_can_log_in());
    }

    /// Waits until nothing is under way any more, without faults.
    pub fn calm(&mut self) {
        {
            let mut world = self.world.borrow_mut();
            (world.crash_in, world.fault_in, world.faults) = (None, None, 0);
            (world.blind_at, world.blind_until) = (None, Time(0));
            world.loses.clear();
            world.behind = None;
        }
        for _ in 0..3 {
            self.settle();
            self.wait(2 * MINUTE);
        }
        self.settle();
    }

    pub fn last_note(&self) -> Note {
        *self.world.borrow().notes.last().unwrap()
    }
}

/// Ada's passphrase, and others.
pub const ADAS: &str = "a horse on the third floor";
pub const BENS: &str = "seven grey boats at noon";
pub const NEW: &str = "nobody counts the lanterns";
pub const BAD: &str = "this one is not right at all";

/// A function of its own, since it takes much stack.
#[inline(never)]
pub fn signed(key: &str, digest: &[u8; PREHASH_LEN]) -> Vec<u8> {
    let (private, public) = &KEYS[key];
    let key = CompositeSigningKey::from_bytes(private, public).unwrap();
    let signature = key.sign_prehashed(digest, b"", &[9; RANDOMNESS_LEN]);
    signature.unwrap().to_bytes().to_vec()
}

fn provider(world: &Rc<RefCell<World>>, cost: SealCost) -> Provider<Node> {
    let mut node = Node {
        world: world.clone(),
        shown: None,
    };
    node.follow();
    Provider::with_cost(node, vec![pad_program(&realm())], cost)
}

/// The hash of a record, for a test that writes one itself.
pub fn hash_of(record: &[u8]) -> Hash {
    hash::record(record)
}
