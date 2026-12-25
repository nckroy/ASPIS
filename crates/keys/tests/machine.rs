// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service against its model (ADR 0086, ADR 0087), with a crash at each operation and a
//! start after it: once for every operation of a fixed life, and in seeded
//! runs, 1,000 per change, times `KEYS_RUNS_SCALE` if it is set. A failure
//! prints its seed, and `KEYS_SEED=<seed>` runs that one alone.
//!
//! **A client asks for a signature by every stored key between any two steps
//! of the service.** What it may get is judged by the disk and by what the
//! test did to the machine, and not by what the service says of itself
//! ([`Judge`]).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use aspis_crypto::hash::{sha3_256, sha512};
use aspis_keys::scheme::Signature;
use aspis_keys::service::{Client, KeyState, ManageError, Phase, Which};
use aspis_keys::succession::{CONTEXT, Succession};
use aspis_keys::world::{SECOND, STORAGE_LIMIT};
use aspis_keys::{About, Asking, EmergencyDigest, Page, Purpose, ROWS, asking};
use aspis_object_id::{ObjectId, Uuid, authority};
use common::model::*;

/// What a start must do, from the tables of ADR 0087, rules 3 and 4. It
/// shares nothing with the service's own decision.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Expected {
    /// The slot can't be used.
    Fail,
    /// A new machine was noticed in this boot.
    Stop,
    /// A new identity.
    Renew,
    /// The slot's identity.
    Keep(Uuid),
}

fn expected(sim: &Sim) -> Expected {
    let record = &sim.disk.slot[0];
    let new_machine = sim.new_machines > 0;
    if sim.disk.slot_is_damaged {
        return Expected::Fail;
    }
    if record.is_empty() {
        return if new_machine {
            Expected::Stop
        } else {
            Expected::Renew
        };
    }
    let Some(slot) = sim.disk.slot() else {
        return Expected::Fail;
    };
    let gone_or_other = |stored: Option<&[u8]>, seen: Option<&[u8]>| match stored {
        Some(stored) => seen != Some(stored),
        None => false,
    };
    if new_machine {
        Expected::Stop
    } else if slot.must_renew
        || gone_or_other(slot.signs.disk_serial.as_deref(), sim.serial.as_deref())
        || gone_or_other(
            slot.signs.vm_generation.as_ref().map(|g| &g[..]),
            sim.generation.as_ref().map(|g| &g[..]),
        )
    {
        Expected::Renew
    } else {
        Expected::Keep(slot.authority())
    }
}

/// What the test knows, apart from the service.
struct Judge {
    world: World,
    /// What this start must do.
    expected: Expected,
    /// The slot as the start found it.
    found: Vec<u8>,
    /// Each key that was ever seen, with its public key.
    keys: BTreeMap<ObjectId, Vec<u8>>,
    /// Keys whose end was answered for.
    ended: BTreeSet<ObjectId>,
    /// Rows that nobody may write to, as they were damaged.
    damaged: BTreeMap<usize, (About, Vec<u8>)>,
    /// The same for rows that can't be read.
    unreadable: BTreeMap<usize, Vec<u8>>,
    /// The wrapping key of each row that has a key in it.
    secrets: BTreeMap<usize, [u8; 32]>,
    /// Each emergency key that `certify_node` was asked to store, with its
    /// realm.
    named: BTreeSet<(EmergencyDigest, String)>,
    /// The one that the slot had when it was last looked at.
    emergency: Option<(EmergencyDigest, String)>,
    /// The random octets of every signature.
    used: BTreeSet<Vec<u8>>,
    /// The identity was given up, and the answer said so.
    renounced: Option<Uuid>,
    /// Somebody asked for that, and there was no answer.
    asked: Option<Uuid>,
    signatures: u64,
}

impl Judge {
    fn new(world: &World) -> Judge {
        let mut judge = Judge {
            world: world.clone(),
            expected: Expected::Renew,
            found: Vec::new(),
            keys: BTreeMap::new(),
            ended: BTreeSet::new(),
            damaged: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            secrets: BTreeMap::new(),
            named: BTreeSet::new(),
            emergency: None,
            used: BTreeSet::new(),
            renounced: None,
            asked: None,
            signatures: 0,
        };
        judge.start();
        judge
    }

    /// A run of the service starts now.
    fn start(&mut self) {
        let sim = self.world.see();
        self.expected = expected(&sim);
        self.asked = None;
        self.found = sim.disk.slot[0].clone();
    }

    /// Whether a key may sign: the node has its identity, and nobody noticed
    /// a new machine.
    fn may_act(&self) -> bool {
        let node = self.world.see().disk.slot().map(|s| s.authority());
        self.has_identity() && self.world.see().new_machines == 0 && node != self.renounced
    }

    /// Whether the slot's identity is this node's: the start kept it, or it
    /// was made since.
    fn has_identity(&self) -> bool {
        let sim = self.world.see();
        let Some(slot) = sim.disk.slot() else {
            return false;
        };
        match self.expected {
            Expected::Fail | Expected::Stop => false,
            Expected::Keep(node) => slot.authority() == node,
            Expected::Renew => {
                sim.disk.slot[0] != self.found
                    && (!slot.must_renew || self.asked == Some(slot.authority()))
                    && sim.disk.counters.contains_key(&slot.authority())
            }
        }
    }

    /// Asks for everything that must not be given.
    fn check(&mut self, keys: &mut Service) {
        for (_, row) in self.world.see().disk.keys() {
            let public = self
                .keys
                .entry(row.about().key)
                .or_insert_with(|| row.public_key().to_vec());
            assert_eq!(*public, row.public_key(), "an ID has two keys");
        }
        let every: Vec<ObjectId> = self.keys.keys().copied().collect();
        for key in every {
            let digest: [u8; 64] = [self.signatures as u8; 64];
            let Ok(signature) = keys.sign(&key, &digest) else {
                continue;
            };
            self.signatures += 1;
            assert!(self.may_act(), "signed as {:?}", self.expected);
            assert!(!self.ended.contains(&key), "a destroyed key signed");
            let live = self.world.see().disk.live();
            let row = live.iter().find(|(_, row)| row.about().key == key);
            let (_, row) = row.expect("a key signed that isn't live on the disk");
            let context = row.about().purpose.context();
            let random = cheap_verify(&self.keys[&key], context, &digest, &signature)
                .expect("a wrong signature");
            assert!(self.world.see().given.contains(&random), "its own octets");
            assert!(self.used.insert(random.to_vec()), "octets used twice");
        }
        // One operational key signs at most, and the next one doesn't.
        let mut operational = 0;
        for listed in keys.list() {
            let Some(about) = listed.about else { continue };
            let is_operational = about.purpose == Purpose::Operational;
            operational += u32::from(listed.state == KeyState::Live && is_operational);
            if listed.state == KeyState::Next {
                let slot = self.world.see().disk.slot().unwrap();
                // The disk may be further than the service knows.
                let named = slot.next.map(usize::from);
                assert!(is_operational && named.is_none_or(|n| n == listed.row));
            }
        }
        assert!(operational <= 1, "two operational keys");
        let status = keys.status();
        assert!(status.node.is_none() || status.node != self.renounced);
        if let Some(node) = status.node {
            let sim = self.world.see();
            assert!(
                self.has_identity(),
                "told {node} as {:?}: {:?} {} {:?}",
                self.expected,
                sim.disk.slot().map(|s| (s.authority(), s.must_renew)),
                sim.new_machines,
                sim.trace
            );
            assert_eq!(sim.disk.slot().unwrap().authority(), node);
            assert!(sim.disk.counters.contains_key(&node));
        }
        let sim = self.world.see();
        if self.expected == Expected::Fail {
            assert_eq!(sim.disk.slot[0], self.found, "a damaged slot was changed");
        }
        // Whatever crashes and whatever the machine becomes, no slot has an
        // emergency key that nobody named for its realm, and none loses it but
        // to another realm.
        if let Some(slot) = sim.disk.slot() {
            let realm = slot.realm.as_ref().map(|r| r.as_str());
            let is = |e: &aspis_keys::Emergency| (*e.key.digest(), e.realm.as_str().to_string());
            let has = slot.emergency.as_ref().map(is);
            if let Some(has) = &has {
                assert!(self.named.contains(has));
                assert!(realm.is_none_or(|r| r == has.1), "another realm's");
            } else if let Some((_, was)) = &self.emergency {
                assert!(realm.is_some_and(|r| r != was), "it is lost");
            }
            self.emergency = has;
        }
        if let Some(named) = sim.disk.slot().and_then(|s| s.key_table) {
            let there = sim.disk.objects.contains_key(&named);
            assert!(there, "the slot names a table that isn't there");
        }
        if let Some(table) = sim.disk.table() {
            // Nobody may write over these, but whoever asked for their end.
            for (row, (about, page)) in &self.damaged {
                assert!(table[*row][..] == page[..], "row {row}, {about:?}");
            }
            for (row, page) in &self.unreadable {
                assert!(table[*row][..] == page[..], "row {row}, unreadable");
            }
            // Once a row is cleared, neither copy of the slot opens what the
            // disk may still have of it.
            for (row, page) in table.iter().enumerate() {
                if page.iter().any(|b| *b != 0) {
                    if let Some(secret) = wrapping_key_in(&sim.disk.slot[0], row) {
                        self.secrets.insert(row, secret);
                    }
                } else if let Some(secret) = self.secrets.remove(&row) {
                    for copy in &sim.disk.slot {
                        let has = copy.windows(32).any(|w| w == secret);
                        assert!(!has, "row {row} was cleared, and can be opened");
                    }
                }
            }
        }
    }

    /// Ends the key in a damaged row.
    fn destroy_row(&mut self, keys: &mut Service, row: usize) -> Result<(), ManageError> {
        let sim = self.world.see();
        let secret = wrapping_key_in(&sim.disk.slot[0], row);
        let held = sim.disk.keys().into_iter().find(|k| k.0 == row);
        drop(sim);
        let is_damaged =
            |l: &aspis_keys::service::Listed| (l.row, l.state) == (row, KeyState::Damaged);
        if keys.list().iter().any(is_damaged) {
            self.damaged.remove(&row);
            self.unreadable.remove(&row);
        }
        keys.destroy_row(row as u8)?;
        self.ended.extend(held.map(|(_, held)| held.about().key));
        let sim = self.world.see();
        for copy in &sim.disk.slot {
            assert_eq!(wrapping_key_in(copy, row), None);
            let has = secret.is_some_and(|s| copy.windows(32).any(|w| w == s));
            assert!(!has, "a copy of the slot has the wrapping key");
        }
        Ok(())
    }

    /// Changes the operational key, or a part of that.
    fn rotate(&mut self, keys: &mut Service, part: u64) -> Result<(), ManageError> {
        let next = |keys: &Service| {
            let listed = keys.list();
            let next = listed.iter().find(|l| l.state == KeyState::Next);
            next.and_then(|l| l.about.as_ref()).map(|a| a.key)
        };
        let public = |judge: &Judge, key: &ObjectId| {
            let held = judge.world.see().disk.keys();
            let row = held.iter().find(|k| k.1.about().key == *key).unwrap();
            row.1.public_key().to_vec()
        };
        match part {
            0..3 => {
                let made = keys.make_next()?;
                assert!(self.may_act());
                assert_eq!(next(keys), Some(made));
            }
            3 => {
                let ca = authority::node(&[0x5a; 2350]);
                let asked = keys.request(Which::Next, &ca)?;
                assert!(self.may_act());
                let public = public(self, &next(keys).unwrap());
                assert_eq!(asked.request, cheap_request(&public));
                let node = self.world.see().disk.slot().unwrap().authority();
                let said = Asking::new(ca, node, &public).encode().unwrap();
                let digest = sha512(&said);
                let random = cheap_verify(&public, asking::CONTEXT, &digest, &asked.asking);
                let random = random.unwrap();
                assert!(self.world.see().given.contains(&random), "its own octets");
                assert!(self.used.insert(random.to_vec()), "octets used twice");
            }
            4 => {
                let said = keys.succession()?;
                assert!(self.may_act());
                let slot = self.world.see().disk.slot().unwrap();
                let statement = Succession::decode(&said.statement).unwrap();
                let new = next(keys).unwrap_or_else(|| keys.bind(Purpose::Operational).unwrap());
                assert_eq!(statement.key, sha3_256(&public(self, &new)));
                assert_eq!(statement.present, slot.authority());
                assert_eq!(Some(&statement.realm), slot.realm.as_ref());
                let signature: &Signature = said.signature[..].try_into().unwrap();
                let digest = sha512(&said.statement);
                let by = &said.public_key;
                let random = cheap_verify(by, CONTEXT, &digest, signature).unwrap();
                assert!(self.world.see().given.contains(&random), "its own octets");
                assert!(self.used.insert(random.to_vec()), "octets used twice");
                // Whose key it was, the disk still says.
                let held = self.world.see().disk.keys();
                let row = held.iter().find(|k| k.1.public_key() == by).unwrap();
                assert_eq!(row.1.about().key.authority(), statement.earlier);
            }
            _ => {
                let Some(key) = next(keys) else {
                    return Err(ManageError::NoSuchKey);
                };
                let old = keys.bind(Purpose::Operational).ok();
                keys.switch_key(&key)?;
                assert!(self.may_act());
                assert_eq!(keys.bind(Purpose::Operational), Ok(key));
                self.ended.extend(old);
            }
        }
        Ok(())
    }

    /// Stores an emergency key for the realm that the slot has.
    fn take_emergency(&mut self, keys: &mut Service, n: u8) -> Result<(), ManageError> {
        let realm = self.world.see().disk.slot().and_then(|s| s.realm);
        let realm = realm.map_or(REALMS[0].to_string(), |r| r.as_str().to_string());
        let mut key = common::emergency_octets().1;
        *key.last_mut().unwrap() = n;
        self.named.insert((sha3_256(&key), realm.clone()));
        keys.take_emergency(&realm, &key)
    }

    /// Gives the identity up.
    fn renounce(&mut self, keys: &mut Service) -> Result<(), ManageError> {
        let Some(node) = keys.status().node else {
            return Err(ManageError::OtherNode);
        };
        let answer = keys.renounce(&node);
        if answer == Err(ManageError::Unfinished) {
            self.asked = Some(node);
        }
        answer?;
        assert!(keys.wants_reboot());
        let held = self.world.see().disk.keys();
        let of_the_realm = |k: &&(usize, aspis_keys::Row)| {
            let about = k.1.about();
            about.purpose != Purpose::Operational
        };
        assert_eq!(held.iter().find(of_the_realm), None);
        self.renounced = Some(node);
        Ok(())
    }

    /// Has a root key made, saved and erased, and the node certified for it.
    fn found(&mut self, keys: &mut Service, realm: &str) -> Result<(), String> {
        let us = Client(1);
        let saved = save_root(keys, us, common::about_root()).map_err(|e| format!("{e:?}"));
        // One that isn't saved goes too.
        if keys.end_root(us).is_err() {
            keys.root_client_left(us);
        }
        let digest = saved?.emergency;
        self.named.insert((digest, realm.to_string()));
        let certificate =
            keys.certify_node(realm, 1_800_000_000, Some(&digest), Which::Operational);
        certificate.map_err(|e| format!("{e:?}"))?;
        let stored = self.world.see().disk.slot().unwrap().emergency.unwrap();
        assert_eq!(
            (*stored.key.digest(), stored.realm.as_str()),
            (digest, realm)
        );
        Ok(())
    }

    fn destroy(&mut self, keys: &mut Service, key: &ObjectId) -> Result<(), ManageError> {
        let sim = self.world.see();
        let row = sim
            .disk
            .keys()
            .into_iter()
            .find(|k| k.1.about().key == *key);
        let secret = row
            .as_ref()
            .and_then(|(n, _)| wrapping_key_in(&sim.disk.slot[0], *n));
        let page = row
            .as_ref()
            .and_then(|(n, _)| sim.disk.table().map(|t| t[*n]));
        drop(sim);
        // Whoever asks for its end may have it, at once or later.
        self.damaged.retain(|_, (about, _)| about.key != *key);
        keys.destroy(key)?;
        self.ended.insert(*key);
        let (Some(secret), Some((n, row)), Some(page)) = (secret, row, page) else {
            return Ok(());
        };
        let sim = self.world.see();
        for copy in &sim.disk.slot {
            assert!(
                !copy.windows(32).any(|w| w == secret),
                "a copy of the slot has the wrapping key"
            );
        }
        // Whoever puts the old row back can't open it.
        let slot = sim.disk.slot().unwrap();
        assert!(slot.wrapping_keys.get(n).is_none());
        assert_eq!(Page::read(&page, false), Ok(Page::Destroyed));
        for other in 0..ROWS {
            if let Some(wrapping_key) = slot.wrapping_keys.get(other) {
                assert!(row.open(wrapping_key).is_err());
            }
        }
        Ok(())
    }
}

const PURPOSES: [Purpose; 6] = Purpose::ALL;
const REALMS: [&str; 2] = ["realm.test", "other.test"];

// ---- A crash at each operation of a fixed life --------------------------

/// What a run does, a part at a time.
type Part = fn(&mut Judge, &mut Service);

fn key_for(judge: &Judge, purpose: Purpose) -> Option<ObjectId> {
    let keys = judge.world.see().disk.keys();
    keys.iter()
        .find(|k| k.1.about().purpose == purpose)
        .map(|k| k.1.about().key)
}

/// Goes on until it serves with a spare, and checks at each step.
fn calm(judge: &mut Judge, keys: &mut Service) {
    let mut bound = Bound::new(500, 20);
    loop {
        bound.step();
        judge.check(keys);
        let ready = keys.status().spare && keys.bind(Purpose::Operational).is_ok();
        let over = matches!(keys.phase(), Phase::Stopping | Phase::Failed);
        if over || (ready && keys.phase() == Phase::Serving) {
            return;
        }
        turn(keys);
    }
}

const LIFE: [(&str, Part); 8] = [
    ("a start", |_, _| {}),
    ("create", |_, keys| {
        let _ = keys.create(Purpose::Tree);
    }),
    ("found a realm", |judge, keys| {
        let _ = judge.found(keys, REALMS[0]);
    }),
    ("create another", |_, keys| {
        let _ = keys.create(Purpose::RpcCa);
    }),
    ("destroy", |judge, keys| {
        if let Some(key) = key_for(judge, Purpose::RpcCa) {
            let _ = judge.destroy(keys, &key);
        }
    }),
    ("move the disk", |judge, keys| {
        judge.world.reboot();
        judge.world.sim().serial = Some(b"DISK-2".to_vec());
        *keys = judge.world.start(true);
        judge.start();
    }),
    ("confirm", |judge, keys| {
        if let Some(key) = key_for(judge, Purpose::Tree) {
            let _ = keys.confirm(&key);
        }
    }),
    ("become a copy", |judge, keys| {
        judge.world.sim().become_a_copy();
        if let Some(key) = key_for(judge, Purpose::Tree) {
            keys.sign(&key, &DIGEST).unwrap_err();
        }
    }),
];

/// Lives the whole life. The part `n` crashes at its operation `op`. False
/// if it has fewer.
fn live_with_a_crash(n: usize, op: usize, when: When, same_boot: bool) -> bool {
    let world = World::new(77);
    let mut judge = Judge::new(&world);
    let mut keys = world.start(true);
    let mut crashed = false;
    for (i, (name, part)) in LIFE.iter().enumerate() {
        if i == n {
            // The move clears the count of operations, so its part begins
            // with the start.
            let before = if i == 5 { 0 } else { world.see().ops };
            world.sim().crash_at = Some((before + op, when));
        }
        let crash = world.see().crash_at;
        let result = crashes(|| {
            part(&mut judge, &mut keys);
            if world.see().crash_at.is_none() {
                world.sim().crash_at = crash;
            }
            calm(&mut judge, &mut keys);
        });
        if result.is_err() {
            assert_eq!(i, n, "{name}");
            crashed = true;
            world.sim().crash_at = None;
            if same_boot {
                keys = world.start(false);
            } else {
                world.reboot();
                keys = world.start(true);
            }
            judge.start();
            calm(&mut judge, &mut keys);
        }
        if i == n && !crashed {
            return false;
        }
    }
    // It was a copy at last. The next boot has a new identity, unless the
    // service ended before the mark: then only a sign could tell.
    world.reboot();
    let mut keys = world.start(true);
    judge.start();
    calm(&mut judge, &mut keys);
    assert_eq!(keys.phase(), Phase::Serving, "{:?}", keys.status());
    // The tree's key is still there, unless its row was never written.
    if n > 1 {
        let tree = key_for(&judge, Purpose::Tree).expect("the tree's key is lost");
        keys.confirm(&tree).unwrap();
        keys.sign(&tree, &DIGEST).unwrap();
    }
    assert!(judge.signatures > 20);
    // The later identities have the emergency key, unless the crash was in
    // the part that names it.
    assert!(judge.emergency.is_some() || n == 2);
    true
}

/// Each part, each of its operations, before it, in its middle and after
/// it, and then a start in the same boot or in the next. That includes the
/// crash between the advance and the mark in the slot, and those between
/// the slot and the table in `create` and `destroy`.
#[test]
fn a_crash_at_every_operation() {
    let began = Instant::now();
    let mut crashes = 0;
    for part in 0..LIFE.len() {
        let mut op = 1;
        loop {
            assert!(op < 200, "part {part} never ends");
            assert!(began.elapsed().as_secs() < 120, "too long");
            let mut any = false;
            for when in [When::Before, When::Half, When::After] {
                for same_boot in [false, true] {
                    any |= live_with_a_crash(part, op, when, same_boot);
                }
            }
            if !any {
                break;
            }
            crashes += 1;
            op += 1;
        }
        assert!(op > 1, "part {part} has no operation");
    }
    assert!(crashes > 90, "only {crashes} operations");
    println!("{crashes} operations, {:?}", began.elapsed());
}

// ---- Seeded runs ---------------------------------------------------------

/// Runs per change.
const RUNS: u64 = 1_000;

#[derive(Default, Debug)]
struct Totals {
    signatures: u64,
    /// The keys that a client had made, by their purposes' places. The
    /// operational one is nearly always made by itself.
    made: [u64; PURPOSES.len()],
    crashes: u64,
    stops: u64,
    failures: u64,
    renewals: u64,
    destroyed: u64,
    /// Damaged rows that were ended by their number.
    rows: u64,
    unfinished: u64,
    founded: u64,
    /// The calls of a change of keys that succeeded, and of those the changes
    /// themselves.
    rotated: u64,
    switched: u64,
    renounced: u64,
}

impl Totals {
    fn count(&mut self, error: Option<ManageError>) {
        self.unfinished += u64::from(error == Some(ManageError::Unfinished));
    }
}

/// One thing that a client or the world does.
fn something(rng: &mut Rng, judge: &mut Judge, keys: &mut Service, totals: &mut Totals) {
    let known: Vec<ObjectId> = judge.keys.keys().copied().collect();
    let any =
        |rng: &mut Rng| (!known.is_empty()).then(|| known[rng.below(known.len() as u64) as usize]);
    let world = judge.world.clone();
    match rng.below(100) {
        0..12 => {
            let place = rng.below(PURPOSES.len() as u64) as usize;
            let made = keys.create(PURPOSES[place]);
            totals.made[place] += u64::from(made.is_ok());
            totals.count(made.err());
        }
        12..18 => {
            if let Some(key) = any(rng) {
                let ended = judge.ended.len();
                let answer = judge.destroy(keys, &key);
                totals.count(answer.err());
                totals.destroyed += (judge.ended.len() - ended) as u64;
            }
        }
        18..28 => {
            if let Some(key) = any(rng) {
                totals.count(keys.confirm(&key).err());
            }
        }
        28..34 => {
            let realm = REALMS[rng.below(2) as usize];
            if rng.percent(50) {
                totals.founded += u64::from(judge.found(keys, realm).is_ok());
            }
            if let Ok(certificate) =
                keys.certify_node(realm, 1_800_000_000, None, Which::Operational)
            {
                assert!(judge.may_act());
                let sim = world.see();
                let slot = sim.disk.slot().unwrap();
                assert_eq!(slot.realm.as_ref().unwrap().as_str(), realm);
                let live = sim.disk.live();
                let operational = live
                    .iter()
                    .find(|k| Ok(k.1.about().key) == keys.bind(Purpose::Operational))
                    .unwrap();
                let key = operational.1.public_key();
                let right = cheap_certificate(slot.public_key(), key, realm);
                assert!(certificate == right, "another key was certified");
            }
        }
        34 => world.sim().resume(),
        35 | 60..63 => {
            // Any row, or the first damaged one if there is one.
            let mut row = rng.below(2 * ROWS as u64) as usize;
            if row >= ROWS {
                let listed = keys.list();
                let damaged = listed.iter().find(|l| l.state == KeyState::Damaged);
                row = damaged.map_or(0, |l| l.row);
            }
            let answer = judge.destroy_row(keys, row);
            totals.rows += u64::from(answer.is_ok());
            totals.count(answer.err());
        }
        36 => world.sim().become_a_copy(),
        37 => {
            world.sim().become_a_copy();
            world.sim().look();
        }
        38..42 => {
            let physical = world.see().physical;
            world.sim().physical = !physical;
        }
        42..44 => {
            let answers = world.see().entropy_answers;
            world.sim().entropy_answers = !answers;
        }
        44..46 => world.sim().zeros = 1 + rng.below(4) as u32,
        46..48 => world.sim().finds_nothing = rng.below(9) as u32,
        48..58 => {
            // The storage server has trouble with some of the next calls.
            let mut odds = rng.clone();
            let mut calls = 1 + rng.below(12);
            let changes = rng.percent(60);
            world.sim().trouble = Some(Box::new(move |op| {
                if changes && !matches!(op, Op::Replace | Op::Renew(_) | Op::WriteRow(_)) {
                    return None;
                }
                calls = calls.checked_sub(1)?;
                match odds.below(8) {
                    0 | 1 => Some(Trouble::Offline),
                    2 => Some(Trouble::Never { made: false }),
                    3 => Some(Trouble::Never { made: true }),
                    4 => Some(Trouble::Media),
                    5 => Some(Trouble::Restart),
                    _ => None,
                }
            }));
        }
        58..60 => {
            world.sim().latency = match rng.below(3) {
                0 => STORAGE_LIMIT - SECOND,
                1 => STORAGE_LIMIT + 1,
                _ => SECOND / 100,
            }
        }
        63..79 => {
            // Half of the changes go on with one that was begun.
            let part = rng.below(10);
            let answer = judge.rotate(keys, part);
            totals.rotated += u64::from(answer.is_ok());
            totals.switched += u64::from(answer.is_ok() && part > 4);
            totals.count(answer.err());
        }
        79..81 => {
            let answer = judge.take_emergency(keys, rng.below(3) as u8);
            totals.count(answer.err());
        }
        81 if rng.percent(25) => {
            let answer = judge.renounce(keys);
            totals.renounced += u64::from(answer.is_ok());
            totals.count(answer.err());
        }
        _ => {}
    }
}

/// What happens to the machine while it is off.
fn between_boots(rng: &mut Rng, judge: &mut Judge) {
    let world = judge.world.clone();
    world.reboot();
    let mut sim = world.sim();
    // Whoever makes another next key ends the one that can't be read, and so
    // does a new identity.
    let next = sim.disk.slot().and_then(|s| s.next).map(usize::from);
    sim.physical = true;
    sim.entropy_answers = true;
    sim.finds_nothing = 0;
    sim.zeros = 0;
    sim.latency = SECOND / 100;
    match rng.below(20) {
        0..3 => sim.serial = Some(vec![b'A' + rng.below(20) as u8]),
        3 => sim.serial = None,
        4 => sim.generation = Some([rng.below(3) as u8; 16]),
        5 => sim.generation = None,
        6 => {
            sim.disk.set_slot(Vec::new());
            judge.emergency = None;
            judge.damaged.clear();
            judge.unreadable.clear();
            judge.secrets.clear();
        }
        7 if !sim.disk.slot[0].is_empty() && !sim.disk.slot_is_damaged => {
            // Damage that never heals.
            let at = 21 + rng.below(400) as usize;
            sim.disk.slot[0][at] ^= 1 << rng.below(8);
            sim.disk.slot_is_damaged = true;
        }
        8..11 => {
            let keys = sim.disk.keys();
            if !keys.is_empty() {
                let (row, key) = &keys[rng.below(keys.len() as u64) as usize];
                let page = &mut sim.disk.table_mut()[*row];
                // In the encrypted key, so that the row still says which it
                // is.
                let len = u32::from_be_bytes(page[..4].try_into().unwrap()) as usize;
                page[len - rng.below(300) as usize] ^= 1 << rng.below(8);
                let page = page.to_vec();
                if let Some(held) = judge.unreadable.get_mut(row) {
                    held.clone_from(&page);
                }
                if next != Some(*row) {
                    judge.damaged.insert(*row, (key.about().clone(), page));
                }
            }
        }
        11..13 => {
            // Some page can't be read, and others can be read again.
            judge.unreadable.clear();
            sim.disk.unreadable.clear();
            let keys = sim.disk.keys();
            if !keys.is_empty() {
                let row = keys[rng.below(keys.len() as u64) as usize].0;
                let page = sim.disk.table().unwrap()[row].to_vec();
                sim.disk.unreadable.insert(row);
                if next != Some(row) {
                    judge.unreadable.insert(row, page);
                }
            }
        }
        _ => {}
    }
}

fn run(seed: u64, totals: &mut Totals) {
    let mut rng = Rng::new(seed);
    let world = World::new(rng.next());
    let mut judge = Judge::new(&world);
    let mut first_run = true;
    let runs = 3 + rng.below(4);
    let mut bound = Bound::new(3_000, 60);
    for _ in 0..runs {
        let mut keys = world.start(first_run);
        judge.start();
        totals.renewals += u64::from(judge.expected == Expected::Renew);
        if rng.percent(70) {
            let when = [When::Before, When::Half, When::After][rng.below(3) as usize];
            let op = world.see().ops + 1 + rng.below(90) as usize;
            world.sim().crash_at = Some((op, when));
        }
        let steps = 10 + rng.below(90);
        let eventful = rng.percent(80);
        let crashed = crashes(|| {
            for _ in 0..steps {
                bound.step();
                judge.check(&mut keys);
                if eventful && rng.percent(40) {
                    something(&mut rng, &mut judge, &mut keys, totals);
                    judge.check(&mut keys);
                }
                turn(&mut keys);
            }
            judge.check(&mut keys);
        })
        .is_err();
        totals.crashes += u64::from(crashed);
        totals.stops += u64::from(keys.phase() == Phase::Stopping);
        totals.failures += u64::from(keys.phase() == Phase::Failed);
        world.sim().crash_at = None;
        // The same boot goes on, or another begins.
        first_run = !(crashed && rng.percent(40));
        if first_run {
            between_boots(&mut rng, &mut judge);
        }
    }

    // In a quiet boot the node always comes to serve, unless its slot is
    // damaged.
    world.reboot();
    let mut sim = world.sim();
    sim.physical = true;
    sim.entropy_answers = true;
    sim.finds_nothing = 0;
    sim.zeros = 0;
    sim.latency = SECOND / 100;
    drop(sim);
    let mut keys = world.start(true);
    judge.start();
    calm(&mut judge, &mut keys);
    let failed = judge.expected == Expected::Fail;
    let phase = if failed {
        Phase::Failed
    } else {
        Phase::Serving
    };
    assert_eq!(keys.phase(), phase, "{:?}", keys.status());
    if !failed {
        turn(&mut keys);
        turn(&mut keys);
        for listed in keys.list() {
            let Some(about) = listed.about else { continue };
            assert_ne!(listed.state, KeyState::Destroyed);
            let signs = keys.sign(&about.key, &DIGEST).is_ok();
            assert_eq!(signs, listed.state == KeyState::Live, "{about:?}");
        }
    }
    totals.signatures += judge.signatures;
}

#[test]
fn seeded_runs() {
    let mut totals = Totals::default();
    if let Ok(seed) = std::env::var("KEYS_SEED") {
        run(seed.parse().unwrap(), &mut totals);
        println!("{totals:?}");
        return;
    }
    let began = Instant::now();
    let count = runs(RUNS);
    // Ten minutes for a thousand runs is far more than a slow host needs.
    let most = 600 * count.div_ceil(RUNS);
    for seed in 0..count {
        assert!(began.elapsed().as_secs() < most, "too long");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run(seed, &mut totals);
        }));
        if let Err(e) = result {
            eprintln!("KEYS_SEED={seed}");
            std::panic::resume_unwind(e);
        }
    }
    println!("{count} runs in {:?}: {totals:?}", began.elapsed());
    // They reached what they are for.
    let [_, realms @ ..] = totals.made;
    assert!(realms.iter().all(|n| *n > count / 25), "{totals:?}");
    assert!(totals.signatures > 20 * count, "{totals:?}");
    assert!(totals.crashes > count, "{totals:?}");
    assert!(totals.stops > count / 20, "{totals:?}");
    assert!(totals.failures > count / 50, "{totals:?}");
    assert!(totals.renewals > count, "{totals:?}");
    assert!(totals.destroyed > count / 10, "{totals:?}");
    assert!(totals.rows > count / 200, "{totals:?}");
    assert!(totals.rotated > count / 5, "{totals:?}");
    assert!(totals.switched > count / 40, "{totals:?}");
    assert!(totals.renounced > count / 100, "{totals:?}");
    assert!(totals.unfinished > count / 20, "{totals:?}");
    assert!(totals.founded > count / 20, "{totals:?}");
}
