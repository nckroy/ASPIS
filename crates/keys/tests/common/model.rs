// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of what is around the key service: a disk with a storage server,
//! an entropy service, a clock, and the searching thread. It can be crashed,
//! copied, resumed, slow and wrong, at any of its operations.
//!
//! **The signatures are stand-ins,** a hash of the public key, so that a
//! thousand runs take seconds. The wrapping of keys and the records are the
//! real ones.

use std::cell::{Cell, Ref, RefCell, RefMut};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use std::time::{Duration, Instant};

use aspis_crypto::composite::{PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_crypto::hash::sha512;
use aspis_keys::job::{Found, Job};
use aspis_keys::row::PAGE;
use aspis_keys::scheme::{Signature, Statement};
use aspis_keys::secret::PrivateKey;
use aspis_keys::service::{Client, Keys, Phase, ROOT_PIECE, RootError, Status};
use aspis_keys::world::*;
use aspis_keys::{AboutRoot, EmergencyDigest, Page, Purpose, ROWS, Row, Scheme, Slot};
use aspis_object_id::{Counter, ObjectId, Uuid};

// ---- Numbers ------------------------------------------------------------

/// xorshift64*.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    /// Whether something that happens `n` times in 100 happens.
    pub fn percent(&mut self, n: u64) -> bool {
        self.below(100) < n
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = (self.next() >> 32) as u8;
        }
    }
}

/// `n` runs per change, times `KEYS_RUNS_SCALE` if it is set.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KEYS_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    n.saturating_mul(scale)
}

/// A bound on a loop: steps and time. Broken code then fails, and doesn't
/// hang.
pub struct Bound {
    left: u64,
    end: Instant,
}

impl Bound {
    pub fn new(steps: u64, seconds: u64) -> Bound {
        Bound {
            left: steps,
            end: Instant::now() + Duration::from_secs(seconds),
        }
    }

    pub fn step(&mut self) {
        assert!(self.left > 0, "too many steps");
        assert!(Instant::now() < self.end, "too long");
        self.left -= 1;
    }
}

// ---- The stand-in for the composite scheme ------------------------------

/// `N` octets that follow from `parts`.
fn expand<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let head = sha512(&parts.concat());
    let mut rng = Rng::new(u64::from_be_bytes(head[..8].try_into().unwrap()));
    let mut out = [0; N];
    rng.fill(&mut out);
    out[..64].copy_from_slice(&head);
    out
}

pub struct Cheap;

pub struct CheapKey {
    public: Vec<u8>,
}

thread_local! {
    /// How many cheap keys are open now, and the most there were.
    static OPEN: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// How many keys this thread's services have open.
pub fn open_keys() -> usize {
    OPEN.get().0
}

/// The most keys that were open at once since the last call.
pub fn most_open_keys() -> usize {
    let (now, most) = OPEN.get();
    OPEN.set((now, now));
    most
}

impl CheapKey {
    fn new(public: &[u8]) -> Box<Self> {
        let (now, most) = OPEN.get();
        OPEN.set((now + 1, most.max(now + 1)));
        Box::new(CheapKey {
            public: public.to_vec(),
        })
    }
}

impl Drop for CheapKey {
    fn drop(&mut self) {
        let (now, most) = OPEN.get();
        OPEN.set((now - 1, most));
    }
}

/// What [`Cheap`] makes of a seed.
pub fn cheap_key(seed: &[u8]) -> Found {
    let private: [u8; PRIVATE_KEY_LEN] = expand(&[b"private", seed]);
    Found {
        public: Box::new(expand(&[b"public", &private])),
        private: PrivateKey::copied(&private).unwrap(),
    }
}

fn cheap_tag(public: &[u8], context: &[u8], digest: &[u8], random: &[u8]) -> [u8; 64] {
    let len = [context.len() as u8];
    sha512(&[public, &len, context, digest, random].concat())
}

/// Whether `signature` is one by the key for `public`, and its random octets.
pub fn cheap_verify(
    public: &[u8],
    context: &[u8],
    digest: &[u8; 64],
    signature: &Signature,
) -> Option<[u8; 112]> {
    let random: [u8; 112] = signature[64..176].try_into().unwrap();
    (signature[..64] == cheap_tag(public, context, digest, &random)).then_some(random)
}

thread_local! {
    /// What happens to the machine in the middle of a signature.
    static WHILE_SIGNING: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// Has `what` happen while the next signature is being made.
pub fn while_signing(what: impl FnOnce() + 'static) {
    WHILE_SIGNING.with(|w| *w.borrow_mut() = Some(Box::new(what)));
}

fn parts_are_sound(random: &[u8; 112]) -> bool {
    [&random[..32], &random[32..64], &random[64..]]
        .iter()
        .all(|p| p.iter().any(|b| *b != 0))
}

impl Scheme for Cheap {
    type Key = CheapKey;

    fn open(private: &PrivateKey, public: &[u8]) -> Option<Box<CheapKey>> {
        let expected: [u8; PUBLIC_KEY_LEN] = expand(&[b"public", private.octets()]);
        (public == expected).then(|| CheapKey::new(public))
    }

    fn sign(
        key: &CheapKey,
        digest: &[u8; 64],
        context: &[u8],
        random: &[u8; 112],
    ) -> Option<Box<Signature>> {
        if let Some(what) = WHILE_SIGNING.with(|w| w.borrow_mut().take()) {
            what();
        }
        if !parts_are_sound(random) {
            return None;
        }
        let mut out = Box::new([0; SIGNATURE_LEN]);
        out[..64].copy_from_slice(&cheap_tag(&key.public, context, digest, random));
        out[64..176].copy_from_slice(random);
        Some(out)
    }

    /// The genesis key's hash, the operational key's, the time and the realm.
    fn certify(genesis: &CheapKey, s: &Statement<'_>, random: &[u8; 112]) -> Option<Vec<u8>> {
        parts_are_sound(random).then(|| cheap_certificate(&genesis.public, s.key, s.realm.as_str()))
    }

    fn request(key: &CheapKey, random: &[u8; 112]) -> Option<Vec<u8>> {
        parts_are_sound(random).then(|| cheap_request(&key.public))
    }
}

pub fn cheap_certificate(genesis: &[u8], key: &[u8], realm: &str) -> Vec<u8> {
    [&sha512(genesis)[..], &sha512(key), realm.as_bytes()].concat()
}

/// The request by this key.
pub fn cheap_request(key: &[u8]) -> Vec<u8> {
    [&b"request"[..], &sha512(key)].concat()
}

// ---- The disk -----------------------------------------------------------

/// What a disk keeps. A clone is a copy of the disk.
#[derive(Clone, Default, PartialEq)]
pub struct Disk {
    /// The slot's two copies. A start reads the first.
    pub slot: [Vec<u8>; 2],
    /// Rows whose page can't be read, until it is written again.
    pub unreadable: BTreeSet<usize>,
    /// Each authority's last number that is taken.
    pub counters: BTreeMap<Uuid, u64>,
    pub objects: BTreeMap<ObjectId, Vec<[u8; PAGE]>>,
    /// The test damaged the slot, so nobody may use it or write over it.
    pub slot_is_damaged: bool,
}

impl Disk {
    /// The slot, if it is one.
    pub fn slot(&self) -> Option<Slot> {
        Slot::decode(&self.slot[0]).ok()
    }

    pub fn set_slot(&mut self, octets: Vec<u8>) {
        self.slot = [octets.clone(), octets];
        self.slot_is_damaged = false;
    }

    /// The table that the slot names.
    pub fn table(&self) -> Option<&Vec<[u8; PAGE]>> {
        self.objects.get(&self.slot()?.key_table?)
    }

    pub fn table_mut(&mut self) -> &mut Vec<[u8; PAGE]> {
        let id = self.slot().unwrap().key_table.unwrap();
        self.objects.get_mut(&id).unwrap()
    }

    /// The keys whose row opens under the slot's wrapping keys, with their
    /// rows' numbers.
    pub fn keys(&self) -> Vec<(usize, Row)> {
        let (Some(slot), Some(table)) = (self.slot(), self.table()) else {
            return Vec::new();
        };
        table
            .iter()
            .enumerate()
            .filter_map(|(n, page)| {
                let has = slot.wrapping_keys.get(n).is_some();
                match Page::read(page, has) {
                    Ok(Page::Key(row)) => Some((n, row)),
                    _ => None,
                }
            })
            .collect()
    }

    /// The keys that may sign, if this is their own machine's disk. The next
    /// operational key isn't one.
    pub fn live(&self) -> Vec<(usize, Row)> {
        let Some(slot) = self.slot() else {
            return Vec::new();
        };
        let mut keys = self.keys();
        keys.retain(|(n, row)| {
            row.about().incarnation == slot.incarnation
                && !slot.must_renew
                && slot.next.map(usize::from) != Some(*n)
        });
        keys
    }
}

/// The wrapping key of a row, as a slot's record has it.
pub fn wrapping_key_in(record: &[u8], row: usize) -> Option<[u8; 32]> {
    use aspis_interfaces::aspis::keys::record::v1::types::GenesisRecord;
    use idl_rt::wire::{DecodeCx, Mode, decode_all};
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let record = decode_all(record, &mut cx, GenesisRecord::decode).ok()?;
    let held = record
        .wrapping_keys
        .iter()
        .find(|k| usize::from(k.row) == row)?;
    let octets: Vec<u8> = held.key.iter().collect();
    octets.try_into().ok()
}

/// A row's nonce, from its page.
pub fn nonce_in(page: &[u8; PAGE]) -> Vec<u8> {
    use aspis_interfaces::aspis::keys::record::v1::types;
    use idl_rt::wire::{DecodeCx, Mode, decode_all};
    let len = u32::from_be_bytes(page[..4].try_into().unwrap()) as usize;
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let row = decode_all(&page[4..4 + len], &mut cx, types::Row::decode).unwrap();
    row.nonce.iter().collect()
}

// ---- The machine --------------------------------------------------------

/// An operation that the service asked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Machine,
    Generate(usize),
    GeneratePr(usize),
    Facts,
    Read(usize),
    Put(usize),
    Replace,
    Renew(Uuid),
    Reserve(u32),
    MakeTable,
    ReadRow(usize),
    WriteRow(usize),
}

/// Where a crash falls.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum When {
    Before,
    /// Between the slot's two copies. For any other operation it is after.
    Half,
    After,
}

/// How a call to the storage server ends, if not as it should.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// It takes no changes.
    Offline,
    /// It never answers. The change is made, or not.
    Never { made: bool },
    /// The disk fails in the middle of a change: the slot has one new copy.
    Media,
    /// The storage server starts again just before the call.
    Restart,
}

type Script = Box<dyn FnOnce(&mut Sim)>;

/// The payload of a crash.
pub struct Crash;

pub struct Sim {
    pub now: u64,
    pub rng: Rng,
    pub disk: Disk,
    pub serial: Option<Vec<u8>>,
    pub generation: Option<[u8; 16]>,
    staging: Vec<u8>,

    // The entropy service.
    pub restores: u64,
    /// Whether the service has the restore eventcount.
    pub eventcount: bool,
    /// Whether an answer of the entropy service brings it.
    pub brings_eventcount: bool,
    pub new_machines: u64,
    /// The machine changed, and the entropy service hasn't looked yet.
    pub unseen_change: bool,
    pub paused_until: u64,
    pub physical: bool,
    pub entropy_answers: bool,
    /// So many answers of zeros come next.
    pub zeros: u32,
    /// The octets given for signatures.
    pub given: HashSet<[u8; 112]>,

    // The searching thread.
    pub searches: u64,
    pub finds_nothing: u32,
    /// The keys that the next searches find. Without them it makes cheap
    /// ones.
    pub stock: Vec<Found>,

    // What happens to the operations.
    pub ops: usize,
    pub trace: Vec<Op>,
    pub crash_at: Option<(usize, When)>,
    pub scripts: BTreeMap<usize, Script>,
    /// Before the n-th look at the restore eventcount from now on.
    pub on_look: Option<(usize, Script)>,
    pub looks: usize,
    /// How long the storage server takes.
    pub latency: u64,
    /// When the calls of the turn under way must have ended.
    pub turn_ends: Option<u64>,
    /// Each storage operation asks this for its trouble.
    pub trouble: Option<Box<dyn FnMut(Op) -> Option<Trouble>>>,
    /// What becomes of a piece of the slot that is read.
    pub on_read: Option<fn(usize, &mut Piece)>,

    pub changes: u64,
    pub notes: Vec<Note>,
}

impl Sim {
    fn enter(&mut self, op: Op) {
        self.ops += 1;
        assert!(self.ops < 1_000_000, "the service never stops asking");
        self.trace.push(op);
        if let Some(script) = self.scripts.remove(&self.ops) {
            script(self);
        }
    }

    fn crashes(&self, when: When) {
        if self.crash_at == Some((self.ops, when)) {
            resume_unwind(Box::new(Crash));
        }
    }

    /// The machine was resumed. Whoever resumed it says so at once.
    pub fn resume(&mut self) {
        self.restores += 1;
        self.paused_until = self.now + SECOND;
    }

    /// The machine is another one now, which only the entropy service can
    /// see, when it looks.
    pub fn become_a_copy(&mut self) {
        self.unseen_change = true;
    }

    /// The entropy service looks.
    pub fn look(&mut self) {
        if std::mem::take(&mut self.unseen_change) {
            self.new_machines += 1;
            self.resume();
        }
    }

    /// When a call must have ended that may take `most`.
    fn limit(&self, most: u64) -> Time {
        let alone = self.now + most;
        Time(self.turn_ends.map_or(alone, |turn| alone.min(turn)))
    }

    fn entropy(&mut self, op: Op, until: Time) -> Result<(), EntropyError> {
        self.enter(op);
        assert_eq!(until, self.limit(ENTROPY_LIMIT), "the entropy limit");
        self.crashes(When::Before);
        if until.0 <= self.now {
            return Err(EntropyError::NoAnswer);
        }
        if !self.entropy_answers {
            self.now = until.0;
            return Err(EntropyError::NoAnswer);
        }
        self.now += SECOND / 1000;
        self.eventcount |= self.brings_eventcount;
        self.look();
        self.crashes(When::After);
        self.crashes(When::Half);
        Ok(())
    }

    fn draw(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if self.now < self.paused_until {
            return Err(EntropyError::NotYet(Shortage::Reseed));
        }
        if self.zeros > 0 {
            self.zeros -= 1;
            out.fill(0);
            return Ok(());
        }
        self.rng.fill(out);
        if let Ok(random) = <[u8; 112]>::try_from(&*out) {
            self.given.insert(random);
        }
        Ok(())
    }

    /// One call to the storage server. `change` is told whether only half of
    /// it gets to the disk.
    fn store<T>(
        &mut self,
        op: Op,
        until: Time,
        change: impl FnOnce(&mut Sim, bool) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.enter(op);
        assert_eq!(until, self.limit(STORAGE_LIMIT), "the storage limit");
        self.crashes(When::Before);
        if until.0 <= self.now {
            // Nobody is asked.
            return Err(StoreError::Offline);
        }
        let changes = matches!(
            op,
            Op::Replace | Op::Renew(_) | Op::Reserve(_) | Op::MakeTable | Op::WriteRow(_)
        );
        let trouble = match &mut self.trouble {
            Some(trouble) => trouble(op),
            None => None,
        };
        match trouble {
            Some(Trouble::Never { made }) => {
                if made {
                    let _ = change(self, false);
                }
                self.now = until.0;
                self.crashes(When::After);
                self.crashes(When::Half);
                return Err(StoreError::Unknown);
            }
            Some(Trouble::Media) if changes => {
                let _ = change(self, true);
                return Err(StoreError::Unknown);
            }
            Some(Trouble::Offline) if changes => return Err(StoreError::Offline),
            Some(Trouble::Restart) => self.staging.clear(),
            _ => {}
        }
        if self.latency > until.0 - self.now {
            self.now = until.0;
            return Err(StoreError::Unknown);
        }
        self.now += self.latency;
        assert!(self.now <= until.0);
        let half = self.crash_at == Some((self.ops, When::Half));
        let answer = change(self, half);
        self.crashes(When::Half);
        self.crashes(When::After);
        answer
    }

    /// With `half`, the second copy stays as it is, however old it is.
    fn set_slot(&mut self, record: Vec<u8>, half: bool) {
        if !half {
            self.disk.slot[1].clone_from(&record);
        }
        self.disk.slot[0] = record;
    }

    fn staged(&mut self, len: usize) -> Result<Vec<u8>, StoreError> {
        let staged = std::mem::take(&mut self.staging);
        if staged.len() == len {
            Ok(staged)
        } else {
            Err(StoreError::Staging)
        }
    }
}

/// The machine that a run of the service sees.
#[derive(Clone)]
pub struct World {
    pub sim: Rc<RefCell<Sim>>,
    job: Rc<Job>,
}

impl World {
    /// A machine with an empty disk that has a serial.
    pub fn new(seed: u64) -> World {
        World {
            sim: Rc::new(RefCell::new(Sim {
                now: SECOND,
                rng: Rng::new(seed),
                disk: Disk::default(),
                serial: Some(b"DISK-1".to_vec()),
                generation: None,
                staging: Vec::new(),
                restores: 0,
                eventcount: false,
                brings_eventcount: true,
                new_machines: 0,
                unseen_change: false,
                paused_until: 0,
                physical: true,
                entropy_answers: true,
                zeros: 0,
                given: HashSet::new(),
                searches: 0,
                finds_nothing: 0,
                stock: Vec::new(),
                ops: 0,
                trace: Vec::new(),
                crash_at: None,
                scripts: BTreeMap::new(),
                on_look: None,
                looks: 0,
                latency: SECOND / 100,
                turn_ends: None,
                trouble: None,
                on_read: None,
                changes: 0,
                notes: Vec::new(),
            })),
            job: Rc::new(Job::new()),
        }
    }

    pub fn sim(&self) -> RefMut<'_, Sim> {
        self.sim.borrow_mut()
    }

    pub fn see(&self) -> Ref<'_, Sim> {
        self.sim.borrow()
    }

    pub fn job(&self) -> &Job {
        &self.job
    }

    /// A run of the service on this machine.
    pub fn start(&self, first_run: bool) -> Service {
        self.start_with(first_run)
    }

    /// The same, with keys of another scheme.
    pub fn start_with<S: Scheme>(&self, first_run: bool) -> Keys<World, S> {
        let world = World {
            sim: self.sim.clone(),
            job: Rc::new(Job::new()),
        };
        let mut sim = self.sim();
        sim.staging.clear();
        // The one before had it, not this one.
        sim.eventcount = false;
        drop(sim);
        Keys::new(world, first_run)
    }

    /// The power goes, and comes back.
    pub fn reboot(&self) {
        let mut sim = self.sim();
        sim.restores = 0;
        sim.new_machines = 0;
        sim.unseen_change = false;
        sim.paused_until = 0;
        sim.crash_at = None;
        sim.scripts.clear();
        sim.on_look = None;
        sim.trouble = None;
        sim.ops = 0;
        sim.trace.clear();
        sim.notes.clear();
    }

    /// The searching thread does what it was asked.
    pub fn search(&self) -> bool {
        let Some(seed) = self.job.begin() else {
            return false;
        };
        let mut sim = self.sim();
        sim.searches += 1;
        if sim.finds_nothing > 0 {
            sim.finds_nothing -= 1;
            self.job.finish(None);
        } else if sim.stock.is_empty() {
            self.job.finish(Some(&cheap_key(&seed[..])));
        } else {
            self.job.finish(Some(&sim.stock.remove(0)));
        }
        true
    }
}

pub type Service = Keys<World, Cheap>;

impl Clock for World {
    fn now(&mut self) -> Time {
        Time(self.see().now)
    }
}

impl Entropy for World {
    fn restores(&mut self) -> Option<u64> {
        let mut sim = self.sim();
        sim.looks += 1;
        if let Some((n, script)) = sim.on_look.take() {
            if n <= 1 {
                script(&mut sim);
            } else {
                sim.on_look = Some((n - 1, script));
            }
        }
        sim.eventcount.then_some(sim.restores)
    }

    fn machine(&mut self, until: Time) -> Result<Machine, EntropyError> {
        let mut sim = self.sim();
        sim.entropy(Op::Machine, until)?;
        Ok(Machine {
            new_machines: sim.new_machines,
            vm_generation: sim.generation,
        })
    }

    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        let mut sim = self.sim();
        sim.entropy(Op::Generate(out.len()), until)?;
        sim.draw(out)
    }

    fn generate_pr(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        let mut sim = self.sim();
        sim.entropy(Op::GeneratePr(out.len()), until)?;
        if !sim.physical {
            return Err(EntropyError::NotYet(Shortage::Physical));
        }
        sim.draw(out)
    }
}

impl Storage for World {
    fn facts(&mut self, until: Time) -> Result<Facts, StoreError> {
        self.sim().store(Op::Facts, until, |s, _| {
            Ok(Facts {
                counters: !s.disk.counters.is_empty(),
                serial: s.serial.clone(),
            })
        })
    }

    fn read(
        &mut self,
        at: usize,
        part: &mut [u8; PIECE],
        until: Time,
    ) -> Result<Piece, StoreError> {
        self.sim().store(Op::Read(at), until, |s, _| {
            let record = &s.disk.slot[0];
            let len = (record.len() - at).min(PIECE);
            part[..len].copy_from_slice(&record[at..at + len]);
            let mut piece = Piece {
                len,
                record: record.len(),
            };
            if let Some(change) = s.on_read {
                change(at, &mut piece);
            }
            Ok(piece)
        })
    }

    fn put(&mut self, at: usize, part: &[u8], until: Time) -> Result<(), StoreError> {
        assert!((1..=PIECE).contains(&part.len()));
        self.sim().store(Op::Put(at), until, |s, _| {
            if at == 0 {
                s.staging.clear();
            }
            if at + part.len() == s.staging.len() && s.staging[at..] == *part {
                return Ok(());
            }
            if at != s.staging.len() {
                return Err(StoreError::Staging);
            }
            s.staging.extend(part);
            assert!(s.staging.len() <= 8192);
            Ok(())
        })
    }

    fn replace(&mut self, len: usize, until: Time) -> Result<(), StoreError> {
        self.sim().store(Op::Replace, until, |s, half| {
            let record = s.staged(len)?;
            s.set_slot(record, half);
            Ok(())
        })
    }

    fn renew(&mut self, len: usize, authority: Uuid, until: Time) -> Result<(), StoreError> {
        self.sim().store(Op::Renew(authority), until, |s, half| {
            if s.disk.counters.contains_key(&authority) {
                return Err(StoreError::HasRow);
            }
            if s.disk.counters.len() >= 64 {
                return Err(StoreError::Full);
            }
            let record = s.staged(len)?;
            s.disk.counters.insert(authority, 0);
            s.set_slot(record, half);
            Ok(())
        })
    }

    fn reserve(
        &mut self,
        authority: Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), StoreError> {
        self.sim().store(Op::Reserve(count), until, |s, _| {
            let mark = s
                .disk
                .counters
                .get_mut(&authority)
                .ok_or(StoreError::Gone)?;
            let stored = (*mark != 0).then_some(*mark);
            let block = Counter::resume(stored).reserve(count.into()).unwrap();
            *mark = block.mark(stored);
            Ok((block.first(), block.last()))
        })
    }

    fn make_table(&mut self, table: &ObjectId, until: Time) -> Result<(), StoreError> {
        self.sim().store(Op::MakeTable, until, |s, _| {
            let pages = s
                .disk
                .objects
                .entry(*table)
                .or_insert_with(|| vec![[0; PAGE]; ROWS]);
            assert!(pages.iter().flatten().all(|b| *b == 0));
            Ok(())
        })
    }

    fn read_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &mut [u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError> {
        self.sim().store(Op::ReadRow(row), until, |s, _| {
            let pages = s.disk.objects.get(table).ok_or(StoreError::Gone)?;
            if s.disk.unreadable.contains(&row) {
                return Err(StoreError::Unreadable);
            }
            page.copy_from_slice(&pages[row]);
            Ok(())
        })
    }

    fn write_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &[u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError> {
        self.sim().store(Op::WriteRow(row), until, |s, _| {
            let pages = s.disk.objects.get_mut(table).ok_or(StoreError::Gone)?;
            pages[row] = *page;
            s.disk.unreadable.remove(&row);
            Ok(())
        })
    }
}

impl Searcher for World {
    fn job(&self) -> &Job {
        &self.job
    }

    fn go(&mut self) {}
}

impl Watcher for World {
    fn changed(&mut self) {
        self.sim().changes += 1;
    }

    fn note(&mut self, note: Note) {
        self.sim().notes.push(note);
    }
}

// ---- Runs ---------------------------------------------------------------

/// Runs `f`, and says whether the machine crashed in it.
pub fn crashes<T>(f: impl FnOnce() -> T) -> Result<T, Crash> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|payload| match payload.downcast::<Crash>() {
        Ok(crash) => *crash,
        Err(other) => resume_unwind(other),
    })
}

/// One step of the service's own work: its thread runs, the searching thread
/// runs, and the clock goes on to when the service wants to run again.
pub fn turn<S: Scheme>(keys: &mut Keys<World, S>) {
    let again = keys.work();
    let world = keys.world().clone();
    let now = world.see().now;
    assert!(
        again.0 >= now && again.0 <= now + 5 * SECOND,
        "it sleeps for ever"
    );
    if !world.search() {
        let mut sim = world.sim();
        sim.now = sim.now.max(again.0);
    }
}

/// Runs the service until `done`, or fails.
pub fn until<S: Scheme>(
    keys: &mut Keys<World, S>,
    what: &str,
    mut done: impl FnMut(&Keys<World, S>) -> bool,
) {
    let mut bound = Bound::new(2_000, 20);
    while !done(keys) {
        bound.step();
        turn(keys);
        assert!(bound.left > 1, "never: {what}, but {:?}", keys.status());
    }
}

/// Runs it until it has nothing left to do: it serves, with an operational
/// key and a spare.
pub fn settle<S: Scheme>(keys: &mut Keys<World, S>) -> Status {
    until(keys, "serving", |k| {
        k.phase() == Phase::Serving && k.status().spare && k.bind(Purpose::Operational).is_ok()
    });
    turn(keys);
    keys.status()
}

/// A root key's file, and what was given out with it.
#[derive(Clone)]
pub struct Saved {
    pub public: Vec<u8>,
    pub emergency: EmergencyDigest,
    pub file: Vec<u8>,
    pub recovery: [u8; 32],
}

/// Makes a root key and saves it, up to a good `check`: what comes before the
/// `end` of a founding's session. The service has a spare.
pub fn save_root<S: Scheme>(
    keys: &mut Keys<World, S>,
    client: Client,
    about: AboutRoot,
) -> Result<Saved, RootError> {
    let made = keys.make_root(client, about)?;
    let (public, emergency) = (made.public_key.to_vec(), *made.emergency);
    keys.seal_root(client)?;
    let file = keys.sealed_root(client)?.to_vec();
    let recovery = *keys.root_recovery(client)?;
    for (n, piece) in file.chunks(ROOT_PIECE).enumerate() {
        keys.fill_root(client, (n * ROOT_PIECE) as u16, piece)?;
    }
    keys.check_root(client, file.len() as u16, &recovery)?;
    Ok(Saved {
        public,
        emergency,
        file,
        recovery,
    })
}

/// The digest that the tests have signed.
pub const DIGEST: [u8; 64] = [0x5a; 64];

/// A started service on a machine of its own, with a tree key.
pub fn with_tree(seed: u64) -> (World, Service, ObjectId) {
    let world = World::new(seed);
    let mut keys = world.start(true);
    settle(&mut keys);
    let tree = keys.create(Purpose::Tree).unwrap();
    settle(&mut keys);
    keys.sign(&tree, &DIGEST).unwrap();
    (world, keys, tree)
}
