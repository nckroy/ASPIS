// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of what is around the service: a storage server with its disk, a
//! key service, an entropy service, a time service and a clock. At each call
//! it can be slow, refuse, never answer, lose an answer, or stop the machine.
//!
//! It also watches the service: each call's limit, each page that is touched
//! after a commit, each file that a commit leaves out, and each body that the
//! disk ever held or that was to be signed.

use std::{
    cell::{Ref, RefCell, RefMut},
    collections::{BTreeMap, BTreeSet},
    panic::resume_unwind,
    rc::Rc,
};

use aspis_authz::{
    Scheme,
    limits::*,
    state::{self, State},
    world::*,
};
use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PREHASH_LEN, PUBLIC_KEY_LEN, RANDOMNESS_LEN,
    SIGNATURE_LEN, prehash,
};
use aspis_object_id::{Class, ObjectId, Random, Uuid, well_known};
use aspis_tree::{
    hash,
    root::{self, Contents, Date, RootBody, RootError, TreeKey},
};

use super::Rng;

/// One page, shared by the two states of a file until one of them changes.
type Page = Rc<[u8; PAGE]>;

/// A file's pages, and its length.
#[derive(Clone, Default)]
pub struct Octets {
    pages: Vec<Page>,
}

impl Octets {
    pub fn resize(&mut self, size: u64) {
        assert!(size.is_multiple_of(PAGE as u64), "a size of {size}");
        let pages = size as usize / PAGE;
        assert!(pages >= self.pages.len(), "a file gets shorter");
        self.pages.resize(pages, Rc::new([0; PAGE]));
    }

    pub fn size(&self) -> u64 {
        (self.pages.len() * PAGE) as u64
    }

    fn split(at: u64) -> (usize, usize) {
        (at as usize / PAGE, at as usize % PAGE)
    }

    /// Octets from anywhere, over as many pages as it takes.
    pub fn get(&self, at: u64, len: usize) -> Vec<u8> {
        let place = |i: usize| Self::split(at + i as u64);
        let octet = |i| self.pages[place(i).0][place(i).1];
        (0..len).map(octet).collect()
    }

    pub fn page(&self, n: usize) -> &[u8; PAGE] {
        &self.pages[n]
    }

    /// Changes one octet, as a test's damage.
    fn flip(&mut self, at: u64) {
        let (page, octet) = Self::split(at);
        Rc::make_mut(&mut self.pages[page])[octet] ^= 1;
    }

    /// How many pages have other octets than in `old`, where there are zeros
    /// past its end.
    fn changed(&self, old: &Self) -> usize {
        let zeros = Rc::new([0; PAGE]);
        let old = old.pages.iter().chain(std::iter::repeat(&zeros));
        let pages = self.pages.iter().zip(old);
        pages.filter(|(a, b)| !Rc::ptr_eq(a, b) && a != b).count()
    }
}

pub type Files = BTreeMap<ObjectId, Octets>;

/// What the service asks for, for the tests that pick one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Op {
    Revert,
    Delete(File),
    Open(File),
    Close(File),
    Create(File),
    Resize(File),
    Commit,
    Entropy,
    Date,
    Node,
    PublicKey,
    Sign,
    Read(File),
    Write(File),
}

impl Op {
    fn is_storage(self) -> bool {
        use Op::*;
        matches!(
            self,
            Revert | Delete(_) | Open(_) | Close(_) | Create(_) | Resize(_) | Commit
        )
    }

    fn is_page(self) -> bool {
        matches!(self, Self::Read(_) | Self::Write(_))
    }
}

/// What becomes of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    /// It is answered, after so long.
    Well(u64),
    /// It is refused. Of a page: it never comes.
    Refused,
    /// The volume is full.
    Full,
    /// Nobody answers in time. It may have been done all the same.
    Silent { done: bool },
    /// The program ends before the call, or once it was done. With `power`
    /// the whole machine does.
    Crash { done: bool, power: bool },
    /// The signature is wrong.
    Wrong,
}

/// The payload of a crash.
pub struct Crash {
    pub power: bool,
}

/// Decides each call's fate, by its number since the last reset.
type Fates = Box<dyn FnMut(usize, Op) -> Fate>;

/// The key service's key.
#[derive(Clone)]
pub enum Signer {
    /// A stand-in, which signs with a hash.
    Cheap(Box<CompositeVerifyingKey>),
    Real(&'static CompositeSigningKey),
}

impl Signer {
    pub fn public(&self) -> &CompositeVerifyingKey {
        match self {
            Self::Cheap(key) => key,
            Self::Real(key) => key.verifying_key(),
        }
    }

    fn sign(&self, digest: &[u8; PREHASH_LEN], rng: &mut Rng) -> Box<[u8; SIGNATURE_LEN]> {
        match self {
            Self::Cheap(key) => {
                let id = hash::key_id(&key.to_bytes());
                Box::new(cheap(id.as_octets(), digest))
            }
            Self::Real(key) => {
                let mut random = [0; RANDOMNESS_LEN];
                rng.fill(&mut random);
                let signature = key.sign_prehashed(digest, root::CONTEXT, &random).unwrap();
                Box::new(signature.to_bytes())
            }
        }
    }
}

/// The stand-in's signature of a digest.
fn cheap(key: &[u8; 32], digest: &[u8; PREHASH_LEN]) -> [u8; SIGNATURE_LEN] {
    let mut out = [0; SIGNATURE_LEN];
    out[..32].copy_from_slice(key);
    out[32..32 + PREHASH_LEN].copy_from_slice(digest);
    out
}

/// **The stand-in for the check of a signature.** Real ones take about 10 ms
/// each to make, so 500 lives of some hundred epochs would take minutes.
/// `real.rs` runs fewer lives with real ones.
pub struct Cheap;

impl Scheme for Cheap {
    type Verified = RootBody;

    fn verify(body: &RootBody, signature: &[u8; SIGNATURE_LEN], key: &TreeKey) -> Option<RootBody> {
        let digest = prehash(&body.octets());
        let right = body.key_id() == key.id() && body.generation() == key.generation();
        (right && *signature == cheap(key.id().as_octets(), &digest)).then_some(*body)
    }

    /// The fields of the next body, written without the library, which takes
    /// only a root whose real signature was checked (ADR 0084, rule 11).
    fn next(last: &RootBody, key: &TreeKey, contents: Contents) -> Result<RootBody, RootError> {
        if last.key_id() != key.id() {
            return Err(RootError::Key);
        }
        let mut out = last.octets()[..20].to_vec();
        out.extend(last.realm().octets());
        out.extend(last.generation().get().to_be_bytes());
        out.extend(last.key_id().octets());
        out.extend((last.epoch().get() + 1).to_be_bytes());
        out.extend(last.hash().octets());
        out.extend(contents.tree.octets());
        out.extend(contents.audit.octets());
        out.push(contents.issued.is_some().into());
        if let Some(date) = contents.issued {
            out.extend(date.seconds().to_be_bytes());
            out.extend(date.nanos().to_be_bytes());
        }
        RootBody::decode(&out)
    }
}

/// The `n`th authority that a node of the model may have. The first is 9.
pub fn authority(n: u8) -> Uuid {
    Uuid::v8_from_hash(&[n; 16])
}

pub struct Sim {
    pub now: u64,
    pub rng: Rng,
    /// As it was last committed.
    pub durable: Files,
    /// As the storage server has it now.
    pub files: Files,
    open: BTreeMap<File, ObjectId>,
    numbers: u64,
    /// Who the key service says that the node is.
    pub identity: Identity,
    pub signer: Signer,
    /// The date at the clock's 0, if the node has one.
    pub date: Option<i64>,
    /// How many seconds the date that the service hears is wrong by.
    pub wrong: i64,

    pub fates: Fates,
    /// The calls since the last reset, and the ones that the service made.
    pub ops: usize,
    pub trace: Vec<Op>,

    // The turn.
    began: u64,
    committed: bool,
    pub longest: u64,

    // What there was, ever.
    /// Each epoch's one body.
    pub bodies: BTreeMap<u64, Vec<u8>>,
    /// The epochs of the commits since the last reset.
    pub commits: Vec<u64>,
    /// How many commits of a realm there ever were.
    pub stored: u64,
    /// The most pages that a commit had, for each kind of file.
    pub pages: BTreeMap<File, usize>,
    pub most_pages: usize,
    pub changes: u64,
    pub notes: Vec<Note>,
}

impl Sim {
    pub fn new(seed: u64, signer: Signer) -> Self {
        Self {
            now: SECOND,
            rng: Rng::new(seed),
            durable: Files::new(),
            files: Files::new(),
            open: BTreeMap::new(),
            numbers: 0x2_0000,
            identity: Identity {
                node: authority(9),
                former: None,
                incarnation: 1,
                lost_slot: false,
            },
            signer,
            date: Some(1_800_000_000),
            wrong: 0,
            fates: Box::new(|_, _| Fate::Well(SECOND / 1000)),
            ops: 0,
            trace: Vec::new(),
            began: 0,
            committed: false,
            longest: 0,
            bodies: BTreeMap::new(),
            commits: Vec::new(),
            stored: 0,
            pages: BTreeMap::new(),
            most_pages: 0,
            changes: 0,
            notes: Vec::new(),
        }
    }

    pub fn state_id(&self) -> ObjectId {
        well_known::authz_state(self.identity.node).unwrap()
    }

    /// Every call goes well, each after a millisecond.
    pub fn all_well(&mut self) {
        self.reset(|_, _| Fate::Well(SECOND / 1000));
    }

    /// Counts the calls anew, with these fates.
    pub fn reset(&mut self, fates: impl FnMut(usize, Op) -> Fate + 'static) {
        self.fates = Box::new(fates);
        self.ops = 0;
        self.trace.clear();
        self.commits.clear();
    }

    pub fn begin_turn(&mut self) {
        self.began = self.now;
        self.committed = false;
    }

    /// No turn may take longer than it is told to clients.
    pub fn end_turn(&mut self) {
        let took = self.now - self.began;
        self.longest = self.longest.max(took);
        let most = LONGEST_TURN_MS * (SECOND / 1000);
        assert!(took <= most, "a turn of {took} ns: {:?}", self.trace);
    }

    /// The program ended. Another one finds what the storage server has.
    pub fn crash(&mut self, power: bool) {
        self.open.clear();
        if power {
            self.files = self.durable.clone();
        }
    }

    /// One call.
    fn call<T, E>(
        &mut self,
        op: Op,
        until: Time,
        ends: (u64, E, E, E),
        act: impl FnOnce(&mut Self) -> T,
    ) -> Result<T, E> {
        let fate = self.enter(op);
        self.meet(fate, op, until, ends, act)
    }

    /// What this fate makes of a call.
    fn meet<T, E>(
        &mut self,
        fate: Fate,
        op: Op,
        until: Time,
        (limit, refused, full, silent): (u64, E, E, E),
        act: impl FnOnce(&mut Self) -> T,
    ) -> Result<T, E> {
        assert!(until.0 > self.now, "{op:?} gets no time");
        assert!(until.0 - self.now <= limit, "{op:?} gets too long");
        let crash = |power| resume_unwind(Box::new(Crash { power }));
        match fate {
            Fate::Well(after) if self.now + after <= until.0 => {
                self.now += after;
                Ok(act(self))
            }
            Fate::Well(_) => {
                // It is done, but the answer comes too late.
                act(self);
                self.now = until.0;
                Err(silent)
            }
            Fate::Refused => Err(refused),
            Fate::Full => Err(full),
            Fate::Silent { done } => {
                if done {
                    act(self);
                }
                self.now = until.0;
                Err(silent)
            }
            Fate::Crash { done, power } => {
                if done {
                    act(self);
                }
                crash(power)
            }
            Fate::Wrong => panic!("{op:?} can't go wrong this way"),
        }
    }

    fn enter(&mut self, op: Op) -> Fate {
        assert!(self.ops < 1_000_000, "the service never stops asking");
        let after = self.committed && (op.is_storage() || op.is_page());
        assert!(!after, "{op:?} after a commit");
        let fate = (self.fates)(self.ops, op);
        self.ops += 1;
        self.trace.push(op);
        fate
    }

    /// The touch of a page. A page that never comes ends the program.
    fn touch(&mut self, op: Op) {
        match self.enter(op) {
            Fate::Well(after) if after < PAGE_LIMIT => self.now += after,
            Fate::Crash { power, .. } => resume_unwind(Box::new(Crash { power })),
            _ => {
                self.now += PAGE_LIMIT;
                resume_unwind(Box::new(Crash { power: false }))
            }
        }
    }

    pub fn id_of(&self, file: File) -> ObjectId {
        *self
            .open
            .get(&file)
            .unwrap_or_else(|| panic!("{file:?} isn't open"))
    }

    fn mapped(&mut self, file: File, at: u64, len: usize) -> &mut Page {
        assert!(len > 0 && at as usize % PAGE + len <= PAGE, "not one page");
        let id = self.id_of(file);
        let octets = self.files.get_mut(&id).unwrap();
        &mut octets.pages[at as usize / PAGE]
    }

    fn commit_now(&mut self, files: &[File]) {
        let ids: BTreeSet<_> = files.iter().map(|f| self.id_of(*f)).collect();
        let mut pages = BTreeMap::new();
        for (id, octets) in &self.files {
            let old = self.durable.get(id).cloned().unwrap_or_default();
            let changed = octets.changed(&old);
            let same = changed == 0 && octets.size() == old.size();
            assert!(same || ids.contains(id), "a commit leaves a file out");
            let file = self.open.iter().find(|(_, open)| *open == id);
            if let Some((file, _)) = file {
                pages.insert(*file, changed);
            }
        }
        for id in self.durable.keys() {
            let gone = !self.files.contains_key(id);
            assert!(!gone || ids.contains(id), "a commit leaves a deletion out");
        }
        self.most_pages = self.most_pages.max(pages.values().sum());
        for (file, n) in pages {
            let most = self.pages.entry(file).or_default();
            *most = n.max(*most);
        }
        self.durable = self.files.clone();
        let files = &self.files;
        self.open.retain(|_, id| files.contains_key(id));
        self.committed = true;
        // One body for each epoch, ever.
        let state = self.durable_state().unwrap();
        if let Some(realm) = state.realm {
            let (epoch, body) = (realm.body.epoch().get(), realm.body.octets());
            let first = self.bodies.entry(epoch).or_insert_with(|| body.clone());
            assert_eq!(*first, body, "two bodies of epoch {epoch}");
            self.commits.push(epoch);
            self.stored += 1;
        }
    }

    /// The true date now, in seconds, if the node has one.
    pub fn today(&self) -> Option<i64> {
        self.date.map(|date| date + (self.now / SECOND) as i64)
    }

    /// The disk is an empty one.
    pub fn wipe(&mut self) {
        self.durable.clear();
        self.files.clear();
    }

    /// Changes the stored state behind the service's back.
    pub fn change_state(&mut self, change: impl FnOnce(&mut State)) {
        let mut state = self.durable_state().unwrap();
        change(&mut state);
        let id = self.state_id();
        let file = self.durable.get_mut(&id).unwrap();
        for (n, page) in state.pages(None) {
            file.pages[n as usize] = Rc::new(*page);
        }
        self.files = self.durable.clone();
    }

    /// Damages one octet of a stored file.
    pub fn damage(&mut self, id: &ObjectId, at: u64) {
        self.durable.get_mut(id).unwrap().flip(at);
        self.files = self.durable.clone();
    }

    /// Puts other octets into a stored file behind the service's back, and
    /// makes it at least so long.
    pub fn rewrite(&mut self, id: &ObjectId, octets: &[u8]) {
        let file = self.durable.get_mut(id).unwrap();
        file.pages = octets
            .chunks(PAGE)
            .map(|page| Rc::new(page.try_into().unwrap()))
            .collect();
        self.files = self.durable.clone();
    }

    /// The disk is put into another machine, or an old copy of it is started:
    /// the node gets another authority.
    pub fn moves(&mut self, node: u8, former: Option<Uuid>) {
        self.identity = Identity {
            node: authority(node),
            former,
            incarnation: self.identity.incarnation + u32::from(former.is_some()),
            lost_slot: false,
        };
    }

    /// The state as it was last committed, also if the volume has moved and
    /// nobody has read it since.
    pub fn durable_state(&self) -> Option<State> {
        let former = self.identity.former;
        let former = former.and_then(well_known::authz_state);
        let of = |id: &ObjectId| self.durable.get(id);
        let file = of(&self.state_id()).or_else(|| of(&former?))?;
        let pages: Vec<_> = (0..state::PAGES).map(|n| *file.page(n)).collect();
        Some(State::from_pages(&pages).unwrap())
    }
}

/// The machine that a run of the service sees.
#[derive(Clone)]
pub struct Machine(Rc<RefCell<Sim>>);

impl Machine {
    pub fn new(seed: u64, signer: Signer) -> Self {
        Self(Rc::new(RefCell::new(Sim::new(seed, signer))))
    }

    pub fn sim(&self) -> RefMut<'_, Sim> {
        self.0.borrow_mut()
    }

    pub fn look(&self) -> Ref<'_, Sim> {
        self.0.borrow()
    }
}

/// What a call to the storage server may come to.
const STORAGE: (u64, StoreError, StoreError, StoreError) = (
    STORAGE_LIMIT,
    StoreError::Refused,
    StoreError::Full,
    StoreError::Unknown,
);

impl Clock for Machine {
    fn now(&mut self) -> Time {
        Time(self.sim().now)
    }
}

impl Entropy for Machine {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy> {
        assert!(out.len() <= 512);
        let ends = (SMALL_LIMIT, NoEntropy, NoEntropy, NoEntropy);
        self.sim().call(Op::Entropy, until, ends, |sim| {
            sim.rng.fill(out);
        })
    }
}

impl Calendar for Machine {
    fn date(&mut self, until: Time) -> Option<Date> {
        let ends = (SMALL_LIMIT, (), (), ());
        let date = self.sim().call(Op::Date, until, ends, |sim| {
            let seconds = (sim.now / SECOND) as i64;
            Date::new(sim.date? + seconds + sim.wrong, (sim.now % SECOND) as u32)
        });
        date.ok()?
    }
}

impl aspis_authz::world::Files for Machine {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        self.sim().call(Op::Revert, until, STORAGE, |sim| {
            sim.files = sim.durable.clone();
            let files = &sim.files;
            sim.open.retain(|_, id| files.contains_key(id));
        })
    }

    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        self.sim().call(Op::Open(file), until, STORAGE, |sim| {
            let size = sim.files.get(id)?.size();
            sim.open.insert(file, *id);
            Some(size)
        })
    }

    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.sim().call(Op::Close(file), until, STORAGE, |sim| {
            sim.open.remove(&file);
        })
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        self.sim().call(Op::Create(file), until, STORAGE, |sim| {
            let id = if file == File::State {
                sim.state_id()
            } else {
                sim.numbers += 1;
                let random = Random::from_octets(random);
                ObjectId::from_parts(sim.identity.node, sim.numbers, 1, Class::GENERAL, random)
            };
            let mut octets = Octets::default();
            octets.resize(size);
            assert!(sim.files.insert(id, octets).is_none(), "made twice");
            sim.open.insert(file, id);
            assert!(sim.open.len() <= 5 + 4, "too many files are open");
            id
        })
    }

    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.sim().call(Op::Delete(file), until, STORAGE, |sim| {
            // It stays open until a commit names it.
            let id = sim.id_of(file);
            assert!(sim.files.remove(&id).is_some(), "deleted twice");
        })
    }

    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        self.sim().call(Op::Resize(file), until, STORAGE, |sim| {
            let id = sim.id_of(file);
            sim.files.get_mut(&id).unwrap().resize(size);
        })
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        let mut sim = self.sim();
        sim.touch(Op::Read(file));
        let page = sim.mapped(file, at, out.len());
        let from = at as usize % PAGE;
        out.copy_from_slice(&page[from..from + out.len()]);
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        let mut sim = self.sim();
        sim.touch(Op::Write(file));
        let page = Rc::make_mut(sim.mapped(file, at, octets.len()));
        let from = at as usize % PAGE;
        page[from..from + octets.len()].copy_from_slice(octets);
    }

    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        self.sim()
            .call(Op::Commit, until, STORAGE, |sim| sim.commit_now(files))
    }
}

impl KeyService for Machine {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        let ends = (KEY_LIMIT, NoKey, NoKey, NoKey);
        self.sim().call(Op::Node, until, ends, |sim| sim.identity)
    }

    fn public_key(&mut self, until: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        let ends = (KEY_LIMIT, NoKey, NoKey, NoKey);
        self.sim().call(Op::PublicKey, until, ends, |sim| {
            Box::new(sim.signer.public().to_bytes())
        })
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        let mut sim = self.sim();
        // Only a durable body is ever signed.
        let realm = sim.durable_state().and_then(|s| s.realm).unwrap();
        assert_eq!(*digest, prehash(&realm.body.octets()), "another body");
        let ends = (KEY_LIMIT, NoKey, NoKey, NoKey);
        let fate = sim.enter(Op::Sign);
        if fate == Fate::Wrong {
            return Ok(Box::new([7; SIGNATURE_LEN]));
        }
        sim.meet(fate, Op::Sign, until, ends, |sim| {
            let mut rng = sim.rng.clone();
            sim.rng.next();
            sim.signer.sign(digest, &mut rng)
        })
    }
}

impl Watcher for Machine {
    fn changed(&mut self) {
        self.sim().changes += 1;
    }

    fn note(&mut self, note: Note) {
        self.sim().notes.push(note);
    }
}
