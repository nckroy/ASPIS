// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The host model kjob's tests run over: physical memory as a map of words,
//! where kcap's slots and kjob's records both live; the kernel's deletion
//! hooks, which tear down the test's objects; a model of slab pages for
//! piece records; and the scheduler's view of job-stopped flags.
//!
//! The node has a root job, a kernel-kept record, whose store holds one
//! boot piece of 16 MiB given at boot; the root server's own untyped
//! memory, 16 MiB of the root job (job field 0) that it never gives, which
//! children of the root job are retyped from; and the pool's untyped
//! memory, 256 MiB of the root job, which the givers of root children's
//! reserved pieces and of every borrowed piece are retyped from, as the
//! root server and the memory server would split it (ADR 0058, rules 3 and
//! 4). A reserved piece of a deeper job is made from untyped memory
//! retyped from one of its parent's reserved pieces. Every other object is
//! retyped by kcap from a process's untyped copy of a piece, into one
//! large CNode, as a process would: job records, threads and memory
//! objects. A memory object here stands for any object that holds pages
//! charged to its job: its teardown gives them back.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use kcap::SlotRef;
use kcap::cap::{Cap, ZombieKind};
use kcap::delete::{self, Drain, Hooks};
use kcap::mdb;
use kcap::ops;
use kcap::preempt::{Budget, Never};
use kcap::slot::{self, Mem};
use kjob::piece::Source;
use kjob::{Job, JobStore, Use, accounts, check, op, piece};
use kmem::untyped::ObjectType;

/// The root job's record, kernel-kept.
pub const ROOT: Job = Job(0x10_0000);
/// The store's slot page.
const STORE_SLOTS: u64 = 0x10_1000;
/// Where the boot pieces' originals start before they are given.
const BOOT_SLOTS: u64 = 0x10_2000;
/// The CNode every test object's capability goes in.
pub const CNODE: u64 = 0x20_0000;
const CNODE_RADIX: u8 = 12;
/// The boot piece the store holds.
pub const BOOT_BASE: u64 = 0x1_0000_0000;
pub const BOOT_BITS: u8 = 24;
/// The root server's own untyped memory, never given.
pub const SERVER_BASE: u64 = 0x2_0000_0000;
/// The pool's untyped memory, which givers are retyped from.
pub const POOL_BASE: u64 = 0x4_0000_0000;
pub const POOL_BITS: u8 = 28;

/// The slots further boot originals start in ([`World::original`]).
const ORIGINALS: u64 = 0x30_0000;
/// Where their memory starts.
const ORIGINALS_BASE: u64 = 0x20_0000_0000;

/// A slab page of piece records: 32 records of 128 bytes.
#[derive(Clone, Debug)]
pub struct SlabPage {
    pub pa: u64,
    pub used: [bool; 32],
}

/// The model's state.
#[derive(Default, Debug)]
pub struct Inner {
    pub words: BTreeMap<u64, u64>,
    /// The next free slot index of the CNode.
    pub next_slot: u64,
    /// The jobs made, live or not, in order, with their capability slots.
    pub jobs: Vec<(Job, SlotRef)>,
    /// Memory objects: their job and the pages charged to them.
    pub objects: BTreeMap<u64, (Job, Vec<(u64, Use)>)>,
    /// Threads, by address, with their capability slot.
    pub threads: BTreeMap<u64, SlotRef>,
    /// The job-stopped flags the scheduler was told, by thread.
    pub told: BTreeMap<u64, bool>,
    /// Each job's slab pages of piece records.
    pub slabs: BTreeMap<Job, Vec<SlabPage>>,
    /// Units of finish_request each job's end still takes (a stand-in for
    /// stage 4's memory requests).
    pub requests: BTreeMap<Job, u32>,
    /// The root server's untyped memory.
    pub server: u64,
    /// The pool's untyped memory.
    pub pool: u64,
    /// Each job's reserved pieces: the process's copies, which the givers
    /// of its children's reserved pieces are retyped from.
    pub reserved: BTreeMap<Job, Vec<SlotRef>>,
    /// How many boot originals [`World::original`] made, and the end of
    /// the last one's memory.
    pub originals: u64,
    pub originals_end: u64,
    /// How many pieces' bindings were deleted, by any path.
    pub unbinds: u64,
    /// Drains that parked.
    pub parks: u64,
    /// Every finish hook's capability kind, for the tests to look at.
    pub finished: Vec<Cap>,
    /// How many job deletion units are nested now, and the most ever.
    pub depth: u32,
    pub max_depth: u32,
}

/// The model, shared by the views kcap and kjob take of it.
#[derive(Clone, Default)]
pub struct World(pub Rc<RefCell<Inner>>);

impl Mem for World {
    fn read(&self, s: SlotRef) -> [u64; 4] {
        assert_eq!(s.0 % 32, 0, "slot {:#x} misaligned", s.0);
        let w = &self.0.borrow().words;
        core::array::from_fn(|i| w.get(&(s.0 + 8 * i as u64)).copied().unwrap_or(0))
    }

    fn write(&mut self, s: SlotRef, words: [u64; 4]) {
        assert_eq!(s.0 % 32, 0, "slot {:#x} misaligned", s.0);
        for (i, v) in words.into_iter().enumerate() {
            self.write_word(s.0 + 8 * i as u64, v);
        }
    }

    fn clear(&mut self, pa: u64, len: u64) {
        // As the kernel's: from a page's start, and whole pages.
        assert_eq!(pa % 4096, 0, "a clear from {pa:#x}, inside a page");
        let len = len.next_multiple_of(4096);
        let mut b = self.0.borrow_mut();
        let gone: Vec<u64> = b.words.range(pa..pa + len).map(|(&a, _)| a).collect();
        for a in gone {
            b.words.remove(&a);
        }
    }

    fn corrupt(&self, s: SlotRef) -> ! {
        panic!("corrupt slot {:#x}: {:x?}", s.0, self.read(s))
    }

    fn read_word(&self, pa: u64) -> u64 {
        assert_eq!(pa % 8, 0, "word {pa:#x} misaligned");
        self.0.borrow().words.get(&pa).copied().unwrap_or(0)
    }

    fn write_word(&mut self, pa: u64, v: u64) {
        assert_eq!(pa % 8, 0, "word {pa:#x} misaligned");
        let mut b = self.0.borrow_mut();
        if v == 0 {
            b.words.remove(&pa);
        } else {
            b.words.insert(pa, v);
        }
    }
}

/// The kernel's deletion hooks, over the model.
pub struct KHooks(pub World);

impl Hooks for KHooks {
    fn finish(&mut self, cap: &Cap) -> u32 {
        let w = &mut self.0;
        w.0.borrow_mut().finished.push(*cap);
        match *cap {
            Cap::Zombie {
                kind: ZombieKind::Thread,
                ptr,
                ..
            } => {
                op::leave_thread(w, ptr);
                let mut b = w.0.borrow_mut();
                b.threads.remove(&ptr);
                b.told.remove(&ptr);
            }
            Cap::Zombie {
                kind: ZombieKind::MemoryObject,
                ptr,
                ..
            } => {
                let held = w.0.borrow_mut().objects.remove(&ptr);
                if let Some((job, pages)) = held {
                    for (pa, u) in pages {
                        accounts::give_page(w, ROOT, job, u, pa);
                    }
                }
            }
            _ => {}
        }
        1
    }

    fn unbind(&mut self, slot: SlotRef, cap: &Cap) -> u32 {
        piece::unbind(&mut self.0, ROOT, slot, cap)
            .unwrap_or_else(|e| panic!("the binding in {:#x} can't unbind: {e:?}", slot.0));
        if cap.piece_role().is_some() {
            self.0.0.borrow_mut().unbinds += 1;
        }
        1
    }

    fn drain_step(&mut self, zombie: &Cap) -> (Drain, u32) {
        if let Cap::Zombie {
            kind: ZombieKind::Job,
            ptr,
            ..
        } = *zombie
        {
            let (d, units) = op::drain(&mut self.0, ROOT, Job(ptr)).expect("a job's drain");
            let d = match d {
                op::Drained::Done => Drain::Done,
                op::Drained::More => Drain::More,
                op::Drained::Park => {
                    self.0.0.borrow_mut().parks += 1;
                    Drain::Park
                }
            };
            return (d, units);
        }
        (Drain::Done, 1)
    }
}

impl JobStore for World {
    fn delete_unit(&mut self, s: SlotRef) -> u32 {
        let mut h = KHooks(self.clone());
        {
            let mut b = self.0.borrow_mut();
            b.depth += 1;
            b.max_depth = b.max_depth.max(b.depth);
        }
        let units = delete::delete_unit(&mut self.clone(), &mut h, s);
        self.0.borrow_mut().depth -= 1;
        units
    }

    fn stop_changed(&mut self, t: u64, stopped: bool) {
        self.0.borrow_mut().told.insert(t, stopped);
    }

    fn finish_request(&mut self, job: Job) -> (bool, u32) {
        let mut b = self.0.borrow_mut();
        let left = b.requests.entry(job).or_insert(0);
        if *left == 0 {
            (true, 1)
        } else {
            *left -= 1;
            // kvm's cost of a waiter's unit.
            (false, 2)
        }
    }

    fn record_ready(&self, job: Job) -> bool {
        self.0
            .borrow()
            .slabs
            .get(&job)
            .is_some_and(|v| v.iter().any(|p| p.used.iter().any(|u| !u)))
    }

    fn record(&mut self, job: Job) -> Option<u64> {
        let found = {
            let mut b = self.0.borrow_mut();
            let pages = b.slabs.entry(job).or_default();
            pages.iter_mut().find_map(|p| {
                let i = p.used.iter().position(|u| !u)?;
                p.used[i] = true;
                Some(p.pa + 128 * i as u64)
            })
        };
        if found.is_some() {
            return found;
        }
        let pa = accounts::take_page(self, ROOT, job, Use::Slab)?;
        let mut used = [false; 32];
        used[0] = true;
        self.0
            .borrow_mut()
            .slabs
            .entry(job)
            .or_default()
            .push(SlabPage { pa, used });
        Some(pa)
    }

    fn free_record(&mut self, job: Job, pa: u64) {
        for i in 0..4 {
            self.write(SlotRef(pa).offset(i), [0; 4]);
        }
        let empty_page = {
            let mut b = self.0.borrow_mut();
            let pages = b.slabs.get_mut(&job).expect("the job's slab");
            let page = pa & !0xfff;
            let i = pages
                .iter()
                .position(|p| p.pa == page)
                .expect("a slab page");
            let k = ((pa - page) / 128) as usize;
            assert!(pages[i].used[k], "record {pa:#x} freed twice");
            pages[i].used[k] = false;
            if pages[i].used.iter().all(|u| !u) {
                pages.remove(i);
                Some(page)
            } else {
                None
            }
        };
        if let Some(page) = empty_page {
            accounts::give_page(self, ROOT, job, Use::Slab, page);
        }
    }
}

impl World {
    /// The node: the root job, its store with one boot piece given, and
    /// the root server's own untyped memory.
    pub fn new() -> World {
        World::with_bits(BOOT_BITS)
    }

    /// The node, with a boot piece of `2^bits` bytes in the store.
    pub fn with_bits(bits: u8) -> World {
        let mut w = World::default();
        accounts::init_root(&mut w, ROOT, STORE_SLOTS);
        let boot = SlotRef(BOOT_SLOTS);
        let server = SlotRef(BOOT_SLOTS).offset(1);
        let pool = SlotRef(BOOT_SLOTS).offset(2);
        for (s, base, bits) in [
            (boot, BOOT_BASE, bits),
            (server, SERVER_BASE, BOOT_BITS),
            (pool, POOL_BASE, POOL_BITS),
        ] {
            mdb::insert_root(
                &mut w,
                s,
                Cap::Untyped {
                    base,
                    bits,
                    device: false,
                    watermark: 0,
                    job: 0,
                    piece: None,
                },
            );
        }
        let pages = kjob::store::give(&mut w, ROOT, boot).expect("the boot piece");
        accounts::give_root(&mut w, ROOT, pages);
        w.0.borrow_mut().server = server.0;
        w.0.borrow_mut().pool = pool.0;
        w
    }

    /// A fresh boot original of the root job, `2^bits` bytes of RAM, free,
    /// zero and in no store: a root of the derivation tree.
    pub fn original(&self, bits: u8) -> SlotRef {
        let (s, base) = {
            let mut b = self.0.borrow_mut();
            let s = SlotRef(ORIGINALS).offset(b.originals);
            let base = b
                .originals_end
                .max(ORIGINALS_BASE)
                .next_multiple_of(1 << bits);
            b.originals += 1;
            b.originals_end = base + (1 << bits);
            (s, base)
        };
        let cap = Cap::Untyped {
            base,
            bits,
            device: false,
            watermark: 0,
            job: 0,
            piece: None,
        };
        mdb::insert_root(&mut self.clone(), s, cap);
        s
    }

    /// Gives the store the boot original in `s`, as the kernel does: the
    /// give, then the root job's credit. Returns the pages it gave.
    pub fn feed(&self, s: SlotRef) -> Result<u64, kjob::Error> {
        let mut w = self.clone();
        let pages = kjob::store::give(&mut w, ROOT, s)?;
        accounts::give_root(&mut w, ROOT, pages);
        Ok(pages)
    }

    /// The pool's untyped memory.
    pub fn pool(&self) -> SlotRef {
        SlotRef(self.0.borrow().pool)
    }

    /// Untyped memory of `2^bits` bytes retyped from the untyped capability
    /// in `from`, into a fresh slot, with `from`'s job, as a process splits
    /// its untyped memory.
    pub fn split(&self, from: SlotRef, bits: u8) -> Result<SlotRef, kjob::Error> {
        let dst = self.slot();
        ops::retype(
            &mut self.clone(),
            from,
            ObjectType::Untyped(bits),
            &Self::cnode(),
            Self::slot_index(dst),
            1,
            &mut Budget::new(Never),
        )
        .map_err(|_| kjob::Error::NoMemory)?;
        Ok(dst)
    }

    /// Root-job untyped memory of `2^bits` bytes from the pool's: a giver
    /// for a lend, or for a reserved piece of a child of the root job.
    pub fn giver(&self, bits: u8) -> SlotRef {
        self.split(self.pool(), bits)
            .expect("the pool's untyped memory")
    }

    /// A giver of `2^bits` bytes for a reserved piece of `job`, retyped
    /// from one of its parent's reserved pieces, or from the pool's untyped
    /// memory for a child of the root job; `None` if the parent's pieces
    /// have no room.
    pub fn reserved_giver(&self, job: Job, bits: u8) -> Option<SlotRef> {
        let parent = kjob::object::parent(self, job);
        if parent == ROOT {
            return Some(self.giver(bits));
        }
        let copies = self.0.borrow().reserved.get(&parent).cloned()?;
        copies
            .into_iter()
            .filter(|&c| !slot::is_empty(self, c))
            .find_map(|c| self.split(c, bits).ok())
    }

    /// A fresh empty slot of the CNode.
    pub fn slot(&self) -> SlotRef {
        let mut b = self.0.borrow_mut();
        let i = b.next_slot;
        b.next_slot += 1;
        assert!(i < 1 << CNODE_RADIX, "the test's CNode is full");
        SlotRef(CNODE).offset(i)
    }

    fn cnode() -> Cap {
        Cap::CNode {
            ptr: CNODE,
            radix: CNODE_RADIX,
            guard_size: 0,
            guard: 0,
        }
    }

    fn slot_index(s: SlotRef) -> u64 {
        (s.0 - CNODE) / 32
    }

    /// Retypes one object of `ty` from the untyped capability in `ut`, as a
    /// process does, after the kernel's check (`piece::check_untyped`).
    /// Returns its slot.
    pub fn retype(&self, ut: SlotRef, ty: ObjectType) -> Result<SlotRef, kjob::Error> {
        let mut w = self.clone();
        piece::check_untyped(&w, &slot::cap(&w, ut))?;
        let dst = self.slot();
        let r = if ty == ObjectType::Job {
            ops::retype_job(&mut w, ut, dst, &mut Budget::new(Never)).map(|_| ())
        } else {
            ops::retype(
                &mut w,
                ut,
                ty,
                &Self::cnode(),
                Self::slot_index(dst),
                1,
                &mut Budget::new(Never),
            )
        };
        r.map_err(|_| kjob::Error::NoMemory)?;
        Ok(dst)
    }

    /// The object a capability names.
    pub fn ptr(&self, s: SlotRef) -> u64 {
        slot::cap(self, s).object().expect("an object").0
    }

    /// Makes a child of `parent` with `limit`, its record retyped from the
    /// untyped capability in `ut` (the root server's for the root job).
    pub fn child_from(&self, parent: Job, ut: SlotRef, limit: u64) -> Result<Job, kjob::Error> {
        let s = self.retype(ut, ObjectType::Job)?;
        let j = Job(self.ptr(s));
        let mut w = self.clone();
        match accounts::make_child(&mut w, parent, j, limit) {
            Ok(()) => {
                // A record may reuse an ended job's memory.
                let mut b = self.0.borrow_mut();
                b.jobs.retain(|&(x, _)| x != j);
                b.jobs.push((j, s));
                Ok(j)
            }
            Err(e) => {
                self.delete(s);
                Err(e)
            }
        }
    }

    /// A child of the root job, from the root server's untyped memory.
    pub fn root_child(&self, limit: u64) -> Job {
        let server = SlotRef(self.0.borrow().server);
        self.child_from(ROOT, server, limit)
            .expect("a child of the root")
    }

    /// Gives `job` a piece of `2^bits` bytes from `src`, with a giver of
    /// the giving job's ([`World::giver`], [`World::reserved_giver`]);
    /// returns the process's untyped capability.
    pub fn piece(&self, job: Job, src: Source, bits: u8) -> Result<SlotRef, kjob::Error> {
        let g = match src {
            Source::Lend => self.giver(bits),
            Source::Carve => self.reserved_giver(job, bits).ok_or(kjob::Error::Invalid)?,
        };
        self.give(job, src, g)
    }

    /// Gives `job` a piece made from the giver's untyped capability in `g`;
    /// returns the process's untyped capability. A reserved piece's copy is
    /// noted, for its job's children's givers.
    pub fn give(&self, job: Job, src: Source, g: SlotRef) -> Result<SlotRef, kjob::Error> {
        let dst = self.slot();
        piece::give(&mut self.clone(), ROOT, job, src, g, dst)?;
        if src == Source::Carve {
            self.0
                .borrow_mut()
                .reserved
                .entry(job)
                .or_default()
                .push(dst);
        }
        Ok(dst)
    }

    /// A thread of `job`, retyped from `ut`, joined to its job.
    pub fn thread(&self, job: Job, ut: SlotRef) -> Result<u64, kjob::Error> {
        let s = self.retype(ut, ObjectType::Thread)?;
        let t = self.ptr(s);
        // The kernel makes it with the flag join gives it.
        let stopped = op::join_thread(&mut self.clone(), job, t)?;
        let mut b = self.0.borrow_mut();
        b.threads.insert(t, s);
        b.told.insert(t, stopped);
        Ok(t)
    }

    /// A memory object of `job`, retyped from `ut`, holding `pages` frames
    /// charged to its job; `None` if the job has too few free pages.
    pub fn object(&self, job: Job, ut: SlotRef, pages: u64) -> Result<SlotRef, kjob::Error> {
        let s = self.retype(ut, ObjectType::MemoryObject)?;
        let o = self.ptr(s);
        let mut w = self.clone();
        let mut held = vec![];
        for _ in 0..pages {
            match accounts::take_page(&mut w, ROOT, job, Use::Frame) {
                Some(pa) => {
                    // Its contents: nonzero, so the clears are checked.
                    w.write_word(pa, 0xdead);
                    held.push((pa, Use::Frame));
                }
                None => break,
            }
        }
        self.0.borrow_mut().objects.insert(o, (job, held));
        Ok(s)
    }

    /// Deletes the capability in `s` to its end.
    pub fn delete(&self, s: SlotRef) {
        let mut w = self.clone();
        let mut h = KHooks(self.clone());
        delete::delete(&mut w, &mut h, s, &mut Budget::new(Never)).expect("never preempted");
    }

    /// Revokes the capability in `s` to its end.
    pub fn revoke(&self, s: SlotRef) {
        let mut w = self.clone();
        let mut h = KHooks(self.clone());
        delete::revoke(&mut w, &mut h, s, &mut Budget::new(Never)).expect("never preempted");
    }

    /// Revokes the capability in `s` one deletion unit at a time, as
    /// kcap's revoke does, calling `each` after every unit; returns the
    /// units.
    pub fn revoke_units(&self, s: SlotRef, mut each: impl FnMut(&World)) -> u64 {
        let mut w = self.clone();
        let mut h = KHooks(self.clone());
        let mut n = 0;
        while let Some(d) = mdb::first_deletable_child(&w, s) {
            delete::delete_unit(&mut w, &mut h, d);
            n += 1;
            each(self);
        }
        n
    }

    /// The pages a piece of `2^bits` bytes holds.
    pub fn pages(bits: u8) -> u64 {
        1 << (bits - 12)
    }

    /// Runs `want` on `job` to its end, counting its units; at most `max`.
    pub fn run(&self, job: Job, want: op::Want, max: u64) -> Result<u64, kjob::Error> {
        let mut w = self.clone();
        for n in 1..=max {
            if op::run(&mut w, ROOT, job, want)? == kjob::Unit::Done {
                return Ok(n);
            }
        }
        panic!("{want:?} on {job:?} took more than {max} units");
    }

    /// The live jobs other than the root.
    pub fn live(&self) -> Vec<Job> {
        let jobs = self.0.borrow().jobs.clone();
        jobs.into_iter()
            .map(|(j, _)| j)
            .filter(|&j| kjob::object::is_live(self, j))
            .collect()
    }

    /// Checks the invariants, the scheduler's view of each thread's flag,
    /// and that every free page is zero.
    pub fn check(&self) {
        let mut w = self.clone();
        let live = self.live();
        check::invariants(&mut w, ROOT, &live).unwrap_or_else(|e| panic!("{e:?}"));
        let b = self.0.borrow();
        for (&t, &told) in &b.told {
            if b.threads.contains_key(&t) {
                assert_eq!(
                    told,
                    kjob::object::thread_stopped(self, t),
                    "thread {t:#x}: the scheduler wasn't told"
                );
            }
        }
    }

    /// Whether every word in `[pa, pa + len)` is zero but the first.
    pub fn zero_but_link(&self, pa: u64, len: u64) -> bool {
        self.0
            .borrow()
            .words
            .range(pa + 8..pa + len)
            .next()
            .is_none()
    }

    /// Every slot of the CNode that holds a capability.
    pub fn full_slots(&self) -> BTreeSet<u64> {
        let b = self.0.borrow();
        b.words
            .range(CNODE..CNODE + (32 << CNODE_RADIX))
            .map(|(&a, _)| a & !31)
            .collect()
    }
}

/// A small seeded generator (Knuth's MMIX constants), so failures repeat.
#[derive(Clone, Copy, Debug)]
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    /// A number below `n`, which must not be 0.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// `base` runs, times `KSCHED_RUNS_SCALE` if it is set, as the nightly
/// workflow sets it.
pub fn runs(base: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1u64);
    base * scale
}
