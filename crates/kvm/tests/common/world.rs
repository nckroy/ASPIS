// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pager's world for the pager protocol's tests: a pager-backed object R
//! of J1, threads that each map all of R in an address space of J2, and the
//! pager's own address space, which maps an anonymous object of J1 whose
//! pages are the sources Supply copies from.

use kcap::SlotRef;
use kcap::preempt::{Budget, Never, Pending};
use kvm::fault::{Access, Fault};
use kvm::pager::{self, CallResult, Cause, Detached, QueryMasks};
use kvm::{Map, Obj, PAGE_SIZE, PhysWords};

use super::{J1, J2, PageWait, RW, Sys, map_t, touch};

/// Where each thread maps R.
pub const VA: u64 = 0x40_0000;
/// Where the pager maps its sources.
pub const SRC: u64 = 0x80_0000;
/// The fetch timeout of every thread's mapping.
pub const TIMEOUT: u64 = 100;
/// The badge of R's pager endpoint copy.
pub const BADGE: u64 = 0xb0b;

/// A thread of the world: its TCB, its address space and its mapping.
#[derive(Clone, Copy, Debug)]
pub struct Th {
    pub tcb: u64,
    pub space_cap: SlotRef,
    pub space: u64,
    pub map: Map,
    /// The memory-object capability its mapping's copy derives from.
    pub mo: SlotRef,
}

/// The world (module docs).
pub struct World {
    pub sys: Sys,
    /// R's pager capability, R, and its endpoint's capability.
    pub pc: SlotRef,
    pub o: Obj,
    pub ep: SlotRef,
    pub pages: u64,
    pub threads: Vec<Th>,
    /// The pager's address space, and the object its sources are in.
    pub pager_space: u64,
    pub src: Obj,
    /// A read-through clone of all of R, of J2, which the last `ct`
    /// threads map instead of R ([`World::with_clone`]): its capability
    /// and record.
    pub clone: Option<(SlotRef, Obj)>,
    /// The memory-object capability the clone was made from, which its
    /// copy of R's capability derives from: revoking it cuts the clone's
    /// read-through (K78).
    pub clone_src: Option<SlotRef>,
    /// How many of the threads, the last ones, map the clone.
    pub ct: usize,
}

impl World {
    /// `nt` threads and an object of `pages` pages, J1 holding at most
    /// `frames` frames at once if given.
    pub fn new(nt: usize, pages: u64, frames: Option<u64>) -> World {
        World::with_timeout(nt, pages, frames, TIMEOUT)
    }

    /// [`World::new`], each thread's mapping with fetch timeout `timeout`.
    pub fn with_timeout(nt: usize, pages: u64, frames: Option<u64>, timeout: u64) -> World {
        World::with_clone(nt, pages, frames, timeout, 0, None)
    }

    /// [`World::with_timeout`], with the last `ct` of the `nt` threads
    /// mapping a read-through clone of all of R, of J2, instead of R, J2
    /// holding at most `clone_frames` frames for the clone's own pages if
    /// given (ADR 0057, rule 4).
    pub fn with_clone(
        nt: usize,
        pages: u64,
        frames: Option<u64>,
        timeout: u64,
        ct: usize,
        clone_frames: Option<u64>,
    ) -> World {
        let sys = Sys::new(512, 512);
        let (pc, o, ep) = sys.pager(pages, J1, 500, false, BADGE);
        let made = (ct > 0).then(|| {
            let mo = sys.slot();
            kcap::ops::derive_memory_object(&mut sys.clone(), pc, mo, kcap::rights::Rights::ALL)
                .expect("derive");
            // The clone keeps a read-only copy of `mo` in its slot 1 (K78).
            (sys.clone_of(mo, J2, 0, pages).expect("a clone"), mo)
        });
        let clone = made.map(|(c, _)| c);
        let clone_src = made.map(|(_, mo)| mo);
        let mut threads = vec![];
        for i in 0..nt {
            let (space_cap, space) = sys.space(J2);
            let tcb = sys.thread(J2);
            // The mapping's copy derives from a memory-object capability the
            // pager capability derives, or from the clone's.
            let mo = match clone {
                Some((cs, _)) if i >= nt - ct => cs,
                _ => {
                    let mo = sys.slot();
                    kcap::ops::derive_memory_object(
                        &mut sys.clone(),
                        pc,
                        mo,
                        kcap::rights::Rights::ALL,
                    )
                    .expect("derive");
                    mo
                }
            };
            let map = map_t(&sys, mo, space_cap, VA, 0, pages, RW, timeout).expect("map");
            threads.push(Th {
                tcb,
                space_cap,
                space,
                map,
                mo,
            });
        }
        // The pager's sources: page i of the anonymous object holds the
        // pattern i + 1 in every word.
        let (psc, pager_space) = sys.space(J2);
        let (smo, src) = sys.anonymous(pages, J1);
        super::map(&sys, smo, psc, SRC, 0, pages, RW).expect("map the sources");
        for i in 0..pages {
            touch(&sys, pager_space, SRC + i * PAGE_SIZE, Access::Write);
            let f = super::frame(&sys, src, i).expect("a source");
            for off in (0..PAGE_SIZE).step_by(8) {
                PhysWords::write(&mut sys.clone(), f + off, i + 1);
            }
        }
        if let Some(n) = frames {
            // Frames already held (the sources') don't count.
            let held = sys.charged(J1).frames;
            sys.host(|h| h.jobs.get_mut(&J1).expect("J1").frame_limit = Some(held + n));
        }
        if let Some(n) = clone_frames {
            sys.host(|h| h.jobs.get_mut(&J2).expect("J2").frame_limit = Some(n));
        }
        World {
            sys,
            pc,
            o,
            ep,
            pages,
            threads,
            pager_space,
            src,
            clone,
            clone_src,
            ct,
        }
    }

    /// Whether thread `i` maps the clone, not R.
    pub fn maps_clone(&self, i: usize) -> bool {
        self.ct > 0 && i >= self.threads.len() - self.ct
    }

    /// The clone's own index entry for `page`, if there is a clone.
    pub fn clone_entry(&self, page: u64) -> Option<kvm::index::Entry> {
        let (_, c) = self.clone?;
        Some(kvm::index::lookup(
            &self.sys,
            &kvm::object::index_root(&self.sys, c),
            page,
        ))
    }

    pub fn t(&self, i: usize) -> Th {
        self.threads[i]
    }

    /// The PC thread `i` faults at to touch `page`: one an access, so the
    /// same access keeps its fault attempt.
    pub const fn pc(page: u64) -> u64 {
        0x1000 + page * 4
    }

    /// Thread `i` touches `page` with `access`, as its abort would.
    pub fn touch(&self, i: usize, page: u64, access: Access) -> Fault {
        self.touch_with(i, page, access, &mut Budget::new(Never))
    }

    /// [`World::touch`] under `budget`.
    pub fn touch_with<P: Pending>(
        &self,
        i: usize,
        page: u64,
        access: Access,
        budget: &mut Budget<P>,
    ) -> Fault {
        let t = self.t(i);
        self.sys.fault_with(
            t.tcb,
            t.space,
            World::pc(page),
            VA + page * PAGE_SIZE,
            access,
            budget,
        )
    }

    /// The pager capability.
    pub fn pcap(&self) -> kcap::cap::Cap {
        self.sys.cap(self.pc)
    }

    /// Supplies `count` pages from `first`, from the pager's sources.
    pub fn supply(&self, first: u64, count: u64) -> CallResult {
        pager::supply(
            &mut self.sys.clone(),
            &self.pcap(),
            self.pager_space,
            first,
            count,
            SRC + first * PAGE_SIZE,
            &mut Budget::new(Never),
        )
        .expect("no preemption")
    }

    /// Fails `count` pages from `first` with a key whose code is `code`.
    pub fn fail(&self, first: u64, count: u64, code: u16) -> CallResult {
        pager::fail(
            &mut self.sys.clone(),
            &self.pcap(),
            first,
            count,
            &World::key(code),
            &mut Budget::new(Never),
        )
        .expect("no preemption")
    }

    /// A pager's error key with `code`.
    pub fn key(code: u16) -> [u8; 36] {
        let mut k = [0x11u8; 36];
        k[32..34].copy_from_slice(&1u16.to_be_bytes());
        k[34..].copy_from_slice(&code.to_be_bytes());
        k
    }

    pub fn read_ahead(&self, first: u64, count: u64) -> CallResult {
        pager::read_ahead(
            &mut self.sys.clone(),
            &self.pcap(),
            first,
            count,
            &mut Budget::new(Never),
        )
        .expect("no preemption")
    }

    pub fn query(&self, first: u64, count: u64, clear: bool) -> QueryMasks {
        pager::query(
            &mut self.sys.clone(),
            &self.pcap(),
            first,
            count,
            clear,
            &mut Budget::new(Never),
        )
        .expect("no preemption")
        .expect("query")
    }

    /// Thread `i`'s page wait is canceled, as the kernel's cancel ends it:
    /// its attempt cleared, then the model's kernel raises what it is owed
    /// (`kvm::pager::cancel`).
    pub fn cancel(&self, i: usize) -> Detached {
        pager::cancel(&mut self.sys.clone(), self.t(i).tcb)
    }

    /// Moves the clock to `now`, then ends every page wait whose deadline
    /// has come, in thread order, as a core's batch does.
    pub fn tick_to(&self, now: u64) -> Vec<(usize, Detached)> {
        self.sys.set_now(now);
        let mut out = vec![];
        for i in 0..self.threads.len() {
            let t = self.t(i).tcb;
            if let Some(PageWait::Waiting(d)) = self.sys.wait_of(t)
                && d <= now
            {
                out.push((
                    i,
                    pager::end_wait(&mut self.sys.clone(), t, Cause::TimedOut),
                ));
            }
        }
        out
    }

    /// The model's clock.
    pub fn now(&self) -> u64 {
        self.sys.log(|l| l.now)
    }

    /// Thread `i`'s page wait.
    pub fn wait(&self, i: usize) -> Option<PageWait> {
        self.sys.wait_of(self.t(i).tcb)
    }

    /// Whether thread `i` waits on a page.
    pub fn waiting(&self, i: usize) -> bool {
        matches!(self.wait(i), Some(PageWait::Waiting(_)))
    }

    /// The carriers queued, as thread indices.
    pub fn queued(&self) -> Vec<usize> {
        self.sys
            .queued()
            .into_iter()
            .map(|t| self.index_of(t))
            .collect()
    }

    pub fn index_of(&self, tcb: u64) -> usize {
        self.threads
            .iter()
            .position(|t| t.tcb == tcb)
            .expect("one of the world's threads")
    }

    /// R's index entry for `page`.
    pub fn entry(&self, page: u64) -> kvm::index::Entry {
        kvm::index::lookup(&self.sys, &kvm::object::index_root(&self.sys, self.o), page)
    }

    /// The leaf thread `i`'s space has for `page`.
    pub fn leaf(&self, i: usize, page: u64) -> Option<kmem::desc::Leaf> {
        super::leaf(&self.sys, self.t(i).space, VA + page * PAGE_SIZE)
    }

    /// R's pending-page records, on either of its lists.
    pub fn records(&self) -> u64 {
        let r = kvm::object::read(&self.sys, self.o).expect("R");
        r.pending.count + r.held.count
    }

    /// Frames charged to J1 beyond the sources'.
    pub fn frames(&self) -> u64 {
        self.sys.charged(J1).frames - self.pages
    }

    /// Checks the model's accounting, every space and R.
    pub fn check(&self) {
        let mut spaces: Vec<u64> = self.threads.iter().map(|t| t.space).collect();
        spaces.push(self.pager_space);
        let mut objects = vec![self.o, self.src];
        objects.extend(self.clone.map(|(_, c)| c));
        self.sys.check(&spaces, &objects);
        // Each page wait's deadline, the one the kernel's timer gets, is
        // its fault attempt's: no wait outlasts the fetch timeout its first
        // attempt armed (ADR 0056, rule 4).
        for t in &self.threads {
            if let Some(PageWait::Waiting(d)) = self.sys.wait_of(t.tcb) {
                assert_eq!(
                    d,
                    kvm::fault::attempt(&self.sys, t.tcb).deadline,
                    "thread {:#x} waits past its attempt's deadline",
                    t.tcb
                );
            }
        }
        // No carrier is queued twice, and each queued one carries.
        for t in self.sys.queued() {
            let p = pager::waiting_on(&self.sys, t).expect("a queued carrier waits");
            assert_eq!(
                pager::read(&self.sys, p).carrier,
                t,
                "a queued thread carries"
            );
        }
    }
}
