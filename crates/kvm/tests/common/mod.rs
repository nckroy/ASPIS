// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The host model kvm's tests run over: physical memory in vectors, and a
//! tree of jobs, each with its own pool of pages, behind `JobMem`, so the
//! charges and the relations between jobs are checked as C16 keeps them,
//! or over `kjob`'s jobs (`Sys::with_kjob`). It checks the seam's rules as it goes: a page taken is zero, a
//! page given back belongs to the job and use it names, and nothing is
//! read or written outside a page some job handed out or the test made.
//!
//! It models a TLB too: every access a test makes through the model
//! (`touch`, a fault the kernel resolves, `read_word`, `write_word`) caches
//! the leaf it walked, and only an `invalidate` of that page, or the
//! space's retirement, drops it. A cached translation that the tables no
//! longer allow, a frame or right gone or the access flag cleared, is a
//! missing invalidation, and so is a frame given back while one reaches
//! it ([`Sys::check`], [`Sys::check_tlb`]).
//!
//! Its devices (C20a; [`dma`]) have a TLB of their own, which only
//! `dma_invalidate` and a stream's stop clear.

#![allow(dead_code)]

pub mod dma;
pub mod pager_actions;
pub mod world;

use std::collections::{BTreeMap, BTreeSet};

use kcap::cap::Cap;
use kvm::job::{Charges, Class, JobMem, Use};
use kvm::{Job, PAGE_SIZE, PhysWords};

/// The first job: the root job's stand-in, as C15's kernel has it.
pub const J1: Job = Job(0x1000);
/// A second job, a child of the first.
pub const J2: Job = Job(0x2000);
/// A third, unrelated to the others: a child of no one here.
pub const J3: Job = Job(0x3000);

/// Where each job's pool starts.
const fn pool_base(j: Job) -> u64 {
    0x10_0000_0000 * (j.0 >> 12)
}

/// kjob's memory, for a model whose jobs are kjob's (C16): its records and
/// its store's link words, in a word map apart from the host's pages.
#[derive(Clone, Debug, Default)]
pub struct KjobMem(pub BTreeMap<u64, u64>);

impl kcap::slot::Mem for KjobMem {
    fn read(&self, s: kcap::SlotRef) -> [u64; 4] {
        core::array::from_fn(|i| self.read_word(s.0 + 8 * i as u64))
    }

    fn write(&mut self, s: kcap::SlotRef, w: [u64; 4]) {
        for (i, v) in w.into_iter().enumerate() {
            self.write_word(s.0 + 8 * i as u64, v);
        }
    }

    fn clear(&mut self, pa: u64, len: u64) {
        let gone: Vec<u64> = self.0.range(pa..pa + len).map(|(&a, _)| a).collect();
        for a in gone {
            self.0.remove(&a);
        }
    }

    fn corrupt(&self, s: kcap::SlotRef) -> ! {
        panic!("kjob's slot {:#x} is corrupt", s.0)
    }

    fn read_word(&self, pa: u64) -> u64 {
        self.0.get(&pa).copied().unwrap_or(0)
    }

    fn write_word(&mut self, pa: u64, v: u64) {
        if v == 0 {
            self.0.remove(&pa);
        } else {
            self.0.insert(pa, v);
        }
    }
}

/// The model's jobs as kjob's: a root job whose store holds 4096 pages,
/// and each model job a kjob job, its pages carved from its parent's
/// reservation. Pages then come from kjob's store, and the charges are
/// kjob's counts.
#[derive(Clone, Debug)]
pub struct Kjob {
    pub mem: KjobMem,
    pub map: BTreeMap<Job, kjob::Job>,
}

/// kjob's root job.
pub const KJOB_ROOT: kjob::Job = kjob::Job(0x10_0000);

impl Kjob {
    fn job(&self, j: Job) -> kjob::Job {
        *self.map.get(&j).expect("a kjob job")
    }
}

const fn kuse(u: Use) -> kjob::Use {
    match u {
        Use::Frame => kjob::Use::Frame,
        Use::Slab => kjob::Use::Slab,
        Use::Table => kjob::Use::Table,
    }
}

/// A job's state in the model.
#[derive(Clone, Debug, Default)]
pub struct JobState {
    pub parent: Option<Job>,
    /// The most frames it may hold at once, if set: a model of a job whose
    /// frames run out before its kernel memory does.
    pub frame_limit: Option<u64>,
    pub free: Vec<u64>,
    pub size: u64,
    pub charges: Charges,
    pub partial: [u64; 3],
}

/// Physical memory and jobs.
#[derive(Clone, Debug, Default)]
pub struct Host {
    /// Pages that hold something, by address. Others read as zero.
    pub pages: BTreeMap<u64, Vec<u64>>,
    pub jobs: BTreeMap<Job, JobState>,
    /// Every page a job has handed out, with its job and use.
    pub taken: BTreeMap<u64, (Job, Use)>,
    /// Pages the test made itself, outside every pool: records retyped
    /// from untyped memory, such as memory objects.
    pub own: BTreeSet<u64>,
    /// The job each untyped piece belongs to, by base.
    pub untyped_jobs: BTreeMap<u64, Job>,
    /// The job each thread belongs to.
    pub thread_jobs: BTreeMap<u64, Job>,
    /// The jobs as kjob's, if [`Host::back_with_kjob`] made them so.
    pub kjob: Option<Kjob>,
    /// Each job's memory-request record, in the test's own memory, once
    /// it has a memory endpoint ([`Sys::set_memory_endpoint`]; C16).
    pub requests: BTreeMap<Job, u64>,
    /// The slot that holds each job's copy of its memory endpoint, while
    /// it has one.
    pub memory_eps: BTreeMap<Job, kcap::SlotRef>,
    /// The jobs whose end has begun (kernel specification, "Ending a
    /// job").
    pub dying: BTreeSet<Job>,
}

impl Host {
    /// J1 with `pages1` pages, and J2, its child, with `pages2`.
    pub fn two_jobs(pages1: u64, pages2: u64) -> Host {
        let mut h = Host::default();
        h.add_job(J1, None, pages1);
        h.add_job(J2, Some(J1), pages2);
        h
    }

    /// Adds job `j` with `pages` free pages, a child of `parent`.
    pub fn add_job(&mut self, j: Job, parent: Option<Job>, pages: u64) {
        let base = pool_base(j);
        // Taken from the end, so the lowest address goes first.
        let free = (0..pages).rev().map(|i| base + i * PAGE_SIZE).collect();
        self.jobs.insert(
            j,
            JobState {
                parent,
                free,
                size: pages,
                ..JobState::default()
            },
        );
    }

    /// Makes the model's jobs kjob's, before any page is taken: each job's
    /// pool becomes its kjob free count, carved from its parent's.
    pub fn back_with_kjob(&mut self) {
        use kjob::accounts;
        assert!(self.taken.is_empty(), "kjob's jobs come first");
        let mut k = Kjob {
            mem: KjobMem::default(),
            map: BTreeMap::new(),
        };
        let m = &mut k.mem;
        accounts::init_root(m, KJOB_ROOT, 0x10_1000);
        let boot = kcap::SlotRef(0x10_2000);
        kcap::mdb::insert_root(
            m,
            boot,
            Cap::Untyped {
                base: 0x80_0000_0000,
                bits: 24,
                device: false,
                watermark: 0,
                job: 0,
                piece: None,
            },
        );
        let pages = kjob::store::give(m, KJOB_ROOT, boot).expect("the boot piece");
        accounts::give_root(m, KJOB_ROOT, pages);
        // Parents first: the jobs are numbered in order.
        let jobs: Vec<(Job, Option<Job>, u64)> = self
            .jobs
            .iter()
            .map(|(&j, st)| (j, st.parent, st.size))
            .collect();
        for (i, &(j, parent, _)) in jobs.iter().enumerate() {
            let kj = kjob::Job(0x20_0000 + 0x800 * i as u64);
            let kp = parent.map_or(KJOB_ROOT, |p| k.map[&p]);
            accounts::make_child(&mut k.mem, kp, kj, u64::MAX).expect("a kjob job");
            k.map.insert(j, kj);
        }
        // Each job's pages, and its descendants', carved down the tree.
        let below = |j: Job| -> u64 {
            jobs.iter()
                .filter(|&&(x, _, _)| self.same_or_descendant(x, j))
                .map(|&(_, _, n)| n)
                .sum()
        };
        for &(j, _, _) in &jobs {
            accounts::carve_pages(&mut k.mem, k.map[&j], below(j)).expect("carve");
        }
        for st in self.jobs.values_mut() {
            st.free.clear();
        }
        self.kjob = Some(k);
    }

    /// Lends `n` pages from kjob's pool to `j`, as the memory server does
    /// (ADR 0058, rule 4): refused at a limit. The job's pool grows by
    /// them.
    pub fn lend(&mut self, j: Job, n: u64) -> Result<(), kjob::Error> {
        let k = self.kjob.as_mut().expect("kjob's jobs lend");
        let kj = k.job(j);
        kjob::accounts::lend_pages(&mut k.mem, KJOB_ROOT, kj, n)?;
        self.jobs.get_mut(&j).expect("a job").size += n;
        Ok(())
    }

    /// Sets `j`'s limit in kjob (ADR 0058, rule 4).
    pub fn set_limit(&mut self, j: Job, limit: u64) -> Result<(), kjob::Error> {
        let k = self.kjob.as_mut().expect("kjob's jobs have limits");
        let kj = k.job(j);
        kjob::accounts::set_limit(&mut k.mem, kj, limit)
    }

    /// kjob's accounts of `j`.
    pub fn accounts(&self, j: Job) -> kjob::accounts::Accounts {
        let k = self.kjob.as_ref().expect("kjob's jobs");
        kjob::accounts::accounts(&k.mem, k.job(j))
    }

    /// Gives the test its own page at `pa`, outside every pool.
    pub fn own_page(&mut self, pa: u64) {
        assert_eq!(pa % PAGE_SIZE, 0);
        self.own.insert(pa);
    }

    /// The job's free pages.
    pub fn free(&self, j: Job) -> u64 {
        match &self.kjob {
            Some(k) => kjob::accounts::accounts(&k.mem, k.job(j)).free,
            None => self.jobs[&j].free.len() as u64,
        }
    }

    /// Checks that each job's free and charged pages add up to its pool,
    /// and that the free pages are zero.
    pub fn check(&self) {
        if let Some(k) = &self.kjob {
            let mut mem = k.mem.clone();
            let jobs: Vec<kjob::Job> = k.map.values().copied().collect();
            kjob::check::invariants(&mut mem, KJOB_ROOT, &jobs)
                .unwrap_or_else(|e| panic!("kjob's invariants: {e:?}"));
            for (j, &kj) in &k.map {
                let held = self.taken.values().filter(|(tj, _)| tj == j).count() as u64;
                let a = kjob::accounts::accounts(&k.mem, kj);
                assert_eq!(
                    held,
                    a.charged(),
                    "job {j:?}: kjob's charges don't match pages held"
                );
                assert_eq!(
                    a.free + a.charged(),
                    self.jobs[j].size,
                    "job {j:?}: kjob's pool"
                );
            }
            return;
        }
        for (j, st) in &self.jobs {
            assert_eq!(
                st.free.len() as u64 + st.charges.total(),
                st.size,
                "job {j:?}: {} free, {:?} charged, of {}",
                st.free.len(),
                st.charges,
                st.size
            );
            for &p in &st.free {
                assert!(self.page_is_zero(p), "free page {p:#x} of {j:?} isn't zero");
            }
            let held = self.taken.values().filter(|(tj, _)| tj == j).count() as u64;
            assert_eq!(
                held,
                st.charges.total(),
                "job {j:?}: charges don't match pages held"
            );
        }
    }

    pub fn page_is_zero(&self, pa: u64) -> bool {
        self.pages
            .get(&pa)
            .is_none_or(|p| p.iter().all(|&w| w == 0))
    }

    fn page(&self, pa: u64) -> u64 {
        let page = pa & !(PAGE_SIZE - 1);
        assert!(
            self.taken.contains_key(&page) || self.own.contains(&page),
            "access at {pa:#x}, in a page nobody holds"
        );
        page
    }
}

impl PhysWords for Host {
    fn read(&self, pa: u64) -> u64 {
        assert_eq!(pa % 8, 0, "misaligned read at {pa:#x}");
        let page = self.page(pa);
        self.pages
            .get(&page)
            .map_or(0, |p| p[((pa - page) / 8) as usize])
    }

    fn write(&mut self, pa: u64, v: u64) {
        assert_eq!(pa % 8, 0, "misaligned write at {pa:#x}");
        let page = self.page(pa);
        let p = self
            .pages
            .entry(page)
            .or_insert_with(|| vec![0; (PAGE_SIZE / 8) as usize]);
        p[((pa - page) / 8) as usize] = v;
    }
}

fn charge(c: &mut Charges, usage: Use, up: bool) {
    let n = match usage {
        Use::Frame => &mut c.frames,
        Use::Slab => &mut c.slab_pages,
        Use::Table => &mut c.tables,
    };
    if up {
        *n += 1;
    } else {
        *n = n.checked_sub(1).expect("uncharged below zero");
    }
}

impl JobMem for Host {
    fn take_page(&mut self, job: Job, usage: Use) -> Option<u64> {
        if let Some(k) = &mut self.kjob {
            let kj = k.job(job);
            let frames = kjob::accounts::accounts(&k.mem, kj).frames;
            if usage == Use::Frame && self.jobs[&job].frame_limit.is_some_and(|l| frames >= l) {
                return None;
            }
            let pa = kjob::accounts::take_page(&mut k.mem, KJOB_ROOT, kj, kuse(usage))?;
            assert!(
                self.page_is_zero(pa),
                "page {pa:#x} left kjob's store dirty"
            );
            self.taken.insert(pa, (job, usage));
            return Some(pa);
        }
        let st = self.jobs.get_mut(&job).expect("no such job");
        if usage == Use::Frame && st.frame_limit.is_some_and(|l| st.charges.frames >= l) {
            return None;
        }
        let pa = st.free.pop()?;
        charge(&mut st.charges, usage, true);
        assert!(self.page_is_zero(pa), "page {pa:#x} left the pool dirty");
        self.taken.insert(pa, (job, usage));
        Some(pa)
    }

    fn give_page(&mut self, job: Job, usage: Use, pa: u64) {
        assert_eq!(
            self.taken.remove(&pa),
            Some((job, usage)),
            "page {pa:#x} given back to {job:?} as {usage:?}"
        );
        // Zeroed on its way back.
        self.pages.remove(&pa);
        if let Some(k) = &mut self.kjob {
            let kj = k.job(job);
            kjob::accounts::give_page(&mut k.mem, KJOB_ROOT, kj, kuse(usage), pa);
            return;
        }
        let st = self.jobs.get_mut(&job).expect("no such job");
        charge(&mut st.charges, usage, false);
        st.free.push(pa);
    }

    fn charged(&self, job: Job) -> Charges {
        if let Some(k) = &self.kjob {
            let a = kjob::accounts::accounts(&k.mem, k.job(job));
            return Charges {
                frames: a.frames,
                slab_pages: a.slab,
                tables: a.tables,
            };
        }
        self.jobs.get(&job).map(|s| s.charges).unwrap_or_default()
    }

    fn partial(&self, job: Job, class: Class) -> u64 {
        self.jobs[&job].partial[class.index()]
    }

    fn set_partial(&mut self, job: Job, class: Class, pa: u64) {
        self.jobs.get_mut(&job).expect("no such job").partial[class.index()] = pa;
    }

    fn job_of_untyped(&self, cap: &Cap) -> Job {
        let (base, _) = cap.object().unwrap_or((0, 0));
        self.untyped_jobs.get(&base).copied().unwrap_or(J1)
    }

    fn job_of_thread(&self, tcb: u64) -> Job {
        self.thread_jobs.get(&tcb).copied().unwrap_or(J1)
    }

    fn same_or_descendant(&self, job: Job, ancestor: Job) -> bool {
        if ancestor == Job::NONE {
            return true;
        }
        let mut at = Some(job);
        while let Some(j) = at {
            if j == ancestor {
                return true;
            }
            at = self.jobs.get(&j).and_then(|s| s.parent);
        }
        false
    }

    fn request_record(&self, job: Job) -> Option<u64> {
        self.requests.get(&job).copied()
    }

    fn memory_endpoint(&self, job: Job) -> Option<kcap::SlotRef> {
        self.memory_eps.get(&job).copied()
    }

    fn dying(&self, job: Job) -> bool {
        // A job or any ancestor.
        self.dying.iter().any(|&d| self.same_or_descendant(job, d))
    }

    /// kjob's answer for a model whose jobs are kjob's; with no limits
    /// otherwise.
    fn limit_info(&self, job: Job, pages: u64) -> Option<(Job, u8)> {
        let k = self.kjob.as_ref()?;
        let (kj, up) = kjob::accounts::limit_info(&k.mem, k.job(job), pages)?;
        let j = k.map.iter().find(|(_, v)| **v == kj).map(|(j, _)| *j)?;
        Some((j, up))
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

/// The number of seeded runs: the per-change count, times
/// `KSCHED_RUNS_SCALE` if it is set, as the nightly workflow sets it: the
/// variable C12's and C14's seeded tests read, so one setting scales all.
pub fn runs(per_change: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    per_change.saturating_mul(scale)
}

// ---------------------------------------------------------------------
// The whole store: the model above, shared, so that the capability slots,
// the deletion hooks and the translation tables, which `kvm` reaches
// through handles of their own, see the same memory as the records.
// ---------------------------------------------------------------------

use std::cell::RefCell;
use std::rc::Rc;

use kcap::SlotRef;
use kcap::delete::{Hooks, Unbound};
use kcap::preempt::{Always, Budget, Never, Pending};
use kcap::rights::Rights;
use kvm::store::VmStore;
use kvm::{Obj, object, space};

/// The hardware effects the store recorded, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// `before_entries`: the stores before it are visible before any entry
    /// stored after it.
    Fence,
    Stored,
    Invalidate {
        space: u64,
        va: u64,
    },
    SyncIcache {
        pa: u64,
    },
    /// A debugger's write's octets made coherent (C70).
    SyncRange {
        pa: u64,
        len: u64,
    },
    /// A debugger's write of `len` octets at `pa` (C70).
    WriteOctets {
        pa: u64,
        len: u64,
    },
    Retire {
        space: u64,
    },
    Copy {
        dst: u64,
        src: u64,
    },
}

/// A translation a core's TLB may hold for a leaf: what the leaf allowed
/// when an access walked it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cached {
    pub pa: u64,
    pub size: u64,
    pub write: bool,
    pub exec: bool,
}

/// A thread's memory wait, as the model's kernel keeps it (C16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemWait {
    /// Waiting, with its deadline.
    Waiting(u64),
    /// Ended, as the memory request said.
    Ended(kvm::memreq::End),
}

/// A thread's page wait, as the model's kernel keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageWait {
    /// Waiting, with its deadline.
    Waiting(u64),
    /// Ended, as the pager protocol said.
    Ended(kvm::pager::WaitEnd),
}

/// What the model records beside memory.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub effects: Vec<Effect>,
    pub finished: Vec<Cap>,
    pub now: u64,
    pub reap: u64,
    /// The slot of the kernel interface library's original, once a test
    /// made the library ([`Sys::library`]; C17a).
    pub library: Option<SlotRef>,
    /// Where the next object the test makes goes.
    pub next: u64,
    /// The pager endpoints' queue, in arrival order: (carrier, endpoint,
    /// badge). The model's kernel serves one queue a pager, first come
    /// first served, which a priority order refines.
    pub requests: Vec<(u64, u64, u64)>,
    /// Each thread's page wait, as the store's effects left it.
    pub waits: BTreeMap<u64, PageWait>,
    /// Every page wait's end, in order.
    pub ended: Vec<(u64, kvm::pager::WaitEnd)>,
    /// The work list of decided pending-page records, first in first out.
    pub work: std::collections::VecDeque<kvm::Pend>,
    /// A pager waiting to receive on an endpoint: the next request sent
    /// there is delivered at once, as `kipc` delivers to a waiting
    /// receiver, and recorded here.
    pub receiving: Option<u64>,
    pub delivered: Vec<kvm::pager::Request>,
    /// The threads whose IPC buffers a kill unregistered in place.
    pub unregistered: Vec<u64>,
    /// The memory endpoints' queue, in arrival order: (carrier, endpoint,
    /// badge), as `requests` is the pagers' (C16).
    pub mem_requests: Vec<(u64, u64, u64)>,
    /// Each thread's memory wait, as the store's effects left it.
    pub mem_waits: BTreeMap<u64, MemWait>,
    /// Every memory wait's end, in order.
    pub mem_ended: Vec<(u64, kvm::memreq::End)>,
    /// The work list of decided memory-request records, first in first
    /// out.
    pub mem_work: std::collections::VecDeque<u64>,
    /// The memory requests delivered at once to a memory server waiting
    /// on `receiving`.
    pub mem_delivered: Vec<kvm::memreq::Request>,
    /// The word-wait table's first bucket, in the test's own memory: the
    /// kernel takes its table at boot.
    pub words: u64,
    /// The last word-wait arrival number given.
    pub arrival: u64,
    /// The threads in a word wait, as the store's effects left them.
    pub word_waiting: BTreeSet<u64>,
    /// Every word wait's end, in order.
    pub word_ended: Vec<(u64, kvm::wordwait::WordEnd)>,
    /// The pages written since the last fence, as a weakly ordered core's
    /// stores may still be on their way: the kernel's pool clears a page's
    /// link word as it hands it out, and copies and fills write the rest.
    /// A new entry that maps one of them, or links one as a table, before a
    /// fence is a bug (kernel specification, "Cross-core signals and TLB
    /// maintenance").
    pub unfenced: BTreeSet<u64>,
    /// The model's TLB: by space and the leaf's first address, what an
    /// access cached (module docs).
    pub tlb: BTreeMap<(u64, u64), Cached>,
    /// The drain and unbind hook calls in progress, one inside another,
    /// and the most there have been: how deep a deletion step nests
    /// (kernel specification, "Zombies that drain first").
    pub hook_depth: u32,
    pub max_hook_depth: u32,
    /// The device objects not finished yet, and what their translations
    /// cache: by ASID and I/O page, the frame and whether it may be
    /// written (C20a; [`dma`]).
    pub devices: Vec<kvm::dma::Dev>,
    pub dma_tlb: BTreeMap<(u16, u64), (u64, bool)>,
}

/// The model, shared: every handle `kvm` asks for is a copy of it.
#[derive(Clone)]
pub struct Sys(pub Rc<RefCell<(Host, Log)>>);

/// Where the objects the tests make live: outside every pool.
pub const OWN: u64 = 0x1_0000_0000;

impl Sys {
    /// The model with J1 holding `pages1` pages and J2, its child,
    /// `pages2`.
    pub fn new(pages1: u64, pages2: u64) -> Sys {
        let log = Log {
            next: OWN,
            now: 1000,
            ..Log::default()
        };
        let sys = Sys(Rc::new(RefCell::new((Host::two_jobs(pages1, pages2), log))));
        let words = sys.alloc(kvm::wordwait::BUCKETS * 8, PAGE_SIZE);
        sys.log(|l| l.words = words);
        sys
    }

    /// As [`Sys::new`], with the jobs kjob's ([`Host::back_with_kjob`]).
    pub fn with_kjob(pages1: u64, pages2: u64) -> Sys {
        let sys = Sys::new(pages1, pages2);
        sys.host(|h| h.back_with_kjob());
        sys
    }

    pub fn host<R>(&self, f: impl FnOnce(&mut Host) -> R) -> R {
        f(&mut self.0.borrow_mut().0)
    }

    pub fn log<R>(&self, f: impl FnOnce(&mut Log) -> R) -> R {
        f(&mut self.0.borrow_mut().1)
    }

    /// `bytes` of the test's own memory, aligned to `align` (at most a
    /// page's, or the size), zero.
    pub fn alloc(&self, bytes: u64, align: u64) -> u64 {
        let at = self.log(|l| {
            let at = l.next.next_multiple_of(align);
            l.next = at + bytes;
            at
        });
        let first = at & !(PAGE_SIZE - 1);
        let mut p = first;
        while p < at + bytes {
            self.host(|h| h.own_page(p));
            p += PAGE_SIZE;
        }
        at
    }

    /// A free capability slot, in the test's own memory.
    pub fn slot(&self) -> SlotRef {
        SlotRef(self.alloc(32, 32))
    }

    /// Puts `cap` in a new slot, as a root of the derivation tree.
    pub fn root_cap(&self, cap: Cap) -> SlotRef {
        let s = self.slot();
        kcap::mdb::insert_root(&mut self.clone(), s, cap);
        s
    }

    /// The capability in `slot`.
    pub fn cap(&self, slot: SlotRef) -> Cap {
        kcap::slot::cap(self, slot)
    }

    /// An address space of `job`, and its capability with every right.
    pub fn space(&self, job: Job) -> (SlotRef, u64) {
        let base = self.alloc(8192, 8192);
        space::init(&mut self.clone(), base, job);
        let s = self.root_cap(Cap::AddressSpace {
            base,
            rights: Rights::ALL,
        });
        (s, base)
    }

    /// An anonymous memory object of `pages` pages of `job`, and its
    /// capability with every right.
    pub fn anonymous(&self, pages: u64, job: Job) -> (SlotRef, Obj) {
        let o = Obj(self.alloc(512, 512));
        object::create(&mut self.clone(), o, object::Kind::Anonymous, pages, job);
        let s = self.root_cap(Cap::MemoryObject {
            ptr: o.0,
            rights: Rights::ALL,
            binding: None,
            page: 0,
        });
        (s, o)
    }

    /// A boot memory object of `pages` pages at `base`, with `flags`.
    pub fn boot(&self, base: u64, pages: u64, flags: object::Flags) -> (SlotRef, Obj) {
        let o = Obj(self.alloc(512, 512));
        object::create_boot(&mut self.clone(), o, base, pages, flags);
        let s = self.root_cap(Cap::MemoryObject {
            ptr: o.0,
            rights: Rights::ALL,
            binding: None,
            page: 0,
        });
        (s, o)
    }

    /// The kernel interface library's object, as the kernel's boot makes
    /// it (C17a): `pages` pages at `base`, whose last `code` pages are its
    /// code segment, its original a root of the tree with the read right
    /// alone, as the kernel's originals slot 21 is, and a copy of it with
    /// the read right, as root slot 13 holds. The copy's slot, the
    /// original's and the object.
    pub fn library(&self, base: u64, pages: u64, code: u64) -> (SlotRef, SlotRef, Obj) {
        let o = Obj(self.alloc(512, 512));
        object::create_library(&mut self.clone(), o, base, pages, pages - code, code);
        let original = self.root_cap(Cap::MemoryObject {
            ptr: o.0,
            rights: Rights::READ,
            binding: None,
            page: 0,
        });
        self.log(|l| l.library = Some(original));
        (self.mint(original, Rights::READ), original, o)
    }

    /// A device memory object of `2^bits` bytes at `base`.
    pub fn device(&self, base: u64, bits: u8) -> SlotRef {
        self.root_cap(Cap::DeviceMemory {
            base,
            bits,
            rights: Rights::ALL,
            non_cacheable: false,
            pages: 0,
            binding: None,
        })
    }

    /// A thread's 2 KiB, for its slots and kept bytes, of `job`.
    pub fn thread(&self, job: Job) -> u64 {
        let t = self.alloc(2048, 2048);
        self.host(|h| h.thread_jobs.insert(t, job));
        t
    }

    /// A copy of the capability in `src` with `rights`.
    pub fn mint(&self, src: SlotRef, rights: Rights) -> SlotRef {
        let d = self.slot();
        kcap::ops::mint(&mut self.clone(), src, d, rights, kcap::ops::MintData::None)
            .expect("mint");
        d
    }

    /// Deletes the capability in `slot` to its end, then reaps.
    pub fn delete(&self, slot: SlotRef) {
        self.delete_with(slot, &mut Budget::new(Never));
    }

    /// Deletes under `budget`, calling again after each preemption, as the
    /// kernel's restart does, counting the preemptions.
    pub fn delete_with<P: Pending>(&self, slot: SlotRef, budget: &mut Budget<P>) -> u32 {
        let mut n = 0;
        while kcap::delete::delete(&mut self.clone(), &mut self.clone(), slot, budget).is_err() {
            n += 1;
            kvm::hooks::after_delete(&mut self.clone());
        }
        kvm::hooks::after_delete(&mut self.clone());
        n
    }

    /// Revokes under `budget`, calling again after each preemption, as the
    /// kernel's restart does, counting the preemptions.
    pub fn revoke_with<P: Pending>(&self, slot: SlotRef, budget: &mut Budget<P>) -> u32 {
        let mut n = 0;
        while kcap::delete::revoke(&mut self.clone(), &mut self.clone(), slot, budget).is_err() {
            n += 1;
            kvm::hooks::after_delete(&mut self.clone());
        }
        kvm::hooks::after_delete(&mut self.clone());
        n
    }

    /// Revokes every descendant of the capability in `slot`, then reaps.
    pub fn revoke(&self, slot: SlotRef) {
        while kcap::delete::revoke(
            &mut self.clone(),
            &mut self.clone(),
            slot,
            &mut Budget::new(Never),
        )
        .is_err()
        {}
        kvm::hooks::after_delete(&mut self.clone());
    }

    /// The effects recorded since the last call.
    pub fn take_effects(&self) -> Vec<Effect> {
        self.log(|l| std::mem::take(&mut l.effects))
    }

    /// Checks the model's per-job accounting, and every given space and
    /// object with `kvm::check`.
    pub fn check(&self, spaces: &[u64], objects: &[Obj]) {
        self.host(|h| h.check());
        self.check_tlb();
        for &sp in spaces {
            kvm::check::space(self, sp).unwrap_or_else(|e| panic!("space {sp:#x}: {e:?}"));
        }
        for &o in objects {
            kvm::check::object(self, o).unwrap_or_else(|e| panic!("object {:#x}: {e:?}", o.0));
        }
        self.check_frames(objects);
    }

    /// `kvm::check` ties each entry to the frame its object's index or
    /// share record names; this ties those to the pools (`kvm::check`'s
    /// module docs: no entry maps a frame that is free). Every frame a live
    /// object owns is taken, as a frame, by the object's job, and every
    /// share record's by the job the record names; and no frame is held
    /// twice, by two objects or by an object and a share record.
    pub fn check_frames(&self, objects: &[Obj]) {
        let taken = self.host(|h| h.taken.clone());
        let mut held: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        let mut hold = |frame: u64, by: (u64, u64), job: Job| {
            assert_eq!(
                taken.get(&frame),
                Some(&(job, Use::Frame)),
                "frame {frame:#x}, held by {by:x?}, isn't taken as {job:?}'s frame"
            );
            if let Some(was) = held.insert(frame, by) {
                assert_eq!(was, by, "frame {frame:#x} is held twice");
            }
        };
        for &o in objects {
            let Some(r) = object::read(self, o) else {
                continue;
            };
            if r.flags.destroyed || r.flags.kind == object::Kind::Contiguous {
                continue;
            }
            let mut at = 0;
            while at < r.size {
                let n = kvm::index::next(self, &r.index, at, r.size, u32::MAX);
                let Some((page, e)) = n.found else {
                    break;
                };
                match e {
                    kvm::index::Entry::Resident { frame, .. } => hold(frame, (o.0, page), r.job),
                    kvm::index::Entry::Shared(sh) => {
                        let rec = kvm::share::read(self, kvm::Share(sh));
                        hold(rec.frame, (sh, 0), rec.job);
                    }
                    _ => {}
                }
                at = page + 1;
            }
        }
    }

    pub fn free(&self, j: Job) -> u64 {
        self.host(|h| h.free(j))
    }

    pub fn charged(&self, j: Job) -> Charges {
        self.host(|h| h.charged(j))
    }

    /// An access walked the tables for `va` of `space`: the TLB caches the
    /// leaf it found, if one is valid with its access flag set. A real
    /// access would have hit a translation already cached for the page, so
    /// a stale one there fails here, before the walk replaces it.
    pub fn tlb_fill(&self, space: u64, va: u64) {
        let hit: Vec<_> = self
            .stale_tlb()
            .into_iter()
            .filter(|&((sp, base), c)| sp == space && base <= va && va < base + c.size)
            .collect();
        assert!(
            hit.is_empty(),
            "an access at {va:#x} would hit a translation the tables no longer allow, a missing invalidation: {hit:x?}"
        );
        if let Some(l) = leaf(self, space, va)
            && l.access_flag
        {
            let size = l.size();
            let c = Cached {
                pa: l.pa,
                size,
                write: l.el0_write,
                exec: !l.uxn,
            };
            self.log(|lg| lg.tlb.insert((space, va & !(size - 1)), c));
        }
    }

    /// The cached translations the tables no longer allow: each is an
    /// entry cleared or changed without its invalidation.
    pub fn stale_tlb(&self) -> Vec<((u64, u64), Cached)> {
        let tlb = self.log(|l| l.tlb.clone());
        tlb.into_iter()
            .filter(|&((space, base), c)| match leaf(self, space, base) {
                None => true,
                Some(l) => {
                    l.pa != c.pa
                        || l.size() != c.size
                        || !l.access_flag
                        || (c.write && !l.el0_write)
                        || (c.exec && l.uxn)
                }
            })
            .collect()
    }

    /// Fails on any stale cached translation ([`Sys::stale_tlb`]).
    pub fn check_tlb(&self) {
        let stale = self.stale_tlb();
        assert!(
            stale.is_empty(),
            "the TLB still holds translations the tables no longer allow, a missing invalidation: {stale:x?}"
        );
    }
}

impl PhysWords for Sys {
    fn read(&self, pa: u64) -> u64 {
        self.0.borrow().0.read(pa)
    }

    fn write(&mut self, pa: u64, v: u64) {
        let mut h = self.0.borrow_mut();
        h.0.write(pa, v);
        h.1.unfenced.insert(pa & !(PAGE_SIZE - 1));
    }
}

impl JobMem for Sys {
    fn take_page(&mut self, job: Job, usage: Use) -> Option<u64> {
        let p = self.host(|h| h.take_page(job, usage))?;
        // As the kernel's pool clears the page's link word.
        self.log(|l| l.unfenced.insert(p));
        Some(p)
    }

    fn give_page(&mut self, job: Job, usage: Use, pa: u64) {
        // No cached translation may still reach a page that goes back.
        let reach: Vec<_> = self.log(|l| {
            l.tlb
                .iter()
                .filter(|(_, c)| c.pa <= pa && pa < c.pa + c.size)
                .map(|(k, c)| (*k, *c))
                .collect()
        });
        assert!(
            reach.is_empty(),
            "page {pa:#x} goes back to {job:?} while the TLB reaches it: {reach:x?}"
        );
        self.no_device_reaches(pa);
        self.host(|h| h.give_page(job, usage, pa))
    }

    fn charged(&self, job: Job) -> Charges {
        self.0.borrow().0.charged(job)
    }

    fn partial(&self, job: Job, class: Class) -> u64 {
        self.0.borrow().0.partial(job, class)
    }

    fn set_partial(&mut self, job: Job, class: Class, pa: u64) {
        self.host(|h| h.set_partial(job, class, pa))
    }

    fn job_of_untyped(&self, cap: &Cap) -> Job {
        self.0.borrow().0.job_of_untyped(cap)
    }

    fn job_of_thread(&self, tcb: u64) -> Job {
        self.0.borrow().0.job_of_thread(tcb)
    }

    fn same_or_descendant(&self, job: Job, ancestor: Job) -> bool {
        self.0.borrow().0.same_or_descendant(job, ancestor)
    }

    fn request_record(&self, job: Job) -> Option<u64> {
        self.0.borrow().0.request_record(job)
    }

    fn memory_endpoint(&self, job: Job) -> Option<SlotRef> {
        self.0.borrow().0.memory_endpoint(job)
    }

    fn dying(&self, job: Job) -> bool {
        self.0.borrow().0.dying(job)
    }

    fn limit_info(&self, job: Job, pages: u64) -> Option<(Job, u8)> {
        self.0.borrow().0.limit_info(job, pages)
    }
}

impl kcap::slot::Mem for Sys {
    fn read(&self, slot: SlotRef) -> [u64; 4] {
        let h = self.0.borrow();
        core::array::from_fn(|i| h.0.read(slot.0 + 8 * i as u64))
    }

    fn write(&mut self, slot: SlotRef, words: [u64; 4]) {
        let mut h = self.0.borrow_mut();
        for (i, w) in words.into_iter().enumerate() {
            h.0.write(slot.0 + 8 * i as u64, w);
        }
    }

    fn clear(&mut self, pa: u64, len: u64) {
        let mut h = self.0.borrow_mut();
        for off in (0..len).step_by(8) {
            h.0.write(pa + off, 0);
        }
    }

    fn corrupt(&self, slot: SlotRef) -> ! {
        panic!("slot {:#x} is corrupt", slot.0)
    }

    fn read_word(&self, pa: u64) -> u64 {
        self.0.borrow().0.read(pa)
    }

    fn write_word(&mut self, pa: u64, value: u64) {
        self.0.borrow_mut().0.write(pa, value)
    }
}

impl kmem::table::PhysMem for Sys {
    fn read(&self, table: u64, i: usize) -> u64 {
        self.0.borrow().0.read(table + 8 * i as u64)
    }

    fn write(&self, table: u64, i: usize, v: u64) {
        let mut h = self.0.borrow_mut();
        let at = table + 8 * i as u64;
        // A new entry or table link: what it points at must have been
        // fenced since it was last written.
        if h.0.read(at) & 1 == 0 && v & 1 == 1 {
            let pa = v & 0x0000_ffff_ffff_f000;
            assert!(
                !h.1.unfenced.contains(&pa),
                "an entry at {at:#x} maps {pa:#x} before its contents were fenced"
            );
        }
        h.0.write(at, v)
    }
}

impl Hooks for Sys {
    fn unbind(&mut self, slot: SlotRef, cap: &Cap) -> u32 {
        match self.unbind_step(slot, cap) {
            Unbound::Done(n) | Unbound::More(n) => n,
        }
    }

    fn unbind_step(&mut self, slot: SlotRef, cap: &Cap) -> Unbound {
        self.hook_in();
        let u = kvm::hooks::unbind_step(self, slot, cap);
        self.hook_out();
        if let Some(u) = u {
            return u;
        }
        // A job's copy of its memory endpoint: its request ends (C16).
        if cap.binding() == Some(kcap::cap::Binding::MemoryEndpoint) {
            let job = self.host(|h| {
                h.memory_eps
                    .iter()
                    .find(|(_, s)| **s == slot)
                    .map(|(j, _)| *j)
            });
            if let Some(j) = job {
                self.host(|h| h.memory_eps.remove(&j));
                kvm::memreq::endpoint_gone(self, j);
            }
            return Unbound::Done(1);
        }
        // A thread's copy of its IPC buffer's object, in its slot 7.
        if cap.binding() == Some(kcap::cap::Binding::IpcBuffer) {
            let tcb = slot.0 & !((1 << kmem::untyped::THREAD_BITS) - 1);
            kvm::buffer::detach(self, tcb, cap);
        }
        Unbound::Done(1)
    }

    fn drain(&mut self, zombie: &Cap) -> bool {
        self.hook_in();
        let done = kvm::hooks::drain(self, zombie).unwrap_or(true);
        self.hook_out();
        done
    }

    fn zombify(&mut self, cap: &Cap) -> u32 {
        if let Cap::Device { ptr, .. } = *cap {
            self.stop_device(kvm::dma::Dev(ptr));
        }
        1
    }

    fn finish(&mut self, cap: &Cap) -> u32 {
        self.log(|l| l.finished.push(*cap));
        if let Cap::Zombie {
            kind: kcap::cap::ZombieKind::Device { .. },
            ptr,
            ..
        } = *cap
        {
            self.finish_device(kvm::dma::Dev(ptr));
        }
        1
    }
}

impl VmStore for Sys {
    type Slots = Sys;
    type Hooks = Sys;
    type Tables = Sys;

    fn slots(&self) -> Sys {
        self.clone()
    }

    fn hooks(&self) -> Sys {
        self.clone()
    }

    fn tables(&self) -> Sys {
        self.clone()
    }

    fn before_entries(&mut self) {
        self.log(|l| {
            l.effects.push(Effect::Fence);
            l.unfenced.clear();
        });
    }

    fn entries_stored(&mut self) {
        self.log(|l| l.effects.push(Effect::Stored));
    }

    fn invalidate(&mut self, space: u64, va: u64) {
        self.log(|l| {
            l.effects.push(Effect::Invalidate { space, va });
            l.tlb
                .retain(|&(sp, base), c| sp != space || va < base || va >= base + c.size);
        });
    }

    fn dma_invalidate(&mut self, asid: u16, addresses: &[u64]) {
        self.invalidate_device(asid, addresses);
    }

    fn sync_icache(&mut self, pa: u64) {
        self.log(|l| l.effects.push(Effect::SyncIcache { pa }));
    }

    fn sync_icache_range(&mut self, pa: u64, len: u64) {
        assert!(
            len > 0 && pa / PAGE_SIZE == (pa + len - 1) / PAGE_SIZE,
            "a sync of {len} octets at {pa:#x} crosses a page"
        );
        self.log(|l| l.effects.push(Effect::SyncRange { pa, len }));
    }

    fn read_octets(&self, pa: u64, out: &mut [u8]) {
        let len = out.len() as u64;
        assert!(
            len > 0 && pa / PAGE_SIZE == (pa + len - 1) / PAGE_SIZE,
            "a read of {len} octets at {pa:#x} crosses a page"
        );
        for (i, o) in out.iter_mut().enumerate() {
            let at = pa + i as u64;
            *o = (self.read(at & !7) >> (8 * (at & 7))) as u8;
        }
    }

    fn write_octets(&mut self, pa: u64, data: &[u8]) {
        let len = data.len() as u64;
        assert!(
            len > 0 && pa / PAGE_SIZE == (pa + len - 1) / PAGE_SIZE,
            "a write of {len} octets at {pa:#x} crosses a page"
        );
        for (i, &d) in data.iter().enumerate() {
            let at = pa + i as u64;
            let shift = 8 * (at & 7);
            let w = self.read(at & !7) & !(0xff << shift) | u64::from(d) << shift;
            self.write(at & !7, w);
        }
        self.log(|l| l.effects.push(Effect::WriteOctets { pa, len }));
    }

    fn retire_space(&mut self, space: u64) {
        self.log(|l| {
            l.effects.push(Effect::Retire { space });
            l.tlb.retain(|&(sp, _), _| sp != space);
        });
    }

    fn now(&self) -> u64 {
        self.0.borrow().1.now
    }

    fn reap_head(&self) -> u64 {
        self.0.borrow().1.reap
    }

    fn set_reap_head(&mut self, pa: u64) {
        self.log(|l| l.reap = pa);
    }

    fn library_original(&self) -> Option<SlotRef> {
        self.0.borrow().1.library
    }

    fn begin_page_wait(&mut self, t: u64, deadline: u64) {
        self.log(|l| l.waits.insert(t, PageWait::Waiting(deadline)));
    }

    fn send_request(&mut self, t: u64, ep: &Cap) {
        let Cap::Endpoint { ptr, badge, .. } = *ep else {
            panic!("a request sent on {ep:?}");
        };
        // A memory request (C16): its own queue.
        if kvm::memreq::waiting_on(self, t).is_some() {
            if self.log(|l| l.receiving.take() == Some(ptr)) {
                let r = kvm::memreq::received(&mut self.clone(), t).expect("a carrier");
                self.log(|l| l.mem_delivered.push(r));
                return;
            }
            self.log(|l| {
                assert!(
                    !l.mem_requests.iter().any(|q| q.0 == t),
                    "thread {t:#x} queued twice"
                );
                l.mem_requests.push((t, ptr, badge))
            });
            return;
        }
        if self.log(|l| l.receiving.take() == Some(ptr)) {
            let r = kvm::pager::received(&mut self.clone(), t).expect("a carrier");
            self.log(|l| l.delivered.push(r));
            return;
        }
        self.log(|l| {
            assert!(
                !l.requests.iter().any(|q| q.0 == t),
                "thread {t:#x} queued twice"
            );
            l.requests.push((t, ptr, badge))
        });
    }

    fn withdraw_request(&mut self, t: u64) {
        self.log(|l| {
            l.requests.retain(|q| q.0 != t);
            l.mem_requests.retain(|q| q.0 != t);
        });
    }

    fn end_page_wait(&mut self, t: u64, end: kvm::pager::WaitEnd) {
        self.log(|l| {
            assert!(
                matches!(l.waits.get(&t), Some(PageWait::Waiting(_))),
                "thread {t:#x} ends a page wait it isn't in"
            );
            assert!(
                !l.requests.iter().any(|q| q.0 == t),
                "thread {t:#x} still carries a request"
            );
            l.waits.insert(t, PageWait::Ended(end));
            l.ended.push((t, end));
        });
        // The kernel raises the fault at once, which ends the fault's
        // attempt; a thread that repeats its access keeps it.
        if end != kvm::pager::WaitEnd::Resume {
            kvm::fault::clear(&mut self.clone(), t);
        }
    }

    fn queue_pending(&mut self, p: kvm::Pend) {
        let mut w = kvm::pager::wlinks(self, p);
        assert!(!w.queued, "record {:#x} queued twice", p.0);
        w.queued = true;
        kvm::pager::set_wlinks(&mut self.clone(), p, w);
        self.log(|l| l.work.push_back(p));
    }

    fn unqueue_pending(&mut self, p: kvm::Pend) {
        let mut w = kvm::pager::wlinks(self, p);
        w.queued = false;
        kvm::pager::set_wlinks(&mut self.clone(), p, w);
        self.log(|l| l.work.retain(|&q| q != p));
    }

    fn begin_memory_wait(&mut self, t: u64, deadline: u64) {
        self.log(|l| {
            assert!(
                !matches!(l.waits.get(&t), Some(PageWait::Waiting(_))),
                "thread {t:#x} waits on a page and on memory"
            );
            l.mem_waits.insert(t, MemWait::Waiting(deadline))
        });
    }

    fn end_memory_wait(&mut self, t: u64, end: kvm::memreq::End) {
        self.log(|l| {
            assert!(
                matches!(l.mem_waits.get(&t), Some(MemWait::Waiting(_))),
                "thread {t:#x} ends a memory wait it isn't in"
            );
            assert!(
                !l.mem_requests.iter().any(|q| q.0 == t),
                "thread {t:#x} still carries a memory request"
            );
            l.mem_waits.insert(t, MemWait::Ended(end));
            l.mem_ended.push((t, end));
        });
        // The kernel raises the fault at once, which ends the fault's
        // attempt; a thread that repeats its access keeps it.
        if end != kvm::memreq::End::Repeat {
            kvm::fault::clear(&mut self.clone(), t);
        }
    }

    fn queue_memory(&mut self, rec: u64) {
        let mut w = kvm::memreq::wlinks(self, rec);
        assert!(!w.queued, "memory-request record {rec:#x} queued twice");
        w.queued = true;
        kvm::memreq::set_wlinks(&mut self.clone(), rec, w);
        self.log(|l| l.mem_work.push_back(rec));
    }

    fn unqueue_memory(&mut self, rec: u64) {
        let mut w = kvm::memreq::wlinks(self, rec);
        w.queued = false;
        kvm::memreq::set_wlinks(&mut self.clone(), rec, w);
        self.log(|l| l.mem_work.retain(|&q| q != rec));
    }

    fn copy_page(&mut self, dst: u64, src: u64) {
        for off in (0..PAGE_SIZE).step_by(8) {
            let v = PhysWords::read(self, src + off);
            PhysWords::write(self, dst + off, v);
        }
        self.log(|l| l.effects.push(Effect::Copy { dst, src }));
    }

    fn buffer_unregistered(&mut self, tcb: u64) {
        self.log(|l| l.unregistered.push(tcb));
    }

    fn word_bucket(&self, i: u64) -> u64 {
        assert!(i < kvm::wordwait::BUCKETS, "bucket {i} past the table");
        self.log(|l| l.words + 8 * i)
    }

    fn next_arrival(&mut self) -> u64 {
        self.log(|l| {
            l.arrival += 1;
            l.arrival
        })
    }

    fn begin_word_wait(&mut self, t: u64) {
        self.log(|l| {
            assert!(l.word_waiting.insert(t), "thread {t:#x} waits on two words");
        });
    }

    fn end_word_wait(&mut self, t: u64, end: kvm::wordwait::WordEnd) {
        assert!(
            !kvm::wordwait::is_waiting(self, t),
            "thread {t:#x} ends its word wait still linked"
        );
        self.log(|l| {
            assert!(
                l.word_waiting.remove(&t),
                "thread {t:#x} ends a word wait it isn't in"
            );
            l.word_ended.push((t, end));
        });
    }
}

impl Sys {
    /// A drain or unbind hook call begins: one level deeper.
    fn hook_in(&self) {
        self.log(|l| {
            l.hook_depth += 1;
            l.max_hook_depth = l.max_hook_depth.max(l.hook_depth);
        });
    }

    /// A drain or unbind hook call ends.
    fn hook_out(&self) {
        self.log(|l| l.hook_depth -= 1);
    }

    /// Ends the word wait of `t` at its deadline or a cancel, as donation
    /// does: `cancel_other` takes it out of its tree.
    pub fn end_word_wait_by_donation(&self, t: u64) {
        kvm::wordwait::cancel(&mut self.clone(), t);
        self.log(|l| {
            assert!(
                l.word_waiting.remove(&t),
                "thread {t:#x} isn't in a word wait"
            );
        });
    }

    /// The word-wait ends recorded since the last call.
    pub fn take_word_ends(&self) -> Vec<(u64, kvm::wordwait::WordEnd)> {
        self.log(|l| std::mem::take(&mut l.word_ended))
    }

    /// Checks the word-wait table, and that the waiters it holds are the
    /// threads the store's effects left waiting.
    pub fn check_words(&self) {
        let n = kvm::check::words(self).unwrap_or_else(|e| panic!("words: {e:?}"));
        assert_eq!(n, self.log(|l| l.word_waiting.len()), "word waiters");
    }
}

/// The ID `aspis.kernel.fault`'s keys name, as the kernel passes it: the
/// tests' stand-in, since kvm doesn't know the IDL.
pub const FAULT_ID: [u8; 32] = [0xfa; 32];

impl Sys {
    /// A pager-backed memory object of `pages` pages of `job`, with the
    /// default fetch timeout `timeout`, immutable or not, whose pager
    /// endpoint's copy carries `badge`: its pager capability, the object,
    /// and the endpoint's own capability, from which the copy derives.
    pub fn pager(
        &self,
        pages: u64,
        job: Job,
        timeout: u64,
        immutable: bool,
        badge: u64,
    ) -> (SlotRef, Obj, SlotRef) {
        let o = Obj(self.alloc(512, 512));
        object::create(&mut self.clone(), o, object::Kind::PagerBacked, pages, job);
        let mut r = object::read(self, o).expect("made");
        r.param = timeout;
        r.flags.immutable = immutable;
        object::write(&mut self.clone(), o, &r);
        let rights = if immutable {
            Rights::READ
        } else {
            Rights::from_bits(Rights::READ.bits() | Rights::WRITE.bits())
        };
        let pc = self.root_cap(Cap::Pager { ptr: o.0, rights });
        let ep = self.alloc(64, 64);
        let es = self.root_cap(Cap::Endpoint {
            ptr: ep,
            rights: Rights::ALL,
            badge,
            binding: None,
        });
        kcap::ops::bind_copy(
            &mut self.clone(),
            es,
            SlotRef(o.0 + 0x20),
            kcap::cap::Binding::PagerEndpoint,
        )
        .expect("bind the pager endpoint");
        (pc, o, es)
    }

    /// The endpoint the pager endpoint's copy of `o` names.
    pub fn endpoint_of(&self, o: Obj) -> u64 {
        match kcap::slot::cap(self, SlotRef(o.0 + 0x20)) {
            Cap::Endpoint { ptr, .. } => ptr,
            c => panic!("no pager endpoint: {c:?}"),
        }
    }

    /// The carriers queued, in order.
    pub fn queued(&self) -> Vec<u64> {
        self.log(|l| l.requests.iter().map(|q| q.0).collect())
    }

    /// The pager receives the first request queued: the model's `kipc`
    /// delivery, which calls `kvm::pager::received`.
    pub fn receive(&self) -> Option<kvm::pager::Request> {
        let t = self.log(|l| (!l.requests.is_empty()).then(|| l.requests.remove(0)))?;
        Some(kvm::pager::received(&mut self.clone(), t.0).expect("a carrier"))
    }

    /// The page wait of `t`.
    pub fn wait_of(&self, t: u64) -> Option<PageWait> {
        self.log(|l| l.waits.get(&t).copied())
    }

    /// Runs the work list's units to its end, as a core's batches do.
    pub fn run_work(&self) -> usize {
        let mut n = 0;
        while let Some(p) = self.log(|l| l.work.front().copied()) {
            n += 1;
            kvm::pager::work_unit(&mut self.clone(), p);
            assert!(n < 1 << 16, "the work list never empties");
        }
        n
    }

    /// Faults `access` at `va` by thread `t` in `space`, with PC `pc`, as
    /// the kernel's abort entry does, under no preemption.
    pub fn fault(
        &self,
        t: u64,
        space: u64,
        pc: u64,
        va: u64,
        access: kvm::fault::Access,
    ) -> kvm::fault::Fault {
        self.fault_with(t, space, pc, va, access, &mut Budget::new(Never))
    }

    /// [`Sys::fault`] under `budget`.
    pub fn fault_with<P: Pending>(
        &self,
        t: u64,
        space: u64,
        pc: u64,
        va: u64,
        access: kvm::fault::Access,
        budget: &mut Budget<P>,
    ) -> kvm::fault::Fault {
        let esr = match access {
            kvm::fault::Access::Write => 0x9200_0047,
            kvm::fault::Access::Read => 0x9200_0007,
            kvm::fault::Access::Exec => 0x8200_0007,
        };
        let f = kvm::fault::fault(
            &mut self.clone(),
            t,
            space,
            pc,
            esr,
            va,
            access,
            &FAULT_ID,
            budget,
        );
        // The retried access walks the tables again.
        if f == kvm::fault::Fault::Retry {
            self.tlb_fill(space, va);
        }
        f
    }

    /// Moves the model's clock to `now`.
    pub fn set_now(&self, now: u64) {
        self.log(|l| l.now = now);
    }
}

// ---------------------------------------------------------------------
// Memory requests (C16; `kvm::memreq`): each job's record and its copy of
// its memory endpoint, in the test's own memory, and the memory server's
// side of the model's kernel.
// ---------------------------------------------------------------------

impl Sys {
    /// Sets `job`'s memory endpoint: a new endpoint, whose capability is
    /// returned, and the job's copy of it with `badge`, a binding child of
    /// it. The job's memory-request record is made the first time. Any
    /// copy it had goes first, ending its request.
    pub fn set_memory_endpoint(&self, job: Job, badge: u64) -> SlotRef {
        self.unset_memory_endpoint(job);
        if self.host(|h| !h.requests.contains_key(&job)) {
            let rec = self.alloc(kvm::memreq::RECORD_BYTES, kvm::memreq::RECORD_BYTES);
            self.host(|h| h.requests.insert(job, rec));
        }
        let ep = self.alloc(64, 64);
        let es = self.root_cap(Cap::Endpoint {
            ptr: ep,
            rights: Rights::ALL,
            badge,
            binding: None,
        });
        let copy = self.slot();
        kcap::ops::bind_copy(
            &mut self.clone(),
            es,
            copy,
            kcap::cap::Binding::MemoryEndpoint,
        )
        .expect("bind the memory endpoint");
        self.host(|h| h.memory_eps.insert(job, copy));
        es
    }

    /// Unsets `job`'s memory endpoint, if it has one: its copy is deleted,
    /// and its unbind ends the job's request.
    pub fn unset_memory_endpoint(&self, job: Job) {
        if let Some(copy) = self.host(|h| h.memory_eps.get(&job).copied()) {
            self.delete(copy);
        }
    }

    /// `job`'s memory-request record's address.
    pub fn request_rec(&self, job: Job) -> u64 {
        self.host(|h| h.requests[&job])
    }

    /// `job`'s memory-request record.
    pub fn request_of(&self, job: Job) -> kvm::memreq::ReqRec {
        kvm::memreq::read(self, self.request_rec(job))
    }

    /// The memory requests' carriers queued, in order.
    pub fn mem_queued(&self) -> Vec<u64> {
        self.log(|l| l.mem_requests.iter().map(|q| q.0).collect())
    }

    /// The memory server receives the first memory request queued: the
    /// model's `kipc` delivery, which calls `kvm::memreq::received`.
    pub fn mem_receive(&self) -> Option<kvm::memreq::Request> {
        let t = self.log(|l| (!l.mem_requests.is_empty()).then(|| l.mem_requests.remove(0)))?;
        Some(kvm::memreq::received(&mut self.clone(), t.0).expect("a carrier"))
    }

    /// The memory wait of `t`.
    pub fn mem_wait_of(&self, t: u64) -> Option<MemWait> {
        self.log(|l| l.mem_waits.get(&t).copied())
    }

    /// The memory-wait ends recorded since the last call.
    pub fn take_mem_ends(&self) -> Vec<(u64, kvm::memreq::End)> {
        self.log(|l| std::mem::take(&mut l.mem_ended))
    }

    /// Runs the memory work list's units to its end, as a core's batches
    /// do.
    pub fn run_mem_work(&self) -> usize {
        let mut n = 0;
        while let Some(r) = self.log(|l| l.mem_work.front().copied()) {
            n += 1;
            kvm::memreq::work_unit(&mut self.clone(), r);
            assert!(n < 1 << 16, "the memory work list never empties");
        }
        n
    }

    /// Checks every memory-request record against the model's kernel:
    /// each waiter waits on it and is linked once, its count is right, an
    /// outstanding request is queued or received, a queued carrier waits on
    /// it, a decided record is on the work list, and an idle one has no
    /// waiter (`specs/MemoryRequest.tla`'s invariants).
    pub fn check_requests(&self) {
        use kvm::memreq::{self, RState};
        let recs: Vec<(Job, u64)> =
            self.host(|h| h.requests.iter().map(|(j, r)| (*j, *r)).collect());
        for (j, rec) in recs {
            let r = memreq::read(self, rec);
            let mut n = 0;
            let mut t = r.first;
            while t != 0 {
                assert_eq!(
                    memreq::waiting_on(self, t),
                    Some(rec),
                    "waiter {t:#x} of {j:?}"
                );
                assert!(
                    matches!(self.mem_wait_of(t), Some(MemWait::Waiting(_))),
                    "waiter {t:#x} of {j:?} isn't in a memory wait"
                );
                n += 1;
                assert!(n <= 1 << 16, "{j:?}'s waiters loop");
                t = memreq::next_waiter(self, t);
            }
            assert_eq!(n, r.waiters, "{j:?}'s waiters' count");
            let queued: Vec<u64> = self
                .mem_queued()
                .into_iter()
                .filter(|&q| memreq::waiting_on(self, q) == Some(rec))
                .collect();
            let on_work = self.log(|l| l.mem_work.contains(&rec));
            match r.state {
                RState::Idle => {
                    assert!(!on_work, "{j:?} is idle on the work list");
                    assert_eq!(r.waiters, 0, "{j:?} is idle with waiters");
                    assert_eq!(r.carrier, 0, "{j:?} is idle with a carrier");
                }
                RState::Queued => {
                    assert_ne!(r.carrier, 0, "{j:?}'s queued request has no carrier");
                    assert_eq!(memreq::waiting_on(self, r.carrier), Some(rec));
                }
                RState::Received => assert_eq!(r.carrier, 0),
                RState::Repeat | RState::Refused => {
                    assert!(r.waiters > 0, "{j:?} is decided with no waiter");
                    assert!(on_work, "{j:?}'s decided record isn't on the work list");
                }
            }
            // Only a queued request's carrier is in the queue, once.
            let want: Vec<u64> = if r.state == RState::Queued {
                vec![r.carrier]
            } else {
                vec![]
            };
            assert_eq!(queued, want, "{j:?}'s queued carriers");
        }
    }
}

/// Read, read-write and read-execute, as Map's rights word names them.
pub const R: u64 = 1;
pub const RW: u64 = 3;
pub const RX: u64 = 5;

/// A fetch timeout the tests name.
pub const T: u64 = 1000;

/// Maps `pages` pages of the object whose capability is in `src`, from
/// page `offset`, at `va` of the space whose capability is in `space`.
pub fn map(
    sys: &Sys,
    src: SlotRef,
    space: SlotRef,
    va: u64,
    offset: u64,
    pages: u64,
    rights: u64,
) -> Result<kvm::Map, kvm::Status> {
    map_t(sys, src, space, va, offset, pages, rights, T)
}

/// [`map`], with a fetch timeout word.
#[allow(clippy::too_many_arguments)]
pub fn map_t(
    sys: &Sys,
    src: SlotRef,
    space: SlotRef,
    va: u64,
    offset: u64,
    pages: u64,
    rights: u64,
    timeout: u64,
) -> Result<kvm::Map, kvm::Status> {
    let a = kvm::mapping::MapArgs {
        va,
        offset,
        pages,
        rights,
        timeout,
    };
    kvm::mapping::map(&mut sys.clone(), src, &sys.cap(space), &a)
}

/// Unmaps, calling again after each preemption; the number of calls.
pub fn unmap_with<P: Pending>(
    sys: &Sys,
    space: SlotRef,
    va: u64,
    pages: u64,
    budget: &mut Budget<P>,
) -> (Result<(), kvm::Status>, u32) {
    let cap = sys.cap(space);
    let mut calls = 1;
    loop {
        match kvm::mapping::unmap(&mut sys.clone(), &cap, va, pages, budget) {
            Ok(r) => {
                kvm::hooks::after_delete(&mut sys.clone());
                return (r, calls);
            }
            Err(_) => calls += 1,
        }
    }
}

/// Unmaps to the end.
pub fn unmap(sys: &Sys, space: SlotRef, va: u64, pages: u64) -> Result<(), kvm::Status> {
    unmap_with(sys, space, va, pages, &mut Budget::new(Never)).0
}

/// Faults `access` at `va` of `space`, as the fault path resolves it.
pub fn touch(sys: &Sys, space: u64, va: u64, access: kvm::fault::Access) -> kvm::fault::Outcome {
    let out = kvm::fault::resolve(&mut sys.clone(), space, va, access);
    // The retried access walks the tables again.
    if matches!(
        out,
        kvm::fault::Outcome::Mapped | kvm::fault::Outcome::Spurious
    ) {
        sys.tlb_fill(space, va);
    }
    out
}

/// The leaf that maps `va` in `space`, if one does.
pub fn leaf(sys: &Sys, space: u64, va: u64) -> Option<kmem::desc::Leaf> {
    let t = kmem::table::Tables::new(sys, space, kmem::desc::Half::User);
    match t.walk(va) {
        kmem::table::Walk::Leaf { leaf, .. } => Some(leaf),
        kmem::table::Walk::Invalid { .. } => None,
    }
}

/// The frame of page `page` of the anonymous object `o`, taken from its
/// job if it has none.
pub fn page_of(sys: &Sys, o: Obj, page: u64) -> u64 {
    let job = object::read(sys, o).expect("an object").job;
    object::anonymous_page(&mut sys.clone(), o, job, page).expect("a frame")
}

/// The resident frame of page `page` of `o`, if it has one.
pub fn frame(sys: &Sys, o: Obj, page: u64) -> Option<u64> {
    let r = object::read(sys, o)?;
    object::resident_frame(sys, &r, page)
}

/// A budget that checks after every unit, and always finds one pending.
pub fn every() -> Budget<Always> {
    Budget::with_threshold(Always, 1)
}

// ---------------------------------------------------------------------
// Clones (ADR 0057, rule 4).
// ---------------------------------------------------------------------

impl Sys {
    /// Clones `pages` pages from `offset` of the object whose capability
    /// is in `src` into a new clone of `job`, as the kernel's call does:
    /// every check, then the retype (a record of the test's own memory),
    /// then the clone, made again after each preemption, with every check
    /// repeated. The status, the clone's capability and record if the
    /// checks passed, and the calls made.
    pub fn clone_with<P: Pending>(
        &self,
        src: SlotRef,
        job: Job,
        offset: u64,
        pages: u64,
        budget: &mut Budget<P>,
    ) -> (kvm::Status, Option<(SlotRef, Obj)>, u32) {
        let plan = match kvm::clone::check(self, src, job, offset, pages) {
            Ok(p) => p,
            Err(e) => return (e, None, 1),
        };
        let x = Obj(self.alloc(512, 512));
        let dst = self.root_cap(Cap::MemoryObject {
            ptr: x.0,
            rights: Rights::ALL,
            binding: None,
            page: 0,
        });
        let mut calls = 1;
        let mut r = kvm::clone::start(&mut self.clone(), x, &plan, job, offset, pages, budget);
        while r.is_err() {
            calls += 1;
            // Made again: every check, then the clone it made.
            let plan = kvm::clone::check(self, src, job, offset, pages)
                .expect("every check passes when made again");
            assert!(kvm::clone::is_clone_of(self, x, plan.source, offset, pages));
            r = kvm::clone::continue_clone(
                &mut self.clone(),
                plan.source,
                x,
                offset,
                pages,
                budget,
            );
        }
        match r {
            Ok(st) => (st, Some((dst, x)), calls),
            Err(_) => panic!("preempted after the loop"),
        }
    }

    /// [`Sys::clone_with`] with no preemption.
    pub fn clone_of(
        &self,
        src: SlotRef,
        job: Job,
        offset: u64,
        pages: u64,
    ) -> Result<(SlotRef, Obj), kvm::Status> {
        match self.clone_with(src, job, offset, pages, &mut Budget::new(Never)) {
            (kvm::Status::Ok, Some(c), _) => Ok(c),
            (e, _, _) => Err(e),
        }
    }

    /// Decommits, made again after each preemption; the calls made.
    pub fn decommit_with<P: Pending>(
        &self,
        mo: SlotRef,
        first: u64,
        count: u64,
        budget: &mut Budget<P>,
    ) -> (Result<(), kvm::Status>, u32) {
        let cap = self.cap(mo);
        let mut calls = 1;
        loop {
            match kvm::clone::decommit(&mut self.clone(), &cap, first, count, budget) {
                Ok(r) => return (r, calls),
                Err(_) => calls += 1,
            }
        }
    }

    /// Decommits to the end.
    pub fn decommit(&self, mo: SlotRef, first: u64, count: u64) -> Result<(), kvm::Status> {
        self.decommit_with(mo, first, count, &mut Budget::new(Never))
            .0
    }

    /// Makes page `page` of the pager-backed or anonymous object `o`
    /// resident in a frame of its job filled with `value`, as a Supply
    /// would: the tests' shortcut to a resident root page.
    pub fn put_page(&self, o: Obj, page: u64, value: u64) -> u64 {
        let r = object::read(self, o).expect("an object");
        let f = self.clone().take_page(r.job, Use::Frame).expect("a frame");
        for off in (0..PAGE_SIZE).step_by(8) {
            PhysWords::write(&mut self.clone(), f + off, value);
        }
        let mut root = r.index;
        kvm::index::set(
            &mut self.clone(),
            r.job,
            &mut root,
            page,
            kvm::index::Entry::Resident {
                frame: f,
                dirty: false,
                accessed: false,
                pins: 0,
            },
        )
        .expect("an index node");
        object::set_index_root(&mut self.clone(), o, &root);
        let mut r = object::read(self, o).expect("an object");
        r.resident += 1;
        object::write(&mut self.clone(), o, &r);
        f
    }

    /// The first word a thread of `space` reads at `va`, faulting it in
    /// for reading first: what the access sees.
    pub fn read_word(&self, space: u64, va: u64) -> u64 {
        self.check_tlb();
        let out = touch(self, space, va, kvm::fault::Access::Read);
        assert!(
            matches!(
                out,
                kvm::fault::Outcome::Mapped | kvm::fault::Outcome::Spurious
            ),
            "a read at {va:#x}: {out:?}"
        );
        let l = leaf(self, space, va).expect("mapped");
        PhysWords::read(self, l.pa + (va & (PAGE_SIZE - 1) & !7))
    }

    /// Writes `v` at `va` of `space`, faulting the page in for writing
    /// first, as a thread's store does: the outcome of the last fault.
    pub fn write_word(&self, space: u64, va: u64, v: u64) -> kvm::fault::Outcome {
        self.check_tlb();
        let mut out = kvm::fault::Outcome::Mapped;
        for _ in 0..4 {
            if let Some(l) = leaf(self, space, va)
                && l.el0_write
                && l.access_flag
            {
                self.tlb_fill(space, va);
                PhysWords::write(&mut self.clone(), l.pa + (va & (PAGE_SIZE - 1) & !7), v);
                return out;
            }
            out = touch(self, space, va, kvm::fault::Access::Write);
            if !matches!(
                out,
                kvm::fault::Outcome::Mapped | kvm::fault::Outcome::Spurious
            ) {
                return out;
            }
        }
        panic!("a write at {va:#x} never mapped: {out:?}");
    }

    /// Checks [`Sys::check`], and that the share records the objects'
    /// entries point at count them.
    pub fn check_all(&self, spaces: &[u64], objects: &[Obj]) {
        self.check(spaces, objects);
        let mut seen = vec![(0, 0); 4096];
        kvm::check::shares(self, objects, &mut seen).unwrap_or_else(|e| panic!("shares: {e:?}"));
    }
}

/// The thread at `t`'s slot 7.
pub fn slot7(t: u64) -> SlotRef {
    SlotRef(t + kcap::cap::Binding::IpcBuffer.thread_slot() * kcap::SLOT_SIZE)
}

/// Registers an IPC buffer as the kernel does: a page the object doesn't
/// own made its own first, the check, the copy in slot 7, then the pin
/// and the link.
pub fn register_buffer(
    sys: &Sys,
    base: u64,
    t: u64,
    va: u64,
    src: SlotRef,
) -> Result<kvm::buffer::Registration, kvm::Status> {
    kvm::buffer::prepare(
        &mut sys.clone(),
        base,
        t,
        va,
        &sys.cap(src),
        &mut Budget::new(Never),
    )
    .expect("no preemption")?;
    let reg = kvm::buffer::check(&sys.clone(), base, t, va, &sys.cap(src))?;
    kcap::ops::bind_ipc_buffer(&mut sys.clone(), src, slot7(t), reg.page).expect("bind");
    kvm::buffer::attach(&mut sys.clone(), t, &reg)?;
    Ok(reg)
}

/// A fault of `job`'s that finds too few free pages says how many it needs in
/// all, and with that many it finds enough: it is tried with no free page,
/// with one, and so on. Returns the number. Else a memory server is told
/// "one" by a job that has one, and lends it nothing, for good (C83).
pub fn needs(sys: &Sys, job: Job, fault: impl Fn() -> Option<kvm::fault::Short>) -> u64 {
    let mut said = None;
    for has in 0..8 {
        let taken = sys.host(|h| {
            let st = h.jobs.get_mut(&job).expect("the job");
            let taken = st.free.split_off(has.min(st.free.len()));
            st.size -= taken.len() as u64;
            taken
        });
        let free = sys.free(job);
        assert_eq!(free, has as u64, "the test's job is too small");
        let short = fault();
        sys.host(|h| {
            let st = h.jobs.get_mut(&job).expect("the job");
            st.size += taken.len() as u64;
            st.free.extend(taken);
        });
        let Some(short) = short else {
            assert_eq!(said.unwrap_or(0), free, "it needs {free}");
            return free;
        };
        assert_eq!(short.job, job);
        assert!(short.pages > free, "{short:?}, with {free} free pages");
        assert_eq!(*said.get_or_insert(short.pages), short.pages, "{has}");
    }
    panic!("no number of pages is enough");
}
