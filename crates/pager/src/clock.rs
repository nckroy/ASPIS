// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second-chance sweep, also called the CLOCK algorithm.
//!
//! A job's objects lie one after another, as if they were one, and a hand
//! goes round over them. Where it points, the kernel says which pages were
//! accessed since the hand was there last, and clears that. Those stay, for
//! one more turn. The others are evicted.
//!
//! **The hand moves only when the memory server asks**, since a page whose
//! accessed bit was cleared costs a fault when it is touched next. It looks
//! at up to [`CHUNK`] pages at a time, which is what one Query takes, and
//! always goes past all of them. So a page that it spared has a whole turn to
//! be used again, even if the hand stopped for having found enough.
//!
//! **It stops** once it has evicted what was asked, at the deadline, or
//! after [`TURNS`] turns. After one turn every accessed bit is clear, so a
//! third could only find what became clean or was let go meanwhile.
//!
//! **A step at a time.** A server with one thread mustn't leave its page
//! requests waiting while it writes pages back. So it begins a [`Sweep`] and
//! takes one [`Clock::step`] of it between two messages, each at most one
//! Query's pages. [`Clock::sweep`] is for a pager with nothing else to do.
//!
//! **Clean pages first.** In the clean phase dirty pages stay. In the dirty
//! phase a dirty page is written back before it is evicted.
//!
//! **What is safe goes at once.** The memory server sees by the job's
//! accounts which pages are free, and needs no answer for that. So a step
//! evicts what is clean before it writes anything, and then each [`RUN`] of
//! dirty pages as soon as that is written. On a slow disk a whole chunk can
//! take most of the time that a pager has.

/// The most pages of one Query.
pub const CHUNK: u32 = 64;

/// The most dirty pages that are written back in one go, and then evicted.
pub const RUN: u32 = 16;

/// The most turns for one request.
pub const TURNS: u64 = 2;

/// Milliseconds, by the pager's clock.
pub type Ms = u64;

/// Which pages to evict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Only those that needn't be written back.
    Clean,
    /// Dirty ones too, each written back first.
    Dirty,
}

/// What Query says of up to 64 pages, a bit for each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pages {
    pub dirty: u64,
    pub accessed: u64,
    pub resident: u64,
}

/// An object that the pager backs. `first` is a page of it, and `count`
/// never goes past its end.
pub trait Object {
    /// How many pages it has.
    fn pages(&self) -> u64;

    /// Which of these pages, at most [`CHUNK`], are dirty, accessed and
    /// resident. With `clear` it clears the accessed bits. `dirty` must have
    /// each page too that a [`write_back`](Object::write_back) failed for:
    /// the kernel took it for clean from the moment that writing began. None
    /// if the object is gone, or can't be looked at now.
    fn query(&mut self, first: u64, count: u32, clear: bool) -> Option<Pages>;

    /// Writes these dirty pages back, and says whether they are safe. It
    /// makes them clean in the kernel *before* it reads them, so that a
    /// write that comes meanwhile makes them dirty again, and is kept.
    fn write_back(&mut self, first: u64, count: u32) -> bool;

    /// Evicts those of these pages that are clean and not pinned.
    fn evict(&mut self, first: u64, count: u32);
}

/// What to evict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub pages: u32,
    pub phase: Phase,
    /// By the clock that the sweep is given.
    pub until: Ms,
}

/// A sweep under way ([`Clock::begin`]).
#[derive(Clone, Copy, Debug)]
pub struct Sweep {
    wanted: Wanted,
    /// The pages that it may look at still.
    left: u64,
    evicted: u32,
    /// How many objects in a row had nothing to look at.
    nothing: usize,
}

impl Sweep {
    /// How many pages it has evicted so far.
    pub fn evicted(&self) -> u32 {
        self.evicted
    }
}

/// One job's objects, at most `N`, and the hand (module docs).
#[derive(Debug)]
pub struct Clock<O, const N: usize> {
    objects: [Option<O>; N],
    /// The object that the hand points to, and the page there.
    at: usize,
    page: u64,
}

impl<O, const N: usize> Default for Clock<O, N> {
    fn default() -> Clock<O, N> {
        Clock::new()
    }
}

impl<O, const N: usize> Clock<O, N> {
    pub const fn new() -> Clock<O, N> {
        Clock {
            objects: [const { None }; N],
            at: 0,
            page: 0,
        }
    }

    /// Adds an object, and returns its place, or gives it back if all are
    /// taken.
    pub fn add(&mut self, object: O) -> Result<usize, O> {
        let free = self.objects.iter_mut().enumerate();
        match free.into_iter().find(|(_, o)| o.is_none()) {
            Some((at, place)) => {
                *place = Some(object);
                Ok(at)
            }
            None => Err(object),
        }
    }

    pub fn remove(&mut self, at: usize) -> Option<O> {
        let object = self.objects.get_mut(at)?.take()?;
        if self.at == at {
            self.page = 0;
        }
        Some(object)
    }

    pub fn get(&mut self, at: usize) -> Option<&mut O> {
        self.objects.get_mut(at)?.as_mut()
    }

    fn next_object(&mut self) {
        self.page = 0;
        self.at = (self.at + 1) % N.max(1);
    }
}

impl<O: Object, const N: usize> Clock<O, N> {
    /// Begins to evict what is wanted. Two turns are counted from now, over
    /// the objects that there are now.
    pub fn begin(&self, wanted: Wanted) -> Sweep {
        let all = self.objects.iter().flatten().map(O::pages);
        Sweep {
            wanted,
            left: all.fold(0, u64::saturating_add).saturating_mul(TURNS),
            evicted: 0,
            nothing: 0,
        }
    }

    /// Goes on with a sweep: the hand passes at most [`CHUNK`] pages. Returns
    /// how many pages it evicted in all, once it is over, as far as it could
    /// (module docs).
    ///
    /// Between two steps, objects may come and go. In the dirty phase a step
    /// may go past the deadline by the one write-back that it has begun.
    pub fn step(&mut self, sweep: &mut Sweep, mut now: impl FnMut() -> Ms) -> Option<u32> {
        let wanted = sweep.wanted;
        // Each time round without a look goes on to the next object.
        while sweep.left > 0
            && sweep.evicted < wanted.pages
            && sweep.nothing <= N
            && now() < wanted.until
        {
            let page = self.page;
            let looked = self.get(self.at).and_then(|object| {
                let ahead = object.pages().saturating_sub(page).min(sweep.left);
                let count = ahead.min(CHUNK.into()) as u32;
                let want = wanted.pages - sweep.evicted;
                let some = count > 0;
                let n = some.then(|| chunk(object, page, count, want, &wanted, &mut now))??;
                Some((count, n))
            });
            let Some((count, n)) = looked else {
                sweep.nothing += 1;
                self.next_object();
                continue;
            };
            sweep.nothing = 0;
            sweep.evicted += n;
            sweep.left -= u64::from(count);
            self.page += u64::from(count);
            let over = sweep.left == 0 || sweep.evicted >= wanted.pages;
            return over.then_some(sweep.evicted);
        }
        Some(sweep.evicted)
    }

    /// Evicts what is wanted, as far as it can (module docs), and returns
    /// how many pages it evicted.
    pub fn sweep(&mut self, wanted: &Wanted, mut now: impl FnMut() -> Ms) -> u32 {
        let mut sweep = self.begin(*wanted);
        loop {
            // Each step looks at some of the pages that are left, or ends.
            if let Some(evicted) = self.step(&mut sweep, &mut now) {
                return evicted;
            }
        }
    }
}

/// The hand goes over these pages, and evicts at most `want`. None if the
/// object can't be looked at.
fn chunk<O: Object>(
    object: &mut O,
    first: u64,
    count: u32,
    want: u32,
    wanted: &Wanted,
    now: &mut impl FnMut() -> Ms,
) -> Option<u32> {
    let is = object.query(first, count, true)?;
    let mut out = is.resident & !is.accessed;
    if wanted.phase == Phase::Clean {
        out &= !is.dirty;
    }
    out = lowest(out, want);
    for (at, run) in runs(out & !is.dirty, CHUNK) {
        object.evict(first + u64::from(at), run);
    }
    for (at, run) in runs(out & is.dirty, RUN) {
        let page = first + u64::from(at);
        if now() < wanted.until && object.write_back(page, run) {
            object.evict(page, run);
        } else {
            out &= !mask(at, run);
        }
    }
    if out == 0 {
        return Some(0);
    }
    // The kernel leaves pinned pages, and those written meanwhile.
    let stay = object.query(first, count, false).map_or(0, |p| p.resident);
    Some((out & !stay).count_ones())
}

/// The lowest `n` bits that are set.
fn lowest(mut of: u64, n: u32) -> u64 {
    let mut out = 0;
    for _ in 0..n.min(CHUNK) {
        let next = of.isolate_lowest_one();
        out |= next;
        of &= !next;
    }
    out
}

fn mask(at: u32, run: u32) -> u64 {
    let ones = u64::MAX.checked_shr(CHUNK - run.clamp(1, CHUNK));
    ones.and_then(|o| o.checked_shl(at)).unwrap_or(0)
}

/// Where each run of set bits begins, and how long it is. A longer one than
/// `most` comes in parts.
fn runs(mut of: u64, most: u32) -> impl Iterator<Item = (u32, u32)> {
    core::iter::from_fn(move || {
        if of == 0 {
            return None;
        }
        let at = of.trailing_zeros();
        let run = (of >> at).trailing_ones().min(most);
        of &= !mask(at, run);
        Some((at, run))
    })
}
