// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A shortage in the middle of a long commit. The storage server's cache job
//! is at its limit, and one thread commits an object that fills most of it.
//! Meanwhile another thread touches pages of a second object that were never
//! there. A page takes its frame before its pager is asked for it, so the
//! memory server needs pages back while the storage server commits. If it got
//! none within 5 s, this process would end by a memory fault.
//!
//! Right after the commit every page of the first object is written again, and
//! then more pages are touched. Such a page can only leave the memory once the
//! server has done what the commit left over.
//!
//! Its second run finds both objects as the first left them, with what the
//! storage server gave back to others in between.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::thread::Builder;
use aspis_rt::window::Rw;
use idl_rt::kernel::Slot;

use super::{Opened, Stored, must, put};
use crate::lent::{give_share, wait_until};
use crate::waits::now_us;
use crate::{PAGE, Process, sleep_ms, stay};

/// The object that is committed, and the one whose pages come beside that.
const LONG: u32 = 6;
const OTHER: u32 = 7;
/// The object of the measurements.
const LARGE: u32 = 8;
/// The attribute of [`LONG`] that says which round it is from.
const ROUND: u32 = 0x100;
/// How often a commit may be over before the other thread had its turn.
const TRIES: u32 = 3;
/// When the other thread begins, after the commit does. The server has the
/// call by then.
const AFTER_MS: u64 = 1_000;
/// How many pages it touches. It waits for the first until the commit ends,
/// so the rest come after that.
const TOUCHES: u64 = 4;
/// The second thread's share, on the entry's core, and its priority.
const SHARE: (u64, u64) = (1_000, 40_000);
const PRIORITY: u8 = 100;

/// The second object, as the other thread has it mapped, and its number.
static WINDOW: Handoff<(Rw, u64)> = Handoff::new();
/// The page from which the other thread is to go on, and one more. 0: it
/// waits.
static FROM: AtomicU64 = AtomicU64::new(0);
/// When it touched the first of them, in microseconds. 0: not yet.
static TOUCHED_AT: AtomicU64 = AtomicU64::new(0);

extern "C" fn other(_: u64) -> ! {
    let Some((window, object)) = WINDOW.take() else {
        panic!("the second thread was given nothing");
    };
    loop {
        let from = FROM.load(Relaxed);
        if from == 0 {
            sleep_ms(20);
            continue;
        }
        sleep_ms(AFTER_MS);
        TOUCHED_AT.store(now_us(), Relaxed);
        for page in (from - 1..).take(TOUCHES as usize) {
            put(&window, object, page, 1);
        }
        FROM.store(0, Relaxed);
    }
}

/// Starts the other thread, with a window of its own on the second object.
fn start(p: &mut Process<'_, '_>, o: &Opened<'_>, pages: u64) {
    let window = p.map(o.memory, pages);
    let given = WINDOW.put((window, super::number(o.id)));
    assert!(given.is_ok(), "one second thread");
    let b = Builder::new(p.start.block.self_, 0).priority(PRIORITY, PRIORITY);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(span);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| b.make_in(area, pool, slots, other, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    give_share(p, made.sc.address(), p.number("CORE") as u16, SHARE);
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the thread: {e:?}");
    }
}

/// How many pages of an object are in memory.
fn resident(memory: CSlot) -> u64 {
    let object = Memory::from(Slot(memory.address));
    match memory::Calls::info(&object) {
        Ok(i) => i.resident,
        Err(e) => panic!("an object's pages: {e:?}"),
    }
}

/// The second object, page by page.
struct Second {
    window: Rw,
    object: u64,
    /// The first page that was never touched, and how many there are.
    next: u64,
    pages: u64,
}

impl Second {
    /// Touches new pages until the job that pays for both objects is at its
    /// limit: until something was evicted for a page, and as many are in
    /// memory again as there were before that.
    fn fill_up(&mut self, all: impl Fn() -> u64) {
        let (mut most, mut now, mut is_known) = (0, all(), false);
        while !is_known || now < most {
            assert!(self.next < self.pages, "{now} pages, and no limit");
            put(&self.window, self.object, self.next, 1);
            self.next += 1;
            let then = now;
            now = all();
            if now <= then {
                // An eviction. It goes on for a while.
                (most, is_known) = (then, true);
                while now != {
                    sleep_ms(300);
                    all()
                } {
                    now = all();
                }
            }
        }
    }
}

/// Commits the first object while the other thread needs pages, and says how
/// long that took. False: the commit was over before that.
fn squeezed(p: &Process<'_, '_>, s: &mut Stored<'_>, long: &Opened<'_>, next: u64) -> bool {
    TOUCHED_AT.store(0, Relaxed);
    FROM.store(next + 1, Relaxed);
    let began = now_us();
    say!(p, "commits now");
    let calls = s.commit(&[long.id]);
    let ended = now_us();
    let touched = TOUCHED_AT.load(Relaxed);
    wait_until("the second thread's turn", || FROM.load(Relaxed) == 0);
    let ms = (ended - began) / 1_000;
    if touched == 0 || ended - touched < AFTER_MS * 1_000 {
        say!(p, "that was too fast: {ms} ms");
        return false;
    }
    say!(p, "committed in {ms} ms with {calls} calls");
    true
}

/// `PAGES` and `OTHER`: how many pages the two objects have. `CORE`: the
/// entry's. `measure`: the pages of an object for the measurements, or 0.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (pages, others) = (p.number("PAGES"), p.number("OTHER"));
    let measure = p.number("measure");
    let run = aspis_boot::env::run(p.environment).unwrap_or(0);
    let mut s = Stored::new(p, pages.max(others).max(measure));
    match run {
        1 => first(p, &mut s, pages, others),
        _ => second(p, &mut s, pages, others),
    }
    if run == 1 && measure > 0 {
        measured(p, &mut s, measure);
    }
    p.ready();
    stay()
}

fn first(p: &mut Process<'_, '_>, s: &mut Stored<'_>, pages: u64, others: u64) {
    let (a, b) = (s.id(LONG), s.id(OTHER));
    let long = must(s.create(a, pages * PAGE, 0), "create");
    let other = must(s.create(b, others * PAGE, 0), "create the other");
    start(p, &other, others);
    let mut second = Second {
        window: p.map(other.memory, others),
        object: super::number(b),
        next: 0,
        pages: others,
    };
    let (of_long, of_other) = (long.memory, other.memory);
    let mut round = 0;
    loop {
        round += 1;
        assert!(round <= TRIES, "every commit was over too soon");
        s.fill(&long, 0..pages, round);
        second.fill_up(|| resident(of_long) + resident(of_other));
        let was_in_time = squeezed(p, s, &long, second.next);
        second.next += TOUCHES;
        if was_in_time {
            break;
        }
    }
    s.fill(&long, 0..pages, round);
    for page in (second.next..others).take(TOUCHES as usize) {
        put(&second.window, second.object, page, 1);
        second.next = page + 1;
    }
    say!(p, "wrote it again at once");
    let check = |s: &mut Stored<'_>, long: &Opened<'_>, other: &Opened<'_>, n: u64| {
        s.check(long, 0..pages, round);
        s.check(other, 0..n, 1);
    };
    check(s, &long, &other, second.next);
    s.set_attribute(a, ROUND, &round.to_be_bytes());
    s.commit(&[a, b]);
    // Its windows on the second object lead nowhere from now on.
    s.close(long);
    s.close(other);
    let long = must(s.open(a, 0), "open again");
    let other = must(s.open(b, 0), "open the other again");
    check(s, &long, &other, second.next);
    // What nobody commits is there for the next run too.
    s.fill(&other, 0..others, 2);
    say!(p, "both objects are as they were written");
}

fn second(p: &Process<'_, '_>, s: &mut Stored<'_>, pages: u64, others: u64) {
    let (a, b) = (s.id(LONG), s.id(OTHER));
    let long = must(s.open(a, 0), "open");
    let other = must(s.open(b, 0), "open the other");
    let round = (1..=TRIES).find(|r| {
        let is = s.has_attribute(a, ROUND, &r.to_be_bytes());
        must(is, "the round")
    });
    let Some(round) = round else {
        panic!("the object is from no round");
    };
    s.check(&long, 0..pages, round);
    s.check(&other, 0..others, 2);
    s.commit(&[a, b]);
    say!(p, "found both objects after the shortage");
}

/// Writes an object of so many pages, commits it, and has it shrink to
/// nothing. The server says how long it didn't look for the memory server.
fn measured(p: &Process<'_, '_>, s: &mut Stored<'_>, pages: u64) {
    let id = s.id(LARGE);
    let o = must(s.create(id, pages * PAGE, 0), "create a large one");
    let ms = |from: u64| (now_us() - from) / 1_000;
    let at = now_us();
    s.fill(&o, 0..pages, 1);
    let written = ms(at);
    let at = now_us();
    let calls = s.commit(&[id]);
    let committed = ms(at);
    let at = now_us();
    must(s.resize(id, 0), "shrink");
    let shrunk = ms(at);
    let at = now_us();
    s.commit(&[id]);
    say!(
        p,
        "{pages} pages: written in {written} ms, committed in {committed} ms with {calls} calls, \
         gone in {shrunk} ms, and that committed in {} ms",
        ms(at)
    );
    s.close(o);
    must(s.delete(id), "delete");
    s.commit(&[id]);
}
