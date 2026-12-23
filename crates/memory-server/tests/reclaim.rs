// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Single cases of S's rounds: who loses pages, in which step, and how each
//! request ends.

mod common;
#[path = "common/untyped.rs"]
mod untyped;
#[path = "common/world.rs"]
mod world;

use aspis_memory::reclaim::{Asks, Ms, Phase, place, quotas};
use aspis_memory::rows::Words;
use aspis_memory::server::{Answer, Call, Level, Reply, Request, Snapshot};
use aspis_memory::settings::*;
use world::{Pager, World};

/// With this many free pages each job can have its floor, and no more.
const FLOORS: u64 = MIN_LOW_WATERMARK_PAGES as u64;
const NO_LIMIT: u64 = 1 << 40;
/// What the clock may be behind: a few of S's ticks.
const SLACK: Ms = 60;

fn world(words: &Words, more: u64) -> World<'_> {
    World::new(DEFAULTS, words, FLOORS + more, 1)
}

/// A registered job that borrowed this many pages.
fn job(w: &mut World, borrowed: u64, limit: u64) -> usize {
    let job = w.make(None, 0, limit);
    w.lend(job, borrowed);
    w.register(job, 0).unwrap();
    job
}

/// A job with a pager, all of whose pages are clean, or dirty.
fn cache(w: &mut World, borrowed: u64, limit: u64, kind: Pager, dirty: bool) -> usize {
    let job = job(w, borrowed, limit);
    let j = &mut w.jobs[job];
    j.free = 0;
    *if dirty { &mut j.dirty } else { &mut j.clean } = borrowed;
    w.add_pager(job, kind).unwrap();
    job
}

/// A job that has its floor and uses it, so the pool is short for it.
fn needy(w: &mut World) -> usize {
    let job = job(w, FLOOR_PAGES, NO_LIMIT);
    use_all(w, job);
    job
}

fn use_all(w: &mut World, job: usize) {
    let j = &mut w.jobs[job];
    j.anonymous += j.free;
    j.free = 0;
}

fn touch(w: &mut World, job: usize) {
    w.touch(job, 1, |j| &mut j.anonymous);
}

/// The job touches a page more than it has. How that ends, and how long it
/// takes.
fn fault(w: &mut World, job: usize) -> (Answer, Ms) {
    let began = w.now;
    assert_eq!(w.jobs[job].free, 0);
    touch(w, job);
    let bound = w.bound;
    let answer = w.wait(job, bound).expect("an answer");
    (answer, w.now - began)
}

#[test]
fn a_lend_answers_at_once() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let a = job(&mut w, 0, NO_LIMIT);
    assert_eq!(fault(&mut w, a), (Answer::Lent, 1));
    // A whole batch, while pages are plenty.
    assert_eq!(w.jobs[a].borrowed, 64);
    // Nothing is left to do, so S sleeps.
    assert_eq!(w.next_round, None);
}

#[test]
fn free_borrowed_pages_come_back_first() {
    let words = Words::default();
    let mut w = world(&words, 500 - 64);
    let rich = job(&mut w, 500, NO_LIMIT);
    let a = cache(&mut w, 0, NO_LIMIT, Pager::Honest(0), false);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!(answer, Answer::Lent);
    assert!(took <= SLACK, "{took}");
    // A batch, though one was missing, and no pager was asked.
    assert_eq!(w.jobs[rich].borrowed, 436);
    assert_eq!((w.jobs[a].pagers[0].count, w.seen.signals), (0, 0));
}

/// Page by page, a job takes all that another has free above its floor. A pass
/// for each page would be a wait for each.
#[test]
fn free_pages_come_back_in_few_passes() {
    let words = Words::default();
    let mut w = world(&words, 500 - 64);
    let rich = job(&mut w, 500, NO_LIMIT);
    let b = needy(&mut w);
    let mut asked = 0;
    for _ in 0..1_000 {
        if w.jobs[b].free > 0 {
            touch(&mut w, b);
            continue;
        }
        asked += 1;
        if fault(&mut w, b).0 == Answer::Refused {
            break;
        }
    }
    assert_eq!(w.jobs[rich].borrowed, FLOOR_PAGES);
    assert_eq!((w.jobs[b].anonymous, w.jobs[b].free), (500, 0));
    assert!(
        asked <= 80,
        "{asked} requests for {} pages",
        500 - FLOOR_PAGES
    );
}

#[test]
fn a_floor_isnt_taken_since_that_frees_nothing() {
    let words = Words::default();
    let mut w = world(&words, 0);
    let small = job(&mut w, 64, NO_LIMIT);
    let b = needy(&mut w);
    assert_eq!(fault(&mut w, b).0, Answer::Refused);
    assert_eq!(w.jobs[small].borrowed, 64);
}

#[test]
fn clean_pages_go_before_pressure_and_dirty_ones_after() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    let a = cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), false);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!((answer, w.seen.signals), (Answer::Lent, 0));
    assert!(took <= SLACK, "{took}");
    assert_eq!(w.evicts[0].phase, Phase::Clean);
    // What the pager evicted beyond that comes back too, for the next one.
    assert_eq!((w.evicts[0].pages, w.jobs[a].free), (64, 0));
    assert_eq!(w.jobs[a].borrowed, 1_000 - 64);

    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), true);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!((answer, w.seen.signals), (Answer::Lent, 1));
    let wait = Ms::from(DEFAULTS.pressure_wait_ms);
    assert!((wait..=wait + 2 * SLACK).contains(&took), "{took}");
    let phases: Vec<_> = w.evicts.iter().map(|e| e.phase).collect();
    assert_eq!(phases, [Phase::Clean, Phase::Dirty]);
}

#[test]
fn what_runtimes_free_under_pressure_is_found() {
    let words = Words::default();
    let mut w = world(&words, 500 - 64);
    let a = job(&mut w, 500, NO_LIMIT);
    use_all(&mut w, a);
    let b = needy(&mut w);
    touch(&mut w, b);
    while w.seen.signals == 0 {
        w.run(10);
        assert!(w.now < 1_000);
    }
    w.jobs[a].anonymous -= 100;
    w.jobs[a].free += 100;
    assert_eq!(w.wait(b, 200), Some(Answer::Lent));
    // A batch of the 100.
    assert_eq!(w.jobs[a].borrowed, 436);
}

#[test]
fn quotas_are_in_proportion_to_the_excess() {
    let mut excess = [0; ROWS];
    (excess[0], excess[1], excess[2]) = (100, 300, 0);
    let q = quotas(40, &excess);
    assert_eq!((q[0], q[1], q[2]), (10, 30, 0));
    // Rounded up, so that a small job loses one at least.
    let q = quotas(3, &excess);
    assert_eq!((q[0], q[1]), (1, 3));
    // Never more than the excess, nor than one request may say.
    (excess[0], excess[1]) = (5, 1 << 40);
    let q = quotas(1 << 30, &excess);
    assert_eq!((q[0], q[1]), (1, 1_024));
    assert_eq!(quotas(u64::MAX, &excess)[0], 5);
    assert_eq!(quotas(7, &[0; ROWS]), [0; ROWS]);
}

#[test]
fn jobs_lose_pages_in_proportion() {
    let words = Words::default();
    let mut w = world(&words, 4_000);
    let small = cache(&mut w, 64 + 100, NO_LIMIT, Pager::Honest(5), false);
    let large = cache(&mut w, 64 + 700, NO_LIMIT, Pager::Honest(5), false);
    // Within its floor, so it has nothing to lose.
    let none = cache(&mut w, 64, NO_LIMIT, Pager::Honest(5), false);
    let b = job(&mut w, 4_000 - 992 + 256, NO_LIMIT);
    use_all(&mut w, b);
    assert_eq!(fault(&mut w, b).0, Answer::Lent);
    let of = |job: usize| w.jobs[job].pagers[0].asked.unwrap().evict.pages;
    // 64 pages, over 100 and 700.
    assert_eq!((of(small), of(large)), (8, 56));
    assert_eq!(w.jobs[none].pagers[0].count, 0);
}

/// Has a job ask again and again for `ms`, and counts what `pager`'s job was
/// asked.
fn passes(kind: Pager, ms: Ms) -> (u64, World<'static>) {
    let words = Box::leak(Box::new(Words::default()));
    let mut w = World::new(DEFAULTS, words, FLOORS + 1_000 - 64, 1);
    let a = cache(&mut w, 1_000, NO_LIMIT, kind, false);
    let b = needy(&mut w);
    let until = w.now + ms;
    while w.now < until {
        touch(&mut w, b);
        w.run(10);
        use_all(&mut w, b);
    }
    (w.jobs[a].pagers[0].count, w)
}

#[test]
fn a_busy_pager_is_never_left_out() {
    // All that it evicts comes back at once, so no count ever moves.
    let (count, w) = passes(Pager::Busy(20), 9_000);
    assert!(count > 40, "{count}");
    assert!(w.seen.refused > 10 && w.seen.lent == 0);
}

#[test]
fn a_silent_pager_is_left_out_after_three_strikes() {
    for kind in [Pager::Silent, Pager::Deaf] {
        let (count, w) = passes(kind, 9_000);
        // Each pass asks in both of its phases. The first two passes make
        // three strikes, and one more pass may be under way.
        let tried = if kind == Pager::Deaf { 0..=0 } else { 3..=4 };
        assert!(tried.contains(&count), "{kind:?}: {count}");
        if kind == Pager::Deaf {
            // Three phases of trying in each of S's rounds.
            assert!((100..200).contains(&w.seen.unheard), "{:?}", w.seen);
        }
        // Then a pass is over once the pressure wait is.
        assert!(w.seen.refused > 15, "{kind:?}: {:?}", w.seen);
        // It gets another chance later, and one strike is enough then.
        let (more, _) = passes(kind, 25_000);
        let again = if kind == Pager::Deaf { 0..=0 } else { 4..=6 };
        assert!(again.contains(&more), "{kind:?}: {more}");
    }
}

#[test]
fn a_liar_is_asked_and_costs_little() {
    let (count, w) = passes(Pager::Liar, 5_000);
    assert!(count > 10);
    assert!(w.seen.refused > 5);
}

#[test]
fn a_pass_ends_at_its_deadline() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!(answer, Answer::Refused);
    let within = Ms::from(DEFAULTS.reclaim_within_ms);
    assert!((within - SLACK..=within + SLACK).contains(&took), "{took}");
    // Its silence left time for pressure and for dirty pages.
    assert_eq!(w.seen.signals, 1);
    assert_eq!(w.evicts.last().unwrap().phase, Phase::Dirty);

    // No other pass for a while: the next request has only step 5, and no
    // pager for it.
    let asked = w.seen.evicts;
    let (answer, took) = fault(&mut w, b);
    assert!(answer == Answer::Refused && took <= SLACK, "{took}");
    assert_eq!(w.seen.evicts, asked);
    w.run(PASS_REST_MS.into());
    touch(&mut w, b);
    w.run(30);
    assert_eq!(w.seen.evicts, asked + 1);
}

#[test]
fn a_long_pressure_wait_ends_with_the_pass() {
    let words = Words::default();
    let settings = Wanted {
        pressure_wait_ms: 1_000,
        ..DEFAULTS
    };
    let mut w = World::new(settings, &words, FLOORS + 1_000 - 64, 1);
    cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!((answer, w.seen.signals), (Answer::Refused, 1));
    assert!((1_000 - SLACK..=1_000 + SLACK).contains(&took), "{took}");
}

#[test]
fn a_job_at_its_own_limit_loses_its_own_pages() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let other = cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(1), false);
    // No pager: nothing can help, so it waits for nothing.
    let a = job(&mut w, 200, 200);
    use_all(&mut w, a);
    assert_eq!(fault(&mut w, a), (Answer::Refused, 1));
    let c = cache(&mut w, 200, 200, Pager::Honest(1), false);
    let (answer, took) = fault(&mut w, c);
    assert!(answer == Answer::Freed && took <= SLACK, "{took}");
    assert_eq!(w.jobs[c].borrowed, 200);
    let d = cache(&mut w, 200, 200, Pager::Honest(1), true);
    assert_eq!(fault(&mut w, d).0, Answer::Freed);
    assert_eq!(w.jobs[other].pagers[0].count, 0);
    assert_eq!(w.seen.signals, 0);
}

#[test]
fn step_five_leaves_no_pager_out() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let a = cache(&mut w, 200, 200, Pager::Silent, false);
    let within = Ms::from(DEFAULTS.pager_within_ms);
    for n in 1..=5 {
        let (answer, took) = fault(&mut w, a);
        assert_eq!(answer, Answer::Refused);
        assert!((within..=within + SLACK).contains(&took), "{took}");
        // Clean, then dirty.
        assert_eq!(w.jobs[a].pagers[0].count, 2 * n);
    }
}

#[test]
fn a_registered_ancestors_limit_has_its_subtree_as_scope() {
    let words = Words::default();
    let mut w = world(&words, 10_000);
    let top = w.make(None, 0, 1_000);
    let n = w.register(top, 0).unwrap();
    let mut inside = |borrowed: u64| {
        let j = w.make(Some(top), 0, 1_000);
        w.lend(j, borrowed);
        w.jobs[j].clean = w.jobs[j].free;
        w.jobs[j].free = 0;
        w.register(j, n.0).unwrap();
        w.add_pager(j, Pager::Honest(5)).unwrap();
        j
    };
    // The second has less than its floor, and may lose that too.
    let (large, small, asks) = (inside(900), inside(30), inside(70));
    let outside = cache(&mut w, 5_000, NO_LIMIT, Pager::Honest(5), false);
    // The asking job's pages count as the others' do, but its pager isn't
    // needed.
    let (answer, took) = fault(&mut w, asks);
    assert!(answer != Answer::Refused && took <= SLACK, "{took}");
    let count = |j: usize| w.jobs[j].pagers[0].count;
    assert_eq!((count(outside), w.seen.signals), (0, 0));
    assert!(count(large) == 1 && count(small) == 1);
    let of = |j: usize| w.jobs[j].pagers[0].asked.unwrap().evict.pages;
    // 64 pages over 900, 30 and 70.
    assert_eq!((of(large), of(small)), (58, 2));
    // `pages` can't say how far up. One is the nearest it can't rule out.
    use_all(&mut w, asks);
    let room = w.jobs[top].limit - w.jobs[top].subtree;
    let count = room as u32 + 1;
    assert_eq!(
        w.call(asks, Call::Pages { count }),
        Reply::AtLimit { up: 1 }
    );
}

#[test]
fn an_unregistered_ancestors_limit_counts_as_the_jobs_own() {
    let words = Words::default();
    let mut w = world(&words, 10_000);
    let service = w.make(None, 0, 500);
    let sibling = w.make(Some(service), 0, 500);
    w.lend(sibling, 300);
    w.register(sibling, 0).unwrap();
    let a = w.make(Some(service), 0, 500);
    w.lend(a, 200);
    (w.jobs[a].clean, w.jobs[a].free) = (200, 0);
    w.register(a, 0).unwrap();
    // It has no pager yet, so it is refused at once, and nobody else pays.
    assert_eq!(fault(&mut w, a), (Answer::Refused, 1));
    assert_eq!(
        w.call(a, Call::Pages { count: 1 }),
        Reply::AtLimit { up: 1 }
    );
    w.add_pager(a, Pager::Honest(1)).unwrap();
    let (answer, took) = fault(&mut w, a);
    assert!(answer == Answer::Freed && took <= SLACK, "{took}");
    assert_eq!((w.jobs[sibling].free, w.seen.signals), (300, 0));
}

#[test]
fn a_hidden_limit_costs_nobody_else_while_the_pool_is_short() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    let service = w.make(None, 0, 64);
    cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(1), false);
    let a = w.make(Some(service), 0, 64);
    w.lend(a, 64);
    use_all(&mut w, a);
    w.jobs[a].limit = 500;
    w.register(a, 0).unwrap();
    assert_eq!(fault(&mut w, a), (Answer::Refused, 1));
    assert_eq!((w.seen.evicts, w.seen.signals), (0, 0));
}

/// Its manager didn't say that it is inside that job, but the kernel does.
#[test]
fn a_limit_that_the_kernel_names_has_a_scope_too() {
    let words = Words::default();
    let mut w = world(&words, 10_000);
    let top = w.make(None, 0, 500);
    w.lend(top, 300);
    w.register(top, 0).unwrap();
    let a = w.make(Some(top), 0, 500);
    w.lend(a, 200);
    use_all(&mut w, a);
    w.register(a, 0).unwrap();
    let (answer, took) = fault(&mut w, a);
    assert!(answer == Answer::Lent && took <= SLACK, "{took}");
    assert_eq!(w.jobs[top].borrowed, 300 - 64);
}

/// What is in the way changes again and again, before any pass has failed.
#[test]
fn a_wait_ends_though_its_scope_changes() {
    let words = Words::default();
    let mut w = world(&words, 2_000 - 128);
    let top = w.make(None, 0, 1_064);
    let n = w.register(top, 0).unwrap();
    cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
    let inside = w.make(Some(top), 0, 1_064);
    w.lend(inside, 1_000);
    use_all(&mut w, inside);
    w.register(inside, n.0).unwrap();
    w.add_pager(inside, Pager::Silent).unwrap();
    let b = w.make(Some(top), 0, 1_064);
    w.lend(b, 64);
    use_all(&mut w, b);
    w.register(b, n.0).unwrap();
    let began = w.now;
    touch(&mut w, b);
    while w.jobs[b].wait.is_some() {
        w.jobs[top].limit = if ((w.now - began) / 60).is_multiple_of(2) {
            1_064
        } else {
            5_000
        };
        w.run(10);
        assert!(w.now - began < 1_500, "it waits on");
    }
    assert_eq!(w.jobs[b].answered.unwrap().0, Answer::Refused);
}

/// A kernel's message that says nothing of a limit, though one binds: the
/// lend itself finds it.
#[test]
fn a_lend_that_meets_a_hidden_limit_turns_to_step_five() {
    let words = Words::default();
    let mut w = world(&words, 10_000);
    let service = w.make(None, 0, 500);
    let a = w.make(Some(service), 0, 500);
    w.jobs[service].limit = 100;
    w.lend(a, 99);
    use_all(&mut w, a);
    w.register(a, 0).unwrap();
    // One page fits, but not a whole batch.
    assert_eq!(fault(&mut w, a), (Answer::Lent, 1));
    assert_eq!(w.jobs[a].borrowed, 100);
    use_all(&mut w, a);
    touch(&mut w, a);
    // The limit binds only after the request was received.
    w.jobs[service].limit = 200;
    w.next_round = None;
    let wait = w.jobs[a].wait.unwrap();
    let request = Request {
        job: w.jobs[a].number.unwrap(),
        seq: wait.seq,
        pages: 1,
        limit_up: None,
        limit_job: None,
    };
    w.jobs[a].wait.as_mut().unwrap().received = Some(w.now);
    w.jobs[service].limit = 100;
    assert!(w.server.request(request, w.now));
    w.round();
    assert!(w.jobs[a].wait.is_none());
    assert_eq!(w.jobs[a].answered.unwrap().0, Answer::Refused);
}

#[test]
fn a_shortage_with_only_a_used_original_ends_in_lent() {
    let words = Words::default();
    let mut w = world(&words, 0);
    w.add_original(3, 26, true);
    w.work_ms = (900, 900);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!(answer, Answer::Lent);
    // W's one task took as long as nearly all of a pass, and nobody was
    // asked for anything meanwhile.
    assert!((900..=900 + SLACK).contains(&took), "{took}");
    assert_eq!((w.seen.gives, w.seen.signals), (1, 0));
}

#[test]
fn a_clean_original_is_there_at_once() {
    let words = Words::default();
    let mut w = world(&words, 0);
    w.add_original(0, 26, false);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert!(answer == Answer::Lent && took <= SLACK, "{took}");
}

#[test]
fn a_give_that_takes_too_long_ends_the_wait() {
    let words = Words::default();
    let mut w = world(&words, 0);
    w.add_original(3, 26, true);
    w.work_ms = (60_000, 60_000);
    let b = needy(&mut w);
    let (answer, took) = fault(&mut w, b);
    assert_eq!(answer, Answer::Refused);
    let least = Ms::from(GIVE_WITHIN_MS);
    let most = least + Ms::from(DEFAULTS.reclaim_within_ms) + 200;
    assert!((least..=most).contains(&took), "{took}");
}

#[test]
fn the_wait_for_a_give_is_no_part_of_reclaims_time() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    // One page, which is too little for this fault.
    w.add_original(0, 12, true);
    w.work_ms = (2_000, 2_000);
    cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), false);
    let b = needy(&mut w);
    w.touch(b, 3, |j| &mut j.anonymous);
    let bound = w.bound;
    assert_eq!(w.wait(b, bound), Some(Answer::Lent));
    assert_eq!((w.seen.gives, w.seen.evicts), (1, 1));
}

/// Just after a pass failed, a request has only step 5. But an original
/// became whole meanwhile.
#[test]
fn nobody_is_refused_while_an_original_is_whole() {
    let words = Words::default();
    let mut w = world(&words, 0);
    w.add_original(0, 26, false);
    w.add_original(1, 26, false);
    let a = job(&mut w, 0, NO_LIMIT);
    let piece = Call::Piece {
        number: 1,
        bits: 20,
    };
    assert!(matches!(w.call(a, piece), Reply::Piece(_)));
    w.fill(a, 1, false);
    let b = needy(&mut w);
    // The store gets the other one, and all of that is used.
    assert_eq!(fault(&mut w, b).0, Answer::Lent);
    w.run(100);
    use_all(&mut w, b);
    let kept = w.kept(b);
    w.set_free(kept);
    assert_eq!(fault(&mut w, b).0, Answer::Refused);
    w.work_ms = (400, 400);
    w.end(a);
    let (answer, took) = fault(&mut w, b);
    assert_eq!(answer, Answer::Lent);
    assert!((400..=800 + SLACK).contains(&took), "{took}");
}

/// Someone else may lend between S's look and its call.
#[test]
fn a_lend_that_fails_is_tried_again() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let a = job(&mut w, 0, NO_LIMIT);
    w.fail_lends = true;
    touch(&mut w, a);
    w.run(500);
    assert!(w.jobs[a].wait.is_some());
    w.fail_lends = false;
    assert_eq!(w.wait(a, 20), Some(Answer::Lent));
    // Not for ever.
    use_all(&mut w, a);
    w.fail_lends = true;
    let (answer, took) = fault(&mut w, a);
    assert!(answer == Answer::Refused && took <= 1_200, "{took}");
}

#[test]
fn an_empty_piece_comes_back_and_its_original_goes_to_the_store() {
    let words = Words::default();
    let mut w = world(&words, 2_000);
    w.add_original(0, 26, false);
    w.add_original(1, 26, false);
    let a = job(&mut w, 64, NO_LIMIT);
    let b = needy(&mut w);
    // Two originals, so that one may be opened. The store gets the other.
    let got = w.call(
        a,
        Call::Piece {
            number: 7,
            bits: 20,
        },
    );
    assert!(matches!(got, Reply::Piece(_)), "{got:?}");
    w.run(100);
    w.set_free(FLOORS - 128);
    while w.seen.gives == 0 {
        touch(&mut w, b);
        w.run(10);
        use_all(&mut w, b);
        assert!(w.now < 5_000);
    }
    w.fill(a, 7, false);
    w.set_free(FLOORS - 128);
    // The piece is in use, so its original can't be had.
    assert_eq!(fault(&mut w, b).0, Answer::Refused);
    assert_eq!(w.lent_pieces(a).len(), 1);
    w.run(PASS_REST_MS.into());
    w.fill(a, 7, true);
    assert_eq!(fault(&mut w, b).0, Answer::Lent);
    assert_eq!((w.lent_pieces(a).len(), w.seen.gives), (0, 2));
}

#[test]
fn a_returned_piece_leaves_the_floor_whole() {
    let words = Words::default();
    let mut w = world(&words, 4_000);
    w.add_original(0, 26, false);
    w.add_original(1, 26, true);
    let a = job(&mut w, 0, NO_LIMIT);
    let piece = Call::Piece {
        number: 1,
        bits: 18,
    };
    assert!(matches!(w.call(a, piece), Reply::Piece(_)));
    // Its 64 pages aren't the job's 64 pages.
    assert_eq!((w.jobs[a].borrowed, w.jobs[a].as_pages()), (64, 0));
    assert_eq!(w.call(a, Call::Release { number: 1 }), Reply::Released);
    w.run(100);
    assert_eq!(w.jobs[a].borrowed, 0);
    // Someone takes all there is, originals too.
    let greedy = job(&mut w, 0, NO_LIMIT);
    for _ in 0..3_000 {
        touch(&mut w, greedy);
        w.run(20);
        use_all(&mut w, greedy);
        if w.jobs[greedy].answered.unwrap().0 == Answer::Refused {
            break;
        }
    }
    assert_eq!(w.jobs[greedy].answered.unwrap().0, Answer::Refused);
    assert_eq!(w.seen.gives, 2);
    let count = FLOOR_PAGES as u32;
    assert_eq!(w.call(a, Call::Pages { count }), Reply::Lent(64));
    w.check_floors();
}

#[test]
fn a_request_of_an_old_generation_is_dropped() {
    let words = Words::default();
    let mut w = world(&words, 1_000);
    let a = job(&mut w, 0, NO_LIMIT);
    let old = w.jobs[a].number.unwrap();
    let request = Request {
        job: old,
        seq: 1,
        pages: 1,
        limit_up: None,
        limit_job: None,
    };
    assert_eq!(
        w.server.unregister(old.0, false),
        Err(aspis_memory::rows::NotEnded::JobRunning)
    );
    assert!(w.server.request(request, w.now));
    w.end(a);
    assert_eq!(w.server.unregister(old.0, true), Ok(()));
    assert!(!w.server.request(request, w.now));
    assert_eq!(w.server.due(), None);
    assert_eq!(
        {
            w.server.call(old, Call::Info);
            w.round()
        },
        Some(Reply::NotRegistered)
    );
}

/// Its manager unregisters a job that the server can't ask about any more.
#[test]
fn a_job_out_of_reach_leaves_its_row_and_not_its_memory() {
    let words = Words::default();
    let mut w = world(&words, 4_000);
    w.add_original(0, 26, false);
    w.add_original(1, 26, false);
    let a = job(&mut w, 0, NO_LIMIT);
    let piece = Call::Piece {
        number: 1,
        bits: 20,
    };
    assert!(matches!(w.call(a, piece), Reply::Piece(_)));
    let whole = w.server.pieces().whole_originals();
    let n = w.jobs[a].number.unwrap();
    assert_eq!(w.server.lost(n.0), Ok(()));
    assert!(w.server.rows().find(n).is_none());
    let again = Err(aspis_memory::rows::NotEnded::NoSuchJob);
    assert_eq!(w.server.lost(n.0), again);
    assert_eq!(w.server.unregister(n.0, true), again);
    w.server.call(n, piece);
    assert_eq!(w.round(), Some(Reply::NotRegistered));
    // The original that the piece is from isn't whole again.
    assert_eq!(w.server.pieces().whole_originals(), whole);
}

#[test]
fn a_job_that_ends_while_it_waits_is_forgotten() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
    let b = needy(&mut w);
    touch(&mut w, b);
    w.run(50);
    assert!(w.jobs[b].wait.is_some() && w.next_round.is_some());
    w.end(b);
    w.run(100);
    // The pass had nobody left.
    assert_eq!(w.next_round, None);
    assert!(w.server.rows().find(w.jobs[b].number.unwrap()).is_none());
}

#[test]
fn eight_pagers_at_most_are_asked_in_a_round() {
    let words = Words::default();
    let mut w = world(&words, 20_000);
    let caches: Vec<_> = (0..20)
        .map(|_| cache(&mut w, 500, NO_LIMIT, Pager::Honest(500), false))
        .collect();
    let b = job(&mut w, 20_000 - 500 * 20 + 20 * 64 + 64, NO_LIMIT);
    use_all(&mut w, b);
    touch(&mut w, b);
    let mut before = 0;
    for _ in 0..200 {
        w.run(1);
        assert!(w.seen.evicts - before <= 8);
        before = w.seen.evicts;
    }
    // Each had its turn.
    assert_eq!(before, 20);
    assert!(caches.iter().all(|&c| w.jobs[c].pagers[0].count == 1));
}

#[test]
fn pagers_that_never_receive_leave_room_for_a_pass() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64 + 20 * 36);
    // Twenty jobs at their own limits, whose pagers never receive.
    for _ in 0..20 {
        let deaf = cache(&mut w, 100, 100, Pager::Deaf, false);
        w.add_pager(deaf, Pager::Deaf).unwrap();
        touch(&mut w, deaf);
    }
    cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(1), false);
    let b = needy(&mut w);
    w.run(50);
    let (answer, took) = fault(&mut w, b);
    assert!(answer == Answer::Lent && took <= 400, "{took}");
}

#[test]
fn a_runtimes_call_never_waits() {
    let words = Words::default();
    let mut w = world(&words, 3_000 - 64);
    let a = cache(&mut w, 3_000, NO_LIMIT, Pager::Honest(5), false);
    let b = needy(&mut w);
    let level = |w: &mut World| match w.call(b, Call::Info) {
        Reply::Info(is, level) => (is, level),
        other => panic!("{other:?}"),
    };
    let (is, before) = level(&mut w);
    assert_eq!(before, Level::Warning);
    let expected = Snapshot {
        borrowed: 64,
        limit: NO_LIMIT,
        subtree: 64,
        ..Snapshot::default()
    };
    assert_eq!(is, expected);
    // Reclaim begins, though no request waits. A call stops at the low
    // watermark, so all of that is missing.
    let got = w.call(b, Call::Pages { count: 10 });
    let Reply::Exhausted { retry_after_ms } = got else {
        panic!("{got:?}");
    };
    assert!((SOON_MS..=250).contains(&retry_after_ms));
    assert_eq!(level(&mut w).1, Level::Critical);
    w.run(1_500);
    assert!(w.jobs[a].pagers[0].count > 0);
    assert_eq!(w.call(b, Call::Pages { count: 0 }), Reply::Lent(0));
    assert_eq!(w.next_round, None);
    // Its own limit is another matter.
    let small = job(&mut w, 50, 60);
    assert_eq!(
        w.call(small, Call::Pages { count: 11 }),
        Reply::AtLimit { up: 0 }
    );
    let piece = Call::Piece {
        number: 1,
        bits: 27,
    };
    assert_eq!(w.call(small, piece), Reply::TooLarge);
    let none = Call::Release { number: 5 };
    assert_eq!(w.call(small, none), Reply::NoSuchPiece);
}

#[test]
fn a_piece_that_is_short_has_empty_ones_taken_back() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    w.add_original(0, 26, true);
    w.add_original(1, 26, true);
    let (a, b) = (job(&mut w, 0, NO_LIMIT), job(&mut w, 0, NO_LIMIT));
    w.run(100);
    let all = |number| Call::Piece { number, bits: 26 };
    let got = w.call(a, all(1));
    assert!(matches!(got, Reply::Piece(_)), "{got:?}");
    // The last is the store's.
    assert!(matches!(w.call(b, all(1)), Reply::Exhausted { .. }));
    // Nobody evicts anything for it, but the empty piece comes back.
    w.run(1_000);
    let got = w.call(b, all(1));
    assert!(matches!(got, Reply::Piece(_)), "{got:?}");
    assert_eq!(w.jobs[a].borrowed, 0);
    // The number is in use now.
    w.fill(b, 1, false);
    assert_eq!(w.call(b, all(1)), Reply::PieceInUse);
    assert_eq!(w.call(b, Call::Release { number: 1 }), Reply::PieceInUse);
}

#[test]
fn a_pager_of_no_job_and_a_third_one() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let a = job(&mut w, 0, NO_LIMIT);
    let first = w.add_pager(a, Pager::Silent).unwrap();
    w.add_pager(a, Pager::Silent).unwrap();
    assert_eq!(w.call(a, Call::AddPager), Reply::Full);
    let remove = Call::RemovePager { pager: first };
    assert_eq!(w.call(a, remove), Reply::Removed);
    assert_eq!(w.call(a, remove), Reply::NoSuchPager);
    // W deletes its endpoint first.
    w.run(50);
    assert!(matches!(w.call(a, Call::AddPager), Reply::Pager { .. }));
    // Nobody asked for that.
    assert_eq!(w.call(a, Call::Done { ask: 99 }), Reply::Noted);
}

const PAGE_PIECE: Call = Call::Piece {
    number: 1,
    bits: 12,
};

/// Evicted pages make no original whole. So a piece that can't be had says
/// nothing of the pages, and nobody's fault is refused for it, whenever it
/// comes.
#[test]
fn a_piece_that_cant_be_had_refuses_no_fault() {
    for (again, after) in (0..50).flat_map(|n| [(false, 10 * n), (true, 10 * n)]) {
        let words = Words::default();
        let mut w = world(&words, 1_000 - 64);
        let a = cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), false);
        let b = needy(&mut w);
        let c = job(&mut w, 0, NO_LIMIT);
        let until = w.now + after;
        loop {
            // It asks again exactly when it is told, or never.
            let got = w.call(c, PAGE_PIECE);
            let Reply::Exhausted { retry_after_ms } = got else {
                panic!("{got:?}");
            };
            let next = w.now + Ms::from(retry_after_ms);
            if !again || next > until {
                break;
            }
            w.run_until(next);
        }
        w.run_until(until);
        assert_eq!(w.jobs[a].pagers[0].count, 0, "a piece evicts nothing");
        let got = w.call(b, Call::Info);
        assert!(matches!(got, Reply::Info(_, Level::Warning)), "{got:?}");
        let (answer, took) = fault(&mut w, b);
        assert!(answer == Answer::Lent && took <= SLACK, "{after}: {took}");
    }
}

/// A job asks again and again for a piece that nobody can have, each time
/// when it is told to. No free page of another job's helps it, so none is
/// taken: not of a job that has only its floor, and not of a richer one.
#[test]
fn a_piece_that_cant_be_had_takes_no_free_pages() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let quiet = job(&mut w, FLOOR_PAGES, NO_LIMIT);
    let rich = job(&mut w, 500, NO_LIMIT);
    let asks = job(&mut w, 0, NO_LIMIT);
    let end = w.now + 10_000;
    let mut calls = 0;
    while w.now < end {
        let got = w.call(asks, PAGE_PIECE);
        let Reply::Exhausted { retry_after_ms } = got else {
            panic!("{got:?}");
        };
        calls += 1;
        w.run_until(w.now + Ms::from(retry_after_ms));
    }
    assert!(calls > 10, "{calls}");
    let free = [quiet, rich].map(|j| w.jobs[j].free);
    assert_eq!((free, w.seen.taken), ([FLOOR_PAGES, 500], 0));
}

/// A silent pager that registers again and again has its strikes still, also
/// if it does so while a request is out.
#[test]
fn a_silent_pager_that_registers_again_is_left_out() {
    // How long after a fault began the pager is swapped: with its request
    // out, or once the pass is over.
    for swap_after in [150, 800] {
        let words = Words::default();
        let mut w = world(&words, 1_000 - 64);
        let bad = cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
        let b = needy(&mut w);
        let (mut asked, mut last) = (0, 0);
        for round in 0..10 {
            let began = w.now;
            touch(&mut w, b);
            w.run(swap_after);
            let before = w.jobs[bad].pagers[0];
            assert!(w.remove_pager(bad, before.number));
            assert!(w.add_pager(bad, Pager::Silent).is_some());
            w.run_until(began + 900);
            let count = before.count + w.jobs[bad].pagers[0].count;
            asked += count;
            if count > 0 {
                last = round;
            }
        }
        // Three strikes for each of its places, and each pass asks twice.
        assert!((6..=8).contains(&asked), "{swap_after}: {asked}");
        assert!(last < 8, "{swap_after}: asked in round {last}");
        // One that comes after it answers for itself, once it is asked.
        w.run(11_000);
        let number = w.jobs[bad].pagers[0].number;
        w.remove_pager(bad, number);
        w.add_pager(bad, Pager::Honest(1)).unwrap();
        assert_eq!(fault(&mut w, b).0, Answer::Lent);
    }
}

/// One that never receives is as silent, and gains as little by leaving.
#[test]
fn a_deaf_pager_that_registers_again_is_left_out() {
    let mut asks = Asks::new();
    let at = place(3, 0);
    for round in 0..STRIKES as Ms {
        assert_eq!(asks.skipped(1_000 * round), 0);
        let now = 1_000 * round;
        asks.begin_round();
        let (to, id) = asks.next(at, 0).unwrap();
        asks.sent(to, id, false, now, now + 250, 0);
        asks.left(at, now + Ms::from(FAIR_ASK_MS), 0);
    }
    assert_eq!(asks.skipped(1_000 * STRIKES as Ms), at);
    // One that had too little time for it has no strike.
    let mut asks = Asks::new();
    for round in 0..10 {
        let now = 1_000 * round;
        asks.begin_round();
        let (to, id) = asks.next(at, 0).unwrap();
        asks.sent(to, id, round % 2 == 0, now, now + 250, 0);
        asks.left(at, now + Ms::from(FAIR_ASK_MS) - 1, 0);
    }
    assert_eq!((asks.skipped(10_000), asks.out()), (0, 0));
}

/// The next job of a row has no strikes.
#[test]
fn strikes_go_with_the_job() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    let bad = cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
    let b = needy(&mut w);
    for _ in 0..4 {
        fault(&mut w, b);
        w.run(300);
    }
    let row = w.jobs[bad].number.unwrap().0 & 0xff;
    w.end(bad);
    w.run(10);
    w.round();
    w.issue_sessions(100);
    w.run(50);
    let next = cache(&mut w, 900, NO_LIMIT, Pager::Honest(1), false);
    assert_eq!(w.jobs[next].number.unwrap().0 & 0xff, row);
    let kept = w.kept(b);
    w.set_free(kept);
    use_all(&mut w, b);
    assert_eq!(fault(&mut w, b).0, Answer::Lent);
    assert_eq!(w.jobs[next].pagers[0].count, 1);
}

/// A call holds nothing and pays nothing. So one for more than there could
/// ever be costs nobody anything, however often it comes.
#[test]
fn a_call_for_more_than_there_is_costs_nobody_anything() {
    let words = Words::default();
    let mut w = world(&words, 2_000);
    let a = cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), false);
    let b = job(&mut w, 0, 5_000);
    for count in [5_000, 4_000, 2_000] {
        let got = w.call(b, Call::Pages { count });
        assert!(matches!(got, Reply::Exhausted { .. }), "{got:?}");
        w.run(1_000);
    }
    assert_eq!((w.jobs[a].clean, w.seen.signals), (1_000, 0));
    assert_eq!((w.jobs[b].borrowed, w.next_round), (0, None));
}

/// One that could be had gets a part at a time. The job must borrow that
/// before more is reclaimed, and an original for it is never the last.
#[test]
fn a_large_call_is_served_in_parts() {
    let words = Words::default();
    let mut w = world(&words, 21_000);
    let a = cache(&mut w, 20_000, NO_LIMIT, Pager::Honest(5), false);
    let b = job(&mut w, 0, NO_LIMIT);
    let count = MAX_BATCH_PAGES;
    let large = Call::Pages { count: 10 * count };
    for _ in 0..20 {
        let got = w.call(b, large);
        assert!(matches!(got, Reply::Exhausted { .. }), "{got:?}");
        w.run(300);
    }
    let left = w.jobs[a].clean;
    // At most what the low watermark lacks besides, and a batch.
    let least = 20_000 - u64::from(count) - u64::from(DEFAULTS.low_watermark_pages);
    assert!((least..20_000).contains(&left), "{left}");
    let got = w.call(b, Call::Pages { count });
    assert!(
        matches!(got, Reply::Lent(n) if n >= count.into()),
        "{got:?}"
    );
    // Now more may go.
    assert!(matches!(w.call(b, large), Reply::Exhausted { .. }));
    w.run(300);
    assert!(w.jobs[a].clean < left);
}

#[test]
fn a_call_opens_one_original_and_never_the_last() {
    let words = Words::default();
    let mut w = world(&words, 1_024);
    for place in 0..10 {
        w.add_original(place, 26, place % 2 == 0);
    }
    let b = job(&mut w, 0, 200_000);
    let c = job(&mut w, 0, NO_LIMIT);
    // More than nine of them have.
    for count in [160_000, 200_000] {
        let got = w.call(b, Call::Pages { count });
        assert!(matches!(got, Reply::Exhausted { .. }), "{got:?}");
        w.run(500);
        assert_eq!(w.seen.gives, 0);
    }
    for _ in 0..10 {
        let got = w.call(b, Call::Pages { count: 100_000 });
        assert!(matches!(got, Reply::Exhausted { .. }), "{got:?}");
        w.run(500);
    }
    assert_eq!((w.seen.gives, w.jobs[b].borrowed), (1, 0));
    // It borrows all it can, and one is left still, and none for a piece.
    for _ in 0..500 {
        w.call(b, Call::Pages { count: 1_000 });
        w.run(50);
    }
    assert_eq!(w.untyped.whole().len(), 1);
    assert_eq!(w.jobs[b].borrowed, w.jobs[b].free);
    // A fault may have that one.
    let kept = w.kept(c);
    w.set_free(kept);
    assert_eq!(fault(&mut w, c).0, Answer::Lent);
    assert_eq!(w.untyped.whole().len(), 0);
}

/// Its manager's pieces have the records inside the job. So the first that S
/// lends may take a page of the store, and that page must be there.
#[test]
fn a_managers_pieces_count_for_the_records() {
    let words = Words::default();
    let mut w = world(&words, 0);
    w.records = 100;
    w.add_original(0, 12, false);
    w.add_original(1, 12, false);
    w.add_original(2, 12, false);
    let a = job(&mut w, 64, NO_LIMIT);
    for _ in 0..8 {
        assert!(w.give_piece(a, 4));
    }
    let kept = w.kept(a);
    w.set_free(kept);
    // `World::check` looks at the others' floors.
    let got = w.call(a, PAGE_PIECE);
    assert!(matches!(got, Reply::Exhausted { .. }), "{got:?}");
    // One with none of them has its record inside.
    let b = w.make(None, 0, NO_LIMIT);
    w.register(b, 0).unwrap();
    let got = w.call(b, PAGE_PIECE);
    assert!(matches!(got, Reply::Piece(_)), "{got:?}");
}

/// A pager's silence is judged by the pages that its job uses. A piece that
/// the job's manager takes back meanwhile is no eviction.
#[test]
fn a_managers_piece_is_no_sign_of_eviction() {
    let words = Words::default();
    let mut w = world(&words, 1_000 - 64);
    let bad = cache(&mut w, 1_000, NO_LIMIT, Pager::Silent, false);
    let b = needy(&mut w);
    for _ in 0..40 {
        assert!(w.give_piece(bad, 4));
    }
    let until = w.now + 9_000;
    let mut asked = None;
    while w.now < until {
        touch(&mut w, b);
        w.run(10);
        use_all(&mut w, b);
        let now = w.jobs[bad].pagers[0].asked.map(|a| a.evict.ask);
        if now != asked {
            asked = now;
            w.piece_given_back(bad, 4);
        }
    }
    let count = w.jobs[bad].pagers[0].count;
    assert!((3..=4).contains(&count), "{count}");
}

/// The kernel lends a dying job nothing and takes nothing back from it.
#[test]
fn a_dying_job_is_left_alone() {
    let words = Words::default();
    let mut w = world(&words, 2_000 - 128);
    let a = cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), false);
    let c = cache(&mut w, 1_000, NO_LIMIT, Pager::Honest(5), false);
    let b = needy(&mut w);
    touch(&mut w, c);
    w.round();
    w.begin_end(a, 5_000);
    w.begin_end(c, 5_000);
    // Its request is forgotten, and S rests.
    w.run(1_200);
    assert_eq!(w.next_round, None);
    // A message that was sent before gets an answer.
    assert_eq!(w.call(a, Call::Pages { count: 1 }), Reply::NotRegistered);
    assert_eq!(w.call(a, Call::Info), Reply::NotRegistered);
    let (asked, taken) = (w.seen.evicts, w.seen.taken);
    assert_eq!(fault(&mut w, b).0, Answer::Refused);
    assert_eq!((w.seen.evicts, w.seen.taken), (asked, taken));
    // Once it has ended, all of its memory is there.
    w.run(5_000);
    assert_eq!(fault(&mut w, b).0, Answer::Lent);
}

/// Its manager revoked its capability, and S's with it. The row and the
/// request are over, and nobody gets the pieces, which the job may still
/// use.
#[test]
fn a_job_that_cant_be_seen_leaves_its_row() {
    for asks in [true, false] {
        let words = Words::default();
        let mut w = world(&words, 5_000);
        w.add_original(0, 26, false);
        w.add_original(1, 26, false);
        w.add_original(2, 26, false);
        let a = job(&mut w, 0, NO_LIMIT);
        assert!(matches!(w.call(a, PAGE_PIECE), Reply::Piece(_)));
        let n = w.jobs[a].number.unwrap();
        w.jobs[a].revoked = true;
        if asks {
            use_all(&mut w, a);
            touch(&mut w, a);
            w.round();
        } else {
            assert_eq!(w.call(a, Call::Info), Reply::NotRegistered);
        }
        w.jobs[a].wait = None;
        assert_eq!(w.server.rows().find(n), None);
        w.issue_sessions(100);
        w.run(100);
        assert_eq!(w.next_round, None);
        let b = job(&mut w, 0, NO_LIMIT);
        assert_eq!(w.jobs[b].number.unwrap().0 & 0xff, n.0 & 0xff);
        for number in 1..5 {
            let got = w.call(b, Call::Piece { number, bits: 12 });
            // The model refuses a lend of what is lent.
            assert!(matches!(got, Reply::Piece(_)), "{got:?}");
        }
        w.end(b);
        w.round();
        w.issue_sessions(100);
        w.run(100);
    }
}

/// One that comes while the pagers are at work has them asked again for
/// what it lacks, if they help at all.
#[test]
fn a_late_comer_has_its_share_of_a_pass() {
    let words = Words::default();
    let mut w = world(&words, 5_000);
    let a = cache(&mut w, 3_000, NO_LIMIT, Pager::Honest(40), false);
    let (b, c) = (needy(&mut w), job(&mut w, 0, NO_LIMIT));
    let kept = w.kept(b);
    w.set_free(kept);
    touch(&mut w, b);
    while w.jobs[a].pagers[0].count == 0 {
        w.run(1);
        assert!(w.now < 1_000);
    }
    // The pager was asked for a batch, and this needs far more.
    let low = u64::from(DEFAULTS.low_watermark_pages);
    let count = 800;
    let got = w.call(c, Call::Pages { count });
    assert!(matches!(got, Reply::Exhausted { .. }), "{got:?}");
    while w.free < low + u64::from(count) {
        w.run(10);
        assert_eq!(w.seen.signals, 0, "clean pages were enough");
        assert!(w.now < 1_500, "{} free", w.free);
    }
    assert!(matches!(w.call(c, Call::Pages { count }), Reply::Lent(_)));
}
