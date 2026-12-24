// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How often the root server hears how the network is, whatever the link
//! says.

mod common;

use core::net::Ipv6Addr;

use aspis_call::limits::Timing;
use aspis_ip_server::reports::{GAP_MOST_MS, GAP_MS, Reports, SETTLE_MS};
use aspis_net::testing::{Frame, NODES, announcement};
use common::{HZ, SECOND, World};

/// The program's part: before each wait it notes how the network is, and
/// sends what is due.
struct Program {
    reports: Reports,
    sent: Vec<(u64, bool)>,
}

impl Program {
    fn new() -> Program {
        Program {
            reports: Reports::new(&Timing::at(HZ)),
            sent: Vec::new(),
        }
    }

    fn turn(&mut self, usable: bool, now: u64) {
        self.reports.is(usable, now);
        if let Some(what) = self.reports.take(now) {
            assert_eq!(what, usable);
            self.sent.push((now, what));
            self.reports.sent(what, true, now);
        }
    }
}

/// An announcement of a router that isn't there, with this lifetime.
fn forged(lifetime: u16) -> Frame {
    let mut packet = announcement(0, &[]);
    packet[6..8].copy_from_slice(&lifetime.to_be_bytes());
    let bad = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xbad);
    Frame::new(NODES, 255, 58, packet).from(bad)
}

/// On a link with no router, one forged announcement makes the node not
/// usable, and the next undoes it. However fast they come, the root server
/// hears little of it, and in the end how the network is.
#[test]
fn forged_announcements_dont_reach_the_root_server() {
    // How long apart, for how long, and how many reports there may be.
    for (apart, long, most) in [(10, 6 * SECOND, 1), (3 * SECOND, 60 * SECOND, 4)] {
        let mut w = World::new();
        w.peer.routes = false;
        let mut p = Program::new();
        let pass = |w: &mut World, p: &mut Program, counts: u64| {
            let end = w.now() + counts;
            while w.now() < end {
                w.run_for(10);
                p.turn(w.is_usable(), w.now());
            }
        };
        pass(&mut w, &mut p, 20 * SECOND);
        let told: Vec<_> = p.sent.drain(..).map(|r| r.1).collect();
        assert_eq!(told, [false, true], "it is alone, and that will do");

        let changes = w.told.borrow().usable.len();
        let end = w.now() + long;
        let mut lifetimes = [1_800, 0].into_iter().cycle();
        while w.now() < end {
            assert!(w.arrive(&forged(lifetimes.next().unwrap())));
            pass(&mut w, &mut p, apart);
        }
        let changes = w.told.borrow().usable.len() - changes;
        assert!(changes as u64 >= long / apart - 1, "{changes} changes");
        assert!(p.sent.len() <= most, "every {apart} ms: {:?}", p.sent);
        for two in p.sent.windows(2) {
            assert!(two[1].0 - two[0].0 >= GAP_MS, "{:?}", p.sent);
        }

        // The last word is right.
        w.arrive(&forged(0));
        pass(&mut w, &mut p, 10 * SECOND);
        assert!(w.is_usable());
        assert!(p.sent.last().is_none_or(|r| r.1), "{:?}", p.sent);
        assert_eq!(p.reports.due(), None);
    }
}

#[test]
fn a_network_must_settle_and_a_report_has_a_gap() {
    let mut r = Reports::new(&Timing::at(HZ));
    // It starts as unusable, which is said at once.
    assert_eq!(r.take(0), Some(false));
    r.sent(false, true, 5);
    assert_eq!(r.due(), None);
    // The first report leaves no gap.
    r.is(true, 100);
    assert_eq!(r.due(), Some(100 + SETTLE_MS));
    assert_eq!(r.take(99 + SETTLE_MS), None);
    // A short fall begins it again.
    r.is(false, 200);
    assert_eq!(r.due(), None);
    r.is(true, 300);
    assert_eq!(r.take(300 + SETTLE_MS), Some(true));
    r.sent(true, true, 2_000);
    // A fall is said after the gap, and not at all if it is over by then.
    r.is(false, 2_100);
    assert_eq!(r.due(), Some(2_000 + GAP_MS));
    r.is(true, 2_200);
    assert_eq!(r.due(), None);
    r.is(false, 60_000);
    assert_eq!(r.take(60_000), Some(false));
}

#[test]
fn a_report_that_isnt_taken_is_sent_again() {
    let mut r = Reports::new(&Timing::at(HZ));
    r.sent(false, false, 10);
    assert_eq!(r.due(), Some(10 + GAP_MS));
    r.is(true, 100);
    assert_eq!(r.due(), Some(10 + GAP_MS));
    assert_eq!(r.take(10 + GAP_MS), Some(true));
}

/// Three hours of that, as the test above has shown it: each announcement
/// changes how the network is. The gap grows, so few reports come, and the
/// first after ten quiet minutes comes at once again.
#[test]
fn hours_of_forged_announcements_are_a_few_reports() {
    const HOUR: u64 = 3_600 * SECOND;
    const STEP: u64 = 100;
    let mut p = Program::new();
    p.turn(false, 0);
    let (mut now, mut usable) = (0, false);
    while now < 3 * HOUR {
        now += STEP;
        usable ^= now.is_multiple_of(3 * SECOND);
        p.turn(usable, now);
    }
    // 5 s, 10 s and so on up to 320 s, and then one in ten minutes, and a
    // little more until the network has settled.
    let after: Vec<u64> = p.sent[1..].windows(2).map(|t| t[1].0 - t[0].0).collect();
    for (n, after) in after.iter().enumerate() {
        let gap = (GAP_MS << n.min(20)).min(GAP_MOST_MS);
        assert!((gap..gap + 10 * SECOND).contains(after), "{n}: {after}");
    }
    assert!((20..=25).contains(&after.len()), "{} reports", after.len());

    // It stops. The last word comes late at the worst, and is right.
    let end = now + 2 * GAP_MOST_MS;
    while now < end {
        now += STEP;
        p.turn(true, now);
    }
    assert_eq!(p.sent.last().map(|r| r.1), Some(true));
    assert_eq!(p.reports.due(), None);
    // One change after that is heard at once.
    let had = p.sent.len();
    p.turn(false, now);
    assert_eq!(p.sent[had..], [(now, false)]);
}

/// The gap by itself: what doubles it, and what sets it back.
#[test]
fn the_gap_grows_while_reports_take_each_other_back() {
    let mut r = Reports::new(&Timing::at(HZ));
    r.sent(false, true, 0);
    // The network changes to `usable` at `from`, and for a moment back at
    // `again`. Gives when that is reported.
    let turn = |r: &mut Reports, usable: bool, [from, again]: [u64; 2]| {
        for (is, at) in [(usable, from), (!usable, again), (usable, again)] {
            r.is(is, at);
        }
        let due = r.due().unwrap();
        assert_eq!((r.take(due - 1), r.take(due)), (None, Some(usable)));
        r.sent(usable, true, due);
        due
    };
    let mut last = turn(&mut r, true, [1, 1]);
    assert_eq!(last, 1 + SETTLE_MS, "the first has no gap before it");
    let mut usable = true;
    let mut again = last;
    for gap in [5, 10, 20, 40, 80, 160, 320, 600, 600, 600] {
        usable = !usable;
        again = last + gap * SECOND / 2;
        let due = turn(&mut r, usable, [last + 1, again]);
        assert_eq!(due, last + gap * SECOND);
        last = due;
    }
    // Not quite ten minutes with no change.
    let mut early = r.clone();
    let from = again + GAP_MOST_MS - 1;
    assert_eq!(turn(&mut early, !usable, [from, from]), last + GAP_MOST_MS);
    // Ten: the gap is the least one again, and grows anew.
    let from = again + GAP_MOST_MS;
    last = turn(&mut r, !usable, [from, from]);
    assert!(last <= from + SETTLE_MS, "{last} for {from}");
    for gap in [5, 10, 20] {
        let due = turn(&mut r, usable, [last + 1, last + 1]);
        assert_eq!(due, last + gap * SECOND);
        (last, usable) = (due, !usable);
    }
}

/// A report that the root server doesn't take doesn't make the gap longer.
#[test]
fn only_a_report_that_is_heard_makes_the_gap_longer() {
    let mut r = Reports::new(&Timing::at(HZ));
    r.sent(false, true, 0);
    r.is(true, 0);
    let mut at = r.due().unwrap();
    for _ in 0..5 {
        r.sent(true, false, at);
        assert_eq!(r.due(), Some(at + GAP_MS));
        at += GAP_MS;
    }
    r.sent(true, true, at);
    r.is(false, at);
    assert_eq!(r.due(), Some(at + GAP_MS));
}
