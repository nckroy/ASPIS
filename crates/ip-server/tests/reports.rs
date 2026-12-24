// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How often the root server hears how the network is, whatever the link
//! says.

mod common;

use core::net::Ipv6Addr;

use aspis_call::limits::Timing;
use aspis_ip_server::reports::{GAP_MS, Reports, SETTLE_MS};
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
    for (apart, long, most) in [(10, 6 * SECOND, 1), (3 * SECOND, 60 * SECOND, 12)] {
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
