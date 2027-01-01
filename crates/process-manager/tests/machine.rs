// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One thing at a time of what the process manager does.

mod common;

use aspis_process_manager::{
    ender::Work,
    limits::{
        ASK_EVERY, GRACE, LOGINS, MISSES, PROGRAMS, QUESTION, READY, RETRY, ROOM_BUDGET_US,
        ROOM_CORE, ROOM_PERIOD_US, ROOMS, SILENT,
    },
    machine::{Machine, State},
    outside::{How, Line},
    shares::{LIFECYCLE, PAD, PROGRAM_PRIORITY},
};
use common::{Does, GOOD, Node};

fn count(node: &Node, line: Line) -> usize {
    node.w.lines.iter().filter(|l| **l == line).count()
}

fn logged_in(pads: usize) -> Node {
    let mut node = Node::new(1);
    node.w.log_in(pads);
    node
}

/// A room has to have the share that a shell's threads are configured with.
#[test]
fn a_room_is_as_large_as_a_shell_needs() {
    use aspis_shell::shares;
    assert_eq!(ROOM_BUDGET_US, u64::from(shares::WHOLE_US));
    assert_eq!(ROOM_PERIOD_US, u64::from(shares::PERIOD_US));
    assert_eq!(ROOM_CORE, shares::CORE);
    let threads = [shares::FIRST, shares::SECOND, shares::WAKER];
    assert!(threads.iter().all(|t| t.priority <= PROGRAM_PRIORITY));
    assert_eq!(PROGRAM_PRIORITY, shares::FIRST.priority);
    assert_eq!((PAD, LIFECYCLE), (shares::PAD, shares::ENDPOINT));
    assert_eq!(ROOMS, PROGRAMS + 1);
    assert_eq!(LOGINS, ROOMS);
    // No program is silent for too long before it was asked often enough.
    assert!(u64::from(MISSES) * (ASK_EVERY + QUESTION) < SILENT);
}

#[test]
fn nothing_runs_while_nobody_is_logged_in() {
    let mut node = Node::new(1);
    node.run(100_000);
    assert!(node.w.is_clear());
    assert_eq!(node.at, None, "it sleeps");
    node.w.log_in(0);
    node.run(100_000);
    assert!(node.w.is_clear(), "nor while there is no pad");
    node.w.open_pad();
    node.run(1_000);
    assert_eq!(node.w.with_pads(), 1);
}

#[test]
fn there_are_four_at_most() {
    let mut node = logged_in(7);
    node.run(5_000);
    assert_eq!(node.w.running().count(), PROGRAMS);
    assert_eq!(node.w.with_pads(), PROGRAMS);
    let rows: Vec<_> = node.m.programs().collect();
    assert!(rows.iter().all(|r| r.state == State::Runs));
    let mut places: Vec<_> = rows.iter().map(|r| r.place).collect();
    places.sort();
    assert_eq!(places, [0, 1, 2, 3]);
}

/// The first promise: nobody waits for the last person's programs.
#[test]
fn the_next_person_waits_for_nothing() {
    for hangs in [None, Some(0)] {
        let mut node = logged_in(4);
        node.w.next = vec![Does {
            hangs,
            ready: Some(0),
            ..GOOD
        }];
        node.w.next[0].hangs = None;
        node.run(5_000);
        for job in node.w.jobs.iter_mut().flatten() {
            job.does.hangs = hangs;
        }
        node.w.ender_hangs = true;
        node.w.log_out();
        node.first();
        // In the same turn.
        assert_eq!(node.w.running().count(), 0);
        assert!(
            node.w
                .dm
                .places
                .iter()
                .all(|(g, _)| *g == common::Given::Free)
        );
        assert!(
            node.w
                .ends
                .iter()
                .all(|(_, how, next)| (*how, *next) == (How::Stopped, None))
        );
        assert_eq!(node.w.ends.len(), 4);

        node.w.log_in(4);
        node.run(1_000);
        assert_eq!(node.w.with_pads(), 1, "there is one room");
        // The others come as the rooms do.
        node.w.ender_hangs = false;
        node.run(1_000);
        assert_eq!(node.w.with_pads(), 4);
        assert_eq!(node.w.logins.iter().flatten().count(), 1);
        node.w.log_out();
        node.run(1_000);
        assert!(node.w.is_clear() && node.m.is_cleared());
        assert_eq!(count(&node, Line::LoginCleared), 2);
    }
}

/// Logouts one after another, while nothing is cleared. There is a job for a login
/// only if there is a room for it.
#[test]
fn logouts_faster_than_the_second_thread() {
    let mut node = logged_in(1);
    node.w.ender_hangs = true;
    for n in 1..=8 {
        node.run(1_000);
        assert_eq!(node.w.running().count(), usize::from(n <= ROOMS));
        node.w.log_out();
        node.run(10);
        node.w.log_in(1);
    }
    assert_eq!(count(&node, Line::NoRoom), 0, "that is no failure");
    node.w.ender_hangs = false;
    node.run(1_000);
    assert_eq!(node.w.with_pads(), 1);
}

/// The fifth room is for the next login alone, however many programs of this one
/// end while nothing is cleared.
#[test]
fn one_login_has_no_more_than_its_rooms() {
    let mut node = logged_in(4);
    node.w.ender_hangs = true;
    node.w.next = vec![Does {
        ends: Some((60, None)),
        ..GOOD
    }];
    node.run(100_000);
    assert_eq!((node.w.started, node.w.running().count()), (4, 0));
    node.w.next = vec![GOOD];
    node.w.log_out();
    node.run(10);
    node.w.log_in(1);
    node.run(200);
    assert_eq!(node.w.with_pads(), 1);
}

/// The waits are the root server's, and there is no end to them.
#[test]
fn a_program_that_always_fails() {
    let mut node = logged_in(1);
    node.w.next = vec![Does {
        ends: Some((60, None)),
        ..GOOD
    }];
    node.run(3_600_000);
    let waits: Vec<_> = node.w.ends.iter().map(|e| e.2.unwrap()).collect();
    assert_eq!(waits[..5], [100, 200, 400, 800, 1_600]);
    assert_eq!(waits[waits.len() - 1], 60_000);
    assert!(waits.len() > 60);
    assert!(node.w.ends.iter().all(|e| e.1 == How::Failed));
    // A new login waits for nothing, and its waits begin anew.
    node.w.log_out();
    node.run(10);
    node.w.log_in(1);
    node.w.ends.clear();
    node.run(70);
    assert_eq!(node.w.ends.len(), 1);
    assert_eq!(node.w.ends[0].2, Some(100));
    node.w.next = vec![GOOD];
    node.run(300);
    assert_eq!(node.w.with_pads(), 1);
}

/// The one that waits is the one that fills its pad. Another pad gets its own
/// program at once.
#[test]
fn one_that_waits_holds_up_no_other() {
    let mut node = logged_in(1);
    node.w.next = vec![Does {
        ends: Some((60, None)),
        ..GOOD
    }];
    node.run(20_000);
    let before = node.w.started;
    node.w.next = vec![GOOD];
    node.w.open_pad();
    node.run(200);
    assert_eq!(node.w.started, before + 1);
    assert_eq!(node.w.with_pads(), 1);
    node.run(60_000);
    assert_eq!(node.w.with_pads(), 2);
}

#[test]
fn a_program_that_hangs_is_ended() {
    let mut node = logged_in(2);
    node.w.next = vec![
        Does {
            hangs: Some(3_000),
            ..GOOD
        },
        GOOD,
    ];
    node.run(3_000 + SILENT - ASK_EVERY);
    assert_eq!(count(&node, Line::Hung), 0);
    assert_eq!(
        node.m
            .programs()
            .filter(|r| r.state == State::Silent)
            .count(),
        1
    );
    node.run(2 * ASK_EVERY + 1_000);
    assert_eq!(count(&node, Line::Hung), 1);
    assert_eq!(node.w.ends, [(1, How::Hung, Some(100))]);
    assert_eq!(node.w.with_pads(), 2, "and the next one is there");
}

#[test]
fn a_program_that_is_never_ready() {
    let mut node = logged_in(1);
    node.w.next = vec![
        Does {
            ready: None,
            ..GOOD
        },
        GOOD,
    ];
    node.run(READY - 100);
    assert_eq!(count(&node, Line::NeverReady), 0);
    node.run(1_000);
    assert_eq!(count(&node, Line::NeverReady), 1);
    assert_eq!(node.w.with_pads(), 1);
}

/// If the whole machine stood still, no program is to blame.
#[test]
fn a_clock_that_jumps_ends_nobody() {
    let mut node = logged_in(4);
    node.run(5_000);
    node.w.now += 3_600_000;
    node.run(5_000);
    assert_eq!(node.w.started, 4);
    assert!(node.w.ends.is_empty());
    // Nor if the first question after it has no answer.
    for job in node.w.jobs.iter_mut().flatten() {
        job.does.hangs = Some(0);
    }
    node.w.now += 3_600_000;
    for _ in 0..8 {
        node.first();
    }
    assert!(node.w.ends.is_empty());
}

#[test]
fn a_closed_pad_ends_its_program() {
    let asked = Does {
        stays: true,
        ..GOOD
    };
    let deaf = Does {
        is_deaf: true,
        ..asked
    };
    for (does, within, line) in [
        (GOOD, 50, Line::Done),
        (asked, GRACE + 50, Line::Done),
        (deaf, 2 * GRACE + 50, Line::TookTooLong),
    ] {
        let mut node = logged_in(2);
        node.w.next = vec![does];
        node.run(5_000);
        node.w.close_pad(0);
        node.run(within);
        assert_eq!(node.w.running().count(), 1);
        assert_eq!(count(&node, line), 1);
        // dm hears a wait, for a pad that somebody opens now.
        assert_eq!(node.w.ends, [(1, How::Done, Some(100))]);
        node.run(1_000);
        assert_eq!(node.w.started, 2);
        node.w.open_pad();
        node.run(1_000);
        assert_eq!(node.w.with_pads(), 2);
    }
}

/// Its time counts from the first word of it, whatever else dm has to say.
#[test]
fn news_give_no_program_more_time() {
    let mut node = logged_in(2);
    node.w.next = vec![Does {
        stays: true,
        is_deaf: true,
        ..GOOD
    }];
    node.run(5_000);
    node.w.close_pad(0);
    for _ in 0..10 {
        node.w.dm.has_news = true;
        node.run(2 * GRACE / 8);
    }
    assert_eq!(count(&node, Line::TookTooLong), 1);
}

/// A pad that was closed before its program came for it: the program waits for the
/// next pad.
#[test]
fn a_program_without_a_pad_takes_the_next() {
    let mut node = logged_in(1);
    node.first();
    node.first();
    assert_eq!(node.w.started, 1);
    node.w.close_pad(0);
    node.run(30_000);
    assert_eq!(node.w.running().count(), 1);
    node.w.open_pad();
    node.run(1_000);
    assert_eq!((node.w.started, node.w.with_pads()), (1, 1));
}

/// Neither memory nor a share: nobody's fault, and no wait grows.
#[test]
fn a_kernel_without_room() {
    let mut node = logged_in(2);
    node.w.is_full = true;
    node.run(600_000);
    assert_eq!(count(&node, Line::NoRoom), 1, "once, and not every time");
    assert!(node.w.ends.is_empty());
    node.w.log_out();
    node.first();
    node.w.log_in(2);
    node.run(1_000);
    assert_eq!(count(&node, Line::NoRoom), 2);
    node.w.is_full = false;
    node.run(RETRY + 500);
    assert_eq!(node.w.with_pads(), 2);
}

/// A logout is heard at once, also while something else waits.
#[test]
fn a_logout_waits_for_no_retry() {
    let mut node = logged_in(2);
    node.w.next = vec![GOOD];
    node.run(1_000);
    node.w.is_full = true;
    node.w.open_pad();
    node.first();
    node.first();
    node.w.log_out();
    node.first();
    assert_eq!(node.w.running().count(), 0);
}

#[test]
fn a_damaged_file() {
    let mut node = logged_in(1);
    node.w.is_damaged = true;
    node.run(10_000);
    assert!(count(&node, Line::Damaged) > 4);
    assert_eq!(count(&node, Line::Started), 0);
    assert!(node.w.ends.iter().all(|e| e.1 == How::NotStarted));
    node.w.is_damaged = false;
    node.run(60_000);
    assert_eq!(node.w.with_pads(), 1);
}

#[test]
fn dm_is_gone() {
    let mut node = logged_in(3);
    node.run(1_000);
    (node.w.dm.session, node.w.session) = (0, 0);
    node.w.open_pad();
    node.run(1_000);
    assert!(node.m.is_over() && node.m.is_cleared() && node.w.is_clear());
    assert_eq!(count(&node, Line::DmGone), 1);
    assert_eq!(node.at, None);
    node.starts_again(true);
    node.w.log_in(3);
    node.run(1_000);
    assert_eq!(node.w.with_pads(), 3);
}

/// The fourth promise. The pads are dm's, and stay.
#[test]
fn the_process_manager_starts_again() {
    let mut node = logged_in(3);
    node.run(1_000);
    node.starts_again(false);
    node.run(1_000);
    assert_eq!(node.w.dm.pads.len(), 3);
    assert_eq!(node.w.with_pads(), 3);
    assert_eq!(node.w.started, 6);
}

#[test]
fn it_is_told_to_end() {
    let mut node = logged_in(3);
    node.run(1_000);
    node.m.stop(&mut node.w);
    assert_eq!(node.w.running().count(), 0);
    node.w.open_pad();
    node.run(1_000);
    assert!(node.m.is_cleared() && node.w.is_clear());
    assert_eq!(node.w.started, 3);
}

/// What it heard of a room or a run that there isn't.
#[test]
fn nothing_of_nobody() {
    let mut node = Node::new(1);
    let mut m = Machine::new();
    for room in [0, ROOMS, usize::MAX] {
        assert!(!m.is_ready(&mut node.w, room, 1));
        m.has_ended(&mut node.w, room, 1, None);
        m.is_back(&mut node.w, Work::Program { room, login: room });
    }
    assert!(m.is_cleared());
    assert!(node.w.lines.is_empty());
}

#[test]
fn each_line_is_another() {
    for (n, line) in Line::ALL.iter().enumerate() {
        let others = &Line::ALL[n + 1..];
        assert!(others.iter().all(|o| o.text() != line.text()));
        assert!(line.text().is_ascii());
    }
}
