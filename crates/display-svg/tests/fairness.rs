// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Clients that do all they can to be in the way, and one quiet client and the
//! window manager among them. How long those wait is counted in turns and
//! frames, never in time.

mod common;

use aspis_display_svg::{
    Kind, MANAGER, Mode, Point, Refusal,
    limits::{
        CLIENT_BUDGET, CLIENTS_A_ROUND, CLIENTS_BUDGET, CONSOLE_BUDGET, MADE, PAD_BUDGET, PIECE,
        POINTS, ROOT_BUDGET, SECOND,
    },
    testing::{Op, batch},
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{DM, F12, NONE, PIXEL, Told, World, rect, shows};

/// Most turns of a round, whose end is a frame if the root document is done:
/// every part of it to its end, and one more for each
/// part and client whose last piece is a rest, and one that ends it.
const A_FRAME: u64 =
    ((ROOT_BUDGET + PAD_BUDGET + CONSOLE_BUDGET + CLIENTS_BUDGET) / PIECE) as u64 + 4;

/// Clients whose surfaces each take ten budgets to draw, to the unit (one is
/// the ground's), and who change them, ask for widths and are pointed at, as
/// often as they are let.
struct Flood {
    surfaces: Vec<u64>,
    /// How many budgets each takes to draw.
    budgets: u32,
}

fn clicked(x: i32) -> Point {
    Point {
        action: PointerAction::DOWN,
        x,
        y: 5,
        button: 1,
        wheel: 0,
        modifiers: NONE,
    }
}

impl Flood {
    fn new(w: &mut World, clients: &[(u32, usize)]) -> Flood {
        let mut surfaces = vec![];
        for (client, count) in clients {
            surfaces.extend((0..*count).map(|_| w.window(*client)));
        }
        Flood {
            surfaces,
            budgets: 10,
        }
    }

    /// All that they can ask for now. The time is such that no rate holds them
    /// back.
    fn ask(&mut self, w: &mut World) {
        w.now += SECOND;
        for s in &self.surfaces {
            let d = w.desk.describe(*s).unwrap();
            for (i, n) in [d.last_change, d.last_change + 1].into_iter().enumerate() {
                let ops = [
                    Op::Remove(n as u32 - i as u32),
                    Op::Create(n as u32, rect(1, self.budgets * CLIENT_BUDGET - 1)),
                ];
                // The first has nothing to remove.
                let ops = if n == 1 { &ops[1..] } else { &ops[..] };
                let _ = w.desk.change(w.now, *s, n, &batch(ops));
            }
            let _ = w
                .desk
                .measure(w.now, *s, d.last_measure + 1, 0, &"x".repeat(1024), None);
        }
        // One is asked for in each turn, and the next one waits.
        for x in [5, 40 * PIXEL] {
            w.desk.point(clicked(x));
        }
    }
}

/// Turns until this holds, with the flood asking before each, and how many
/// turns and frames that took.
fn until(
    w: &mut World,
    flood: &mut Flood,
    most: u64,
    mut holds: impl FnMut(&mut World) -> bool,
) -> (u64, u64) {
    let (turns, frames) = (w.turns, w.frames);
    while !holds(w) {
        flood.ask(w);
        w.turn();
        assert!(
            w.turns - turns <= most,
            "it waits for more than {most} turns"
        );
    }
    (w.turns - turns, w.frames - frames)
}

fn answered<T>(answer: Result<T, Refusal>) -> bool {
    !matches!(answer, Err(Refusal::Checking | Refusal::Later { .. }))
}

/// The two shapes of a flood: many clients with one surface each, and few with
/// many.
fn floods() -> [Vec<(u32, usize)>; 2] {
    let room = MADE - 3;
    let many = (0..room).map(|i| (100 + i as u32, 1)).collect();
    [many, vec![(100, room - 1), (101, 1)]]
}

#[test]
fn a_quiet_client_is_served_among_floods() {
    for clients in floods() {
        let mut w = World::new();
        let mut flood = Flood::new(&mut w, &clients);
        let quiet = w.window(1);
        let shown = [&flood.surfaces[..], &[quiet]].concat();
        w.root(&shown);
        // They are all at it before the quiet one begins.
        until(&mut w, &mut flood, 2_000, |w| w.frames >= 20);
        let others = clients.len() as u64;
        // Each other client may be served once before it, and the window
        // manager.
        let turns = others + 2;
        for n in 1..30 {
            let ops = batch(&[Op::Create(n as u32, rect(1, 1))]);
            w.now += SECOND;
            let number = |w: &World| w.desk.describe(quiet).unwrap().last_change;
            assert_eq!(number(&w), n - 1);
            let now = w.now;
            assert_eq!(w.desk.change(now, quiet, n, &ops), Err(Refusal::Checking));
            until(&mut w, &mut flood, turns, |w| {
                answered(w.desk.change(now, quiet, n, &[]))
            });
            // It is drawn in the frame in which the others before it were, in
            // this one or in one after.
            let frames = others.div_ceil(CLIENTS_A_ROUND as u64) + 1;
            let (_, took) = until(&mut w, &mut flood, (frames + 1) * A_FRAME, |w| {
                w.desk.describe(quiet).unwrap().shown == n
            });
            assert!(took <= frames, "{took} of {frames} frames");
            let asked = w.desk.measure(now, quiet, n, 0, "x", None);
            assert!(asked.is_err());
            until(&mut w, &mut flood, turns, |w| {
                answered(w.desk.measure(now, quiet, n, 0, "", None))
            });
        }
        assert_eq!(w.desk.describe(quiet).unwrap().overruns, 0);
        // The floods are drawn too, all of them.
        for s in &flood.surfaces {
            let d = w.desk.describe(*s).unwrap();
            assert!(w.work(*s) > 0 && d.last_change > 0 && d.last_measure > 0);
        }
    }
}

#[test]
fn the_window_manager_comes_first() {
    for clients in floods() {
        let mut w = World::new();
        let mut flood = Flood::new(&mut w, &clients);
        let pad = w.make(MANAGER, Kind::Pad).unwrap();
        let root = w.root(&flood.surfaces.clone());
        until(&mut w, &mut flood, 2_000, |w| w.frames >= 20);
        let now = w.now + SECOND;
        // It puts its pad on the screen: a check of each, and the frame that
        // is going on, and the next.
        let turns = clients.len() as u64 + 2;
        let place = [Op::Create(999, shows(pad, 0, 0))];
        let _ = w.desk.change(now, root, 2, &batch(&place));
        let draw = [Op::Create(1, rect(1, PAD_BUDGET - 1))];
        let _ = w.desk.change(now, pad, 1, &batch(&draw));
        until(&mut w, &mut flood, 2 * turns, |w| {
            answered(w.desk.change(now, root, 2, &[])) && answered(w.desk.change(now, pad, 1, &[]))
        });
        let (_, frames) = until(&mut w, &mut flood, 3 * A_FRAME, |w| {
            w.desk.describe(pad).unwrap().shown == 1
        });
        assert!(frames <= 2, "{frames}");
        assert_eq!(w.desk.describe(pad).unwrap().overruns, 0);

        // Its own window waits like anybody's, and its root doesn't count as
        // that window's turn.
        let mine = w.window(MANAGER);
        let now = w.now + SECOND;
        let place = [Op::Create(1_000, shows(mine, 0, 0))];
        let _ = w.desk.change(now, root, 3, &batch(&place));
        let frames = clients.len().div_ceil(CLIENTS_A_ROUND) as u64 + 2;
        let mut asked = 2;
        until(&mut w, &mut flood, turns + (frames + 1) * A_FRAME, |w| {
            // The root changes all the time.
            let d = w.desk.describe(root).unwrap();
            if asked < 40 && d.last_change == asked + 1 {
                asked += 1;
            }
            w.pictures.of.get(&mine).is_some_and(|p| p.drawn > 0)
        });
    }
}

/// The log is on the screen a fixed number of rounds later, whatever the clients
/// do, and what a person does over it reaches nobody.
#[test]
fn the_console_waits_for_no_client() {
    for clients in floods() {
        let mut w = World::new();
        let console = w.desk.make_console(common::SMALL).unwrap();
        let mut flood = Flood::new(&mut w, &clients);
        w.root(&[&[console], &flood.surfaces[..]].concat());
        until(&mut w, &mut flood, 2_000, |w| w.frames >= 20);
        for n in 1..10 {
            w.now += SECOND;
            let now = w.now;
            let ops = [Op::Create(n as u32, rect(100, CONSOLE_BUDGET / 10))];
            let _ = w.desk.change(now, console, n, &batch(&ops));
            until(&mut w, &mut flood, clients.len() as u64 + 2, |w| {
                answered(w.desk.change(now, console, n, &[]))
            });
            let (_, frames) = until(&mut w, &mut flood, 3 * A_FRAME, |w| {
                w.desk.describe(console).unwrap().shown == n
            });
            assert!(frames <= 2, "{frames}");
        }
        assert_eq!(w.desk.describe(console).unwrap().overruns, 0);
        w.heard();
        w.desk.point(clicked(1));
        w.rest();
        assert!(!w.heard().iter().any(|t| matches!(t, Told::Clicked(_))));
        assert_eq!(w.reads(console).pull(&mut w.desk, 9).len(), 3, "states");
        // It is hidden as the clients' are.
        assert!(w.studio.shown().any(|s| s == console));
        w.down(F12, "");
        w.rest();
        assert!(!w.studio.shown().any(|s| s == console));
    }
}

/// Keys wait for nothing at all, and a person who presses the attention key
/// has the pad a fixed number of frames later, whatever the clients and the
/// pointer do.
#[test]
fn keys_come_through_a_flood() {
    for clients in floods() {
        let mut w = World::new();
        let mut flood = Flood::new(&mut w, &clients);
        let quiet = w.window(1);
        let pad = w.make(MANAGER, Kind::Pad).unwrap();
        w.root(&[&flood.surfaces[..], &[quiet, pad]].concat());
        w.desk.focus(DM.badge, Some(quiet)).unwrap();
        let mut reader = w.reads(quiet);
        let click = |w: &mut World| {
            for i in 0..2 * POINTS as i32 {
                w.desk.point(clicked(i * 40 * PIXEL));
            }
        };
        until(&mut w, &mut flood, 2_000, |w| w.frames >= 20);
        for round in 0..10 {
            // There before the halves say another word to each other.
            click(&mut w);
            reader.read(&mut w.desk);
            w.types("a");
            let keys = reader.read(&mut w.desk);
            assert_eq!(keys, [Told::Down(97, 0, "a".into()), Told::Up(97, 0)]);

            w.down(F12, "");
            w.up(F12);
            assert_eq!(w.desk.mode(), Mode::Pressed);
            w.desk.focus(DM.badge, Some(pad)).unwrap();
            let entry = Mode::Entry { pad };
            let (_, frames) = until(&mut w, &mut flood, 3 * A_FRAME, |w| {
                click(w);
                w.desk.mode() == entry
            });
            // The frame that goes on, and the first that was begun after.
            assert!(frames <= 2, "{frames} in round {round}");
            w.desk.focus(DM.badge, Some(quiet)).unwrap();
            assert_eq!(w.desk.mode(), Mode::Open);
        }
        // The clicks were told too, to whoever was under them.
        let mut first = w.reads(flood.surfaces[0]);
        let told = first.read(&mut w.desk);
        assert!(told.iter().any(|t| matches!(t, Told::Pointer(..))));
    }
}

/// What each may use of one round, whatever number of surfaces it has.
#[test]
fn a_round_has_budgets() {
    let mut w = World::new();
    let room = MADE - 2;
    let clients = [
        (100, room - 6),
        (101, 1),
        (102, 1),
        (103, 1),
        (104, 1),
        (105, 1),
    ];
    let mut flood = Flood::new(&mut w, &clients);
    // None is done before the test is. A picture that is done waits for the
    // root document, which takes nine rounds here, and its client with it.
    flood.budgets = 400;
    let pad = w.make(MANAGER, Kind::Pad).unwrap();
    let all = [&flood.surfaces[..], &[pad]].concat();
    let root = w.root(&all);
    let slow = |handle| batch(&[Op::Create(handle, rect(1, 9 * ROOT_BUDGET))]);
    let mut last = vec![0; clients.len() + 2];
    let mut total = vec![0; clients.len()];
    let (mut checked, mut before) = (total.clone(), total.clone());
    let mut changes = 1;
    for round in 0..60 {
        // All of them always have something to draw.
        let (turns, rounds) = (w.turns, w.studio.rounds());
        while w.studio.rounds() == rounds {
            flood.ask(&mut w);
            let now = w.now;
            for s in [root, pad] {
                let n = w.next(s);
                if n < 6 && w.desk.change(now, s, n, &slow(1_000 + n as u32)).is_err() {
                    changes += 1;
                }
            }
            w.turn();
            // The first drawing of each empty surface is a turn of its own.
            let more = if round > 10 { 0 } else { MADE as u64 };
            assert!(
                w.turns - turns <= A_FRAME + more,
                "a round goes on for ever"
            );
        }
        let mut work = vec![w.work(root), w.work(pad)];
        let mut surfaces = flood.surfaces.iter();
        for ((_, count), checked) in clients.iter().zip(&mut checked) {
            let its: Vec<_> = surfaces.by_ref().take(*count).collect();
            work.push(its.iter().map(|s| w.work(**s)).sum());
            // A change is a unit, and a text of 1,024 letters is eight.
            let of = its.iter().map(|s| w.desk.describe(**s).unwrap());
            *checked = of.map(|d| d.last_change + 8 * d.last_measure).sum();
        }
        if round == 10 {
            before.clone_from(&checked);
        }
        let used: Vec<u64> = work.iter().zip(&last).map(|(a, b)| a - b).collect();
        last = work;
        assert!(used[0] <= ROOT_BUDGET.into() && used[1] <= PAD_BUDGET.into());
        let of_clients = &used[2..];
        assert!(
            of_clients.iter().all(|u| *u <= CLIENT_BUDGET.into()),
            "{used:?}"
        );
        assert!(of_clients.iter().sum::<u64>() <= CLIENTS_BUDGET.into());
        if round > 10 {
            // Four of the six are drawn in each, to their whole budget.
            let drawn = of_clients.iter().filter(|u| **u > 0).count();
            assert_eq!(drawn, CLIENTS_A_ROUND, "{used:?}");
            for (t, u) in total.iter_mut().zip(of_clients) {
                *t += u;
            }
        }
    }
    assert!(changes > 5);
    // In the long run each has the same, who has 23 surfaces and who has one,
    // with what its checks took.
    for ((t, all), before) in total.iter_mut().zip(&checked).zip(&before) {
        *t += all - before;
    }
    let (least, most) = (total.iter().min().unwrap(), total.iter().max().unwrap());
    assert!(most - least <= u64::from(CLIENT_BUDGET), "{total:?}");
}

/// A surface's changes and its texts to measure take turns, so neither holds
/// up the other, however many follow.
#[test]
fn a_text_has_its_turn_beside_changes() {
    let mut w = World::new();
    let s = w.window(1);
    // How many of each are done.
    let (mut changes, mut texts) = (0, 0);
    let change = |w: &mut World, n: u64| {
        let ops = batch(&[Op::Create(n as u32, rect(1, 1))]);
        w.desk.change(w.now, s, n, &ops)
    };
    let measure = |w: &mut World, n| w.desk.measure(w.now, s, n, 0, "x", None);
    for turn in 1..=40 {
        w.now += SECOND;
        // One of each waits before every turn.
        assert_eq!(change(&mut w, changes + 1), Err(Refusal::Checking));
        assert_eq!(measure(&mut w, texts + 1), Err(Refusal::Checking));
        w.turn();
        changes += u64::from(answered(change(&mut w, changes + 1)));
        texts += u64::from(answered(measure(&mut w, texts + 1)));
        assert_eq!(changes + texts, turn);
        assert!(changes.abs_diff(texts) <= 1, "{changes} and {texts}");
    }
}
