// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs: logins and logouts, pads that open and close, programs that crash,
//! hang, never get ready or don't go, a kernel and a dm that refuse, lost answers,
//! and new runs of dm and of the process manager. The model checks at every call
//! what must always hold ([`common`]), and at the end of each run everything is
//! there again.
//!
//! `KSCHED_RUNS_SCALE` multiplies the number of runs.

mod common;

use std::collections::BTreeMap;

use aspis_process_manager::{limits::PROGRAMS, outside::Line};
use common::{GOOD, Node};

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.map_or(1, |s| s.parse::<u64>().unwrap())
}

fn happens(node: &mut Node, reached: &mut BTreeMap<&'static str, u32>) {
    let mut add = |what| *reached.entry(what).or_default() += 1;
    let w = &mut node.w;
    match w.rng.below(40) {
        0..=3 if !w.dm.is_in => {
            let pads = w.rng.below(6) as usize;
            w.log_in(pads);
            add("login");
        }
        0 | 1 => {
            w.log_out();
            add("logout");
            if w.rng.one_in(2) {
                // Before the process manager heard of it.
                w.log_in(1);
                add("the next login at once");
            }
        }
        2..=7 if w.dm.is_in && w.dm.pads.len() < 6 => w.open_pad(),
        8..=11 if !w.dm.pads.is_empty() => {
            let nth = w.rng.below(w.dm.pads.len() as u64) as usize;
            w.close_pad(nth);
            add("a closed pad");
        }
        12 => w.is_full ^= true,
        13 => w.dm_is_silent ^= true,
        14 => w.ender_hangs ^= true,
        15 => w.is_damaged = w.rng.one_in(3),
        16 if w.rng.one_in(3) => {
            node.starts_again(false);
            add("a new process manager");
        }
        17 if w.rng.one_in(3) => {
            // dm goes first, and the process manager ends by itself.
            (w.dm.session, w.session) = (0, 0);
            w.dm.is_in = false;
            w.dm.pads.clear();
            w.dm.has_news = true;
            (w.ender_hangs, w.dm_is_silent) = (false, false);
            node.run(20_000);
            assert!(node.m.is_over() && node.m.is_cleared() && node.w.is_clear());
            node.starts_again(true);
            add("a new dm");
        }
        18 if w.rng.one_in(3) => w.now += w.rng.below(100_000),
        _ => {}
    }
}

#[test]
fn whatever_happens_seeded() {
    let mut reached = BTreeMap::new();
    let mut lines = BTreeMap::new();
    for seed in 0..runs(400) {
        let mut node = Node::new(seed);
        node.w.chance = true;
        node.w.trouble = [0, 0, 4, 12][(seed % 4) as usize];
        for _ in 0..120 {
            happens(&mut node, &mut reached);
            // The threads in any order, and some time.
            for _ in 0..node.w.rng.below(6) {
                match node.w.rng.one_in(2) {
                    true => node.first(),
                    false => drop(node.second()),
                }
            }
            if node.w.rng.one_in(2) {
                let ms = [10, 500, 30_000][node.w.rng.below(3) as usize];
                node.run(ms);
            }
        }

        // All is well from now on. Whatever there was, each pad gets its program.
        let w = &mut node.w;
        (w.trouble, w.chance, w.next) = (0, false, vec![GOOD]);
        (w.is_full, w.is_damaged, w.dm_is_silent, w.ender_hangs) = (false, false, false, false);
        for job in w.jobs.iter_mut().flatten() {
            (job.does.ends, job.does.is_deaf) = (None, false);
        }
        if !w.dm.is_in {
            w.log_in(3);
        }
        node.run(200_000);
        let pads = node.w.dm.pads.len();
        assert_eq!(node.w.with_pads(), pads.min(PROGRAMS), "seed {seed}");
        assert!(node.w.running().all(|j| j.number == node.w.dm.number));
        assert!(node.w.logins.iter().flatten().count() <= 1);

        // And with the logout all of it goes.
        node.w.log_out();
        node.first();
        assert_eq!(node.w.running().count(), 0, "seed {seed}");
        node.run(1_000);
        assert!(node.w.is_clear() && node.m.is_cleared(), "seed {seed}");
        assert_eq!(node.at, None, "seed {seed}: it sleeps");
        let free = common::Given::Free;
        assert!(node.w.dm.places.iter().all(|p| *p == (free, false)));
        for line in &node.w.lines {
            *lines.entry(*line).or_insert(0u32) += 1;
        }
    }
    println!("{reached:?}\n{lines:?}");
    for what in [
        "login",
        "logout",
        "the next login at once",
        "a closed pad",
        "a new dm",
        "a new process manager",
    ] {
        assert!(reached.get(what).is_some_and(|n| *n > 20), "{what}");
    }
    for line in Line::ALL {
        assert!(lines.get(&line).is_some_and(|n| *n > 20), "{line:?}");
    }
}
