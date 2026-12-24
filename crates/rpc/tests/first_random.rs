// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of first calls (C36; ADR 0095) over a network that loses,
//! delays, repeats and reorders.
//!
//! In each, a node without a certificate goes on trying until it has its
//! answer, at a CA whose peer calls it all the while, sometimes beside a
//! stranger that does as it likes. `SEED` runs one seed, and prints what
//! happens. `KSCHED_RUNS_SCALE` multiplies the runs.

mod callers;

use aspis_quic::config::transport;
use aspis_quic::quinn_proto::Dir;
use aspis_rpc::calls::first::NoFirst;
use aspis_rpc::calls::limits::{FIRST_ANSWER, FIRST_REQUEST};
use aspis_rpc::peers::Stage;
use aspis_rpc::peers::limits::{FIRST_CALL, SECOND};
use callers::nodes::stand_in::StandIn;
use callers::nodes::{BAD, MS, Real, Rng, Sort, World, address, golden, lock};
use callers::office::{answer_to, request_of};
use callers::{ECHO, Town, body_of, who};

const CA: usize = 0;
const PEER: usize = 1;
const NEW: usize = 2;
const G: u32 = 1;

fn runs(count: u64) -> std::ops::Range<u64> {
    if let Ok(seed) = std::env::var("SEED") {
        let seed = seed.parse().expect("a number");
        return seed..seed + 1;
    }
    let scale = std::env::var("KSCHED_RUNS_SCALE");
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("a number"));
    0..count * scale
}

/// Mostly short, and sometimes as long as it may be.
fn length(rng: &mut Rng, most: usize) -> usize {
    match rng.below(10) {
        0 => most,
        1..4 => rng.below(most as u64) as usize,
        _ => rng.below(4_000) as usize,
    }
}

fn run<S: Sort>(seed: u64) {
    let mut rng = Rng::new(seed ^ 0xF1);
    let mut net = World::<S>::pair(seed);
    net.add(who(NEW));
    net.credentials(NEW, false);
    net.trace = std::env::var("SEED").is_ok();
    if rng.percent(30) {
        net.introduce(CA, NEW);
    }
    let mut town = Town::of(net, 3);
    town.echo(CA, 1);
    let office = town.office(CA);
    let slow = [0, 200, 3_000, 12_000][rng.below(4) as usize];
    office.borrow_mut().takes = (1 + rng.below(slow + 1)) * MS;
    town.net.hold(CA, PEER);
    let known = town.node(PEER, 1, CA);
    let known = town.bound(known, ECHO);
    let with_stranger = rng.percent(40);
    if with_stranger {
        town.net.add_raw(&BAD, transport());
    }
    // The network is bad for a while, and then good.
    town.net.loss = rng.below(26);
    town.net.repeats = rng.below(31);
    town.net.latency = (MS, (1 + rng.below(150)) * MS);
    let good = town.now() + (20 + rng.below(60)) * SECOND;
    let end = good + 500 * SECOND;

    let body = {
        let len = length(&mut rng, FIRST_REQUEST as usize);
        let asks = length(&mut rng, FIRST_ANSWER as usize) as u32;
        request_of(&mut rng, len, asks)
    };
    let three = ["node.cer", "rpc-ca.cer", "root.cer"].map(golden);
    let to = town.place(CA);
    let (mut tries, mut calls, mut waits) = (0, Vec::new(), None);
    let mut signed = None;
    let mut quiet = 0;
    let answer = loop {
        let now = town.now();
        assert!(now < end, "seed {seed}: no answer after {tries} tries");
        if now >= good {
            (town.net.loss, town.net.repeats) = (0, 0);
        }
        // It never has more than one, whoever else is there.
        let first = |t: &Town<S>, side| {
            let links = t.net.links(side);
            links.iter().filter(|l| l.stage == Stage::First).count()
        };
        assert!(first(&town, CA) <= 1 && first(&town, NEW) <= 1);
        if with_stranger && now >= quiet && now < good {
            quiet = now + rng.below(8_000) * MS;
            let says: Vec<u8> = (0..rng.below(80)).map(|_| rng.next() as u8).collect();
            let (dials, ends) = (rng.percent(40), rng.percent(50));
            let dir = if rng.percent(80) { Dir::Bi } else { Dir::Uni };
            town.net.raw(0, |r, now| {
                if dials || r.lost.is_some() || r.connection.is_none() {
                    r.dial_first(now, address(CA as u16));
                } else if r.connected {
                    r.may_say(dir, &says, ends);
                }
            });
        }
        // Few at once, or the peer's own node says that there are too many.
        let open = calls.iter().filter(|c| town.waits(**c)).count();
        if rng.percent(3) && calls.len() < 40 && open < 3 {
            let call = town.call(known, 2, Some(100 * SECOND), &body_of(50, 200));
            calls.push(call);
        }
        let got = match (waits, signed) {
            (Some(until), _) if now < until => Err(NoFirst::NotYet),
            (_, None) => match town.first_chain(NEW, G, to) {
                Ok(shown) => {
                    assert!(shown.iter().eq(three.iter()), "seed {seed}");
                    // It judges them, and a key signs.
                    signed = Some(now + rng.below(11_000) * MS);
                    waits = signed;
                    Err(NoFirst::NotYet)
                }
                Err(no) => Err(no),
            },
            (_, Some(_)) => town.first_call(NEW, G, &body),
        };
        match got {
            Ok((failed, answer)) => {
                if !failed {
                    break answer;
                }
                // The CA had no more time. The next one is another.
                signed = None;
                waits = Some(now + SECOND);
                tries += 1;
            }
            Err(NoFirst::NotYet) => {}
            Err(NoFirst::Over(why)) => {
                assert!(!why.is_over_a_certificate(), "seed {seed}: {why:?}");
                signed = None;
                waits = Some(now + (1 + rng.below(5)) * SECOND);
                tries += 1;
            }
            Err(no) => panic!("seed {seed}: {no:?}"),
        }
        let next = town.now() + (1 + rng.below(400)) * MS;
        town.step(next);
    };
    assert!(answer == answer_to(&body), "seed {seed}: another answer");
    // Whatever reached the CA was what this node said, and each at most once
    // on a connection.
    let office = office.borrow();
    assert!(
        office.got.iter().all(|(got, _)| *got == body),
        "seed {seed}"
    );
    assert!((1..=tries + 1).contains(&office.got.len()), "seed {seed}");
    drop(office);
    // Every call of the known peer was answered, and its session stands.
    (town.net.loss, town.net.repeats) = (0, 0);
    for call in calls {
        let got = town.wait(call).got;
        assert!(got.body == body_of(200, 0), "seed {seed}: {got:?}");
    }
    town.end_first(NEW, G);
    town.run_for(FIRST_CALL + 40 * SECOND);
    assert!(town.net.is_one(CA, PEER), "seed {seed}");
    for side in [CA, NEW] {
        assert_eq!(town.sides[side].calls.held().first, [0, 0], "seed {seed}");
        let links = town.net.links(side);
        assert!(links.iter().all(|l| l.stage != Stage::First), "seed {seed}");
    }
}

#[test]
fn a_node_gets_its_answer_over_a_bad_network() {
    for seed in runs(200) {
        run::<StandIn>(seed);
    }
}

#[test]
fn it_does_so_with_the_real_tls() {
    let _one = lock();
    for seed in runs(6) {
        run::<Real>(seed);
    }
}
