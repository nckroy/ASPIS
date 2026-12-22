// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Restores: a resume, a new machine, and the pause after either (ADR 0076,
//! rules 9 and 10).

mod common;

use aspis_entropy::{Kind, Refusal, Refused, Signal, State, Waits};
use common::Bench;

const RESEED: Refusal = Refusal::NotYet(Waits::Reseed);

/// Output stops at the next request, until 256 bits that came after the
/// restore. The generation changes at once, and again with the reseed.
#[test]
fn a_resume_stops_all_output_until_a_full_reseed() {
    let mut b = Bench::open();
    b.draw().unwrap();
    b.world.restores += 1;
    assert_eq!(b.draw(), Err(RESEED));
    assert_eq!(
        b.signals(),
        [Signal::Generation(2), Signal::Demand(Kind::VirtioRng)]
    );
    assert_eq!(b.draw_pr(), Err(RESEED));
    let child = b.service.child(0, b.now, &mut b.world);
    assert_eq!(child.err(), Some(RESEED));
    let s = b.status();
    assert_eq!((s.open, s.waits_for), (true, Some(Waits::Reseed)));
    assert_eq!(
        (s.resumes, s.new_machines, s.detects_new_machine),
        (1, 0, false)
    );
    assert_eq!(b.source(Kind::VirtioRng).state, State::Starting);

    assert_eq!(b.fresh(Kind::VirtioRng, 512), Ok(true));
    assert_eq!(b.fresh(Kind::VirtioRng, 512), Ok(true));
    assert_eq!(b.fresh(Kind::VirtioRng, 255), Ok(true));
    assert_eq!(b.draw(), Err(RESEED));
    assert_eq!(b.signals(), []);
    assert_eq!(b.fresh(Kind::VirtioRng, 1), Ok(false));
    assert_eq!(b.signals(), [Signal::Generation(3), Signal::Reseeded]);
    assert!(b.draw().is_ok());
    assert_eq!(b.status().waits_for, None);
}

/// **What a driver sampled before a restore earns nothing after it,** even
/// if it comes only then: two copies of the machine may both hand it in.
#[test]
fn a_submission_sampled_before_a_restore_earns_nothing() {
    let mut b = Bench::open();
    b.now += 60_000;
    b.fresh(Kind::VirtioRng, 200).unwrap();
    // The driver has its next samples in hand.
    let held = b.device.octets(512);
    b.world.restores += 1;
    assert_eq!(b.give(Kind::VirtioRng, 1, &held), Ok(true));
    assert_eq!((b.status().credit, b.status().physical), (0, 0));
    assert_eq!(b.draw(), Err(RESEED));
    // A start-up test in which those samples are half, and 256 bits.
    b.fresh(Kind::VirtioRng, 512).unwrap();
    assert_eq!(b.status().credit, 0);
    b.fresh(Kind::VirtioRng, 255).unwrap();
    assert_eq!(b.draw(), Err(RESEED));
    b.fresh(Kind::VirtioRng, 1).unwrap();
    assert!(b.draw().is_ok());
}

/// The same for every source that earns credit, and before the gate. Jitter
/// earns none, and goes on.
#[test]
fn a_restore_before_the_gate() {
    let mut b = Bench::new();
    for kind in [Kind::VirtioRng, Kind::Rndrrs] {
        b.fresh(kind, 1024).unwrap();
        b.fresh(kind, 190).unwrap();
    }
    b.fresh(Kind::Jitter, 1024).unwrap();
    b.world.restores += 1;
    assert_eq!(b.draw(), Err(Refusal::NotYet(Waits::Gate)));
    assert_eq!(b.status().credit, 0);
    for kind in [Kind::VirtioRng, Kind::Rndrrs] {
        assert_eq!(b.source(kind).state, State::Starting);
    }
    assert_eq!(b.source(Kind::Jitter).state, State::Healthy);
    b.fresh(Kind::Rndrrs, 1024).unwrap();
    b.fresh(Kind::Rndrrs, 383).unwrap();
    assert_eq!(b.draw(), Err(Refusal::NotYet(Waits::Gate)));
    b.signals();
    b.fresh(Kind::Rndrrs, 1).unwrap();
    // The gate opens. Nobody waits for a reseed.
    assert_eq!(b.signals(), [Signal::Generation(2), Signal::Gate]);
}

/// A new machine: the service finds it by the generation ID, mixes that in,
/// and advances the restore eventcount itself. It doesn't take its own
/// advance for a resume.
#[test]
fn a_new_machine_is_no_resume() {
    let mut b = Bench::on(Some([1; 16]));
    b.opens();
    assert!(b.status().detects_new_machine);
    b.world.machine = Some([2; 16]);
    assert_eq!(b.draw(), Err(RESEED));
    assert_eq!(b.signals()[..2], [Signal::Restore, Signal::Generation(2)]);
    assert_eq!(b.world.restores, 1);
    for _ in 0..3 {
        let s = b.status();
        assert_eq!((s.resumes, s.new_machines, s.generation), (0, 1, 2));
    }
    // Both at once are one pause, and count as what they are.
    b.world.machine = Some([3; 16]);
    b.world.restores += 2;
    let s = b.status();
    assert_eq!((s.resumes, s.new_machines, s.generation), (2, 2, 3));
    // An ID that comes or goes is another machine too.
    b.world.machine = None;
    assert_eq!(b.status().new_machines, 3);
}

/// Two copies of one machine differ as soon as they have their IDs, even if
/// their devices give them the same.
#[test]
fn the_new_id_is_mixed_in() {
    let run = |id: u8| {
        let mut b = Bench::on(Some([0; 16]));
        b.opens();
        b.world.machine = Some([id; 16]);
        for _ in 0..3 {
            b.fresh(Kind::VirtioRng, 512).unwrap();
        }
        b.draw().unwrap()
    };
    assert_ne!(run(1), run(2));
    assert_eq!(run(1), run(1));
}

/// Alarms and stops outlast a restore, and a source's stream that goes on
/// isn't one that starts over.
#[test]
fn a_restore_keeps_alarms_and_stops() {
    let mut b = Bench::new();
    b.fresh(Kind::Rndrrs, 512).unwrap();
    b.give(Kind::Rndrrs, 1, &[4; 41]).unwrap();
    b.fresh(Kind::VirtioRng, 512).unwrap();
    for x in 0..3 {
        b.give(Kind::VirtioRng, 1, &[x; 41]).unwrap();
    }
    b.world.restores += 1;
    let s = b.source(Kind::Rndrrs);
    assert_eq!((s.state, s.alarms), (State::Starting, 1));
    assert_eq!(b.fresh(Kind::VirtioRng, 512), Err(Refused::Stopped));
    for _ in 0..3 {
        b.fresh(Kind::Rndrrs, 512).unwrap();
    }
    assert!(b.draw().is_ok());
}

/// A second restore during the pause drops what came for the first.
#[test]
fn a_restore_during_a_pause() {
    let mut b = Bench::open();
    b.world.restores += 1;
    b.fresh(Kind::VirtioRng, 1024).unwrap();
    b.fresh(Kind::VirtioRng, 200).unwrap();
    b.world.restores += 1;
    b.fresh(Kind::VirtioRng, 56).unwrap();
    assert_eq!(b.draw(), Err(RESEED));
    assert_eq!(b.status().credit, 0);
    for _ in 0..2 {
        b.fresh(Kind::VirtioRng, 512).unwrap();
    }
    b.signals();
    b.fresh(Kind::VirtioRng, 256).unwrap();
    assert_eq!(b.signals().last(), Some(&Signal::Reseeded));
    assert!(b.draw().is_ok());
}

/// A client that waits for physical entropy when a restore comes waits on:
/// first for the reseed, and then for bits of its own.
#[test]
fn a_physical_request_over_a_restore() {
    let mut b = Bench::open();
    let physical = Err(Refusal::NotYet(Waits::Physical));
    assert_eq!(b.draw_pr(), physical);
    b.fresh(Kind::VirtioRng, 256).unwrap();
    b.world.restores += 1;
    assert_eq!(b.draw_pr(), Err(RESEED));
    b.fresh(Kind::VirtioRng, 1024).unwrap();
    // The pause takes the first 256 bits, and more is wanted.
    assert_eq!(b.fresh(Kind::VirtioRng, 256), Ok(true));
    assert_eq!(b.draw_pr(), physical);
    b.signals();
    assert_eq!(b.fresh(Kind::VirtioRng, 256), Ok(false));
    assert_eq!(b.signals(), [Signal::Physical]);
    assert!(b.draw_pr().is_ok());
}
