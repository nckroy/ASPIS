// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bad frame raises its own counter, and every counter has a frame.

use std::collections::BTreeSet;

use aspis_net::{
    Counters, Dropped, receive,
    testing::{LOCAL, bad_frames, good_frames, repair},
};

#[test]
fn each_bad_frame_raises_its_counter() {
    let mut counters = Counters::new();
    let mut reached = BTreeSet::new();
    let frames = bad_frames();
    assert!(frames.len() >= 60, "{}", frames.len());
    for (name, frame, why) in &frames {
        let got = receive(frame, &LOCAL);
        assert_eq!(got, Err(*why), "{name}");
        let before = counters.get(*why);
        counters.add(*why);
        assert_eq!(counters.get(*why), before + 1);
        reached.insert(*why);
    }
    let all: BTreeSet<_> = Dropped::ALL.iter().copied().collect();
    let missing: Vec<_> = all.difference(&reached).collect();
    assert!(missing.is_empty(), "no frame for {missing:?}");
    let total: u32 = counters.iter().map(|(_, n)| n).sum();
    assert_eq!(total as usize, frames.len());
}

#[test]
fn names_are_unique_and_in_order() {
    let names: BTreeSet<_> = Dropped::ALL.iter().map(|d| d.name()).collect();
    assert_eq!(names.len(), Dropped::ALL.len());
    for (i, why) in Dropped::ALL.iter().enumerate() {
        assert_eq!(*why as usize, i, "{}", why.name());
    }
}

/// A good frame cut at any length is dropped, unless only padding is gone,
/// and one with any bit changed never panics. With its checksum made right
/// again it doesn't either.
#[test]
fn near_misses_are_safe() {
    for (name, frame) in good_frames() {
        let taken = receive(&frame, &LOCAL);
        assert!(taken.is_ok(), "{name}: {taken:?}");
        let length = 54 + usize::from(u16::from_be_bytes([frame[18], frame[19]]));
        for cut in 0..length {
            assert!(
                receive(&frame[..cut], &LOCAL).is_err(),
                "{name} cut at {cut}"
            );
        }
        for bit in 0..8 * frame.len() {
            let mut changed = frame.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            let _ = receive(&changed, &LOCAL);
            repair(&mut changed);
            let _ = receive(&changed, &LOCAL);
        }
    }
}
