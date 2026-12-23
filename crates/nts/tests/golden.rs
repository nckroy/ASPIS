// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! NTP packets that a second implementation made (data/make-golden.py): our
//! questions are the same to the octet, and we read its answers. No server
//! of anybody else has been asked yet.

use std::collections::BTreeMap;

use aspis_nts::ke::Aead;
use aspis_nts::ntp::{self, FRESH, Fresh, Keys, MAX_QUESTION, NotUsed, since_1970};
use aspis_time::Date;

const GOLDEN: &str = include_str!("data/golden.txt");

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    let octet = |i: usize| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(octet).collect()
}

#[test]
fn golden_packets() {
    let text: Vec<&str> = GOLDEN.lines().filter(|l| !l.starts_with('#')).collect();
    let mut cases = 0;
    for case in text.split(|l| l.is_empty()).filter(|c| !c.is_empty()) {
        cases += 1;
        let case: BTreeMap<_, _> = case.iter().map(|l| l.split_once(" = ").unwrap()).collect();
        let number = |name: &str| case[name].parse::<i128>().unwrap();
        let aead = match number("aead") {
            15 => Aead::Siv256,
            17 => Aead::Siv512,
            other => panic!("{other}"),
        };
        let keys = Keys::new(aead, &hex(case["out"]), &hex(case["back"])).unwrap();
        let random = [case["unique"], case["transmit"], case["nonce"]].concat();
        let random: [u8; FRESH] = hex(&random).try_into().unwrap();
        let fresh = Fresh::new(&random);
        let mut out = [0; MAX_QUESTION];
        let len = ntp::question(&keys, &hex(case["cookie"]), &fresh, &mut out).unwrap();
        assert_eq!(out[..len], hex(case["question"]), "case {cases}");

        let answer = hex(case["answer"]);
        let told = ntp::answer(&keys, &fresh, &answer).unwrap();
        let time = since_1970(told.transmit, Date::new(1_797_897_600, 0).unwrap());
        // NTP's fraction was rounded down once, and ours again.
        let off = number("micros") * 1_000 - time;
        assert!((0..=2).contains(&off), "case {cases}: {off}");
        let distance = number("distance") * 1_000_000_000;
        assert_eq!(i128::from(told.distance), (distance + (1 << 17) - 1) >> 17);
        // Somebody else's keys, or our own the wrong way round.
        let other = Keys::new(aead, &hex(case["back"]), &hex(case["out"])).unwrap();
        assert_eq!(ntp::answer(&other, &fresh, &answer), Err(NotUsed::NotOurs));
    }
    assert_eq!(cases, 6);
}
