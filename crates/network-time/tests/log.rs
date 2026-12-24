// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lines of the program's log.

use aspis_network_time::Line;
use aspis_nts::choice::Agreed;
use aspis_nts::dns::NoAddress;
use aspis_nts::ke::BadAnswer;
use aspis_nts::ntp::{Kiss, Unfit};
use aspis_nts::round::{Broken, NotTaken, Note, Why};
use aspis_nts::tcp::End;
use aspis_public_cert::Error as BadCertificate;
use aspis_public_cert::servers::SERVERS;
use aspis_random::Error as NoRandom;
use aspis_time::Date;
use aspis_time::clock::NotAgreed;

/// This many seconds after 1970, as the line about a time that was taken has
/// it.
fn civil(seconds: i128) -> String {
    let nanos = seconds * 1_000_000_000;
    let agreed = Agreed {
        earliest: nanos,
        latest: nanos,
        at: 0,
    };
    let line = Line::Round(Note::Taken { number: 1, agreed }, &SERVERS).to_string();
    let (_, date) = line.split_once("): ").unwrap();
    date.strip_suffix(", give or take 0 ms")
        .unwrap()
        .to_string()
}

#[test]
fn dates() {
    for (seconds, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_399, "2000-02-28T23:59:59Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (951_868_800, "2000-03-01T00:00:00Z"),
        (1_798_027_200, "2026-12-23T12:00:00Z"),
        (2_085_978_496, "2036-02-07T06:28:16Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
    ] {
        assert_eq!(civil(seconds), text);
    }
    // Each day for 200 years is the one after the day before.
    let mut last = [2000, 1, 1];
    for day in 10_957i128..84_000 {
        let text = civil(day * 86_400);
        let parts = text[..10].split('-').map(|n| n.parse::<u32>().unwrap());
        let now: Vec<u32> = parts.collect();
        let [year, month, day] = last;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let length = match month {
            2 => 28 + u32::from(leap),
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if text != "2000-01-01T00:00:00Z" {
            last = match (month, day) {
                (12, 31) => [year + 1, 1, 1],
                _ if day == length => [year, month + 1, 1],
                _ => [year, month, day + 1],
            };
        }
        assert_eq!(now, last);
    }
}

/// Each line names the server and says why, in few words, on one line.
#[test]
fn every_line() {
    let certificate = Broken::Certificate(BadCertificate::Signature);
    let floor = Date::from_nanos(1_798_027_200_000_000_000).unwrap();
    let whys = [
        Why::NoAddress(NoAddress::NotOurs),
        Why::NoAddress(NoAddress::Malformed),
        Why::NoAddress(NoAddress::Refused(3)),
        Why::NoAddress(NoAddress::None),
        Why::Tcp(End::Closed),
        Why::Tcp(End::Refused),
        Why::Tcp(End::Reset),
        Why::Tcp(End::TimedOut),
        Why::Tcp(End::TooMuch),
        Why::Tcp(End::Aborted),
        Why::NoWay,
        Why::Tls(certificate),
        Why::Tls(Broken::Protocol),
        Why::Keys(BadAnswer::Malformed),
        Why::Keys(BadAnswer::TooLong),
        Why::Keys(BadAnswer::Error(1)),
        Why::Keys(BadAnswer::Warning(1)),
        Why::Keys(BadAnswer::Critical(9)),
        Why::Keys(BadAnswer::NoProtocol),
        Why::Keys(BadAnswer::NoCipher),
        Why::Keys(BadAnswer::NoCookie),
        Why::Keys(BadAnswer::BadServer),
        Why::Unfit(Unfit::Kiss(Kiss::Deny)),
        Why::Unfit(Unfit::Kiss(Kiss::Rate)),
        Why::Unfit(Unfit::NotSet),
        Why::Unfit(Unfit::Stratum(16)),
        Why::Unfit(Unfit::Far),
        Why::Unfit(Unfit::Slow),
        Why::Unfit(Unfit::Certificate),
        Why::NoTime,
        Why::Slow,
    ];
    let failed = |why| Note::Failed { server: 2, why };
    let refused = |why| Note::Refused(NotTaken::Refused(why));
    let nanos = floor.as_nanos();
    let agreed = Agreed {
        earliest: nanos - 40_000_000,
        latest: nanos + 40_000_000,
        at: 1,
    };
    let mut notes: Vec<Note> = whys.map(failed).into();
    notes.extend([Kiss::Deny, Kiss::Rate].map(|kiss| Note::Kissed { server: 2, kiss }));
    notes.extend(
        [
            NotAgreed::Loading,
            NotAgreed::BadMoment,
            NotAgreed::TooWide,
            NotAgreed::ClockMoved,
            NotAgreed::BeforeFloor(floor),
            NotAgreed::FarAhead(floor),
            NotAgreed::PersonDiffers,
        ]
        .map(refused),
    );
    notes.extend([
        Note::Wrong { server: 2 },
        Note::Taken { number: 4, agreed },
        Note::Refused(NotTaken::Gone),
        Note::TooOld,
        Note::NoAnswer,
        Note::Disagree,
        Note::OneRoot,
        Note::Over,
    ]);
    let mut lines: Vec<_> = notes.iter().map(|n| Line::Round(*n, &SERVERS)).collect();
    lines.extend([true, false].map(Line::Network));
    lines.extend([true, false].map(Line::Time));
    lines.extend([Line::Off, Line::BadSetting, Line::Random, Line::Restored]);
    lines.push(Line::NoRandom(NoRandom::Late));
    let mut texts: Vec<_> = lines.iter().map(|l| format!("{l}")).collect();
    for (text, note) in texts.iter().zip(&notes) {
        let of_one = matches!(
            note,
            Note::Failed { .. } | Note::Kissed { .. } | Note::Wrong { .. }
        );
        assert_eq!(text.contains("any.time.nl"), of_one, "{text}");
    }
    for text in &texts {
        assert!(text.len() < 200 && text.is_ascii(), "{text}");
        assert!(!text.contains('\n') && !text.ends_with('.'), "{text}");
    }
    let taken = "the servers agree, and the clock is set (number 4): \
                 2026-12-23T12:00:00Z, give or take 40 ms";
    assert!(texts.iter().any(|t| t == taken));
    let kiss = "no time from any.time.nl (SIDN Labs, Netherlands): it wants no more \
                questions: it isn't asked again";
    assert!(texts.iter().any(|t| t == kiss));
    // Only an answer to another question reads like one that is broken.
    let all = texts.len();
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), all - 1);
    let nobody = Line::Round(Note::Wrong { server: 9 }, &SERVERS).to_string();
    assert!(nobody.starts_with("server 9 gave"));
}
