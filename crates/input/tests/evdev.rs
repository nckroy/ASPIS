// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The way from Linux's codes to usages, against an independent table, and
//! the reader of a virtio device's events (VIRTIO 1.4, section 5.8).

use std::collections::BTreeSet;

use aspis_input::evdev::{GROUP, IGNORED, Meaning, Read, Reader, meaning};
use aspis_input::usage::{Event, Usage, axes, keys};

const SYN: u16 = 0;
const KEY: u16 = 1;
const REL: u16 = 2;
const ABS: u16 = 3;

/// The table of keycodemapdb: Linux's code, and the number on the page
/// Keyboard/Keypad.
fn theirs() -> BTreeSet<(u16, u16)> {
    include_str!("data/linux-usb.csv")
        .lines()
        .skip(1)
        .map(|line| {
            let (code, usage) = line.split_once(',').unwrap();
            (code.parse().unwrap(), usage.parse().unwrap())
        })
        .collect()
}

/// What theirs has and ours doesn't: HID Usage Tables 1.7 is the standard.
const THEIRS_ALONE: &[(u16, u16, &str)] = &[
    (43, 0x32, "one code for two keys: ours is 0x31"),
    // 0xE8 to 0xFFFF are reserved in the standard. Some keyboards of one
    // maker used them for media keys.
    (113, 0xef, "reserved: ours is 0x7F"),
    (114, 0xee, "reserved: ours is 0x81"),
    (115, 0xed, "reserved: ours is 0x80"),
    (128, 0xf3, "reserved: ours is 0x78"),
    (136, 0xf4, "reserved: ours is 0x7E"),
    (140, 0xfb, "reserved"),
    (142, 0xf8, "reserved"),
    (150, 0xf0, "reserved"),
    (152, 0xf9, "reserved"),
    (158, 0xf1, "reserved"),
    (159, 0xf2, "reserved"),
    (161, 0xec, "reserved"),
    (163, 0xeb, "reserved"),
    (164, 0xe8, "reserved"),
    (165, 0xea, "reserved"),
    (166, 0xe9, "reserved"),
    (173, 0xfa, "reserved"),
    (176, 0xf7, "reserved"),
    (177, 0xf5, "reserved"),
    (178, 0xf6, "reserved"),
];

/// What ours has and theirs doesn't: the standard has a key of that name.
const OURS_ALONE: &[(u16, u16, &str)] = &[
    (118, 0xd7, "Keypad +/-"),
    (130, 0xa3, "Keyboard CrSel/Props"),
    (222, 0x99, "Keyboard Alternate Erase"),
    (223, 0x9b, "Keyboard Cancel"),
];

#[test]
fn each_key_has_the_usage_that_an_independent_table_gives_it() {
    let theirs = theirs();
    assert_eq!(theirs.len(), 168);
    let ours: BTreeSet<(u16, u16)> = (0..=0xff)
        .filter_map(|code| match meaning(KEY, code) {
            Meaning::Usage(usage) => {
                assert!(usage.is_key(), "code {code} is no key of the standard");
                Some((code, usage.id()))
            }
            _ => None,
        })
        .collect();
    let named = |list: &[(u16, u16, &str)]| -> BTreeSet<(u16, u16)> {
        list.iter().map(|&(code, usage, _)| (code, usage)).collect()
    };
    let only_theirs: BTreeSet<_> = theirs.difference(&ours).copied().collect();
    let only_ours: BTreeSet<_> = ours.difference(&theirs).copied().collect();
    assert_eq!(only_theirs, named(THEIRS_ALONE));
    assert_eq!(only_ours, named(OURS_ALONE));
    // No two codes are one key: a second one could lift what the first holds.
    let usages: BTreeSet<u16> = ours.iter().map(|&(_, usage)| usage).collect();
    assert_eq!(usages.len(), ours.len());
}

#[test]
fn buttons_and_axes_have_their_usages() {
    for (at, code) in (0x110..=0x117).enumerate() {
        let button = Usage::button(u8::try_from(at + 1).unwrap());
        assert!(button.is_button());
        assert_eq!(meaning(KEY, code), Meaning::Usage(button));
    }
    for kind in [REL, ABS] {
        assert_eq!(meaning(kind, 0), Meaning::Usage(axes::X));
        assert_eq!(meaning(kind, 1), Meaning::Usage(axes::Y));
    }
    assert_eq!(meaning(REL, 8), Meaning::Usage(axes::WHEEL));
}

/// Each code that Linux has room for has a usage, or stands in one row of the
/// ignored ones, and never both.
#[test]
fn no_code_is_forgotten() {
    let mut all: Vec<(u16, u16)> = vec![(SYN, 1), (SYN, 2)];
    all.extend((0..=0x2ff).map(|code| (KEY, code)));
    all.extend((0..=0x0f).map(|code| (REL, code)));
    all.extend((0..=0x3f).map(|code| (ABS, code)));
    for kind in [0x04, 0x05, 0x11, 0x12, 0x14, 0x15, 0x16, 0x17] {
        all.extend([(kind, 0), (kind, 7), (kind, u16::MAX)]);
    }
    for (kind, code) in all {
        let rows = IGNORED
            .iter()
            .filter(|row| row.kind == kind && (row.first..=row.last).contains(&code))
            .count();
        match meaning(kind, code) {
            Meaning::Usage(_) => assert_eq!(rows, 0, "type {kind}, code {code:#x}"),
            Meaning::Ignored(why) => {
                assert_eq!(rows, 1, "type {kind}, code {code:#x}");
                assert!(!why.is_empty());
            }
            Meaning::Unknown => panic!("type {kind}, code {code:#x} is unknown"),
        }
    }
    for row in IGNORED {
        assert!(row.first <= row.last);
    }
    // And past those there is nothing.
    for (kind, code) in [(KEY, 0x300), (REL, 0x10), (ABS, 0x40), (0x06, 0), (0x1f, 0)] {
        assert_eq!(meaning(kind, code), Meaning::Unknown);
    }
}

/// What QEMU 11.1.3's keyboard, tablet and mouse say that they send, and what
/// they send without saying so.
#[test]
fn qemu_s_devices_send_nothing_unknown() {
    let keyboard = (1..232).map(|code| (KEY, code));
    let buttons = [0x110, 0x111, 0x112, 0x113, 0x114, 0x14a, 0x150, 0x151].map(|code| (KEY, code));
    let axes = [(REL, 0), (REL, 1), (REL, 8), (ABS, 0), (ABS, 1)];
    for (kind, code) in keyboard.chain(buttons).chain(axes) {
        assert_ne!(
            meaning(kind, code),
            Meaning::Unknown,
            "type {kind}, code {code:#x}"
        );
    }
}

fn octets(kind: u16, code: u16, value: i32) -> [u8; 8] {
    let mut octets = [0; 8];
    octets[..2].copy_from_slice(&kind.to_le_bytes());
    octets[2..4].copy_from_slice(&code.to_le_bytes());
    octets[4..].copy_from_slice(&value.to_le_bytes());
    octets
}

fn end() -> [u8; 8] {
    octets(SYN, 0, 0)
}

#[test]
fn an_event_is_little_endian() {
    let mut reader = Reader::new(true);
    assert_eq!(
        reader.read(&[3, 0, 0, 0, 0x01, 0x02, 0x03, 0x84]),
        Read::More
    );
    assert_eq!(reader.read(&[1, 0, 0x10, 0x01, 1, 0, 0, 0]), Read::More);
    assert_eq!(reader.group(), [], "the group isn't whole");
    assert_eq!(reader.read(&[0; 8]), Read::Group);
    assert_eq!(
        reader.group(),
        [
            Event::new(axes::X, i32::from_be_bytes([0x84, 0x03, 0x02, 0x01])),
            Event::new(Usage::button(1), 1),
        ]
    );
}

#[test]
fn a_group_holds_what_has_a_meaning() {
    let mut reader = Reader::new(false);
    // A scan code, a key, a time stamp, a key's repeat by the device, a value
    // that no key has, and an unknown type.
    for event in [
        octets(4, 4, 0x70004),
        octets(KEY, 30, 1),
        octets(4, 5, 12),
        octets(KEY, 48, 2),
        octets(KEY, 46, 3),
        octets(KEY, 46, -1),
        octets(0x1e, 1, 1),
    ] {
        assert_eq!(reader.read(&event), Read::More);
    }
    assert_eq!(reader.read(&end()), Read::Group);
    assert_eq!(
        reader.group(),
        [Event::new(keys::A, 1), Event::new(keys::B, 2)]
    );
    // An empty group, and nothing of the one before in it.
    assert_eq!(reader.read(&end()), Read::Group);
    assert_eq!(reader.group(), []);
}

#[test]
fn positions_and_movements_are_never_mixed_up() {
    let both = [
        octets(ABS, 0, 100),
        octets(REL, 0, 5),
        octets(ABS, 1, 200),
        octets(REL, 1, 6),
        octets(REL, 8, -1),
    ];
    for (absolute, x, y) in [(true, 100, 200), (false, 5, 6)] {
        let mut reader = Reader::new(absolute);
        for event in &both {
            reader.read(event);
        }
        assert_eq!(reader.read(&end()), Read::Group);
        assert_eq!(
            reader.group(),
            [
                Event::new(axes::X, x),
                Event::new(axes::Y, y),
                Event::new(axes::WHEEL, -1),
            ]
        );
    }
}

#[test]
fn a_group_that_the_device_calls_incomplete_is_lost() {
    let mut reader = Reader::new(false);
    reader.read(&octets(KEY, 30, 1));
    assert_eq!(reader.read(&octets(SYN, 3, 0)), Read::More);
    assert_eq!(reader.read(&octets(KEY, 48, 1)), Read::More);
    assert_eq!(reader.read(&end()), Read::Lost);
    assert_eq!(reader.group(), []);
    // The next one counts again.
    reader.read(&octets(KEY, 46, 1));
    assert_eq!(reader.read(&end()), Read::Group);
    assert_eq!(reader.group(), [Event::new(keys::C, 1)]);
}

#[test]
fn a_group_that_is_too_long_is_lost() {
    // Ignored events take buffers too, so they count.
    for (events, said) in [
        (GROUP - 1, Read::Group),
        (GROUP, Read::Lost),
        (1000, Read::Lost),
    ] {
        for event in [octets(KEY, 30, 1), octets(4, 4, 1)] {
            let mut reader = Reader::new(false);
            for _ in 0..events {
                assert_eq!(reader.read(&event), Read::More);
            }
            assert_eq!(reader.read(&end()), said, "{events} events");
            reader.read(&octets(KEY, 46, 1));
            assert_eq!(reader.read(&end()), Read::Group);
            assert_eq!(reader.group(), [Event::new(keys::C, 1)]);
        }
    }
}

#[test]
fn a_wiped_reader_starts_anew() {
    let mut reader = Reader::new(false);
    reader.read(&octets(KEY, 30, 1));
    reader.wipe();
    reader.read(&octets(KEY, 48, 1));
    assert_eq!(reader.read(&end()), Read::Group);
    assert_eq!(reader.group(), [Event::new(keys::B, 1)]);
    reader.wipe();
    assert_eq!(reader.group(), []);
}

/// The end of a group that was given up doesn't make a group of the rest.
#[test]
fn a_group_that_is_given_up_is_lost() {
    let mut reader = Reader::new(false);
    reader.read(&octets(KEY, 30, 1));
    assert!(reader.is_open() && !reader.is_empty());
    reader.give_up();
    assert!(reader.is_open() && reader.is_empty());
    assert_eq!(reader.read(&octets(KEY, 48, 1)), Read::More);
    assert!(reader.is_empty());
    assert_eq!(reader.read(&end()), Read::Lost);
    assert!(!reader.is_open());
    // Between two groups there is nothing to give up, and the next one counts.
    for next in [keys::B, keys::C] {
        reader.give_up();
        assert!(!reader.is_open() && reader.is_empty());
        reader.read(&octets(KEY, if next == keys::B { 48 } else { 46 }, 1));
        assert_eq!(reader.read(&end()), Read::Group);
        assert_eq!(reader.group(), [Event::new(next, 1)]);
    }
}

/// A group that doesn't count isn't kept until its end, which may never come.
#[test]
fn what_does_not_count_is_not_kept() {
    for last in [octets(SYN, 3, 0), octets(KEY, 30, 1)] {
        let mut reader = Reader::new(false);
        for _ in 0..GROUP {
            reader.read(&octets(KEY, 30, 1));
        }
        assert!(!reader.is_empty());
        reader.read(&last);
        assert!(reader.is_open() && reader.is_empty());
    }
}
