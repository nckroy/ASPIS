// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Event records, built by hand from the layouts in Arm IHI 0070 H.a, 7.3.

use aspis_ksmmu::event::{Event, Kind};

/// A record's words: the event number in 7:0 and the stream in 63:32, with
/// every bit the kernel doesn't read set, but `RnW`, bit 99.
fn record(number: u8, sid: u32, read: bool, address: u64) -> [u64; 4] {
    [
        (sid as u64) << 32 | 0xffff_ff00 | number as u64,
        !(1 << 35) | (read as u64) << 35,
        address,
        u64::MAX,
    ]
}

#[test]
fn a_write_to_an_unmapped_address() {
    // F_TRANSLATION, stream 0x18, a write: the other words as QEMU leaves
    // them, S2 0 and CLASS 0b10 in 105:104.
    let e = Event::decode([0x0000_0018_0000_0010, 0x0000_0200_0000_0000, 0x10_1234, 0]);
    assert_eq!(
        e,
        Event {
            kind: Kind::Translation,
            sid: 0x18,
            write: Some(true),
            address: Some(0x10_1234),
        }
    );
    // The same, read: RnW is bit 35 of the second word.
    let e = Event::decode([0x0000_0018_0000_0010, 0x0000_0208_0000_0000, 0x10_1234, 0]);
    assert_eq!(e.write, Some(false));
}

#[test]
fn a_stream_with_no_entry() {
    // C_BAD_STE says nothing of the access, so nothing is claimed.
    let e = Event::decode(record(0x04, 0x18, true, 0xdead_beef));
    assert_eq!(
        e,
        Event {
            kind: Kind::BadStreamEntry,
            sid: 0x18,
            write: None,
            address: None,
        }
    );
}

#[test]
fn each_records_fields() {
    // Every event of 7.3 that is no implementation's own: whether its
    // record holds InputAddr and RnW, InputAddr[63:12] only, or neither.
    let table = [
        (0x01, Kind::UnsupportedTransaction, 'a'),
        (0x02, Kind::BadStreamId, '-'),
        (0x03, Kind::StreamEntryFetch, '-'),
        (0x04, Kind::BadStreamEntry, '-'),
        (0x05, Kind::TranslationRequest, 'p'),
        (0x06, Kind::StreamDisabled, '-'),
        (0x07, Kind::AlreadyTranslated, 'a'),
        (0x08, Kind::BadSubstreamId, '-'),
        (0x09, Kind::ContextFetch, '-'),
        (0x0a, Kind::BadContext, '-'),
        (0x0b, Kind::WalkAbort, 'a'),
        (0x10, Kind::Translation, 'a'),
        (0x11, Kind::AddressSize, 'a'),
        (0x12, Kind::AccessFlag, 'a'),
        (0x13, Kind::Permission, 'a'),
        (0x20, Kind::TlbConflict, 'a'),
        (0x21, Kind::ConfigurationConflict, '-'),
        (0x24, Kind::PageRequest, 'p'),
        (0x25, Kind::Other(0x25), '-'),
        (0x26, Kind::Other(0x26), '-'),
        (0xe0, Kind::Other(0xe0), '-'),
    ];
    let address = 0xffff_1234_5678_9abc;
    for (n, kind, has) in table {
        for read in [false, true] {
            let e = Event::decode(record(n, u32::MAX, read, address));
            assert_eq!((e.kind, e.sid), (kind, u32::MAX));
            assert_eq!(e.write, (has == 'a').then_some(!read), "{n:#x}");
            let want = match has {
                'a' => Some(address),
                'p' => Some(0xffff_1234_5678_9000),
                _ => None,
            };
            assert_eq!(e.address, want, "{n:#x}");
        }
    }
}

#[test]
fn every_number_round_trips() {
    for n in 0..=255 {
        assert_eq!(Kind::from_number(n).number(), n);
    }
}
