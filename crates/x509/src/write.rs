// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's DER writer (ADR 0083, rule 2). It builds from the inside out:
//! each function takes finished octets. It shares nothing with the decoder,
//! which reads everything written here before it leaves the crate.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use aspis_crypto::composite::SIGNATURE_LEN;

use crate::UnixTime;
use crate::oid::{COMPOSITE, Oid};

/// INTEGER's tag.
pub(crate) const INTEGER: u8 = 0x02;
/// BIT STRING's tag.
const BIT_STRING: u8 = 0x03;
/// OCTET STRING's tag.
pub(crate) const OCTET_STRING: u8 = 0x04;
/// OBJECT IDENTIFIER's tag.
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;
/// UTF8String's tag.
pub(crate) const UTF8_STRING: u8 = 0x0c;
/// IA5String's tag.
pub(crate) const IA5_STRING: u8 = 0x16;
/// UTCTime's tag.
const UTC_TIME: u8 = 0x17;
/// GeneralizedTime's tag.
const GENERALIZED_TIME: u8 = 0x18;
/// SEQUENCE's tag.
pub(crate) const SEQUENCE: u8 = 0x30;
/// SET's tag.
pub(crate) const SET: u8 = 0x31;

/// The tag of a field `[number]` whose value is one octet string.
pub(crate) const fn context(number: u8) -> u8 {
    0x80 | number
}

/// The tag of a field `[number]` whose value is made of elements.
pub(crate) const fn context_constructed(number: u8) -> u8 {
    0xa0 | number
}

/// An element with this tag, whose value is `parts` one after another.
pub(crate) fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(len + 10);
    out.push(tag);
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let octets = len.to_be_bytes();
            let zeros = octets.iter().take_while(|&&o| o == 0).count();
            // At most 8 octets of length.
            out.push(0x80 | (octets.len() - zeros) as u8);
            out.extend(octets.iter().skip(zeros));
        }
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// A SEQUENCE of `parts`.
pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    element(SEQUENCE, parts)
}

/// An OBJECT IDENTIFIER.
pub(crate) fn oid(oid: &Oid) -> Vec<u8> {
    element(OBJECT_IDENTIFIER, &[oid.as_bytes()])
}

/// A non-negative INTEGER, in its shortest form.
pub(crate) fn integer(value: u64) -> Vec<u8> {
    let octets = value.to_be_bytes();
    // All but the last octet may go, while what is left stays positive.
    let mut content = octets.as_slice();
    while let [0, rest @ ..] = content
        && !rest.is_empty()
    {
        content = rest;
    }
    let sign: &[u8] = match content {
        [first, ..] if first & 0x80 != 0 => &[0],
        _ => &[],
    };
    element(INTEGER, &[sign, content])
}

/// A BIT STRING of whole octets.
fn bit_string(octets: &[u8]) -> Vec<u8> {
    element(BIT_STRING, &[&[0], octets])
}

/// The AlgorithmIdentifier of the realm's one algorithm, with no parameters
/// (RFC 10073, section 5.1).
pub(crate) fn algorithm() -> Vec<u8> {
    sequence(&[&oid(&COMPOSITE)])
}

/// The SubjectPublicKeyInfo of the composite key with these octets.
pub(crate) fn key_info(key: &[u8]) -> Vec<u8> {
    sequence(&[&algorithm(), &bit_string(key)])
}

/// What a certificate, a request and a CRL all are: the signed `content`,
/// the algorithm, and the signature.
pub(crate) fn signed(content: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
    sequence(&[content, &algorithm(), &bit_string(signature)])
}

/// One extension. DER leaves out a criticality that is false.
pub(crate) fn extension(id: &Oid, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[0x01, 0x01, 0xff] } else { &[] };
    sequence(&[&oid(id), critical, &element(OCTET_STRING, &[value])])
}

/// A Time: UTCTime through the year 2049, and GeneralizedTime from then on
/// (RFC 5280, section 4.1.2.5).
pub(crate) fn time(time: UnixTime) -> Vec<u8> {
    let (year, rest) = civil(time);
    if year < 2050 {
        let text = format!("{:02}{rest}", year % 100);
        element(UTC_TIME, &[text.as_bytes()])
    } else {
        let text = format!("{year:04}{rest}");
        element(GENERALIZED_TIME, &[text.as_bytes()])
    }
}

/// The year of `time`, and the text of the rest: month, day, hour, minute,
/// second and `Z`.
fn civil(time: UnixTime) -> (i64, String) {
    // A UnixTime is from 1970 to 9999, so nothing here is negative or
    // overflows.
    let seconds = time.seconds();
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // Counted from 0000-03-01, so that a leap day ends its year. 400 years
    // are 146,097 days.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    // From March, five months are always 153 days.
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next_year) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    let year = era * 400 + year + next_year;
    let (hour, minute, second) = (second / 3_600, second / 60 % 60, second % 60);
    let rest = format!("{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    (year, rest)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use der::{Decode, Encode};
    use x509_cert::time::Time;

    #[test]
    fn a_time_reads_back() {
        let check = |seconds: i64| {
            let time = UnixTime::new(seconds).unwrap();
            let der = super::time(time);
            let read = Time::from_der(&der).unwrap();
            assert_eq!(UnixTime::from_decoded(&read), Ok(time), "{seconds}");
        };
        // Every 5th day and some seconds of each, to the end of 9999.
        for day in (0..=2_932_896i64).step_by(5) {
            check(day * 86_400 + day * 7_919 % 86_400);
        }
        // Each end of each day around the changes of form, century and leap
        // year: 1972, 2000, 2050, 2100, 2400.
        for day in [789, 11_016, 29_219, 47_540, 157_113] {
            for day in day - 3..=day + 3 {
                check(day * 86_400);
                check(day * 86_400 + 86_399);
            }
        }
        check(UnixTime::MAX.seconds());
    }

    #[test]
    fn the_form_of_a_time_changes_in_2050() {
        let time = |seconds| super::time(UnixTime::new(seconds).unwrap());
        assert_eq!(time(0), b"\x17\x0d700101000000Z");
        assert_eq!(time(2_524_607_999), b"\x17\x0d491231235959Z");
        assert_eq!(time(2_524_608_000), b"\x18\x0f20500101000000Z");
        assert_eq!(time(951_782_400), b"\x17\x0d000229000000Z");
    }

    #[test]
    fn an_integer_is_in_its_shortest_form() {
        let samples = (0..64).flat_map(|bit| {
            let power = 1u64 << bit;
            [power - 1, power, power + 1]
        });
        for value in samples.chain([u64::MAX]) {
            assert_eq!(integer(value), value.to_der().unwrap(), "{value}");
        }
        assert_eq!(integer(0), [2, 1, 0]);
        assert_eq!(integer(128), [2, 2, 0, 0x80]);
    }

    #[test]
    fn a_length_is_in_its_shortest_form() {
        for (len, header) in [
            (0, &[4, 0][..]),
            (127, &[4, 127]),
            (128, &[4, 0x81, 128]),
            (255, &[4, 0x81, 255]),
            (256, &[4, 0x82, 1, 0]),
            (65_535, &[4, 0x82, 0xff, 0xff]),
            (65_536, &[4, 0x83, 1, 0, 0]),
        ] {
            let der = element(OCTET_STRING, &[&alloc::vec![7; len]]);
            assert!(der.starts_with(header), "{len}");
            assert_eq!(der.len(), header.len() + len);
        }
    }
}
