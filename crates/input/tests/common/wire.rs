// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The calls of `aspis.input.source` as octets, written and read by the
//! generated code: what a server gets went through a message.

#![allow(dead_code, reason = "each test uses a part")]

use aspis_input::input::{Input, Output};
use aspis_input::source::{Refusal, Source};
use aspis_interfaces::aspis::input::source::v1::{
    errors::Error,
    methods::{describe, lost, submit},
    types::{Area, Event, Lights, Range, Reason},
};
use idl_rt::view::{Seq, Unknown};
use idl_rt::wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer};

use super::model::{Answer, Kind, Name, Pointing};

/// The most octets of a body in one message of the kernel.
const MESSAGE: usize = 704;

fn message(write: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut octets = [0; MESSAGE];
    let mut writer = Writer::new(&mut octets);
    write(&mut writer).unwrap();
    writer.written().to_vec()
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

fn answer(got: Result<Lights, Refusal>) -> Answer {
    match got {
        Ok(lights) => Answer::Lights(lights.0),
        Err(refusal) => match Error::from(refusal) {
            Error::NotDescribed(_) => Answer::No(1),
            Error::AlreadyDescribed(_) => Answer::No(2),
            Error::BadDevice(_) => Answer::No(3),
            Error::TooManyDevices(_) => Answer::No(4),
            Error::TooFast(detail) => Answer::Wait(detail.retry_after_ms),
            _ => panic!("no such error"),
        },
    }
}

fn read<'a, T>(
    octets: &'a [u8],
    decode: impl FnOnce(&mut Reader<'a>, &mut DecodeCx) -> Result<T, idl_rt::wire::DecodeError>,
) -> T {
    let mut reader = Reader::new(octets);
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let read = decode(&mut reader, &mut cx).unwrap();
    assert!(reader.is_empty());
    cx.finish().unwrap();
    read
}

pub fn describe(
    source: &mut Source,
    input: &mut Input,
    now: u64,
    kind: Kind,
    lights: u8,
) -> Answer {
    let range = |(min, max)| Range { min, max };
    let request = describe::Request {
        keyboard: kind.keyboard,
        pointer: kind.pointing != Pointing::Not,
        lights: Lights(lights),
        area: match kind.pointing {
            Pointing::ToPlaces([x, y]) => Some(Area {
                x: range(x),
                y: range(y),
            }),
            _ => None,
        },
        unknown_: unknown(),
    };
    let octets = message(|w| request.encode(w, &EncodeCx::ANY));
    let request = read(&octets, describe::Request::decode);
    answer(source.describe(input, now, &request))
}

/// A `submit`, as octets.
pub fn submitted(sequence: u64, at: u64, says: &[(Name, i32)]) -> Vec<u8> {
    let events: Vec<Event> = says
        .iter()
        .map(|&((page, usage), value)| Event { page, usage, value })
        .collect();
    let request = submit::Request {
        sequence,
        at,
        events: Seq::from(&events[..]),
        unknown_: unknown(),
    };
    message(|w| request.encode(w, &EncodeCx::ANY))
}

pub fn submit(
    source: &mut Source,
    input: &mut Input,
    now: u64,
    octets: &[u8],
    out: &mut impl FnMut(Output),
) -> Answer {
    let request = read(octets, submit::Request::decode);
    answer(source.submit(input, now, &request, out))
}

pub fn lost(
    source: &mut Source,
    input: &mut Input,
    now: u64,
    sequence: u64,
    out: &mut impl FnMut(Output),
) -> Answer {
    let request = lost::Request {
        sequence,
        reason: Reason::NO_BUFFERS,
        unknown_: unknown(),
    };
    let octets = message(|w| request.encode(w, &EncodeCx::ANY));
    let request = read(&octets, lost::Request::decode);
    answer(source.lost(input, now, &request, out))
}
