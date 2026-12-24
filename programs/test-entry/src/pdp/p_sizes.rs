// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The largest question, about the largest tree (the boot test `pdp-sizes`).
//! The stand-in has the same tree twice, and holds back the last page of the
//! second one, so that the decision point has nearly two of them while it
//! answers. How much that takes the decision point says itself
//! (`std-programs/pdp/src/peaks.rs`).

use aspis_interfaces::aspis::pdp::v1::types::Fault;

use super::{
    Asker, By, Method, No, Orders, REQUEST, WAIT_MS,
    largest::{LARGEST, Question, SMALL},
    now,
};
use crate::{Process, sleep_ms, stay};

/// The octets that a request may have, with its header. The largest question's
/// has less.
const BUF: usize = 24 << 10;

/// How long after its last answer the decision point has said what it took.
const SAID_MS: u64 = 3_000;

type Client<'p> = Asker<'p, BUF>;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let p = &mut *p;
    let mut asker: Client<'_> = Asker::new(p, ("searcher", &["decide"]));
    let mut orders = Orders(None);
    let Some(room) = REQUEST.take() else {
        panic!("somebody has the room for requests");
    };
    let mut text = Text { room, length: 0 };
    p.ready();

    orders.serve(p, 1);
    let ms = is_read(p, &mut asker, 1);
    say!(p, "the first tree after {ms} ms");
    largest(p, &mut asker, &mut text, "alone");

    orders.hold_back(p, 2);
    let what = "with all but a page of the next tree";
    largest(p, &mut asker, &mut text, what);
    largest(p, &mut asker, &mut text, "the same again");

    orders.serve(p, 2);
    let ms = is_read(p, &mut asker, 2);
    say!(p, "the next tree after {ms} ms");
    let (ms, end) = ask(p, &mut asker, &mut text);
    say!(p, "and its largest question: {ms} ms, {end}");
    sleep_ms(SAID_MS);
    say!(p, "all of it was as it should be");
    stay()
}

/// Waits until a small question has an answer from a tree of this epoch, and
/// says how long that took.
fn is_read<'p>(p: &Process<'p, '_>, asker: &mut Client<'p>, epoch: u64) -> u64 {
    let mut room = [0; 1_024];
    let mut text = Text {
        room: &mut room,
        length: 0,
    };
    let question = Question {
        from: epoch,
        ..SMALL
    };
    text.write(&question);
    until(p, asker, text.as_str(), 100).0
}

fn largest<'p>(p: &Process<'p, '_>, asker: &mut Client<'p>, text: &mut Text<'_>, what: &str) {
    let (ms, end) = ask(p, asker, text);
    say!(p, "the largest question, {what}: {ms} ms, {end}");
}

fn ask<'p>(
    p: &Process<'p, '_>,
    asker: &mut Client<'p>,
    text: &mut Text<'_>,
) -> (u64, &'static str) {
    text.write(&LARGEST);
    until(p, asker, text.as_str(), 1_000)
}

/// Asks again and again until there is an answer: a denial, or that the
/// question takes too long, on a slow machine. Says how many milliseconds went
/// by, and which it was. Those of the largest question are its last call's.
fn until<'p>(
    p: &Process<'p, '_>,
    asker: &mut Client<'p>,
    text: &str,
    pause_ms: u64,
) -> (u64, &'static str) {
    let ms = |from: u64| (now() - from) * 1_000 / p.caller.timing.counts(1_000_000_000);
    let (by, first) = (By::ms(WAIT_MS), now());
    loop {
        let began = now();
        let answer = asker.once(p, Method::One, text, |answer| {
            assert!(answer.contains("\"decision\":false"), "a permit");
        });
        let from = if pause_ms < 1_000 { first } else { began };
        match answer {
            Ok(()) => return (ms(from), "deny"),
            Err((No::Bad(Fault::LIMIT), _)) => return (ms(from), "over its time"),
            Err((No::Stale | No::Overloaded, _)) => {}
            Err((no, _)) => panic!("the question: {no:?}"),
        }
        assert!(!by.is_over(), "no answer in {WAIT_MS} ms");
        sleep_ms(pause_ms);
    }
}

/// A request that is being written.
struct Text<'t> {
    room: &'t mut [u8],
    length: usize,
}

impl Text<'_> {
    fn write(&mut self, question: &Question) {
        self.length = 0;
        if question.write(self).is_err() {
            panic!("a request longer than {}", self.room.len());
        }
    }

    fn as_str(&self) -> &str {
        let octets = self.room.get(..self.length).unwrap_or_default();
        core::str::from_utf8(octets).unwrap_or_default()
    }
}

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, more: &str) -> core::fmt::Result {
        let end = self.length + more.len();
        let to = self.room.get_mut(self.length..end);
        to.ok_or(core::fmt::Error)?.copy_from_slice(more.as_bytes());
        self.length = end;
        Ok(())
    }
}
