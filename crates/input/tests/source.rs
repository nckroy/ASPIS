// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What becomes of a driver's calls, case by case, and what a flood of them
//! costs, in counted work. `tests/sessions.rs` has everything at once.

mod common;

use aspis_input::input::{Input, MOST_HELD, OUTPUTS_PER_EVENT, Output};
use aspis_input::keys::SOURCES;
use aspis_input::source::{
    BATCH, BURST, CALL, CALLS_PER_SECOND, EVENTS_PER_SECOND, PER_SECOND, Source,
};
use common::model::{AXIS, Answer, BUTTON, KEY, Kind, MS, Name, Out, Pointing, SECOND};
use common::plain::plain;
use common::wire;

const KEYBOARD: Kind = Kind {
    keyboard: true,
    pointing: Pointing::Not,
};
const MOUSE: Kind = Kind {
    keyboard: false,
    pointing: Pointing::BySteps,
};

const A: Name = (KEY, 0x04);
const SHIFT: Name = (KEY, 0xe1);
const CAPS: Name = (KEY, 0x39);
const X: Name = (AXIS, 0x30);
const Y: Name = (AXIS, 0x31);
const WHEEL: Name = (AXIS, 0x38);

const ALL: u8 = 7;
/// Num Lock is on when a node starts.
const NUM: Answer = Answer::Lights(1);
const NOT_DESCRIBED: Answer = Answer::No(1);
const ALREADY_DESCRIBED: Answer = Answer::No(2);
const BAD_DEVICE: Answer = Answer::No(3);
const TOO_MANY_DEVICES: Answer = Answer::No(4);

/// The server, with one driver.
struct Desk {
    input: Input,
    source: Source,
    session: u64,
    now: u64,
    out: Vec<Out>,
}

impl Desk {
    fn new(kind: Kind) -> Desk {
        let mut desk = Desk {
            input: Input::new(1000, 1000),
            source: Source::new(),
            session: 1,
            now: 0,
            out: Vec::new(),
        };
        assert_eq!(desk.describe(kind, ALL), NUM);
        desk
    }

    fn describe(&mut self, kind: Kind, lights: u8) -> Answer {
        let mut out = |output: Output| self.out.push(plain(&output));
        wire::describe(
            &mut self.source,
            &mut self.input,
            self.now,
            self.session,
            kind,
            lights,
            &mut out,
        )
    }

    fn submit(&mut self, number: u64, says: &[(Name, i32)]) -> Answer {
        let octets = wire::submitted(number, 0, says);
        let mut out = |output: Output| self.out.push(plain(&output));
        wire::submit(
            &mut self.source,
            &mut self.input,
            self.now,
            self.session,
            &octets,
            &mut out,
        )
    }

    fn lost(&mut self, number: u64) -> Answer {
        let mut out = |output: Output| self.out.push(plain(&output));
        wire::lost(
            &mut self.source,
            &mut self.input,
            self.now,
            self.session,
            number,
            &mut out,
        )
    }

    /// The session ends, and the driver has a new one.
    fn end(&mut self) {
        self.ends(self.session);
        self.session += 1;
    }

    /// The server hears that this session ended.
    fn ends(&mut self, session: u64) {
        let mut out = |output: Output| self.out.push(plain(&output));
        self.source
            .end(&mut self.input, self.now, session, &mut out);
    }

    /// A call of another session than the one there is now.
    fn of<T>(&mut self, session: u64, call: impl FnOnce(&mut Desk) -> T) -> T {
        let now = std::mem::replace(&mut self.session, session);
        let got = call(self);
        self.session = now;
        got
    }

    /// What came out since the last time.
    fn gave(&mut self) -> Vec<Out> {
        std::mem::take(&mut self.out)
    }
}

fn down(key: Name, modifiers: u8, text: &str) -> Out {
    Out::Down(key, modifiers, text.into(), false)
}

#[test]
fn a_batch_with_the_next_number_is_taken() {
    let mut desk = Desk::new(KEYBOARD);
    assert_eq!(desk.submit(1, &[(SHIFT, 1), (A, 1)]), NUM);
    assert_eq!(desk.submit(2, &[(A, 0)]), NUM);
    let gave = [down(SHIFT, 2, ""), down(A, 2, "A"), Out::Up(A, 2, false)];
    assert_eq!(desk.gave(), gave);
    // One without events takes its number too.
    assert_eq!(desk.submit(3, &[]), NUM);
    assert_eq!(desk.submit(4, &[(SHIFT, 0)]), NUM);
    assert_eq!(desk.gave(), [Out::Up(SHIFT, 0, false)]);
}

#[test]
fn an_old_number_changes_nothing_and_is_answered() {
    let mut desk = Desk::new(KEYBOARD);
    assert_eq!(desk.submit(0, &[(A, 1)]), NUM);
    assert_eq!(desk.gave(), []);
    desk.submit(1, &[(A, 1)]);
    desk.submit(2, &[(A, 0), (SHIFT, 1)]);
    desk.gave();
    // Doubled, and late.
    for number in [2, 1, 0] {
        assert_eq!(desk.submit(number, &[(A, 1)]), NUM);
        assert_eq!(desk.lost(number), NUM);
    }
    assert_eq!(desk.gave(), []);
}

#[test]
fn a_gap_lifts_everything_and_then_counts() {
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(1, &[(SHIFT, 1), (A, 1)]);
    desk.gave();
    desk.now = 2 * SECOND + 1;
    // The second one, with the ups, got lost.
    assert_eq!(desk.submit(3, &[(A, 1), (A, 0)]), NUM);
    let gave = [
        Out::Up(SHIFT, 0, false),
        Out::Up(A, 0, false),
        Out::Lost,
        down(A, 0, "a"),
        Out::Up(A, 0, false),
    ];
    assert_eq!(desk.gave(), gave);
    // It comes after all.
    assert_eq!(desk.submit(2, &[(SHIFT, 0), (SHIFT, 1)]), NUM);
    assert_eq!(desk.gave(), []);
    // The first number of all is 1.
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(2, &[(A, 1)]);
    assert_eq!(desk.gave(), [Out::Lost, down(A, 0, "a")]);
}

#[test]
fn a_lost_lifts_once_with_a_gap_before_it_or_not() {
    for number in [2, 9] {
        let mut desk = Desk::new(KEYBOARD);
        desk.submit(1, &[(A, 1)]);
        desk.gave();
        assert_eq!(desk.lost(number), NUM);
        assert_eq!(desk.gave(), [Out::Up(A, 0, false), Out::Lost]);
        assert_eq!(desk.submit(number, &[(A, 1)]), NUM);
        assert_eq!(desk.gave(), [], "the number is used");
        desk.now = 2 * SECOND + 1;
        desk.submit(number + 1, &[(A, 1)]);
        assert_eq!(desk.gave(), [down(A, 0, "a")]);
    }
}

#[test]
fn the_last_number_of_all_makes_a_driver_mute() {
    let mut desk = Desk::new(KEYBOARD);
    assert_eq!(desk.submit(u64::MAX, &[(A, 1)]), NUM);
    desk.gave();
    for number in [u64::MAX, u64::MAX - 1, 0, 1, 2] {
        assert_eq!(desk.submit(number, &[(A, 0), (SHIFT, 1)]), NUM);
    }
    assert_eq!(desk.gave(), []);
    // What it held goes up like that of every silent one.
    desk.now = 30 * SECOND;
    desk.input.due(desk.now, &mut |output| {
        assert_eq!(plain(&output), Out::Up(A, 0, false));
    });
    assert_eq!(desk.input.next(), None);
    // The session can end.
    desk.end();
    assert_eq!(desk.describe(KEYBOARD, ALL), NUM);
    desk.submit(1, &[(A, 1)]);
    assert_eq!(desk.gave(), [Out::Lost, down(A, 0, "a")]);
}

#[test]
fn describe_comes_first_and_once() {
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(1, &[(A, 1)]);
    assert_eq!(desk.describe(MOUSE, 0), ALREADY_DESCRIBED);
    desk.submit(2, &[(X, 5), (A, 0)]);
    assert_eq!(desk.gave(), [down(A, 0, "a"), Out::Up(A, 0, false)]);
    desk.end();
    assert_eq!(desk.submit(1, &[(A, 1)]), NOT_DESCRIBED);
    assert_eq!(desk.lost(1), NOT_DESCRIBED);
    assert_eq!(desk.gave(), []);
    // What was refused has used no number.
    assert_eq!(desk.describe(KEYBOARD, ALL), NUM);
    desk.submit(1, &[(A, 1)]);
    assert_eq!(desk.gave(), [Out::Lost, down(A, 0, "a")]);
}

#[test]
fn a_session_that_ends_lifts_all_and_frees_the_place() {
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(1, &[(SHIFT, 1), (A, 1)]);
    desk.gave();
    desk.end();
    let ups = [Out::Up(SHIFT, 0, false), Out::Up(A, 0, false)];
    assert_eq!(desk.gave(), ups);
    // Only what the host may repeat is still known, for a while.
    assert_eq!(desk.input.next(), Some(30 * SECOND));
    desk.input
        .due(30 * SECOND, &mut |_| panic!("without a word"));
    assert_eq!(desk.input.next(), None);
    desk.end();
    assert_eq!(desk.gave(), [], "there is nothing left to end");
    // For ever, as far as places go.
    for _ in 0..100 {
        desk.now += SECOND;
        assert_eq!(desk.describe(KEYBOARD, ALL), NUM);
        desk.end();
    }
}

/// The driver has a new session before the server hears that the old one ended.
#[test]
fn an_old_session_that_ends_late_leaves_the_new_one_alone() {
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(1, &[(SHIFT, 1), (A, 1)]);
    desk.gave();
    desk.session = 2;
    assert_eq!(desk.submit(1, &[]), NOT_DESCRIBED);
    assert_eq!(desk.gave(), []);
    // Its `describe` ends the old one.
    assert_eq!(desk.describe(KEYBOARD, ALL), NUM);
    let gave = [Out::Up(SHIFT, 0, false), Out::Up(A, 0, false), Out::Lost];
    assert_eq!(desk.gave(), gave);
    assert_eq!(desk.submit(1, &[(SHIFT, 1)]), NUM);
    assert_eq!(desk.gave(), [down(SHIFT, 2, "")]);
    // Now it ends, twice, and one that never was.
    for session in [1, 1, 0] {
        desk.ends(session);
        assert_eq!(desk.gave(), []);
    }
    assert_eq!(desk.submit(2, &[(SHIFT, 0)]), NUM);
    assert_eq!(desk.gave(), [Out::Up(SHIFT, 0, false)]);
}

#[test]
fn a_late_call_of_an_old_session_changes_nothing() {
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(1, &[]);
    desk.end();
    let late = |desk: &mut Desk| {
        for number in [2, 5000] {
            let got = desk.of(1, |desk| desk.submit(number, &[(A, 1)]));
            assert_eq!(got, NOT_DESCRIBED);
            assert_eq!(desk.of(1, |desk| desk.lost(number)), NOT_DESCRIBED);
        }
        let got = desk.of(1, |desk| desk.describe(MOUSE, 0));
        assert_eq!(got, ALREADY_DESCRIBED);
    };
    // Before the new one's `describe` and after it.
    late(&mut desk);
    assert_eq!(desk.gave(), []);
    assert_eq!(desk.describe(KEYBOARD, ALL), NUM);
    assert_eq!(desk.gave(), [Out::Lost]);
    late(&mut desk);
    assert_eq!(desk.gave(), []);
    // The new one's numbers are its own.
    assert_eq!(desk.submit(1, &[(A, 1)]), NUM);
    assert_eq!(desk.gave(), [down(A, 0, "a")]);
}

/// Somebody types a passphrase, and the driver ends in the middle of it. The
/// new one needn't say that letters are missing.
#[test]
fn a_keyboard_that_is_back_tells_clients_that_keys_are_missing() {
    let mut desk = Desk::new(KEYBOARD);
    assert_eq!(desk.gave(), [], "nothing was before the first session");
    desk.submit(1, &[(A, 1), (A, 0)]);
    desk.gave();
    desk.end();
    assert_eq!(desk.gave(), [], "an end alone isn't a loss");
    // A session without a `describe`, and one that is refused.
    desk.end();
    let nothing = Kind {
        keyboard: false,
        ..KEYBOARD
    };
    assert_eq!(desk.describe(nothing, 0), BAD_DEVICE);
    assert_eq!(desk.gave(), []);
    assert_eq!(desk.describe(KEYBOARD, ALL), NUM);
    assert_eq!(desk.gave(), [Out::Lost]);
    assert_eq!(desk.submit(1, &[(A, 1)]), NUM);
    assert_eq!(desk.gave(), [down(A, 0, "a")]);
    // The host goes on repeating the A over the next one's start.
    desk.end();
    desk.describe(KEYBOARD, ALL);
    assert_eq!(desk.gave(), [Out::Up(A, 0, false), Out::Lost]);
    desk.submit(1, &[(A, 1)]);
    assert_eq!(desk.gave(), []);
    // A mouse empties no field.
    let mut desk = Desk::new(MOUSE);
    desk.end();
    desk.describe(MOUSE, ALL);
    assert_eq!(desk.gave(), []);
}

#[test]
fn a_device_that_cannot_be_is_refused() {
    let mut desk = Desk::new(KEYBOARD);
    desk.end();
    let area = |x, y| Kind {
        keyboard: true,
        pointing: Pointing::ToPlaces([x, y]),
    };
    let nothing = Kind {
        keyboard: false,
        ..KEYBOARD
    };
    let good = (0, 1);
    for bad in [
        nothing,
        area((0, 0), good),
        area(good, (5, 5)),
        area((i32::MAX, i32::MIN), good),
        area(good, (1, 0)),
    ] {
        assert_eq!(desk.describe(bad, ALL), BAD_DEVICE, "{bad:?}");
    }
    let whole = (i32::MIN, i32::MAX);
    assert_eq!(desk.describe(area(whole, good), ALL), NUM);
    assert_eq!(desk.gave(), [Out::Lost]);
    // Outside its own range, and at both ends.
    desk.submit(1, &[(X, i32::MIN), (Y, i32::MIN)]);
    desk.submit(2, &[(X, i32::MAX), (Y, i32::MAX)]);
    assert_eq!(desk.gave(), [Out::Moved(0, 0), Out::Moved(999, 999)]);
    // An area without a pointer can't be written with `Kind`.
    use aspis_interfaces::aspis::input::source::v1::{methods::describe, types};
    let mut desk = Desk::new(KEYBOARD);
    desk.end();
    let range = types::Range { min: 0, max: 1 };
    let request = describe::Request {
        keyboard: true,
        pointer: false,
        lights: types::Lights(0),
        area: Some(types::Area {
            x: range.clone(),
            y: range,
        }),
        unknown_: Default::default(),
    };
    let got = desk
        .source
        .describe(&mut desk.input, 0, 2, &request, &mut |_| {});
    assert_eq!(got, Err(aspis_input::source::Refusal::BadDevice));
}

#[test]
fn there_are_only_so_many_places() {
    let mut desk = Desk::new(KEYBOARD);
    let mut more: Vec<Source> = (1..SOURCES).map(|_| Source::new()).collect();
    for source in &mut more {
        let got = wire::describe(source, &mut desk.input, 0, 1, MOUSE, 0, &mut |_| {});
        assert_eq!(got, Answer::Lights(0));
    }
    let mut late = Source::new();
    let describe = |late: &mut Source, input: &mut Input| {
        wire::describe(late, input, 0, 1, KEYBOARD, 0, &mut |_| {})
    };
    assert_eq!(describe(&mut late, &mut desk.input), TOO_MANY_DEVICES);
    // It can try again.
    desk.end();
    assert_eq!(describe(&mut late, &mut desk.input), Answer::Lights(0));
}

#[test]
fn each_answer_has_the_lights_that_the_device_has() {
    let mut desk = Desk::new(KEYBOARD);
    let caps = [(CAPS, 1), (CAPS, 0)];
    assert_eq!(desk.submit(1, &caps), Answer::Lights(3));
    // Another keyboard, without a light for Num Lock, and with some that
    // nobody knows.
    let mut other = Source::new();
    let quiet = &mut |_| {};
    let lights = 0b1111_0110;
    let got = wire::describe(&mut other, &mut desk.input, 0, 1, KEYBOARD, lights, quiet);
    assert_eq!(got, Answer::Lights(2));
    let octets = wire::submitted(1, 0, &caps);
    let got = wire::submit(&mut other, &mut desk.input, 0, 1, &octets, quiet);
    assert_eq!(got, Answer::Lights(0));
    // The first one learns of it with its next call, also with an old number.
    assert_eq!(desk.submit(1, &[]), NUM);
    assert_eq!(desk.lost(1), NUM);
    let scroll = (KEY, 0x47);
    assert_eq!(desk.submit(2, &[(scroll, 1)]), Answer::Lights(5));
}

#[test]
fn moves_in_one_batch_are_joined() {
    let mut desk = Desk::new(MOUSE);
    desk.submit(1, &[(X, 1), (Y, 1)].repeat(16));
    assert_eq!(desk.gave(), [Out::Moved(516, 516)]);
}

/// Pushes as much as `one` has, over and over, for as long as `time`. Gives
/// how many calls and events were taken.
fn push(desk: &mut Desk, time: u64, step: u64, one: &[(Name, i32)]) -> (u64, u64) {
    let (mut calls, mut events, mut number) = (0, 0, 0);
    let end = desk.now + time;
    while desk.now < end {
        match desk.submit(number + 1, one) {
            Answer::Wait(ms) => assert!(ms > 0),
            Answer::Lights(_) => {
                number += 1;
                calls += 1;
                events += one.len() as u64;
            }
            answer => panic!("{answer:?}"),
        }
        desk.now += step;
    }
    (calls, events)
}

/// The stated bound: calls and events a second, outputs for each batch, and
/// the size of the state. A driver that floods costs no more, in counted
/// work.
#[test]
fn a_flood_costs_what_is_stated() {
    assert_eq!((CALLS_PER_SECOND, EVENTS_PER_SECOND), (1_562, 10_000));
    let seconds = 10;
    // A call each 10 microseconds: 100,000 a second. The first `describe`
    // cost a call too.
    let step = 10_000;
    let full: Vec<(Name, i32)> = (0..BATCH / 2)
        .flat_map(|_| [((BUTTON, 1), 1), ((BUTTON, 1), 0)])
        .collect();
    let mut desk = Desk::new(MOUSE);
    let (calls, events) = push(&mut desk, seconds * SECOND, step, &full);
    let most = BURST + seconds * PER_SECOND;
    assert!(events <= BURST + seconds * EVENTS_PER_SECOND, "{events}");
    assert!(events + CALL * (calls + 1) <= most);
    assert!(
        events >= seconds * EVENTS_PER_SECOND - 32,
        "nor less: {events}"
    );
    let outputs = desk.gave().len() as u64;
    assert_eq!(outputs, events, "a down or an up for each");
    // Empty ones, as many as there can be.
    let mut desk = Desk::new(MOUSE);
    let (calls, _) = push(&mut desk, seconds * SECOND, step, &[]);
    assert!(calls <= BURST / CALL + seconds * CALLS_PER_SECOND + 5);
    assert!(calls >= seconds * CALLS_PER_SECOND, "nor fewer: {calls}");
    assert_eq!(desk.gave(), []);
    // The worst batch: 32 turns of the wheel, each at another place, after a
    // gap that lifts all.
    let mut desk = Desk::new(MOUSE);
    let hold: Vec<(Name, i32)> = (1..=8).map(|button| ((BUTTON, button), 1)).collect();
    desk.submit(1, &hold);
    desk.gave();
    desk.submit(3, &[(X, 1), (WHEEL, 1)].repeat(16));
    let worst = desk.gave().len();
    assert_eq!(worst, 8 + 32);
    assert!(worst <= MOST_HELD + 1 + BATCH * OUTPUTS_PER_EVENT);
    // The state: the keys of all devices, and one of these for each driver.
    assert_eq!(size_of::<Source>(), 96);
    assert_eq!(size_of::<Input>() + SOURCES * size_of::<Source>(), 4_312);
}

/// A flood of `lost` is one too, and its outputs are in the bound.
#[test]
fn a_flood_of_lost_costs_as_much() {
    let mut desk = Desk::new(KEYBOARD);
    let (mut calls, mut number) = (0, 0);
    while desk.now < 10 * SECOND {
        if desk.lost(number + 1) == NUM {
            number += 1;
            calls += 1;
        }
        desk.now += 10_000;
    }
    assert!(calls <= BURST / CALL + 10 * CALLS_PER_SECOND + 5);
    assert_eq!(desk.gave().len() as u64, calls);
}

#[test]
fn a_refused_call_changes_nothing_and_is_taken_when_it_says() {
    let mut desk = Desk::new(KEYBOARD);
    desk.submit(1, &[(A, 1)]);
    desk.gave();
    let mut number = 2;
    // 32 different keys would lift each other: nothing is pressed here.
    let empty = [(X, 0); BATCH];
    let wait = loop {
        match desk.submit(number, &empty) {
            Answer::Wait(ms) => break ms,
            answer => assert_eq!(answer, NUM),
        }
        number += 1;
        assert!(number < 1_000, "nothing is refused");
    };
    // 512, less the two calls before and full batches of 40.
    assert_eq!(number, 2 + (512 - 8 - 9) / 40);
    assert_eq!(wait, 2, "25 of 40 are missing, at 80 microseconds each");
    // No number is used, nothing goes up, and asking costs nothing.
    let up = [(A, 0)];
    for _ in 0..1000 {
        assert_eq!(desk.submit(number, &empty), Answer::Wait(2));
    }
    assert_eq!(desk.gave(), []);
    desk.now = 2 * MS - 1;
    assert_eq!(desk.submit(number, &empty), Answer::Wait(1));
    desk.now = 2 * MS;
    assert_eq!(desk.submit(number, &empty), NUM);
    // `lost` in its place, or nothing: both leave no key down.
    for number in [number + 1, number + 2] {
        desk.now += 10 * MS;
        desk.submit(number, &up);
        assert_eq!(desk.gave().first(), Some(&Out::Up(A, 0, false)));
        desk.now += 10 * MS;
        desk.lost(number + 1);
        desk.gave();
        desk.now += 10 * MS;
        desk.submit(number + 2, &[(A, 1)]);
        desk.gave();
        // Later than the host would repeat it.
        desk.now += 3 * SECOND;
        desk.end();
        desk.gave();
        desk.describe(KEYBOARD, ALL);
        desk.submit(1, &[(A, 1)]);
        desk.gave();
    }
}

/// A report of X, Y and the wheel each millisecond, with a call each: the
/// fastest mice there are commonly.
#[test]
fn a_mouse_of_a_thousand_hertz_is_never_refused() {
    let mut desk = Desk::new(MOUSE);
    let report = [(X, 1), (Y, -1), (WHEEL, 1)];
    for number in 1..=20_000 {
        assert_eq!(desk.submit(number, &report), NUM);
        desk.now += MS;
    }
}

#[test]
fn a_new_session_is_no_way_around_the_limit() {
    let mut desk = Desk::new(KEYBOARD);
    let mut calls = 1;
    loop {
        desk.end();
        match desk.describe(KEYBOARD, ALL) {
            Answer::Wait(_) => break,
            _ => calls += 1,
        }
        assert!(calls < 1000);
    }
    assert_eq!(calls, BURST / CALL);
}

/// The time that a driver gives with its events changes nothing.
#[test]
fn a_drivers_time_counts_for_nothing() {
    let run = |at: [u64; 3]| {
        let mut desk = Desk::new(KEYBOARD);
        for (number, at) in (1..).zip(at) {
            let value = i32::from(number == 1);
            let octets = wire::submitted(number, at, &[(A, value)]);
            let mut out = |output: Output| desk.out.push(plain(&output));
            wire::submit(&mut desk.source, &mut desk.input, 0, 1, &octets, &mut out);
        }
        (desk.input.next(), desk.gave())
    };
    let plain = run([0, 0, 0]);
    assert_eq!(run([u64::MAX, 0, u64::MAX]), plain);
    assert_eq!(run([SECOND, 100 * SECOND, 3]), plain);
}

/// The server's own clock, if it goes back, stands still.
#[test]
fn a_clock_that_goes_back_earns_nothing_and_takes_nothing() {
    let mut desk = Desk::new(MOUSE);
    desk.now = 100 * SECOND;
    let full = [(X, 1); BATCH];
    let mut number = 1;
    while desk.submit(number, &full) == NUM {
        number += 1;
        assert!(number < 1_000, "nothing is refused");
    }
    let refused = desk.submit(number, &full);
    desk.now = 0;
    assert_eq!(desk.submit(number, &full), refused);
    desk.now = 101 * SECOND;
    assert_eq!(desk.submit(number, &full), NUM);
}
