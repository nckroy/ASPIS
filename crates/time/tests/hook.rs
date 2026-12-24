// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time hook of test builds: its arguments, a clock that is trusted
//! without a person, and one that is wrong and doesn't know it.

// The other tests use all of it.
#[allow(dead_code)]
#[path = "common/real.rs"]
mod real;

use aspis_interfaces::aspis::time::{control::v1::types::Problem, v1::types::State};
use aspis_time::{SECOND, hook::Hook};
use real::*;

fn hook(args: [&'static str; 3]) -> Result<Hook, &'static str> {
    let names = aspis_time::hook::NAMES;
    Hook::parse(|name| args[names.iter().position(|n| *n == name).unwrap()])
}

#[test]
fn a_bad_value_is_an_error() {
    assert_eq!(hook(["", "", ""]), Ok(Hook::default()));
    assert_eq!(hook(["0", "0", "0"]), Ok(Hook::default()));
    assert!(hook(["1", "-5000", "+100"]).is_ok());
    for bad in ["2", "yes", "true", " 1", "01"] {
        assert_eq!(hook([bad, "", ""]), Err("trust"), "{bad:?}");
    }
    for bad in ["x", "1.5", "1 ", "99999999999999999999", "-"] {
        assert_eq!(hook(["", bad, ""]), Err("offset-ms"), "{bad:?}");
        assert_eq!(hook(["", "", bad]), Err("rate-ppm"), "{bad:?}");
    }
}

/// Each argument can be given: the kernel's command line takes its name, and
/// a value that is negative.
#[test]
fn the_command_line_takes_the_names() {
    for name in aspis_time::hook::NAMES {
        let key = format!("root.time.{name}");
        let line = format!("test.boot {key}=-250");
        let mut args = kargs::parse(line.as_bytes());
        assert!(args.next().unwrap().is_ok());
        let arg = args.next().unwrap().expect(&line);
        assert_eq!((arg.key, arg.value.unwrap().raw()), (&*key, "-250"));
        assert!(args.next().is_none());
    }
}

/// The service with these arguments, its clock, and one who reads.
fn with(args: [&'static str; 3]) -> (World, Control, Read) {
    let mut w = World::new();
    let c = w.client(CLOCK, &["read"], &["source", "confirm", "network"]);
    {
        let mut inside = w.inside.borrow_mut();
        inside.service.set_hook(hook(args).unwrap());
        inside.turn();
    }
    let control = Control::new(&c);
    (w, control, Read::new(&c))
}

fn read(w: &World, c: &mut Control, seconds: i64) {
    let now = w.now();
    c.submit(after(seconds), SECOND, now, now).unwrap();
}

#[test]
fn a_trusted_clock_needs_no_person() {
    let (w, mut c, mut r) = with(["1", "", ""]);
    let s = c.clock().unwrap();
    assert_eq!((s.trusted, s.confirmed), (true, 0));
    assert_eq!(r.now(), Err(State::UNSET), "there is no reading yet");
    // The rules of a start are as for a stored trust.
    read(&w, &mut c, -100);
    assert_eq!(r.now(), Err(State::UNSET));
    assert_eq!(c.clock().unwrap().problem, Some(Problem::BEFORE_FLOOR));
    read(&w, &mut c, 500);
    assert_eq!(r.now(), Ok((500_500_000_000, SECOND / 2)));
    assert_eq!(r.status().0, State::SYNCHRONIZED);
    // A person who says something else is believed, and stays so.
    w.pass(40 * SECOND);
    assert_eq!(c.confirm(after(9_000), w.now(), false), Ok(1));
    assert!(!c.clock().unwrap().trusted);
    w.pass(SECOND);
    read(&w, &mut c, 541);
    assert!(!c.clock().unwrap().trusted, "nobody vouched for it");
    assert_eq!(r.now().unwrap().0, 9_001 * i128::from(SECOND));
}

#[test]
fn without_the_argument_nothing_is_trusted() {
    let (w, mut c, mut r) = with(["0", "", ""]);
    read(&w, &mut c, 500);
    assert!(!c.clock().unwrap().trusted);
    assert_eq!(r.now(), Err(State::UNSET));
}

/// The answers are wrong by as much as was asked for, and nothing else is.
#[test]
fn a_wrong_clock_doesnt_know_it() {
    let (w, mut c, mut r) = with(["", "-5000", "100"]);
    w.pass(10_000 * SECOND);
    c.confirm(after(50_000), w.now(), false).unwrap();
    // 100 microseconds for each of the count's 10,000 s, less 5 s. The calls
    // take a few counts.
    let near = |said: i128, wrong: i128, right: i128| {
        let off = said - right - wrong * i128::from(SECOND);
        assert!((0..100_000).contains(&off), "{off}");
    };
    let right = 50_000 * i128::from(SECOND);
    let (said, uncertainty) = r.now().unwrap();
    near(said, 1 - 5, right);
    let (state, guess, floor) = r.status();
    assert_eq!(state, State::HOLDOVER);
    near(guess.unwrap().0, 1 - 5, right);
    // They are as without the hook.
    assert_eq!(uncertainty, SECOND);
    assert_eq!(floor, right - i128::from(SECOND));
    w.pass(10_000 * SECOND);
    near(
        r.now().unwrap().0,
        2 - 5,
        right + 10_000 * i128::from(SECOND),
    );

    // No date is outside of what a date can be.
    let (w, mut c, mut r) = with(["", "9223372036854775807", ""]);
    c.confirm(after(5), w.now(), false).unwrap();
    assert!(r.now().is_ok());
    let (w, mut c, mut r) = with(["", "-9223372036854775808", "-9223372036854775808"]);
    c.confirm(after(5), w.now(), false).unwrap();
    assert_eq!(r.now().unwrap().0, -i128::from(BUILD) * i128::from(SECOND));
}
