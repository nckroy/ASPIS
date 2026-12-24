// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `network-time` will be to the service (C34c): one who reads the date,
//! says how the asking of public servers goes, and hands in what they agree
//! on. It has the group `network` and no other of the control interface.

use aspis_interfaces::aspis::time::{control::v1::types::NetworkState, v1::types::State};
use aspis_time::Date;

use super::{BAD_STATE, Control, NOT_GRANTED, PERSON_DIFFERS, Reader, Truth, now};
use crate::{Process, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut r = Reader::new(p);
    let mut c = Control::new(p, &["network"]);
    let at = now();
    assert_eq!(c.confirm(Date::MAX, at, true), Err(NOT_GRANTED));
    assert_eq!(c.submit(Date::MAX, at), Err(NOT_GRANTED));
    assert_eq!(c.trying(NetworkState::TRYING), Ok(()));
    assert_eq!(c.trying(NetworkState::AGREED), Err(BAD_STATE));

    // A person gave the time. Servers that agree with it are taken, and ones
    // that differ stop the date.
    let truth = match r.now() {
        Ok((date, _)) => Truth::new(p, date),
        Err(s) => panic!("there is no time: {s:?}"),
    };
    let at = now();
    let first = match c.agreed(truth.at(at, 0), at) {
        Ok(n) => n,
        Err(e) => panic!("the servers agree with the person: {e:?}"),
    };
    let at = now();
    assert_eq!(c.agreed(truth.at(at, 3_600), at), Err(PERSON_DIFFERS));
    assert_eq!(r.now(), Err(State::UNSYNCHRONIZED));
    let at = now();
    assert_eq!(c.agreed(truth.at(at, 0), at), Ok(first + 1));
    assert!(r.now().is_ok(), "the dispute is over");
    say!(
        p,
        "public servers may agree with a person, and not overrule one"
    );
    p.ready();
    stay()
}
