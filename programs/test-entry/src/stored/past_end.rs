// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! It asks why it can't have a page past an object's end, and then touches
//! it, which ends the process.

use aspis_interfaces::aspis::page_error::v1::{errors::Error, methods};
use idl_rt::view::Unknown;

use super::{Stored, must};
use crate::{PAGE, Process, opts};

const OBJECT: u32 = 1;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut s = Stored::new(p, 2);
    let mut o = must(s.create(s.id(OBJECT), PAGE, 2 * PAGE), "create");
    let mut ask = |offset| {
        let req = methods::page_error::Request {
            offset,
            unknown_: Unknown::default(),
        };
        match o.errors.page_error(&opts(), req) {
            Ok(_) => None,
            Err(e) => match e.app() {
                Some(Error::PastEnd(d)) => Some(d.size),
                _ => panic!("page_error at {offset}: {:?}", e.outcome),
            },
        }
    };
    assert_eq!(ask(0), None, "the first page");
    assert_eq!(ask(PAGE), Some(PAGE), "the page past the end");
    p.ready();
    s.with(&o, 2, |w| {
        assert_eq!(w.read_word(0), Some(0), "a new object isn't zeros");
        say!(p, "reads past the end");
        let is = w.read_word(PAGE);
        panic!("the page past the end is there: {is:?}");
    })
}
