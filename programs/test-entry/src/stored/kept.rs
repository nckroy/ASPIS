// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An object that the first boot of a disk commits, and the second finds. A
//! change that nobody committed is lost with the shutdown between them.

use super::{Said, Stored, basic, must};
use crate::{PAGE, Process, stay};

const ROUND: u32 = 9;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut s = Stored::new(p, basic::PAGES);
    let id = s.id(basic::OBJECT);
    match s.open(id, 0) {
        Ok(o) => {
            s.close(o);
            basic::find(&mut s, ROUND);
            say!(p, "found what the last boot committed");
        }
        Err(e) if e.said == Said::NoSuchObject => {
            basic::write(&mut s, ROUND);
            say!(p, "committed its object");
        }
        Err(e) => panic!("open: {e:?}"),
    }
    let o = must(s.open(id, 0), "open once more");
    s.fill(&o, 0..1, ROUND + 1);
    s.with(&o, 1, |w| assert!(w.write_word(PAGE / 2, 1)));
    p.ready();
    stay()
}
