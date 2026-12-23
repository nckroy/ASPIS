// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Takes a piece as large as an original, makes something in all of it, and
//! gives it back. So one of the pool's originals has been used, and must be
//! cleared before the store can have it.

use aspis_rt::exit;
use aspis_rt::untyped::{Object, Pool};
use aspis_session::Kernel;

use crate::Process;
use crate::lent::{Session, by};

const BITS: u8 = 26;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let session = Session::of(p);
    let mut m = session.memory(p.caller);
    let made = p.slot();
    let got = m.piece(1, BITS, by(), |s| {
        let mut all = Pool::<1>::new();
        all.add(s.address, BITS, false);
        all.retype(Object::Untyped(BITS), 1, &made).map(|_| ())
    });
    let piece = match got {
        Ok((s, ())) => s,
        Err(e) => panic!("no piece of 2^{BITS} octets: {e:?}"),
    };
    assert!(p.caller.kernel.delete(made));
    if let Err(e) = m.release(1, piece, by()) {
        panic!("the piece can't be given back: {e:?}");
    }
    say!(p, "used 2^{BITS} octets and gave them back");
    p.ready();
    exit::exit(0)
}
