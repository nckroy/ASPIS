// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Borrows untyped memory of every size, and gives a piece back. It ends
//! while it has the others, with something in each.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::exit;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::{Object, Pool};
use aspis_session::memory::{Memory, NoMemory, NoPiece};
use aspis_session::{Caller, Kernel, Rt};

use crate::Process;
use crate::lent::{self, ONE, Session, Threads, by};

const MIN_BITS: u8 = 12;
const MAX_BITS: u8 = 26;

/// The number of the piece that two threads ask for.
const SAME: u32 = 99;
/// What came of it for each: 1 with a piece, 2 with an error.
static OUTCOMES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Makes untyped memory of 2^`bits` octets in the piece, which is all of it.
fn fill(piece: &CSlot, bits: u8, to: &CSlot) -> Result<(), &'static str> {
    let mut all = Pool::<1>::new();
    all.add(piece.address, bits, false);
    let r = all.retype(Object::Untyped(bits), 1, to);
    r.map(|_| ()).map_err(|_| "nothing can be made from it")
}

/// A piece with something as large in it, which goes into `to`.
fn piece(m: &mut Memory<'_, Rt>, number: u32, bits: u8, to: &CSlot) -> CSlot {
    match m.piece(number, bits, by(), |s| fill(s, bits, to)) {
        Ok((s, ())) => s,
        Err(e) => panic!("a piece of 2^{bits} octets: {e:?}"),
    }
}

fn borrowed(m: &mut Memory<'_, Rt>) -> u64 {
    match m.info(by()) {
        Ok(i) => i.borrowed,
        Err(e) => panic!("info: {e:?}"),
    }
}

/// Both threads ask for one number. The later one may take the piece of the
/// earlier back, before that made anything in it.
fn same(n: u64, caller: &Caller<'_, Rt>, session: &Session) {
    let mut m = session.memory(caller);
    let Some(to) = caller.space.alloc() else {
        panic!("no slot");
    };
    let got = m.piece(SAME, 16, by(), |s| fill(s, 16, &to));
    let outcome = match got {
        Ok(_) => 1,
        Err(NoPiece::Memory(NoMemory::PieceInUse | NoMemory::Exhausted { .. })) => 2,
        Err(e) => panic!("the same number twice: {e:?}"),
    };
    OUTCOMES[n as usize].store(outcome, Ordering::Release);
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let session = Session::of(p);
    let mut m = session.memory(p.caller);
    let made = p.slot();
    let kernel = p.caller.kernel;
    let before = borrowed(&mut m);

    // Each call costs the job some of what it may use of the server's time,
    // so there are few. It keeps all of these to its end.
    for bits in MIN_BITS..=MAX_BITS {
        let made = p.slot();
        piece(&mut m, bits.into(), bits, &made);
    }
    let has = borrowed(&mut m);
    let pages: u64 = (MIN_BITS..=MAX_BITS).map(|b| 1 << (b - MIN_BITS)).sum();
    assert!(
        has >= before + pages,
        "{has} pages are borrowed, {before} before"
    );
    say!(p, "has a piece of each size from {MIN_BITS} to {MAX_BITS}");

    // With something in it, a piece isn't taken back.
    let s = piece(&mut m, 1, 14, &made);
    assert_eq!(m.release(1, s, by()), Err(NoMemory::PieceInUse));
    assert!(kernel.delete(made));
    if let Err(e) = m.release(1, s, by()) {
        panic!("a piece's release: {e:?}");
    }
    say!(p, "gave a piece back once nothing was in it");

    match m.piece(1, MAX_BITS + 1, by(), |_| Ok::<(), ()>(())) {
        Err(NoPiece::Memory(NoMemory::TooLarge)) => {}
        r => panic!("a piece too large: {r:?}"),
    }

    // As if the first answer had been lost: nothing was made from it.
    let first = match m.piece(2, 16, by(), |_| Ok::<(), ()>(())) {
        Ok((s, ())) => s,
        Err(e) => panic!("a piece: {e:?}"),
    };
    let second = piece(&mut m, 2, 16, &made);
    assert!(kernel.identify(first).is_none(), "the first copy lives");
    assert!(kernel.identify(second).is_some());
    p.caller.space.discard(&kernel, first);
    say!(p, "got another piece of the same number");

    lent::start(p, session, Threads { count: 2, ..ONE }, same);
    lent::wait_until("the same number twice", || {
        OUTCOMES.iter().all(|o| o.load(Ordering::Acquire) != 0)
    });
    let with = OUTCOMES.iter().filter(|o| o.load(Ordering::Acquire) == 1);
    let with = with.count() as u64;
    assert!(with >= 1, "neither got it");
    say!(p, "two threads asked for one number, and one has a piece");
    p.ready();
    exit::exit(0)
}
