// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Gets the job for programs from the root server, as the process manager will
//! (ADR 0113, proposed; the boot test's table `job-handed`), and uses it. Each run
//! finds it new, and the boot monitor ends each in the middle of its work.
//!
//! One job in it stays, with a thread that spins on the programs' share. Others
//! come and go beside it: each gets pages, a piece and a share, and is ended
//! again. Threads of both are this process's own code, so nothing here starts a
//! program.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::interfaces::{
    job::v1::{self as job, errors::Error, types::Unit},
    log_ring::v1 as log_ring,
    sched_control::v1 as sched_control,
};
use aspis_rt::kernel::{Job, LogRing, Memory, SchedControl};
use aspis_rt::slots::CSlot;
use aspis_rt::thread::{Builder, DEFAULT_SC_BITS};
use aspis_rt::untyped::{Object, Pool};
use aspis_rt::window::{Area, Ro, Rw};
use aspis_session::Kernel;
use idl_rt::kernel::Slot;

use crate::{PAGE, Process, sleep_ms, touch};

/// The pieces of the jobs made here, and the untyped memory for their records.
const PIECE_BITS: u8 = 15;
const RECORD_BITS: u8 = 12;
/// The pages of the job that stays, and of each of the others.
const STAYS: u64 = 64;
const ROUND: u64 = 128;
/// Those of them that are touched.
const TOUCHED: u64 = 100;
/// The rounds before this is ready. After them it goes on.
const ROUNDS: u64 = 3;

/// How far the thread of the job that stays has come.
static SPINS: AtomicU64 = AtomicU64::new(0);

extern "C" fn spins(_: u64) -> ! {
    loop {
        SPINS.fetch_add(1, Ordering::Relaxed);
        core::hint::spin_loop();
    }
}

/// What the root server handed over.
struct Handed {
    job: Job,
    /// The core that the programs have a share of, and its control.
    core: u64,
    control: SchedControl,
}

/// Slots and memory for one job at a time.
struct Place {
    /// Untyped memory of the programs' job, for the record and the piece.
    record: CSlot,
    giver: CSlot,
    /// The job and its piece.
    job: CSlot,
    piece: CSlot,
}

impl Place {
    fn new(p: &Process<'_, '_>, from: &mut Pool<1>) -> Place {
        let mut make = |bits| {
            let s = p.slot();
            match from.retype(Object::Untyped(bits), 1, &s) {
                Ok(_) => s,
                Err(e) => panic!("2^{bits} octets of the programs' piece: {e:?}"),
            }
        };
        Place {
            giver: make(PIECE_BITS),
            record: make(RECORD_BITS),
            job: p.slot(),
            piece: p.slot(),
        }
    }

    /// Makes the job, with `pages`, its piece and `budget` in `period`.
    fn start(&self, on: &Handed, pages: u64, (budget, period): (u64, u64)) -> Pool<1> {
        let it = Slot(self.job.address);
        let limit = pages + (1 << PIECE_BITS) / PAGE;
        let made =
            job::Calls::make_child(&on.job, Slot(self.record.address), self.job.address, limit);
        made.expect("a program's job");
        job::Calls::set_share(&on.job, it, on.core, budget, period).expect("its share");
        job::Calls::carve(&on.job, it, Unit::PAGES, pages, 0).expect("its pages");
        let (giver, piece) = (self.giver.address, self.piece.address);
        job::Calls::carve(&on.job, it, Unit::PIECE, giver, piece).expect("its piece");
        let mut pool = Pool::new();
        assert!(pool.add(self.piece.address, PIECE_BITS, false));
        pool
    }

    /// Ends the job. Its memory can be used again.
    fn end(&self, p: &Process<'_, '_>) {
        job::Calls::end(&Job::from(Slot(self.job.address))).expect("its end");
        let kernel = p.caller.kernel;
        assert!(kernel.revoke(self.giver) && kernel.revoke(self.record));
    }
}

/// The pages of the job that nothing has yet.
fn free(j: &Job) -> u64 {
    job::Calls::info(j).expect("info").free
}

/// A memory object of the job whose piece `pool` is, mapped here.
fn mapped(p: &Process<'_, '_>, pool: &mut Pool<1>, area: Area) -> (CSlot, Rw) {
    let s = p.slot();
    if let Err(e) = pool.make_memory(TOUCHED, &s) {
        panic!("a program's memory: {e:?}");
    }
    match Rw::map_in(area, Memory::from(Slot(s.address)), 0) {
        Ok(rw) => (s, rw),
        Err((_, e)) => panic!("can't map a program's memory: {e:?}"),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let me = p.run();
    let (budget, period) = (p.number("BUDGET_US"), p.number("PERIOD_US"));
    let job = Job::from(Slot(p.named("programs_job").address));
    let is = job::Calls::info(&job).expect("info");
    // Core 1, or the only one that there is.
    let mut shares = (0..).zip(is.details.shares).filter(|(_, s)| s.period > 0);
    let (core, share) = shares.next().expect("a share of a core");
    assert!(shares.next().is_none(), "a share of two cores");
    let on = Handed {
        job,
        core,
        control: SchedControl::from(Slot(p.named("control_1").address)),
    };

    // All of it is there, whatever the run before left.
    let pages = p.number("PAGES");
    let piece = (1 << p.number("PIECE_BITS")) / PAGE;
    assert_eq!((is.free, is.borrowed), (pages, 0));
    assert_eq!((is.details.frames, is.details.slab), (0, 0));
    assert_eq!(is.details.piece_reserved, piece);
    assert_eq!(is.details.limit, pages + piece);
    assert_eq!((share.budget, share.period), (budget, period));
    say!(p, "run {me} has a new job for programs, of {pages} pages");

    image(p);
    log(p, me);

    let from = p.named("programs_memory").address;
    let mut pool = Pool::new();
    assert!(pool.add(from, p.number("PIECE_BITS") as u8, false));
    let (stays, round) = (Place::new(p, &mut pool), Place::new(p, &mut pool));
    spinner(p, &on, &stays, (budget / 2, period));

    // What the job that stays took, it has for good.
    let others = free(&on.job);
    let mut area = p.addresses(TOUCHED);
    for n in 0.. {
        let mut pool = round.start(&on, ROUND, (budget / 4, period));
        assert_eq!(free(&on.job), others - ROUND);
        // There are no more pages than were handed over, and nobody lends any.
        let child = Slot(round.job.address);
        let more = job::Calls::carve(&on.job, child, Unit::PAGES, others - ROUND + 1, 0);
        let more = more.expect_err("a page more than there are");
        let refused = matches!(more.app(), Some(Error::InvalidArgument(_)));
        assert!(refused, "{more:?}");

        let context = p.slot();
        let sc = pool.retype(Object::SchedContext(DEFAULT_SC_BITS), 1, &context);
        sc.expect("a program's scheduling context");
        let give = |budget| {
            let to = Slot(context.address);
            sched_control::Calls::configure(&on.control, to, budget, period, 0, 0, 0)
        };
        assert!(give(budget / 4 + 1).is_err(), "more than the job's share");
        give(budget / 4).expect("the job's share");

        let (object, there) = mapped(p, &mut pool, area);
        touch(&there, 0..TOUCHED);
        assert!(free(&Job::from(child)) <= ROUND - TOUCHED);
        round.end(p);
        area = there.unmap().expect("the window's end");
        // The end took them. Nothing is left in the slots.
        for s in [object, context] {
            p.caller.space.discard(&p.caller.kernel, s);
        }
        assert_eq!(free(&on.job), others, "pages are lost in the round {n}");
        if n + 1 == ROUNDS {
            let spins = SPINS.load(Ordering::Relaxed);
            crate::lent::wait_until("the thread in the programs' job", || {
                SPINS.load(Ordering::Relaxed) > spins
            });
            p.ready();
            say!(p, "run {me} works on after {ROUNDS} jobs");
        }
        if n >= ROUNDS {
            sleep_ms(1);
        }
    }
    unreachable!("the rounds have no end")
}

/// The initial image and the kernel interface library can be read, and not written.
fn image(p: &mut Process<'_, '_>) {
    let begin = |p: &mut Process<'_, '_>, name| {
        let object = || Memory::from(Slot(p.named(name).address));
        let (object, again) = (object(), object());
        let Err((area, _)) = Rw::map_in(p.addresses(1), again, 0) else {
            panic!("{name} can be written");
        };
        match Ro::map_in(area, object, 0) {
            Ok(there) => <[u8; 8]>::try_from(&there.bytes()[..8]).expect("8 octets"),
            Err((_, e)) => panic!("can't map {name}: {e:?}"),
        }
    };
    assert_eq!(&begin(p, "programs_image"), b"ASPISIMG");
    assert_eq!(&begin(p, "programs_library"), b"ASPISKIL");
    say!(p, "reads the initial image, and can't write it");
}

/// Two writers, in the log: this run, and its programs.
fn log(p: &Process<'_, '_>, run: u16) {
    let ring = LogRing::from(Slot(p.named("programs_log").address));
    let mut line = crate::Line {
        octets: [0; 512],
        len: 0,
    };
    let _ = core::fmt::write(&mut line, format_args!("a program of run {run} says this"));
    let text = line.octets.get(..line.len).unwrap_or(&[]);
    let text = core::str::from_utf8(text).expect("a text");
    let wrote = log_ring::Calls::write(&ring, log_ring::types::Level::INFO, text);
    wrote.expect("a line of the programs'");
    // What others wrote isn't for programs.
    let refused = log_ring::Calls::wait(&ring, 0, None).expect_err("no right to read");
    let refused = refused.app();
    assert!(matches!(
        refused,
        Some(log_ring::errors::Error::MissingRight(_))
    ));
}

/// Starts the job that stays, with a thread that spins on its share.
fn spinner(p: &mut Process<'_, '_>, on: &Handed, place: &Place, share: (u64, u64)) {
    let mut pool = place.start(on, STAYS, share);
    let b = Builder::new(p.start.block.self_, 0)
        .stack(4 * PAGE)
        .priority(50, 50);
    let span = b.span().expect("a thread's addresses").div_ceil(PAGE);
    let area = p.addresses(span);
    let space = p.caller.space;
    let made = space.with(|slots| b.make_in(area, &mut pool, slots, spins, 0));
    let Ok(made) = made else {
        panic!("can't make the thread in the programs' job");
    };
    let (budget, period) = share;
    let sc = made.sc.slot();
    let given = sched_control::Calls::configure(&on.control, sc, budget, period, 0, 0, 0);
    given.expect("the thread's share");
    made.bind_and_resume().expect("the thread's start");
}
