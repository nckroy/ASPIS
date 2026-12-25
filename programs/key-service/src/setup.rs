// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread's first work: it makes S and what wakes the two threads,
//! and gives S the process. Then it searches ([`crate::search`]).
//!
//! **It allocates nothing here,** since the first allocation takes an arena,
//! and the first arena is S's.

use aspis_driver::worker::{Said, core_of};
use aspis_driver::{Process, limit, with};
use aspis_interfaces::aspis::kernel::thread::v1 as thread;
use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::thread::{Builder, Made, Tls};
use aspis_rt::untyped::Object;
use aspis_session::manager::Configure;
use idl_rt::kernel::Slot;

use crate::record::{self, NAME};
use crate::search::{self, Search};
use crate::server::{self, GIVEN, Given};

/// S's priority, at which the entry serves
/// (`tools/boot-manifest/src/entries/keys.rs`). It is below the storage
/// server's and the entropy service's, which S calls.
pub const SERVER_AT: u8 = 130;
/// S's core, modulo those online.
const SERVER_CORE: u16 = 2;
/// The variable with S's share of it: how many microseconds in each
/// [`SERVER_PERIOD_US`]. The entry gives it, beside the share itself. The
/// entropy service runs on S's time, and takes nearly 2 ms for a request with
/// physical entropy.
const SERVER_US: &str = "SERVER_US";
const SERVER_PERIOD_US: u64 = 50_000;
/// S's stack. The work with a key takes 348 KiB of it, and the clearing after
/// it more.
pub const SERVER_STACK: u64 = 640 << 10;

const PAGE: u64 = 4_096;

/// The process's eventcounts.
#[derive(Clone, Copy)]
pub struct Points {
    /// S's to advance: W may take its arena, and then each time that there is
    /// something to search for.
    pub go: CSlot,
    /// W's to advance: a search is over. It is bound to S.
    pub done: CSlot,
    /// The clients': `status` or `list` would say something else.
    pub changed: CSlot,
}

/// Starts S, and searches for good.
pub fn run(start: &'static mut Start<'static>) -> ! {
    let mut made = None;
    with(start, NAME, |p| {
        record::start(p);
        #[cfg(aspis_test_build)]
        crate::test_page::check(p);
        let points = Points {
            go: p.make(Object::Eventcount),
            done: p.make(Object::Eventcount),
            changed: p.make(Object::Eventcount),
        };
        let server = server_thread(p, points.done);
        let search = Search::new(p, points);
        made = Some((server, points, search, p.rest()));
    });
    let Some((server, points, search, area)) = made else {
        panic!("nothing was set up");
    };
    let given = Given {
        start,
        area,
        points,
    };
    assert!(GIVEN.put(given).is_ok(), "a second server");
    if let Err(e) = server.bind_and_resume() {
        panic!("can't start the server: {e:?}");
    }
    search::run(search)
}

/// Makes S, whose stack is all there, with its share, and with `done` bound
/// to it.
fn server_thread(p: &mut Process<'_, '_>, done: CSlot) -> Made {
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(SERVER_STACK)
        .resident()
        .priority(SERVER_AT, SERVER_AT)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| builder.make_in(area, pool, slots, server::run, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    if let Err(e) = thread::Calls::bind_eventcount(&made.thread, Slot(done.address)) {
        panic!("the server takes no eventcount: {e:?}");
    }
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("a context is in no slot");
    };
    let Ok(budget) = p.text(SERVER_US).parse() else {
        panic!("the entry doesn't say what the server gets");
    };
    let given = core_of(SERVER_CORE, |core| {
        let share = Configure {
            core,
            budget,
            period: SERVER_PERIOD_US,
            extra_refills: 0,
            badge: 0,
        };
        match p.manager().configure(&context, share, limit()) {
            Ok(()) => Said::Given,
            Err(e) => match e.app() {
                Some(Error::InvalidArgument(_)) => Said::Invalid,
                Some(Error::OverShare(_)) => Said::TooMuch,
                _ => panic!("no share for the server: {e:?}"),
            },
        }
    });
    assert!(given.is_some(), "no share for the server");
    made
}
