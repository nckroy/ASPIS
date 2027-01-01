// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first thread: what it decides is [`Watch`]'s. Here are its session with
//! dm, the questions of who started it, and the kernel's cancel.

use aspis_call::MAX_INLINE;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_crypto::stack;
use aspis_driver::server::{self, Itself, offering};
use aspis_driver::{Process, limit, no_streams, waker};
use aspis_log::fixed;
use aspis_rt::buffer::Page;
use aspis_rt::handoff::InPlace;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::{Memory, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Buffer, Long, Turn};
use aspis_shell::between::Bells;
use aspis_shell::limits::{PAD_ANSWER, REQUEST};
use aspis_shell::pad::{Pad, bind};
use aspis_shell::shares::{ENDPOINT, PAD};
use aspis_shell::watch::{End, Next, Parts, Watch};
use idl_rt::channel::{Request, Responder};
use idl_rt::kernel::Slot;
use zeroize::Zeroize;

use crate::second;
use crate::shared::{BETWEEN, FIRST_ARENA, HEAP};

pub const PAGE: u64 = 4096;

/// The thread's stack, of which a page has memory only once it is used.
/// No run has used more than 207 KiB, so a third is free.
pub const STACK: u64 = 320 << 10;
/// How much of it is overwritten after a turn: a line was on it, if one came.
const WIPED: usize = 16 << 10;

static SERVED: [Served; 1] = [server::LIFECYCLE];

/// Room for dm's longest answer, for each thread's session.
type Answer = InPlace<[u8; PAD_ANSWER]>;
static ANSWER: Answer = InPlace::new([0; PAD_ANSWER]);

/// It has nothing to finish, and answers for itself alone: the second thread's
/// line may take as long as a line may, and [`Watch`] ends one that hangs.
struct Alive;

no_streams!(Alive);

impl Service<CSlot> for Alive {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        server::idle(req, resp);
    }
}

/// Memory of the process's own for a request, with a window onto it.
pub fn room(p: &mut Process<'_, '_>, octets: usize) -> (CSlot, Rw) {
    let pages = (octets as u64).div_ceil(PAGE);
    let memory = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &memory) {
        panic!("no memory for a buffer: {e:?}");
    }
    let area = p.addresses(pages);
    match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
        Ok(window) => (memory, window),
        Err((_, e)) => panic!("can't map a buffer: {e:?}"),
    }
}

/// The addresses that an answer of so many octets is mapped at.
pub fn copier(p: &mut Process<'_, '_>, octets: usize) -> Copier {
    Copier::new(p.addresses(octets as u64 / PAGE + 2))
}

/// The worker's work. It returns to nobody: the process ends here.
pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    assert!(HEAP.inner().claim(FIRST_ARENA), "no heap for lines");
    let log = p.log();
    let caller = p.caller;
    let mut server: offering::Tables<'_> =
        server::announced(p, ENDPOINT, &SERVED, offering::LIMITS);
    server::offer_lifecycle(p, &mut server, &SERVED);

    let (memory, window) = room(p, REQUEST);
    let out = match Buffer::new(&caller.kernel, caller.space, memory, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer for dm: {e:?}"),
    };
    let Some(answer) = ANSWER.take() else {
        panic!("another thread has the room");
    };
    let Some(cap) = bind(caller, p.named(PAD), limit()) else {
        panic!("dm gives no session");
    };
    let long = Long {
        copier: copier(p, PAD_ANSWER),
        answer: &mut answer[..],
        out: Some(out),
    };
    let mut pad = Pad::new(caller, cap, long);
    let bells = Bells {
        first: bell,
        second: p.make(Object::Eventcount),
    };
    if pad.open().is_err() {
        panic!("dm has no place for the shell");
    }
    let (Ok(points), Some(another)) = (pad.points(), pad.another()) else {
        panic!("dm gives no eventcount");
    };
    let Some(((work, said), (says, works))) = BETWEEN.split() else {
        panic!("another thread has the rings");
    };
    let its = second::start(p, |p| second::Given {
        pad: another,
        points,
        bells,
        said: says,
        work: works,
        rooms: second::Rooms::new(p),
    });
    let its = Thread::from(Slot(its.address));
    let mut watch = Watch::new(Parts {
        caller: caller.clone(),
        pad,
        between: &BETWEEN,
        work,
        said,
        bells,
        another,
    });
    let main = p.start.block.self_.main_thread;
    let main = match p.start.slot(main) {
        Some(slot) => slot,
        None => panic!("the main thread has no slot"),
    };
    p.ready();
    waker::begin(points, bell);
    fixed!(log, INFO, "ready");
    #[cfg(aspis_test_build)]
    fixed!(
        log,
        INFO,
        "ASPIS-TEST-SEAM!: it has lines that no person's shell has"
    );
    #[cfg(aspis_test_build)]
    let mut seam = crate::seam::First::new(p, main, cap);

    let mut buf = [0; MAX_INLINE];
    loop {
        // A thread that waits for nothing isn't canceled, and nothing says so.
        // The next turn comes soon, and tries again.
        let next = watch.turn(|| _ = thread::Calls::cancel(&its));
        wipe(&mut buf);
        #[cfg(aspis_test_build)]
        seam.turn(watch.is_busy(), watch.is_asked());
        let until = match next {
            Next::Wait(until) => until,
            Next::End(End::Closed) => {
                fixed!(log, INFO, "its pad is closed, and it ends");
                waker::end(main, 0)
            }
            Next::End(why @ (End::Stopped | End::Late)) => {
                match why {
                    End::Stopped => fixed!(
                        log,
                        NOTICE,
                        "a line that was stopped didn't end, so it ends itself"
                    ),
                    _ => fixed!(
                        log,
                        NOTICE,
                        "a line didn't end in its time, so it ends itself"
                    ),
                }
                // Nothing happens any more once dm says that the shell has ended.
                let _ = thread::Calls::suspend(&its);
                watch.leave();
                waker::end(main, UNENDING)
            }
        };
        match server.turn_until(&mut Alive, &mut buf, until) {
            Turn::Message | Turn::TimedOut | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}

/// The process's exit code after a line that didn't end. A shell that was done
/// exits with 0, and the next run comes at once. This is a failure, after which
/// each next run waits longer (`aspis_boot::again`).
const UNENDING: u64 = 4;

/// Overwrites what a line was in, on its way to the second thread.
pub fn wipe(buf: &mut [u8; MAX_INLINE]) {
    buf.zeroize();
    if let Some(page) = Page::current() {
        page.clear_message();
    }
    stack::wiped::<WIPED, _>(|| ());
}
