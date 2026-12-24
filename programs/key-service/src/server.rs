// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! S: the thread that has every key. It serves all sessions, and does the
//! service's own work after each message, when W has found something, and at
//! the time that the last piece of work asked for.
//!
//! **All of the process's memory is there before it is ready.** It has no
//! memory endpoint, and its reservation is all that it may have. So S writes
//! to its whole arena once, and the buffers are made with zeros in them.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;

use aspis_boot::check::LIFECYCLE_OFFER;
use aspis_call::{grants::Groups, loans::Loan, server::Issue, session::Object as Of};
use aspis_crypto::stack;
use aspis_driver::{Process, limit, now_ms, with_area};
use aspis_interfaces::aspis::manager::v1::types::Status as Report;
use aspis_interfaces::aspis::root::v1::{self as root, errors::Error, types as of_root};
use aspis_key_sessions::wire::{
    ANSWER, BUFFER, Binds, LIFECYCLE, LIMITS, REQUEST, SERVED, SHARES, Serve, Sessions,
};
use aspis_key_sessions::{Drawn, Grants, Mapped, Stored};
use aspis_keys::service::{Phase, Problem, Status, WaitsFor};
use aspis_keys::{Composite, Keys};
use aspis_log::fixed;
use aspis_rt::buffer::Page as IpcBuffer;
use aspis_rt::handoff::Handoff;
use aspis_rt::kernel::Memory;
use aspis_rt::start::Start;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Area, Copier, Rw};
use aspis_session::{Buffer, Kernel as _, LongParts, Parts, Rt, Session, Turn};
use idl_rt::cap::CapArg;
use idl_rt::channel::CallOptions;
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::outside::Outside;
use crate::record::{LOG, NAME};
use crate::setup::{Points, SERVER_STACK};
use crate::{HEAP, SERVER_HEAP};

/// How deep the work with a key went below [`clear`], in octets (measured in
/// QEMU on 2026-12-24, on a painted stack).
const DEEPEST: usize = 315_800;
/// How much of the stack is cleared after it. The thread's stack is
/// [`SERVER_STACK`].
const WIPED: usize = 400 << 10;
// `wiped` can't tell that it clears too little.
const _: () = assert!(WIPED >= DEEPEST + DEEPEST / 4);
const _: () = assert!(SERVER_STACK - WIPED as u64 >= 192 << 10);

/// A buffer for a long answer, in pages.
const BUFFER_PAGES: u64 = (BUFFER as u64).div_ceil(4_096);

type Service<'p> = Keys<Outside<'p>, Composite>;

/// What W gives S.
pub struct Given {
    pub start: &'static mut Start<'static>,
    pub area: Option<Area>,
    pub points: Points,
}

pub static GIVEN: Handoff<Given> = Handoff::new();

/// S's whole life.
pub extern "C" fn run(_: u64) -> ! {
    let Some(Given {
        start,
        area,
        points,
    }) = GIVEN.take()
    else {
        panic!("a server with nothing to serve");
    };
    let arena = HEAP.inner().claim();
    assert_eq!(arena, Some(0), "the server doesn't have the first arena");
    fill_heap();
    with_area(start, NAME, area, |p| {
        // W may take the other one.
        assert!(p.caller.kernel.advance(points.go), "the search isn't told");
        serve(p, points)
    })
}

/// Writes to each page of the arena. The heap clears a block that is freed.
fn fill_heap() {
    const PIECE: usize = 32 << 10;
    let mut pieces: [Vec<u8>; SERVER_HEAP / PIECE] = [const { Vec::new() }; _];
    for piece in &mut pieces {
        // The last doesn't fit, beside the others' headers.
        let _ = piece.try_reserve_exact(PIECE - 64);
    }
}

/// Clears what a key or a message left on the stack below the caller, and in
/// the thread's message buffer.
fn clear() {
    if let Some(page) = IpcBuffer::current() {
        page.clear_message();
    }
    stack::wiped::<WIPED, _>(|| ());
}

/// The buffers for long answers, each in an object of its own.
fn buffers<'p>(p: &mut Process<'p, '_>) -> Vec<Buffer<'p, Rt>> {
    let one = |_| {
        let at = p.slot();
        if let Err(e) = p.start.untyped.make_memory(BUFFER_PAGES, &at) {
            panic!("no memory for a buffer: {e:?}");
        }
        let area = p.addresses(BUFFER_PAGES);
        let window = match Rw::map_in(area, Memory::from(Slot(at.address)), 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map a buffer: {e:?}"),
        };
        match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer: {e:?}"),
        }
    };
    (0..SHARES.total).map(one).collect()
}

fn serve(p: &mut Process<'_, '_>, points: Points) -> ! {
    let began = now_ms();
    let outside = Outside {
        caller: p.caller,
        entropy: Drawn::new(
            p.caller,
            p.named("entropy"),
            aspis_random::Mapped::new(p.addresses(1)),
        ),
        storage: Stored::new(
            p.caller,
            Grants {
                objects: p.named("store"),
                numbers: p.named("numbers"),
            },
            Mapped::new(p.addresses(1)),
            clear,
        ),
        points,
        secret: false,
    };
    // Only the first run in a boot counts the start.
    let keys = RefCell::new(Service::new(outside, p.run == 1));

    let mut buffers = buffers(p);
    let mut loans = [Loan::Free; SHARES.total as usize];
    // On the heap, from the start.
    let mut room = alloc::vec![0; REQUEST];
    let parts = Parts {
        endpoint: p.named("keys"),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: Some(LongParts {
            copier: Copier::new(p.addresses(BUFFER_PAGES + 1)),
            room: &mut room,
            buffers: &mut buffers,
            loans: &mut loans,
            shares: SHARES,
        }),
    };
    let mut sessions = start_sessions(p, parts, &keys);
    offer(p, &mut sessions);
    let mut service = Serve::new(&keys, points.changed, clear);
    let mut buf = [0; ANSWER];
    let mut manager = p.manager();
    if let Err(e) = manager.ready(limit()) {
        panic!("ready: {e:?}");
    }
    fixed!(LOG, INFO, "the start took {} ms", now_ms() - began);

    let mut told = Told::default();
    let mut slow = false;
    let mut asked = false;
    loop {
        let again = service.work();
        // Nothing has the service now but this.
        let mut keys = keys.borrow_mut();
        if core::mem::take(&mut keys.world().secret) {
            clear();
        }
        told.tell(&keys.status());
        let reboot = keys.wants_reboot() && !asked;
        let reason = reason(keys.status().problem);
        let was_slow = core::mem::replace(&mut slow, keys.is_degraded());
        drop(keys);
        if slow != was_slow {
            report(p, slow);
        }
        if reboot {
            asked = ask_for_a_reboot(p, reason);
        }
        let until = p.caller.timing.counts(again.0);
        // A message, a key that was found, or the time: all call for work.
        if let Turn::Stop(why) = sessions.turn_until(&mut service, &mut buf, Some(until)) {
            panic!("the server stopped: {why:?}");
        }
    }
}

/// Makes the tables of the sessions, on the heap. They come by value, and are
/// copied a few times on the way. This has a frame of its own, so that the
/// stack has no room for them while the service works with a key.
#[inline(never)]
fn start_sessions<'k, 'b, 'p>(
    p: &Process<'b, '_>,
    parts: Parts<'b, '_, Rt>,
    keys: &'k RefCell<Service<'p>>,
) -> Box<Sessions<'b, Binds<'k, Outside<'p>, Composite>>> {
    match Sessions::start(parts, p.caller, Binds(keys)) {
        Ok(s) => Box::new(s),
        Err(e) => panic!("the server doesn't start: {e:?}"),
    }
}

/// Gives the root server the session by which it stops the service and asks
/// whether it hangs, and then what makes grants.
fn offer<'k, 'p: 'k>(
    p: &Process<'_, '_>,
    sessions: &mut Sessions<'_, Binds<'k, Outside<'p>, Composite>>,
) {
    let (core, port) = sessions.split();
    let Some(payer) = core.open_account() else {
        panic!("no account for an offered session");
    };
    let issue = Issue {
        served: LIFECYCLE,
        groups: Groups::All,
        object: Of::Unnamed,
        label: "root-server",
    };
    let session = match core.issue(payer, issue, port) {
        Ok(s) => s.cap,
        Err(e) => panic!("no session to offer: {e:?}"),
    };
    let minter = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    let mut manager = p.manager();
    let (number, meta) = (LIFECYCLE_OFFER.0, SERVED[usize::from(LIFECYCLE)].meta);
    if let Err(e) = manager.offer(number, meta, CapArg::Move(session), limit()) {
        panic!("offer {number}: {e:?}");
    }
    if let Err(e) = manager.announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
}

/// Tells the root server that a search takes far too long, or no longer does.
/// The thread that searches may hang, and nothing else would show it: this one
/// answers `alive`, and the keys that are there go on signing.
fn report(p: &Process<'_, '_>, slow: bool) {
    let status = if slow {
        fixed!(
            LOG,
            WARNING,
            "a search has gone on for over 20 minutes: there is no new key until it ends"
        );
        Report::DEGRADED
    } else {
        fixed!(LOG, NOTICE, "the slow search is over");
        Report::RUNNING
    };
    if p.manager().report(status, 0, None, limit()).is_err() {
        fixed!(LOG, WARNING, "the root server doesn't take a report");
    }
}

/// Why the node has to start again: somebody gave its identity up, or else
/// this machine is a copy.
fn reason(problem: Option<Problem>) -> of_root::Reason {
    match problem {
        Some(Problem::Renounced) => of_root::Reason::OPERATOR,
        _ => of_root::Reason::MACHINE_COPIED,
    }
}

/// Asks for an orderly reboot, since the next start makes a new identity. True
/// once one is on its way.
fn ask_for_a_reboot(p: &Process<'_, '_>, reason: of_root::Reason) -> bool {
    let channel: Session<'_, Rt> = Session::borrowed(p.caller, p.named("root"), root::MINOR);
    let mut client = root::Client { channel };
    let request = root::methods::shutdown::Request {
        kind: of_root::Kind::Reset,
        reason,
        within_ms: None,
        unknown_: Unknown::default(),
    };
    let begun = match client.shutdown(&CallOptions::new(limit().deadline()), request) {
        Ok(_) => true,
        // Another one runs already, and ends this start too.
        Err(e) => matches!(e.app(), Some(Error::UnderWay(_))),
    };
    if begun {
        fixed!(LOG, NOTICE, "the node starts again, for a new identity");
    } else {
        fixed!(
            LOG,
            WARNING,
            "the root server doesn't take a request to start again yet"
        );
    }
    begun
}

/// What the log said last of what the service is doing.
#[derive(Default)]
struct Told {
    phase: Option<Phase>,
    waits_for: Option<WaitsFor>,
}

impl Told {
    /// Says what is new.
    fn tell(&mut self, s: &Status) {
        if self.phase.replace(s.phase) != Some(s.phase) {
            match s.phase {
                // Each start begins so.
                Phase::Deciding => {}
                Phase::Renewing => fixed!(LOG, INFO, "makes the node's identity"),
                Phase::Serving => fixed!(
                    LOG,
                    INFO,
                    "has identity {} of this disk, at its start {}",
                    s.incarnation,
                    s.boots
                ),
                // A note said why, or the root server asked for it.
                Phase::Stopping | Phase::Failed => {}
            }
        }
        if matches!(s.phase, Phase::Stopping | Phase::Failed) {
            return;
        }
        if core::mem::replace(&mut self.waits_for, s.waits_for) != s.waits_for {
            match s.waits_for {
                Some(WaitsFor::Entropy) => fixed!(LOG, NOTICE, "waits for entropy"),
                Some(WaitsFor::Reseed) => fixed!(LOG, NOTICE, "waits for a new seed"),
                Some(WaitsFor::Storage) => fixed!(LOG, NOTICE, "waits for the storage server"),
                Some(WaitsFor::RootKey) => fixed!(LOG, NOTICE, "waits for the root key's end"),
                Some(WaitsFor::Deciding | WaitsFor::Renewing) => {}
                None => fixed!(LOG, INFO, "goes on"),
            }
        }
    }
}
