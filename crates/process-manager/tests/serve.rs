// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the process manager is to its programs, `aspis.manager/1`.

use aspis_interfaces::aspis::{
    kernel::sched_context::v1 as context,
    lifecycle::v1 as lifecycle,
    manager::v1::{Server, errors::Error, methods, types},
};
use aspis_process_manager::{
    limits::{ROOM_CORE, ROOMS},
    serve::{Around, NotConfigured, Runs, Serves, Share},
};
use idl_rt::{
    cap::{CapIn, CapRef},
    channel::{Ctx, Fail, SessionState},
    meta::InterfaceMeta,
    view::Unknown,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The program around it, with what it was asked.
#[derive(Default)]
struct Outside {
    kept: Vec<(usize, u64, u32)>,
    configured: Vec<(u32, Share)>,
    ready: Vec<(usize, u64)>,
    refuses: bool,
    not_configured: Option<NotConfigured>,
}

impl Around for Outside {
    type Cap = u32;

    fn keep(&mut self, room: usize, run: u64, session: &u32) -> bool {
        self.kept.push((room, run, *session));
        !self.refuses
    }

    fn configure(&mut self, context: &u32, share: Share) -> Result<(), NotConfigured> {
        self.configured.push((*context, share));
        self.not_configured.map_or(Ok(()), Err)
    }

    fn is_ready(&mut self, room: usize, run: u64) -> bool {
        self.ready.push((room, run));
        !self.refuses
    }
}

/// The capabilities of every request here: one that came, and one of the process
/// manager's own.
const CAME: CapRef = CapRef(0);
const OWN: CapRef = CapRef(1);

#[derive(Default)]
struct Programs {
    runs: Runs,
    out: Outside,
}

fn says(e: Fail<'_, Error<'_>>) -> String {
    format!("{e:?}")
}

impl Programs {
    fn with<R>(
        &mut self,
        room: Option<usize>,
        f: impl for<'a> FnOnce(&'a mut Serves<'a, Outside>, &Ctx<'a, u32>) -> R,
    ) -> R {
        let caps = [CapIn::Slot(77), CapIn::Own(5)];
        let cx = Ctx {
            session: SessionState {
                minor: 1,
                remote: false,
            },
            caps: &caps,
            badge: 1,
            request_id: [0; 16],
            deadline: None,
        };
        let (runs, around) = (&mut self.runs, &mut self.out);
        f(&mut Serves { runs, room, around }, &cx)
    }

    fn ready(&mut self, room: Option<usize>) -> Result<(), String> {
        let req = methods::ready::Request { unknown_: u() };
        self.with(room, |s, cx| s.ready(cx, req).map(drop).map_err(says))
    }

    fn announce(&mut self, room: Option<usize>) -> Result<(), String> {
        let req = methods::announce::Request {
            grant_minter: CAME,
            unknown_: u(),
        };
        self.with(room, |s, cx| s.announce(cx, req).map(drop).map_err(says))
    }

    fn report(&mut self, room: Option<usize>) -> Result<(), String> {
        let req = methods::report::Request {
            status: types::Status::FAILED,
            detail: 1,
            waiting_for: None,
            unknown_: u(),
        };
        self.with(room, |s, cx| s.report(cx, req).map(drop).map_err(says))
    }

    fn offer(
        &mut self,
        room: Option<usize>,
        number: u16,
        meta: &InterfaceMeta,
        session: CapRef,
    ) -> Result<(), String> {
        let req = methods::offer::Request {
            number,
            interface: meta.id,
            major: meta.major,
            session,
            unknown_: u(),
        };
        self.with(room, |s, cx| s.offer(cx, req).map(drop).map_err(says))
    }

    fn configure(&mut self, room: Option<usize>, core: u16) -> Result<(), String> {
        let req = methods::configure::Request {
            context: CAME,
            core,
            budget: 1_000,
            period: 100_000,
            extra_refills: 2,
            badge: 9,
            unknown_: u(),
        };
        self.with(room, |s, cx| s.configure(cx, req).map(drop).map_err(says))
    }
}

fn is_refused(r: Result<(), String>) {
    let why = r.unwrap_err();
    assert!(why.contains("MethodNotGranted"), "{why}");
}

/// The order of `aspis_driver::server`, which every server starts by.
#[test]
fn a_program_starts_as_the_root_servers_do() {
    let mut p = Programs::default();
    p.runs.open(2, 40);
    let room = Some(2);
    assert_eq!(p.announce(room), Ok(()));
    is_refused(p.ready(room));
    assert!(p.out.ready.is_empty(), "it couldn't be asked anything");
    assert_eq!(p.offer(room, 0, &lifecycle::META, CAME), Ok(()));
    assert_eq!(p.ready(room), Ok(()));
    // Once more changes nothing, as the interface says.
    assert_eq!(p.ready(room), Ok(()));
    assert_eq!(p.report(room), Ok(()));
    assert_eq!(p.out.kept, [(2, 40, 77)]);
    assert_eq!(p.out.ready, [(2, 40)]);
    is_refused(p.announce(room));
    is_refused(p.offer(room, 0, &lifecycle::META, CAME));
}

#[test]
fn only_its_lifecycle_session_once() {
    let mut p = Programs::default();
    p.runs.open(0, 1);
    let room = Some(0);
    is_refused(p.offer(room, 1, &lifecycle::META, CAME));
    is_refused(p.offer(room, 0, &context::META, CAME));
    is_refused(p.offer(room, 0, &lifecycle::META, OWN));
    is_refused(p.offer(room, 0, &lifecycle::META, CapRef(2)));
    assert!(p.out.kept.is_empty());
    // It found no slot. Then the program may try again.
    p.out.refuses = true;
    is_refused(p.offer(room, 0, &lifecycle::META, CAME));
    p.out.refuses = false;
    assert_eq!(p.offer(room, 0, &lifecycle::META, CAME), Ok(()));
    is_refused(p.offer(room, 0, &lifecycle::META, CAME));
    p.out.refuses = true;
    is_refused(p.ready(room));
}

#[test]
fn the_shares_of_its_threads() {
    let mut p = Programs::default();
    p.runs.open(0, 1);
    assert_eq!(p.configure(Some(0), ROOM_CORE), Ok(()));
    let share = Share {
        budget_us: 1_000,
        period_us: 100_000,
        extra_refills: 2,
        badge: 9,
    };
    assert_eq!(p.out.configured, [(77, share)]);
    // No other core, whatever the kernel would say.
    for core in [0, 2, u16::MAX] {
        let why = p.configure(Some(0), core).unwrap_err();
        assert!(why.contains("InvalidArgument"), "{why}");
    }
    assert_eq!(p.out.configured.len(), 1);
    for (why, name) in [
        (NotConfigured::OverShare, "OverShare"),
        (NotConfigured::Busy, "Busy"),
        (NotConfigured::Invalid, "InvalidArgument"),
    ] {
        p.out.not_configured = Some(why);
        assert!(p.configure(Some(0), ROOM_CORE).unwrap_err().contains(name));
    }
}

/// One that is over, or that nobody knows, has no part in anything.
#[test]
fn nobody_says_nothing() {
    let mut p = Programs::default();
    p.runs.open(1, 1);
    assert_eq!(p.offer(Some(1), 0, &lifecycle::META, CAME), Ok(()));
    p.runs.close(1);
    p.runs.open(ROOMS, 1);
    for room in [None, Some(0), Some(1), Some(ROOMS), Some(usize::MAX)] {
        is_refused(p.ready(room));
        is_refused(p.announce(room));
        is_refused(p.report(room));
        is_refused(p.offer(room, 0, &lifecycle::META, CAME));
        is_refused(p.configure(room, ROOM_CORE));
    }
    assert_eq!(p.out.kept.len(), 1);
    assert!(p.out.configured.is_empty() && p.out.ready.is_empty());
    // The next run in that room begins anew.
    p.runs.open(1, 2);
    is_refused(p.ready(Some(1)));
    assert_eq!(p.offer(Some(1), 0, &lifecycle::META, CAME), Ok(()));
    assert_eq!(p.ready(Some(1)), Ok(()));
    assert_eq!(p.out.ready, [(1, 2)]);
}
