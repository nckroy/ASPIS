// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The guardian's loop (ADR 0051, rule 3; ADR 0056, rule 3;
//! `specs/PassiveGuardian.tla`), over a kernel of its own that keeps what the
//! guardian may assume: which kernel calls each fault takes, when the count
//! grows, that the start is the same loop with one deadline, and what ends it.
//!
//! The faults are the kernel's own octets (`kmsg`). What the real kernel's
//! results mean to a guardian is in `tests/results.rs`. Every loop has a bound:
//! the kernel here panics after [`MOST`] calls.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use aspis_rt::{
    ipc::Delivered,
    kernel::{SchedContext, Thread, Untyped},
    slots::{CSlot, Slots},
};
use aspis_session::{
    Guardian,
    guardian::{Charge, FAULTS, Guards, STARTED, Unbound, Unguarded, Unheard},
    kernel::RecvError,
};
use aspis_startup_block::SelfRecord;
use idl_rt::kernel::{Bytes, Slot};
use kmsg::{Fault, Site};

/// The most kernel calls of a test.
const MOST: usize = 100_000;

/// What the worker does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Now {
    /// Its first receive is next.
    Starts,
    /// Its caller leaves in the middle of a request.
    Left,
    /// Its caller's budget runs out.
    CallerSpent,
    /// It runs on the spare, whose budget runs out.
    SpareSpent,
    /// It sends this, on this badge.
    Says(u64, &'static [u8]),
    /// A fault that no timeout endpoint gets.
    OtherFault,
    /// It does nothing for so many counts.
    Rests(u64),
}
use Now::{CallerSpent, Left, Rests, Says, SpareSpent, Starts};

/// Everything that the guardian and the test share.
#[derive(Default)]
struct Rig {
    now: Cell<u64>,
    ahead: RefCell<VecDeque<Now>>,
    /// Whether the spare is bound to the worker, and whether the worker's
    /// reply object is there.
    bound: Cell<bool>,
    reply: Cell<bool>,
    /// The worker waits for the answer to a fault.
    held: Cell<bool>,
    ops: RefCell<Vec<&'static str>>,
    made: Cell<usize>,
    /// The call of this name fails.
    fails: Cell<&'static str>,
    /// The count of rescues, at each bind.
    counted: RefCell<Vec<u64>>,
    /// The deadline of each wait.
    deadlines: RefCell<Vec<Option<u64>>>,
}

#[derive(Clone)]
struct Fake(Rc<Rig>, &'static AtomicU64);

impl Fake {
    /// Records a call. Whether it goes well.
    fn op(&self, name: &'static str) -> bool {
        self.0.made.set(self.0.made.get() + 1);
        assert!(self.0.made.get() < MOST, "the guardian doesn't end");
        self.0.now.set(self.0.now.get() + 1);
        self.0.ops.borrow_mut().push(name);
        self.0.fails.get() != name
    }
}

fn octets(f: Fault) -> Bytes<960> {
    let mut out = [0; kmsg::MAX_LEN];
    let n = kmsg::fault(&Site::new(0x40_0000, 0, 0), &f, &mut out);
    Bytes::from_slice(&out[..n]).unwrap()
}

/// The badges of contexts, which their clients chose. A guardian that went by
/// them would take each for the other.
const TIMEOUT: Fault = Fault::Timeout {
    badge: 7,
    used: 1_000,
};
const WITHDRAWN: Fault = Fault::ContextWithdrawn { badge: 0 };

impl Guards for Fake {
    fn now(&self) -> u64 {
        self.0.now.get()
    }

    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        deadline: Option<u64>,
    ) -> Result<Delivered, Unheard> {
        assert_eq!((on, reply), (slot(ENDPOINT), slot(OWN_REPLY)));
        let r = &self.0;
        r.deadlines.borrow_mut().push(deadline);
        if !self.op("reply_recv") {
            return Err(Unheard::Failed(RecvError::Other));
        }
        r.held.set(false);
        loop {
            let Some(next) = r.ahead.borrow_mut().pop_front() else {
                // Nothing comes any more.
                let Some(d) = deadline else {
                    return Err(Unheard::Failed(RecvError::Canceled));
                };
                r.now.set(r.now.get().max(d));
                return Err(Unheard::TimedOut);
            };
            let fault = |f| {
                r.held.set(true);
                (FAULTS, octets(f))
            };
            let (badge, data) = match next {
                Rests(n) => {
                    let at = r.now.get() + n;
                    if let Some(d) = deadline.filter(|d| at >= *d) {
                        r.now.set(d);
                        return Err(Unheard::TimedOut);
                    }
                    r.now.set(at);
                    continue;
                }
                Starts => (STARTED, Bytes::default()),
                Says(badge, data) => (badge, Bytes::from_slice(data).unwrap()),
                Left => {
                    // A receive gave the spare up, and a call came.
                    r.bound.set(false);
                    fault(WITHDRAWN)
                }
                CallerSpent => {
                    r.bound.set(false);
                    // What the kernel sends once the call has ended.
                    r.ahead.borrow_mut().push_front(Left);
                    fault(TIMEOUT)
                }
                SpareSpent => {
                    assert!(r.bound.get(), "the script: the spare isn't lent");
                    fault(TIMEOUT)
                }
                Now::OtherFault => fault(Fault::Capability {
                    address: 5,
                    problem: kmsg::CapProblem::Empty,
                }),
            };
            assert!(r.reply.get(), "the worker has no reply object");
            return Ok(Delivered {
                badge,
                data,
                ..Delivered::default()
            });
        }
    }

    fn bind(&self, thread: Thread, context: SchedContext) -> bool {
        assert_eq!((thread.address(), context.address()), (WORKER, SPARE));
        assert!(self.0.held.get(), "the worker runs");
        self.0.counted.borrow_mut().push(self.1.load(Relaxed));
        // The kernel refuses a second.
        self.op("bind") && !self.0.bound.replace(true)
    }

    fn unbind(&self, thread: Thread) -> Result<(), Unbound> {
        assert_eq!(thread.address(), WORKER);
        if !self.op("unbind") {
            return Err(Unbound::Other);
        }
        let bound = self.0.bound.replace(false);
        bound.then_some(()).ok_or(Unbound::NotBound)
    }

    fn delete_reply(&self, reply: CSlot) -> bool {
        assert_eq!(reply, slot(REPLY));
        self.op("delete") && self.0.reply.replace(false)
    }

    fn make_reply(&self, piece: Untyped, to: CSlot) -> bool {
        assert_eq!((piece.address(), to), (PIECE, slot(REPLY)));
        self.op("make") && !self.0.reply.replace(true)
    }
}

const ENDPOINT: u64 = 1;
const OWN_REPLY: u64 = 2;
const REPLY: u64 = 3;
const WORKER: u64 = 4;
const SPARE: u64 = 5;
const PIECE: u64 = 6;

fn slot(index: u64) -> CSlot {
    let all = Slots::from_self(&SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        first_free: 128,
        ..SelfRecord::default()
    });
    all.unwrap().slot(index).unwrap()
}

/// A guardian whose worker was just resumed on the spare, and does this.
fn guards(ahead: &[Now]) -> (Rc<Rig>, &'static AtomicU64, Guardian<'static, Fake>) {
    let rig = Rc::new(Rig::default());
    rig.ahead.borrow_mut().extend(ahead);
    rig.bound.set(true);
    rig.reply.set(true);
    let rescues: &'static AtomicU64 = Box::leak(Box::default());
    let charge = Charge {
        endpoint: slot(ENDPOINT),
        reply: slot(OWN_REPLY),
        worker: Thread::from(Slot(WORKER)),
        spare: SchedContext::from(Slot(SPARE)),
        worker_reply: slot(REPLY),
        piece: Untyped::from(Slot(PIECE)),
        rescues,
    };
    let g = Guardian::new(Fake(rig.clone(), rescues), charge);
    (rig, rescues, g)
}

/// Nothing comes any more, which the fake tells as a cancel.
const OVER: Unguarded = Unguarded::Receive(RecvError::Canceled);

#[test]
fn each_fault_has_its_row() {
    let wait = "reply_recv";
    for (what, ops, count) in [
        (&[Left][..], &["bind", wait][..], 1),
        (
            &[CallerSpent],
            &["unbind", "delete", "make", wait, "bind", wait],
            1,
        ),
        (
            &[Left, SpareSpent, SpareSpent],
            &["bind", wait, "unbind", "bind", wait, "unbind", "bind", wait],
            1,
        ),
        // The caller leaves while the guardian sees to its budget: the
        // kernel sends the same.
        (
            &[Left, CallerSpent, Left],
            &[
                "bind", wait, "unbind", "delete", "make", wait, "bind", wait, "bind", wait,
            ],
            3,
        ),
    ] {
        let (rig, rescues, mut g) = guards(&[Starts]);
        assert_eq!(g.run_until_started(1_000), Ok(()));
        rig.ahead.borrow_mut().extend(what);
        rig.ops.borrow_mut().clear();
        rig.deadlines.borrow_mut().clear();
        assert_eq!(g.run(), OVER);
        assert_eq!(rig.ops.borrow()[1..], *ops, "{what:?}");
        assert_eq!(rescues.load(Relaxed), count, "{what:?}");
        let all = rig.deadlines.borrow();
        assert!(all.iter().all(Option::is_none), "a wait with a deadline");
    }
}

/// The worker reads the count once it runs again, so it has grown by then.
#[test]
fn a_rescue_is_counted_before_the_spare_is_lent() {
    let (rig, _, mut g) = guards(&[Starts, Left, SpareSpent, CallerSpent, Left]);
    assert_eq!(g.run_until_started(1_000), Ok(()));
    assert_eq!(g.run(), OVER);
    // The second is the spare's refill, which is no rescue.
    assert_eq!(*rig.counted.borrow(), [1, 1, 2, 3]);
}

/// A fault before "started", one that is queued between the two calls, and
/// one after.
#[test]
fn a_fault_is_answered_whenever_it_comes() {
    let (rig, rescues, mut g) = guards(&[SpareSpent, Rests(20), SpareSpent, Starts]);
    assert_eq!(g.run_until_started(1_000), Ok(()));
    let wait = "reply_recv";
    let refill = ["unbind", "bind", wait];
    assert_eq!(
        rig.ops.borrow()[..],
        [&[wait][..], &refill, &refill].concat()
    );
    let all = rig.deadlines.borrow().clone();
    assert_eq!(all, [Some(1_000); 3], "one deadline for the whole start");

    // The program announces itself here, and the first request is served
    // already.
    rig.ahead.borrow_mut().extend([Left, Rests(5_000), Left]);
    rig.ops.borrow_mut().clear();
    assert_eq!(rescues.load(Relaxed), 0);
    assert_eq!(g.run(), OVER);
    assert_eq!(rig.ops.borrow()[..], [wait, "bind", wait, "bind", wait]);
    assert_eq!(rescues.load(Relaxed), 2);
}

#[test]
fn a_start_that_never_succeeds_ends_at_its_deadline() {
    // The worker is silent.
    let (rig, _, mut g) = guards(&[]);
    assert_eq!(g.run_until_started(1_000), Err(Unguarded::NotStarted));
    assert_eq!(rig.now.get(), 1_000);

    // It uses the spare up again and again: one refill is 50 counts.
    let all = [SpareSpent, Rests(50)].repeat(1_000);
    let (rig, _, mut g) = guards(&all);
    assert_eq!(g.run_until_started(1_000), Err(Unguarded::NotStarted));
    assert!((1_000..1_060).contains(&rig.now.get()), "{}", rig.now.get());

    // There is always a fault in the queue, so no wait ever times out.
    let (rig, _, mut g) = guards(&[SpareSpent; 10_000]);
    assert_eq!(g.run_until_started(1_000), Err(Unguarded::NotStarted));
    assert!((1_000..1_010).contains(&rig.now.get()), "{}", rig.now.get());

    // A deadline that has passed.
    let (rig, _, mut g) = guards(&[Starts]);
    assert_eq!(g.run_until_started(0), Err(Unguarded::NotStarted));
    assert_eq!(rig.ops.borrow()[..], [""; 0]);
}

#[test]
fn a_call_that_the_kernel_refuses_ends_it() {
    for (op, what, end) in [
        ("bind", Left, Unguarded::Bind),
        ("unbind", CallerSpent, Unguarded::Unbind),
        ("delete", CallerSpent, Unguarded::Delete),
        ("make", CallerSpent, Unguarded::Make),
        ("reply_recv", Left, Unguarded::Receive(RecvError::Other)),
    ] {
        for before in [false, true] {
            let (rig, _, mut g) = guards(&[]);
            rig.ahead.borrow_mut().push_back(what);
            rig.fails.set(op);
            let got = match before {
                true => g.run_until_started(1_000).unwrap_err(),
                false => g.run(),
            };
            assert_eq!(got, end, "{op}");
            assert_eq!(rig.ops.borrow().last(), Some(&op));
        }
    }
}

#[test]
fn a_message_that_is_no_fault_of_the_workers_ends_it() {
    let ahead = [
        (Says(3, b""), 3),
        (Says(0, b""), 0),
        (Says(FAULTS, b""), FAULTS),
        (
            Says(FAULTS, b"no fault, but as long as the header of one"),
            1,
        ),
        (Now::OtherFault, FAULTS),
    ];
    for (what, badge) in ahead {
        let (rig, rescues, mut g) = guards(&[what]);
        let end = Unguarded::Message { badge };
        assert_eq!(g.run_until_started(1_000), Err(end), "{what:?}");
        assert_eq!(rig.ops.borrow()[..], ["reply_recv"]);
        assert_eq!(rescues.load(Relaxed), 0);
    }
    // It starts once.
    let (_, _, mut g) = guards(&[Starts, Starts]);
    assert_eq!(g.run_until_started(1_000), Ok(()));
    assert_eq!(g.run(), Unguarded::Message { badge: STARTED });
}

/// The badge tells a fault from the plain send, whatever the octets.
#[test]
fn a_plain_send_with_a_faults_octets_is_the_start() {
    let fault = octets(WITHDRAWN);
    let fault: &'static [u8] = Vec::leak(fault.as_slice().to_vec());
    let (_, rescues, mut g) = guards(&[Says(STARTED, fault)]);
    assert_eq!(g.run_until_started(1_000), Ok(()));
    assert_eq!(rescues.load(Relaxed), 0);
}

/// Random faults, as the worker may raise them: the count is that of the
/// callers that left, and no fault takes more than five calls.
#[test]
fn seeded_faults() {
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    let mut below = |n: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % n
    };
    for run in 0..200 {
        let mut ahead = Vec::new();
        for _ in 0..below(4) {
            ahead.push(SpareSpent);
        }
        let started = ahead.len();
        ahead.push(Starts);
        let mut left = 0;
        for _ in 0..below(200) {
            left += 1;
            ahead.push(if below(2) == 0 { Left } else { CallerSpent });
            for _ in 0..below(4) {
                ahead.push(SpareSpent);
            }
        }
        let (rig, rescues, mut g) = guards(&ahead);
        assert_eq!(g.run_until_started(1_000), Ok(()), "run {run}");
        assert_eq!(rig.ops.borrow().len(), 1 + 3 * started, "run {run}");
        assert_eq!(g.run(), OVER, "run {run}");
        assert_eq!(rescues.load(Relaxed), left, "run {run}");
        let ops = rig.ops.borrow();
        let most = ops.split(|op| *op == "reply_recv").map(<[_]>::len).max();
        assert!(
            most.unwrap() < 5,
            "run {run}: a fault took {most:?} and a wait"
        );
        assert!(rig.reply.get(), "run {run}");
    }
}
