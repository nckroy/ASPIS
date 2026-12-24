// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One worker of the network server and one manager, a job at a time (C29).
//! Whatever comes of a job, no slot is lost and no session is left open.

#[path = "../../session/tests/common/plain.rs"]
mod plain;

use std::cell::Cell;
use std::rc::Rc;

use aspis_call::header::{Answer, Info, Message, RequestId, ResponseHead};
use aspis_call::spill::SpillRef;
use aspis_call::stream::StreamOpen;
use aspis_call::testing::net;
use aspis_rpc::calls::limits::{MARK, PIECE};
use aspis_rpc::calls::{Body, Brought, Done, End, Pass, What};
use aspis_rpc::peers::limits::SECOND;
use aspis_rpc::threads::{ASKS, Worker};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel, Space,
    testing::{Fault, Node, Op, Thread},
};
use idl_rt::cap::Rights;
use idl_rt::error::Outcome;
use idl_rt::wire::Writer;
use plain::{CLOSE, Plain, SESSION};

const BIND: u16 = 1;
const EXPORTED: u16 = 0xFF09;
const DUP: u16 = 0xFF08;
const STREAM_CLOSE: u16 = 0xFF02;
/// What a call needs, and no more.
const CALLS: Rights = Rights(10);
const PEER: [u8; 32] = [7; 32];
/// The badge of the session that the manager gives.
const GIVEN: u64 = 77;

/// A manager that gives as many sessions as the test says, and answers
/// `session_exported` with this body, which has to be empty.
fn manager(sessions: usize, exported: &'static [u8]) -> Plain {
    Plain::new(Box::new(move |r, k: &Thread, w| {
        let mut gives = [None; 3];
        match r.head.method {
            EXPORTED => w.put(exported).unwrap(),
            BIND => {
                w.put(&[1, 2, 3]).unwrap();
                for (i, to) in gives.iter_mut().enumerate().take(sessions) {
                    let at = k.slot(10 + i as u64);
                    k.mint(k.slot(1), at, GIVEN + i as u64).unwrap();
                    *to = Some(at);
                }
            }
            // Its body is a capability's index and an empty tail.
            DUP => {
                w.put(&[0, 0, 0, 0, 0]).unwrap();
                let at = k.slot(10);
                k.mint(k.slot(1), at, DUPLICATE).unwrap();
                gives[0] = Some(at);
            }
            _ => {}
        }
        gives
    }))
}

/// The engine's part: an endpoint that says which of the capabilities that a
/// worker shows it are its own. The worker's capability for it, which is
/// there for good.
fn engine(p: &Plain) -> CSlot {
    let k = p.node.process();
    let at = |i| k.slot(i);
    let (endpoint, reply, receive) = (at(1), at(2), [at(3), at(4), at(5)]);
    k.endpoint(endpoint);
    k.reply_object(reply);
    let asks = p.client.slot(ENGINE);
    p.node
        .give((&k, endpoint), (&p.client, asks), SESSION, ASKS);
    p.node.give(
        (&k, endpoint),
        (&p.client, p.client.slot(OWN)),
        SESSION,
        OWN,
    );
    let me = k.clone();
    p.node.serve(&k, endpoint, move || {
        while let Ok(d) = me.recv(endpoint, reply, &receive, None) {
            assert_eq!((d.badge, d.data.as_slice()), (ASKS, &[3][..]));
            let mut octets = Vec::new();
            for i in 0..3 {
                let is_own = d.unwrapped & (1 << i) != 0;
                let badge = if is_own { d.badges.as_slice()[i] } else { 0 };
                octets.extend(badge.to_be_bytes());
            }
            me.reply(reply, &octets, &[None; 3]).unwrap();
            receive.iter().for_each(|c| {
                me.delete(*c);
            });
        }
    });
    asks
}

/// The methods of the worker's calls to the manager since the last time.
fn called(p: &Plain) -> Vec<u16> {
    let ops = p.client.take_ops().into_iter();
    let of = |op| match op {
        Op::Call(s) if s.octets.len() > 1 => Some(s.method()),
        _ => None,
    };
    ops.filter_map(of).collect()
}

/// The client has these, and what is there for good.
fn check(p: &Plain, has: &[CSlot]) {
    let fixed = [ENGINE, OWN].map(|i| p.client.slot(i));
    let mut all = [has, &fixed].concat();
    all.sort_unstable_by_key(|c| c.address);
    p.check(&all);
}

/// The slots of the worker's capability for the engine, and of a badge of
/// the engine's, which is this one.
const ENGINE: u64 = 20;
const OWN: u64 = 21;
/// The badge that the manager makes when it is asked for another.
const DUPLICATE: u64 = 88;

fn bind(on: CSlot, p: &Plain) -> What<CSlot> {
    call(on, p, true, Vec::new())
}

fn call(on: CSlot, p: &Plain, bind: bool, caps: Vec<Pass<CSlot>>) -> What<CSlot> {
    let deadline = p.node.now() + 500;
    let n = caps.len() as u8;
    What::Call {
        on,
        message: net::request(BIND, RequestId([3; 16]), deadline, &[n]),
        caps,
        body: None,
        deadline,
        peer: PEER,
        bind,
    }
}

/// Does a job that leaves no session open.
fn run(worker: &mut Worker<'_, Thread>, what: &What<CSlot>) -> End<CSlot> {
    let Done { end, open } = worker.run(what, None);
    assert_eq!(open, []);
    end
}

fn close(on: CSlot) -> What<CSlot> {
    What::Close { on: vec![on] }
}

fn no(end: End<CSlot>) -> (&'static str, Outcome, bool) {
    match end {
        End::Error {
            outcome,
            error,
            ended,
            ..
        } => (error.name().unwrap(), outcome, ended),
        end => panic!("{end:?}"),
    }
}

/// The sessions of an answer.
fn brought(end: End<CSlot>) -> Vec<Brought<CSlot>> {
    match end {
        End::Answer { sessions, .. } => sessions,
        end => panic!("{end:?}"),
    }
}

#[test]
fn a_session_is_marked_before_anybody_has_it() {
    let p = manager(1, &[]);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let End::Answer { body, sessions, .. } = run(&mut worker, &bind(on, &p)) else {
        panic!("no answer");
    };
    assert_eq!(body, Body::Short(vec![1, 2, 3]));
    let [
        Brought {
            cap: session,
            own: None,
        },
    ] = sessions[..]
    else {
        panic!("{sessions:?}");
    };
    assert_eq!(p.client.holds(session).unwrap().badge, GIVEN);
    assert_eq!(called(&p), [BIND, EXPORTED]);
    // The engine takes it. Then it is no business of the worker's.
    let taken = p.client.slot(2);
    p.client.move_to(session, taken).unwrap();
    assert_eq!(run(&mut worker, &close(taken)), End::Closed);
    assert_eq!(*p.closed.borrow(), [GIVEN]);
    let has = [on, taken];
    check(&p, &has);

    // It has no room for this one, and gives it back.
    let sessions = brought(run(&mut worker, &bind(on, &p)));
    let end = run(&mut worker, &close(sessions[0].cap));
    assert_eq!(end, End::Closed);
    assert_eq!(p.closed.borrow().len(), 2);
    check(&p, &has);
}

#[test]
fn a_session_that_does_not_go_is_closed() {
    // Its manager can't be told, or gives none.
    for (sessions, exported, calls) in [
        (1, &[1][..], &[BIND, EXPORTED, CLOSE][..]),
        (2, &[1], &[BIND, EXPORTED, CLOSE, CLOSE]),
    ] {
        let p = manager(sessions, exported);
        let on = p.give(1, 5);
        let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
        let end = run(&mut worker, &bind(on, &p));
        let failed = ("capability_not_remotable", Outcome::Failed, false);
        assert_eq!(no(end), failed);
        assert_eq!(called(&p), calls);
        assert_eq!(p.closed.borrow().len(), sessions);
        check(&p, &[on]);
    }
    let p = manager(0, &[]);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    assert_eq!(brought(run(&mut worker, &bind(on, &p))), []);
    check(&p, &[on]);
}

/// What the other node hears, for each way that a call ends without an
/// answer, of a bind and of a call on a session.
#[test]
fn a_call_that_gets_no_answer() {
    use Outcome::{Indeterminate, Unreachable};
    let late = ("deadline_passed", Unreachable, false);
    let canceled = ("canceled", Unreachable, false);
    let exited = ("indeterminate", Indeterminate, true);
    let gone = ("session_ended", Unreachable, true);
    let no_manager = ("unreachable", Unreachable, false);
    let refused = ("internal", Outcome::Refused, false);
    for (fault, of_bind, of_call) in [
        (Fault::TimeOutBefore, Some(late), Some(late)),
        (Fault::TimeOutAfter, None, None),
        (Fault::CancelBefore, Some(canceled), Some(canceled)),
        (Fault::CancelAfter, None, None),
        (Fault::Exit, Some(exited), Some(exited)),
        (Fault::Gone, Some(no_manager), Some(gone)),
        (Fault::Refuse, Some(refused), Some(refused)),
        (Fault::Unknown, None, None),
        (Fault::Unreadable, None, None),
    ] {
        for (is_bind, expected) in [(true, of_bind), (false, of_call)] {
            let p = manager(0, &[]);
            let on = p.give(1, 5);
            let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
            let what = call(on, &p, is_bind, Vec::new());
            p.client.fault([fault]);
            match (run(&mut worker, &what), expected) {
                (End::Lost, None) => {}
                (end, Some(expected)) => assert_eq!(no(end), expected, "{fault:?}"),
                (end, None) => panic!("{fault:?}: {end:?}"),
            }
            // It goes on with the next one.
            assert!(matches!(
                run(&mut worker, &bind(on, &p)),
                End::Answer { .. }
            ));
            check(&p, &[on]);
        }
    }
}

/// Three sessions come with an answer: one is a badge of the engine's own.
/// Its manager is at another node, and isn't told.
#[test]
fn whose_a_session_is() {
    let p = Plain::new(Box::new(|r, k: &Thread, w| {
        let mut gives = [None; 3];
        if r.head.method == BIND {
            w.put(&[1]).unwrap();
            let [one, two] = [10, 11].map(|i| k.slot(i));
            k.mint(k.slot(1), one, GIVEN).unwrap();
            k.mint(k.slot(1), two, GIVEN + 1).unwrap();
            // What came with the request goes back.
            let back = k.slot(12);
            k.copy(k.slot(3), back, SESSION).unwrap();
            gives = [Some(one), Some(back), Some(two)];
        }
        gives
    }));
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let pass = Pass {
        cap: p.client.slot(OWN),
        dup: None,
    };
    let end = run(&mut worker, &call(on, &p, false, vec![pass]));
    let own: Vec<_> = brought(end).iter().map(|b| b.own).collect();
    assert_eq!(own, [None, Some(OWN), None]);
    assert_eq!(called(&p), [BIND, EXPORTED, EXPORTED]);
    // The engine took none of them, and the slots are the worker's again.
    assert_eq!(run(&mut worker, &What::Close { on: vec![] }), End::Closed);
    check(&p, &[on]);
}

/// Sessions that came back: each gets a new badge, which is the manager's
/// just when the method ran.
#[test]
fn new_badges() {
    let p = manager(0, &[]);
    let [on, one] = [(1, 5), (2, 6)].map(|(i, b)| p.give(i, b));
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let dup = Pass {
        cap: one,
        dup: Some(CALLS),
    };
    let end = run(&mut worker, &call(on, &p, false, vec![dup, dup]));
    assert!(matches!(end, End::Answer { .. }));
    assert_eq!(called(&p), [DUP, DUP, BIND]);
    assert_eq!(*p.closed.borrow(), []);
    check(&p, &[on, one]);
    // The call never came to run.
    p.client.before(
        |op| matches!(op, Op::Call(s) if s.octets.len() > 1 && s.method() == BIND),
        || Some(Fault::TimeOutBefore),
    );
    let end = run(&mut worker, &call(on, &p, false, vec![dup]));
    assert_eq!(no(end).1, Outcome::Unreachable);
    assert_eq!(*p.closed.borrow(), [DUPLICATE]);
    check(&p, &[on, one]);

    // Two for a client, for as long as the engine takes to take them.
    let what = What::Dup {
        caps: vec![(one, CALLS), (one, SESSION)],
        deadline: p.node.now() + 500,
    };
    let End::Dups(all) = run(&mut worker, &what) else {
        panic!("no badges");
    };
    let rights = |c: &CSlot| p.client.holds(*c).unwrap().rights;
    let rights: Vec<_> = all.iter().map(rights).collect();
    assert_eq!(rights, [CALLS, SESSION]);
    let end = run(&mut worker, &What::Close { on: all });
    assert_eq!(end, End::Closed);
    assert_eq!(p.closed.borrow().len(), 3);
    check(&p, &[on, one]);
}

/// Of three sessions that go, the second one's manager is gone.
#[test]
fn marks() {
    let p = manager(0, &[]);
    let all = [(1, 5), (2, 6), (3, 7)].map(|(i, b)| p.give(i, b));
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let what = What::Mark {
        caps: all.to_vec(),
        peer: PEER,
        deadline: p.node.now() + 500,
    };
    assert_eq!(run(&mut worker, &what), End::Marked { failed: None });
    assert_eq!(called(&p), [EXPORTED; 3]);
    p.client.fault([None, Some(Fault::Gone)]);
    let failed = Some(all[1]);
    assert_eq!(run(&mut worker, &what), End::Marked { failed });
    assert_eq!(called(&p), [EXPORTED; 2]);
    check(&p, &all);
}

/// A close that gets no answer isn't one. The engine hears of it, still has
/// the session, and has it closed again.
#[test]
fn a_close_that_nobody_answers() {
    for fault in Fault::ALL {
        let p = manager(0, &[]);
        let [one, two] = [(1, 5), (2, 6)].map(|(i, b)| p.give(i, b));
        let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
        p.client.fault([fault]);
        let on = vec![one, two];
        let Done { end, open } = worker.run(&What::Close { on }, None);
        assert_eq!(end, End::Closed);
        // Only one that the kernel says is gone is as good as closed.
        let expected = if fault == Fault::Gone {
            vec![]
        } else {
            vec![one]
        };
        assert_eq!(open, expected, "{fault:?}");
        assert!(p.closed.borrow().contains(&6));
        for cap in open {
            assert_eq!(run(&mut worker, &close(cap)), End::Closed);
            assert!(p.closed.borrow().contains(&5), "{fault:?}");
        }
        check(&p, &[one, two]);
    }
}

/// The same for sessions that are the worker's own: what an answer brought
/// that can't go on, and a new badge that no manager took. The engine takes
/// each from where it is.
#[test]
fn a_close_of_the_workers_own_that_nobody_answers() {
    let is_close = |op: &Op| matches!(op, Op::Call(s) if s.octets.len() > 1 && s.method() == CLOSE);
    for has_room in [true, false] {
        let p = manager(2, &[1]);
        let on = p.give(1, 5);
        let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
        p.client.before(is_close, || Some(Fault::TimeOutAfter));
        let Done { end, open } = worker.run(&bind(on, &p), None);
        assert_eq!(no(end).1, Outcome::Failed);
        let [left] = open[..] else { panic!("{open:?}") };
        assert_eq!(p.client.holds(left).unwrap().badge, GIVEN);
        let mut has = vec![on];
        let left = match has_room {
            true => {
                let taken = p.client.slot(2);
                p.client.move_to(left, taken).unwrap();
                has.push(taken);
                taken
            }
            // It is still the worker's.
            false => left,
        };
        // And once more.
        p.client.before(is_close, || Some(Fault::TimeOutBefore));
        let Done { open, .. } = worker.run(&close(left), None);
        assert_eq!(open, [left]);
        assert_eq!(run(&mut worker, &close(left)), End::Closed);
        assert_eq!(*p.closed.borrow(), [GIVEN, GIVEN + 1, GIVEN]);
        check(&p, &has);
    }
    let p = manager(0, &[]);
    let [on, one] = [(1, 5), (2, 6)].map(|(i, b)| p.give(i, b));
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let is_bind = |op: &Op| matches!(op, Op::Call(s) if s.octets.len() > 1 && s.method() == BIND);
    p.client.before(is_bind, || Some(Fault::TimeOutBefore));
    p.client.before(is_close, || Some(Fault::CancelBefore));
    let dup = Pass {
        cap: one,
        dup: Some(CALLS),
    };
    let what = call(on, &p, false, vec![dup]);
    let Done { end, open } = worker.run(&what, None);
    assert_eq!(no(end).1, Outcome::Unreachable);
    assert_eq!(open.len(), 1);
    assert_eq!(*p.closed.borrow(), []);
    assert_eq!(run(&mut worker, &close(open[0])), End::Closed);
    assert_eq!(*p.closed.borrow(), [DUPLICATE]);
    check(&p, &[on, one]);
}

/// Every manager takes nearly as long as it may to be told, or to make a new
/// badge. There is one limit for all of them, and not one for each.
#[test]
fn all_marks_have_one_limit() {
    let slow = |sessions: usize| {
        Plain::new(Box::new(move |r, k: &Thread, w| {
            let mut gives = [None; 3];
            let count = match r.head.method {
                BIND => sessions,
                DUP => {
                    w.put(&[0, 0, 0, 0, 0]).unwrap();
                    1
                }
                _ => 0,
            };
            for (i, to) in gives.iter_mut().enumerate().take(count) {
                let at = k.slot(10 + i as u64);
                k.mint(k.slot(1), at, GIVEN + i as u64).unwrap();
                *to = Some(at);
            }
            if matches!(r.head.method, EXPORTED | DUP) {
                k.node().pass(600);
            }
            gives
        }))
    };
    let limits = |p: &Plain, method: u16| {
        let ops = p.client.take_ops().into_iter();
        let of = |op| match op {
            Op::Call(s) if s.octets.len() > 1 && s.method() == method => s.deadline,
            _ => None,
        };
        ops.filter_map(of).collect::<Vec<u64>>()
    };
    let most = MARK * 1000 / SECOND;
    let for_long = |what: What<CSlot>, p: &Plain| match what {
        What::Call {
            on,
            caps,
            peer,
            bind,
            ..
        } => What::Call {
            on,
            message: net::request(BIND, RequestId([3; 16]), p.node.now() + 50_000, &[0]),
            caps,
            body: None,
            deadline: p.node.now() + 50_000,
            peer,
            bind,
        },
        what => what,
    };
    // Those of an answer.
    let p = slow(3);
    let on = p.give(1, 5);
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let from = p.node.now();
    let end = run(&mut worker, &for_long(bind(on, &p), &p));
    assert_eq!(brought(end).len(), 3);
    assert_eq!(limits(&p, EXPORTED), [from + most; 3]);
    // Those of a request.
    let p = slow(0);
    let [on, one] = [(1, 5), (2, 6)].map(|(i, b)| p.give(i, b));
    let mut worker = Worker::new(p.caller(), p.client.copier(2), engine(&p));
    let dup = Pass {
        cap: one,
        dup: Some(CALLS),
    };
    let from = p.node.now();
    let what = for_long(call(on, &p, false, vec![dup; 3]), &p);
    assert!(matches!(run(&mut worker, &what), End::Answer { .. }));
    assert_eq!(limits(&p, DUP), [from + most; 3]);
}

/// A long answer goes into the room, a piece at a time. If it can't be had to
/// its end, nothing of it stays there. Whatever else the memory held is as it
/// was: a long request of the same job's, whose rest the engine clears.
#[test]
fn a_long_answer_and_the_room_for_it() {
    const PAGES: usize = 12;
    let len = 2 * PIECE + 100;
    let node = Node::new();
    let (k, client) = (node.process(), node.process());
    let answer: Vec<u8> = (0..len).map(|i| (i % 251) as u8 | 1).collect();
    let [endpoint, reply, memory, shown] = [1, 2, 3, 7].map(|i| k.slot(i));
    k.endpoint(endpoint);
    k.reply_object(reply);
    k.memory(memory, PAGES);
    // Whether the answer opens a stream.
    let opens = Rc::new(Cell::new(false));
    let w = k.map(memory, 0, PAGES as u64, true).unwrap();
    assert!(k.write(&w, 5, &answer));
    let (me, stream) = (k.clone(), opens.clone());
    node.serve(&k, endpoint, move || {
        let receive = [4, 5, 6].map(|i| me.slot(i));
        let Ok(d) = me.recv(endpoint, reply, &receive, None) else {
            return;
        };
        let Ok(Message::Request(r)) = Message::decode(d.data.as_slice()) else {
            panic!("no request");
        };
        let head = ResponseHead {
            answer: Answer::Reply {
                stream: stream.get() && r.head.method == 9,
            },
            info: Info::NONE,
            method: r.head.method,
        };
        let at = SpillRef {
            offset: 5,
            length: len as u64,
        };
        let mut buf = [0; 960];
        let mut w = Writer::new(&mut buf);
        if r.head.method != 9 {
            head.encode(&mut w, None).unwrap();
            let n = w.len();
            me.reply(reply, &buf[..n], &[None; 3]).unwrap();
            return;
        }
        head.encode(&mut w, Some(&at)).unwrap();
        let n = w.len();
        me.copy(memory, shown, Rights::READ).unwrap();
        me.reply(reply, &buf[..n], &[Some(shown), None, None])
            .unwrap();
        assert!(me.delete(shown));
    });
    let on = client.slot(1);
    node.give((&k, endpoint), (&client, on), SESSION, 5);

    let space = Space::new(&mut client.slots());
    let free = space.available();
    let caller = aspis_session::Caller {
        kernel: client.clone(),
        space: &space,
        prefix: || Some(*b"client01"),
        timing: plain::T,
    };
    let of_room = client.slot(2);
    client.memory(of_room, PAGES);
    let room = client.map(of_room, 0, PAGES as u64, true).unwrap();
    let small = client.map(of_room, 0, 2, true).unwrap();
    let mut worker = Worker::new(caller, client.copier(5), client.slot(ENGINE));
    let what = || What::Call {
        on,
        message: net::request(9, RequestId([3; 16]), node.now() + 500, &[]),
        caps: Vec::new(),
        body: None,
        deadline: node.now() + 500,
        peer: PEER,
        bind: false,
    };
    let holds = |room: &<Thread as Kernel>::Window| {
        let mut out = vec![0; PAGES * 4_096];
        assert!(room.read(0, &mut out));
        out
    };
    let with = |from: &[u8]| {
        let mut all = vec![9; PAGES * 4_096];
        all[..from.len()].copy_from_slice(from);
        all
    };
    let mut run = |room: Option<&_>| {
        let Done { end, open } = worker.run(&what(), room);
        assert_eq!(open, []);
        assert_eq!(space.available(), free);
        end
    };

    assert!(client.write(&room, 0, &with(&[])));
    let End::Answer { body, .. } = run(Some(&room)) else {
        panic!("no answer");
    };
    assert_eq!(body, Body::Long(len));
    assert_eq!(holds(&room), with(&answer));

    // A stream can't go to another node, so it is closed: its ID is in there.
    let mut first = [0; StreamOpen::LEN];
    let open = StreamOpen {
        stream: 7,
        start: 0,
    };
    open.encode(&mut Writer::new(&mut first)).unwrap();
    assert!(k.write(&w, 5, &first));
    opens.set(true);
    client.take_ops();
    let end = run(Some(&room));
    assert_eq!(no(end).0, "capability_not_remotable");
    let ops = client.take_ops().into_iter().filter_map(|op| match op {
        Op::Call(s) => Some(s.method()),
        _ => None,
    });
    assert_eq!(ops.collect::<Vec<_>>(), [9, STREAM_CLOSE]);
    assert!(k.write(&w, 5, &answer));
    opens.set(false);

    // The manager takes its memory away after the first piece.
    assert!(client.write(&room, 0, &with(&[])));
    let is_map = |op: &Op| matches!(op, Op::Map { .. });
    client.before(is_map, || None);
    client.before(
        |op| matches!(op, Op::Map { first: 4.., .. }),
        || Some(Fault::Gone),
    );
    assert_eq!(run(Some(&room)), End::Lost);
    assert_eq!(holds(&room), with(&[0; PIECE]));

    // No room, and one that is too small.
    assert!(client.write(&room, 0, &with(&[])));
    for room in [None, Some(&small)] {
        assert_eq!(no(run(room)), ("internal", Outcome::Failed, false));
    }
    assert_eq!(holds(&room), with(&[]));
}
