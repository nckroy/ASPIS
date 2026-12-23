// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An active server's loop (ADR 0066, rules 4 and 5; ADR 0071, rules 2 to 4;
//! docs/design/call-language.md, "Kernel results"): when it doesn't start,
//! which kernel calls each kind of message takes, what is left in its slots,
//! and that nobody waits for a server that waits for another.

#[path = "common/desk.rs"]
mod desk;

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    accounts::Payer,
    authorize::Bootstrap,
    badge::{Badge, MAX_EPOCH},
    client::Stopped,
    header::{Cancel, Info, Message, RequestId},
    limits::{Limits, Served, StartError, Table},
    loans::Loan,
    port::{ALL_RIGHTS, Port},
    session::NotStarted,
    testing::net::request,
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{
    Buffer, Caller, Kernel, LongParts, NotServing, Parts, Server, Space, Stop, Turn,
    server::{LongNeeds, RUNTIME_SLOTS},
    testing::{Fault, MEMORY, Node, Op, Thread},
};
use aspis_startup_block::SelfRecord;
use desk::{
    Ask, COUNTER, Client, Desk, EVENT, FAULT, GIVE, Gave, Is, LEND, LIMITS, Loop, NOTE, OPEN, PEEK,
    Process, RUN, SHARES, Small, T, TAKE, WATCH, ask, body, call, how, is_eventcount, long_parts,
    meta, parts, start,
};
use idl_rt::{
    cap::{CapArg, CapIn, Rights},
    channel::{CallOptions, CapOps, Deadline},
    error::Outcome,
    meta::{BodyMeta, InterfaceMeta, MethodMeta, StreamKind, StreamMeta},
    wire::Writer,
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
const DUP: u16 = 0xFF08;
const CLOSE: u16 = 0xFF04;
const REFUSED: Outcome = Outcome::Refused;
const INDETERMINATE: Outcome = Outcome::Indeterminate;

fn at(count: u64) -> CallOptions {
    CallOptions::new(Deadline::At(count))
}

fn id(n: u8) -> RequestId {
    RequestId([n; 16])
}

/// A server and a client.
fn world(how: Loop) -> (Node, Desk, Client) {
    let node = Node::new();
    let desk = Desk::new(&node, how);
    let client = Client::new(&node, 0);
    desk.did();
    (node, desk, client)
}

/// The octets as `Kernel::call` takes them, on a raw session.
fn raw(c: &Client, on: CSlot, octets: &[u8]) -> Result<Vec<u8>, Stopped> {
    let k = &c.k;
    let receive = [101, 102, 103].map(|i| k.slot(i));
    let limit = Some(k.now() + 5_000);
    let d = k.call(on, octets, &[None; 3], &receive, limit)?;
    assert_eq!(d.transferred, 0);
    Ok(d.data.as_slice().to_vec())
}

fn is_reply(octets: &[u8]) -> bool {
    use aspis_call::header::Answer;
    matches!(Message::decode(octets), Ok(Message::Response(r))
        if matches!(r.head.answer, Answer::Reply { .. }))
}

// ---- The checks at start ----------------------------------------------------

struct Start {
    process: Process,
    endpoint: CSlot,
    reply: CSlot,
}

impl Start {
    fn new() -> Start {
        let mut process = Process::new(&Node::new());
        let [endpoint, reply] = [1, 2].map(|i| process.fix(i));
        process.k.endpoint(endpoint);
        process.k.reply_object(reply);
        process.k.take_ops();
        Start {
            process,
            endpoint,
            reply,
        }
    }

    fn parts(&self) -> Parts<'static, 'static, Thread> {
        parts(self.endpoint, self.reply)
    }

    /// It doesn't start, took nothing, and left no slot behind.
    fn refused(&self, p: Parts<'static, '_, Thread>) -> NotServing {
        let before = self.process.k.full();
        let free = self.process.space.available();
        self.process.k.take_ops();
        let Err(e) = start(p, &self.process) else {
            panic!("it started");
        };
        let ops = self.process.k.take_ops();
        assert!(ops.iter().all(|op| matches!(op, Op::Identify(_))));
        assert_eq!(self.process.k.full(), before);
        assert_eq!(self.process.space.available(), free);
        e
    }
}

#[test]
fn it_starts_only_with_its_two_objects() {
    let mut s = Start::new();
    let empty = s.process.k.slot(9);
    let memory = s.process.fix(3);
    let k = s.process.k.clone();
    k.object(memory, MEMORY, ALL_RIGHTS, true);
    for endpoint in [empty, memory, s.reply] {
        let p = Parts {
            endpoint,
            ..s.parts()
        };
        assert_eq!(s.refused(p), NotServing::Endpoint);
    }
    for reply in [empty, memory, s.endpoint] {
        let p = Parts { reply, ..s.parts() };
        assert_eq!(s.refused(p), NotServing::Reply);
    }
    // Any right that the endpoint lacks is named.
    for (i, right) in [
        Rights::READ,
        Rights::WRITE,
        Rights::GRANT,
        Rights::GRANT_REPLY,
    ]
    .into_iter()
    .enumerate()
    {
        let endpoint = s.process.fix(10 + i as u64);
        let rest = ALL_RIGHTS.missing_from(right);
        k.copy(s.endpoint, endpoint, rest).unwrap();
        k.take_ops();
        let p = Parts {
            endpoint,
            ..s.parts()
        };
        assert_eq!(s.refused(p), NotServing::EndpointRights(right));
    }
    let reply = s.process.fix(20);
    k.copy(s.reply, reply, Rights::READ).unwrap();
    k.take_ops();
    let p = Parts { reply, ..s.parts() };
    let e = NotServing::Core(NotStarted::Limits(StartError::ReplyWithoutGrant));
    assert_eq!(s.refused(p), e);
    assert!(start(s.parts(), &s.process).is_ok());
    s.process.check(0);
}

#[test]
fn it_starts_only_with_limits_that_hold() {
    let s = Start::new();
    let with = |limits: Limits| Parts {
        limits,
        ..s.parts()
    };
    let few = Limits {
        runtime_slots: RUNTIME_SLOTS - 1,
        ..LIMITS
    };
    assert_eq!(s.refused(with(few)), NotServing::RuntimeSlots);
    let many = Limits {
        slots: 16 + 120,
        ..LIMITS
    };
    let e = NotServing::Slots {
        need: 120 + 9,
        have: 128,
    };
    assert_eq!(s.refused(with(many)), e);
    // The core's own checks.
    let none = Limits {
        cells_per_badge: 0,
        ..LIMITS
    };
    let e = NotServing::Core(NotStarted::Limits(StartError::NoRoomForABind));
    assert_eq!(s.refused(with(none)), e);
    let p = Parts {
        epoch: MAX_EPOCH + 1,
        ..s.parts()
    };
    assert!(matches!(
        s.refused(p),
        NotServing::Core(NotStarted::Epoch(_))
    ));
    // Exactly enough is enough.
    let taken: Vec<_> = (0..128 - 63)
        .map(|_| s.process.space.alloc().unwrap())
        .collect();
    let more = s.process.space.alloc().unwrap();
    let e = NotServing::Slots { need: 63, have: 62 };
    assert_eq!(start(s.parts(), &s.process).err(), Some(e));
    s.process.space.free(more);
    let server = start(s.parts(), &s.process).unwrap();
    assert_eq!(s.process.space.available(), 60);
    drop(server);
    taken.into_iter().for_each(|t| s.process.space.free(t));
    s.process.check(0);
}

const LONG: BodyMeta = BodyMeta {
    max: 5_000,
    caps: 0,
    may_spill: true,
};

const fn stream(entry_max: u64) -> MethodMeta {
    MethodMeta {
        readonly: true,
        stream: Some(StreamMeta {
            kind: StreamKind::Lossless,
            item_max: entry_max - 13,
            entry_max,
        }),
        ..meta(7, "watch")
    }
}

/// An interface of one short method and this one.
macro_rules! served {
    ($m:expr, $minor:expr) => {{
        static META: InterfaceMeta = InterfaceMeta {
            minor: 1,
            major: 3,
            methods: &[meta(1, "short"), $m],
            ..COUNTER
        };
        static ALL: [Served; 2] = [
            SERVED_ONE,
            Served {
                meta: &META,
                highest_minor: $minor,
            },
        ];
        &ALL
    }};
}
static COUNTER_ONE: InterfaceMeta = COUNTER;
const SERVED_ONE: Served = Served {
    meta: &COUNTER_ONE,
    highest_minor: 0,
};

/// What long messages need, of these sizes.
fn room(process: &mut Process, octets: usize, copier: u64, shares: Table) -> Long {
    let mut l = long_parts(process, shares);
    l.room = Vec::leak(vec![0; octets]);
    l.copier = process.k.copier(copier);
    l
}
type Long = LongParts<'static, 'static, Thread>;

const fn table(total: u16, floor: u8, max: u8) -> Table {
    Table { total, floor, max }
}

/// A method with messages longer than the server has room for is found
/// before a client finds it.
#[test]
fn it_doesnt_start_with_a_method_that_has_no_room() {
    const NONE: Table = table(0, 0, 0);
    const LONG_REQUEST: MethodMeta = MethodMeta {
        request: LONG,
        ..meta(4, "long")
    };
    let request = served!(LONG_REQUEST, 1);
    // Newer than the minor that the server speaks, so no session has it.
    let later = served!(
        MethodMeta {
            since: 1,
            ..LONG_REQUEST
        },
        0
    );
    let reply = served!(
        MethodMeta {
            readonly: true,
            reply: Some(LONG),
            ..meta(5, "long")
        },
        1
    );
    let over = served!(
        MethodMeta {
            readonly: true,
            reply: Some(BodyMeta {
                max: 12_289,
                ..LONG
            }),
            ..meta(5, "long")
        },
        1
    );
    // A response header, a batch's count and the entry fill a message.
    let fits = served!(stream(960 - 8 - 4), 1);
    let item = served!(stream(960 - 8 - 4 + 1), 1);
    // The count and the entry fill a buffer.
    let fills = served!(stream(3 * 4_096 - 4), 1);
    let past = served!(stream(3 * 4_096 - 4 + 1), 1);
    let requests = LongNeeds::Request(5_000);
    let answers = |n| LongNeeds::Answer(n);
    type Case = (
        &'static [Served],
        Option<(usize, u64, Table)>,
        Option<(u16, LongNeeds)>,
    );
    let all: [Case; 17] = [
        // With nothing for long messages.
        (request, None, Some((4, requests))),
        (reply, None, Some((5, answers(5_000)))),
        (item, None, Some((7, answers(953)))),
        (fits, None, None),
        (later, None, None),
        // The room and the copier, each just long enough and just not.
        (request, Some((5_000, 3, NONE)), None),
        (request, Some((4_999, 3, NONE)), Some((4, requests))),
        (request, Some((5_000, 2, NONE)), Some((4, requests))),
        (request, Some((0, 3, NONE)), Some((4, requests))),
        (later, Some((0, 1, NONE)), None),
        // Buffers of 12,288 octets.
        (reply, Some((0, 1, table(4, 1, 1))), None),
        (reply, Some((0, 1, NONE)), Some((5, answers(5_000)))),
        (
            over,
            Some((0, 1, table(4, 1, 1))),
            Some((5, answers(12_289))),
        ),
        (item, Some((0, 1, table(4, 1, 1))), None),
        (item, Some((0, 1, NONE)), Some((7, answers(953)))),
        (fills, Some((0, 1, table(4, 1, 1))), None),
        (
            past,
            Some((0, 1, table(4, 1, 1))),
            Some((7, answers(12_289))),
        ),
    ];
    for (i, (served, long, refused)) in all.into_iter().enumerate() {
        println!("case {i}");
        let mut s = Start::new();
        let long = long.map(|(octets, copier, t)| room(&mut s.process, octets, copier, t));
        let p = Parts {
            served,
            long,
            ..s.parts()
        };
        match refused {
            Some((method, needs)) => {
                let e = NotServing::NoRoom {
                    interface: "org.example.desk",
                    major: 3,
                    method,
                    needs,
                };
                assert_eq!(s.refused(p), e);
            }
            None => assert!(start(p, &s.process).is_ok()),
        }
        s.process.check(0);
    }
}

/// The shortest of the buffers counts.
#[test]
fn every_buffer_holds_the_longest_answer() {
    let mut s = Start::new();
    let mut l = long_parts(&mut s.process, table(4, 1, 1));
    let short = s.process.fix(60);
    s.process.k.memory(short, 1);
    let w = s.process.k.map(short, 0, 1, true).unwrap();
    let b = Buffer::new(&s.process.k, s.process.space, short, w).unwrap();
    let long = s.process.buffer(61);
    l.buffers = Vec::leak(vec![long, b]);
    let p = Parts {
        served: &desk::SERVED_WIDE,
        long: Some(l),
        ..s.parts()
    };
    let needs = LongNeeds::Answer(10_000);
    let e = s.refused(p);
    assert!(matches!(e, NotServing::NoRoom { method: desk::VIEW, needs: n, .. } if n == needs));
}

/// Shares that don't fit the buffers, or that keep none for a client.
#[test]
fn it_starts_only_with_shares_that_fit() {
    // The limits have four clients' accounts.
    let wide: &'static [Served] = &desk::SERVED_WIDE;
    let request = served!(
        MethodMeta {
            request: LONG,
            ..meta(4, "long")
        },
        1
    );
    for (served, shares, buffers, loans, starts) in [
        (wide, table(4, 1, 1), 4, 4, true),
        (wide, table(4, 0, 1), 4, 4, false),
        (wide, table(4, 2, 1), 4, 4, false),
        (wide, table(7, 2, 2), 7, 7, false),
        (wide, table(8, 2, 2), 8, 8, true),
        (wide, table(4, 1, 1), 5, 4, false),
        (wide, table(4, 1, 1), 5, 5, false),
        (wide, table(4, 1, 1), 4, 3, false),
        (wide, table(4, 1, 1), 4, 5, false),
        (wide, table(255, 1, 1), 255, 255, true),
        (wide, table(256, 1, 1), 256, 256, false),
        // No answer needs a buffer, so none has to be kept.
        (request, table(0, 0, 0), 0, 0, true),
        (request, table(1, 0, 1), 1, 1, true),
        (request, table(1, 0, 1), 0, 0, false),
    ] {
        println!("{shares:?}, {buffers} buffers, {loans} loans");
        let mut s = Start::new();
        let mut l = long_parts(&mut s.process, table(0, 0, 0));
        // All in one object: what a server starts with is only counted.
        let at = s.process.fix(60);
        s.process.k.memory(at, desk::PAGES);
        let k = s.process.k.clone();
        let shown = Space::new(&mut Slots::from_self(&more()).unwrap());
        let shown: &'static Space = Box::leak(Box::new(shown));
        let buffer = |_| {
            let w = k.map(at, 0, desk::PAGES as u64, true).unwrap();
            Buffer::new(&k, shown, at, w).unwrap()
        };
        l.buffers = Vec::leak((0..buffers).map(buffer).collect());
        l.loans = Vec::leak(vec![Loan::Lost; loans]);
        l.shares = shares;
        let p = Parts {
            served,
            long: Some(l),
            ..s.parts()
        };
        if starts {
            assert!(start(p, &s.process).is_ok());
        } else {
            assert_eq!(s.refused(p), NotServing::Shares);
        }
    }
}

/// A root CNode of 1,024 slots, for more buffers than another has room for.
/// The fake's addresses don't depend on it.
fn more() -> SelfRecord {
    SelfRecord {
        root_cnode: 1,
        radix: 10,
        guard_size: 54,
        first_free: 256,
        ..SelfRecord::default()
    }
}

/// A long answer that is kept for a retry needs memory of its own, which no
/// server has.
#[test]
fn it_doesnt_start_with_long_answers_that_are_kept() {
    let kept = served!(
        MethodMeta {
            reply: Some(LONG),
            ..meta(5, "long")
        },
        1
    );
    let mut s = Start::new();
    let with = |s: &mut Start, spilled_per_account| Parts {
        served: kept,
        limits: Limits {
            spilled_per_account,
            ..LIMITS
        },
        long: Some(long_parts(&mut s.process, table(4, 1, 1))),
        ..s.parts()
    };
    let p = with(&mut s, 5_000);
    assert_eq!(s.refused(p), NotServing::KeptLong);
    // The core's own check, for limits that keep none.
    let mut s = Start::new();
    let p = with(&mut s, 0);
    let e = StartError::ReplyNeverFits {
        interface: "org.example.desk",
        method: 5,
    };
    assert_eq!(s.refused(p), NotServing::Core(NotStarted::Limits(e)));
    // With no memory for long messages at all, and with no such method.
    let s = Start::new();
    let limits = Limits {
        spilled_per_account: 1,
        ..LIMITS
    };
    for served in [kept, &desk::SERVED[..]] {
        let p = Parts {
            served,
            limits,
            ..s.parts()
        };
        assert_eq!(s.refused(p), NotServing::KeptLong);
    }
}

/// The buffers have their slots before the free ones are counted.
#[test]
fn the_buffers_slots_are_taken_before_the_count() {
    let mut s = Start::new();
    let l = long_parts(&mut s.process, SHARES);
    assert_eq!(s.process.space.available(), 128 - 7);
    let limits = Limits {
        slots: 16 + 113,
        ..LIMITS
    };
    let p = Parts {
        limits,
        served: &desk::SERVED_WIDE,
        long: Some(l),
        ..s.parts()
    };
    let e = NotServing::Slots {
        need: 122,
        have: 121,
    };
    assert_eq!(s.refused(p), e);
}

/// The memory for the answer must hold the longest that goes in a buffer.
#[test]
fn an_answers_memory_is_long_enough_or_nothing_is_received() {
    for (wide, needs) in [(false, 960), (true, 8 + desk::LONG_MAX)] {
        let node = Node::new();
        let desk = match wide {
            true => Desk::wide(&node, Loop::Turn, SHARES),
            false => Desk::new(&node, Loop::Turn),
        };
        let mut client = Client::new(&node, 0);
        let mut s = client.wide(&desk, 0, 30);
        desk.did();
        for run in [false, true] {
            for room in [0, needs - 1, needs] {
                let (server, shop) = (desk.server.clone(), desk.shop.clone());
                let stops = Rc::new(RefCell::new(Vec::new()));
                let seen = stops.clone();
                node.serve(&desk.k, desk.endpoint, move || {
                    let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
                    let mut buf = vec![0; room];
                    seen.borrow_mut().push(match run {
                        true => Turn::Stop(server.run(&mut shop, &mut buf)),
                        false => server.turn(&mut shop, &mut buf),
                    });
                });
                desk.did();
                let got = call(&mut s, PEEK, &at(node.now() + 100), ask(0), &[]);
                if room == needs {
                    got.unwrap();
                    assert!(!stops.borrow().contains(&Turn::Stop(Stop::NoRoom)));
                    continue;
                }
                // Whoever calls waits on: nothing of theirs was taken.
                got.unwrap_err().is("deadline_passed", Outcome::Unreachable);
                assert!(!stops.borrow().is_empty());
                assert!(
                    stops
                        .borrow()
                        .iter()
                        .all(|t| *t == Turn::Stop(Stop::NoRoom))
                );
                assert_eq!(desk.did(), [""; 0]);
            }
        }
        desk.serve(Loop::Turn);
        if wide {
            let n = desk::LONG_MAX as u32;
            let got = desk::long(&mut s, desk::SHOW, &NOW, &n.to_be_bytes()).unwrap();
            assert_eq!(got.len(), desk::LONG_MAX);
        }
        drop(s);
        desk.check();
        client.check();
    }
}

// ---- Which kernel calls each message takes ----------------------------------

/// A kept answer is confirmed only when the kernel says that its caller has
/// it, and then forgotten.
#[test]
fn a_kept_answer_is_confirmed_by_its_reply() {
    for how in [Loop::Run, Loop::Turn] {
        let (_, desk, client) = world(how);
        let mut s = client.session(&desk, 0);
        desk.did();
        call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
        assert_eq!(desk.did(), ["recv", "reply", "recv"]);
        assert_eq!(desk.remembers(), (0, 0));

        // Nobody had this one, so it stays, and answers the retry.
        client.k.fault([Fault::CancelAfter]);
        let e = call(&mut s, RUN, &at(9_000), ask(0), &[]).unwrap_err();
        e.is("canceled", INDETERMINATE);
        assert_eq!(desk.remembers(), (1, 0));
        let again = CallOptions::again(e.sent.unwrap());
        let got = call(&mut s, RUN, &again, ask(0), &[]).unwrap();
        assert_eq!((got.run, desk.shop.borrow().total), (2, 2));
        assert_eq!(desk.remembers(), (0, 0));
        drop(s);
        desk.check();
        client.check();
    }
}

/// The same with a capability, whose copies are deleted either way.
#[test]
fn a_replys_copies_are_deleted_whoever_got_it() {
    for how in [Loop::Run, Loop::Turn] {
        let (_, desk, client) = world(how);
        let mut s = client.session(&desk, 0);
        desk.did();
        let got = call(&mut s, GIVE, &NOW, ask(1), &[]).unwrap();
        // The copy that was kept for a retry, and the one that was sent.
        let all = ["recv", "reply", "delete", "delete", "recv"];
        assert_eq!(desk.did(), all);
        client.delete(got.caps[0]);
        desk.check_with_a_session();

        client.k.fault([Fault::CancelAfter]);
        let e = call(&mut s, GIVE, &at(9_000), ask(1), &[]).unwrap_err();
        assert_eq!(desk.did()[..4], ["recv", "reply", "delete", "recv"]);
        assert_eq!(desk.remembers(), (1, 0));
        let again = CallOptions::again(e.sent.unwrap());
        let got = call(&mut s, GIVE, &again, ask(1), &[]).unwrap();
        assert_eq!((got.run, desk.shop.borrow().most()), (2, 1));
        assert_eq!(client.k.holds(got.caps[0]).unwrap().rights, Rights::READ);
        client.delete(got.caps[0]);
        drop(s);
        desk.check();
        client.check();
    }
}

/// An answer that is kept nowhere and brings a capability: a dup's, and a
/// stream's eventcount.
#[test]
fn an_answer_with_a_capability_and_no_token() {
    for how in [Loop::Run, Loop::Turn] {
        let (_, desk, client) = world(how);
        let mut s = client.session(&desk, 0);
        desk.did();
        let cap = *s.cap();
        let other = s.dup(&cap, Deadline::Inherit).unwrap();
        assert_eq!(desk.did(), ["recv", "reply", "delete", "recv"]);
        assert_ne!(client.badge(other), client.badge(cap));

        // Lost: the copy goes, and the badge stays until its session ends.
        client.k.fault([Fault::TimeOutAfter]);
        let e = s.dup(&cap, Deadline::At(3_000)).unwrap_err();
        assert_eq!(e.outcome, INDETERMINATE);
        assert_eq!(desk.did()[..4], ["recv", "reply", "delete", "recv"]);

        let open = call(&mut s, WATCH, &NOW, ask(0), &[]).unwrap();
        desk.did();
        let ec = s
            .stream_ready(open.stream.unwrap().stream, Deadline::Inherit)
            .unwrap();
        assert_eq!(desk.did(), ["recv", "reply", "delete", "recv"]);
        assert!(is_eventcount(&client.k, ec));
        client.delete(ec);
        drop((client.open(other), s));
        assert_eq!(desk.end(0), 1);
        desk.check();
        client.check();
    }
}

/// Any other answer goes with the next receive in `run`, and alone in
/// `turn`.
#[test]
fn a_plain_answer_goes_with_the_next_receive() {
    for (how, plain) in [
        (Loop::Run, &["recv", "reply_recv"][..]),
        (Loop::Turn, &["recv", "reply", "recv"][..]),
    ] {
        let (_, desk, client) = world(how);
        let cap = client.cap(&desk, 0);
        let mut s = client.open(cap);
        desk.did();
        call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
        assert_eq!(desk.did(), plain, "read-only");
        let e = call(&mut s, RUN, &NOW, refuse(), &[]).unwrap_err();
        assert_eq!((e.outcome, desk.did()), (REFUSED, plain.to_vec()));

        // Sent one-way, so the kernel finds no caller, and that is normal.
        call(&mut s, NOTE, &NOW, ask(0), &[]).unwrap();
        assert_eq!((desk.did(), desk.remembers()), (plain.to_vec(), (0, 1)));
        let mut octets = [0; Cancel::LEN];
        let c = Cancel {
            info: Info::NONE,
            method: RUN,
            id: id(9),
        };
        c.encode(&mut Writer::new(&mut octets)).unwrap();
        client.k.nb_send(cap, &octets);
        assert_eq!(desk.did(), plain, "a cancel");
        assert!(is_reply(&raw(&client, cap, &octets).unwrap()));
        // Whoever calls a one-way method is answered.
        let note = request(NOTE, id(8), 0, &body(ask(0), &[]));
        assert!(is_reply(&raw(&client, cap, &note).unwrap()));
        // Nothing that comes is left without an answer.
        for octets in [&[][..], &[1, 1, 0], &note[..20], &[0xFF; 960]] {
            assert!(!is_reply(&raw(&client, cap, octets).unwrap()));
        }
        assert_eq!(desk.shop.borrow().total, 3);
        drop(s);
        desk.check();
        client.check();
    }
}

fn refuse() -> Ask {
    Ask {
        how: how::REFUSE,
        n: 0,
    }
}

/// A session that has ended, whose sender still had a capability: another
/// thread's send that was queued, or a client that lies. What it sent goes.
#[test]
fn a_message_for_a_dead_badge_leaves_nothing() {
    let (node, mut desk, client) = world(Loop::Run);
    let on = client.process.space.alloc().unwrap();
    for badge in [1, 77, 1 << 61, u64::MAX] {
        node.give((&desk.k, desk.endpoint), (&client.k, on), Rights(14), badge);
        let mut s = client.open(on);
        let args = [
            (Is::Object, CapArg::Share(&client.memory)),
            (Is::Object, CapArg::Share(&client.memory)),
        ];
        let e = call(&mut s, TAKE, &NOW, ask(0), &args).unwrap_err();
        e.is("session_ended", REFUSED);
        s.into_cap();
        client.k.delete(on);
        desk.check();
    }
    client.process.space.free(on);
    assert_eq!((desk.shop.borrow().total, node.lost()), (0, 0));
    client.check();
    // The kernel's messages, one-way: nothing is answered.
    let to = desk.process.fix(6);
    let badge = Badge::kernel(5).unwrap().0;
    node.give((&desk.k, desk.endpoint), (&desk.k, to), Rights(14), badge);
    desk.did();
    let event = request(EVENT, RequestId::KERNEL, 0, &[0; 8]);
    let kernel = node.process();
    let on = kernel.slot(1);
    node.give((&desk.k, to), (&kernel, on), Rights(14), 0);
    kernel.send(on, &event, &[None; 3], None).unwrap();
    assert_eq!(desk.did(), ["recv", "recv"]);
    assert_eq!(desk.shop.borrow().told, [(5, EVENT)]);
}

/// The kernel, which sends on a badge of the server's.
fn kernel(desk: &Desk, value: u64) -> (Thread, CSlot) {
    let k = desk.node.process();
    let on = k.slot(1);
    let badge = Badge::kernel(value).unwrap().0;
    let from = (&desk.k, desk.endpoint);
    desk.node.give(from, (&k, on), Rights(14), badge);
    (k, on)
}

/// A message from the kernel that can't be read holds nothing when it was
/// sent one-way, so the server goes on.
#[test]
fn an_unread_kernel_message_that_waits_for_nothing() {
    for how in [Loop::Run, Loop::Turn] {
        let (_, desk, client) = world(how);
        let (k, on) = kernel(&desk, 5);
        let mut s = client.session(&desk, 0);
        desk.did();
        for octets in [&[9; 40][..], &[]] {
            k.send(on, octets, &[None; 3], None).unwrap();
            assert_eq!(desk.did(), ["recv", "recv"]);
        }
        assert_eq!(desk.server.borrow_mut().split().0.held(), 0);
        call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
        assert_eq!(*desk.seen.borrow(), []);
        drop(s);
        desk.check();
    }
}

/// One that waits holds the reply object, so the server can receive no more,
/// and says so.
#[test]
fn a_kernel_message_that_is_held_stops_the_server() {
    for how in [Loop::Run, Loop::Turn] {
        for value in [5, 500] {
            let (node, desk, client) = world(how);
            let (k, on) = kernel(&desk, value);
            let mut s = client.session(&desk, 0);
            desk.did();
            let fault = request(FAULT, RequestId::KERNEL, 0, &[0; 8]);
            let receive = [2, 3, 4].map(|i| k.slot(i));
            let from = node.now();
            let r = k.call(on, &fault, &[None; 3], &receive, Some(from + 700));
            // It waited: nobody made an answer up for it.
            assert_eq!(r.unwrap_err(), Stopped::TimedOutAfter);
            assert_eq!(node.now(), from + 700);
            let seen = desk.seen.borrow().clone();
            assert_eq!(seen[0], Turn::Stop(Stop::Held));
            assert_eq!(desk.did()[..2], ["recv", "recv"]);
            // Its caller has gone, so the reply object is free again.
            call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
            assert!(desk.k.holds(desk.reply).is_some());
        }
    }
}

// ---- What came with a message -----------------------------------------------

/// A session of the server's own comes as its badge, and uses no slot: the
/// next capability is in the first.
#[test]
fn an_unwrapped_capability_before_a_slotted_one() {
    let node = Node::new();
    let (mut desk, other) = (Desk::new(&node, Loop::Run), Desk::new(&node, Loop::Run));
    desk.shares(&other);
    let client = Client::new(&node, 0);
    let mut s = client.session(&desk, 0);
    let theirs = client.session(&other, 0);
    let (cap, memory) = (*s.cap(), client.memory);
    let of = |i: usize| desk.shop.borrow().came[i].0.clone();
    let share = CapArg::Share;
    let args = [
        (Is::Own, share(&cap)),
        (Is::Object, share(&memory)),
        (Is::Session, share(theirs.cap())),
    ];
    call(&mut s, TAKE, &NOW, ask(0), &args).unwrap();
    let args = [
        (Is::Object, share(&memory)),
        (Is::Own, share(&cap)),
        (Is::Object, share(&memory)),
    ];
    call(&mut s, TAKE, &NOW, ask(0), &args).unwrap();
    call(&mut s, TAKE, &NOW, ask(0), &args[..2]).unwrap();
    call(&mut s, TAKE, &NOW, ask(0), &[]).unwrap();
    let (first, second) = (of(0), of(1));
    let CapIn::Slot(a) = first[1] else {
        panic!("{first:?}");
    };
    let CapIn::Slot(b) = first[2] else {
        panic!("{first:?}");
    };
    // The shared badge is a new one, of this server's.
    assert!(first[0].own().is_some_and(|b| b != client.badge(cap)));
    assert_ne!(a, b);
    assert_eq!(second[0], CapIn::Slot(a));
    assert!(second[1].own().is_some());
    assert_eq!(second[2], CapIn::Slot(b));
    assert_eq!((of(2).len(), of(3).len()), (2, 0));
    assert_eq!(node.lost(), 0);
    drop((s, theirs));
    // The service took badges of the client's session, and closed none.
    assert_eq!(desk.end(0), 1);
    desk.check();
    client.check();
}

/// What a method keeps it moves out, and the slots that it came in are empty
/// for the next message.
#[test]
fn a_method_keeps_what_it_moves() {
    let (node, desk, client) = world(Loop::Run);
    let mut s = client.session(&desk, 0);
    desk.shop.borrow_mut().keeps = true;
    let args = [
        (Is::Object, CapArg::Share(&client.memory)),
        (Is::Object, CapArg::Share(&client.memory)),
    ];
    for _ in 0..3 {
        call(&mut s, TAKE, &NOW, ask(0), &args).unwrap();
    }
    let kept = desk.shop.borrow().kept.clone();
    assert_eq!((kept.len(), node.lost()), (6, 0));
    let of = |c: &CSlot| desk.k.holds(*c).unwrap().interface;
    assert!(kept.iter().all(|c| of(c) == Some(MEMORY)));
    drop(s);
    for c in kept {
        desk.process.space.discard(&desk.k, c);
    }
    desk.check();
}

/// A method's own call brings capabilities in other slots than the request's,
/// and has the request's deadline.
#[test]
fn a_nested_call_touches_nothing_of_the_request() {
    let node = Node::new();
    let (mut desk, other) = (Desk::new(&node, Loop::Run), Desk::new(&node, Loop::Turn));
    desk.shares(&other);
    let client = Client::new(&node, 0);
    let mut s = client.session(&desk, 0);
    desk.shop.borrow_mut().nested = Some(1);
    let args = [
        (Is::Object, CapArg::Share(&client.memory)),
        (Is::Object, CapArg::Share(&client.memory)),
    ];
    for (opts, deadline) in [(at(7_000), Some(7_000)), (NOW, None)] {
        call(&mut s, TAKE, &opts, ask(0), &args).unwrap();
        let mine = desk.shop.borrow().came.last().unwrap().1;
        let theirs = other.shop.borrow().came.last().unwrap().1;
        assert_eq!((mine, theirs), (deadline, deadline));
        assert_eq!(desk.k.served_deadline(), None);
    }
    let ends = desk.shop.borrow_mut().nested_ends.split_off(0);
    assert!(
        ends.iter()
            .all(|e| matches!(e, Ok(Gave { caps, .. }) if caps.len() == 1))
    );
    drop(s);
    desk.process.check(3);
    client.check();
}

/// A message ends other clients' idle streams before its own request is even
/// looked at. What the server does about them has nothing to do with that
/// request's deadline, passed or not.
#[test]
fn a_streams_end_isnt_part_of_the_request() {
    for how in [Loop::Run, Loop::Turn] {
        for (method, passed) in [(PEEK, true), (0x7777, true), (PEEK, false)] {
            let (node, desk, other, a, b) = two(how);
            let mut s = a.session(&desk, 0);
            let cap = b.cap(&desk, 1);
            call(&mut s, WATCH, &NOW, ask(0), &[]).unwrap();
            node.pass(T.stream_idle + 1);
            // From here on, the server calls the other one as a stream ends.
            desk.shop.borrow_mut().nested = Some(1);
            let by = if passed { 1 } else { node.now() + 2_000 };
            // Each message looks at a few of the streams that there may be.
            let mut n = 0;
            while desk.shop.borrow().ends.is_empty() {
                n += 1;
                assert!(n <= 5, "the stream doesn't end");
                let octets = request(method, id(n), by, &body(ask(0), &[]));
                let got = raw(&b, cap, &octets).unwrap();
                assert_eq!(is_reply(&got), !passed);
            }
            let shop = desk.shop.borrow();
            assert_eq!(shop.ends, [None], "{method:#x}");
            // The requests themselves, if they ran, had their own deadline.
            let ran = if passed { 0 } else { usize::from(n) };
            assert_eq!(shop.nested_ends.len(), 1 + ran);
            assert!(shop.nested_ends.iter().all(Result::is_ok));
            let served: Vec<_> = shop.came.iter().skip(1).map(|c| c.1).collect();
            assert_eq!(served, vec![Some(by); ran]);
            assert_eq!(other.shop.borrow().total as usize, 1 + ran);
            assert_eq!(desk.k.served_deadline(), None);
        }
    }
}

// ---- Advances ---------------------------------------------------------------

/// An advance brings a count where a message has its badge. It is never
/// looked up as one.
#[test]
fn an_advances_count_isnt_a_badge() {
    for how in [Loop::Run, Loop::Turn] {
        let (_, mut desk, client) = world(how);
        let ec = desk.bound();
        let mut s = client.session(&desk, 0);
        let badge = client.badge(*s.cap());
        desk.did();
        desk.k.count_to(ec, badge);
        call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
        // One run, of the call, and one answer.
        assert_eq!(desk.shop.borrow().total, 1);
        let did = desk.did();
        assert_eq!(did[..2], ["recv", "recv"]);
        assert_eq!(did.iter().filter(|d| d.starts_with("reply")).count(), 1);
        let seen = match how {
            Loop::Run | Loop::Passive => vec![],
            Loop::Turn => vec![Turn::Advance(badge)],
        };
        assert_eq!(*desk.seen.borrow(), seen);
        call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
        drop(s);
        desk.check();
    }
}

/// The program ends the sessions of an account when an eventcount tells it
/// that their client died, which no message says.
#[test]
fn a_program_ends_sessions_after_an_advance() {
    let (node, mut desk, client) = world(Loop::Turn);
    let ec = desk.bound();
    let (server, shop) = (desk.server.clone(), desk.shop.clone());
    let payer = desk.accounts[0];
    let mut buf = [0; 960];
    node.serve(&desk.k, desk.endpoint, move || {
        loop {
            let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
            match server.turn(&mut shop, &mut buf) {
                Turn::Message => {}
                Turn::Advance(_) => {
                    let (core, port) = server.split();
                    assert_eq!(core.end_sessions_of(payer, &mut *shop, port), 2);
                }
                Turn::TimedOut => panic!("a turn with no deadline"),
                Turn::Stop(stop) => {
                    assert_eq!(stop, Stop::Canceled);
                    return;
                }
            }
        }
    });
    let mut dead = [client.session(&desk, 0), client.session(&desk, 0)];
    let mut live = client.session(&desk, 1);
    for s in &mut dead {
        call(s, WATCH, &NOW, ask(0), &[]).unwrap();
        call(s, NOTE, &NOW, ask(0), &[]).unwrap();
    }
    assert!(desk.k.advance(ec));
    call(&mut live, RUN, &NOW, ask(0), &[]).unwrap();
    for s in dead {
        // The kernel deleted the client's copy, wherever it was.
        assert_eq!(client.k.holds(*s.cap()), None);
        drop(s);
    }
    assert!(desk.shop.borrow().feeds.is_empty());
    assert_eq!(desk.remembers(), (0, 0));
    drop(live);
    desk.check();
    client.check();
}

/// A program that stops after an advance leaves nobody waiting: `turn` had
/// answered before.
#[test]
fn a_program_that_stops_has_answered() {
    for method in [RUN, PEEK, GIVE] {
        let (node, mut desk, client) = world(Loop::Turn);
        let ec = desk.bound();
        // The method itself advances it, so the next turn finds that first.
        desk.shop.borrow_mut().rings = Some(ec);
        let (server, shop) = (desk.server.clone(), desk.shop.clone());
        let turns = Rc::new(RefCell::new(Vec::new()));
        let (seen, n, k, on) = (turns.clone(), node.clone(), desk.k.clone(), desk.endpoint);
        let mut buf = [0; 960];
        node.serve(&desk.k, desk.endpoint, move || {
            loop {
                let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
                let t = server.turn(&mut shop, &mut buf);
                seen.borrow_mut().push(t);
                // Whatever else a turn says ends it too, so that a server
                // that is wrong fails here and doesn't loop.
                if t != Turn::Message {
                    return n.stop(&k, on);
                }
            }
        });
        let mut s = client.session(&desk, 0);
        let from = node.now();
        let got = call(&mut s, method, &NOW, ask(1), &[]).unwrap();
        got.caps.iter().for_each(|c| client.delete(*c));
        assert_eq!(*turns.borrow(), [Turn::Message, Turn::Advance(1)]);
        assert_eq!(node.now(), from);
        // The reply object holds nobody.
        let slots = [30, 31, 32].map(|i| desk.k.slot(i));
        let r = desk.k.recv(desk.endpoint, desk.reply, &slots, None);
        assert_eq!(r.unwrap_err(), aspis_session::kernel::RecvError::Canceled);
    }
}

// ---- What stops a server ----------------------------------------------------

/// What the server's next operations but the first come to, in a call of
/// `method`, and what the caller and the server are told.
fn stops(how: Loop, method: u16, op: &str, fault: Fault) -> (Result<(), Stopped>, Vec<Turn>, bool) {
    let (_, desk, client) = world(how);
    let cap = client.cap(&desk, 0);
    let octets = request(method, id(1), 0, &body(ask(0), &[]));
    // Once to find which operation it is.
    let first = request(method, id(2), 0, &body(ask(0), &[]));
    desk.k.take_ops();
    assert!(is_reply(&raw(&client, cap, &first).unwrap()));
    let is = |o: &Op| match o {
        Op::Reply { .. } => op == "reply",
        Op::ReplyRecv { .. } => op == "reply_recv",
        _ => false,
    };
    let ops = desk.k.take_ops();
    let n = if op == "last recv" {
        let recv = |o: &Op| matches!(o, Op::Recv);
        ops.iter().rposition(recv).unwrap()
    } else {
        ops.iter().position(is).unwrap()
    };
    desk.k.fault_at(n, fault);
    // A reply that nobody sends ends when the reply object goes.
    let got = raw(&client, cap, &octets).map(|o| assert!(is_reply(&o)));
    let seen = desk.seen.borrow().clone();
    (got, seen, desk.k.holds(desk.reply).is_some())
}

#[test]
fn a_reply_that_fails_ends_the_callers_wait() {
    let broken = vec![Turn::Stop(Stop::Broken)];
    let exited = Err(Stopped::ServerExited);
    for (how, method, op) in [
        (Loop::Run, RUN, "reply"),
        (Loop::Run, PEEK, "reply_recv"),
        (Loop::Turn, RUN, "reply"),
        (Loop::Turn, PEEK, "reply"),
    ] {
        let got = stops(how, method, op, Fault::Refuse);
        assert_eq!(got, (exited.clone(), broken.clone(), false));
    }
}

/// The caller had its answer, whatever ends the receive after it.
#[test]
fn a_receive_that_ends_says_why() {
    for (how, method, op) in [
        (Loop::Run, RUN, "last recv"),
        (Loop::Run, PEEK, "reply_recv"),
        (Loop::Turn, RUN, "last recv"),
    ] {
        let got = stops(how, method, op, Fault::CancelBefore);
        assert_eq!(got, (Ok(()), vec![], true));
        let got = stops(how, method, op, Fault::Gone);
        assert_eq!(got, (Ok(()), vec![Turn::Stop(Stop::EndpointGone)], true));
    }
    for how in [Loop::Run, Loop::Turn] {
        let got = stops(how, RUN, "last recv", Fault::Refuse);
        assert_eq!(got, (Ok(()), vec![Turn::Stop(Stop::Broken)], false));
    }
}

/// Whoever gave the server its endpoint takes the capability back while a
/// method runs. The kernel then refuses to answer and receive in one call,
/// before it does either. The caller has its answer all the same, and the
/// server says what happened.
#[test]
fn an_endpoint_that_goes_during_a_method_loses_no_answer() {
    let answers = |o: &Op| matches!(o, Op::Reply { .. } | Op::ReplyRecv { .. });
    for (how, method, ops) in [
        (
            Loop::Run,
            PEEK,
            &["recv", "delete", "reply_recv", "reply"][..],
        ),
        (Loop::Run, RUN, &["recv", "delete", "reply", "recv"]),
        (Loop::Turn, PEEK, &["recv", "delete", "reply", "recv"]),
        (Loop::Turn, RUN, &["recv", "delete", "reply", "recv"]),
    ] {
        let (_, desk, client) = world(how);
        let cap = client.cap(&desk, 0);
        let (k, on) = (desk.k.clone(), desk.endpoint);
        desk.did();
        desk.k.before(answers, move || {
            assert!(k.delete(on));
            None
        });
        let octets = request(method, id(1), 0, &body(ask(0), &[]));
        assert!(is_reply(&raw(&client, cap, &octets).unwrap()));
        assert_eq!(*desk.seen.borrow(), [Turn::Stop(Stop::EndpointGone)]);
        assert_eq!(desk.did(), ops);
        assert_eq!(desk.shop.borrow().total, 1);
        assert!(desk.k.holds(desk.reply).is_some());
    }
}

/// Nobody else has the reply object, so one that is gone is a bug. Its
/// caller learns that the server is.
#[test]
fn a_reply_object_that_goes_is_broken() {
    let (_, desk, client) = world(Loop::Run);
    let cap = client.cap(&desk, 0);
    let (k, reply) = (desk.k.clone(), desk.reply);
    let answers = |o: &Op| matches!(o, Op::ReplyRecv { .. });
    desk.k.before(answers, move || {
        assert!(k.delete(reply));
        None
    });
    let octets = request(PEEK, id(1), 0, &body(ask(0), &[]));
    assert_eq!(raw(&client, cap, &octets), Err(Stopped::ServerExited));
    assert_eq!(*desk.seen.borrow(), [Turn::Stop(Stop::Broken)]);
}

/// A reply object that somebody else had bound is a bug, and no message of
/// the kernel's.
#[test]
fn a_busy_reply_object_that_nothing_held_is_broken() {
    let (_, desk, client) = world(Loop::Turn);
    let cap = client.cap(&desk, 0);
    let slots = [30, 31, 32].map(|i| desk.k.slot(i));
    let (k, on, reply) = (desk.k.clone(), desk.endpoint, desk.reply);
    let (server, shop) = (desk.server.clone(), desk.shop.clone());
    let ended = Rc::new(RefCell::new(None));
    let end = ended.clone();
    desk.node.serve(&desk.k, desk.endpoint, move || {
        k.recv(on, reply, &slots, None).unwrap();
        let mut shop = shop.borrow_mut();
        let t = server.borrow_mut().turn(&mut shop, &mut [0; 960]);
        *end.borrow_mut() = Some(t);
    });
    let octets = request(RUN, id(1), 0, &body(ask(0), &[]));
    assert_eq!(raw(&client, cap, &octets), Err(Stopped::ServerExited));
    assert_eq!(*ended.borrow(), Some(Turn::Stop(Stop::Broken)));
}

// ---- Sessions of other servers ----------------------------------------------

fn two(how: Loop) -> (Node, Desk, Desk, Client, Client) {
    let node = Node::new();
    let (mut desk, other) = (Desk::new(&node, how), Desk::new(&node, how));
    desk.shares(&other);
    let clients = [0, 1].map(|n| Client::new(&node, n));
    let [a, b] = clients;
    desk.k.take_ops();
    (node, desk, other, a, b)
}

/// The deadlines of the calls that a server made.
fn calls(desk: &Desk) -> Vec<(u16, Option<u64>)> {
    let ops = desk.k.take_ops().into_iter();
    ops.filter_map(|op| match op {
        Op::Call(s) => Some((s.method(), s.deadline)),
        _ => None,
    })
    .collect()
}

#[test]
fn a_shared_session_is_a_new_badge() {
    for how in [Loop::Run, Loop::Turn] {
        let (node, desk, other, client, _) = two(how);
        let mut s = client.session(&desk, 0);
        let got = call(&mut s, GIVE, &NOW, ask(7), &[]).unwrap();
        let from = node.now();
        assert_eq!(calls(&desk), [(DUP, Some(from + 1_000)); 2]);
        assert!(!client.is_session(got.caps[0]));
        let mut theirs: Vec<_> = got.caps[1..].iter().map(|c| client.open(*c)).collect();
        assert_ne!(client.badge(got.caps[1]), client.badge(got.caps[2]));
        client.delete(got.caps[0]);
        for t in &mut theirs {
            call(t, RUN, &NOW, ask(0), &[]).unwrap();
        }
        // A client's own earlier deadline holds.
        let got = call(&mut s, GIVE, &at(from + 300), ask(2), &[]).unwrap();
        assert_eq!(calls(&desk), [(DUP, Some(from + 300))]);
        theirs.push(client.open(got.caps[0]));
        assert_eq!(other.shop.borrow().total, 2);
        drop((theirs, s));
        desk.check();
        client.check();
        assert_eq!(other.end(2), 1);
        other.check();
    }
}

/// A client that sets no deadline can't have the server wait for another for
/// ever. The next client is served.
#[test]
fn a_server_that_never_answers_costs_a_second() {
    for how in [Loop::Run, Loop::Turn] {
        let (node, desk, other, a, b) = two(how);
        let (mut s, mut t) = (a.session(&desk, 0), b.session(&desk, 1));
        other.stop();
        for n in [2, 6] {
            let from = node.now();
            let e = call(&mut s, GIVE, &NOW, ask(n), &[]).unwrap_err();
            // It ran, and couldn't give what it was to give.
            e.is("deadline_passed", Outcome::Failed);
            assert_eq!(node.now(), from + 1_000);
            // Each message has the whole second again.
            assert_eq!(calls(&desk), [(DUP, Some(from + 1_000))]);
            call(&mut t, RUN, &at(from + 1_100), ask(0), &[]).unwrap();
        }
        drop((s, t));
        desk.check();
        a.check();
    }
}

/// All the dups of a message share the second, and all its closes another.
#[test]
fn a_messages_calls_to_other_servers_share_their_time() {
    let (node, desk, other, client, _) = two(Loop::Run);
    let mut s = client.session(&desk, 0);
    // The other answers one, and takes most of the time for it.
    let (server, shop) = (other.server.clone(), other.shop.clone());
    let (n, k, on) = (node.clone(), other.k.clone(), other.endpoint);
    node.serve(&other.k, other.endpoint, move || {
        n.pass(600);
        let t = server
            .borrow_mut()
            .turn(&mut shop.borrow_mut(), &mut [0; 960]);
        assert_eq!(t, Turn::Message);
        n.stop(&k, on);
    });
    let from = node.now();
    let e = call(&mut s, GIVE, &NOW, ask(6), &[]).unwrap_err();
    e.is("deadline_passed", Outcome::Failed);
    // The second dup had 400 left, and the close of the first has its own.
    let end = Some(from + 1_000);
    let close = (CLOSE, Some(from + 2_000));
    assert_eq!(calls(&desk), [(DUP, end), (DUP, end), close]);
    assert_eq!(node.now(), from + 2_000);

    // The port itself, outside a message: what is left is what is left.
    let mine = desk.process.k.slot(4);
    let mut server = desk.server.borrow_mut();
    let port = server.split().1;
    assert_eq!(port.dup(&mine).unwrap_err().outcome, Outcome::Unreachable);
    assert_eq!((node.now(), calls(&desk)), (from + 2_000, vec![]));
    drop(server);
    call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
    drop(s);
    desk.check();
    client.check();
}

/// However many badges are closed, it takes a second at most, and the next
/// message has the whole second again.
#[test]
fn closes_share_a_second_that_each_message_renews() {
    let (node, desk, other, client, _) = two(Loop::Run);
    let mut s = client.session(&desk, 0);
    let mine = desk.process.k.slot(4);
    let mut server = desk.server.borrow_mut();
    let port = server.split().1;
    let made = [(); 3].map(|()| port.dup(&mine).unwrap());
    calls(&desk);
    // The other answers one, and takes most of the time for it.
    let (theirs, shop) = (other.server.clone(), other.shop.clone());
    let (n, k, on) = (node.clone(), other.k.clone(), other.endpoint);
    node.serve(&other.k, other.endpoint, move || {
        n.pass(600);
        let t = theirs
            .borrow_mut()
            .turn(&mut shop.borrow_mut(), &mut [0; 960]);
        assert_eq!(t, Turn::Message);
        n.stop(&k, on);
    });
    let from = node.now();
    made.into_iter().for_each(|c| port.close(c));
    drop(server);
    // The second had 400 left, and the third isn't even sent.
    let close = (CLOSE, Some(from + 1_000));
    assert_eq!(calls(&desk), [close; 2]);
    assert_eq!(node.now(), from + 1_000);

    // In the next message a dup fails, so the one before it is closed.
    other.serve(Loop::Run);
    desk.k.fault([None, Some(Fault::CancelBefore)]);
    let from = node.now();
    call(&mut s, GIVE, &NOW, ask(6), &[]).unwrap_err();
    let end = Some(from + 1_000);
    assert_eq!(calls(&desk), [(DUP, end), (DUP, end), (CLOSE, end)]);
    drop(s);
    desk.check();
    client.check();
    // The two badges that weren't closed, and the one that the desk shares,
    // are of one session.
    other.process.check_but(3, 3 + 3);
    assert_eq!(other.end(2), 1);
    other.check();
}

/// A dup that isn't sent after all is closed.
#[test]
fn a_badge_that_a_reply_doesnt_give_is_closed() {
    let (_, desk, other, client, _) = two(Loop::Run);
    let mut s = client.session(&desk, 0);
    desk.k.fault([None, Some(Fault::CancelBefore)]);
    let e = call(&mut s, GIVE, &NOW, ask(6), &[]).unwrap_err();
    e.is("canceled", Outcome::Failed);
    let methods: Vec<_> = calls(&desk).iter().map(|c| c.0).collect();
    assert_eq!(methods, [DUP, DUP, CLOSE]);
    drop(s);
    desk.check();
    // Only the session that the desk shares is left there: one badge's slot.
    other.check_with_a_session();
}

/// New badges in an answer that reaches nobody are nobody's, so the loop
/// closes them, unless the answer is kept: a retry gets the same badges.
#[test]
fn a_badge_in_an_answer_that_nobody_got_is_closed() {
    for how in [Loop::Run, Loop::Turn] {
        let (node, desk, other, client, _) = two(how);
        let on = client.cap(&desk, 0);
        let mut s = client.open(on);
        let did = |desk: &Desk| calls(desk).iter().map(|c| c.0).collect::<Vec<_>>();
        for f in [Fault::CancelAfter, Fault::TimeOutAfter] {
            client.k.fault([f]);
            let soon = at(node.now() + 500);
            // A memory object, and two badges.
            let e = call(&mut s, LEND, &soon, ask(7), &[]).unwrap_err();
            assert_eq!(e.outcome, INDETERMINATE);
            assert_eq!(did(&desk), [DUP, DUP, CLOSE, CLOSE]);
            other.check_with_a_session();
        }
        // Sent one-way, so nobody waits for it.
        let octets = request(LEND, id(7), 0, &body(ask(2), &[]));
        client.k.send(on, &octets, &[None; 3], None).unwrap();
        assert_eq!(did(&desk), [DUP, CLOSE]);
        // A caller that got them has them.
        let got = call(&mut s, LEND, &NOW, ask(6), &[]).unwrap();
        assert_eq!(did(&desk), [DUP, DUP]);
        got.caps.iter().for_each(|c| drop(client.open(*c)));
        other.check_with_a_session();

        // One that is kept.
        client.k.fault([Fault::CancelAfter]);
        let e = call(&mut s, GIVE, &at(node.now() + 5_000), ask(2), &[]).unwrap_err();
        assert_eq!((did(&desk), desk.remembers()), (vec![DUP], (1, 0)));
        // The retry's answer is lost too.
        client.k.fault([Fault::CancelAfter]);
        let again = CallOptions::again(e.sent.unwrap());
        call(&mut s, GIVE, &again, ask(2), &[]).unwrap_err();
        let got = call(&mut s, GIVE, &again, ask(2), &[]).unwrap();
        assert_eq!((did(&desk), desk.shop.borrow().most()), (vec![], 1));
        let mut theirs = client.open(got.caps[0]);
        call(&mut theirs, RUN, &NOW, ask(0), &[]).unwrap();
        drop((theirs, s));
        desk.check();
        client.check();
        other.check_with_a_session();
    }
}

// ---- Releases ---------------------------------------------------------------

/// A badge ends in the kernel's order: its copies, its queued sends, itself.
#[test]
fn a_badge_is_released_in_order() {
    let (_, desk, client) = world(Loop::Turn);
    let s = client.session(&desk, 0);
    desk.did();
    drop(s);
    let all = ["recv", "revoke", "cancel_sends", "delete", "reply", "recv"];
    assert_eq!(desk.did(), all);
    desk.check();
}

/// The kernel refuses none of the three. If it did, a debug build stops, and
/// any other loses a slot, but never gives one out that is full.
#[test]
fn a_release_that_fails_loses_the_slot() {
    for n in 0..3 {
        let s = Start::new();
        let caller = Caller {
            kernel: s.process.k.clone(),
            space: s.process.space,
            prefix: desk::PREFIXES[0],
            timing: T,
        };
        let mut server = Small::start(s.parts(), &caller, Bootstrap).unwrap();
        let port = server.split().1;
        let kept = port.mint(Badge::grant(1), None).unwrap();
        let sent = port.copy(&kept, Rights(14)).unwrap();
        s.process.k.fault_at(n, Fault::Refuse);
        let release = std::panic::AssertUnwindSafe(|| port.release_badge(kept, Payer::SERVER));
        let r = std::panic::catch_unwind(release);
        assert_eq!(r.is_err(), cfg!(debug_assertions));
        assert_eq!(s.process.k.holds(sent).is_none(), n > 0);
        assert!(s.process.k.holds(kept).is_some());
        while let Some(free) = s.process.space.alloc() {
            assert_ne!(free, kept);
        }
    }
}

/// So with the slot that a request's capability arrived in.
#[test]
fn a_receive_slot_that_stays_full_is_replaced() {
    let (node, desk, client) = world(Loop::Run);
    let mut s = client.session(&desk, 0);
    let args = [(Is::Object, CapArg::Share(&client.memory))];
    desk.k.take_ops();
    call(&mut s, TAKE, &NOW, ask(0), &args).unwrap();
    let ops = desk.k.take_ops();
    let n = ops.iter().position(|o| matches!(o, Op::Delete(_))).unwrap();
    desk.k.fault_at(n, Fault::Refuse);
    let go = std::panic::AssertUnwindSafe(|| call(&mut s, TAKE, &NOW, ask(0), &args));
    let r = std::panic::catch_unwind(go);
    assert_eq!(r.is_err(), cfg!(debug_assertions));
    if r.is_ok() {
        for _ in 0..3 {
            call(&mut s, TAKE, &NOW, ask(0), &args).unwrap();
        }
        assert_eq!(node.lost(), 0);
    } else {
        // Its borrows and its channel are in the middle of a call.
        std::mem::forget(s);
    }
}

/// A session in an answer is one badge, however often the answer goes.
#[test]
fn a_replayed_answer_gives_the_same_session() {
    let (_, desk, client) = world(Loop::Run);
    let mut s = client.session(&desk, 0);
    let got = call(&mut s, OPEN, &NOW, ask(0), &[]).unwrap();
    let mut other = client.open(got.caps[0]);
    call(&mut other, RUN, &NOW, ask(0), &[]).unwrap();
    // Lost, the answer is kept, and a retry gets the same session.
    client.k.fault([Fault::CancelAfter]);
    let e = call(&mut s, OPEN, &at(8_000), ask(0), &[]).unwrap_err();
    let again = CallOptions::again(e.sent.unwrap());
    let got = call(&mut s, OPEN, &again, ask(0), &[]).unwrap();
    assert_eq!(desk.shop.borrow().most(), 1);
    drop((client.open(got.caps[0]), other, s));
    assert_eq!(desk.end(0), 0);
    desk.check();
    client.check();
}

/// A server that a test drops gives back the slots it receives in.
#[test]
fn a_dropped_server_gives_its_slots_back() {
    let s = Start::new();
    let server: Server<'_, _, _, 1, 5, 40, 20, 24, 20> = start(s.parts(), &s.process).unwrap();
    assert_eq!(s.process.space.available(), 125);
    drop(server);
    s.process.check(0);
}
