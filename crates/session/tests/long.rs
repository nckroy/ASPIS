// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Long messages over the fake kernel (ADR 0064, rule 11; docs/design/
//! call-language.md, "Spilling"): bodies of every length both ways, what
//! either side can do to the other with the memory that it sends or gets, and
//! what each does when its own part fails.

#[path = "common/desk.rs"]
mod desk;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use aspis_call::{
    MAX_MESSAGE,
    client::Stopped,
    extension::Extensions,
    header::{Answer, Info, Message, RequestHead, RequestId, ResponseHead},
    limits::Table,
    protocol::ProtocolMethod,
    spill::SpillRef,
    stream::StreamEntry,
    testing::net,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel, Session, Until,
    port::Copies,
    stream::{Pull, Pulled},
    testing::{DEVICE_MEMORY, Fault, Node, Op, Thread, Window},
};
use desk::{
    Client, Desk, GIVE, LONG_MAX, Loop, PAGES, PEEK, POUR, PUT, Process, RUN, SCAN, SHARES, SHOW,
    VIEW, Wide, ask, call, long, mixed, octets, scan, sum,
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Deadline},
    error::Outcome,
    wire::Writer,
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
const PAGE: u64 = 4_096;
/// The object's length.
const SIZE: u64 = PAGES as u64 * PAGE;
/// How many reads a body takes.
const fn reads(len: usize) -> usize {
    len.div_ceil(512)
}
/// How long the longest body is lent for.
const LOAN: u64 = 50 + 10;

const REFUSED: Outcome = Outcome::Refused;
const FAILED: Outcome = Outcome::Failed;
const INDETERMINATE: Outcome = Outcome::Indeterminate;

fn at(count: u64) -> CallOptions {
    CallOptions::new(Deadline::At(count))
}

const READ: fn(&Op) -> bool = |op| matches!(op, Op::ReadMemory(_));
const MAP: fn(&Op) -> bool = |op| matches!(op, Op::Map { .. });
const UNMAP: fn(&Op) -> bool = |op| matches!(op, Op::Unmap);
const REVOKE: fn(&Op) -> bool = |op| matches!(op, Op::Revoke(_));

fn copies(whole: u32, refused: u32, cut: u32) -> Copies {
    Copies {
        whole,
        refused,
        cut,
    }
}

/// A server and a client with long messages, and the client's session.
struct World {
    node: Node,
    desk: Desk,
    client: Client,
}

impl World {
    fn new() -> (World, Wide) {
        World::with(Loop::Turn, SHARES)
    }

    fn with(how: Loop, shares: Table) -> (World, Wide) {
        let node = Node::new();
        let desk = Desk::wide(&node, how, shares);
        let mut client = Client::new(&node, 0);
        let s = client.wide(&desk, 0, 30);
        client.k.take_ops();
        desk.did();
        (World { node, desk, client }, s)
    }

    /// Another session of the client's, of the same account.
    fn more(&mut self, index: u64) -> Wide {
        self.client.wide(&self.desk, 0, index)
    }

    fn ran(&self) -> u32 {
        self.desk.shop.borrow().total
    }

    /// The last body that the server took.
    fn took(&self) -> Vec<u8> {
        self.desk.shop.borrow().bodies.last().cloned().unwrap()
    }

    /// What a side did for copies.
    fn copied(k: &Thread) -> Vec<Op> {
        let ops = k.take_ops().into_iter();
        ops.filter(|op| MAP(op) || READ(op) || UNMAP(op)).collect()
    }

    /// Long messages still work both ways.
    fn works(&self, s: &mut Wide) {
        let body = octets(self.ran(), LONG_MAX);
        assert_eq!(long(s, VIEW, &NOW, &body).unwrap(), mixed(&body));
    }

    /// Both sides have nothing left.
    fn done(self) {
        assert_eq!(self.node.lost(), 0);
        assert_eq!(*self.desk.seen.borrow(), []);
        self.client.check();
        self.desk.check();
    }
}

/// What `World::copied` finds of one whole copy.
fn one_copy(ops: &[Op], len: usize) {
    if len == 0 {
        return assert_eq!(ops, []);
    }
    assert!(MAP(&ops[0]) && UNMAP(&ops[ops.len() - 1]), "{ops:?}");
    let pieces = ops[1..ops.len() - 1].iter().map(|op| match op {
        Op::ReadMemory(n) => *n,
        op => panic!("{op:?}"),
    });
    let pieces: Vec<usize> = pieces.collect();
    assert_eq!(pieces.len(), reads(len));
    assert!(pieces.iter().all(|n| *n <= 512));
    assert_eq!(pieces.iter().sum::<usize>(), len);
}

// ---- Bodies of every length -------------------------------------------------

/// A request goes in its message while its header and it are within 960
/// octets, and an answer likewise. 704 and 952 are what the interface
/// compiler counts on.
#[test]
fn bodies_of_every_length_go_both_ways() {
    for how in [Loop::Run, Loop::Turn] {
        let (w, mut s) = World::with(how, SHARES);
        let mut whole = 0;
        for len in [
            0, 1, 704, 705, 928, 929, 952, 953, 960, 4_096, 4_097, 8_193, LONG_MAX,
        ] {
            let body = octets(len as u32, len);
            for m in [PUT, POUR, VIEW, SHOW] {
                // `a_long_one_way_request_is_never_sent`.
                if m == POUR && len > 928 {
                    continue;
                }
                let n = (len as u32).to_be_bytes();
                let send = if m == SHOW { &n[..] } else { &body };
                let got = long(&mut s, m, &at(w.node.now() + 60_000), send).unwrap();
                let sent = w.client.k.take_ops();
                let request = sent.iter().find_map(|op| match op {
                    Op::Call(m) | Op::Send(m) => Some(m.octets.clone()),
                    _ => None,
                });
                let request = request.unwrap();
                let Ok(Message::Request(r)) = Message::decode(&request) else {
                    panic!("{request:?}");
                };
                // What came of it at each end.
                let spilled = send.len() + r.head.octets() > 960;
                assert_eq!(r.body.is_spilled(), spilled, "{m}, {len}");
                whole += u32::from(spilled);
                assert_eq!(w.took(), send);
                let server = World::copied(&w.desk.k);
                one_copy(&server, if spilled { len } else { 0 });
                match m {
                    PUT => {
                        assert_eq!(got[..4], w.ran().to_be_bytes());
                        assert_eq!(got[4..], sum(&body).to_be_bytes());
                    }
                    POUR => assert_eq!(got, []),
                    VIEW => assert_eq!(got, mixed(&body)),
                    _ => assert_eq!(got, octets(w.ran(), len)),
                }
                let client: Vec<Op> = sent
                    .into_iter()
                    .filter(|op| MAP(op) || READ(op) || UNMAP(op))
                    .collect();
                one_copy(&client, if got.len() > 952 { len } else { 0 });
            }
        }
        assert_eq!(w.desk.copies(), copies(whole, 0, 0));
        assert_eq!(w.desk.shop.borrow().most(), 1);
        drop(s);
        w.done();
    }
}

/// The deadline's field makes a header longer or shorter, and nothing else.
#[test]
fn a_request_one_octet_too_long_goes_in_memory() {
    let (w, mut s) = World::new();
    let header = {
        long(&mut s, VIEW, &NOW, &[1]).unwrap();
        let ops = w.client.k.take_ops();
        let len = ops.iter().find_map(|op| match op {
            Op::Call(m) => Some(m.octets.len()),
            _ => None,
        });
        len.unwrap() - 1
    };
    for (len, spills) in [(960 - header, false), (961 - header, true)] {
        let body = octets(7, len);
        assert_eq!(long(&mut s, VIEW, &NOW, &body).unwrap(), mixed(&body));
        assert_eq!(World::copied(&w.desk.k).is_empty(), !spills);
    }
    drop(s);
    w.done();
}

/// Too long for the session, for its buffer, and for the method.
#[test]
fn a_body_over_a_limit_is_refused() {
    let (mut w, mut s) = World::new();
    let body = octets(1, LONG_MAX + 1);
    let e = long(&mut s, VIEW, &NOW, &body).unwrap_err();
    e.is("too_large", REFUSED);
    assert_eq!((w.ran(), World::copied(&w.desk.k)), (0, vec![]));

    const MORE: usize = SIZE as usize + 100;
    let cap = w.client.cap(&w.desk, 0);
    let mut big: Session<'_, Thread, MORE> = w.client.open_with(cap);
    big.set_long(Some(w.client.long(31)));
    w.client.k.take_ops();
    let e = long(&mut big, VIEW, &NOW, &octets(1, SIZE as usize + 1)).unwrap_err();
    e.is("too_large", REFUSED);
    let calls = |op: &Op| matches!(op, Op::Call(_));
    assert!(!w.client.k.take_ops().iter().any(calls));
    // The server finds this one, and makes no copy.
    let e = long(&mut big, VIEW, &NOW, &body).unwrap_err();
    e.is("malformed", REFUSED);
    assert_eq!((w.ran(), World::copied(&w.desk.k)), (0, vec![]));
    assert_eq!(w.desk.copies(), copies(0, 0, 0));
    w.works(&mut s);
    drop((s, big));
    w.done();
}

/// A session that has nothing for long messages is as it was before them.
#[test]
fn without_anything_for_them_long_messages_fail() {
    let (w, mut s) = World::new();
    let l = s.set_long(None).expect("it had some");
    let e = long(&mut s, VIEW, &NOW, &octets(1, 1_000)).unwrap_err();
    e.is("too_large", REFUSED);
    assert_eq!((w.ran(), e.sent), (0, None));
    // The method ran, and the answer's object leaves its slot.
    let e = long(&mut s, SHOW, &NOW, &5_000_u32.to_be_bytes()).unwrap_err();
    e.is("malformed", INDETERMINATE);
    assert_eq!(w.ran(), 1);
    assert_eq!(World::copied(&w.client.k), []);
    assert_eq!(w.client.k.full().len(), 1 + 1 + 1 + 1, "with the session");
    // Short ones go on. So do long ones, with what they need.
    assert_eq!(long(&mut s, VIEW, &NOW, &[1]).unwrap(), mixed(&[1]));
    assert!(s.set_long(Some(l)).is_none());
    w.works(&mut s);

    // Without a buffer, only requests are refused.
    let mut l = s.set_long(None).unwrap();
    let out = l.out.take();
    s.set_long(Some(l));
    let e = long(&mut s, PUT, &NOW, &octets(1, 1_000)).unwrap_err();
    e.is("too_large", REFUSED);
    let got = long(&mut s, SHOW, &NOW, &5_000_u32.to_be_bytes()).unwrap();
    assert_eq!(got, octets(w.ran(), 5_000));
    drop((s, out));
    w.done();
}

/// The answer stays where the program gave room, until the next call.
#[test]
fn a_long_answer_outlives_its_object() {
    let (w, mut s) = World::new();
    long(&mut s, SHOW, &NOW, &3_000_u32.to_be_bytes()).unwrap();
    // Neither the object nor a mapping is there any more, but the session's
    // and the buffer's own.
    assert_eq!(w.client.k.full().len(), 1 + 1 + 1 + 1);
    assert_eq!(w.client.k.mappings(), 1);
    drop(s);
    w.done();
}

// ---- Retries ----------------------------------------------------------------

/// The octets of the messages of this method that the client sent, with the
/// capabilities' addresses.
fn sent(k: &Thread, method: u16) -> Vec<(Vec<u8>, Vec<u64>)> {
    let ops = k.take_ops().into_iter();
    ops.filter_map(|op| match op {
        Op::Call(m) if m.octets.len() > 24 && m.method() == method => Some((m.octets, m.caps)),
        _ => None,
    })
    .collect()
}

/// A retry of the program's sends the same object again, and nothing is
/// written to it meanwhile. The method runs once. The channel's own retry is
/// in `a_session_too_many_waits_for_a_loan`.
#[test]
fn a_retry_sends_the_same_object() {
    for fault in [Fault::CancelBefore, Fault::CancelAfter] {
        let (w, mut s) = World::new();
        let body = octets(3, 5_000);
        w.client.k.fault([fault]);
        let limit = at(w.node.now() + 9_000);
        let e = long(&mut s, PUT, &limit, &body).unwrap_err();
        let first = sent(&w.client.k, PUT);
        let again = CallOptions::again(e.sent.unwrap());
        let got = long(&mut s, PUT, &again, &body).unwrap();
        assert_eq!(got[4..], sum(&body).to_be_bytes());
        let second = sent(&w.client.k, PUT);
        assert_eq!(first, second, "{fault:?}");
        assert_eq!((w.ran(), w.took()), (1, body), "{fault:?}");
        drop(s);
        w.done();
    }
}

/// The slot of the process's that holds the client's buffer 30.
fn holds(k: &Thread, client: &Thread) -> CSlot {
    let object = client.holds(client.slot(30)).unwrap().object;
    let slots = k.slots();
    let mut all = (1..256).map(|i| slots.slot(i).unwrap());
    all.find(|s| k.holds(*s).is_some_and(|h| h.object == object))
        .expect("it came")
}

/// Has the server keep a copy of the next long request's object.
fn keeps(w: &World) -> CSlot {
    let kept = w.desk.process.space.alloc().unwrap();
    let (k, client) = (w.desk.k.clone(), w.client.k.clone());
    w.desk.k.before(MAP, move || {
        k.copy(holds(&k, &client), kept, Rights::READ).unwrap();
        None
    });
    kept
}

/// A server that keeps a request's object reads it until the next long body,
/// or until the session ends.
#[test]
fn a_new_body_takes_the_last_one_back() {
    let (w, mut s) = World::new();
    let kept = keeps(&w);
    let body = octets(1, 5_000);
    long(&mut s, PUT, &NOW, &body).unwrap();
    let k = &w.desk.k;
    let mut out = vec![0; 5_000];
    let mut c = k.copier(PAGES as u64);
    k.copy_out(&mut c, kept, 0, &mut out, &mut || true).unwrap();
    assert_eq!(out, body, "it can read on");
    let mapped = k.map(kept, 0, 1, false).unwrap();
    // A short one changes nothing.
    call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
    assert!(k.holds(kept).is_some() && mapped.is_there());
    long(&mut s, PUT, &NOW, &octets(2, 6_000)).unwrap();
    assert!(k.holds(kept).is_none() && !mapped.is_there());
    w.desk.process.space.free(kept);

    let kept = keeps(&w);
    long(&mut s, PUT, &NOW, &body).unwrap();
    assert!(k.holds(kept).is_some());
    drop(s);
    assert!(k.holds(kept).is_none());
    w.desk.process.space.free(kept);
    w.done();
}

/// A one-way send returns once the server has the message, and nothing says
/// when it has the body. So the session doesn't send a long one, which its
/// next long request, or its end, could take away unread.
#[test]
fn a_long_one_way_request_is_never_sent() {
    let (w, mut s) = World::new();
    for body in [octets(1, 929), octets(1, 5_000)] {
        w.client.k.take_ops();
        let e = long(&mut s, POUR, &NOW, &body).unwrap_err();
        e.is("too_large", REFUSED);
        assert_eq!(e.sent, None);
        let ops = w.client.k.take_ops();
        assert!(!ops.iter().any(|op| matches!(op, Op::Send(_))), "{ops:?}");
    }
    long(&mut s, POUR, &NOW, &octets(1, 928)).unwrap();
    assert_eq!((w.ran(), w.took()), (1, octets(1, 928)));
    // The server takes one, from a client that knows when to let go.
    let cap = *s.cap();
    let object = bad(&w.client.k, &w.desk.k, cap, Bad::Not);
    Raw::new(&w, cap).send(POUR, spill(0, 5_000), object);
    assert_eq!((w.ran(), w.took()), (2, octets(9, 5_000)));
    clean(&w.client.k);
    w.works(&mut s);
    drop(s);
    w.done();
}

/// A server that never answers costs the deadline, whatever the length.
#[test]
fn a_long_call_that_nobody_answers_ends_at_its_deadline() {
    let (w, mut s) = World::new();
    w.desk.stop();
    let from = w.node.now();
    let e = long(&mut s, PUT, &at(from + 300), &octets(1, 5_000)).unwrap_err();
    e.is("deadline_passed", Outcome::Unreachable);
    assert_eq!(w.node.now(), from + 300);
    w.desk.serve(Loop::Turn);
    let got = long(&mut s, PUT, &NOW, &octets(2, 6_000)).unwrap();
    assert_eq!(got[4..], sum(&octets(2, 6_000)).to_be_bytes());
    drop(s);
    w.done();
}

// ---- A hostile client -------------------------------------------------------

/// A client that writes its messages by hand.
struct Raw {
    k: Thread,
    on: CSlot,
    n: u8,
}

impl Raw {
    /// On a session of the client's, whose capability is in `on`.
    fn new(w: &World, on: CSlot) -> Raw {
        let k = w.client.k.clone();
        Raw { k, on, n: 0 }
    }

    /// A request that spilled there.
    fn message(&mut self, method: u16, at: SpillRef) -> Vec<u8> {
        self.n += 1;
        let head = RequestHead {
            info: Info::NONE,
            method,
            deadline: 0,
            id: RequestId([self.n; 16]),
            extensions: Extensions::NONE,
        };
        let mut buf = [0; 64];
        let mut w = Writer::new(&mut buf);
        head.encode(&mut w, Some(&at)).unwrap();
        let n = w.len();
        buf[..n].to_vec()
    }

    /// Its answer goes to slots 101 to 103.
    fn call(&mut self, method: u16, at: SpillRef, object: Option<CSlot>) -> Vec<u8> {
        let m = self.message(method, at);
        let receive = [101, 102, 103].map(|i| self.k.slot(i));
        let limit = Some(self.k.now() + 5_000);
        let got = self
            .k
            .call(self.on, &m, &[object, None, None], &receive, limit);
        got.unwrap().data.as_slice().to_vec()
    }

    /// Asks for an answer of 5,000 octets, whose object goes to slot 101. The
    /// error, if it was refused.
    fn show(&mut self) -> Result<(), (&'static str, Outcome)> {
        self.n += 1;
        let m = net::request(SHOW, RequestId([self.n; 16]), 0, &5_000_u32.to_be_bytes());
        let receive = [101, 102, 103].map(|i| self.k.slot(i));
        let limit = Some(self.k.now() + 5_000);
        let got = self.k.call(self.on, &m, &[None; 3], &receive, limit);
        let got = got.unwrap();
        match got.transferred {
            1 => Ok(()),
            _ => Err(error(got.data.as_slice())),
        }
    }

    /// The first octets of the answer's object.
    fn read(&self, n: usize) -> Option<Vec<u8>> {
        let mut out = vec![0; n];
        let mut c = self.k.copier(PAGES as u64 + 1);
        let from = self.k.slot(101);
        let r = self.k.copy_out(&mut c, from, 0, &mut out, &mut || true);
        r.is_ok().then_some(out)
    }

    fn send(&mut self, method: u16, at: SpillRef, object: Option<CSlot>) {
        let m = self.message(method, at);
        let limit = Some(self.k.now() + 5_000);
        let r: Result<(), Stopped> = self.k.send(self.on, &m, &[object, None, None], limit);
        r.unwrap();
    }
}

/// The name of an answer's error, and how it ended.
fn error(octets: &[u8]) -> (&'static str, Outcome) {
    let Ok(Message::Response(r)) = Message::decode(octets) else {
        panic!("{octets:?}");
    };
    assert_eq!(r.head.answer, Answer::Error, "it isn't an error");
    let e = net::Error::read(r.body.inline());
    (e.name.unwrap(), e.outcome)
}

const fn spill(offset: u64, length: u64) -> SpillRef {
    SpillRef { offset, length }
}

/// What the object is, or what happens to it during the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bad {
    /// It is as it should be.
    Not,
    Eventcount,
    NoRead,
    Device,
    Nothing,
    /// The server's own session.
    Own,
    /// A page of it isn't there.
    Untouched,
    /// Before this read.
    Decommit(u32),
    Revoke(u32),
    Destroy(u32),
}

/// Slot 40 of the process has what a sender would send, and slot 41 the
/// object, whose pages are all there. Whatever is to happen does before one
/// of the reader's reads.
fn bad(k: &Thread, reader: &Thread, own: CSlot, bad: Bad) -> Option<CSlot> {
    let [sends, object] = [40, 41].map(|i| k.slot(i));
    let full = bad != Bad::Untouched;
    k.memory(object, PAGES);
    let w = k.map(object, 0, PAGES as u64, true).unwrap();
    assert!(k.write(&w, 0, &octets(9, if full { SIZE as usize } else { 4_096 })));
    k.unmap(&w);
    let rights = match bad {
        Bad::NoRead => Rights::WRITE,
        _ => Rights::READ,
    };
    match bad {
        Bad::Eventcount => k.eventcount(sends),
        Bad::Device => k.object(sends, DEVICE_MEMORY, Rights::READ, false),
        Bad::Nothing => return None,
        Bad::Own => k.copy(own, sends, Rights(14)).unwrap(),
        _ => k.copy(object, sends, rights).unwrap(),
    }
    let me = k.clone();
    let (Bad::Decommit(n) | Bad::Revoke(n) | Bad::Destroy(n)) = bad else {
        return Some(sends);
    };
    on_read(reader, n, move || match bad {
        Bad::Decommit(_) => me.decommit(object, 1),
        Bad::Revoke(_) => assert!(me.revoke(object)),
        _ => me.destroy(object),
    });
    Some(sends)
}

/// Runs `f` before the reader's read after `n` more.
fn on_read(k: &Thread, n: u32, f: impl FnOnce() + 'static) {
    let to = k.clone();
    k.before(READ, move || {
        match n {
            0 => f(),
            n => on_read(&to, n - 1, f),
        }
        None
    });
}

/// Slots 40 and 41 are empty again.
fn clean(k: &Thread) {
    [40, 41].iter().for_each(|i| assert!(k.delete(k.slot(*i))));
}

/// A client can send anything for a body. Nothing runs, the server loses
/// nothing, and serves on.
#[test]
fn a_request_that_cant_be_copied_runs_nothing() {
    const LEN: u64 = 5_000;
    const ALL: SpillRef = spill(0, LEN);
    let whole = |b| (b, ALL);
    // How many pieces there are, and how many the first page has.
    let (pieces, first) = (reads(LEN as usize) as u32, 8);
    let mut cases = vec![
        (whole(Bad::Eventcount), copies(0, 1, 0)),
        (whole(Bad::NoRead), copies(0, 1, 0)),
        (whole(Bad::Device), copies(0, 1, 0)),
        // Its message is malformed by itself.
        (whole(Bad::Nothing), copies(0, 0, 0)),
        (whole(Bad::Own), copies(0, 0, 0)),
        (whole(Bad::Untouched), copies(0, 0, 1)),
        (whole(Bad::Decommit(0)), copies(0, 0, 1)),
        (whole(Bad::Decommit(first)), copies(0, 0, 1)),
        (whole(Bad::Revoke(0)), copies(0, 1, 0)),
        (whole(Bad::Destroy(0)), copies(0, 1, 0)),
        // An object that is well, and a range that isn't.
        ((Bad::Not, spill(SIZE - LEN + 1, LEN)), copies(0, 1, 0)),
        ((Bad::Not, spill(SIZE, LEN)), copies(0, 1, 0)),
        ((Bad::Not, spill(u64::MAX, LEN)), copies(0, 1, 0)),
        ((Bad::Not, spill(u64::MAX - LEN + 1, LEN)), copies(0, 1, 0)),
        // Over what the method takes: nobody even maps it.
        ((Bad::Not, spill(0, LONG_MAX as u64 + 1)), copies(0, 0, 0)),
        (
            (Bad::Not, spill(0, u64::from(MAX_MESSAGE) - 100)),
            copies(0, 0, 0),
        ),
    ];
    for n in 1..pieces {
        cases.push((whole(Bad::Revoke(n)), copies(0, 0, 1)));
        cases.push((whole(Bad::Destroy(n)), copies(0, 0, 1)));
    }
    for ((what, at), counts) in cases {
        for method in [PUT, VIEW, POUR] {
            let (w, mut s) = World::new();
            let cap = *s.cap();
            let mut raw = Raw::new(&w, cap);
            let object = bad(&w.client.k, &w.desk.k, cap, what);
            if method == POUR {
                raw.send(method, at, object);
            } else {
                let e = error(&raw.call(method, at, object));
                assert_eq!(e, ("malformed", REFUSED), "{what:?}, {at:?}");
            }
            assert_eq!(w.ran(), 0, "{what:?}, {at:?}: it ran");
            assert_eq!(w.desk.copies(), counts, "{what:?}, {at:?}");
            assert_eq!(w.desk.remembers(), (0, 0));
            clean(&w.client.k);
            w.desk.check_with_a_session();
            w.works(&mut s);
            drop(s);
            w.done();
        }
    }
}

/// None of these takes a long body, whatever came with it.
#[test]
fn a_method_that_doesnt_spill_takes_no_long_body() {
    let (w, mut s) = World::new();
    let cap = *s.cap();
    let mut raw = Raw::new(&w, cap);
    let object = bad(&w.client.k, &w.desk.k, cap, Bad::Not);
    // `session_dup` and `stream_next` are the protocol's.
    for m in [RUN, PEEK, GIVE, SHOW, SCAN, 0xFF08, 0xFF01] {
        let e = error(&raw.call(m, spill(0, 40), object));
        assert_eq!(e, ("malformed", REFUSED), "{m:#x}");
    }
    assert_eq!((w.ran(), w.desk.copies()), (0, copies(0, 0, 0)));
    // An empty body needs no memory, only an object.
    let got = raw.call(VIEW, spill(0, 0), object);
    assert_eq!(got.len(), ResponseHead::OCTETS);
    assert_eq!((w.ran(), w.took()), (1, vec![]));
    // From the middle of the object, across three pages.
    let at = spill(4_095, 4_098);
    raw.call(PUT, at, object);
    assert_eq!(w.took(), octets(9, SIZE as usize)[4_095..4_095 + 4_098]);
    clean(&w.client.k);
    w.works(&mut s);
    drop(s);
    w.done();
}

/// The client writes the body while the server copies it, and again before
/// the method reads. The method has one body, whatever that is, and the
/// answer is of the same.
#[test]
fn a_body_that_changes_is_read_once() {
    let (w, s) = World::new();
    let cap = *s.cap();
    let k = w.client.k.clone();
    let object = bad(&k, &w.desk.k, cap, Bad::Not).unwrap();
    let window: Window = k.map(k.slot(41), 0, PAGES as u64, true).unwrap();
    let window = Rc::new(window);
    let before = octets(9, 5_000);
    let after = octets(2, 5_000);
    for piece in 0..reads(5_000) {
        assert!(k.write(&window, 0, &before));
        let (me, to, new) = (k.clone(), window.clone(), after.clone());
        on_read(&w.desk.k, piece as u32, move || {
            assert!(me.write(&to, 0, &new))
        });
        let (me, to) = (k.clone(), window.clone());
        w.desk.k.before(UNMAP, move || {
            assert!(me.write(&to, 0, &[0xEE; 5_000]));
            None
        });
        let mut raw = Raw::new(&w, cap);
        raw.n = piece as u8 * 2;
        raw.call(PUT, spill(0, 5_000), Some(object));
        let mut mixture = before.clone();
        mixture[piece * 512..].copy_from_slice(&after[piece * 512..]);
        assert_eq!(w.took(), mixture, "{piece}");
    }
    k.unmap(&window);
    clean(&k);
    drop(s);
    w.done();
}

/// A copy that takes too long ends between two reads: at the request's
/// deadline, or a second after it began when there is none.
#[test]
fn a_slow_copy_ends() {
    for (deadline, takes) in [(true, 300), (false, 1_000)] {
        let (w, mut s) = World::new();
        let node = w.node.clone();
        on_read(&w.desk.k, 3, move || node.pass(takes));
        let body = octets(1, 5_000);
        let from = w.node.now();
        if deadline {
            let e = long(&mut s, PUT, &at(from + 300), &body).unwrap_err();
            assert_eq!(e.name, "deadline_passed");
        } else {
            let mut raw = Raw::new(&w, *s.cap());
            let object = bad(&w.client.k, &w.desk.k, *s.cap(), Bad::Not);
            let e = error(&raw.call(PUT, spill(0, 5_000), object));
            assert_eq!(e, ("overloaded", REFUSED));
            clean(&w.client.k);
        }
        assert_eq!((w.ran(), w.desk.copies()), (0, copies(0, 0, 1)));
        let read = World::copied(&w.desk.k)
            .iter()
            .filter(|op| READ(op))
            .count();
        assert_eq!(read, 4, "the one that was slow is the last");
        w.works(&mut s);
        drop(s);
        w.done();
    }
}

// ---- A hostile server -------------------------------------------------------

/// What a server answers with: where it says that the body is, the object,
/// and something beside it.
type Says = (SpillRef, Option<CSlot>, Option<CSlot>);

/// A server that answers as its test says, or with one octet.
struct Crook {
    node: Node,
    k: Thread,
    endpoint: CSlot,
    says: Rc<Cell<Option<Says>>>,
    /// How many `session_close`s came.
    closes: Rc<Cell<u32>>,
    client: Client,
}

impl Crook {
    fn new() -> (Crook, Wide) {
        let node = Node::new();
        let k = node.process();
        let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
        let receive = [3, 4, 5].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let says = Rc::<Cell<Option<Says>>>::default();
        let (me, now) = (k.clone(), says.clone());
        let closes = Rc::<Cell<u32>>::default();
        let closed = closes.clone();
        node.serve(&k, endpoint, move || {
            let Ok(d) = me.recv(endpoint, reply, &receive, None) else {
                return;
            };
            let Ok(Message::Request(r)) = Message::decode(d.data.as_slice()) else {
                return;
            };
            if r.head.method == ProtocolMethod::SessionClose.number() {
                closed.set(closed.get() + 1);
            }
            let head = ResponseHead {
                answer: Answer::Reply { stream: false },
                info: Info::NONE,
                method: r.head.method,
            };
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            let mut caps = [None; 3];
            match now.take() {
                Some((at, object, beside)) if r.head.method < 0xFF00 => {
                    head.encode(&mut w, Some(&at)).unwrap();
                    let all = [beside, object].into_iter().flatten();
                    caps.iter_mut().zip(all).for_each(|(to, c)| *to = Some(c));
                }
                _ => {
                    head.encode(&mut w, None).unwrap();
                    if r.head.method < 0xFF00 {
                        w.u8(7).unwrap();
                    }
                }
            }
            let n = w.len();
            me.reply(reply, &buf[..n], &caps).unwrap();
            receive.iter().for_each(|s| assert!(me.delete(*s)));
        });
        let mut client = Client::new(&node, 0);
        let on = client.process.space.alloc().unwrap();
        node.give((&k, endpoint), (&client.k, on), Rights(14), 1);
        let mut s = client.open_with(on);
        s.set_long(Some(client.long(30)));
        client.k.take_ops();
        let c = Crook {
            node,
            k,
            endpoint,
            says,
            closes,
            client,
        };
        (c, s)
    }

    /// The client has its memory object, the buffer's, the capability that
    /// it is sent from and the session, and its buffer's window.
    fn nothing_came(&self) {
        assert_eq!(self.client.k.full().len(), 4);
        assert_eq!(self.client.k.mappings(), 1);
        assert_eq!(self.node.lost(), 0);
    }
}

/// A server can answer with anything. The client's method ran, for all it
/// knows, and it loses nothing and goes on.
#[test]
fn an_answer_that_cant_be_copied_is_unusable() {
    const LEN: u64 = 5_000;
    const ALL: SpillRef = spill(0, LEN);
    let fine = Bad::Not;
    // With whether the client maps it at all.
    let mut cases = vec![
        (Bad::Eventcount, ALL, true),
        (Bad::NoRead, ALL, true),
        (Bad::Device, ALL, true),
        (Bad::Nothing, ALL, false),
        (Bad::Own, ALL, true),
        (Bad::Untouched, ALL, true),
        (fine, spill(SIZE - LEN + 1, LEN), true),
        (fine, spill(u64::MAX, LEN), false),
        (fine, spill(u64::MAX - LEN + 1, LEN), false),
        (fine, spill(0, LONG_MAX as u64 + 1), false),
        (fine, spill(0, u64::from(MAX_MESSAGE) - 100), false),
    ];
    for n in 0..reads(LEN as usize) as u32 {
        // The second page has the last two pieces.
        cases.extend([Bad::Revoke(n), Bad::Destroy(n), Bad::Decommit(n)].map(|b| (b, ALL, true)));
    }
    for (what, at, maps) in cases {
        for beside in [false, true] {
            let (c, mut s) = Crook::new();
            let object = bad(&c.k, &c.client.k, c.endpoint, what);
            let more = beside.then_some(c.endpoint);
            c.says.set(Some((at, object, more)));
            let got = long(&mut s, PUT, &NOW, &[1]);
            got.unwrap_err().is("malformed", INDETERMINATE);
            let ops = World::copied(&c.client.k);
            // With no object, what is beside it is in its place.
            let maps = maps || (beside && what == Bad::Nothing);
            assert_eq!(ops.iter().any(MAP), maps, "{what:?}, {at:?}");
            // The session beside it is the client's to close, though its
            // program never learns of it. The next operation does that.
            let came = u32::from(beside && what != Bad::Nothing);
            assert_eq!(c.client.k.full().len(), 4 + came as usize);
            assert_eq!(c.closes.get(), 0);
            assert_eq!(long(&mut s, PUT, &NOW, &[1]).unwrap(), [7]);
            assert_eq!(c.closes.get(), came, "{what:?}, {at:?}");
            c.nothing_came();
            clean(&c.k);
            // Another server's memory that is as it should be is fine.
            let object = bad(&c.k, &c.client.k, c.endpoint, fine);
            c.says.set(Some((ALL, object, None)));
            let got = long(&mut s, VIEW, &NOW, &octets(1, 5_000)).unwrap();
            assert_eq!(got, octets(9, 5_000));
            c.nothing_came();
            drop(s);
            c.client.check();
        }
    }
}

/// The copy of an answer has the time that the call had, or a second for each
/// MiB when it had no limit.
#[test]
fn a_slow_copy_of_an_answer_ends_with_the_call() {
    for (limit, takes, ends) in [
        (Some(300), 299, true),
        (Some(300), 300, false),
        (Some(3_000), 2_000, true),
        (None, 999, true),
        (None, 1_000, false),
    ] {
        let (c, mut s) = Crook::new();
        let object = bad(&c.k, &c.client.k, c.endpoint, Bad::Not);
        c.says.set(Some((spill(0, 5_000), object, None)));
        let node = c.node.clone();
        on_read(&c.client.k, 2, move || node.pass(takes));
        let opts = limit.map_or(NOW, |l| at(c.node.now() + l));
        match long(&mut s, VIEW, &opts, &[1]) {
            Ok(got) => assert!(ends && got == octets(9, 5_000)),
            Err(e) => {
                assert!(!ends, "{e:?}");
                e.is("malformed", INDETERMINATE);
            }
        }
        c.nothing_came();
        drop(s);
        c.client.check();
    }
}

/// The server writes the answer while the client copies it. The client reads
/// its copy, however often.
#[test]
fn an_answer_that_changes_is_read_once() {
    let (c, mut s) = Crook::new();
    let k = c.k.clone();
    let object = bad(&k, &c.client.k, c.endpoint, Bad::Not);
    let window = Rc::new(k.map(k.slot(41), 0, PAGES as u64, true).unwrap());
    c.says.set(Some((spill(0, 5_000), object, None)));
    let (me, to) = (k.clone(), window.clone());
    on_read(&c.client.k, 4, move || {
        assert!(me.write(&to, 0, &octets(2, 5_000)));
    });
    let (me, to) = (k.clone(), window.clone());
    c.client.k.before(UNMAP, move || {
        assert!(me.write(&to, 0, &[0xEE; 5_000]));
        None
    });
    let got = long(&mut s, VIEW, &NOW, &[1]).unwrap();
    let mut mixture = octets(9, 5_000);
    mixture[4 * 512..].copy_from_slice(&octets(2, 5_000)[4 * 512..]);
    assert_eq!(got, mixture);
    drop(s);
    c.client.check();
}

// ---- Loans ------------------------------------------------------------------

/// Two badges of one account take turns, and nobody waits.
#[test]
fn two_sessions_that_take_turns_never_wait() {
    let (mut w, mut a) = World::new();
    let mut b = w.more(31);
    let from = w.node.now();
    for _ in 0..10 {
        w.works(&mut a);
        w.works(&mut b);
    }
    assert_eq!((w.node.now(), w.ran()), (from, 20));
    drop((a, b));
    w.done();
}

/// One session more than the account may have buffers waits for a loan to
/// end, without a word to the program. When it can't wait, nothing ran.
#[test]
fn a_session_too_many_waits_for_a_loan() {
    let (mut w, a) = World::new();
    let mut all = vec![a, w.more(31), w.more(32)];
    let mut last = w.more(33);
    let from = w.node.now();
    all.iter_mut().for_each(|s| w.works(s));
    let limit = at(from + LOAN - 1);
    let e = long(&mut last, SHOW, &limit, &9_u32.to_be_bytes()).unwrap_err();
    e.is("overloaded", REFUSED);
    // A long request of the kind isn't even copied.
    let had = w.desk.copies();
    let e = long(&mut last, VIEW, &limit, &octets(1, 5_000)).unwrap_err();
    e.is("overloaded", REFUSED);
    assert_eq!(w.desk.copies(), had);
    assert_eq!((w.ran(), w.node.now()), (3, from));
    w.client.k.take_ops();
    w.works(&mut last);
    assert_eq!((w.ran(), w.node.now()), (4, from + LOAN));
    let sent = sent(&w.client.k, VIEW);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same object, and the same ID");
    // A method whose answer is never long needs none.
    all.iter_mut().for_each(|s| w.works(s));
    let from = w.node.now();
    let got = long(&mut last, PUT, &NOW, &octets(1, 5_000)).unwrap();
    assert_eq!(got[4..], sum(&octets(1, 5_000)).to_be_bytes());
    call(&mut last, RUN, &NOW, ask(0), &[]).unwrap();
    assert_eq!(w.node.now(), from);
    drop((all, last));
    w.done();
}

/// A client that asks on many sessions all the time costs another client
/// nothing.
#[test]
fn a_greedy_client_leaves_the_others_their_own() {
    let (w, first) = World::new();
    drop(first);
    let raws: Vec<CSlot> = (0..5).map(|_| w.client.cap(&w.desk, 0)).collect();
    let mut raws: Vec<Raw> = raws.into_iter().map(|c| Raw::new(&w, c)).collect();
    let mut other = Client::new(&w.node, 1);
    let mut s = other.wide(&w.desk, 1, 30);
    let mut refused = 0;
    for _ in 0..10 {
        for (i, r) in raws.iter_mut().enumerate() {
            r.n = r.n.max(i as u8 * 40);
            refused += u32::from(r.show() == Err(("overloaded", REFUSED)));
            let from = w.node.now();
            w.works(&mut s);
            assert_eq!(w.node.now(), from);
            assert!(w.client.k.delete(w.client.k.slot(101)));
        }
        w.node.pass(7);
    }
    assert!(refused >= 10, "{refused}");
    raws.into_iter().for_each(|r| drop(w.client.open(r.on)));
    drop(s);
    other.check();
    w.done();
}

/// A client that never lets go of an answer, with copies and mappings of it,
/// has it until its loan is over and somebody needs the buffer. Then it has
/// nothing, and never the octets of another answer.
#[test]
fn a_slow_client_loses_its_answer_and_sees_no_other() {
    let only = Table {
        total: 4,
        floor: 1,
        max: 1,
    };
    let (w, mut s) = World::with(Loop::Turn, only);
    let mut slow = Raw::new(&w, w.client.cap(&w.desk, 0));
    slow.show().unwrap();
    let mine = octets(1, 5_000);
    assert_eq!(slow.read(5_000).unwrap(), mine);
    let k = w.client.k.clone();
    let from = k.slot(101);
    let mut windows = Vec::new();
    for i in 50..90 {
        k.copy(from, k.slot(i), Rights::READ).unwrap();
        windows.push(k.map(k.slot(i), 0, 3, false).unwrap());
    }
    // It only reads.
    assert!(k.map(from, 0, 1, true).is_none());
    // The loan's end alone takes nothing.
    w.node.pass(LOAN);
    assert_eq!(slow.read(5_000).unwrap(), mine);
    // Another session of the account's needs the buffer. Before a word of
    // the new answer is in it, everything of the old one is gone.
    let (me, seen) = (k.clone(), Rc::new(Cell::new(0)));
    let (saw, on) = (seen.clone(), w.desk.k.clone());
    on.before(
        |op| matches!(op, Op::Copy { .. }),
        move || {
            assert!((50..90).all(|i| me.holds(me.slot(i)).is_none()));
            saw.set(saw.get() + 1);
            None
        },
    );
    w.works(&mut s);
    assert_eq!(seen.get(), 1);
    assert!(windows.iter().all(|w| !w.is_there()));
    assert_eq!(slow.read(1), None);
    // The slow one asks again.
    w.node.pass(LOAN);
    slow.show().unwrap();
    assert_eq!(slow.read(5_000).unwrap(), octets(w.ran(), 5_000));
    assert!(k.delete(from));
    drop((s, w.client.open(slow.on)));
    w.done();
}

/// The same of a buffer that all share, which another client needs.
#[test]
fn a_shared_buffer_passes_between_clients_empty() {
    let few = Table {
        total: 5,
        floor: 1,
        max: 2,
    };
    let (w, mut own) = World::with(Loop::Turn, few);
    w.works(&mut own);
    let mut slow = Raw::new(&w, w.client.cap(&w.desk, 0));
    slow.show().unwrap();
    let mut other = Client::new(&w.node, 1);
    let mut first = other.wide(&w.desk, 1, 30);
    let mut second = other.wide(&w.desk, 1, 31);
    w.works(&mut first);
    let from = w.node.now();
    let soon = at(from + 54);
    let e = long(&mut second, SHOW, &soon, &9_u32.to_be_bytes()).unwrap_err();
    e.is("overloaded", REFUSED);
    assert_eq!(slow.read(5_000).unwrap(), octets(2, 5_000));
    // It is lent for less than the longest body's time.
    w.works(&mut second);
    assert_eq!(w.node.now(), from + 50 + 5);
    assert_eq!(slow.read(1), None);
    slow.show().unwrap_err();
    assert!(w.client.k.delete(w.client.k.slot(101)));
    drop((own, first, second, w.client.open(slow.on)));
    other.check();
    w.done();
}

/// The caller had gone. Its buffer stays lent until the loan is over, and
/// the same badge has it again at once.
#[test]
fn an_answer_that_nobody_got_is_lent_all_the_same() {
    let only = Table {
        total: 4,
        floor: 1,
        max: 1,
    };
    let (mut w, mut s) = World::with(Loop::Turn, only);
    let mut other = w.more(31);
    let n = 5_000_u32.to_be_bytes();
    w.client.k.fault([Fault::CancelAfter]);
    let e = long(&mut s, SHOW, &at(w.node.now() + 900), &n).unwrap_err();
    e.is("canceled", INDETERMINATE);
    let from = w.node.now();
    let e = long(&mut other, SHOW, &at(from + 20), &n).unwrap_err();
    e.is("overloaded", REFUSED);
    w.works(&mut s);
    assert_eq!(w.node.now(), from);
    w.works(&mut other);
    assert_eq!(w.node.now(), from + LOAN);
    // A session that ends leaves its own at once.
    drop(other);
    w.works(&mut s);
    assert_eq!(w.node.now(), from + LOAN);
    drop(s);
    w.done();
}

// ---- One's own failures -----------------------------------------------------

/// The server has no memory for a mapping: a client may try again.
#[test]
fn a_server_that_cant_map_is_overloaded() {
    let (w, mut s) = World::new();
    // One for the first send and one for each retry of the channel's.
    let k = w.desk.k.clone();
    for _ in 0..4 {
        k.before(MAP, || Some(Fault::Refuse));
    }
    let e = long(&mut s, PUT, &NOW, &octets(1, 5_000)).unwrap_err();
    e.is("overloaded", REFUSED);
    assert_eq!(w.ran(), 0);
    let tries = w.desk.copies().refused;
    assert!((1..=4).contains(&tries), "{tries}");
    for _ in tries..4 {
        assert!(long(&mut s, PUT, &NOW, &octets(1, 5_000)).is_err());
    }
    w.works(&mut s);
    drop(s);
    w.done();
}

/// The unmap fails. The octets are good, and the copier copies nothing any
/// more. Short messages go on, and so does the other direction.
#[test]
fn a_lost_copier_ends_long_messages_one_way() {
    let n = 5_000_u32.to_be_bytes();
    let body = octets(1, 5_000);
    let (w, mut s) = World::new();
    w.desk.k.before(UNMAP, || Some(Fault::Refuse));
    long(&mut s, PUT, &NOW, &body).unwrap();
    assert_eq!((w.took(), w.desk.copies()), (body.clone(), copies(1, 0, 0)));
    for m in [PUT, VIEW] {
        let e = long(&mut s, m, &NOW, &body).unwrap_err();
        e.is("overloaded", REFUSED);
    }
    assert_eq!((w.ran(), w.desk.copies().whole), (1, 1));
    call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
    let got = long(&mut s, SHOW, &NOW, &n).unwrap();
    assert_eq!(got, octets(w.ran(), 5_000));

    // The client's.
    let (w, mut s) = World::new();
    w.client.k.before(UNMAP, || Some(Fault::Refuse));
    assert_eq!(long(&mut s, SHOW, &NOW, &n).unwrap(), octets(1, 5_000));
    let e = long(&mut s, SHOW, &NOW, &n).unwrap_err();
    e.is("malformed", INDETERMINATE);
    assert_eq!(w.client.k.full().len(), 4);
    call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
    long(&mut s, PUT, &NOW, &body).unwrap();
    assert_eq!(w.took(), body);
}

/// Buffers that the kernel doesn't take back are never written again. The
/// next one serves, and with none left nothing runs.
#[test]
fn a_server_loses_its_buffers_one_by_one() {
    let (w, mut s) = World::new();
    let mut other = Client::new(&w.node, 1);
    let mut theirs = other.wide(&w.desk, 1, 30);
    // The account's own, and the three that all share.
    for left in (0..4).rev() {
        w.works(&mut s);
        let ran = w.ran();
        w.desk.k.before(REVOKE, || Some(Fault::Refuse));
        let from = w.node.now();
        let got = long(&mut s, SHOW, &NOW, &5_000_u32.to_be_bytes());
        if left > 0 {
            assert_eq!(got.unwrap(), octets(ran + 1, 5_000));
            assert_eq!(w.node.now(), from);
        } else {
            got.unwrap_err().is("overloaded", REFUSED);
            assert_eq!(w.ran(), ran, "it ran");
        }
    }
    w.works(&mut theirs);
    let got = long(&mut s, PUT, &NOW, &octets(1, 5_000)).unwrap();
    assert_eq!(got[4..], sum(&octets(1, 5_000)).to_be_bytes());
    call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    drop((s, theirs));
    other.check();
    w.done();
}

/// The same for the client's one.
#[test]
fn a_client_that_loses_its_buffer_sends_only_short_requests() {
    let (w, mut s) = World::new();
    let body = octets(1, 5_000);
    long(&mut s, PUT, &NOW, &body).unwrap();
    w.client.k.before(REVOKE, || Some(Fault::Refuse));
    for _ in 0..2 {
        w.client.k.take_ops();
        let e = long(&mut s, PUT, &NOW, &octets(2, 5_000)).unwrap_err();
        e.is("internal", REFUSED);
        let ops = w.client.k.take_ops();
        assert!(!ops.iter().any(|op| matches!(op, Op::Call(_))), "{ops:?}");
    }
    assert_eq!((w.ran(), w.took()), (1, body));
    call(&mut s, RUN, &NOW, ask(0), &[]).unwrap();
    let got = long(&mut s, SHOW, &NOW, &5_000_u32.to_be_bytes()).unwrap();
    assert_eq!(got, octets(3, 5_000));
    drop(s);
    w.done();
}

/// No slot is left for the copy to send, on either side.
#[test]
fn a_body_without_a_slot_fails() {
    fn fill(p: &Process, leave: u64) -> Vec<CSlot> {
        let n = p.space.available() - leave;
        (0..n).map(|_| p.space.alloc().unwrap()).collect()
    }
    let (w, mut s) = World::new();
    let n = 5_000_u32.to_be_bytes();
    let all = fill(&w.desk.process, 0);
    let e = long(&mut s, SHOW, &NOW, &n).unwrap_err();
    e.is("internal", FAILED);
    assert_eq!(w.ran(), 1);
    call(&mut s, PEEK, &NOW, ask(0), &[]).unwrap();
    all.into_iter().for_each(|c| w.desk.process.space.free(c));
    w.works(&mut s);

    let all = fill(&w.client.process, 0);
    let ran = w.ran();
    let e = long(&mut s, VIEW, &NOW, &octets(1, 5_000)).unwrap_err();
    e.is("internal", REFUSED);
    assert_eq!(w.ran(), ran);
    all.into_iter().for_each(|c| w.client.process.space.free(c));
    w.works(&mut s);
    drop(s);
    w.done();
}

/// Each operation of a copy fails in turn, on each side. The server's comes
/// before the method, and the client's after it.
#[test]
fn a_copy_that_fails_anywhere_ends_as_it_should() {
    let body = octets(4, 5_000);
    let n = 5_000_u32.to_be_bytes();
    for fault in [Fault::Refuse, Fault::Gone] {
        for piece in 0..=reads(5_000) {
            // The map, and then each read.
            let set = |k: &Thread| match piece.checked_sub(1) {
                None => k.before(MAP, move || Some(fault)),
                Some(i) => {
                    let to = k.clone();
                    let f = move || to.before(READ, move || Some(fault));
                    match i {
                        0 => f(),
                        i => on_read(k, i as u32 - 1, f),
                    }
                }
            };
            let what = format!("{fault:?}, {piece}");
            let (w, mut s) = World::new();
            set(&w.desk.k);
            let got = long(&mut s, PUT, &NOW, &body);
            let c = w.desk.copies();
            assert_eq!(c.cut, u32::from(piece > 1), "{what}");
            assert_eq!(c.refused, u32::from(piece <= 1), "{what}");
            match got {
                // The channel sent it again, and it ran then.
                Ok(got) => {
                    assert_eq!(fault, Fault::Refuse, "{what}");
                    assert_eq!(got[4..], sum(&body).to_be_bytes());
                    assert_eq!((w.ran(), c.whole), (1, 1), "{what}");
                }
                Err(e) => {
                    let name = match fault {
                        Fault::Refuse => "overloaded",
                        _ => "malformed",
                    };
                    e.is(name, REFUSED);
                    assert_eq!((w.ran(), c.whole), (0, 0), "{what}");
                }
            }
            w.works(&mut s);

            let ran = w.ran();
            set(&w.client.k);
            let e = long(&mut s, SHOW, &NOW, &n).unwrap_err();
            e.is("malformed", INDETERMINATE);
            assert_eq!(w.ran(), ran + 1, "{what}");
            assert_eq!(w.client.k.full().len(), 4, "{what}");
            w.works(&mut s);
            drop(s);
            w.done();
        }
    }
}

// ---- Streams ----------------------------------------------------------------

/// The positions of the next items, each of which is whole.
fn items(r: Result<Pulled<'_>, idl_rt::error::LocalError>) -> Result<Vec<u64>, &'static str> {
    let Pulled::Batch(b) = r.map_err(|e| e.error.name().unwrap())? else {
        panic!("the stream ended");
    };
    let one = |e| match e {
        StreamEntry::Item { position, item } => {
            assert_eq!(item, desk::item(position));
            position
        }
        e => panic!("{e:?}"),
    };
    Ok(b.iter().map(one).collect())
}

impl World {
    fn push(&self, n: usize) {
        let mut shop = self.desk.shop.borrow_mut();
        (0..n).for_each(|_| shop.push(1));
    }
}

/// A client whose room holds one item reads the whole stream, whatever its
/// credit is and however many items are ready: each long one comes alone.
#[test]
fn long_items_come_one_at_a_time() {
    for credit in [1, 2, 30, u32::MAX] {
        let (w, mut s) = World::new();
        let mut l = s.set_long(None).unwrap();
        l.answer = Vec::leak(vec![0; desk::ITEM + 13 + 4]);
        s.set_long(Some(l));
        let id = scan(&mut s, &NOW).unwrap();
        w.push(30);
        let mut p = Pull::new(&mut s, id, 0, credit);
        for n in 1..=30 {
            assert_eq!(items(p.next(Until::Never)), Ok(vec![n]), "{credit}");
        }
        // Nothing is ready: an empty batch needs no memory.
        let from = w.node.now();
        let e = items(p.next(Until::At(from + 10))).unwrap_err();
        assert_eq!(e, "deadline_passed");
        drop(p);
        drop(s);
        w.done();
    }
}

/// A room that is an octet too short for an item can't have it. The stream
/// stays, so the item isn't lost: a longer room gets it.
#[test]
fn an_item_over_the_clients_room_stays() {
    let (w, mut s) = World::new();
    let mut l = s.set_long(None).unwrap();
    l.answer = Vec::leak(vec![0; desk::ITEM + 13 + 3]);
    s.set_long(Some(l));
    let id = scan(&mut s, &NOW).unwrap();
    w.push(2);
    let mut p = Pull::new(&mut s, id, 0, 30);
    let e = items(p.next(Until::Never)).unwrap_err();
    assert_eq!((e, w.desk.streams()), ("malformed", 1));
    // The pull has the session, so another end of the stream goes on.
    core::mem::forget(p);
    let mut l = s.set_long(None).unwrap();
    l.answer = Vec::leak(vec![0; desk::ITEM + 13 + 4]);
    s.set_long(Some(l));
    let mut p = Pull::new(&mut s, id, 0, 30);
    assert_eq!(items(p.next(Until::Never)), Ok(vec![1]));
    drop(p);
    drop(s);
    w.done();
}

/// Every buffer that the client may have is lent, so the pull is refused.
/// The stream stays, and nothing of it is lost.
#[test]
fn a_pull_without_a_buffer_keeps_its_stream() {
    let only = Table {
        total: 4,
        floor: 1,
        max: 1,
    };
    // By itself, and just after a read of the count or a wait that failed.
    const COUNT: fn(&Op) -> bool = |op| matches!(op, Op::Count(_));
    const WAIT: fn(&Op) -> bool = |op| matches!(op, Op::Wait { .. });
    for after in [None, Some(COUNT), Some(WAIT)] {
        let (mut w, mut s) = World::with(Loop::Turn, only);
        let mut other = w.more(31);
        let id = scan(&mut s, &NOW).unwrap();
        let mut p = Pull::new(&mut s, id, 0, 3);
        let shop = w.desk.shop.clone();
        let takes = move || {
            (0..5).for_each(|_| shop.borrow_mut().push(1));
            let n = LONG_MAX as u32;
            long(&mut other, SHOW, &NOW, &n.to_be_bytes()).unwrap();
            other
        };
        let held = Rc::new(RefCell::new(None));
        match after {
            None => *held.borrow_mut() = Some(takes()),
            Some(op) => {
                let to = held.clone();
                w.client.k.before(op, move || {
                    *to.borrow_mut() = Some(takes());
                    Some(Fault::Gone)
                });
            }
        }
        let from = w.node.now();
        // Too soon for the channel to wait for the loan's end.
        for _ in 0..3 {
            let e = items(p.next(Until::At(from + 20))).unwrap_err();
            assert_eq!((e, w.desk.streams()), ("overloaded", 1), "{after:?}");
            assert_eq!(w.node.now(), from);
        }
        for n in 1..=5 {
            assert_eq!(items(p.next(Until::Never)), Ok(vec![n]));
            assert_eq!(w.node.now(), from + LOAN);
        }
        drop(p);
        assert_eq!(w.desk.streams(), 0);
        drop((s, held.take()));
        w.done();
    }
}
