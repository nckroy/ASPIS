// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Streams at both ends (ADR 0066, rules 6 to 10; docs/design/
//! call-language.md, "Local pull with credit", "Stream limits and
//! rundown"): what a server answers a pull with, when a stream ends, and
//! that a reader misses no item.

#[path = "common/raw.rs"]
mod raw;

use aspis_call::{
    client::Pull,
    header::{Answer, RequestId},
    limits::{Bound, Limits},
    port::Port,
    protocol::ProtocolRequest,
    stream::{EndReason, StreamBatch, StreamEnd, StreamEntry, StreamOpen},
    streams::{Broken, Next, Pulled, Reader},
    testing::{
        fixtures::{COUNTER, ask, call, how, method},
        net::{Chan, LIMITS, T, request},
        port::{Cap, Op},
    },
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapsOut, Channel, Deadline, Received},
    error::{Outcome, RpcError},
    rpc::v1::errors::detail,
    view::Unknown,
    wire::Writer,
};
use raw::{Error, Got, NONE, Raw};

fn octets(id: RequestId, r: ProtocolRequest) -> Vec<u8> {
    let mut buf = [0; 32];
    let mut w = Writer::new(&mut buf);
    r.encode(&mut w).unwrap();
    let n = w.len();
    request(r.method().number(), id, NONE, &buf[..n])
}

fn protocol(r: &mut Raw, on: Cap, q: ProtocolRequest) -> Got {
    let id = r.id();
    r.octets(on, &octets(id, q), &[])
}

fn pull(r: &mut Raw, on: Cap, stream: u32, after: u64, max_items: u32) -> Got {
    let q = ProtocolRequest::StreamNext {
        stream,
        after,
        max_items,
    };
    protocol(r, on, q)
}

/// Opens a stream, and returns its ID and its cookie.
fn open(r: &mut Raw, on: Cap) -> Result<(u32, u64), Error> {
    let got = r.ask(on, method::WATCH, how::REPLY, 5);
    if let Some(e) = got.error {
        return Err(e);
    }
    assert_eq!(got.answer, Answer::Reply { stream: true });
    let (o, _) = StreamOpen::decode(&got.body).unwrap();
    assert_eq!(o.start, 5);
    let cookie = r.net().shop.newest();
    Ok((o.stream, cookie))
}

/// The positions of a batch.
fn batch(got: &Got) -> Vec<u64> {
    assert_eq!(got.answer, Answer::Item, "{got:?}");
    let b = StreamBatch::decode(&got.body).unwrap();
    b.iter().map(|e| e.position()).collect()
}

fn ended(got: &Got) -> EndReason {
    assert_eq!(got.answer, Answer::End, "{got:?}");
    StreamEnd::decode(&got.body).unwrap().reason
}

#[test]
fn a_pull_is_answered_at_once() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    let (id, c) = open(&mut r, s).unwrap();
    // Nothing yet: an empty batch, and the server never holds the pull.
    assert_eq!(batch(&pull(&mut r, s, id, 5, 9)), []);
    for _ in 0..4 {
        r.net().shop.push(c);
    }
    // At most the credit, and only what follows the position.
    assert_eq!(batch(&pull(&mut r, s, id, 5, 3)), [10, 13, 16]);
    assert_eq!(batch(&pull(&mut r, s, id, 13, 9)), [16, 19]);
    assert_eq!(batch(&pull(&mut r, s, id, 19, 9)), []);
    // The end comes once everything is delivered, and once only.
    r.net().shop.feeds.get_mut(&c).unwrap().end = Some(Pulled::End(EndReason::EXPIRED));
    assert_eq!(batch(&pull(&mut r, s, id, 16, 9)), [19]);
    assert_eq!(ended(&pull(&mut r, s, id, 19, 9)), EndReason::EXPIRED);
    assert_eq!(r.net().shop.ended, [c]);
    assert_eq!(ended(&pull(&mut r, s, id, 19, 9)), EndReason::CLOSED);
    assert_eq!(r.desk.port.slots(), slots);
    assert!(r.net().core.streams().is_empty());
}

#[test]
fn a_stream_may_end_with_an_error() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let (id, c) = open(&mut r, s).unwrap();
    let expired = RpcError::StreamExpired(detail::StreamExpired {
        oldest: Some(77),
        unknown_: Unknown::default(),
    });
    r.net().shop.feeds.get_mut(&c).unwrap().end = Some(Pulled::Error(expired));
    let got = pull(&mut r, s, id, 5, 9);
    assert_eq!(got.answer, Answer::End);
    let end = StreamEnd::decode(&got.body).unwrap();
    assert_eq!(end.reason, EndReason::ERROR);
    let e = Error::read(end.error.unwrap().octets);
    assert_eq!(
        (e.name, e.outcome),
        (Some("stream_expired"), Outcome::Failed)
    );
    assert_eq!(r.net().shop.ended, [c]);
}

/// A batch that starts with a long entry has no other, and goes in a memory
/// object. One that starts with a short entry doesn't wait for a long one.
#[test]
fn a_long_first_entry_spills() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let (id, c) = open(&mut r, s).unwrap();
    let slots = r.desk.port.slots();
    for (size, entries, caps) in [
        (8, 4, 0),
        (400, 2, 0),
        (935, 1, 0),
        (936, 1, 1),
        (2_000, 1, 1),
    ] {
        {
            let mut net = r.net();
            net.shop.feeds.get_mut(&c).unwrap().size = size;
            while net.shop.feeds[&c].items.len() < 4 {
                net.shop.push(c);
            }
        }
        let got = pull(&mut r, s, id, 5, 9);
        assert_eq!(batch(&got).len(), entries, "{size}");
        assert_eq!(got.caps.len(), 0, "the body's own object isn't a parameter");
        assert_eq!(got.octets.len() == 24, caps == 1, "{size}");
        assert_eq!(r.desk.port.slots(), slots, "nothing of it is kept");
        let b = StreamBatch::decode(&got.body).unwrap();
        for e in b.iter() {
            assert!(matches!(e, StreamEntry::Item { item, .. } if item == vec![0x17; size]));
        }
    }
    // Longer than all the server's room: the stream can't go on.
    r.net().shop.feeds.get_mut(&c).unwrap().size = 9_000;
    assert_eq!(ended(&pull(&mut r, s, id, 5, 9)), EndReason::ERROR);
    assert_eq!(r.net().shop.ended, [c]);
}

#[test]
fn stream_ids_are_unique_in_a_session_and_never_zero() {
    let mut r = Raw::new(LIMITS);
    let (grant, a) = r.session(1);
    let b = r.bind(grant).unwrap();
    for n in 1..=50 {
        let (id, c) = open(&mut r, a).unwrap();
        assert_eq!(id, n);
        // Another session never had it.
        assert_eq!(pull(&mut r, b, id, 0, 1).no().0, "no_such_stream");
        for q in [
            ProtocolRequest::StreamClose { stream: id },
            ProtocolRequest::StreamReady { stream: id },
        ] {
            assert_eq!(protocol(&mut r, b, q).no().0, "no_such_stream");
        }
        assert!(r.net().shop.feeds.contains_key(&c), "still open");
        // One the session hasn't had yet.
        assert_eq!(pull(&mut r, a, id + 1, 0, 1).no().0, "no_such_stream");
        let close = ProtocolRequest::StreamClose { stream: id };
        assert!(protocol(&mut r, a, close).is_reply());
    }
    let zero = ProtocolRequest::StreamNext {
        stream: 1,
        after: 0,
        max_items: 1,
    };
    let id = r.id();
    let mut zero = octets(id, zero);
    zero[35] = 0;
    assert_eq!(r.octets(a, &zero, &[]).no().0, "malformed");
    // A dup is of the same session, so it has the same streams.
    let dup = protocol(&mut r, b, ProtocolRequest::SessionDup).caps[0];
    let (id, _) = open(&mut r, b).unwrap();
    assert_eq!(id, 1);
    assert_eq!(batch(&pull(&mut r, dup, id, 5, 1)), []);
    // The next session in the same place starts again, and its first
    // stream isn't the last one's.
    for c in [b, dup] {
        assert!(protocol(&mut r, c, ProtocolRequest::SessionClose).is_reply());
    }
    let next = r.bind(grant).unwrap();
    assert_eq!(pull(&mut r, next, 1, 0, 1).no().0, "no_such_stream");
}

#[test]
fn a_seventeenth_stream_is_a_resource_limit() {
    let limits = Limits {
        slots: 60,
        streams: Bound { floor: 1, max: 20 },
        streams_per_session: 16,
        grants: 1,
        ..LIMITS
    };
    let mut r = Raw::new(limits);
    let (grant, s) = r.session(1);
    let slots = r.desk.port.slots();
    let ids: Vec<_> = (0..16).map(|_| open(&mut r, s).unwrap().0).collect();
    let feeds = r.net().shop.feeds.len();
    let e = open(&mut r, s).unwrap_err();
    assert_eq!(
        (e.name, e.outcome),
        (Some("resource_limit"), Outcome::Refused)
    );
    let kind = idl_rt::rpc::v1::types::LimitKind::STREAMS_PER_SESSION;
    assert_eq!(e.numbers, [u32::from(kind.0), 16]);
    assert_eq!(r.net().shop.feeds.len(), feeds);
    assert_eq!(r.desk.port.slots(), slots + 16);
    // Another session has its own sixteen, as far as its account goes.
    let other = r.bind(grant).unwrap();
    for n in 1..=4 {
        assert_eq!(open(&mut r, other).unwrap().0, n);
    }
    assert_eq!(open(&mut r, other).unwrap_err().numbers[1], 20);
    assert!(protocol(&mut r, other, ProtocolRequest::SessionClose).is_reply());
    let close = ProtocolRequest::StreamClose { stream: ids[3] };
    assert!(protocol(&mut r, s, close).is_reply());
    assert_eq!(open(&mut r, s).unwrap().0, 17);
}

#[test]
fn a_session_has_three_streams_and_an_account_four() {
    let mut r = Raw::new(LIMITS);
    let (grant, a) = r.session(1);
    let b = r.bind(grant).unwrap();
    for _ in 0..3 {
        open(&mut r, a).unwrap();
    }
    assert_eq!(open(&mut r, a).unwrap_err().numbers[1], 3);
    open(&mut r, b).unwrap();
    assert_eq!(open(&mut r, b).unwrap_err().numbers[1], 4);
    // Another client has its own.
    let (_, c) = r.session(2);
    open(&mut r, c).unwrap();
}

#[test]
fn an_unpulled_stream_ends_closed_after_sixty_seconds() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let (kept, k) = open(&mut r, s).unwrap();
    let (id, c) = open(&mut r, s).unwrap();
    let ready = ProtocolRequest::StreamReady { stream: id };
    let ec = protocol(&mut r, s, ready).caps[0];
    let port = r.desk.port.clone();
    r.pass(59_999);
    // A pull restarts the minute, of its own stream only.
    assert_eq!(batch(&pull(&mut r, s, kept, 5, 1)), []);
    assert_eq!(r.net().shop.ended, []);
    assert_eq!(port.count(ec), 0);
    r.pass(1);
    port.take_ops();
    // Any message finds it, and a client that waits is woken.
    r.ask(s, method::PEEK, how::REPLY, 0);
    for _ in 0..3 {
        r.ask(s, method::PEEK, how::REPLY, 0);
    }
    assert_eq!(r.net().shop.ended, [c]);
    assert_eq!(port.count(ec), 1);
    let ops = port.take_ops();
    assert!(matches!(ops[..], [Op::Advance(a), Op::Delete(b)] if a == b));
    assert_eq!(ended(&pull(&mut r, s, id, 5, 1)), EndReason::CLOSED);
    // A late pull ends it, though no other message came to.
    r.pass(59_999);
    assert_eq!(ended(&pull(&mut r, s, kept, 5, 1)), EndReason::CLOSED);
    assert_eq!(r.net().shop.ended, [c, k]);
}

#[test]
fn close_is_a_call_with_an_empty_reply() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let (id, c) = open(&mut r, s).unwrap();
    let ready = ProtocolRequest::StreamReady { stream: id };
    let ec = protocol(&mut r, s, ready).caps[0];
    assert_eq!(r.desk.port.rights(ec), Some(Rights::READ));
    let close = ProtocolRequest::StreamClose { stream: id };
    for _ in 0..2 {
        // Again, as after a lost reply.
        let got = protocol(&mut r, s, close);
        assert!(got.is_reply() && got.body.is_empty() && got.caps.is_empty());
    }
    assert_eq!(r.net().shop.ended, [c]);
    assert_eq!(r.desk.port.count(ec), 1);
    assert_eq!(protocol(&mut r, s, ready).no().0, "no_such_stream");
    let never = ProtocolRequest::StreamClose { stream: id + 1 };
    assert_eq!(protocol(&mut r, s, never).no().0, "no_such_stream");
    // The session too, and then it is gone.
    let badge = r.desk.badge(s).0;
    let got = protocol(&mut r, s, ProtocolRequest::SessionClose);
    assert!(got.is_reply() && got.body.is_empty());
    let id = r.id();
    let got = r.on_badge(badge, &octets(id, ProtocolRequest::SessionClose));
    assert_eq!(got.no().0, "session_ended");
}

// ---- The reader -------------------------------------------------------------

/// A client with a stream open, and a reader that has just begun.
struct Reading {
    desk: aspis_call::testing::net::Desk,
    chan: Chan,
    stream: u32,
    cookie: u64,
    reader: Reader,
    ec: Option<Cap>,
    got: Vec<u64>,
}

impl Reading {
    fn new(credit: u32) -> Reading {
        let mut desk = aspis_call::testing::net::Desk::new(LIMITS);
        let mut chan = desk.client(1);
        let opts = CallOptions::default();
        let body = ask(how::REPLY, 5);
        chan.call(
            method::WATCH,
            &opts,
            &mut |w| body.encode(w),
            CapsOut::default(),
        )
        .unwrap();
        let Received::Reply { body, .. } = chan.received() else {
            panic!("it opens");
        };
        let (o, _) = StreamOpen::decode(body).unwrap();
        let cookie = desk.net.borrow().shop.newest();
        assert_eq!(COUNTER.method(method::WATCH).unwrap().name, "watch");
        Reading {
            desk,
            chan,
            stream: o.stream,
            cookie,
            reader: Reader::opened(o.start, credit, &T),
            ec: None,
            got: Vec::new(),
        }
    }

    fn push(&mut self) {
        self.desk.net.borrow_mut().shop.push(self.cookie);
    }

    /// Does what the reader says next. False when it waits, and nothing
    /// wakes it.
    fn step(&mut self) -> Result<bool, Broken> {
        match self.reader.next() {
            Next::Pull { after, max_items } => {
                let d = Deadline::Inherit;
                match self
                    .chan
                    .stream_next(self.stream, after, max_items, d)
                    .unwrap()
                {
                    Pull::Batch(b) => {
                        self.reader.on_batch(&b)?;
                        self.got.extend(b.iter().map(|e| e.position()));
                    }
                    Pull::End(e) => self.reader.on_end(&e),
                }
            }
            Next::Ready => {
                assert_eq!(self.ec, None, "asked for once");
                self.ec = Some(
                    self.chan
                        .stream_ready(self.stream, Deadline::Inherit)
                        .unwrap(),
                );
                self.reader.on_ready();
            }
            Next::Count => {
                let v = self.desk.port.count(self.ec.unwrap());
                self.reader.on_count(v);
            }
            Next::WaitPast { count: v, .. } => {
                if self.desk.port.count(self.ec.unwrap()) <= v {
                    return Ok(false);
                }
                self.reader.woke();
            }
            Next::Close => {
                self.chan.stream_close(self.stream);
                self.reader.closed();
            }
            Next::Done(_) => return Ok(false),
        }
        Ok(true)
    }

    /// Goes on until it waits, or is done.
    fn run(&mut self) {
        for _ in 0..100 {
            if !self.step().unwrap() {
                return;
            }
        }
        panic!("it never waits");
    }
}

/// Two items, each arriving before every one of the reader's first steps,
/// or after the last: it gets both, in order, and once.
#[test]
fn no_wakeup_is_lost() {
    const STEPS: usize = 14;
    for credit in [1, 2, 9] {
        for first in 0..STEPS {
            for second in first..STEPS {
                let mut r = Reading::new(credit);
                for at in 0..STEPS {
                    for when in [first, second] {
                        if when == at {
                            r.push();
                        }
                    }
                    r.step().unwrap();
                }
                r.run();
                assert_eq!(r.got, [10, 13], "{credit} {first} {second}");
                assert!(matches!(r.reader.next(), Next::WaitPast { .. }));
                // The end wakes it as an item does.
                let mut net = r.desk.net.borrow_mut();
                let port = net.port.clone();
                let f = net.shop.feeds.get_mut(&r.cookie).unwrap();
                f.end = Some(Pulled::End(EndReason::COMPLETE));
                port.advance(&f.eventcount);
                drop(net);
                r.run();
                assert_eq!(r.reader.next(), Next::Done(EndReason::COMPLETE));
            }
        }
    }
}

/// The reader waits only on a count that it read before an empty pull.
#[test]
fn a_reader_counts_before_it_pulls() {
    let empty = StreamBatch::decode(&[0; 4]).unwrap();
    let mut r = Reader::opened(5, 0, &T);
    let pull = Next::Pull {
        after: 5,
        max_items: 1,
    };
    assert_eq!(r.next(), pull);
    r.on_batch(&empty).unwrap();
    assert_eq!(r.next(), Next::Ready);
    r.on_ready();
    assert_eq!(r.next(), Next::Count);
    r.on_count(3);
    assert_eq!(r.next(), pull);
    r.on_batch(&empty).unwrap();
    let wait = Next::WaitPast {
        count: 3,
        at_most: T.stream_idle / 2,
    };
    assert_eq!(r.next(), wait);
    r.woke();
    assert_eq!(r.next(), Next::Count);
}

#[test]
fn positions_that_dont_rise_end_the_stream() {
    let mut r = Reading::new(9);
    r.push();
    r.run();
    assert_eq!(r.got, [10]);
    // The server starts over.
    let cookie = r.cookie;
    let feed = |r: &mut Reading| {
        let mut net = r.desk.net.borrow_mut();
        net.shop.feeds.get_mut(&cookie).unwrap().repeats = true;
    };
    feed(&mut r);
    r.push();
    // It takes a few steps to pull again.
    let e = (0..20).find_map(|_| r.step().err());
    assert_eq!((e, r.reader.after()), (Some(Broken::Position), 10));
    assert_eq!(r.got, [10], "none of the batch is delivered");
    r.run();
    assert_eq!(r.reader.next(), Next::Done(EndReason::CLOSED));
    assert_eq!(r.desk.net.borrow().shop.ended, [cookie]);
}

#[test]
fn a_batch_over_the_credit_ends_the_stream() {
    let mut buf = [0; 64];
    let mut w = aspis_call::stream::BatchWriter::new(&mut buf).unwrap();
    for p in 6..9 {
        w.progress(p).unwrap();
    }
    let n = w.finish().unwrap();
    let b = StreamBatch::decode(&buf[..n]).unwrap();
    let mut r = Reader::opened(5, 2, &T);
    assert_eq!(r.on_batch(&b), Err(Broken::Credit));
    assert_eq!((r.next(), r.after()), (Next::Close, 5));
    let mut r = Reader::opened(5, 3, &T);
    r.on_batch(&b).unwrap();
    assert_eq!(r.after(), 8);
}

/// A client that waits as the reader says keeps a stream on which nothing
/// happens. One that waited until something did would lose it.
#[test]
fn a_quiet_stream_stays_open_while_its_client_waits() {
    let mut r = Reading::new(4);
    let mut other = r.desk.client(2);
    let o = CallOptions::default();
    let mut waits = 0;
    for _ in 0..40 {
        if let Next::WaitPast { at_most, .. } = r.reader.next() {
            assert!(2 * at_most <= T.stream_idle);
            waits += 1;
            r.desk.port.pass(at_most);
            // Another client's messages, which end streams that idle.
            for _ in 0..12 {
                call(&mut other, method::PEEK, &o, ask(how::REPLY, 0), &[]).unwrap();
            }
            r.reader.woke();
        } else {
            r.step().unwrap();
        }
    }
    assert!(waits > 4, "well past the time that an idle stream has");
    r.push();
    r.run();
    assert_eq!(r.got, [10]);
}
