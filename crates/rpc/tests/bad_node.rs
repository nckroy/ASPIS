// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node with a good certificate that breaks the rules of calls, one rule
//! at a time (C29). The node that it calls goes on, and keeps nothing of it.

mod callers;

use std::num::NonZeroU64;

use aspis_call::extension::Extensions;
use aspis_call::header::{Answer, Info, RequestId, ResponseHead};
use aspis_call::testing::net::Got;
use aspis_quic::config::transport;
use aspis_quic::quinn_proto::{Dir, ReadError, StreamId, VarInt};
use aspis_rpc::calls::limits::{CALLS, NOTES};
use aspis_rpc::cap::{CapDesc, Caps};
use aspis_rpc::codes::{Close, Reset};
use aspis_rpc::frame::{Frame, Front, MAX_FRAME};
use aspis_rpc::message::{Head, Message, RequestHead};
use aspis_rpc::peer::PeerRequest;
use aspis_rpc::peers::limits::{BETWEEN, SECOND};
use aspis_rpc::peers::{Stage, View};
use callers::hub::{HUB, Hub, does};
use callers::nodes::{MS, World};
use callers::{Arg, ECHO, Manager, On, Shared, Thing, Town, who};
use idl_rt::cap::Rights;
use idl_rt::error::Outcome;
use idl_rt::wire::Writer;

const A: usize = 0;
/// The first bad node. None of them is a host.
const RAW: usize = 0;

struct Bad {
    town: Town,
    hub: Shared<Hub>,
    ids: u8,
    /// Which of the bad nodes speaks.
    raw: usize,
}

/// What came on a stream: an answer's head, its capabilities and its body,
/// or the code of the reset.
type Came = Result<(ResponseHead, Caps, Vec<u8>), Reset>;

fn frame(caps: &[CapDesc], head: Head<'_>, body: &[u8]) -> Vec<u8> {
    let mut octets = vec![0; body.len() + 512];
    let mut w = Writer::new(&mut octets);
    let caps = Caps::new(caps).unwrap();
    let message = Message { head, body };
    Frame { caps, message }.encode(&mut w).unwrap();
    w.written().to_vec()
}

/// Enough to call a session: write and grant-reply.
const MAY_CALL: Rights = Rights(10);

fn sender(export: u64) -> CapDesc {
    CapDesc::Sender {
        export,
        rights: MAY_CALL,
    }
}

fn receiver(export: u64) -> CapDesc {
    CapDesc::Receiver {
        export,
        rights: MAY_CALL,
    }
}

impl Bad {
    fn new(seed: u64) -> Bad {
        Bad::many(seed, 1, |_| {})
    }

    /// As many bad nodes, of which one speaks at a time, and what else the
    /// good one serves.
    fn many(seed: u64, count: usize, more: impl FnOnce(&mut Town)) -> Bad {
        let mut net = World::new(seed);
        net.add(who(0));
        for i in 0..count {
            assert_eq!(net.add_raw(who(1 + i), transport()), i);
        }
        Bad::of(Town::of(net, 1), count, more)
    }

    fn of(mut town: Town, count: usize, more: impl FnOnce(&mut Town)) -> Bad {
        let hub = town.hub(A, count);
        more(&mut town);
        let mut bad = Bad {
            town,
            hub,
            ids: 0,
            raw: RAW,
        };
        for raw in (0..count).rev() {
            bad.raw = raw;
            bad.join();
            if raw > 0 {
                // It takes strangers one after the other.
                bad.town.run_for(BETWEEN);
            }
        }
        bad
    }

    fn join(&mut self) {
        let raw = self.raw;
        let to = self.town.net.hosts[A].at;
        self.town.net.raw(self.raw, |r, now| r.dial(now, to));
        let there = |t: &mut Town| t.net.raws[raw].connected;
        let is_there = self.town.run_until(SECOND, there);
        assert!(
            is_there,
            "{:?} {:?}",
            self.town.net.raws[raw].lost, self.raw
        );
        self.tell(PeerRequest::PeerHello { holds: [7; 16] });
        let at = self.town.net.raws[raw].at;
        let is = |l: &View| l.remote == at && l.stage == Stage::Confirmed;
        let of = |t: &mut Town| t.net.links(A).iter().any(is);
        assert!(self.town.run_until(SECOND, of));
    }

    fn head(&mut self, session: u64, method: u16) -> RequestHead<'static> {
        self.ids += 1;
        RequestHead {
            info: Info::default(),
            method,
            remaining: NonZeroU64::new(20 * SECOND).unwrap(),
            id: RequestId([self.ids; 16]),
            session,
            extensions: Extensions::default(),
        }
    }

    fn say(&mut self, dir: Dir, octets: &[u8], ends: bool) -> StreamId {
        let (first, rest) = octets.split_at(octets.len().min(1000));
        let is_all = rest.is_empty();
        let id = self
            .town
            .net
            .raw(self.raw, |r, _| r.say(dir, first, ends && is_all));
        if !is_all {
            self.write(id, rest, ends);
        }
        id
    }

    /// Writes the rest of what goes on a stream, as fast as that takes it.
    fn write(&mut self, id: StreamId, octets: &[u8], ends: bool) {
        let mut rest = octets;
        for _ in 0..1000 {
            self.town.net.raw(self.raw, |r, _| {
                let mut stream = r.quic().send_stream(id);
                if let Ok(n) = stream.write(rest) {
                    rest = &rest[n..];
                }
                if ends && rest.is_empty() {
                    stream.finish().unwrap();
                }
            });
            if rest.is_empty() {
                return;
            }
            self.town.run_for(5 * MS);
        }
        panic!("it takes no more");
    }

    /// A message that nobody answers.
    fn tell(&mut self, request: PeerRequest) {
        let mut octets = [0; 64];
        let mut w = Writer::new(&mut octets);
        request.encode(&mut w).unwrap();
        let body = w.written().to_vec();
        let head = self.head(0, request.method().number());
        self.say(Dir::Uni, &frame(&[], Head::Request(head), &body), true);
    }

    fn send(&mut self, session: u64, method: u16, caps: &[CapDesc], body: &[u8]) -> StreamId {
        let head = self.head(session, method);
        self.say(Dir::Bi, &frame(caps, Head::Request(head), body), true)
    }

    /// What has come on a stream, if it is whole.
    fn came(&mut self, id: StreamId, octets: &mut Vec<u8>) -> Option<Came> {
        let quic = self.town.net.raws[self.raw].quic();
        let mut stream = quic.recv_stream(id);
        let mut chunks = stream.read(true).ok()?;
        let came = loop {
            match chunks.next(usize::MAX) {
                Ok(Some(c)) => octets.extend_from_slice(&c.bytes),
                Ok(None) => {
                    let f = Frame::decode(octets, MAX_FRAME).unwrap();
                    let Head::Answer(head) = f.message.head else {
                        panic!("no answer");
                    };
                    break Some(Ok((head, f.caps, f.message.body.to_vec())));
                }
                Err(ReadError::Blocked) => break None,
                Err(ReadError::Reset(code)) => {
                    break Some(Err(Reset::from_code(code.into_inner()).unwrap()));
                }
            }
        };
        let _ = chunks.finalize();
        came
    }

    fn wait(&mut self, id: StreamId) -> Came {
        let mut octets = Vec::new();
        let end = self.town.now() + 70 * SECOND;
        while self.town.now() < end {
            if let Some(came) = self.came(id, &mut octets) {
                return came;
            }
            self.town.step(end);
        }
        panic!("nothing comes: {:?}", self.town.held());
    }

    fn call(&mut self, session: u64, method: u16, caps: &[CapDesc], body: &[u8]) -> Came {
        let id = self.send(session, method, caps, body);
        self.wait(id)
    }

    /// The error that a call gets.
    fn no(&mut self, session: u64, method: u16, caps: &[CapDesc]) -> (&'static str, Outcome) {
        let (head, _, body) = self.call(session, method, caps, &[0]).unwrap();
        assert_eq!(head.answer, Answer::Error, "{method:x}");
        error_of(method, &body)
    }

    /// Binds: the export's ID.
    fn bind(&mut self) -> u64 {
        let reply = self.call(0, 1, &[], &bind_of(HUB)).unwrap();
        self.exports(&reply)[0]
    }

    fn exports(&self, (head, caps, _): &(ResponseHead, Caps, Vec<u8>)) -> Vec<u64> {
        assert!(matches!(head.answer, Answer::Reply { .. }));
        let exports = caps.iter().map(|c| match c {
            CapDesc::Sender { export, .. } => export,
            c => panic!("{c:?}"),
        });
        exports.collect()
    }

    fn lost(&self) -> Option<&str> {
        self.town.net.raws[self.raw].lost.as_deref()
    }

    /// It was closed for this reason.
    fn closed(&mut self, code: Close) {
        self.town.run_for(SECOND);
        let lost = self.lost().expect("it is over");
        let number = code.code().to_string();
        assert!(
            lost.starts_with("closed by peer") && lost.contains(&number),
            "{lost}"
        );
    }

    /// The node has nothing of it any more.
    fn rest(mut self) {
        if self.lost().is_none() {
            self.town.net.raw(self.raw, |r, now| r.close(now));
        }
        self.town.run_for(200 * SECOND);
        self.town.rest(&[0]);
        let held = self.town.held()[A];
        assert_eq!((held.exports, held.imports), (0, 0));
    }
}

/// An error answer's body, as a client would read it.
fn error_of(method: u16, body: &[u8]) -> (&'static str, Outcome) {
    let mut octets = callers::hub::head_of(method, None);
    octets[1] = 3;
    octets.extend(body);
    Got::read(&octets, Vec::new(), None).no()
}

fn bind_of(interface: [u8; 32]) -> Vec<u8> {
    callers::bind_body(interface, 1)
}

#[test]
fn a_session_that_is_not_its_own() {
    let mut b = Bad::new(1);
    let own = b.bind();
    let ended = ("session_ended", Outcome::Refused);
    assert_eq!(b.no(own ^ 1, does::NEW, &[]), ended);
    assert_eq!(b.no(u64::MAX, does::NEW, &[]), ended);
    assert!(b.call(own, does::NEW, &[], &[0]).is_ok());
    assert_eq!(b.hub.borrow().total(), 1);
    b.rest();
}

/// No method of the protocol's reaches a manager.
#[test]
fn the_protocols_methods_on_a_session() {
    let mut b = Bad::new(2);
    let own = b.bind();
    let marked = b.hub.borrow().exported;
    for method in (0xFF00..=0xFF0F).chain([0xFFFF]) {
        assert_eq!(b.no(own, method, &[]), ("no_such_method", Outcome::Refused));
        if method != 0xFF06 {
            let no = b.no(0, method, &[]);
            assert_eq!(no, ("no_such_method", Outcome::Refused), "{method:x}");
        }
    }
    let no = b.no(0, 0xFF06, &[]);
    assert_eq!(no, ("capability_not_remotable", Outcome::Refused));
    assert_eq!(b.hub.borrow().exported, marked);
    assert_eq!(b.hub.borrow().badges.len(), 1);
    b.rest();
}

#[test]
fn capabilities_that_nobody_gave_it() {
    let mut b = Bad::new(3);
    let own = b.bind();
    let malformed = ("malformed", Outcome::Refused);
    assert_eq!(b.no(own, does::KEEP, &[receiver(own ^ 1)]), malformed);
    // A good one before it changes nothing.
    assert_eq!(
        b.no(own, does::KEEP, &[receiver(own), receiver(5)]),
        malformed
    );
    assert_eq!(b.no(own, does::KEEP, &[sender(0)]), malformed);
    // A session that nobody could call, nor close.
    for rights in [Rights(0), Rights::WRITE, Rights(12)] {
        let theirs = CapDesc::Sender { export: 9, rights };
        let ours = CapDesc::Receiver {
            export: own,
            rights,
        };
        for cap in [theirs, ours] {
            assert_eq!(b.no(own, does::KEEP, &[cap]), malformed);
        }
    }
    let memory = CapDesc::Memory {
        export: 9,
        size: 4096,
    };
    let not_remotable = ("capability_not_remotable", Outcome::Refused);
    assert_eq!(b.no(own, does::KEEP, &[sender(9), memory]), not_remotable);
    let bind = b.call(0, 1, &[sender(9)], &bind_of(HUB)).unwrap();
    assert_eq!(error_of(1, &bind.2), not_remotable);
    let h = b.town.held()[A];
    assert_eq!((h.imports, h.exports, h.proxies), (0, 1, 0));
    assert_eq!(b.hub.borrow().total(), 0);
    b.rest();
}

#[test]
fn its_own_session_as_often_as_it_likes() {
    let mut b = Bad::new(4);
    let own = b.bind();
    // One ID three times is three badges.
    let same = [receiver(own); 3];
    assert!(b.call(own, does::DROP, &same, &[0]).is_ok());
    b.town.run_for(SECOND);
    assert_eq!(b.hub.borrow().badges.len(), 1);
    // One session of its own three times is one that goes with the first
    // release.
    assert!(b.call(own, does::KEEP, &[sender(9); 3], &[0]).is_ok());
    let h = b.town.held()[A];
    assert_eq!(h.imports, 1, "{h:?}");
    let kept = b.hub.borrow().kept.clone();
    assert_eq!(kept.len(), 3);
    for k in kept {
        let Arg::Other(thing @ Thing::Proxy(_)) = k else {
            panic!("{k:?}");
        };
        b.town.close(A, &thing);
    }
    b.hub.borrow_mut().kept.clear();
    b.town.run_for(SECOND);
    assert_eq!(b.town.held()[A].imports, 0);
    b.rest();
}

/// 32 for each peer, and it may still call.
#[test]
fn exports_without_end() {
    let mut b = Bad::new(5);
    let own = b.bind();
    let mut no = Vec::new();
    for i in 0..40_u64 {
        let (head, _, body) = b.call(own, does::KEEP, &[sender(100 + i)], &[0]).unwrap();
        if head.answer == Answer::Error {
            no.push(error_of(does::KEEP, &body));
        }
    }
    assert_eq!(no, [("resource_limit", Outcome::Refused); 8]);
    assert!(b.call(own, does::DROP, &[], &[0]).is_ok());
    // And ours that it never gives back.
    let mut has = 1;
    let mut full = 0;
    for _ in 0..40 {
        let (head, caps, body) = b.call(own, does::NEW, &[], &[1]).unwrap();
        if head.answer == Answer::Error {
            assert_eq!(error_of(does::NEW, &body), ("no_memory", Outcome::Failed));
            full += 1;
        }
        has += caps.iter().count();
    }
    assert_eq!((has, full), (32, 9));
    assert_eq!(b.hub.borrow().badges.len(), 32);
    b.rest();
}

/// It takes none of what network servers tell each other.
#[test]
fn it_never_listens() {
    let mut b = Bad::new(14);
    let own = b.bind();
    let mut last = 0;
    for i in 0..80_u64 {
        let three = [0, 1, 2].map(|n| sender(1000 + 3 * i + n));
        // The manager wants none of them, so each is given back.
        if b.lost().is_some() {
            break;
        }
        let id = b.send(own, does::DROP, &three, &[0]);
        b.town.run_for(500 * MS);
        last = b.town.held()[A].notes.max(last);
        let _ = b.came(id, &mut Vec::new());
    }
    assert!((100..=NOTES).contains(&last), "{last}");
    b.closed(Close::Protocol);
    b.rest();
}

#[test]
fn a_release_of_more_than_it_was_sent() {
    for (delta, lives) in [(1, true), (2, false), (u32::MAX, false)] {
        let mut b = Bad::new(6);
        let own = b.bind();
        b.tell(PeerRequest::ExportRelease { export: own, delta });
        b.town.run_for(SECOND);
        if lives {
            assert_eq!(b.lost(), None);
            assert!(b.hub.borrow().badges.is_empty());
        } else {
            b.closed(Close::Protocol);
        }
        b.rest();
    }
    // One that it never had may be one that has ended here.
    let mut b = Bad::new(7);
    b.tell(PeerRequest::ExportEnded { export: 77 });
    b.tell(PeerRequest::ExportRelease {
        export: 77,
        delta: 1,
    });
    b.town.run_for(SECOND);
    b.bind();
    b.rest();
}

#[test]
fn frames_that_are_no_requests() {
    let mut b = Bad::new(8);
    let own = b.bind();
    let head = b.head(own, does::NEW);
    let good = frame(&[], Head::Request(head), &[0]);
    // It says that it was spilled: bit 0 of the message's fourth octet.
    let first = good.len() - 1 - 48;
    let at = (0..good.len() - 1).find(|i| good[*i..].starts_with(&does::NEW.to_be_bytes()));
    let method = at.unwrap();
    assert!(method > 4 && method < first + 48);
    let mut spilled = good.clone();
    spilled[method - 1] |= 1;
    let answer = Head::Answer(ResponseHead {
        answer: Answer::Reply { stream: false },
        info: Info::NONE,
        method: does::NEW,
    });
    for (name, octets) in [
        ("spilled", spilled),
        ("an answer", frame(&[], answer, &[0])),
        ("cut short", good[..good.len() - 1].to_vec()),
        ("too long", [good.clone(), vec![0]].concat()),
        ("noise", vec![0xFF; 80]),
        ("nothing", Vec::new()),
    ] {
        let id = b.say(Dir::Bi, &octets, true);
        match b.wait(id) {
            Err(code) => assert_ne!(code, Reset::Abandoned, "{name}"),
            Ok((head, _, body)) => {
                assert_eq!(head.answer, Answer::Error, "{name}");
                let no = error_of(head.method, &body);
                assert_eq!(no, ("malformed", Outcome::Refused), "{name}");
            }
        }
    }
    assert_eq!(b.hub.borrow().total(), 0);
    let id = b.say(Dir::Bi, &good, true);
    assert!(b.wait(id).is_ok());
    b.rest();
}

/// A call has a minute at most, whatever its node says.
#[test]
fn a_call_with_all_of_the_time() {
    let mut b = Bad::new(9);
    let own = b.bind();
    b.hub.borrow_mut().silent = vec![does::NEW];
    let mut head = b.head(own, does::NEW);
    head.remaining = NonZeroU64::MAX;
    let id = b.say(Dir::Bi, &frame(&[], Head::Request(head), &[0]), true);
    b.town.run_for(59 * SECOND);
    assert_eq!(b.town.held()[A].workers, 1);
    b.town.run_for(3 * SECOND);
    assert_eq!(b.town.held()[A].workers, 0);
    b.wait(id).ok();
    b.rest();
}

/// The length is refused before the body, and a long frame has 30 s.
#[test]
fn long_frames_that_do_not_come() {
    let mut b = Bad::new(10);
    let own = b.bind();
    let front = |b: &mut Bad, body: usize| {
        let head = Head::Request(b.head(own, does::NEW));
        let mut octets = [0; Front::MAX_LEN];
        let mut w = Writer::new(&mut octets);
        let caps = Caps::NONE;
        Front { caps, head, body }.encode(&mut w).unwrap();
        w.written().to_vec()
    };
    let mut huge = front(&mut b, 1000);
    huge[..4].copy_from_slice(&(16 * 1024 * 1024_u32).to_be_bytes());
    let id = b.say(Dir::Bi, &huge, false);
    assert_eq!(b.wait(id), Err(Reset::TooLarge));
    // This one never ends. Another waits behind it, and short ones don't.
    let slow = front(&mut b, 200_000);
    let since = b.town.now();
    let slow = b.say(Dir::Bi, &slow, false);
    b.town.run_for(SECOND);
    assert_eq!(b.town.held()[A].places, 1);
    let next = b.send(own, does::NEW, &[], &vec![0; 60_000]);
    assert!(b.call(own, does::NEW, &[], &[0]).is_ok());
    assert_eq!(b.wait(slow), Err(Reset::Rejected));
    let took = b.town.now() - since;
    assert!((30 * SECOND..31 * SECOND).contains(&took), "{took}");
    assert!(b.wait(next).is_ok());
    b.rest();
}

/// Two workers at most, and a third long request is refused.
#[test]
fn it_holds_two_workers() {
    let mut b = Bad::new(11);
    let own = b.bind();
    b.hub.borrow_mut().silent = vec![does::DROP];
    let held: Vec<_> = (0..20)
        .map(|_| {
            let id = b.send(own, does::DROP, &[], &[0]);
            b.town.run_for(5 * MS);
            id
        })
        .collect();
    b.town.run_for(100 * MS);
    let h = b.town.held()[A];
    assert_eq!((h.workers, h.coming), (2, 18), "{h:?}");
    let (head, _, body) = b.call(own, does::NEW, &[], &vec![0; 60_000]).unwrap();
    assert_eq!(head.answer, Answer::Error);
    let no = error_of(does::NEW, &body);
    assert_eq!(no, ("overloaded", Outcome::Refused));
    for id in held {
        let _ = b.wait(id);
    }
    b.hub.borrow_mut().silent.clear();
    assert!(b.call(own, does::NEW, &[], &[0]).is_ok());
    b.rest();
}

/// A session that it passes has answers that nobody asked for, and calls on
/// it get what isn't theirs.
#[test]
fn answers_that_are_wrong() {
    let mut b = Bad::new(12);
    let own = b.bind();
    assert!(b.call(own, does::KEEP, &[sender(9)], &[0]).is_ok());
    let kept = b.hub.borrow().kept.clone();
    let [Arg::Other(Thing::Proxy(badge))] = kept[..] else {
        panic!("{kept:?}");
    };
    let on = On { side: A, badge };
    let reply = |method, caps: &[CapDesc], body: &[u8]| {
        let head = ResponseHead {
            answer: Answer::Reply { stream: false },
            info: Info::NONE,
            method,
        };
        frame(caps, Head::Answer(head), body)
    };
    let memory = CapDesc::Memory {
        export: 9,
        size: 4096,
    };
    let malformed = Some("malformed");
    let cases = [
        (reply(7, &[], &[0]), None),
        (reply(8, &[], &[0]), malformed),
        (reply(7, &[receiver(own)], &[0]), None),
        (reply(7, &[receiver(own ^ 1)], &[0]), malformed),
        (reply(7, &[sender(0)], &[0]), malformed),
        (reply(7, &[sender(9), sender(10)], &[0]), None),
        (reply(7, &[memory], &[0]), malformed),
        (reply(7, &[], &vec![0; 300_000 - 65_536]), None),
        (vec![0xFF; 40], malformed),
        (reply(7, &[], &[0])[..10].to_vec(), malformed),
    ];
    for (i, (octets, no)) in cases.iter().enumerate() {
        let call = b.town.call(on, 7, Some(10 * SECOND), &[0]);
        let mut id = None;
        assert!(b.town.run_until(SECOND, |t| {
            let quic = t.net.raws[RAW].quic();
            id = id.or_else(|| quic.streams().accept(Dir::Bi));
            id.is_some()
        }));
        b.town.net.raw(RAW, |r, _| {
            let quic = r.quic();
            let mut stream = quic.recv_stream(id.unwrap());
            let mut chunks = stream.read(true).unwrap();
            while let Ok(Some(_)) = chunks.next(usize::MAX) {}
            let _ = chunks.finalize();
        });
        b.write(id.unwrap(), octets, true);
        let got = b.town.wait(call);
        let name = got.got.error.as_ref().map(|_| got.got.no().0);
        assert_eq!(name, *no, "case {i}");
        // One that ran may have. Nothing of these is `refused`.
        if no.is_some() {
            assert_ne!(got.got.no().1, Outcome::Refused, "case {i}");
        }
        for s in &got.caps {
            b.town.close(A, s);
        }
        b.town.run_for(SECOND);
        assert_eq!(b.lost(), None, "case {i}");
        let h = b.town.held()[A];
        assert_eq!((h.imports, h.proxies), (1, 1), "case {i}: {h:?}");
    }
    b.town.close(A, &Thing::Proxy(badge));
    b.rest();
}

/// 100 calls that ran and were reset end the connection.
#[test]
fn rapid_reset_of_calls_that_run() {
    let mut b = Bad::new(13);
    let own = b.bind();
    b.hub.borrow_mut().takes = 20 * MS;
    let mut sent = 0;
    for _ in 0..150 {
        if b.lost().is_some() {
            break;
        }
        let id = b.send(own, does::NEW, &[], &[0]);
        b.town.run_for(12 * MS);
        b.town.net.raw(RAW, |r, _| {
            let quic = r.quic();
            let code = VarInt::from_u32(Reset::Canceled as u32);
            let _ = quic.send_stream(id).reset(code);
            let _ = quic.recv_stream(id).stop(code);
        });
        sent += 1;
        b.town.run_for(20 * MS);
    }
    assert!((95..=110).contains(&sent), "{sent}");
    b.closed(Close::Protocol);
    b.rest();
}

/// When it comes back with nothing, only its own sessions end.
#[test]
fn it_starts_again_and_again() {
    let mut b = Bad::new(14);
    let own = b.bind();
    let session = b.hub.borrow_mut().open(None);
    assert!(b.call(own, does::KEEP, &[sender(9)], &[0]).is_ok());
    for _ in 0..3 {
        b.town.net.raw(RAW, |r, now| r.close(now));
        b.town.run_for(5 * SECOND);
        b.join();
        b.town.run_for(5 * SECOND);
    }
    assert!(b.hub.borrow().badges.contains_key(&session.0));
    b.rest();
}

/// It goes while a manager still works for it. What that gives nobody hears
/// of, and no message about it is kept.
#[test]
fn it_goes_while_a_manager_works() {
    let mut b = Bad::new(15);
    let own = b.bind();
    b.hub.borrow_mut().takes = SECOND;
    for _ in 0..2 {
        b.send(own, does::NEW, &[], &[3]);
    }
    b.town.run_for(SECOND / 2);
    b.town.net.raw(RAW, |r, now| r.close(now));
    b.town.run_for(5 * SECOND);
    assert_eq!(b.town.held()[A].notes, 0);
    b.rest();
}

// ---- What a bad node could take from the others ------------------------------------

/// A bad node, or two, ask for long answers and read nothing of them. No
/// worker waits for that longer than a long message may take.
#[test]
fn long_answers_that_nobody_reads() {
    for count in [1, 2] {
        let mut b = Bad::many(16, count, |_| {});
        let mut asked = Vec::new();
        for raw in 0..count {
            b.raw = raw;
            let own = b.bind();
            for _ in 0..2 {
                // Each brings a session, which nobody hears of.
                let cap = b.hub.borrow_mut().open(None);
                b.hub.borrow_mut().kept.push(Arg::Own(cap));
                let mut head = b.head(own, does::LONG);
                head.remaining = NonZeroU64::new(SECOND).unwrap();
                let octets = frame(&[], Head::Request(head), &[200]);
                asked.push((raw, own, b.say(Dir::Bi, &octets, true)));
                b.town.run_for(5 * MS);
            }
        }
        b.town.run_for(SECOND);
        assert_eq!(b.town.held()[A].workers, 2 * count);
        b.town.run_for(28 * SECOND);
        assert_eq!(b.town.held()[A].workers, 2 * count);
        b.town.run_for(2 * SECOND);
        let h = b.town.held()[A];
        assert_eq!((h.workers, h.coming, h.exports), (0, 0, count), "{h:?}");
        // The sessions that the answers had are closed.
        assert_eq!(b.hub.borrow().badges.len(), count);
        for (raw, own, id) in asked {
            b.raw = raw;
            assert_eq!(b.lost(), None);
            assert_eq!(b.wait(id), Err(Reset::Abandoned));
            assert!(b.call(own, does::NEW, &[], &[0]).is_ok());
        }
        for raw in 1..count {
            b.town.net.raw(raw, |r, now| r.close(now));
        }
        b.raw = 0;
        b.rest();
    }
}

impl Bad {
    /// The same ID for more than one request.
    fn call_as(&mut self, id: u8, session: u64, method: u16, body: &[u8]) -> Vec<u64> {
        let mut head = self.head(session, method);
        head.id = RequestId([id; 16]);
        let id = self.say(Dir::Bi, &frame(&[], Head::Request(head), body), true);
        let reply = self.wait(id).unwrap();
        self.exports(&reply)
    }
}

/// It gives one ID to requests that have nothing to do with each other. Each
/// is a request of its own to its manager, and what that gives is a session of
/// its own. None is left open.
#[test]
fn one_id_for_many_requests() {
    const ID: u8 = 200;
    let mut echo = None;
    let mut b = Bad::many(17, 1, |t| echo = Some(t.echo(A, 1)));
    let echo = echo.unwrap();
    // Two managers.
    let first = b.call_as(ID, 0, 1, &bind_of(HUB))[0];
    let other = b.call_as(ID, 0, 1, &bind_of(ECHO))[0];
    assert_ne!(first, other);
    // A repeat is the same session once more.
    assert_eq!(b.call_as(ID, 0, 1, &bind_of(HUB)), [first]);
    assert_eq!(b.call_as(ID, 0, 1, &bind_of(ECHO)), [other]);
    assert_eq!(b.town.held()[A].exports, 2);
    // Two sessions of one manager.
    let second = b.bind();
    let mut all = vec![first, second];
    for on in [first, second] {
        let new = b.call_as(ID, on, does::NEW, &[2]);
        assert_eq!(b.call_as(ID, on, does::NEW, &[2]), new);
        all.extend(new);
    }
    // And one whose answer its manager has forgotten, so that it runs again.
    b.hub.borrow_mut().forget_answers();
    let new = b.call_as(ID, first, does::NEW, &[2]);
    assert_eq!(b.call_as(ID, first, does::NEW, &[2]), new);
    all.extend(new);
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!((all.len(), count), (8, 8), "one stands for two sessions");
    assert_eq!(b.town.held()[A].exports, 9);
    assert_eq!(b.hub.borrow().badges.len(), 8);
    // Each is its own to give back.
    b.tell(PeerRequest::ExportRelease {
        export: all[0],
        delta: 1,
    });
    b.town.run_for(SECOND);
    let hub = b.hub.clone();
    b.rest();
    assert_eq!(hub.borrow().badges.len(), 0);
    assert_eq!(echo.borrow().sessions(), 0);
}

/// The same request comes twice at once. The second is told to come again, as
/// its manager would say, and there is one session in the end.
#[test]
fn one_id_twice_at_once() {
    let mut b = Bad::new(18);
    let own = b.bind();
    b.hub.borrow_mut().takes = 100 * MS;
    let mut head = b.head(own, does::NEW);
    head.id = RequestId([200; 16]);
    let octets = frame(&[], Head::Request(head), &[1]);
    let first = b.say(Dir::Bi, &octets, true);
    b.town.run_for(20 * MS);
    let second = b.say(Dir::Bi, &octets, true);
    let (_, _, body) = b.wait(second).unwrap();
    let no = error_of(does::NEW, &body);
    assert_eq!(no, ("overloaded", Outcome::Refused));
    let reply = b.wait(first).unwrap();
    let one = b.exports(&reply);
    assert_eq!(b.call_as(200, own, does::NEW, &[1]), one);
    assert_eq!(b.hub.borrow().badges.len(), 2);
    b.rest();
}

/// Requests with one ID on two sessions wait at once. They are two.
#[test]
fn one_id_twice_in_the_queue() {
    let mut b = Bad::new(20);
    let both = [b.bind(), b.bind()];
    b.hub.borrow_mut().takes = 100 * MS;
    let busy = [0; 2].map(|_| b.send(both[0], does::NEW, &[], &[0]));
    b.town.run_for(20 * MS);
    let wait = both.map(|own| {
        let mut head = b.head(own, does::NEW);
        head.id = RequestId([200; 16]);
        b.say(Dir::Bi, &frame(&[], Head::Request(head), &[1]), true)
    });
    for id in busy.into_iter().chain(wait) {
        let (head, ..) = b.wait(id).unwrap();
        assert_eq!(head.answer, Answer::Reply { stream: false });
    }
    assert_eq!(b.hub.borrow().badges.len(), 4);
    b.rest();
}

/// A node takes every call and answers none. Calls to another go on.
#[test]
fn a_silent_node_and_an_honest_one() {
    let mut net = World::new(19);
    net.add(who(0));
    let honest = net.add(who(2));
    net.introduce(A, honest);
    net.introduce(honest, A);
    assert_eq!(net.add_raw(who(1), transport()), RAW);
    let mut town = Town::of(net, 2);
    let echo = town.echo(honest, 1);
    let mut b = Bad::of(town, 1, |_| {});
    let town = &mut b.town;
    let node = town.node(A, 9, honest);
    let far = town.bound(node, ECHO);
    let mut calls = Vec::new();
    for grant in 1..=4 {
        let silent = town.node_of(A, grant, who(1).id);
        for _ in 0..8 {
            calls.push(town.bind(silent, HUB, None));
        }
    }
    town.run_for(SECOND);
    // It has as many as one node may, and the rest are told to come again.
    let waiting = town.held()[A].waiting;
    assert_eq!(waiting, CALLS.most);
    for _ in 0..3 {
        let call = town.call(far, 1, Some(5 * SECOND), &callers::body_of(4, 4));
        assert!(town.wait(call).got.is_reply());
        town.run_for(5 * SECOND);
    }
    for call in calls {
        let got = town.wait(call);
        assert!(["overloaded", "deadline_passed"].contains(&got.got.no().0));
    }
    town.end_grant(A, 9);
    town.run_for(3 * SECOND);
    assert_eq!(echo.borrow().sessions(), 0);
}
