// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client's runtime (ADR 0071, rules 1, 5 and 6; docs/design/
//! call-language.md, "Request IDs", "Kernel results", "Sessions, badges and
//! proxies"), against a server's: which ID and which capabilities each send
//! has, when a call is sent again, and what is left once it ends.

use std::{cell::Ref, cell::RefMut};

use aspis_call::{
    client::Pull,
    header::{Answer, Cancel, Info, Message, RequestId, ResponseHead},
    ids::IdSource,
    limits::Timing,
    port::Port,
    testing::{
        fixtures::{Ask, BIG_MAX, Failed, Gave, ask, call, how, method},
        net::{Chan, Desk, Fault, Ids, LIMITS, Line, Net, Shipped, bind_on, bind_with},
        port::{Cap, EVENTCOUNT, MEMORY},
    },
};
use aspis_interfaces::aspis::bind::v1 as bind;
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{self, CallOptions, CapOps, CapsOut, Channel, Deadline, Errors, Received, Sent},
    envelope,
    error::{CallError, Disposition, LocalError, Outcome, RpcError},
    meta::{Kind, MethodInfo},
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
    wire::{DecodeCx, DecodeError, EncodeCx, Reader, Writer},
};

const END: u16 = 0xFF02;
const CLOSE: u16 = 0xFF04;
const DUP: u16 = 0xFF08;
const T: Timing = Timing::at(1_000);

/// A server, a client with a session of it, and what the client's process
/// holds besides.
struct Pair {
    desk: Desk,
    chan: Chan,
    grant: Cap,
    ids: Ids,
}

fn opts(deadline: Deadline) -> CallOptions {
    CallOptions::new(deadline)
}

impl Pair {
    fn new() -> Pair {
        let mut desk = Desk::new(LIMITS);
        let grant = desk.grant(1, None);
        let ids = Ids::new(1);
        let mut p = desk.process(&ids, grant);
        let cap = bind_on(&mut p, 1).unwrap();
        let chan = Chan::new(Line::new(&desk.net, &ids), cap, 1, T);
        drop(p);
        Pair {
            desk,
            chan,
            grant,
            ids,
        }
    }

    fn net(&self) -> RefMut<'_, Net> {
        self.desk.net.borrow_mut()
    }

    fn look(&self) -> Ref<'_, Net> {
        self.desk.net.borrow()
    }

    fn line(&mut self) -> &mut Line {
        self.chan.transport()
    }

    fn faults(&mut self, f: impl IntoIterator<Item = Fault>) {
        self.line().faults.extend(f);
    }

    /// What was sent since the last time.
    fn shipped(&mut self) -> Vec<Shipped> {
        std::mem::take(&mut self.line().shipped)
    }

    fn ask(&mut self, method: u16, h: u8) -> Result<Gave, Failed> {
        self.with(method, h, &CallOptions::default(), &[])
    }

    fn with(
        &mut self,
        method: u16,
        h: u8,
        o: &CallOptions,
        args: &[CapArg<'_, Cap>],
    ) -> Result<Gave, Failed> {
        call(&mut self.chan, method, o, ask(h, 0), args)
    }

    fn retry(&mut self, method: u16, sent: Sent) -> Result<Gave, Failed> {
        self.with(method, how::REPLY, &CallOptions::again(sent), &[])
    }

    fn now(&self) -> u64 {
        self.desk.port.now()
    }

    /// A second session of the client's, which it may share.
    fn spare(&mut self) -> Cap {
        let mut p = self.desk.process(&self.ids, self.grant);
        bind_on(&mut p, 1).unwrap()
    }

    fn total(&self) -> u32 {
        self.look().shop.total
    }

    /// Whether the client's process can make request IDs. Without one, no
    /// message leaves, so a close is kept as if there were no time for it.
    fn can_send(&mut self, can: bool) {
        let mut ids = self.ids.0.borrow_mut();
        let (now, max) = (ids.1.clone(), IdSource::at(u64::MAX));
        match (can, now == max) {
            (true, true) => ids.1 = IdSource::at(1 << 40),
            (false, _) => ids.1 = max,
            (true, false) => {}
        }
    }

    /// Has the server give a session, which stays in the answer that the
    /// channel holds.
    fn leave_a_session(&mut self) {
        let (slots, a) = (self.sessions(), ask(how::REPLY, 0));
        let o = CallOptions::default();
        let r = (self.chan).call(method::OPEN, &o, &mut |w| a.encode(w), CapsOut::default());
        r.unwrap();
        assert_eq!(self.sessions(), slots + 1);
    }

    /// The capabilities that a close was sent on, in order.
    fn closed(&mut self) -> Vec<Cap> {
        let s = self.shipped().into_iter();
        s.filter(|x| x.method == CLOSE).map(|x| x.on).collect()
    }

    /// How many sessions and badges the server has.
    fn sessions(&self) -> usize {
        self.look().port.slots()
    }
}

fn error(outcome: Outcome, e: &RpcError<'_>, later: Option<u64>) -> Fault {
    let mut buf = [0; 960];
    let mut w = Writer::new(&mut buf);
    let head = ResponseHead {
        answer: Answer::Error,
        info: Info::NONE,
        method: method::RUN,
    };
    head.encode(&mut w, None).unwrap();
    let f = envelope::Fields {
        outcome,
        disposition: if later.is_some() {
            Disposition::LATER
        } else {
            Disposition::NONE
        },
        key: e.key(),
        cause: None,
        retry_after: later.filter(|n| *n > 0),
    };
    envelope::encode(&mut w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
    let n = w.len();
    Fault::Say(buf[..n].to_vec())
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn overloaded() -> RpcError<'static> {
    RpcError::Overloaded(detail::Overloaded { unknown_: u() })
}

// ---- Request IDs and deadlines ----------------------------------------------

#[test]
fn a_retry_keeps_its_id_after_the_prefix_changes() {
    let mut p = Pair::new();
    p.faults([Fault::TimeOutAfter]);
    let at = opts(Deadline::At(p.now() + 5_000));
    // It ran, and nobody got the answer.
    let e = p.with(method::RUN, how::REPLY, &at, &[]).unwrap_err();
    assert_eq!(
        (e.name, e.outcome),
        ("deadline_passed", Outcome::Indeterminate)
    );
    // The process is named meanwhile, so its new IDs start otherwise.
    p.ids.rename(9);
    p.desk.port.set_now(p.now() - 2_000);
    let got = p.retry(method::RUN, e.sent.unwrap()).unwrap();
    assert_eq!((got.told.run, p.total()), (1, 1));
    p.ask(method::RUN, how::REPLY).unwrap();
    let s = p.shipped();
    assert_eq!(s.len(), 3);
    assert_eq!((s[0].id, s[0].deadline), (s[1].id, s[1].deadline));
    assert_eq!(s[0].id.0[..8], [1; 8]);
    assert_eq!(s[2].id.0[..8], [9; 8]);
    assert_eq!(p.total(), 2);
}

#[test]
fn each_call_has_its_deadline() {
    let mut p = Pair::new();
    let now = p.now();
    p.ask(method::PEEK, how::REPLY).unwrap();
    p.line().serving = Some(now + 3_000);
    for (d, header) in [
        (Deadline::Inherit, now + 3_000),
        (Deadline::At(now + 9_000), now + 3_000),
        (Deadline::At(now + 1_000), now + 1_000),
        (Deadline::Detached(None), 0),
        (Deadline::Detached(Some(now + 9_000)), now + 9_000),
    ] {
        p.shipped();
        p.with(method::PEEK, how::REPLY, &opts(d), &[]).unwrap();
        let s = p.shipped();
        assert_eq!(s[0].deadline, header, "{d:?}");
        assert_eq!(s[0].limit, (header != 0).then_some(header), "{d:?}");
    }
    // One that has passed isn't sent, 0 included, which a header would
    // write as none.
    for d in [0, 1, now] {
        let e = p.with(method::PEEK, 0, &opts(Deadline::At(d)), &[]);
        let e = e.unwrap_err();
        assert_eq!(
            (e.name, e.outcome, e.sent),
            ("deadline_passed", Outcome::Unreachable, None)
        );
    }
    assert_eq!(p.shipped(), []);
}

/// A call with no deadline gets one at the kernel once it is sent again:
/// 55 seconds from the first time.
#[test]
fn a_resend_has_the_kernels_window() {
    let mut p = Pair::new();
    let first = p.now();
    let gone = LocalError {
        outcome: Outcome::Unreachable,
        error: overloaded(),
    };
    p.faults([Fault::CancelBefore]);
    let e = p.ask(method::RUN, how::REPLY).unwrap_err();
    p.desk.port.pass(20_000);
    p.faults([Fault::Fail(gone)]);
    // It is refused with "retry later", and sent a third time.
    let got = p.retry(method::RUN, e.sent.unwrap()).unwrap();
    assert_eq!(got.told.run, 1);
    let limits: Vec<_> = p.shipped().iter().map(|s| s.limit).collect();
    assert_eq!(limits, [None, Some(first + 55_000), Some(first + 55_000)]);
    // After that, it isn't sent.
    p.desk.port.pass(35_000);
    let e = p.retry(method::RUN, e.sent.unwrap()).unwrap_err();
    assert_eq!(
        (e.name, e.outcome),
        ("deadline_passed", Outcome::Unreachable)
    );
    assert_eq!(p.shipped(), []);
}

#[test]
fn a_process_without_ids_makes_no_calls() {
    let mut p = Pair::new();
    p.ids.0.borrow_mut().1 = aspis_call::ids::IdSource::at(u64::MAX);
    let e = p.ask(method::RUN, how::REPLY).unwrap_err();
    assert_eq!(
        (e.name, e.outcome, e.sent),
        ("internal", Outcome::Refused, None)
    );
    assert_eq!(p.shipped(), []);
}

// ---- What the kernel returns ------------------------------------------------

#[test]
fn kernel_results_become_outcomes() {
    let gone = LocalError {
        outcome: Outcome::Unreachable,
        error: RpcError::SessionEnded(detail::SessionEnded {
            reason: SessionEnd::UNKNOWN,
            unknown_: u(),
        }),
    };
    for (f, name, outcome, ran, cancels) in [
        (
            Fault::TimeOutBefore,
            "deadline_passed",
            Outcome::Unreachable,
            0,
            0,
        ),
        (Fault::CancelBefore, "canceled", Outcome::Unreachable, 0, 0),
        (
            Fault::TimeOutAfter,
            "deadline_passed",
            Outcome::Indeterminate,
            1,
            1,
        ),
        (Fault::CancelAfter, "canceled", Outcome::Indeterminate, 1, 1),
        (
            Fault::Fail(gone),
            "session_ended",
            Outcome::Unreachable,
            0,
            0,
        ),
    ] {
        let mut p = Pair::new();
        p.faults([f]);
        let e = p.ask(method::RUN, how::REPLY).unwrap_err();
        assert_eq!((e.name, e.outcome), (name, outcome));
        assert_eq!(p.total(), ran, "{name}");
        // None of them is sent again by itself, and each may be by hand.
        assert_eq!(p.shipped().len(), 1, "{name}");
        let sent = e.sent.unwrap();
        assert_eq!(sent.may_have_run, outcome == Outcome::Indeterminate);
        assert_eq!(p.line().cancels.len(), cancels, "{name}");
        if let Some(c) = p.line().cancels.first() {
            let Ok(Message::Cancel(Cancel { method, id, .. })) = Message::decode(c) else {
                panic!("{c:?}");
            };
            assert_eq!((method, id), (method::RUN, RequestId(sent.request_id)));
        }
        p.retry(method::RUN, sent).unwrap();
        assert_eq!(p.total(), 1, "it ran once, now or before");
    }
}

/// A server that exits with a request leaves the call to the next one.
#[test]
fn a_server_that_exits_is_asked_again() {
    let mut p = Pair::new();
    let first = p.now();
    p.faults([Fault::Exit, Fault::Exit]);
    assert_eq!(p.ask(method::RUN, how::REPLY).unwrap().told.run, 1);
    let s = p.shipped();
    assert_eq!(s.len(), 3);
    assert!(s.iter().all(|x| x.id == s[0].id));
    let limits: Vec<_> = s.iter().map(|x| x.limit).collect();
    assert_eq!(limits, [None, Some(first + 55_000), Some(first + 55_000)]);
    // It may have run before the server that refuses it now started.
    p.faults([Fault::Exit]);
    let e = p.ask(method::RUN, how::REFUSE).unwrap_err();
    assert_eq!((e.name, e.outcome), ("own", Outcome::Indeterminate));
    assert!(e.sent.unwrap().may_have_run);
    // Four times, and no more.
    p.shipped();
    p.faults(vec![Fault::Exit; 4]);
    let e = p.ask(method::RUN, how::REPLY).unwrap_err();
    assert_eq!(
        (e.name, e.outcome),
        ("indeterminate", Outcome::Indeterminate)
    );
    assert_eq!(p.shipped().len(), 4);
}

#[test]
fn retry_later_is_waited_for() {
    let mut p = Pair::new();
    let now = p.now();
    let say = |ns| error(Outcome::Refused, &overloaded(), Some(ns));
    // Part of a count is waited for as a whole one.
    p.faults([say(2_000_000_001), say(0)]);
    let at = opts(Deadline::At(now + 10_000));
    p.with(method::RUN, how::REPLY, &at, &[]).unwrap();
    assert_eq!(p.line().waited, [now + 2_001]);
    assert_eq!((p.shipped().len(), p.total()), (3, 1));
    // One that would come after the deadline is the caller's to know.
    p.faults([say(9_000_000_000)]);
    let e = p.with(method::RUN, how::REPLY, &at, &[]).unwrap_err();
    assert_eq!((e.name, e.outcome), ("overloaded", Outcome::Refused));
    assert_eq!((p.shipped().len(), p.line().waited.len()), (1, 1));
    // So is one whose wait is stopped.
    p.line().waits = false;
    p.faults([say(1_000_000)]);
    let e = p.ask(method::RUN, how::REPLY).unwrap_err();
    assert_eq!((e.name, p.shipped().len()), ("overloaded", 1));
    // And one that says not to come back.
    p.faults([error(Outcome::Refused, &overloaded(), None)]);
    p.ask(method::RUN, how::REPLY).unwrap_err();
    assert_eq!(p.shipped().len(), 1);
}

/// A program with a rule of its own for when to ask again has the channel do
/// it less often, or never, and never more often.
#[test]
fn a_channel_asks_again_as_often_as_it_may() {
    for (most, sends) in [(0, 1), (1, 2), (3, 4), (4, 4), (u8::MAX, 4)] {
        for fault in [Fault::Exit, error(Outcome::Refused, &overloaded(), Some(0))] {
            let mut p = Pair::new();
            p.chan.set_auto_retries(most);
            p.faults(vec![fault; 4]);
            let e = p.ask(method::RUN, how::REPLY).unwrap_err();
            assert_eq!(p.shipped().len(), sends, "at most {most}");
            // The program may still do it.
            p.line().faults.clear();
            assert_eq!(p.retry(method::RUN, e.sent.unwrap()).unwrap().told.run, 1);
        }
    }
}

/// The server's own cache, full and then not, through both ends.
#[test]
fn a_full_server_is_waited_for() {
    let mut p = Pair::new();
    p.faults(vec![Fault::Unconfirmed; 6]);
    for _ in 0..5 {
        p.ask(method::RUN, how::REPLY).unwrap();
        p.desk.port.pass(2_000);
    }
    let last = p.now();
    p.ask(method::RUN, how::REPLY).unwrap();
    // The first answer goes 60 seconds after it was given.
    p.ask(method::RUN, how::REPLY).unwrap();
    assert_eq!(p.line().waited, [last - 10_000 + 60_001]);
    assert_eq!(p.total(), 7);
}

// ---- Answers that aren't ----------------------------------------------------

fn reply_to(method: u16, answer: Answer) -> Vec<u8> {
    let mut buf = [0; 16];
    let mut w = Writer::new(&mut buf);
    let head = ResponseHead {
        answer,
        info: Info::NONE,
        method: method.max(1),
    };
    head.encode(&mut w, None).unwrap();
    // The run's number, no capabilities, and no filling: a body that
    // `peek` and `run` would read.
    w.put(&[0; 8]).unwrap();
    if method == 0 {
        buf[5] = 0;
    }
    buf.to_vec()
}

#[test]
fn a_crossed_reply_spends_the_id() {
    let reply = Answer::Reply { stream: false };
    let mut request = reply_to(method::RUN, reply);
    request[1] = 1;
    for octets in [
        reply_to(0, reply),
        reply_to(method::PEEK, reply),
        reply_to(method::RUN, Answer::Item),
        reply_to(method::RUN, Answer::End),
        request,
        vec![],
        vec![0xFF; 40],
    ] {
        let mut p = Pair::new();
        // At the first send, and at a retry.
        p.faults([Fault::Say(octets.clone())]);
        let e = p.ask(method::RUN, how::REPLY).unwrap_err();
        assert_eq!(
            (e.name, e.outcome, e.sent),
            ("malformed", Outcome::Indeterminate, None),
            "{octets:?}"
        );
        assert_eq!(p.chan.received(), Received::Unusable);
        p.faults([Fault::CancelBefore, Fault::Say(octets.clone())]);
        let e = p.ask(method::RUN, how::REPLY).unwrap_err();
        let e = p.retry(method::RUN, e.sent.unwrap()).unwrap_err();
        assert_eq!((e.outcome, e.sent), (Outcome::Indeterminate, None));
        assert_eq!(p.shipped().len(), 3, "it isn't sent again by itself");
    }
    // An error that answers method 0 is one too: only a request that had
    // none gets it.
    let mut p = Pair::new();
    let Fault::Say(mut octets) = error(Outcome::Refused, &overloaded(), Some(0)) else {
        unreachable!();
    };
    octets[5] = 0;
    p.faults([Fault::Say(octets)]);
    let e = p.ask(method::RUN, how::REPLY).unwrap_err();
    assert_eq!((e.name, e.sent), ("malformed", None));
    assert_eq!(p.shipped().len(), 1);
}

/// A reply to the right method whose body its stub can't read: too short,
/// too long, or a value that the type hasn't. The call ran, and the stub
/// gives nothing to retry it with.
#[test]
fn a_reply_with_a_bad_body_spends_the_id() {
    let whole = reply_to(method::RUN, Answer::Reply { stream: false });
    let mut long = whole.clone();
    long.push(0);
    let mut value = whole.clone();
    *value.last_mut().unwrap() = 2;
    let info = MethodInfo {
        number: method::RUN,
        since: 0,
        local: false,
    };
    let read = |r: &mut Reader<'_>, _: &mut DecodeCx| {
        let n = (r.u32()?, r.u16()?, r.u8()?);
        if r.u8()? > 1 {
            return Err(DecodeError::Malformed);
        }
        Ok(n)
    };
    let mut p = Pair::new();
    let mut run = |octets: Vec<u8>| {
        p.faults([Fault::Say(octets)]);
        let errors = Errors {
            interface: &[0xC0; 32],
            major: 1,
            decode: |_, _, _| Err::<(), _>(DecodeError::Malformed),
        };
        let o = CallOptions::default();
        let body = ask(how::REPLY, 0).octets();
        let got = channel::call(
            &mut p.chan,
            &info,
            &o,
            &|w, _, _| w.put(&body),
            read,
            &errors,
        );
        let got = got.map_err(|e: CallError<'_, ()>| {
            let name = e.rpc().and_then(|e| e.name());
            (name, e.outcome, e.sent)
        });
        (got, p.shipped())
    };
    assert_eq!(run(whole.clone()).0, Ok((0, 0, 0)));
    let mut ids = Vec::new();
    for octets in [whole[..15].to_vec(), long, value] {
        let (got, sent) = run(octets.clone());
        let no = (Some("malformed"), Outcome::Indeterminate, None);
        assert_eq!(got, Err(no), "{octets:?}");
        assert_eq!(sent.len(), 1, "it isn't sent again by itself");
        ids.push(sent[0].id);
    }
    ids.dedup();
    assert_eq!(ids.len(), 3, "each call has an ID of its own");
}

#[test]
fn a_reply_without_its_capabilities_spends_the_id() {
    let mut p = Pair::new();
    let before = p.sessions();
    for (m, name) in [(method::GIVE, 3), (method::OPEN, 0), (method::BIG, 4_000)] {
        p.faults([Fault::DropCaps]);
        let a = ask(how::REPLY, name);
        let e = call(&mut p.chan, m, &CallOptions::default(), a, &[]).unwrap_err();
        assert_eq!(
            (e.name, e.outcome, e.sent),
            ("malformed", Outcome::Indeterminate, None)
        );
    }
    assert_eq!(p.total(), 3);
    // The session that nobody got stays until the client's end.
    assert_eq!(p.sessions(), before + 1);
    let mut b = p.desk.process(&p.ids, p.grant);
    b.channel.transport().faults.push_back(Fault::DropCaps);
    let (name, sent) = bind_with(&mut b, 1, None, &CallOptions::default()).unwrap_err();
    assert_eq!((name, sent), ("malformed", None));
}

#[test]
fn a_long_answer_is_read_from_its_object() {
    let mut p = Pair::new();
    let start = p.desk.port.client_slots();
    for n in [943, 944, BIG_MAX as u32 - 9] {
        let a = ask(how::REPLY, n);
        let got = call(&mut p.chan, method::BIG, &CallOptions::default(), a, &[]).unwrap();
        assert_eq!(got.told.filling, n as usize);
    }
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(p.desk.port.client_slots(), start);
}

/// The answer's octets go, and a call after it is as good as one before.
#[test]
fn an_answer_can_be_cleared() {
    let mut p = Pair::new();
    for n in [100, 944] {
        let a = ask(how::REPLY, n);
        call(&mut p.chan, method::BIG, &CallOptions::default(), a, &[]).unwrap();
        assert!(p.chan.body().iter().any(|octet| *octet != 0));
        p.chan.clear_messages();
        assert!(p.chan.body().iter().all(|octet| *octet == 0));
        let text = format!("{:?}", p.chan);
        // The model of the server has another, before the channel's own.
        let buf = text.rsplit_once("buf: [").unwrap().1;
        let buf = buf.split_once(']').unwrap().0;
        assert!(buf.split(", ").all(|octet| octet == "0"), "{buf}");
        p.ask(method::PEEK, how::REPLY).unwrap();
    }
}

/// A request too long for a message goes in a memory object, which is sent
/// again with a retry and deleted once the ID is spent.
#[test]
// An error is larger where another crate turns on idl-rt's `alloc`.
#[allow(clippy::result_large_err)]
fn a_long_request_spills() {
    let mut p = Pair::new();
    let client = p.desk.port.client_slots();
    let none = idl_rt::channel::CapsOut::default;
    let put = |n: usize| move |w: &mut Writer<'_>| w.put(&vec![0x44; n]);
    // The longest that fits is 960 octets, 32 of them the header's.
    let send = |p: &mut Pair, n, o: &CallOptions| p.chan.call(method::RUN, o, &mut put(n), none());
    let new = CallOptions::default();
    send(&mut p, 928, &new).unwrap();
    let s = p.shipped();
    assert_eq!((s[0].octets.len(), s[0].caps.len()), (960, 0));
    // The counter takes no such body, so each is refused, and kept.
    let sent = send(&mut p, 929, &new).unwrap();
    let again = CallOptions::again(sent);
    send(&mut p, 929, &again).unwrap();
    let s = p.shipped();
    assert_eq!((s[0].octets.len(), s[0].caps.len()), (48, 1));
    assert_eq!((&s[0].octets, &s[0].caps), (&s[1].octets, &s[1].caps));
    assert_eq!(*p.desk.port.body(s[0].caps[0]).unwrap(), [0x44; 929]);
    assert_eq!(p.desk.port.client_slots(), client + 1);
    // Longer than the client's own room.
    let e = send(&mut p, 8_193, &new).unwrap_err();
    assert!(matches!(e.error.error, RpcError::TooLarge(_)));
    assert_eq!((e.error.outcome, e.sent), (Outcome::Refused, None));
    assert_eq!(p.shipped(), []);
    assert_eq!(p.desk.port.client_slots(), client);
    // An answer that spends the ID frees the object.
    p.faults([Fault::Say(vec![])]);
    send(&mut p, 929, &new).unwrap();
    assert_eq!(p.desk.port.client_slots(), client);
}

/// The send of a one-way request returns before the server has copied a body
/// in memory, so the next one, or the end, could take it away unread. One
/// that is too long for a message isn't sent.
#[test]
// An error is larger where another crate turns on idl-rt's `alloc`.
#[allow(clippy::result_large_err)]
fn a_long_one_way_request_is_refused() {
    let mut p = Pair::new();
    let client = p.desk.port.client_slots();
    let send = |p: &mut Pair, n: usize| {
        let put = &mut |w: &mut Writer<'_>| w.put(&vec![0x44; n]);
        let (new, none) = (CallOptions::default(), idl_rt::channel::CapsOut::default());
        p.chan.send(method::NOTE, &new, put, none)
    };
    send(&mut p, 928).unwrap();
    let s = p.shipped();
    assert_eq!((s[0].octets.len(), s[0].caps.len()), (960, 0));
    for n in [929, 8_193] {
        let e = send(&mut p, n).unwrap_err();
        let RpcError::TooLarge(d) = &e.error.error else {
            panic!("{e:?}");
        };
        assert_eq!((d.limit, e.error.outcome), (960, Outcome::Refused));
        assert_eq!(e.sent, None);
        assert_eq!(p.shipped(), []);
        assert_eq!(p.desk.port.client_slots(), client);
    }
}

// ---- Capabilities -----------------------------------------------------------

#[test]
fn a_reply_gives_its_capabilities() {
    let mut p = Pair::new();
    let start = p.desk.port.client_slots();
    let give = |p: &mut Pair, m, n| {
        call(
            &mut p.chan,
            m,
            &CallOptions::default(),
            ask(how::REPLY, n),
            &[],
        )
        .unwrap()
        .caps
    };
    let caps = give(&mut p, method::GIVE, 3);
    assert_eq!(caps.len(), 3);
    assert_eq!(p.desk.port.rights(caps[0]), Some(Rights::READ));
    let session = give(&mut p, method::OPEN, 0)[0];
    let line = Line::new(&p.desk.net, &p.ids);
    let mut other = Chan::new(line, session, 1, T);
    call(
        &mut other,
        method::PEEK,
        &CallOptions::default(),
        ask(0, 0),
        &[],
    )
    .unwrap();
    // Closing it is its owner's to do, and dropping the channel isn't it.
    let badge = p.desk.badge(session).0;
    drop(other);
    assert!(p.look().core.knows(badge));
    p.chan.close(session);
    assert!(!p.look().core.knows(badge));
    for c in caps {
        p.chan.delete(c);
    }
    assert_eq!(p.desk.port.client_slots(), start);
}

/// A session in a reply that the client couldn't use is closed, and
/// everything else of it deleted.
#[test]
fn a_reply_nobody_took_is_released() {
    let mut p = Pair::new();
    let (slots, client) = (p.sessions(), p.desk.port.client_slots());
    // The call itself says that it wants no more than the octets.
    for m in [method::OPEN, method::GIVE] {
        let a = ask(how::REPLY, 1);
        let r = p.chan.call(
            m,
            &CallOptions::default(),
            &mut |w| a.encode(w),
            idl_rt::channel::CapsOut::default(),
        );
        r.unwrap();
        assert!(matches!(p.chan.received(), Received::Reply { caps: 1, .. }));
        assert!(p.desk.port.client_slots() > client);
    }
    p.shipped();
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(p.sessions(), slots);
    assert_eq!(p.desk.port.client_slots(), client);
    // And when the channel goes.
    let a = ask(how::REPLY, 0);
    let none = idl_rt::channel::CapsOut::default();
    p.chan
        .call(
            method::OPEN,
            &CallOptions::default(),
            &mut |w| a.encode(w),
            none,
        )
        .unwrap();
    assert_eq!(p.sessions(), slots + 1);
    let Pair { desk, chan, .. } = p;
    drop(chan);
    assert_eq!(desk.port.slots(), slots);
}

/// The slots that a call was sent with, and the calls that made or closed
/// a badge.
fn dups_and_closes(s: &[Shipped]) -> (usize, usize) {
    let of = |m| s.iter().filter(|x| x.method == m).count();
    (of(DUP), of(CLOSE))
}

#[test]
fn a_retry_sends_the_capabilities_of_its_first_send() {
    let mut p = Pair::new();
    let shared = p.spare();
    let slots = p.sessions();
    let client = p.desk.port.client_slots();
    let share = [CapArg::Share(&shared)];
    // The dup's own call, then three sends that never arrive.
    p.faults([Fault::Deliver, Fault::TimeOutBefore]);
    let at = opts(Deadline::At(p.now() + 1_000));
    let mut e = p.with(method::TAKE, how::REPLY, &at, &share).unwrap_err();
    assert_eq!(
        (e.name, e.outcome),
        ("deadline_passed", Outcome::Unreachable)
    );
    for _ in 0..2 {
        p.desk.port.set_now(p.now() - 1_000);
        p.faults([Fault::TimeOutBefore]);
        let again = CallOptions::again(e.sent.unwrap());
        e = p
            .with(method::TAKE, how::REPLY, &again, &share)
            .unwrap_err();
    }
    p.desk.port.set_now(p.now() - 1_000);
    let again = CallOptions::again(e.sent.unwrap());
    p.with(method::TAKE, how::REPLY, &again, &share).unwrap();
    let s = p.shipped();
    assert_eq!(dups_and_closes(&s), (1, 0));
    let takes: Vec<_> = s.iter().filter(|x| x.method == method::TAKE).collect();
    assert_eq!(takes.len(), 4);
    assert!(
        takes
            .iter()
            .all(|x| x.caps == takes[0].caps && x.octets == takes[0].octets)
    );
    assert_ne!(takes[0].caps[0], shared, "a badge of its own");
    // The server has the badge now, and the client nothing of it.
    assert_eq!(p.sessions(), slots + 1);
    assert_eq!(p.desk.port.client_slots(), client);
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(dups_and_closes(&p.shipped()), (0, 0));
}

#[test]
fn refused_retries_leave_no_badge_behind() {
    let mut p = Pair::new();
    let shared = p.spare();
    let (slots, client) = (p.sessions(), p.desk.port.client_slots());
    let share = [CapArg::Share(&shared)];
    let mut e = p
        .with(method::TAKE, how::REFUSE, &CallOptions::default(), &share)
        .unwrap_err();
    for _ in 0..2 {
        assert_eq!((e.name, e.outcome), ("own", Outcome::Refused));
        assert_eq!(p.sessions(), slots + 1, "kept for a retry");
        let again = CallOptions::again(e.sent.unwrap());
        e = p
            .with(method::TAKE, how::REFUSE, &again, &share)
            .unwrap_err();
    }
    // The next call gives it up.
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(dups_and_closes(&p.shipped()), (1, 1));
    assert_eq!(p.sessions(), slots);
    assert_eq!(p.desk.port.client_slots(), client);
    // Its retry then has nothing to send, and says so without sending.
    let again = CallOptions::again(e.sent.unwrap());
    let late = p
        .with(method::TAKE, how::REPLY, &again, &share)
        .unwrap_err();
    assert_eq!((late.name, late.outcome), ("internal", Outcome::Refused));
    assert_eq!(late.sent, e.sent, "the ID isn't spent");
    assert_eq!(p.shipped(), []);
    // A channel that goes gives up too.
    p.with(method::TAKE, how::REFUSE, &CallOptions::default(), &share)
        .unwrap_err();
    assert_eq!(p.sessions(), slots + 1);
    let Pair { desk, chan, .. } = p;
    drop(chan);
    assert_eq!(desk.port.slots(), slots);
}

#[test]
fn held_outgoing_capabilities_are_released_once_the_id_is_spent() {
    let mut p = Pair::new();
    let shared = p.spare();
    let port = p.desk.port.clone();
    let object = port.object(MEMORY, Rights::READ.union(Rights::WRITE), false);
    let client = port.client_slots();
    let args = |s| [CapArg::Move(s), CapArg::Share(&object)];
    // A refused call: the moved session is still the caller's, and the
    // memory's narrower copy waits for a retry.
    let e = p
        .with(
            method::TAKE,
            how::REFUSE,
            &CallOptions::default(),
            &args(shared),
        )
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert_eq!(port.client_slots(), client + 1);
    // Its answer spends the ID, and the session is the server's.
    let again = CallOptions::again(e.sent.unwrap());
    p.with(method::TAKE, how::REPLY, &again, &args(shared))
        .unwrap();
    assert_eq!(port.client_slots(), client - 1);
    assert_eq!(port.rights(shared), None);
    assert!(port.rights(object).is_some());
    let s = p.shipped();
    assert_eq!(dups_and_closes(&s), (0, 0));
    assert_eq!(s[0].caps, s[1].caps);
    assert_eq!(s[0].caps[0], shared);

    // A failed answer spends it too, and a call that may have run and is
    // given up leaves its badge to the session's end.
    let shared = p.spare();
    let start = p.sessions();
    for (f, h) in [
        (Fault::Deliver, how::FAIL),
        (Fault::CancelAfter, how::REPLY),
    ] {
        p.faults([Fault::Deliver, f]);
        p.with(
            method::TAKE,
            h,
            &CallOptions::default(),
            &[CapArg::Share(&shared)],
        )
        .unwrap_err();
    }
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(dups_and_closes(&p.shipped()), (2, 0));
    assert_eq!(p.sessions(), start + 2);
    // One that a caller moved and never sent stays the caller's.
    p.faults([Fault::CancelBefore]);
    p.with(method::TAKE, 0, &CallOptions::default(), &args(shared))
        .unwrap_err();
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert!(port.rights(shared).is_some());
}

#[test]
fn a_one_way_message_is_sent() {
    let mut p = Pair::new();
    p.ask(method::NOTE, how::REPLY).unwrap();
    assert_eq!(p.total(), 1);
    // The server's refusal reaches nobody.
    p.ask(method::NOTE, how::REFUSE).unwrap();
    for (f, name) in [
        (Fault::TimeOutBefore, "deadline_passed"),
        (Fault::CancelBefore, "canceled"),
    ] {
        p.faults([f]);
        let e = p.ask(method::NOTE, how::REPLY).unwrap_err();
        assert_eq!((e.name, e.outcome), (name, Outcome::Unreachable));
        p.shipped();
        p.retry(method::NOTE, e.sent.unwrap()).unwrap();
        let s = p.shipped();
        assert_eq!(s[0].id, RequestId(e.sent.unwrap().request_id));
        assert_eq!(s[0].limit, Some(e.sent.unwrap().first_sent + 55_000));
    }
    assert_eq!(p.total(), 3);
}

/// The dup runs before the call, and its failure is the call's.
#[test]
fn a_dup_that_fails_stops_the_call() {
    let mut p = Pair::new();
    let shared = p.spare();
    let share = [CapArg::Share(&shared)];
    p.faults([Fault::TimeOutBefore]);
    let e = p.with(method::TAKE, 0, &CallOptions::default(), &share);
    let e = e.unwrap_err();
    assert_eq!(
        (e.name, e.outcome, e.sent),
        ("deadline_passed", Outcome::Unreachable, None)
    );
    // It is never made twice by itself.
    p.faults([Fault::Exit]);
    p.with(method::TAKE, 0, &CallOptions::default(), &share)
        .unwrap_err();
    assert_eq!(dups_and_closes(&p.shipped()), (2, 0));
    // A client that has all the badges it may is told so.
    while p.chan.dup(&shared, Deadline::Inherit).is_ok() {}
    let e = p.with(method::TAKE, 0, &CallOptions::default(), &share);
    assert_eq!(e.unwrap_err().name, "resource_limit");
    assert_eq!(p.total(), 0);
}

// ---- Closes -----------------------------------------------------------------

#[test]
fn a_close_that_fails_is_tried_once_more() {
    let mut p = Pair::new();
    let closes = |p: &mut Pair| dups_and_closes(&p.shipped()).1;
    // It fails, and the next call tries it first.
    let (a, b) = (p.spare(), p.spare());
    let badges = [a, b].map(|c| p.desk.badge(c).0);
    let client = p.desk.port.client_slots();
    p.shipped();
    p.faults([Fault::TimeOutBefore]);
    p.chan.close(a);
    assert_eq!(closes(&mut p), 1);
    assert!(p.look().core.knows(badges[0]));
    p.ask(method::PEEK, how::REPLY).unwrap();
    let s = p.shipped();
    assert_eq!([s[0].method, s[1].method], [CLOSE, method::PEEK]);
    assert!(!p.look().core.knows(badges[0]));
    // Twice, and never again. The badge stays till its session ends, and
    // the client's slot is free.
    p.faults([Fault::TimeOutBefore, Fault::CancelBefore]);
    p.chan.close(b);
    for want in [1, 0, 0] {
        p.ask(method::PEEK, how::REPLY).unwrap();
        let first = std::mem::take(&mut p.line().shipped);
        let n = first.iter().filter(|x| x.method == CLOSE).count();
        assert_eq!(n, want + usize::from(want == 1), "with the first try");
    }
    assert!(p.look().core.knows(badges[1]));
    assert_eq!(p.desk.port.client_slots(), client - 2);
}

/// A capability of another kind than the call gives isn't taken.
#[test]
fn a_dup_gives_a_session_and_nothing_else() {
    let mut p = Pair::new();
    let shared = p.spare();
    let stream = p.ask(method::WATCH, how::REPLY).unwrap().stream.unwrap();
    let client = p.desk.port.client_slots();
    p.faults([Fault::SwapCaps, Fault::SwapCaps]);
    let e = p.chan.dup(&shared, Deadline::Inherit).unwrap_err();
    assert!(matches!(e.error, RpcError::Malformed(_)));
    assert_eq!(e.outcome, Outcome::Indeterminate);
    let e = p
        .chan
        .stream_ready(stream.stream, Deadline::Inherit)
        .unwrap_err();
    assert!(matches!(e.error, RpcError::Malformed(_)));
    p.faults([Fault::SwapCaps]);
    let o = CallOptions::default();
    let e = call(&mut p.chan, method::GIVE, &o, ask(how::REPLY, 3), &[]).unwrap_err();
    assert_eq!((e.name, e.sent), ("capability_rights", None));
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(p.desk.port.client_slots(), client);
}

/// An answer with a capability that it doesn't name isn't one a server
/// sends. It spends the ID, even when it says that nothing ran.
#[test]
fn an_answer_with_a_capability_too_many_spends_the_id() {
    let mut p = Pair::new();
    let client = p.desk.port.client_slots();
    for h in [how::REPLY, how::REFUSE, how::FAIL] {
        p.faults([Fault::AddCap]);
        let e = p.ask(method::RUN, h).unwrap_err();
        assert_eq!(
            (e.name, e.outcome, e.sent),
            ("malformed", Outcome::Indeterminate, None)
        );
        p.ask(method::PEEK, how::REPLY).unwrap();
        assert_eq!(p.desk.port.client_slots(), client);
    }
}

/// Only a reply closes, and not another answer without a body.
#[test]
fn a_close_wants_a_reply() {
    let mut p = Pair::new();
    let c = p.spare();
    let mut item = reply_to(CLOSE, Answer::Item);
    item.truncate(8);
    p.faults([Fault::Say(item)]);
    p.chan.close(c);
    assert!(p.look().core.knows(p.desk.badge(c).0));
    p.shipped();
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(dups_and_closes(&p.shipped()), (0, 1));
    assert_eq!(p.desk.port.rights(c), None);
}

/// A close has its own deadline, whatever the thread serves, and its own
/// ID each time.
#[test]
fn a_close_has_one_second_of_its_own() {
    let mut p = Pair::new();
    let c = p.spare();
    let now = p.now();
    p.line().serving = Some(now + 50);
    p.desk.port.pass(60);
    p.faults([Fault::CancelBefore]);
    p.chan.close(c);
    // This call can't be made any more, but the close can.
    let e = p.ask(method::PEEK, how::REPLY).unwrap_err();
    assert_eq!(e.name, "deadline_passed");
    let s = p.shipped();
    assert_eq!(s.len(), 2);
    assert!(s.iter().all(|x| x.method == CLOSE));
    assert!(
        s.iter()
            .all(|x| x.deadline == now + 1_060 && x.limit == Some(x.deadline))
    );
    assert_ne!(s[0].id, s[1].id);
    assert_eq!(p.desk.port.rights(c), None);
}

/// Every close is a call, which empties the slots that an answer's
/// capabilities came in. So the badges of the last answer are out of them
/// before the first close is made, and one that was kept doesn't lose them.
#[test]
fn a_kept_close_doesnt_lose_the_last_answers_badge() {
    for last in [false, true] {
        let mut p = Pair::new();
        let start = p.sessions();
        let kept = p.spare();
        p.can_send(false);
        p.chan.close(kept);
        p.can_send(true);
        // It is tried before this call, whose answer brings another.
        p.line().hangs = vec![kept];
        p.leave_a_session();
        p.line().hangs.clear();
        assert_eq!(p.closed(), [kept]);
        let own = *p.chan.session();
        if last {
            p.chan.session_close();
        } else {
            p.ask(method::PEEK, how::REPLY).unwrap();
        }
        let closed = p.closed();
        let others: Vec<_> = closed.iter().filter(|c| **c != own).collect();
        assert_eq!((others.len(), others[0]), (2, &kept));
        assert_ne!(others[0], others[1], "each once");
        assert_eq!(p.sessions(), start - usize::from(last));
        // Nothing is left for later.
        p.chan.stream_close(9);
        assert_eq!(p.closed(), []);
    }
}

/// A server that never answers has its share of the time, and the others
/// theirs, whatever their order: nobody waits for more than a second, and
/// every other badge is closed in the same operation.
#[test]
fn a_server_that_hangs_costs_the_others_nothing() {
    // The channel's next call, its own close, and its drop.
    for end in 0..3 {
        for place in 0..4 {
            let mut p = Pair::new();
            let object = p.desk.port.object(MEMORY, Rights::READ, false);
            // A refused call was to give two badges, and two closes are kept.
            let shared = p.spare();
            let args = [&shared, &object, &shared].map(CapArg::Share);
            let o = CallOptions::default();
            p.with(method::TAKE, how::REFUSE, &o, &args).unwrap_err();
            let sent = p.shipped().last().unwrap().caps.clone();
            let mut four = vec![p.spare(), p.spare()];
            p.can_send(false);
            four.iter().for_each(|c| p.chan.close(*c));
            p.can_send(true);
            four.extend([sent[0], sent[2]]);

            let own = *p.chan.session();
            p.line().hangs = vec![four[place]];
            let (start, from) = (p.sessions(), p.now());
            let Pair { desk, chan, .. } = &mut p;
            match end {
                0 => {
                    let o = CallOptions::default();
                    call(chan, method::PEEK, &o, ask(how::REPLY, 0), &[]).unwrap();
                }
                1 => {
                    chan.session_close();
                }
                _ => {
                    let line = Line::new(&desk.net, &Ids::new(9));
                    drop(std::mem::replace(chan, Chan::new(line, own, 1, T)));
                }
            }
            // The others took no time, so this one had what was its part of
            // the second, by how many came after it.
            let what = format!("{end}, {place}");
            assert_eq!(p.now() - from, 1_000 / (4 - place as u64), "{what}");
            let open = p.sessions();
            assert_eq!(start - open, 3 + usize::from(end == 1), "{what}");
            let mut left: Vec<Cap> = p.desk.port.sessions();
            left.retain(|c| four.contains(c));
            // It was its first try, so there is another, if anything comes.
            let again = if end == 0 { vec![four[place]] } else { vec![] };
            assert_eq!(left, again, "{what}");
        }
    }
}

/// The channel's own server hangs. What the last answer brought is closed
/// all the same.
#[test]
fn a_session_that_hangs_leaves_no_other_badge_open() {
    let mut p = Pair::new();
    let start = p.sessions();
    p.leave_a_session();
    p.shipped();
    let (own, from) = (*p.chan.session(), p.now());
    p.line().hangs = vec![own];
    p.chan.session_close();
    let closed = p.closed();
    assert_eq!((closed.len(), closed[0]), (2, own));
    assert_eq!((p.sessions(), p.now() - from), (start, 500));
}

/// A close that found no time wasn't tried. It is sent twice if it fails,
/// and not again.
#[test]
fn a_close_that_found_no_time_isnt_a_try() {
    let mut p = Pair::new();
    let shared = p.spare();
    let args = [CapArg::Share(&shared)];
    let o = CallOptions::default();
    p.with(method::TAKE, how::REFUSE, &o, &args).unwrap_err();
    let first = p.shipped().last().unwrap().caps[0];
    // The next call is to give another. It has to close the first, whose
    // server hangs, for a second, and then its own time is over.
    p.line().hangs = vec![first];
    let from = p.now();
    let late = opts(Deadline::At(from + 900));
    let e = p.with(method::TAKE, how::REPLY, &late, &args).unwrap_err();
    assert_eq!((e.name, e.sent), ("deadline_passed", None));
    assert_eq!(p.now(), from + 1_000);
    let s = p.shipped();
    assert_eq!([s.len(), dups_and_closes(&s).0], [2, 1], "one close");
    assert_eq!(s[1].on, first);
    // The badge that was made for it has no server that answers either.
    let made = p.desk.port.sessions().pop().unwrap();
    p.line().hangs.push(made);
    let all = p.sessions();
    for want in [&[first, made][..], &[made], &[], &[]] {
        let from = p.now();
        p.ask(method::PEEK, how::REPLY).unwrap();
        assert_eq!(p.closed(), want);
        assert_eq!(p.now() - from, if want.is_empty() { 0 } else { 1_000 });
    }
    assert_eq!(p.sessions(), all, "they stay until their sessions end");
}

/// Closing a stream needs the session, so a stream's close that was kept
/// comes first.
#[test]
fn a_kept_streams_close_goes_before_the_sessions() {
    let mut p = Pair::new();
    let stream = p.ask(method::WATCH, how::REPLY).unwrap().stream.unwrap();
    let badge = p.spare();
    p.can_send(false);
    p.chan.close(badge);
    p.chan.stream_close(stream.stream);
    p.can_send(true);
    p.shipped();
    p.chan.session_close();
    let own = *p.chan.session();
    let s: Vec<_> = p.shipped().iter().map(|s| (s.method, s.on)).collect();
    assert_eq!(s, [(END, own), (CLOSE, own), (CLOSE, badge)]);
}

/// The channel keeps eight closes. When there are more, those that were
/// never sent stay.
#[test]
fn a_full_table_keeps_the_untried() {
    let mut p = Pair::new();
    // Sessions of other servers', which all hang.
    let all: Vec<Cap> = (0..17).map(|_| p.desk.port.foreign(false)).collect();
    p.line().hangs = all.clone();
    let (old, rest) = all.split_at(8);
    let (new, more) = rest.split_at(8);
    p.can_send(false);
    old.iter().for_each(|c| p.chan.close(*c));
    p.can_send(true);
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(p.closed(), old, "each once");
    // Each of these takes the place of one that was tried, and the last
    // finds none.
    p.can_send(false);
    let there = |p: &Pair, c: &Cap| p.desk.port.rights(*c).is_some();
    for (i, c) in new.iter().enumerate() {
        p.chan.close(*c);
        assert_eq!(old.iter().filter(|c| there(&p, c)).count(), 7 - i);
    }
    p.chan.close(more[0]);
    assert!(!there(&p, &more[0]) && new.iter().all(|c| there(&p, c)));
    p.can_send(true);
    for _ in 0..2 {
        let from = p.now();
        p.ask(method::PEEK, how::REPLY).unwrap();
        let mut closed = p.closed();
        closed.sort();
        assert_eq!(closed, new);
        assert_eq!(p.now(), from + 1_000);
    }
    p.ask(method::PEEK, how::REPLY).unwrap();
    assert_eq!(p.closed(), []);
    assert!(!all.iter().any(|c| there(&p, c)));
}

/// The owner's close takes all that there is to close with it, so the drop
/// after it has nothing to wait for.
#[test]
fn a_session_close_and_the_drop_take_one_second() {
    let mut p = Pair::new();
    p.leave_a_session();
    let kept = p.spare();
    p.line().hangs = p.desk.port.sessions();
    // This closes the answer's badge first, and both fail.
    p.chan.close(kept);
    let two = p.closed();
    assert_eq!((two.len(), two[1]), (2, kept));
    let from = p.now();
    p.chan.session_close();
    let own = *p.chan.session();
    assert_eq!(p.closed(), [own, two[0], two[1]]);
    let Pair { desk, chan, .. } = p;
    drop(chan);
    assert_eq!(desk.port.now(), from + 1_000);
}

/// A badge whose session has ended is closed already.
#[test]
fn closing_what_has_ended_is_done() {
    let mut p = Pair::new();
    let c = p.spare();
    p.desk.end_sessions(1);
    let client = p.desk.port.client_slots();
    p.chan.close(c);
    p.chan.session_close();
    assert_eq!(p.shipped().len(), 2);
    let e = p.ask(method::PEEK, how::REPLY).unwrap_err();
    assert_eq!((e.name, e.outcome), ("session_ended", Outcome::Unreachable));
    assert_eq!(p.shipped().len(), 1, "no close is tried again");
    assert_eq!(p.desk.port.client_slots(), client);
}

// ---- Streams ----------------------------------------------------------------

#[test]
fn a_pull_never_answers_another_call() {
    let mut p = Pair::new();
    let opened = p.ask(method::WATCH, how::REPLY).unwrap().stream.unwrap();
    let d = Deadline::Inherit;
    let cookie = p.look().shop.newest();
    p.net().shop.push(cookie);
    let Pull::Batch(b) = p.chan.stream_next(opened.stream, 0, 4, d).unwrap() else {
        panic!("it is open");
    };
    assert_eq!(b.last_position(), Some(10));
    // A reply isn't an item, nor an end, though its body reads as one.
    let mut reply = reply_to(0xFF01, Answer::Reply { stream: false });
    reply.truncate(9);
    p.faults([Fault::Say(reply)]);
    let e = p.chan.stream_next(opened.stream, 10, 4, d).unwrap_err();
    assert!(matches!(e.error, RpcError::Malformed(_)));
    // An eventcount that isn't one is refused, and stays nobody's.
    let client = p.desk.port.client_slots();
    let ec = p.chan.stream_ready(opened.stream, d).unwrap();
    assert_eq!(p.desk.port.rights(ec), Some(Rights::READ));
    p.faults([Fault::DropCaps]);
    p.chan.stream_ready(opened.stream, d).unwrap_err();
    assert_eq!(p.desk.port.client_slots(), client + 1);
    p.chan.stream_close(opened.stream);
    let e = p.chan.stream_ready(opened.stream, d).unwrap_err();
    assert!(matches!(e.error, RpcError::NoSuchStream(_)));
}

/// Generated stubs at both ends, with a retry between them.
#[test]
fn a_bind_that_got_no_answer_is_bound_once() {
    let p = Pair::new();
    let slots = p.sessions();
    let mut b: bind::Client<Chan> = p.desk.process(&p.ids, p.grant);
    b.channel.transport().faults.push_back(Fault::CancelAfter);
    let first = bind_with(&mut b, 1, None, &CallOptions::default());
    let (name, sent) = first.unwrap_err();
    assert_eq!(name, "canceled");
    assert_eq!(p.sessions(), slots + 1);
    let again = CallOptions::again(sent.unwrap());
    let cap = bind_with(&mut b, 1, None, &again).unwrap();
    assert_eq!(p.sessions(), slots + 1);
    let mut chan = Chan::new(Line::new(&p.desk.net, &p.ids), cap, 1, T);
    call(
        &mut chan,
        method::RUN,
        &CallOptions::default(),
        ask(0, 0),
        &[],
    )
    .unwrap();
    chan.session_close();
    assert_eq!(p.sessions(), slots);
}

/// `Ask` as the stub writes it is as a raw message has it.
#[test]
fn the_fixtures_two_writers_agree() {
    let a = Ask {
        how: 1,
        n: 0x0203_0405,
        caps: 3,
    };
    let mut buf = [0; 16];
    let mut w = Writer::new(&mut buf);
    a.encode(&mut w).unwrap();
    let n = w.len();
    assert_eq!(buf[..n], a.octets());
}

/// The badge that a call shares is made within the call's own deadline, on
/// the session that is shared. When that takes too long, the call isn't
/// sent, so it is unreachable, even if the dup may have run.
#[test]
fn a_dup_has_the_calls_deadline() {
    let now = Pair::new().now();
    // What the call asks for, what the thread serves, and what it gets.
    let table = [
        (Deadline::At(now + 100), None, Some(now + 100)),
        (Deadline::At(now + 100), Some(now + 40), Some(now + 40)),
        (Deadline::Inherit, Some(now + 40), Some(now + 40)),
        (
            Deadline::Detached(Some(now + 70)),
            Some(now + 40),
            Some(now + 70),
        ),
        (Deadline::Detached(None), Some(now + 40), None),
    ];
    for (d, serving, want) in table {
        let mut p = Pair::new();
        let shared = p.spare();
        p.line().serving = serving;
        let args = [CapArg::Share(&shared)];
        p.with(method::TAKE, how::REPLY, &opts(d), &args).unwrap();
        let session = *p.chan.session();
        let s = p.shipped();
        assert_eq!([s[0].method, s[1].method], [DUP, method::TAKE]);
        assert_eq!([s[0].on, s[1].on], [shared, session]);
        assert_eq!([s[0].limit, s[1].limit], [want, want], "{d:?}");
        assert_eq!([s[0].deadline, s[1].deadline], [want.unwrap_or(0); 2]);
    }
    let mut p = Pair::new();
    let shared = p.spare();
    for fault in [Fault::TimeOutBefore, Fault::TimeOutAfter] {
        p.faults([fault]);
        let o = opts(Deadline::At(p.now() + 100));
        let args = [CapArg::Share(&shared)];
        let e = p.with(method::TAKE, how::REPLY, &o, &args).unwrap_err();
        assert_eq!(
            (e.name, e.outcome),
            ("deadline_passed", Outcome::Unreachable)
        );
        assert_eq!(e.sent, None);
        assert_eq!(p.shipped().len(), 1, "the call itself isn't sent");
    }
    assert_eq!(p.total(), 0);
}

/// The capabilities of a reply come in its list's order.
#[test]
fn capabilities_are_taken_in_order() {
    let mut p = Pair::new();
    let o = CallOptions::default();
    let got = call(&mut p.chan, method::GIVE, &o, ask(how::REPLY, 3), &[]).unwrap();
    let kinds: Vec<_> = got.caps.iter().map(|c| p.desk.port.identity(*c)).collect();
    let kinds: Vec<_> = kinds.into_iter().map(|i| i.unwrap().kind).collect();
    let want = [
        Kind::Object(MEMORY),
        Kind::Endpoint,
        Kind::Object(EVENTCOUNT),
    ];
    assert_eq!(kinds, want);
    // As the channel gives them, without a stub that checks each.
    let body = ask(how::REPLY, 3);
    let none = CapsOut::default();
    let m = method::GIVE;
    p.chan.call(m, &o, &mut |w| body.encode(w), none).unwrap();
    let taken = p
        .chan
        .take()
        .map(|c| p.desk.port.identity(c.unwrap()).unwrap().kind);
    assert_eq!(taken, want);
}

/// A pull names the position it was given, and an eventcount that can't be
/// read isn't one to wait on.
#[test]
fn a_stream_is_pulled_from_where_it_was_left() {
    let mut p = Pair::new();
    let stream = p.ask(method::WATCH, how::REPLY).unwrap().stream.unwrap();
    let cookie = p.net().shop.newest();
    for _ in 0..3 {
        p.net().shop.push(cookie);
    }
    // They are at 10, 13 and 16.
    for (after, want) in [(0, vec![10, 13]), (9, vec![10, 13]), (10, vec![13, 16])] {
        let d = Deadline::Inherit;
        let Pull::Batch(b) = p.chan.stream_next(stream.stream, after, 2, d).unwrap() else {
            panic!("it goes on");
        };
        let got: Vec<_> = b.iter().map(|e| e.position()).collect();
        assert_eq!(got, want, "after {after}");
    }
    p.faults([Fault::Blind]);
    let e = p
        .chan
        .stream_ready(stream.stream, Deadline::Inherit)
        .unwrap_err();
    assert!(matches!(e.error, RpcError::Malformed(_)));
}
