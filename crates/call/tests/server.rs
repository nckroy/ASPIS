// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's runtime (ADR 0064; ADR 0066; ADR 0071; ADR 0072; docs/design/
//! call-language.md): every message from a client gets one answer, in the
//! order of checks the specification gives, and the kernel's own messages
//! get none that the server didn't make.

mod common;
#[path = "common/raw.rs"]
mod raw;

use aspis_call::{
    MAX_MESSAGE,
    accounts::Kind,
    authorize::Objects,
    badge::Badge,
    grants::Groups,
    header::{Answer, Cancel, Info, Message, RequestId},
    ids::{LastSend, Retry, auto_retry},
    limits::{Limits, Served, StartError},
    port::Port,
    protocol::is_protocol,
    server::{Action, Config, Core, Host, Incoming, Issue, LongRoom, Service},
    session::{NotStarted, Object},
    spill::SpillRef,
    stream::BatchWriter,
    streams::{Pulled, Source},
    testing::{
        fixtures::{Ask, COUNTER, EVENT, FAULT, Shop, ask, how, method},
        net::{Came, Ids, LIMITS, Net, T, Tiny, bind_on, bind_with, config, request},
        port::{Cap, EVENTCOUNT, Ledger, MEMORY},
    },
};
use aspis_interfaces::aspis::{
    bind::{grants::v1 as grants, v1 as bind},
    catalog::v1 as catalog,
    kernel::fault::v1 as fault,
};
use common::{Rng, encoded, mutate};
use idl_rt::{
    cap::{CapArg, CapIn, CapRef, CapSink, Indexes, Rights},
    channel::{self, CallOptions, Ctx, Fail, Request, Responder},
    envelope,
    error::{Disposition, LocalError, Outcome, RpcError},
    meta::{CapType, InterfaceMeta, MethodMeta},
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
    wire::{DecodeCx, EncodeCx, Mode, Opened, Writer, decode_all},
};
use raw::{NONE, Raw};

const REFUSED: Outcome = Outcome::Refused;
/// `session_close`.
const CLOSE: u16 = 0xFF04;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// One of the values that name a kernel object of the server's.
const OBJECT: u64 = 5;

fn kernel_badge(value: u64) -> u64 {
    Badge::kernel(value).unwrap().0
}

fn cancel(method: u16, id: RequestId) -> Vec<u8> {
    let info = Info::NONE;
    encoded(|w| Cancel { info, method, id }.encode(w)).unwrap()
}

/// The words of a request with one octet changed.
fn with(mut octets: Vec<u8>, at: usize, v: u8) -> Vec<u8> {
    octets[at] = v;
    octets
}

#[test]
fn every_client_message_is_answered() {
    let mut r = Raw::new(LIMITS);
    let (grant, s) = r.session(1);
    let ran = r.id();
    let body = ask(how::REPLY, 0).octets();
    r.send(s, method::RUN, ran, NONE, ask(how::REPLY, 0), &[]);
    let run = |id, d| request(method::RUN, id, d, &body);
    let past = r.now();
    let mut critical = with(run(r.id(), NONE), 6, 5);
    critical.splice(32..32, [0x81, 0, 0, 0, 0, 0, 0, 0]);
    // What was sent, the method its answer names, and the error in it, or
    // none.
    type Row = (&'static str, Cap, Vec<u8>, u16, Option<&'static str>);
    let table: Vec<Row> = vec![
        ("nothing", s, vec![], 0, Some("malformed")),
        ("a little", s, vec![1, 1, 0, 0, 9], 0, Some("malformed")),
        (
            "a version",
            s,
            with(run(r.id(), 0), 0, 9),
            1,
            Some("protocol_unsupported"),
        ),
        (
            "a type",
            s,
            with(run(r.id(), 0), 1, 0x7F),
            1,
            Some("malformed"),
        ),
        (
            "a flag",
            s,
            with(run(r.id(), 0), 3, 0x80),
            1,
            Some("malformed"),
        ),
        (
            "a length",
            s,
            with(run(r.id(), 0), 6, 1),
            1,
            Some("malformed"),
        ),
        ("an extension", s, critical, 1, Some("malformed")),
        (
            "method 0",
            s,
            request(0, r.id(), 0, &body),
            0,
            Some("malformed"),
        ),
        (
            "a reply",
            s,
            with(run(r.id(), 0), 1, 2),
            1,
            Some("malformed"),
        ),
        (
            "zero ID",
            s,
            run(RequestId::KERNEL, 0),
            1,
            Some("malformed"),
        ),
        ("late", s, run(r.id(), past), 1, Some("overloaded")),
        ("a cancel", s, cancel(1, ran), 1, None),
        ("a cancel of nothing", s, cancel(77, r.id()), 77, None),
        ("a cancel on a grant", grant, cancel(1, r.id()), 1, None),
        ("a call", s, run(r.id(), 0), 1, None),
        ("its replay", s, run(ran, 0), 1, None),
        (
            "a one-way call",
            s,
            request(method::NOTE, r.id(), 0, &body),
            3,
            None,
        ),
        (
            "a conflict",
            s,
            request(method::GIVE, ran, 0, &body),
            5,
            Some("request_id_conflict"),
        ),
        (
            "no such method",
            s,
            request(99, r.id(), 0, &body),
            99,
            Some("no_such_method"),
        ),
        (
            "a method kept back",
            s,
            request(method::RARE, r.id(), 0, &body),
            11,
            None,
        ),
        (
            "a body cut short",
            s,
            request(1, r.id(), 0, &body[..4]),
            1,
            Some("malformed"),
        ),
        (
            "a body too long",
            s,
            request(1, r.id(), 0, &[0; 80]),
            1,
            Some("malformed"),
        ),
        (
            "a capability that didn't come",
            s,
            with(request(4, r.id(), 0, &body), 37, 1),
            4,
            Some("malformed"),
        ),
        (
            "no such bind method",
            grant,
            request(9, r.id(), 0, &body),
            9,
            Some("no_such_method"),
        ),
        (
            "a bad bind",
            grant,
            request(1, r.id(), 0, &body),
            1,
            Some("malformed"),
        ),
        ("a dup", s, request(0xFF08, r.id(), 0, &[]), 0xFF08, None),
        (
            "a bad dup",
            s,
            request(0xFF08, r.id(), 0, &[1]),
            0xFF08,
            Some("malformed"),
        ),
        (
            "a bad pull",
            s,
            request(0xFF01, r.id(), 0, &[0; 16]),
            0xFF01,
            Some("malformed"),
        ),
        (
            "a pull of nothing",
            s,
            request(0xFF01, r.id(), 0, &[1; 16]),
            0xFF01,
            Some("no_such_stream"),
        ),
        (
            "a close of nothing",
            s,
            request(0xFF02, r.id(), 0, &[1; 4]),
            0xFF02,
            Some("no_such_stream"),
        ),
        (
            "no such protocol method",
            s,
            request(0xFFFF, r.id(), 0, &[]),
            0xFFFF,
            Some("no_such_method"),
        ),
    ];
    for (what, on, octets, method, error) in table {
        let got = r.octets(on, &octets, &[]);
        assert_eq!(got.method, method, "{what}");
        let name = got.error.as_ref().and_then(|e| e.name);
        if what == "a method kept back" {
            assert_eq!(name, None, "{what}: this grant has every group");
            continue;
        }
        assert_eq!(name, error, "{what}");
        if error.is_some() {
            assert_eq!(got.no().1, REFUSED, "{what}");
        }
    }
    // A cancel's answer is empty, whether the request ran or not.
    for id in [ran, r.id()] {
        let got = r.octets(s, &cancel(9, id), &[]);
        assert_eq!(
            (got.answer, got.body),
            (Answer::Reply { stream: false }, vec![])
        );
    }
    let badge = r.desk.badge(s).0;
    let close = request(0xFF04, r.id(), 0, &[]);
    assert!(r.octets(s, &close, &[]).is_reply());
    assert_eq!(r.on_badge(badge, &close).no().0, "session_ended");
}

/// Whatever octets come, on any badge that isn't the kernel's.
#[test]
fn garbage_is_answered_too() {
    let mut r = Raw::new(LIMITS);
    let (grant, s) = r.session(1);
    let blocks = common::blocks();
    let mut all: Vec<Vec<u8>> = common::messages(&blocks)
        .into_iter()
        .map(|(_, m)| encoded(|w| m.encode(w)).unwrap())
        .collect();
    for m in [1, 2, 3, 4, 5, 6, 7, 8, 0xFF01, 0xFF03, 0xFF08] {
        let id = r.id();
        all.push(request(m, id, NONE, &ask(how::REPLY, 1).octets()));
    }
    let mut live = [r.desk.badge(grant).0, r.desk.badge(s).0];
    let start = r.desk.port.slots();
    let mut rng = Rng(7);
    let mut answers = [0; 2];
    for n in 0..20_000 {
        // One of them may have closed the session.
        if !r.net().core.knows(live[1]) {
            let s = r.bind(grant).unwrap();
            live[1] = r.desk.badge(s).0;
        }
        r.pass(500);
        let badge = match rng.below(8) {
            0 => 0,
            1 => live[0],
            2..7 => live[1],
            _ => (1 << 56) | (rng.next() >> 24),
        };
        let mut octets = all[rng.below(all.len())].clone();
        if rng.below(3) > 0 {
            mutate(&mut rng, &mut octets);
        }
        let caps: Vec<Cap> = (0..rng.below(7).saturating_sub(3))
            .map(|_| r.desk.port.object(MEMORY, Rights::READ, false))
            .collect();
        let came = r.net().deliver_raw(badge, &octets, &caps);
        let Came::Answer {
            octets: a,
            caps: given,
            ..
        } = came
        else {
            panic!("{n}: {came:?}");
        };
        let Ok(Message::Response(got)) = Message::decode(&a) else {
            panic!("{n}: no answer: {a:?}");
        };
        let echo = if octets.len() >= 6 {
            u16::from_be_bytes([octets[4], octets[5]])
        } else {
            0
        };
        assert_eq!(got.head.method, echo, "{n}");
        answers[usize::from(got.head.answer == Answer::Error)] += 1;
        for c in given {
            r.desk.port.delete(c);
        }
        for c in caps {
            r.desk.port.client_delete(c);
        }
    }
    assert!(answers.iter().all(|n| *n > 800), "{answers:?}");
    // Its sessions end, and nothing of all that is left.
    r.desk.end_sessions(1);
    r.pass(100_000_000);
    let close = |r: &mut Raw| r.on_badge(0, &[]);
    for _ in 0..40 {
        close(&mut r);
    }
    assert_eq!(r.desk.port.slots(), start - 1);
}

#[test]
fn the_badge_is_checked_before_parsing() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let badge = r.desk.badge(s).0;
    let close = request(0xFF04, r.id(), 0, &[]);
    r.octets(s, &close, &[]);
    let mut rng = Rng(3);
    for n in 0..80 {
        let mut octets: Vec<u8> = (0..n).map(|_| rng.below(256) as u8).collect();
        if n > 0 {
            octets[0] = 0xEE;
        }
        // Of a session that ended, of no kind, and of one that never was.
        for (b, why) in [
            (badge, SessionEnd::CLOSED),
            (0, SessionEnd::UNKNOWN),
            (u64::MAX, SessionEnd::UNKNOWN),
            (badge + 1, SessionEnd::UNKNOWN),
        ] {
            let got = r.on_badge(b, &octets);
            assert_eq!(got.no(), ("session_ended", REFUSED), "{n} {b:x}");
            assert_eq!(got.error().reason, Some(why), "{n} {b:x}");
            let echo = octets.get(4..6);
            assert_eq!(got.method.to_be_bytes(), echo.unwrap_or(&[0; 2]), "{n}");
            assert!(!r.net().core.knows(b));
        }
    }
}

#[test]
fn the_runtime_answers_with_error_to() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let whole = request(0x0B0C, r.id(), 0, &[]);
    for n in 0..=whole.len() {
        let got = r.octets(s, &whole[..n], &[]);
        let named = if n < 6 { 0 } else { 0x0B0C };
        assert_eq!((got.answer, got.method), (Answer::Error, named), "{n}");
        assert!(!got.replayed && got.caps.is_empty());
    }
}

#[test]
fn a_late_request_never_runs_and_is_overloaded_dont_retry() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let now = r.now();
    let run = r.id();
    r.send(s, method::RUN, run, now + 1, ask(how::REPLY, 0), &[]);
    assert_eq!(r.total(), 1);
    r.pass(1);
    let entries = r.net().core.cache().len();
    // Whichever method, and one that ran too: a valid retry comes before.
    for (id, m) in [
        (run, method::RUN),
        (r.id(), method::RUN),
        (r.id(), method::PEEK),
        (r.id(), method::NOTE),
        (r.id(), 0xFF08),
        (r.id(), 99),
    ] {
        for d in [now + 1, now, 1] {
            let got = r.send(s, m, id, d, ask(how::REPLY, 0), &[]);
            assert_eq!(got.no(), ("overloaded", REFUSED));
            assert_eq!(got.error().disposition, Disposition::NONE);
            assert_eq!(got.error().retry_after, None);
        }
    }
    assert_eq!(r.total(), 1);
    assert_eq!(r.net().core.cache().len(), entries);
}

#[test]
fn a_zero_id_is_malformed_except_from_the_kernel() {
    let mut r = Raw::new(LIMITS);
    let (grant, s) = r.session(1);
    // A client may make its session the handler of its own faults. The
    // kernel then sends them on the session's badge.
    let site = kmsg::Site {
        pc: 0x1000,
        esr: 0x5600_0000,
        far: None,
    };
    let mut buf = [0; kmsg::MAX_LEN];
    let n = kmsg::fault(&site, &kmsg::Fault::UnknownSyscall { number: 9 }, &mut buf);
    for on in [s, grant] {
        assert_eq!(r.octets(on, &buf[..n], &[]).no().0, "malformed");
        let zero = request(method::RUN, RequestId::KERNEL, 0, &ask(0, 0).octets());
        assert_eq!(r.octets(on, &zero, &[]).no().0, "malformed");
    }
    assert_eq!(r.total(), 0);
    let mut net = r.net();
    assert!(net.shop.told.is_empty());
    let zero = request(FAULT, RequestId::KERNEL, 0, &[0; 8]);
    let came = net.deliver_raw(kernel_badge(OBJECT), &zero, &[]);
    assert_eq!(came, Came::Hold { stall: false });
    assert_eq!(net.shop.told, [(OBJECT, FAULT)]);
}

#[test]
fn an_unknown_fault_kind_stays_unanswered() {
    let mut net = Net::start(LIMITS);
    let kernel = |m: u16| request(m, RequestId::KERNEL, 0, &[0; 8]);
    let b = kernel_badge(OBJECT);
    // A method the interface doesn't have, octets that are no request, and
    // an object that nobody registered. None is answered, or counted as a
    // client's.
    let mut reply = kernel(FAULT);
    reply[1] = 2;
    for (n, (badge, octets)) in [
        (b, kernel(77)),
        (b, vec![0xFF; 9]),
        (kernel_badge(500), kernel(FAULT)),
        (b, reply),
        (b, request(FAULT, RequestId::KERNEL, 0, &[])),
        (b, kernel(FAULT)),
    ]
    .into_iter()
    .enumerate()
    {
        let came = net.deliver_raw(badge, &octets, &[]);
        // Two reply objects are spare: the third message holds the last.
        assert_eq!(came, Came::Hold { stall: n >= 2 }, "{n}");
        assert_eq!(usize::from(net.core.held()), n + 1);
    }
    // One is answered at last, so there is one to receive with.
    for left in [5, 4, 3, 2] {
        net.core.released_held();
        assert_eq!(net.core.held(), left);
    }
    // What the server does answer holds nothing, and neither does an event,
    // which waits for no answer.
    net.shop.thaws = true;
    let Came::Answer {
        octets,
        caps,
        confirm,
    } = net.deliver_raw(b, &kernel(FAULT), &[])
    else {
        panic!("the handler answered");
    };
    let Ok(Message::Response(r)) = Message::decode(&octets) else {
        panic!("{octets:?}");
    };
    assert_eq!((r.head.method, r.body.inline()), (FAULT, &[1][..]));
    assert_eq!((caps, confirm), (vec![], None));
    let one_way = kernel(EVENT);
    assert_eq!(net.deliver_raw(b, &one_way, &[]), Came::Nothing);
    assert_eq!(net.core.held(), 2);
}

#[test]
fn a_server_of_faults_needs_spare_replies() {
    let mut c = config(Limits {
        spare_replies: 0,
        ..LIMITS
    });
    assert!(Tiny::start(&c, aspis_call::authorize::Bootstrap).is_ok());
    c.takes_faults = true;
    let e = Tiny::start(&c, aspis_call::authorize::Bootstrap).unwrap_err();
    assert_eq!(e, NotStarted::Limits(StartError::FaultsWithoutSpares));
}

/// The kernel's own messages, through the bindings of the interface it
/// speaks.
#[test]
fn the_kernels_faults_reach_a_generated_server() {
    #[derive(Default)]
    struct Handler {
        seen: Vec<u64>,
    }
    macro_rules! resumes {
        ($($m:ident)*) => { $(
            fn $m<'a>(
                &'a mut self,
                _: &Ctx<'a, Cap>,
                _: fault::methods::$m::Request<'a>,
            ) -> Option<fault::methods::$m::Reply<'a>> {
                Some(fault::methods::$m::Reply { unknown_: u() })
            }
        )* };
    }
    impl fault::Server for Handler {
        type Cap = Cap;
        fn unknown_syscall<'a>(
            &'a mut self,
            _: &Ctx<'a, Cap>,
            req: fault::methods::unknown_syscall::Request<'a>,
        ) -> Option<fault::methods::unknown_syscall::Reply<'a>> {
            self.seen.push(req.number);
            (req.number != 13).then(|| fault::methods::unknown_syscall::Reply { unknown_: u() })
        }
        resumes!(capability unmapped page_unavailable page_deadline memory
            user_exception timeout context_withdrawn debug);
    }
    struct Pager(Handler, Ledger);
    impl aspis_call::streams::Source for Pager {
        fn pull(
            &mut self,
            _: u64,
            _: u64,
            _: &mut aspis_call::stream::BatchWriter<'_>,
        ) -> aspis_call::streams::Pulled {
            unreachable!("it has no streams")
        }
        fn ended(&mut self, _: u64) {}
    }
    impl Service<Cap> for Pager {
        fn objects(&self) -> &dyn aspis_call::authorize::Objects {
            &self.1
        }
        fn dispatch(
            &mut self,
            _: &mut dyn aspis_call::server::Host<Cap>,
            _: u8,
            _: Request<'_, Cap>,
            _: &mut dyn Responder<Cap = Cap>,
        ) {
            unreachable!("nobody has a session")
        }
        fn kernel_interface(&self, value: u64) -> Option<&'static InterfaceMeta> {
            (value == OBJECT).then_some(&fault::META)
        }
        fn kernel(&mut self, _: u64, req: Request<'_, Cap>, resp: &mut dyn Responder<Cap = Cap>) {
            fault::dispatch(&mut self.0, req, resp);
        }
    }

    let port = Ledger::new();
    let mut core: Tiny = Core::start(&config(LIMITS), aspis_call::authorize::Bootstrap).unwrap();
    let mut svc = Pager(Handler::default(), port.clone());
    let site = kmsg::Site {
        pc: 0x1000,
        esr: 0x5600_0000,
        far: Some(3),
    };
    let mut answer = [0; 8192];
    for number in [12, 13] {
        let mut buf = [0; kmsg::MAX_LEN];
        let n = kmsg::fault(&site, &kmsg::Fault::UnknownSyscall { number }, &mut buf);
        let m = Incoming {
            badge: kernel_badge(OBJECT),
            octets: &buf[..n],
            caps: &[],
            long: LongRoom::none(),
        };
        let got = core.on_message(&mut svc, &port, m, &mut answer);
        match got {
            Action::Answer(a) => {
                assert_eq!(number, 12);
                let Ok(Message::Response(r)) = Message::decode(a.octets) else {
                    panic!("{:?}", a.octets);
                };
                assert_eq!(Some(r.head.method), kmsg::method_of(&buf[..n]));
                assert!(matches!(r.head.answer, Answer::Reply { .. }));
            }
            got => {
                assert_eq!(number, 13);
                assert_eq!(got, Action::Hold { stall: false });
            }
        }
    }
    assert_eq!(svc.0.seen, [12, 13]);
}

// ---- Capabilities -----------------------------------------------------------

/// One of each kind that `take` wants, held by the client.
fn args(r: &mut Raw, s: Cap) -> [Cap; 3] {
    let object = r.desk.port.object(MEMORY, Rights::READ, false);
    [s, object, r.desk.port.foreign(false)]
}

const TAKE: Ask = Ask {
    how: how::REPLY,
    n: 0,
    caps: 3,
};

/// [`Net`] stops when a receive slot is still full after an answer.
#[test]
fn a_malformed_request_with_three_slots_deletes_all_three() {
    let mut r = Raw::new(LIMITS);
    let (grant, s) = r.session(1);
    let slots = r.desk.port.slots();
    let port = r.desk.port.clone();
    let three: Vec<Cap> = (0..3)
        .map(|_| port.object(EVENTCOUNT, Rights::READ, false))
        .collect();
    let id = r.id();
    let good = request(method::TAKE, id, 0, &TAKE.octets());
    for (on, octets) in [
        (s, vec![]),
        (s, with(good.clone(), 0, 9)),
        // Named, but not all of the right kind.
        (s, good.clone()),
        // Two that no parameter names.
        (s, with(good.clone(), 37, 1)),
        (s, cancel(1, id)),
        (s, request(0xFF08, id, 0, &[])),
        (grant, good.clone()),
        (s, request(method::TAKE, id, 1, &TAKE.octets())),
    ] {
        let got = r.octets(on, &octets, &three);
        assert!(got.error.is_some(), "{octets:?}");
        assert_eq!(port.slots(), slots);
        assert_eq!(port.received(), 0);
    }
    let dead = r.desk.badge(s).0;
    let close = request(0xFF04, r.id(), 0, &[]);
    r.octets(s, &close, &[]);
    let after = port.slots();
    let came = r.net().deliver_raw(dead, &good, &three);
    assert_eq!(r.read(came).no().0, "session_ended");
    assert_eq!((port.slots(), port.received()), (after, 0));
}

/// A method keeps a capability by moving it out of its receive slot, and
/// what it leaves is deleted.
#[test]
fn a_method_may_keep_what_it_was_given() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    let args = args(&mut r, s);
    let id = r.id();
    r.send(s, method::TAKE, id, 0, TAKE, &args).told();
    assert_eq!(r.desk.port.slots(), slots);
    r.net().shop.keeps = true;
    // A replay brings copies again, and keeps none of them.
    r.send(s, method::TAKE, id, 0, TAKE, &args).told();
    assert_eq!(r.desk.port.slots(), slots);
    let id = r.id();
    r.send(s, method::TAKE, id, 0, TAKE, &args).told();
    assert_eq!(r.desk.port.slots(), slots + 2);
    let kept = r.net().shop.kept.clone();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|c| r.desk.port.rights(*c).is_some()));
}

#[test]
fn an_own_badge_argument_is_looked_up() {
    let mut r = Raw::new(LIMITS);
    let (grant, s) = r.session(1);
    let mut p = r.desk.process(&Ids::new(9), grant);
    let older = bind_on(&mut p, 2).unwrap();
    let minter = r.net().minter;
    let object = CapIn::Slot(());
    let own = |r: &Raw, c: Cap| CapIn::Own(r.desk.badge(c).0);
    let ended = {
        let c = r.bind(grant).unwrap();
        let b = own(&r, c);
        let close = request(0xFF04, r.id(), 0, &[]);
        r.octets(c, &close, &[]);
        b
    };
    let (s_, older_, minter_, grant_) =
        (own(&r, s), own(&r, older), own(&r, minter), own(&r, grant));
    let ran = r.total();
    let mut good = 0;
    // The first must be a session of the counter's first major, and the
    // third any session.
    for (first, third, bad) in [
        (s_, s_, None),
        (s_, older_, None),
        (s_, minter_, None),
        (s_, grant_, None),
        (s_, CapIn::Own(0), Some(2)),
        (s_, CapIn::Own(kernel_badge(OBJECT)), Some(2)),
        (s_, ended, Some(2)),
        (s_, object, Some(2)),
        (older_, s_, Some(0)),
        (minter_, s_, Some(0)),
        (grant_, s_, Some(0)),
        (ended, s_, Some(0)),
        (object, s_, Some(0)),
    ] {
        let badge = r.desk.badge(s).0;
        let id = r.id();
        let octets = request(method::TAKE, id, 0, &TAKE.octets());
        let slot = |r: &Raw, c: CapIn<()>| match c {
            CapIn::Own(b) => CapIn::Own(b),
            CapIn::Slot(()) => r
                .desk
                .port
                .arrive(r.desk.port.object(MEMORY, Rights::READ, false)),
        };
        let caps = [slot(&r, first), slot(&r, object), slot(&r, third)];
        let came = r.net().receive(badge, &octets, &caps);
        let got = r.read(came);
        match bad {
            None => {
                got.told();
                good += 1;
            }
            Some(at) => {
                assert_eq!(got.no(), ("capability_rights", REFUSED));
                assert_eq!(got.error().numbers[0], at, "{first:?} {third:?}");
            }
        }
        r.pass(61_000);
    }
    assert_eq!(r.total(), ran + good);
}

#[test]
fn a_retry_whose_argument_ended_is_replayed() {
    let mut r = Raw::new(LIMITS);
    let (grant, s) = r.session(1);
    let given = r.bind(grant).unwrap();
    let id = r.id();
    let one = Ask { caps: 1, ..TAKE };
    let first = r.send(s, method::TAKE, id, 0, one, &[given]);
    let b = r.desk.badge(given).0;
    let close = request(0xFF04, r.id(), 0, &[]);
    r.octets(given, &close, &[]);
    // The kernel still hands the badge over, if the retry was queued.
    let badge = r.desk.badge(s).0;
    let octets = request(method::TAKE, id, 0, &one.octets());
    let came = r.net().receive(badge, &octets, &[CapIn::Own(b)]);
    let again = r.read(came);
    assert!(again.replayed);
    assert_eq!(again.told(), first.told());
    // A new request with it doesn't run.
    let octets = request(method::TAKE, r.id(), 0, &one.octets());
    let came = r.net().receive(badge, &octets, &[CapIn::Own(b)]);
    assert_eq!(r.read(came).no().0, "capability_rights");
    assert_eq!(r.total(), 1);
}

/// A session that a method made and then didn't give is nobody's.
#[test]
fn a_session_that_isnt_given_ends() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    for _ in 0..5 {
        let no = r.ask(s, method::OPEN, how::LATE_FAIL, 0);
        assert_eq!(no.no(), ("own", Outcome::Failed));
        assert_eq!(r.desk.port.slots(), slots);
    }
    let given = r.ask(s, method::OPEN, how::REPLY, 0).caps[0];
    assert!(r.ask(given, method::PEEK, how::REPLY, 0).is_reply());
}

/// Has a client's request run, and its caller gone before the answer came.
fn unheard(r: &mut Raw, on: Cap, octets: &[u8]) {
    let came = r.net().deliver(on, octets, &[]);
    r.net().lose(came);
}

/// How many badges the first grant pays for.
fn badges(r: &Raw) -> u8 {
    let net = r.net();
    let all = net.core.registry();
    let payer = all.payer_of(all.grant_of(1).unwrap());
    all.accounts.held(payer, Kind::Badge)
}

/// A session in an answer that nobody got is kept for as long as the client
/// may ask for the answer again. Then it ends by itself.
#[test]
fn a_session_that_nobody_got_ends_with_its_last_retry() {
    let mut r = Raw::new(LIMITS);
    r.confirms = true;
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    let open = |r: &mut Raw, deadline| {
        let id = r.id();
        let octets = request(method::OPEN, id, deadline, &ask(how::REPLY, 0).octets());
        unheard(r, s, &octets);
        octets
    };
    // The answer is there until a second after the deadline, and with it the
    // session, whoever sends what.
    let end = r.now() + 500;
    open(&mut r, end);
    r.desk.port.set_now(end + T.allowance);
    r.ask(s, method::PEEK, how::REPLY, 0);
    assert_eq!(badges(&r), 2);
    r.pass(1);
    r.ask(s, method::PEEK, how::REPLY, 0);
    assert_eq!((badges(&r), r.desk.port.slots()), (1, slots));

    // One that a retry gets is the client's, for good. A retry that nobody
    // hears of either changes nothing.
    let end = r.now() + 500;
    let octets = open(&mut r, end);
    unheard(&mut r, s, &octets);
    let got = r.octets(s, &octets, &[]);
    assert!(got.replayed);
    r.pass(100 * T.hz);
    for _ in 0..3 {
        assert!(r.ask(got.caps[0], method::PEEK, how::REPLY, 0).is_reply());
    }
    assert_eq!(badges(&r), 2);
    r.octets(
        got.caps[0],
        &request(CLOSE, RequestId([9; 16]), 0, &[]),
        &[],
    );
    assert_eq!((badges(&r), r.desk.port.slots()), (1, slots));

    // Several at once, and then the session that asked goes first: nobody can
    // send its request IDs again.
    let far = r.now() + 50 * T.hz;
    open(&mut r, far);
    open(&mut r, far);
    assert_eq!(badges(&r), 3);
    r.octets(s, &request(CLOSE, RequestId([8; 16]), 0, &[]), &[]);
    assert_eq!(badges(&r), 0);
}

/// A dup's answer isn't kept, so its badge is nobody's at once.
#[test]
fn a_badge_that_nobody_got_ends_with_the_next_message() {
    const DUP: u16 = 0xFF08;
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    for _ in 0..20 {
        let dup = request(DUP, r.id(), 0, &[]);
        unheard(&mut r, s, &dup);
        assert_eq!(badges(&r), 2);
        r.ask(s, method::PEEK, how::REPLY, 0);
        assert_eq!(badges(&r), 1);
    }
    // One that the client has is never taken for it.
    let dup = request(DUP, r.id(), 0, &[]);
    let got = r.octets(s, &dup, &[]);
    unheard(
        &mut r,
        s,
        &request(
            method::PEEK,
            RequestId([7; 16]),
            0,
            &ask(how::REPLY, 0).octets(),
        ),
    );
    r.ask(s, method::PEEK, how::REPLY, 0);
    assert!(r.ask(got.caps[0], method::PEEK, how::REPLY, 0).is_reply());
    assert_eq!(badges(&r), 2);
}

/// A retry's answer that nobody says anything of may have arrived, so its
/// session stays, though the first one was lost.
#[test]
fn a_session_that_somebody_may_have_stays() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let octets = request(method::OPEN, r.id(), 0, &ask(how::REPLY, 0).octets());
    unheard(&mut r, s, &octets);
    let got = r.octets(s, &octets, &[]);
    assert!(got.replayed);
    r.pass(100 * T.hz);
    for _ in 0..3 {
        assert!(r.ask(got.caps[0], method::PEEK, how::REPLY, 0).is_reply());
    }
    assert_eq!(badges(&r), 2);
}

/// A mint's request, by the spawner's hand.
fn mint(id: RequestId, number: u32, deadline: u64) -> Vec<u8> {
    let req = grants::methods::mint::Request {
        number,
        object: None,
        role: None,
        label: "client".into(),
        remote: false,
        unknown_: u(),
    };
    let body = encoded(|w| req.encode(w, &EncodeCx::ANY)).unwrap();
    request(grants::methods::mint::NUMBER, id, deadline, &body)
}

/// Allows all of the counter to a grant.
fn allow(number: u32) -> Vec<u8> {
    let allows = grants::types::Allowed {
        interface: COUNTER.id,
        major: COUNTER.major,
        groups: None,
        unknown_: u(),
    };
    let req = grants::methods::allow::Request {
        number,
        allows,
        unknown_: u(),
    };
    encoded(|w| req.encode(w, &EncodeCx::ANY)).unwrap()
}

/// A grant whose mint nobody got the answer to ends too, and its row and
/// number are free again. No call of the minter's could end it, and there are
/// few rows.
#[test]
fn a_grant_that_nobody_got_ends_with_its_last_retry() {
    let mut r = Raw::new(LIMITS);
    r.confirms = true;
    let minter = r.net().minter;
    let (_, s) = r.session(0);
    let slots = r.desk.port.slots();
    let there = |r: &Raw, n| r.net().core.registry().grant_of(n).is_some();
    // Under many numbers, and under one.
    for n in 0..39 {
        let n = if n < 20 { 1 + n } else { 1 };
        let end = r.now() + 500;
        let octets = mint(r.id(), n, end);
        unheard(&mut r, minter, &octets);
        assert!(there(&r, n));
        // It stays as long as a retry can come.
        r.desk.port.set_now(end + T.allowance);
        r.ask(s, method::PEEK, how::REPLY, 0);
        assert!(there(&r, n));
        r.pass(1);
        r.ask(s, method::PEEK, how::REPLY, 0);
        assert_eq!((there(&r, n), r.desk.port.slots()), (false, slots));
    }
    // One that a retry gets is the client's, and serves for a bind long after.
    let octets = mint(r.id(), 1, 0);
    unheard(&mut r, minter, &octets);
    let grant = r.octets(minter, &octets, &[]).caps[0];
    r.pass(100 * T.hz);
    r.ask(s, method::PEEK, how::REPLY, 0);
    assert_eq!(
        r.bind(grant),
        Err("no_such_object"),
        "it allows nothing yet"
    );

    // As many as there are rows, and then the badge that asked goes.
    let dup = request(0xFF08, r.id(), 0, &[]);
    let other = r.octets(minter, &dup, &[]).caps[0];
    let octets = mint(r.id(), 3, 0);
    unheard(&mut r, other, &octets);
    let octets = mint(r.id(), 4, 0);
    assert_eq!(r.octets(minter, &octets, &[]).error().key.code, 4, "no row");
    let close = request(CLOSE, r.id(), 0, &[]);
    r.octets(other, &close, &[]);
    assert_eq!((there(&r, 1), there(&r, 3)), (true, false));

    // One that is allowed something is known to whoever minted it, though the
    // capability is lost.
    let octets = mint(r.id(), 2, 0);
    unheard(&mut r, minter, &octets);
    let body = allow(2);
    let req = request(grants::methods::allow::NUMBER, r.id(), 0, &body);
    assert!(r.octets(minter, &req, &[]).is_reply());
    r.pass(100 * T.hz);
    r.ask(s, method::PEEK, how::REPLY, 0);
    assert!(there(&r, 2));
}

/// The interface with an `open` that is read-only, so that its answer isn't
/// kept.
static UNKEPT: [Served; 1] = [Served {
    meta: &InterfaceMeta {
        methods: &[MethodMeta {
            readonly: true,
            ..COUNTER.methods[5]
        }],
        ..COUNTER
    },
    highest_minor: 1,
}];

/// The answer of a method that may run twice isn't kept, so a session in it is
/// nobody's at once when nobody got it.
#[test]
fn a_session_in_an_answer_that_isnt_kept_ends_with_the_next_message() {
    let port = Ledger::new();
    let c = Config {
        served: &UNKEPT,
        ..config(Limits {
            grants: 2,
            issued: 1,
            ..LIMITS
        })
    };
    let mut core: Tiny = Core::start(&c, aspis_call::authorize::Bootstrap).unwrap();
    let mut shop = Shop::new(&port);
    let payer = core.open_account().unwrap();
    let session = Issue {
        served: 0,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "a job",
    };
    let badge = core.issue(payer, session, &port).unwrap().badge.0;
    let mut buf = [0; 1024];
    for n in 1..30 {
        let octets = request(
            method::OPEN,
            RequestId([n; 16]),
            0,
            &ask(how::REPLY, 0).octets(),
        );
        let m = Incoming {
            badge,
            octets: &octets,
            caps: &[],
            long: LongRoom::none(),
        };
        let Action::Answer(a) = core.on_message(&mut shop, &port, m, &mut buf) else {
            panic!("a client's message");
        };
        assert_eq!(a.confirm, None);
        let caps: Vec<Cap> = a.caps.into_iter().flatten().collect();
        assert_eq!(caps.len(), 1, "call {n}");
        port.delete(caps[0]);
        core.unheard(None);
        // The first session, and the one that the last call lost.
        assert_eq!(core.registry().accounts.held(payer, Kind::Badge), 2);
    }
}

// ---- Which method, and on what ----------------------------------------------

#[test]
fn protocol_methods_on_a_grant_are_no_such_method() {
    let mut r = Raw::new(LIMITS);
    let (grant, _) = r.session(1);
    for m in [
        0xFF00, 0xFF01, 0xFF02, 0xFF03, 0xFF04, 0xFF08, 0xFF09, 0xFFFF,
    ] {
        assert!(is_protocol(m));
        let got = r.ask(grant, m, how::REPLY, 0);
        assert_eq!(got.no(), ("no_such_method", REFUSED), "{m:x}");
        assert_eq!(got.error().numbers[0], m.into());
    }
}

/// Those that a network server speaks for its remote clients, and those
/// that nobody does.
#[test]
fn network_only_protocol_methods_are_no_such_method_on_ipc() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let real = [0xFF01, 0xFF02, 0xFF03, 0xFF04, 0xFF08, 0xFF09];
    for m in (0xFF00..=0xFFFF).filter(|m| !real.contains(m)) {
        let got = r.ask(s, m, how::REPLY, 0);
        assert_eq!(got.no(), ("no_such_method", REFUSED), "{m:x}");
        assert_eq!(got.error().numbers, [m.into(), 1]);
    }
}

#[test]
fn a_session_has_the_methods_that_it_was_bound_for() {
    let mut r = Raw::new(LIMITS);
    // A grant of one group of the two.
    let groups = ["all".into()];
    let grant = r.desk.grant(1, Some(&groups));
    assert_eq!(r.bind(grant), Err("no_such_object"), "it asks for both");
    let mut p = r.desk.process(&Ids::new(9), grant);
    let opts = CallOptions::default();
    let mut bind = |major| bind_with(&mut p, major, Some(&groups), &opts).unwrap();
    let (s, older) = (bind(1), bind(2));
    assert!(r.ask(s, method::LATER, how::REPLY, 0).is_reply());
    let no = r.ask(s, method::RARE, how::REPLY, 0);
    assert_eq!(no.no(), ("method_not_granted", REFUSED));
    // The other major is at its first minor.
    let no = r.ask(older, method::LATER, how::REPLY, 0);
    assert_eq!(no.no(), ("no_such_method", REFUSED));
    assert_eq!(no.error().numbers, [method::LATER.into(), 0]);
    assert_eq!(r.total(), 1);
}

// ---- Long bodies ------------------------------------------------------------

/// A request whose body is in a memory object.
fn spill(method: u16, id: RequestId, at: SpillRef) -> Vec<u8> {
    let mut m = with(request(method, id, 0, &[]), 3, 1);
    m.extend(encoded(|w| at.encode(w)).unwrap());
    m
}

#[test]
fn a_spilled_body_is_read_where_it_is() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let port = r.desk.port.clone();
    let body = ask(how::REPLY, 0).octets();
    let mut inside = vec![0xEE; 100];
    inside.extend(&body);
    inside.extend([0xEE; 100]);
    let at = |offset, length: usize| SpillRef {
        offset,
        length: length as u64,
    };
    let good = port.new_body(&inside, false);
    // Its sender may write it still. Only the server's own copy is read, so
    // that is its sender's affair.
    let mutable = port.new_memory(&inside, Rights::READ, false);
    let n = body.len();
    for (name, object, at, error) in [
        ("inside", good, at(100, n), None),
        (
            "past its end",
            good,
            at(200 + n as u64, 1),
            Some("malformed"),
        ),
        ("across its end", good, at(100, 200), Some("malformed")),
        ("far away", good, at(u64::MAX - 3, 3), Some("malformed")),
        ("mutable", mutable, at(100, n), None),
        ("one octet more", good, at(100, n + 1), Some("malformed")),
    ] {
        let id = r.id();
        let got = r.octets(s, &spill(method::STORE, id, at), &[object]);
        assert_eq!(got.error.and_then(|e| e.name), error, "{name}");
    }
    assert_eq!(port.copies(), 6);
    // Without its object, or with a second one that nothing names.
    let id = r.id();
    let m = spill(method::STORE, id, at(100, n));
    for caps in [vec![], vec![good, good]] {
        assert_eq!(r.octets(s, &m, &caps).no().0, "malformed");
    }
    // A part of the body, none of it, and more than it.
    for len in [0, n - 1, n + 1] {
        let id = r.id();
        let octets = spill(method::STORE, id, at(100, len));
        assert_eq!(r.octets(s, &octets, &[good]).no().0, "malformed", "{len}");
    }
    assert_eq!(r.total(), 2);
    // A message that names more than any may hold.
    let over = at(0, MAX_MESSAGE as usize);
    let got = r.octets(s, &spill(method::STORE, id, over), &[good]);
    assert_eq!(got.no().0, "too_large");
}

// ---- Sessions that no bind makes --------------------------------------------

#[test]
fn an_issued_session_is_paid_for_by_its_own_account() {
    let port = Ledger::new();
    let limits = Limits {
        grants: 2,
        issued: 1,
        ..LIMITS
    };
    let mut core: Tiny = Core::start(&config(limits), aspis_call::authorize::Bootstrap).unwrap();
    let mut shop = Shop::new(&port);
    let slots = port.slots();
    let payer = core.open_account().unwrap();
    assert_eq!(core.open_account(), None);
    let session = Issue {
        served: 0,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "a job",
    };
    let mut badges = Vec::new();
    while let Ok(s) = core.issue(payer, session, &port) {
        badges.push(port.badge(s.cap).unwrap().0);
        port.delete(s.cap);
    }
    assert_eq!(badges.len(), 8);
    let mut buf = [0; 1024];
    let mut ask_one = |core: &mut Tiny, shop: &mut Shop, badge| {
        let octets = request(method::RUN, RequestId([7; 16]), 0, &ask(0, 0).octets());
        let m = Incoming {
            badge,
            octets: &octets,
            caps: &[],
            long: LongRoom::none(),
        };
        let Action::Answer(a) = core.on_message(shop, &port, m, &mut buf) else {
            panic!("a client's message");
        };
        raw::Got::read(a.octets, vec![], None)
    };
    for b in &badges {
        ask_one(&mut core, &mut shop, *b).told();
    }
    assert_eq!(core.cache().len().0, 8);
    // They end by their object too, with their answers, and make room for more.
    let one = Object::Unnamed;
    assert_eq!(
        core.end_sessions_on(&Object::Local(1), 0, &mut shop, &port),
        0
    );
    assert_eq!(core.end_sessions_on(&one, 1, &mut shop, &port), 0);
    assert_eq!(core.cache().len().0, 8);
    assert_eq!(core.end_sessions_on(&one, 0, &mut shop, &port), 8);
    assert!(core.cache().is_empty());
    assert_eq!(port.slots(), slots);
    for _ in 0..8 {
        let s = core.issue(payer, session, &port).unwrap();
        badges.push(port.badge(s.cap).unwrap().0);
        port.delete(s.cap);
    }
    for b in &badges[8..] {
        ask_one(&mut core, &mut shop, *b).told();
    }
    assert_eq!(core.end_sessions_of(payer, &mut shop, &port), 8);
    assert!(core.cache().is_empty());
    assert_eq!(port.slots(), slots);
    for b in badges {
        assert_eq!(ask_one(&mut core, &mut shop, b).no().0, "session_ended");
    }
    assert_eq!(core.end_grant(1, &mut shop, &port), None);
}

/// The catalog at 1.0, served by a build whose bindings know 1.1.
static EARLY: [Served; 1] = [Served {
    meta: &catalog::META,
    highest_minor: 0,
}];

/// A server of [`EARLY`], which counts what runs.
struct Catalog {
    port: Ledger,
    ran: u32,
}

impl Source for Catalog {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        panic!("it opens no stream")
    }
    fn ended(&mut self, _: u64) {}
}

impl Service<Cap> for Catalog {
    fn objects(&self) -> &dyn Objects {
        &self.port
    }
    fn dispatch(
        &mut self,
        _: &mut dyn Host<Cap>,
        _: u8,
        req: Request<'_, Cap>,
        resp: &mut dyn Responder<Cap = Cap>,
    ) {
        catalog::dispatch(self, req, resp);
    }
}

impl catalog::Server for Catalog {
    type Cap = Cap;

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: catalog::methods::list::Request<'a>,
    ) -> Result<catalog::methods::list::Reply<'a>, Fail<'a, catalog::errors::Error<'a>>> {
        panic!("nothing lists")
    }

    fn watch<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: catalog::methods::watch::Request<'a>,
    ) -> Result<Opened<catalog::methods::watch::Reply<'a>>, Fail<'a, catalog::errors::Error<'a>>>
    {
        panic!("nothing watches")
    }

    fn register<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: catalog::methods::register::Request<'a>,
    ) -> Result<catalog::methods::register::Reply<'a>, Fail<'a, catalog::errors::Error<'a>>> {
        self.ran += 1;
        Ok(catalog::methods::register::Reply {
            result: 77,
            unknown_: u(),
        })
    }
}

/// A body whose empty tail gets one field, with a tag that no minor has.
fn with_field(mut body: Vec<u8>, tag: u16) -> Vec<u8> {
    let count = body.split_off(body.len() - 4);
    assert_eq!(count, [0; 4], "an empty tail");
    body.extend([0, 0, 0, 1]);
    body.extend(tag.to_be_bytes());
    body.extend([0, 0, 0, 1, 0]);
    body
}

/// Every capability that no bind made speaks its server's highest minor
/// (ADR 0072, rule 1; ADR 0065, rule 11): a session the server issued, its
/// grant minter and a bind capability. A field newer than that is refused,
/// with nothing run and nothing kept, whether the server's bindings know the
/// field or not. The same request without it runs.
#[test]
fn a_capability_no_bind_made_refuses_a_newer_field() {
    let port = Ledger::new();
    let limits = Limits {
        grants: 2,
        issued: 1,
        ..LIMITS
    };
    let config = Config {
        served: &EARLY,
        ..config(limits)
    };
    let mut core: Tiny = Core::start(&config, aspis_call::authorize::Bootstrap).unwrap();
    let mut svc = Catalog {
        port: port.clone(),
        ran: 0,
    };
    let definition = port.new_body(b"an interface", false);
    let send = |core: &mut Tiny, svc: &mut Catalog, badge, method, id, body: &[u8], caps| {
        let caps: Vec<_> = if caps {
            vec![port.arrive(definition)]
        } else {
            vec![]
        };
        let octets = request(method, RequestId([id; 16]), 0, body);
        let m = Incoming {
            badge,
            octets: &octets,
            caps: &caps,
            long: LongRoom::none(),
        };
        let mut buf = [0; 1024];
        let Action::Answer(a) = core.on_message(svc, &port, m, &mut buf) else {
            panic!("a client's message");
        };
        port.delete_received();
        let given = a.caps.into_iter().flatten().map(|c| port.send(c)).collect();
        raw::Got::read(a.octets, given, None)
    };
    // The tags that a `field_too_new` names. Nothing else is one.
    let too_new = |got: &raw::Got| {
        assert_eq!(got.no(), ("field_too_new", REFUSED));
        let detail = envelope::decode(&got.body).unwrap().detail;
        let mut cx = DecodeCx::new(0, Mode::Tolerant, 0);
        let d = decode_all(detail, &mut cx, detail::FieldTooNew::decode).unwrap();
        d.tags.iter().collect::<Vec<_>>()
    };

    // A session that the server issued. `dry_run` came with 1.1, which the
    // server's bindings know, and tag 9 with no minor at all.
    let payer = core.open_account().unwrap();
    let session = Issue {
        served: 0,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "a route",
    };
    let made = core.issue(payer, session, &port).unwrap();
    let s = core.registry().session(made.session).unwrap();
    assert_eq!(s.minor, EARLY[0].highest_minor);
    let register = |dry_run| {
        let req = catalog::methods::register::Request {
            definition: CapRef(0),
            length: 12,
            proof: "signed".into(),
            dry_run,
            unknown_: u(),
        };
        encoded(|w| req.encode(w, &EncodeCx::ANY, &mut Indexes::default())).unwrap()
    };
    let of = catalog::methods::register::NUMBER;
    let badge = made.badge.0;
    let got = send(
        &mut core,
        &mut svc,
        badge,
        of,
        1,
        &register(Some(true)),
        true,
    );
    assert_eq!(too_new(&got), [4]);
    let odd = with_field(register(None), 9);
    let got = send(&mut core, &mut svc, badge, of, 1, &odd, true);
    assert_eq!(too_new(&got), [9]);
    assert_eq!(svc.ran, 0);
    assert!(core.cache().is_empty());
    let got = send(&mut core, &mut svc, badge, of, 1, &register(None), true);
    assert!(got.is_reply(), "{got:?}");
    assert_eq!(svc.ran, 1);

    // The grant minter.
    let minting = grants::methods::mint::NUMBER;
    let allowing = grants::methods::allow::NUMBER;
    let minter = core.issue_minter(&port).unwrap().badge.0;
    let mint = grants::methods::mint::Request {
        number: 1,
        object: None,
        role: None,
        label: "client".into(),
        remote: false,
        unknown_: u(),
    };
    let mint = encoded(|w| mint.encode(w, &EncodeCx::ANY)).unwrap();
    let newer = with_field(mint.clone(), 9);
    let got = send(&mut core, &mut svc, minter, minting, 2, &newer, false);
    assert_eq!(too_new(&got), [9]);
    assert_eq!(core.registry().grant_of(1), None);
    let got = send(&mut core, &mut svc, minter, minting, 2, &mint, false);
    assert!(got.is_reply(), "{got:?}");
    let allow = grants::methods::allow::Request {
        number: 1,
        allows: grants::types::Allowed {
            interface: catalog::ID,
            major: 1,
            groups: None,
            unknown_: u(),
        },
        unknown_: u(),
    };
    let allow = encoded(|w| allow.encode(w, &EncodeCx::ANY)).unwrap();
    let got = send(&mut core, &mut svc, minter, allowing, 3, &allow, false);
    assert!(got.is_reply(), "{got:?}");

    // The grant itself, a bind capability.
    let binding = bind::methods::bind::NUMBER;
    let grant = Badge::grant(1).0;
    let req = bind::methods::bind::Request {
        object: None,
        interface: catalog::ID,
        major: 1,
        minimum_minor: 0,
        groups: None,
        credentials: None,
        label: "client".into(),
        unknown_: u(),
    };
    let req = encoded(|w| req.encode(w, &EncodeCx::ANY)).unwrap();
    let newer = with_field(req.clone(), 9);
    let slots = port.slots();
    let got = send(&mut core, &mut svc, grant, binding, 4, &newer, false);
    assert_eq!(too_new(&got), [9]);
    assert_eq!(port.slots(), slots, "no session was made");
    let got = send(&mut core, &mut svc, grant, binding, 4, &req, false);
    assert_eq!(got.caps.len(), 1);
    assert_eq!(svc.ran, 1);
}

/// The counter as if a later minor let its requests spill: no request of the
/// minor served needs grant.
static UNSPILLED: InterfaceMeta = InterfaceMeta {
    grant_since: Some(2),
    minor: 2,
    ..COUNTER
};

/// A newer field that makes a request spill isn't told apart from a mistake
/// (ADR 0072, rule 1). The capability has no grant right, so the kernel
/// leaves the body's memory object behind, and the server has no body to
/// read. The request is refused, and nothing runs.
#[test]
fn a_newer_field_that_spills_is_malformed_where_grant_is_newer() {
    let port = Ledger::new();
    let limits = Limits {
        grants: 2,
        issued: 1,
        ..LIMITS
    };
    static SERVED: [Served; 1] = [Served {
        meta: &UNSPILLED,
        highest_minor: 1,
    }];
    let config = Config {
        served: &SERVED,
        ..config(limits)
    };
    let mut core: Tiny = Core::start(&config, aspis_call::authorize::Bootstrap).unwrap();
    let mut shop = Shop::new(&port);
    let payer = core.open_account().unwrap();
    let session = Issue {
        served: 0,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "a route",
    };
    let issued = core.issue(payer, session, &port).unwrap();
    let minter = core.issue_minter(&port).unwrap();
    let mut send = |shop: &mut Shop, badge, octets: &[u8]| {
        let m = Incoming {
            badge,
            octets,
            caps: &[],
            long: LongRoom::none(),
        };
        let mut buf = [0; 1024];
        let Action::Answer(a) = core.on_message(shop, &port, m, &mut buf) else {
            panic!("a client's message");
        };
        let given = a.caps.into_iter().flatten().map(|c| port.send(c)).collect();
        raw::Got::read(a.octets, given, None)
    };
    // The minter, and a bind capability that it mints.
    let mint = grants::methods::mint::Request {
        number: 1,
        object: None,
        role: None,
        label: "client".into(),
        remote: false,
        unknown_: u(),
    };
    let mint = encoded(|w| mint.encode(w, &EncodeCx::ANY)).unwrap();
    let minting = grants::methods::mint::NUMBER;
    let octets = request(minting, RequestId([1; 16]), 0, &mint);
    let grant = send(&mut shop, minter.badge.0, &octets).caps[0];

    let long = SpillRef {
        offset: 0,
        length: 2000,
    };
    let slots = port.slots();
    for (name, cap, method) in [
        ("a session", issued.cap, method::RUN),
        ("a session, by a newer method", issued.cap, 99),
        ("the minter", minter.cap, minting),
        ("a bind capability", grant, bind::methods::bind::NUMBER),
    ] {
        let rights = port.rights(cap).unwrap();
        assert!(!rights.contains(Rights::GRANT), "{name}");
        let badge = port.badge(cap).unwrap().0;
        let octets = spill(method, RequestId([2; 16]), long);
        let got = send(&mut shop, badge, &octets);
        assert_eq!(got.no(), ("malformed", REFUSED), "{name}");
        assert_eq!(port.slots(), slots, "{name}");
    }
    assert_eq!(shop.total, 0);
    // The session still serves a request that fits, with the same ID.
    let body = ask(how::REPLY, 0).octets();
    let octets = request(method::RUN, RequestId([2; 16]), 0, &body);
    send(&mut shop, issued.badge.0, &octets).told();
}

/// Whatever stops the answer of a method that ran, even another server's
/// "refused, retry later", the client hears that the method failed, and its
/// runtime doesn't send the call again.
#[test]
fn what_ran_is_never_refused() {
    let overloaded = || RpcError::Overloaded(detail::Overloaded { unknown_: u() });
    // `give`'s three capabilities, then a copy of each for the cache. `big`'s
    // memory object, then its copy.
    for (method, n, makes) in [(method::GIVE, 3, 6), (method::BIG, 3000, 2)] {
        for room in 0..=makes {
            let mut r = Raw::new(LIMITS);
            let (_, s) = r.session(1);
            let port = r.desk.port.clone();
            let slots = port.slots();
            port.refuse_with(LocalError {
                outcome: REFUSED,
                error: overloaded(),
            });
            port.leave_room(Some(room));
            let id = r.id();
            let got = r.send(s, method, id, NONE, ask(how::REPLY, n), &[]);
            assert_eq!(r.total(), 1);
            assert_eq!(got.is_reply(), room == makes);
            port.leave_room(None);
            if room < makes {
                let e = got.error();
                assert_eq!(got.no(), ("overloaded", Outcome::Failed));
                let last = LastSend::Error {
                    outcome: e.outcome,
                    disposition: e.disposition,
                    key: overloaded().key(),
                    retry_after: e.retry_after,
                };
                assert_eq!(auto_retry(method, 0, &last, 0, 100), Retry::No);
                assert_eq!(port.slots(), slots, "{method} with room for {room}");
                let (dups, closed) = port.foreign_calls();
                assert_eq!(dups, closed, "a badge that nobody got is closed");
            }
            // The answer is kept.
            let again = r.send(s, method, id, NONE, ask(how::REPLY, n), &[]);
            assert!(again.replayed);
            assert_eq!(again.octets[4..], got.octets[4..]);
            assert_eq!(r.total(), 1);
        }
    }
}

/// A server whose reply gives up a session, its own or another server's, and
/// gives a copy of an object and of another server's session, in a body of
/// `len` octets.
struct Giver {
    port: Ledger,
    memory: Cap,
    elsewhere: Cap,
    /// Whether the session that it gives up is its own.
    own: bool,
    len: usize,
    /// How many times it answers.
    answers: u32,
}

impl Source for Giver {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        panic!("it opens no stream")
    }
    fn ended(&mut self, _: u64) {}
}

impl Service<Cap> for Giver {
    fn objects(&self) -> &dyn Objects {
        &self.port
    }
    fn dispatch(
        &mut self,
        host: &mut dyn Host<Cap>,
        _: u8,
        _: Request<'_, Cap>,
        resp: &mut dyn Responder<Cap = Cap>,
    ) {
        static OBJECT: CapType = CapType {
            interface: MEMORY,
            major: 1,
            minor: 0,
            kernel_object: true,
            rights: Rights::READ,
            immutable: false,
        };
        for _ in 0..self.answers {
            let session = if self.own {
                host.issue(A_SESSION).unwrap()
            } else {
                self.port.foreign(true)
            };
            let gives = [
                (CapArg::Move(session), &CapType::SESSION),
                (CapArg::Share(&self.memory), &OBJECT),
                (CapArg::Share(&self.elsewhere), &CapType::SESSION),
            ];
            let filling = vec![0x5A; self.len];
            channel::reply(
                resp,
                &|w: &mut Writer<'_>, _: &EncodeCx, caps: &mut dyn CapSink<'_, CapArg<'_, Cap>>| {
                    for (c, ty) in &gives {
                        w.u8(caps.put(c, ty)?)?;
                    }
                    w.put(&filling)
                },
            );
        }
    }
}

const A_SESSION: Issue<'static> = Issue {
    served: 0,
    groups: Groups::All,
    object: Object::Unnamed,
    label: "given",
};

/// A reply that isn't sent releases every capability it was to give, each
/// as it came: one that has no room for its body, and the second of a method
/// that answers twice.
#[test]
fn a_reply_that_isnt_sent_releases_its_capabilities() {
    for own in [false, true] {
        // What is left after each: the slots, the badges that the other
        // server still has, and the answer.
        let run = |len, answers, room| {
            let port = Ledger::new();
            let limits = Limits {
                grants: 2,
                issued: 1,
                ..LIMITS
            };
            let mut core: Tiny =
                Core::start(&config(limits), aspis_call::authorize::Bootstrap).unwrap();
            let mut svc = Giver {
                port: port.clone(),
                memory: port.object(MEMORY, Rights::READ, true),
                elsewhere: port.foreign(true),
                own,
                len,
                answers,
            };
            let payer = core.open_account().unwrap();
            let on = core.issue(payer, A_SESSION, &port).unwrap();
            let slots = port.slots();
            port.leave_room(room);
            let body = ask(how::REPLY, 0).octets();
            let octets = request(method::GIVE, RequestId([1; 16]), 0, &body);
            let m = Incoming {
                badge: on.badge.0,
                octets: &octets,
                caps: &[],
                long: LongRoom::none(),
            };
            let mut buf = [0; 8192];
            let Action::Answer(a) = core.on_message(&mut svc, &port, m, &mut buf) else {
                panic!("a client's message");
            };
            let given: Vec<_> = a.caps.into_iter().flatten().map(|c| port.send(c)).collect();
            let (dups, closed) = port.foreign_calls();
            let got = raw::Got::read(a.octets, given, None);
            (port.slots() - slots, dups - closed, got)
        };
        // The copy, the dup and, of a session of its own, two capabilities can
        // be made. The memory object of the body can't.
        let room = if own { 4 } else { 2 };
        let (slots, left, got) = run(3000, 1, Some(room));
        assert_eq!(got.no(), ("no_memory", Outcome::Failed));
        assert!(got.caps.is_empty());
        assert_eq!((slots, left), (0, 0), "its own: {own}");
        // One answer more leaves nothing more.
        let once = run(8, 1, None);
        let twice = run(8, 2, None);
        assert!(once.2.is_reply() && twice.2.is_reply());
        assert_eq!((once.2.caps.len(), twice.2.caps.len()), (3, 3));
        assert_eq!((twice.0, twice.1), (once.0, once.1), "its own: {own}");
    }
}

/// A session that a method made and its answer doesn't give ends, and its
/// capability's slot is free again, however the answer was lost.
#[test]
fn a_session_not_given_frees_its_slot() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    r.confirms = true;
    let slots = r.desk.port.slots();
    let shared = r.net().core.registry().accounts.clone();
    for _ in 0..5 {
        let got = r.ask(s, method::OPEN, how::LATE_FAIL, 0);
        assert_eq!(got.no(), ("own", Outcome::Failed));
        assert_eq!(r.desk.port.slots(), slots);
    }
    // One that a method made for nothing goes, and the one it gives stays.
    r.net().shop.wastes = 2;
    let got = r.ask(s, method::OPEN, how::REPLY, 0);
    assert_eq!(got.caps.len(), 1);
    assert_eq!(r.desk.port.slots(), slots + 1);
    assert!(r.ask(got.caps[0], method::PEEK, how::REPLY, 0).is_reply());
    let close = r.id();
    r.octets(got.caps[0], &request(CLOSE, close, NONE, &[]), &[]);
    // A fourth, which no reply could give with the others, isn't made.
    r.net().shop.wastes = 3;
    let got = r.ask(s, method::OPEN, how::REPLY, 0);
    assert_eq!(got.no(), ("own", Outcome::Failed));
    assert_eq!(r.desk.port.slots(), slots);
    let net = r.net();
    assert_eq!(net.core.registry().accounts.shared(), shared.shared());
}

/// A retry that came in time gets its answer, wherever in the message the
/// server's thread stalls, and for however long.
#[test]
fn a_stall_never_runs_a_retry_again() {
    let mut stalled = 0;
    for reading in 0..12 {
        let mut r = Raw::new(LIMITS);
        let (_, s) = r.session(1);
        let (id, d) = (r.id(), r.now() + T.hz / 2);
        r.send(s, method::RUN, id, d, ask(how::REPLY, 0), &[]);
        let before = r.now();
        r.desk.port.stall_after(reading, 3 * T.hz);
        let got = r.send(s, method::RUN, id, d, ask(how::REPLY, 0), &[]);
        assert!(got.replayed, "stalled after reading {reading}: {got:?}");
        assert_eq!(r.total(), 1);
        stalled += u32::from(r.now() > before);
    }
    assert!(stalled > 0, "it never stalled");
}
