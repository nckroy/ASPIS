// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Long bodies at a server (docs/design/call-language.md, "Spilling"): who
//! gets which of its buffers and for how long, the checks that come before
//! a long request is copied, and that no method runs whose long answer has
//! no place.

mod common;
#[path = "common/raw.rs"]
mod raw;

use aspis_call::{
    MAX_MESSAGE,
    accounts::{Accounts, Payer},
    badge::Badge,
    header::{Answer, RequestId},
    limits::{Limits, Table, Tables, Timing, check},
    loans::{Loan, MAX_LOANS, pick},
    port::Unread,
    protocol::ProtocolRequest,
    spill::SpillRef,
    stream::{EndReason, StreamBatch, StreamEnd, StreamOpen},
    testing::{
        fixtures::{LONG_ITEM, SERVED, ask, body, call, how, method},
        net::{Chan, Ids, LIMITS, Line, T, bind_with, request},
        port::{Cap, MEMORY},
    },
};
use common::encoded;
use idl_rt::{
    cap::Rights,
    channel::CallOptions,
    error::{Disposition, Outcome},
};
use raw::{Got, NONE, Raw};

const REFUSED: Outcome = Outcome::Refused;
/// Counts of [`T`] in milliseconds, as an error gives them.
const MS: u64 = 1_000_000;
/// How long a buffer with a body of about 1,000 octets is lent for.
const LOAN: u64 = 51;

fn shares(total: u16, floor: u8, max: u8) -> Table {
    Table { total, floor, max }
}

/// A server of [`LIMITS`] with these buffers. It has three client accounts.
fn server(t: Table) -> Raw {
    let r = Raw::new(LIMITS);
    r.net().set_buffers(t);
    r
}

/// Sessions of one grant, each with a badge of its own.
fn sessions(r: &mut Raw, number: u32, n: usize) -> Vec<Cap> {
    let (grant, s) = r.session(number);
    let mut all = vec![s];
    all.extend((1..n).map(|_| r.bind(grant).unwrap()));
    all
}

/// Asks for an answer that fits no message.
fn view(r: &mut Raw, s: Cap) -> Got {
    r.ask(s, method::VIEW, how::REPLY, 1_000)
}

/// The same, which must be answered, in memory.
fn seen(r: &mut Raw, s: Cap) -> (Cap, u8) {
    let run = r.total() + 1;
    let got = view(r, s);
    let told = got.told();
    assert_eq!((told.run, told.filling), (run, 1_000));
    let object = got.object.expect("it came in memory");
    (object, r.desk.port.buffer_of(object).expect("a buffer"))
}

/// The wait that a refusal for want of a buffer asks for. Nothing ran.
fn waits(r: &mut Raw, s: Cap) -> Option<u64> {
    let run = r.total();
    let got = view(r, s);
    assert_eq!(got.no(), ("overloaded", REFUSED));
    assert_eq!(got.error().disposition, Disposition::LATER);
    assert_eq!(r.total(), run, "it ran");
    got.error().retry_after
}

// ---- The rule ---------------------------------------------------------------

/// Two clients' accounts, and the server's own.
fn payers() -> (Payer, Payer) {
    let l = Limits {
        grants: 0,
        issued: 2,
        ..LIMITS
    };
    let need = Tables::for_limits(&l).unwrap();
    let mut a = Accounts::<4>::new(&l, check(&l, &T, &need, &SERVED).unwrap());
    (a.open_issued().unwrap(), a.open_issued().unwrap())
}

#[test]
fn a_buffer_is_picked_in_this_order() {
    let (a, b) = payers();
    let lent = |payer, badge, until| Loan::Lent {
        payer,
        badge: Badge(badge),
        until,
    };
    let (free, lost) = (Loan::Free, Loan::Lost);
    // Two rows for each account, then two that they share. Badges from 90 on
    // have ended, and it is 100 now.
    let t = shares(6, 2, 3);
    let of =
        |rows: [Loan; 6], payer, badge| pick(&rows, &t, 2, payer, Badge(badge), 100, |b| b.0 < 90);
    let late = u64::MAX;
    for (name, rows, payer, want) in [
        ("the first free one", [free; 6], a, Ok(0)),
        ("of its own part", [free; 6], b, Ok(2)),
        (
            "the badge's last one first, though it is lent still",
            [free, free, free, free, lent(a, 1, late), free],
            a,
            Ok(4),
        ),
        (
            "a shared one that went back only if it may borrow it again",
            [lent(a, 2, 99), free, free, free, lent(a, 1, 100), free],
            a,
            Ok(4),
        ),
        (
            "and here it may not",
            [
                lent(a, 2, 99),
                free,
                free,
                free,
                lent(a, 1, 100),
                lent(a, 3, 101),
            ],
            a,
            Ok(1),
        ),
        (
            "so it waits as any other badge",
            [
                lent(a, 2, 150),
                lent(a, 3, 140),
                free,
                free,
                lent(a, 1, 100),
                lent(a, 4, 110),
            ],
            a,
            Err(Some(10)),
        ),
        (
            "but its own part's is its own",
            [
                lent(a, 2, 150),
                lent(a, 1, 100),
                free,
                free,
                free,
                lent(a, 4, 110),
            ],
            a,
            Ok(1),
        ),
        (
            "a free one before one whose loan is over",
            [lent(a, 2, 3), free, free, free, free, free],
            a,
            Ok(1),
        ),
        (
            "one whose badge has ended is free",
            [lent(a, 2, 3), lent(a, 90, late), free, free, free, free],
            a,
            Ok(1),
        ),
        (
            "else the one whose loan ended first",
            [lent(a, 2, 100), lent(a, 3, 99), free, free, free, free],
            a,
            Ok(1),
        ),
        (
            "its own before a shared one, even a free one",
            [lent(a, 2, 101), lent(a, 3, 100), free, free, free, free],
            a,
            Ok(1),
        ),
        (
            "a shared one, and never another account's",
            [lent(a, 2, 101), lent(a, 3, 101), free, free, free, free],
            a,
            Ok(4),
        ),
        (
            "a shared one that another had",
            [
                lent(a, 2, 101),
                lent(a, 3, 101),
                free,
                free,
                lent(b, 4, 130),
                lent(b, 5, 100),
            ],
            a,
            Ok(5),
        ),
        (
            "no second shared one, until one of its own comes back",
            [
                lent(a, 2, 150),
                lent(a, 3, 140),
                free,
                free,
                free,
                lent(a, 4, 160),
            ],
            a,
            Err(Some(40)),
        ),
        (
            "or that shared one",
            [
                lent(a, 2, 150),
                lent(a, 3, 140),
                free,
                free,
                lent(b, 5, 105),
                lent(a, 4, 110),
            ],
            a,
            Err(Some(10)),
        ),
        (
            "or the first shared one, if it has none of them",
            [
                lent(a, 2, 150),
                lent(a, 3, 140),
                free,
                free,
                lent(b, 5, 105),
                lent(b, 6, 120),
            ],
            a,
            Err(Some(5)),
        ),
        (
            "a shared loan that is over doesn't count",
            [
                lent(a, 2, 150),
                lent(a, 3, 140),
                free,
                free,
                lent(a, 5, 100),
                free,
            ],
            a,
            Ok(5),
        ),
        (
            "a lost one is nobody's",
            [lost, lost, free, free, lost, lent(b, 5, 107)],
            a,
            Err(Some(7)),
        ),
        (
            "and with none left no wait helps",
            [lost, lost, free, free, lost, lost],
            a,
            Err(None),
        ),
    ] {
        assert_eq!(of(rows, payer, 1), want, "{name}");
    }
    // The server's own account has only what is shared.
    assert_eq!(of([free; 6], Payer::SERVER, 1), Ok(4));
    let none = shares(4, 2, 2);
    let one = |loans: &[Loan], t: &Table| pick(loans, t, 2, Payer::SERVER, Badge(1), 0, |_| true);
    assert_eq!(one(&[free; 4], &none), Err(None));
    assert_eq!(one(&[], &shares(0, 0, 0)), Err(None));
    // No row past the 255th counts.
    let mut many = vec![lost; 300];
    many[255..].fill(free);
    assert_eq!(one(&many, &shares(300, 0, 9)), Err(None));
    many[MAX_LOANS - 1] = free;
    assert_eq!(one(&many, &shares(300, 0, 9)), Ok(254));
}

#[test]
fn a_loan_is_as_long_as_its_body() {
    let t = Timing::at(62_500_000);
    let ms = |counts: u64| counts * 1_000 / t.hz;
    assert_eq!(ms(t.loan(0)), 50);
    assert_eq!(ms(t.loan(16_000)), 65);
    assert_eq!(ms(t.loan(64 << 10)), 112);
    assert_eq!(ms(t.loan(1 << 20)), 1_050);
    // A copy has a second for each MiB begun, and one at least.
    assert_eq!(ms(t.fetch(0)), 1_000);
    assert_eq!(ms(t.fetch(1 << 20)), 1_000);
    assert_eq!(ms(t.fetch((1 << 20) + 1)), 2_000);
    // A slow counter still lends for a while.
    assert_eq!(Timing::at(1).loan(1), 2);
}

// ---- Long answers -----------------------------------------------------------

/// A client with two sessions open takes turns on them, faster than any
/// loan ends. It never waits, whether both of its buffers are its own or one
/// is shared.
#[test]
fn two_badges_that_take_turns_never_wait() {
    for t in [shares(6, 2, 2), shares(4, 1, 2)] {
        let mut r = server(t);
        let both = sessions(&mut r, 1, 2);
        let now = r.now();
        let mut last: [Option<(Cap, u8)>; 2] = [None, None];
        for turn in 0..20 {
            let i = turn % 2;
            let (object, buffer) = seen(&mut r, both[i]);
            if let Some((old, same)) = last[i].replace((object, buffer)) {
                assert_eq!(buffer, same, "a badge keeps its buffer");
                assert_eq!(r.desk.port.rights(old), None, "it was taken back");
            }
            // The other badge's is as it was.
            if let Some((other, _)) = last[1 - i] {
                assert_eq!(r.desk.port.body(other).unwrap().len(), 1_009);
            }
        }
        assert_eq!(r.now(), now, "no time passed");
        assert_ne!(last[0].unwrap().1, last[1].unwrap().1);
    }
}

/// As many badges as an account may have buffers are answered at once, and
/// one more waits for the first loan to end.
#[test]
fn one_badge_more_than_the_most_waits() {
    let mut r = server(shares(6, 1, 3));
    let all = sessions(&mut r, 1, 4);
    for s in &all[..3] {
        seen(&mut r, *s);
        r.pass(10);
    }
    // The first loan began 30 ms ago.
    assert_eq!(waits(&mut r, all[3]), Some((LOAN - 30) * MS));
    r.pass(LOAN - 31);
    assert_eq!(waits(&mut r, all[3]), Some(MS));
    // It asks for memory of nobody else's, and another client has its own.
    let (_, other) = r.session(2);
    seen(&mut r, other);
    r.pass(1);
    let (_, buffer) = seen(&mut r, all[3]);
    assert_eq!(buffer, 0, "the first one's");
}

/// The channel waits by itself.
#[test]
fn a_client_waits_for_a_buffer_by_itself() {
    let mut r = server(shares(3, 1, 1));
    let grant = r.desk.grant(1, None);
    let mut chans: Vec<Chan> = (0..2)
        .map(|n| {
            let ids = Ids::new(n + 1);
            let mut p = r.desk.process(&ids, grant);
            let s = bind_with(&mut p, 1, None, &CallOptions::default()).unwrap();
            Chan::new(Line::new(&r.desk.net, &ids), s, 1, T)
        })
        .collect();
    let from = r.now();
    for (i, c) in chans.iter_mut().enumerate() {
        let opts = CallOptions::default();
        let got = call(c, method::VIEW, &opts, ask(how::REPLY, 1_000), &[]).unwrap();
        assert_eq!((got.told.run, got.told.filling), (i as u32 + 1, 1_000));
    }
    assert_eq!(r.now(), from + LOAN);
    assert_eq!(chans[1].transport().waited, [from + LOAN]);
}

/// A client that asks on many badges all the time takes what is shared, and
/// never what another client counts on.
#[test]
fn a_greedy_client_leaves_the_others_their_own() {
    let mut r = server(shares(8, 2, 4));
    let greedy = sessions(&mut r, 1, 6);
    let modest = sessions(&mut r, 2, 2);
    let mut refused = 0;
    for turn in 0..200 {
        let got = view(&mut r, greedy[turn % 6]);
        refused += u32::from(got.error.is_some());
        seen(&mut r, modest[turn % 2]);
        r.pass(turn as u64 % 7);
    }
    assert!((50..200).contains(&refused), "refused {refused} times");
}

/// An account doesn't gather shared buffers either, one at the end of each
/// loan and each for another badge.
#[test]
fn a_client_never_has_more_than_its_most() {
    let mut r = server(shares(7, 1, 2));
    let greedy = sessions(&mut r, 1, 5);
    let modest = sessions(&mut r, 2, 2);
    for s in &greedy[1..] {
        // This one keeps the account's own buffer busy.
        seen(&mut r, greedy[0]);
        seen(&mut r, *s);
        r.pass(LOAN);
    }
    for _ in 0..10 {
        let answered = greedy.iter().filter(|s| view(&mut r, **s).error.is_none());
        assert_eq!(answered.count(), 2);
        // Two of the four shared ones are left, and it needs one.
        let from = r.now();
        for s in &modest {
            seen(&mut r, *s);
        }
        assert_eq!(r.now(), from);
        r.pass(LOAN);
    }
}

/// A client that is slower than its loan loses the answer to whoever needs
/// its shared buffer. It finds nothing there, and not another's octets.
#[test]
fn a_loan_that_is_over_is_taken_back() {
    let mut r = server(shares(4, 1, 2));
    let slow = sessions(&mut r, 1, 2);
    let quick = sessions(&mut r, 2, 2);
    let (own, _) = seen(&mut r, slow[0]);
    let (borrowed, shared) = seen(&mut r, slow[1]);
    seen(&mut r, quick[0]);
    assert_eq!(waits(&mut r, quick[1]), Some(LOAN * MS));
    r.pass(LOAN);
    let port = r.desk.port.clone();
    // Nobody needs it yet.
    assert!(port.body(borrowed).is_some());
    // The other client's own is idle too, and goes first.
    let (_, buffer) = seen(&mut r, quick[1]);
    assert_eq!(buffer, 1);
    let (_, buffer) = seen(&mut r, quick[0]);
    assert_eq!(buffer, shared);
    assert_eq!(port.rights(borrowed), None);
    assert_eq!(port.body(borrowed), None);
    assert!(port.body(own).is_some(), "its own went to nobody");
}

/// The loan starts with the answer, and not with the request.
#[test]
fn a_loan_starts_when_the_answer_is_written() {
    let mut r = server(shares(3, 1, 1));
    let both = sessions(&mut r, 1, 2);
    r.net().shop.takes = 500;
    seen(&mut r, both[0]);
    r.net().shop.takes = 0;
    assert_eq!(waits(&mut r, both[1]), Some(LOAN * MS));
}

/// A method that may need a buffer needs a free one whatever it then
/// answers, and lends it only with a long answer.
#[test]
fn a_short_answer_lends_nothing() {
    let mut r = server(shares(3, 1, 1));
    let both = sessions(&mut r, 1, 2);
    let short = |r: &mut Raw, s, how| r.ask(s, method::VIEW, how, 5);
    for s in [both[0], both[1], both[0]] {
        assert_eq!(short(&mut r, s, how::REPLY).told().filling, 5);
        assert_eq!(short(&mut r, s, how::REFUSE).no(), ("own", REFUSED));
        assert_eq!(short(&mut r, s, how::FAIL).no().0, "own");
        assert_eq!(short(&mut r, s, how::ABANDON).no().0, "internal");
        assert_eq!(r.net().loans, [Loan::Free; 3]);
    }
    let (long, _) = seen(&mut r, both[0]);
    let run = r.total();
    assert_eq!(short(&mut r, both[1], how::REPLY).no().0, "overloaded");
    assert_eq!(r.total(), run);
    // The badge's next request takes its buffer back, and frees it.
    assert_eq!(short(&mut r, both[0], how::REPLY).told().filling, 5);
    assert_eq!(r.desk.port.rights(long), None);
    assert_eq!(short(&mut r, both[1], how::REPLY).told().filling, 5);
    // A body that its message holds stays there.
    let got = r.ask(both[1], method::VIEW, how::REPLY, 943);
    assert_eq!((got.octets.len(), got.object), (960, None));
    let got = r.ask(both[1], method::VIEW, how::REPLY, 944);
    assert_eq!(got.octets.len(), 24);
    assert!(got.object.is_some());
}

#[test]
fn an_ended_badge_leaves_its_buffer_at_once() {
    let mut r = server(shares(3, 1, 1));
    let both = sessions(&mut r, 1, 2);
    let (object, _) = seen(&mut r, both[0]);
    assert_eq!(waits(&mut r, both[1]), Some(LOAN * MS));
    let id = r.id();
    let close = protocol(id, ProtocolRequest::SessionClose);
    assert!(r.octets(both[0], &close, &[]).is_reply());
    seen(&mut r, both[1]);
    assert_eq!(r.desk.port.rights(object), None);
}

/// A buffer that the kernel doesn't take back is never written again, and
/// the next one is tried. With none left, nothing runs.
#[test]
fn a_lost_buffer_is_skipped() {
    let mut r = server(shares(5, 1, 3));
    let all = sessions(&mut r, 1, 2);
    let port = r.desk.port.clone();
    let (_, first) = seen(&mut r, all[0]);
    assert_eq!(first, 0);
    // The badge's own last one, and a shared one after it.
    port.take_readied();
    port.break_buffers(2);
    let (_, next) = seen(&mut r, all[0]);
    assert_eq!(next, 4);
    assert_eq!(port.take_readied(), [(0, false), (3, false), (4, true)]);
    assert_eq!(
        r.net().loans[..4],
        [Loan::Lost, Loan::Free, Loan::Free, Loan::Lost]
    );
    // One is left, and it is lent.
    assert_eq!(waits(&mut r, all[1]), Some(LOAN * MS));
    r.pass(LOAN);
    port.break_buffers(1);
    assert_eq!(waits(&mut r, all[1]), None, "no wait would help");
    port.break_buffers(0);
    assert_eq!(waits(&mut r, all[0]), None);
    assert_eq!(port.take_readied(), [(4, false)], "none is tried again");
    // Everything else goes on.
    r.ask(all[0], method::RUN, how::REPLY, 0).told();
    assert!(
        r.ask(all[0], method::BIG, how::REPLY, 1_000)
            .object
            .is_some()
    );
    let (_, other) = r.session(2);
    seen(&mut r, other);
}

/// The method ran, and no capability could be made to its answer.
#[test]
fn an_answer_without_a_slot_fails() {
    let mut r = server(shares(3, 1, 1));
    let both = sessions(&mut r, 1, 2);
    r.desk.port.leave_room(Some(0));
    let got = view(&mut r, both[0]);
    assert_eq!(got.no(), ("no_memory", Outcome::Failed));
    assert_eq!(r.total(), 1);
    r.desk.port.leave_room(None);
    // Nobody can read it, so it is free.
    seen(&mut r, both[1]);
}

/// A server that has no buffers says so before the method runs, whether the
/// request itself is long or not. A stream's long item ends the stream.
#[test]
fn without_buffers_a_long_answer_is_refused() {
    let mut r = server(shares(0, 0, 0));
    let (_, s) = r.session(1);
    assert_eq!(waits(&mut r, s), None);
    assert_eq!(r.ask(s, method::VIEW, how::REPLY, 1).no().0, "overloaded");
    let id = r.id();
    let (octets, object) = long(&r, method::VIEW, id, NONE, &ask(how::REPLY, 1).octets());
    assert_eq!(r.octets(s, &octets, &[object]).no().0, "overloaded");
    assert_eq!((r.total(), r.desk.port.copies()), (0, 0));
    let (stream, cookie) = scan(&mut r, s);
    r.net().shop.push(cookie);
    let got = pull(&mut r, s, stream, 0);
    assert_eq!(got.answer, Answer::End);
    assert_eq!(
        StreamEnd::decode(&got.body).unwrap().reason,
        EndReason::ERROR
    );
    assert_eq!(r.net().shop.ended, [cookie]);
}

// ---- Long requests ----------------------------------------------------------

/// A request whose body is in memory, a little way in.
fn long(r: &Raw, method: u16, id: RequestId, deadline: u64, body: &[u8]) -> (Vec<u8>, Cap) {
    let mut object = vec![0xEE; 77];
    object.extend(body);
    let object = r.desk.port.new_memory(&object, Rights::READ, false);
    let at = SpillRef {
        offset: 77,
        length: body.len() as u64,
    };
    (spilled(method, id, deadline, at), object)
}

fn spilled(method: u16, id: RequestId, deadline: u64, at: SpillRef) -> Vec<u8> {
    let mut m = request(method, id, deadline, &[]);
    m[3] = 1;
    m.extend(encoded(|w| at.encode(w)).unwrap());
    m
}

fn protocol(id: RequestId, q: ProtocolRequest) -> Vec<u8> {
    let body = encoded(|w| q.encode(w)).unwrap();
    request(q.method().number(), id, NONE, &body)
}

/// Every check that needs no copy comes first, so a message that one of
/// them refuses costs none.
#[test]
fn a_refusal_that_needs_no_copy_makes_none() {
    let mut r = server(shares(3, 1, 1));
    let both = sessions(&mut r, 1, 2);
    let (grant, _) = r.session(2);
    let minter = r.net().minter;
    // One that may call `rare` alone, and one that has ended.
    let part = r.desk.grant(0, None);
    let groups = ["rare".into()];
    let mut p = r.desk.process(&Ids::new(9), part);
    let rare = bind_with(&mut p, 1, Some(&groups), &CallOptions::default()).unwrap();
    let port = r.desk.port.clone();
    let body = body(method::STORE, &ask(how::REPLY, 0));
    // The one buffer of the account's is lent.
    seen(&mut r, both[0]);
    r.net().set_room(3_000);
    let s = both[1];
    let past = r.now();
    let object = || port.new_memory(&[0; 5_000], Rights::READ, false);
    let at = |length| SpillRef { offset: 0, length };
    let n = body.len() as u64;
    let kernel = RequestId::KERNEL;
    let new = RequestId([5; 16]);
    let run = r.total();
    for (name, on, m, id, deadline, at, error) in [
        (
            "the kernel's ID",
            s,
            method::STORE,
            kernel,
            0,
            at(n),
            "malformed",
        ),
        ("late", s, method::STORE, new, past, at(n), "overloaded"),
        ("the protocol's own", s, 0xFF08, new, 0, at(0), "malformed"),
        ("a pull", s, 0xFF01, new, 0, at(16), "malformed"),
        ("a bind", grant, 1, new, 0, at(n), "malformed"),
        ("a mint", minter, 1, new, 0, at(n), "malformed"),
        ("no such method", s, 99, new, 0, at(n), "no_such_method"),
        (
            "not granted",
            rare,
            method::STORE,
            new,
            0,
            at(n),
            "method_not_granted",
        ),
        (
            "one that may not spill",
            s,
            method::RUN,
            new,
            0,
            at(n),
            "malformed",
        ),
        (
            "over the method's most",
            s,
            method::STORE,
            new,
            0,
            at(4_097),
            "malformed",
        ),
        (
            "over the server's room",
            s,
            method::STORE,
            new,
            0,
            at(3_001),
            "malformed",
        ),
        (
            "over any message",
            s,
            method::STORE,
            new,
            0,
            at(MAX_MESSAGE.into()),
            "too_large",
        ),
        (
            "no buffer for its answer",
            s,
            method::VIEW,
            new,
            0,
            at(n),
            "overloaded",
        ),
    ] {
        let got = r.octets(on, &spilled(m, id, deadline, at), &[object()]);
        assert_eq!(got.no(), (error, REFUSED), "{name}");
        assert_eq!(port.copies(), 0, "{name}");
    }
    // A badge of the server's own came where the memory object should.
    let m = spilled(method::STORE, new, 0, at(n));
    assert_eq!(r.octets(s, &m, &[both[0]]).no().0, "malformed");
    assert_eq!(r.octets(s, &m, &[]).no().0, "malformed");
    // A session that ended.
    let badge = r.desk.badge(rare).0;
    r.desk.end_sessions(0);
    assert_eq!(r.on_badge(badge, &m).no().0, "session_ended");
    assert_eq!((port.copies(), r.total()), (0, run));
    assert_eq!(
        r.net().loans.iter().filter(|l| **l != Loan::Free).count(),
        1
    );
    // The longest that the server takes.
    let whole = body_of(2_994);
    let (octets, object) = long(&r, method::STORE, new, 0, &whole);
    r.octets(s, &octets, &[object]).told();
    assert_eq!(r.net().shop.stored, 2_994);
    assert_eq!((port.copies(), r.total()), (1, run + 1));
}

fn body_of(n: u32) -> Vec<u8> {
    body(method::STORE, &ask(how::REPLY, n))
}

/// Whose fault a failed copy is, and that nothing ran and nothing is kept.
#[test]
fn a_body_that_cant_be_read_runs_nothing() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let port = r.desk.port.clone();
    let id = r.id();
    let whole = body_of(1_500);
    let (octets, good) = long(&r, method::STORE, id, 0, &whole);
    for (why, name, disposition) in [
        (Unread::Theirs, "malformed", Disposition::NONE),
        (Unread::Ours, "overloaded", Disposition::LATER),
        (Unread::Late, "overloaded", Disposition::NONE),
    ] {
        port.fail_copy(why);
        let got = r.octets(s, &octets, &[good]);
        assert_eq!(got.no(), (name, REFUSED), "{why:?}");
        let e = got.error();
        assert_eq!(
            (e.disposition, e.retry_after),
            (disposition, None),
            "{why:?}"
        );
    }
    // What isn't memory, what can't be read and what nobody touched.
    let bad = [
        port.object(MEMORY, Rights::READ, false),
        port.new_memory(&[0; 5_000], Rights::WRITE, false),
        port.foreign(false),
    ];
    for object in bad {
        assert_eq!(r.octets(s, &octets, &[object]).no().0, "malformed");
    }
    assert_eq!((port.copies(), r.total()), (6, 0));
    assert_eq!(r.net().core.cache().len(), (0, 0));
    // The ID isn't spent.
    r.octets(s, &octets, &[good]).told();
    assert_eq!((r.total(), r.net().shop.stored), (1, 1_500));
}

/// A copy ends at the request's deadline, or after a second.
#[test]
fn a_slow_copy_gives_up() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let whole = body_of(1_500);
    for (deadline, slow, spent, went) in [
        (NONE, 999, 999, true),
        (NONE, 5_000, 1_000, false),
        (300, 5_000, 300, false),
        (9_000, 5_000, 1_000, false),
    ] {
        r.desk.port.slow_copies(slow);
        let (id, from) = (r.id(), r.now());
        let deadline = if deadline == NONE {
            NONE
        } else {
            from + deadline
        };
        let (octets, object) = long(&r, method::STORE, id, deadline, &whole);
        let run = r.total();
        let got = r.octets(s, &octets, &[object]);
        assert_eq!(got.is_reply(), went);
        assert_eq!(r.now(), from + spent);
        assert_eq!(r.total(), run + u32::from(went));
        if !went {
            assert_eq!(got.no(), ("overloaded", REFUSED));
            assert_eq!(got.error().disposition, Disposition::NONE);
        }
    }
}

/// A long request of a method that runs once, sent twice.
#[test]
fn a_long_request_runs_once() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    let whole = body_of(4_090);
    let (octets, object) = long(&r, method::STORE, id, 0, &whole);
    let first = r.octets(s, &octets, &[object]);
    first.told();
    // The retry's memory is another, at another place.
    let again = r.desk.port.new_body(&whole, false);
    let at = SpillRef {
        offset: 0,
        length: whole.len() as u64,
    };
    let octets = spilled(method::STORE, id, 0, at);
    let again = r.octets(s, &octets, &[again]);
    assert!(again.replayed);
    assert_eq!(again.body, first.body);
    // The same ID with one octet more is another request, though it could
    // never run.
    let (octets, object) = long(&r, method::STORE, id, 0, &body_of(9));
    assert_eq!(
        r.octets(s, &octets, &[object]).no().0,
        "request_id_conflict"
    );
    assert_eq!((r.total(), r.net().shop.stored), (1, 4_090));
}

/// Both ways at once, as an echo is.
#[test]
fn a_long_request_has_a_long_answer() {
    let mut r = server(shares(3, 1, 1));
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    for _ in 0..3 {
        let id = r.id();
        let ask = ask(how::REPLY, 4_000).octets();
        let (octets, object) = long(&r, method::VIEW, id, 0, &ask);
        let got = r.octets(s, &octets, &[object]);
        assert_eq!(got.told().filling, 4_000);
        assert!(r.desk.port.buffer_of(got.object.unwrap()).is_some());
        assert_eq!(r.desk.port.slots(), slots, "nothing of it is kept");
    }
}

// ---- Long stream items ------------------------------------------------------

/// A stream whose items fit no message.
fn scan(r: &mut Raw, s: Cap) -> (u32, u64) {
    let got = r.ask(s, method::SCAN, how::REPLY, 0);
    let (o, _) = StreamOpen::decode(&got.body).unwrap();
    let cookie = r.net().shop.newest();
    (o.stream, cookie)
}

fn pull(r: &mut Raw, s: Cap, stream: u32, after: u64) -> Got {
    let id = r.id();
    let q = ProtocolRequest::StreamNext {
        stream,
        after,
        max_items: 2,
    };
    r.octets(s, &protocol(id, q), &[])
}

fn positions(got: &Got) -> Vec<u64> {
    assert_eq!(got.answer, Answer::Item, "{got:?}");
    let b = StreamBatch::decode(&got.body).unwrap();
    b.iter().map(|e| e.position()).collect()
}

/// An item that no buffer is free for is refused, and the stream goes on:
/// the same pull gives it later, with nothing missing.
#[test]
fn an_item_without_a_buffer_leaves_the_stream_open() {
    let mut r = server(shares(3, 1, 1));
    let both = sessions(&mut r, 1, 2);
    let (stream, cookie) = scan(&mut r, both[0]);
    // An empty batch, and an end, need none.
    seen(&mut r, both[1]);
    assert_eq!(positions(&pull(&mut r, both[0], stream, 0)), []);
    for _ in 0..3 {
        r.net().shop.push(cookie);
    }
    for left in [LOAN, LOAN - 20] {
        let got = pull(&mut r, both[0], stream, 0);
        assert_eq!(got.no(), ("overloaded", REFUSED));
        assert_eq!(got.error().retry_after, Some(left * MS));
        r.pass(20);
    }
    assert!(r.net().shop.feeds.contains_key(&cookie));
    r.pass(LOAN);
    let got = pull(&mut r, both[0], stream, 0);
    // It is alone, though the client asked for two.
    assert_eq!(positions(&got), [10]);
    assert_eq!(got.body.len(), LONG_ITEM + 13 + 4);
    assert!(r.desk.port.buffer_of(got.object.unwrap()).is_some());
    // Its own buffer serves the next pulls, and the end.
    assert_eq!(positions(&pull(&mut r, both[0], stream, 10)), [13]);
    assert_eq!(positions(&pull(&mut r, both[0], stream, 13)), [16]);
    assert!(waits(&mut r, both[1]).is_some());
    let done = aspis_call::streams::Pulled::End(EndReason::COMPLETE);
    r.net().shop.feeds.get_mut(&cookie).unwrap().end = Some(done);
    let got = pull(&mut r, both[0], stream, 16);
    assert_eq!(got.answer, Answer::End);
    assert_eq!(r.net().shop.ended, [cookie]);
}

/// With every buffer lost, an item is refused without a time, and the
/// stream is its client's to close.
#[test]
fn an_item_with_every_buffer_lost_is_refused() {
    let mut r = server(shares(3, 1, 1));
    let (_, s) = r.session(1);
    let (stream, cookie) = scan(&mut r, s);
    r.net().shop.push(cookie);
    r.desk.port.break_buffers(1);
    for _ in 0..2 {
        let got = pull(&mut r, s, stream, 0);
        assert_eq!(got.no(), ("overloaded", REFUSED));
        assert_eq!(got.error().retry_after, None);
    }
    assert_eq!(r.net().shop.ended, []);
    assert_eq!(positions(&pull(&mut r, s, stream, 10)), []);
}
