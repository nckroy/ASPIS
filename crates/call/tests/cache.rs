// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reply cache (ADR 0071, rules 2 to 5; docs/design/call-language.md,
//! "The reply cache"): what is kept, for how long, for whom, and what a
//! retry gets. The first tests ask the cache itself, and the others a
//! server's runtime.

#[path = "common/raw.rs"]
mod raw;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeSet;

use aspis_call::{
    accounts::{Accounts, Kind, Payer},
    badge::Badge,
    cache::{Answer, Cache, Full, Kept, Key, Lookup, digest},
    header::{Info, Message, RequestId},
    limits::{Limits, Tables, Timing, Worst, check},
    port::Port,
    testing::{
        fixtures::{BIG_MAX, ask, how, method},
        net::{Came, LIMITS, request},
        port::{Cap, Ledger, Op},
    },
};
use idl_rt::{
    cap::Rights,
    error::{Disposition, Outcome},
    rpc::v1::types::SessionEnd,
};
use raw::{NONE, Raw};

const T: Timing = Timing::at(1_000);
const P: Payer = Payer::SERVER;
const A: Badge = Badge(0xA);
const B: Badge = Badge(0xB);
const NO_CAPS: [Option<Kept<Cap>>; 3] = [None, None, None];

fn key(badge: Badge, id: u8) -> Key {
    Key {
        badge,
        id: RequestId([id; 16]),
    }
}

/// A cache with the default limits, and what it draws on.
struct Bare {
    cache: Box<Cache<Cap, 128, 128>>,
    accounts: Accounts<17>,
    port: Ledger,
}

impl Bare {
    fn new() -> Bare {
        let l = Limits {
            spilled_per_account: 5_000,
            ..Limits::DEFAULT
        };
        let tables = Tables::for_limits(&l).unwrap();
        let shared = check(&l, &T, &tables, &[]).unwrap();
        let port = Ledger::new();
        port.set_now(1_000);
        Bare {
            cache: Box::new(Cache::new(&l)),
            accounts: Accounts::new(&l, shared),
            port,
        }
    }

    fn find(&mut self, k: Key, d: u8) -> Lookup<'_, Cap> {
        self.cache
            .lookup(k, &[d; 32], self.port.now(), &mut self.accounts, &self.port)
    }

    /// A request that ran and was answered.
    fn answer(&mut self, k: Key, d: u8, expires: u64) -> Result<(), Full> {
        let (a, p) = (&mut self.accounts, &self.port);
        let s = self
            .cache
            .reserve(k, [d; 32], P, Worst::default(), false, p.now(), a, p)?;
        let answer = Answer {
            octets: &[d; 40],
            caps: NO_CAPS,
            spilled: 0,
            expires,
            confirmable: true,
        };
        self.cache.store(s, answer, a);
        Ok(())
    }

    fn mark(&mut self, k: Key, d: u8, expires: u64) -> Result<(), Full> {
        let now = self.port.now();
        self.cache
            .mark(k, [d; 32], P, expires, false, now, &mut self.accounts)
    }
}

/// What a request is known by: its method, how many capabilities it names,
/// and its body.
#[test]
fn the_digest_covers_method_caps_and_body_only() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let base = digest(1, 1, b"body");
    assert_eq!(base, digest(1, 1, b"body"));
    assert_ne!(base, digest(2, 1, b"body"));
    assert_ne!(base, digest(1, 2, b"body"));
    assert_ne!(base, digest(1, 1, b"bodY"));
    // Where one field ends and the next starts is fixed.
    assert_ne!(digest(1, 0, &[]), digest(1, 0, &[0]));

    // A retry whose header differs is still the same request: another
    // deadline, a trace context, and its body in a memory object.
    let id = r.id();
    let body = ask(how::REPLY, 0).octets();
    let first = request(method::STORE, id, 90_000, &body);
    let ran = r.octets(s, &first, &[]);
    let other_deadline = request(method::STORE, id, 80_000, &body);
    let mut traced = first.clone();
    traced[2] = 0x80;
    traced[6] = 6;
    let mut block = vec![0x7F, 1];
    block.extend([0xEE; 14]);
    traced.splice(32..32, block);
    let mut spilled = first.clone();
    spilled.truncate(32);
    spilled[3] = 1;
    spilled.extend(0u64.to_be_bytes());
    spilled.extend((body.len() as u64).to_be_bytes());
    let object = r.desk.port.new_body(&body, false);
    for (octets, caps) in [
        (&other_deadline, vec![]),
        (&traced, vec![]),
        (&spilled, vec![object]),
    ] {
        assert!(matches!(Message::decode(octets), Ok(Message::Request(_))));
        let again = r.octets(s, octets, &caps);
        assert!(again.replayed);
        assert_eq!(again.body, ran.body);
    }
    assert_eq!(r.total(), 1);
}

#[test]
fn same_id_other_body_is_a_conflict() {
    let mut c = Bare::new();
    let (a, p) = (&mut c.accounts, &c.port);
    let s = c
        .cache
        .reserve(
            key(A, 1),
            [1; 32],
            P,
            Worst::default(),
            false,
            p.now(),
            a,
            p,
        )
        .unwrap();
    assert_eq!(c.find(key(A, 1), 1), Lookup::Running);
    assert_eq!(c.find(key(A, 1), 2), Lookup::Conflict);
    // Another client's request with the same ID is another request.
    assert_eq!(c.find(key(B, 1), 2), Lookup::Miss);
    let answer = Answer {
        octets: &[7; 9],
        caps: NO_CAPS,
        spilled: 0,
        expires: 5_000,
        confirmable: true,
    };
    let token = c.cache.store(s, answer, &mut c.accounts);
    assert_eq!(c.find(key(A, 1), 2), Lookup::Conflict);
    let Lookup::Replay(r) = c.find(key(A, 1), 1) else {
        panic!("it was answered");
    };
    assert_eq!((r.octets, r.confirm), (&[7; 9][..], token));
    c.mark(key(A, 3), 1, 5_000).unwrap();
    assert_eq!(c.find(key(A, 3), 1), Lookup::Seen);
    assert_eq!(c.find(key(A, 3), 2), Lookup::Conflict);
}

#[test]
fn a_full_badge_is_refused_until_its_oldest_expires() {
    let mut c = Bare::new();
    for i in 0..16 {
        c.answer(key(A, i), 1, 9_000 - u64::from(i)).unwrap();
    }
    let full = Full { until: Some(8_985) };
    assert_eq!(c.answer(key(A, 90), 1, 9_000), Err(full));
    // Another badge of the account has room, until the account is full.
    for i in 0..16 {
        c.answer(key(B, i), 1, 7_000).unwrap();
    }
    let full = Full { until: Some(7_000) };
    assert_eq!(c.answer(key(Badge(0xC), 1), 1, 9_000), Err(full));
    // Nothing made room for the refused ones.
    for i in 0..16 {
        assert!(matches!(c.find(key(A, i), 1), Lookup::Replay(_)));
    }
    assert_eq!(c.accounts.held(P, Kind::Cell), 32);
    // Past the oldest answer's last moment, its place is free.
    c.port.set_now(8_986);
    c.answer(key(A, 90), 1, 9_000).unwrap();
    assert_eq!(c.find(key(A, 15), 1), Lookup::Miss);
}

/// The reservation counts what the answer may hold, and storing it gives
/// back what it doesn't.
#[test]
fn an_answer_is_charged_for_what_it_keeps() {
    let mut c = Bare::new();
    let worst = Worst {
        held: 3,
        spilled: 4_000,
    };
    let start = c.accounts.shared();
    let (a, p) = (&mut c.accounts, &c.port);
    let s = c
        .cache
        .reserve(key(A, 1), [1; 32], P, worst, true, p.now(), a, p)
        .unwrap();
    let held = |c: &Bare| [Kind::Cell, Kind::FarCell, Kind::Held].map(|k| c.accounts.held(P, k));
    assert_eq!(held(&c), [1, 1, 3]);
    // A second doesn't fit, by its capabilities or by its octets.
    for w in [
        Worst { held: 2, ..worst },
        Worst {
            held: 0,
            spilled: 1_001,
        },
    ] {
        let (a, p) = (&mut c.accounts, &c.port);
        let e = c
            .cache
            .reserve(key(A, 2), [1; 32], P, w, false, p.now(), a, p);
        assert_eq!(e, Err(Full { until: None }));
        assert_eq!(held(&c), [1, 1, 3]);
    }
    let cap = c.port.object("aspis.kernel.memory", Rights::READ, true);
    let answer = Answer {
        octets: &[1; 40],
        caps: [
            Some(Kept::Own(B)),
            Some(Kept::Copy {
                cap,
                rights: Rights::READ,
            }),
            None,
        ],
        spilled: 10,
        expires: 5_000,
        confirmable: true,
    };
    let t = c.cache.store(s, answer, &mut c.accounts).unwrap();
    assert_eq!(held(&c), [1, 1, 1]);
    let w = Worst {
        held: 3,
        spilled: 4_990,
    };
    let (a, p) = (&mut c.accounts, &c.port);
    let s = c
        .cache
        .reserve(key(A, 2), [1; 32], P, w, false, p.now(), a, p)
        .unwrap();
    c.cache.refused(s, &mut c.accounts, &c.port);
    assert!(c.cache.confirmed(t, &mut c.accounts, &c.port));
    assert_eq!(c.port.rights(cap), None);
    assert_eq!(c.port.take_ops(), [Op::Delete(cap)]);
    assert!(c.accounts.is_empty(P));
    assert_eq!(c.accounts.shared(), start);
}

#[test]
fn an_old_token_cant_free_a_reused_cell() {
    let mut c = Bare::new();
    let mut tokens = Vec::new();
    // The same request three times, each in the first cell.
    for i in 0..3 {
        let (a, p) = (&mut c.accounts, &c.port);
        let s = c
            .cache
            .reserve(
                key(A, 1),
                [1; 32],
                P,
                Worst::default(),
                false,
                p.now(),
                a,
                p,
            )
            .unwrap();
        for t in &tokens {
            assert!(!c.cache.confirmed(*t, &mut c.accounts, &c.port));
        }
        let answer = Answer {
            octets: &[i; 4],
            caps: NO_CAPS,
            spilled: 0,
            expires: 9_000,
            confirmable: true,
        };
        let t = c.cache.store(s, answer, &mut c.accounts).unwrap();
        for t in &tokens {
            assert!(!c.cache.confirmed(*t, &mut c.accounts, &c.port));
        }
        assert!(matches!(c.find(key(A, 1), 1), Lookup::Replay(_)));
        tokens.push(t);
        if i < 2 {
            assert!(c.cache.confirmed(t, &mut c.accounts, &c.port));
        }
    }
    assert_eq!(c.cache.len(), (1, 0));
}

#[test]
fn freed_cells_are_zeroed() {
    let mut c = Bare::new();
    for i in 0..9 {
        c.answer(key(A, i), 0xEE, 2_000 + u64::from(i)).unwrap();
    }
    assert!(c.cache.free_cells_are_zero());
    // By expiry, by a retry that comes too late, and with their badge.
    c.port.set_now(2_003);
    c.cache.expire(4, c.port.now(), &mut c.accounts, &c.port);
    assert_eq!(c.cache.len(), (6, 0));
    assert!(c.cache.free_cells_are_zero());
    c.port.set_now(2_004);
    assert_eq!(c.find(key(A, 3), 0xEE), Lookup::Miss);
    assert_eq!(c.cache.len(), (5, 0));
    assert!(c.cache.free_cells_are_zero());
    c.answer(key(B, 1), 0xEE, 9_000).unwrap();
    c.cache.drop_badge(A, &mut c.accounts, &c.port);
    assert_eq!(c.cache.len(), (1, 0));
    assert!(c.cache.free_cells_are_zero());
}

#[test]
fn expiry_is_bounded_per_message() {
    let mut c = Bare::new();
    for i in 0..32 {
        c.answer(key(Badge(u64::from(i % 2)), i), 1, 2_000).unwrap();
        c.mark(key(Badge(u64::from(i % 2)), 100 + i), 1, 2_000)
            .unwrap();
    }
    c.port.set_now(9_000);
    // Each message looks at the next few, from where the last one stopped.
    for left in (0..32).rev().step_by(4).map(|n| n - 3) {
        c.cache.expire(4, c.port.now(), &mut c.accounts, &c.port);
        assert_eq!(c.cache.len(), (left, left));
    }
    assert!(c.accounts.is_empty(P));
    // It goes round.
    for i in 0..4 {
        c.answer(key(A, i), 1, 9_100).unwrap();
    }
    c.port.set_now(9_200);
    for _ in 0..(128 - 32) / 4 {
        assert_eq!(c.cache.len(), (4, 0));
        c.cache.expire(4, c.port.now(), &mut c.accounts, &c.port);
    }
    c.cache.expire(4, c.port.now(), &mut c.accounts, &c.port);
    assert!(c.cache.is_empty());
}

// ---- Through a server's runtime ---------------------------------------------

#[test]
fn a_cached_method_runs_once_and_replays() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    let first = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 7), &[]);
    assert!(!first.replayed);
    for _ in 0..3 {
        r.pass(10_000);
        let mut again = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 7), &[]);
        assert!(again.replayed);
        // The octets are the first answer's, but for that flag.
        assert_eq!(again.octets[2], Info::REPLAYED.0);
        again.octets[2] = 0;
        assert_eq!(again.octets, first.octets);
    }
    assert_eq!(r.total(), 1);
    // Another request runs.
    assert_eq!(r.ask(s, method::RUN, how::REPLY, 7).told().run, 2);
    let conflict = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 8), &[]);
    assert_eq!(conflict.no(), ("request_id_conflict", Outcome::Refused));
    let conflict = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 7), &[]);
    assert_eq!(conflict.no(), ("request_id_conflict", Outcome::Refused));
    assert_eq!(r.total(), 2);
}

#[test]
fn refused_errors_are_not_kept() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    let kept = r.net().core.cache().len();
    let no = r.send(s, method::RUN, id, NONE, ask(how::REFUSE, 0), &[]);
    assert_eq!(no.no(), ("own", Outcome::Refused));
    assert_eq!(r.net().core.cache().len(), kept);
    // A dispatcher's own refusal is one too.
    let body = [0; 3];
    let no = r.octets(s, &request(method::RUN, id, NONE, &body), &[]);
    assert_eq!(no.no(), ("malformed", Outcome::Refused));
    assert_eq!(r.net().core.cache().len(), kept);
    // So the retry runs, and may even ask for something else.
    let got = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 1), &[]);
    assert_eq!((got.told().run, got.replayed), (1, false));
}

#[test]
fn failed_errors_are_kept() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    let no = r.send(s, method::RUN, id, NONE, ask(how::FAIL, 0), &[]);
    assert_eq!(no.no(), ("own", Outcome::Failed));
    let again = r.send(s, method::RUN, id, NONE, ask(how::FAIL, 0), &[]);
    assert!(again.replayed);
    assert_eq!(again.body, no.body);
    assert_eq!(r.total(), 1);
}

#[test]
fn an_abandoned_method_becomes_a_failed_internal() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    for n in 0..3 {
        let no = r.send(s, method::RUN, id, NONE, ask(how::ABANDON, 0), &[]);
        assert_eq!(no.no(), ("internal", Outcome::Failed));
        assert_eq!(no.replayed, n > 0);
    }
    assert_eq!(r.total(), 1);
}

#[test]
fn idempotent_readonly_protocol_and_kernel_are_not_cached() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let kept = r.net().core.cache().len();
    for m in [method::PEEK, method::SET] {
        let id = r.id();
        for _ in 0..2 {
            let got = r.send(s, m, id, NONE, ask(how::REPLY, 0), &[]);
            assert!(!got.replayed);
        }
        assert_eq!(r.net().shop.ran(r.desk.badge(s).0, id.0), 2);
    }
    // A dup that is sent twice makes two badges.
    let id = r.id();
    let dup = request(0xFF08, id, NONE, &[]);
    let (a, b) = (r.octets(s, &dup, &[]), r.octets(s, &dup, &[]));
    assert_ne!(r.desk.badge(a.caps[0]), r.desk.badge(b.caps[0]));
    // The kernel's requests all have the same ID.
    let mut k = r.net();
    k.shop.thaws = true;
    let fault = request(1, RequestId::KERNEL, NONE, &[0; 8]);
    for _ in 0..2 {
        let badge = Badge::kernel(5).unwrap().0;
        let came = k.deliver_raw(badge, &fault, &[]);
        assert!(matches!(came, Came::Answer { confirm: None, .. }));
    }
    assert_eq!(k.shop.told.len(), 2);
    assert_eq!(k.core.cache().len(), kept);
}

#[test]
fn a_full_client_is_overloaded_until_its_oldest_answer_expires() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let mut ids = Vec::new();
    for _ in 0..6 {
        let id = r.id();
        r.send(s, method::RUN, id, NONE, ask(how::REPLY, 0), &[]);
        ids.push(id);
        r.pass(1_000);
    }
    let run = r.total();
    let id = r.id();
    let no = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 0), &[]);
    assert_eq!(no.no(), ("overloaded", Outcome::Refused));
    assert_eq!(no.error().disposition, Disposition::LATER);
    // The first was answered 6 s ago, and is kept for 60. One count more,
    // so that a retry then does find it gone.
    let wait = no.error().retry_after.unwrap();
    assert_eq!(wait, 54_001_000_000);
    assert_eq!(r.total(), run);
    // What needs no cell still runs, and nothing was dropped.
    assert!(r.ask(s, method::PEEK, how::REPLY, 0).is_reply());
    for id in &ids {
        let got = r.send(s, method::RUN, *id, NONE, ask(how::REPLY, 0), &[]);
        assert!(got.replayed);
    }
    r.pass(54_000);
    let no = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 0), &[]);
    assert_eq!(no.no(), ("overloaded", Outcome::Refused));
    r.pass(1);
    let got = r.send(s, method::RUN, id, NONE, ask(how::REPLY, 0), &[]);
    assert!(got.is_reply() && !got.replayed);
}

/// With a deadline: a second past it. With none: 60 seconds after the
/// answer, however long the method took.
#[test]
fn entries_go_at_deadline_plus_one_second_or_after_sixty() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    r.net().shop.takes = 2_000;
    let key = |r: &Raw, id| Key {
        badge: r.desk.badge(s),
        id,
    };
    let has = |r: &Raw, k: Key| r.net().core.cache().requests().any(|(q, _, _)| q == k);
    let (with, without, note) = (r.id(), r.id(), r.id());
    let start = r.now();
    let d = start + 5_000;
    r.send(s, method::RUN, with, d, ask(how::REPLY, 0), &[]);
    r.send(s, method::RUN, without, NONE, ask(how::REPLY, 0), &[]);
    let answered = r.now();
    assert_eq!(answered, start + 4_000);
    // A mark is made before the method runs.
    r.send(s, method::NOTE, note, NONE, ask(how::REPLY, 0), &[]);
    let go_round = |r: &mut Raw| {
        for _ in 0..8 {
            r.ask(s, method::RUN, how::REFUSE, 0);
        }
    };
    for (id, last) in [
        (with, d + 1_000),
        (without, answered + 60_000),
        (note, answered + 60_000),
    ] {
        let k = key(&r, id);
        r.desk.port.set_now(last);
        go_round(&mut r);
        assert!(has(&r, k), "kept until {last}");
        r.pass(1);
        go_round(&mut r);
        assert!(!has(&r, k), "gone after {last}");
        if id == without {
            // The mark, of the same moment, went too.
            break;
        }
    }
    assert!(!has(&r, key(&r, note)));
}

#[test]
fn early_release_frees_on_confirmation_only_for_local_sessions() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    let octets = request(method::RUN, id, NONE, &ask(how::REPLY, 0).octets());
    let kept = r.net().core.cache().len().0;
    // The caller is gone before its answer: kept, for its retry.
    let came = r.net().deliver(s, &octets, &[]);
    let Came::Answer { confirm, .. } = &came else {
        panic!("{came:?}");
    };
    assert!(confirm.is_some());
    r.net().lose(came);
    assert_eq!(r.net().core.cache().len().0, kept + 1);
    // The retry's caller has it, so it goes.
    r.confirms = true;
    assert!(r.octets(s, &octets, &[]).replayed);
    assert_eq!(r.net().core.cache().len().0, kept);
    // One that was refused or cached nowhere has nothing to confirm.
    for (m, h) in [
        (method::RUN, how::REFUSE),
        (method::PEEK, how::REPLY),
        (method::NOTE, how::REPLY),
    ] {
        let id = r.id();
        let came = r
            .net()
            .deliver(s, &request(m, id, NONE, &ask(h, 0).octets()), &[]);
        assert!(matches!(came, Came::Answer { confirm: None, .. }));
    }
    // So the mark stays.
    assert_eq!(r.net().core.cache().len(), (kept, 1));
}

/// A remote session's caller is on another node, where no kernel can say
/// that it has the answer.
#[test]
fn a_remote_answer_is_never_confirmable() {
    let mut c = Bare::new();
    let (a, p) = (&mut c.accounts, &c.port);
    let s = c
        .cache
        .reserve(
            key(A, 1),
            [1; 32],
            P,
            Worst::default(),
            false,
            p.now(),
            a,
            p,
        )
        .unwrap();
    let answer = Answer {
        octets: &[1; 8],
        caps: NO_CAPS,
        spilled: 0,
        expires: 9_000,
        confirmable: false,
    };
    assert_eq!(c.cache.store(s, answer, &mut c.accounts), None);
    let Lookup::Replay(r) = c.find(key(A, 1), 1) else {
        panic!("it was answered");
    };
    assert_eq!(r.confirm, None);
}

#[test]
fn one_way_marks_stop_a_second_run_and_refuse_when_full() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    for _ in 0..3 {
        let got = r.send(s, method::NOTE, id, NONE, ask(how::REPLY, 0), &[]);
        assert!(got.is_reply() && got.body.is_empty());
    }
    assert_eq!(r.total(), 1);
    let no = r.send(s, method::NOTE, id, NONE, ask(how::REPLY, 1), &[]);
    assert_eq!(no.no(), ("request_id_conflict", Outcome::Refused));
    // A refused one leaves no mark.
    let marks = |r: &Raw| r.net().core.cache().len().1;
    r.ask(s, method::NOTE, how::REFUSE, 0);
    assert_eq!(marks(&r), 1);
    for _ in 0..4 {
        assert!(r.ask(s, method::NOTE, how::REPLY, 0).is_reply());
    }
    let run = r.total();
    let no = r.ask(s, method::NOTE, how::REPLY, 0);
    assert_eq!(no.no(), ("overloaded", Outcome::Refused));
    assert_eq!(no.error().retry_after, Some(60_001_000_000));
    assert_eq!(r.total(), run);
    r.pass(60_001);
    assert!(r.ask(s, method::NOTE, how::REPLY, 0).is_reply());
}

#[test]
fn a_replays_capabilities_have_the_first_replys_rights() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let port = r.desk.port.clone();
    let mine = Rights::WRITE.union(Rights::GRANT_REPLY);
    // A memory object with read, of which the server has write too; a
    // session of another server's; and an eventcount.
    let id = r.id();
    let first = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
    let again = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
    assert!(again.replayed);
    for got in [&first, &again] {
        let rights: Vec<_> = got.caps.iter().map(|c| port.rights(*c).unwrap()).collect();
        assert_eq!(rights, [Rights::READ, mine, Rights::READ]);
    }
    assert!(first.caps.iter().all(|c| !again.caps.contains(c)));
    // One badge of the other server's, whose copies the replays give.
    assert_eq!(port.foreign_calls(), (1, 0));
    // A session of this server's: the same badge, and never read.
    let id = r.id();
    let first = r.send(s, method::OPEN, id, NONE, ask(how::REPLY, 0), &[]);
    let again = r.send(s, method::OPEN, id, NONE, ask(how::REPLY, 0), &[]);
    assert!(again.replayed);
    assert_eq!(r.desk.badge(first.caps[0]), r.desk.badge(again.caps[0]));
    for c in [first.caps[0], again.caps[0]] {
        assert_eq!(port.rights(c), Some(mine.union(Rights::GRANT)));
    }
}

#[test]
fn a_replayed_session_whose_badge_ended_is_a_failed_session_ended() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    let first = r.send(s, method::OPEN, id, NONE, ask(how::REPLY, 0), &[]);
    let close = request(0xFF04, r.id(), NONE, &[]);
    assert!(r.octets(first.caps[0], &close, &[]).is_reply());
    let slots = r.desk.port.slots();
    let again = r.send(s, method::OPEN, id, NONE, ask(how::REPLY, 0), &[]);
    assert_eq!(again.no(), ("session_ended", Outcome::Failed));
    assert_eq!(again.error().reason, Some(SessionEnd::CLOSED));
    assert_eq!(r.desk.port.slots(), slots);
    assert_eq!(r.total(), 1);
}

/// The kernel gives no copy for a replay: nothing is lost, and the next
/// retry gets it.
#[test]
fn a_replay_that_cant_be_sent_yet_is_overloaded() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let id = r.id();
    r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
    let slots = r.desk.port.slots();
    for room in 0..3 {
        r.desk.port.leave_room(Some(room));
        let no = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
        assert_eq!(no.no(), ("overloaded", Outcome::Refused));
        assert_eq!(r.desk.port.slots(), slots, "with room for {room}");
    }
    r.desk.port.leave_room(None);
    let got = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
    assert_eq!((got.caps.len(), got.replayed), (3, true));
}

/// The kernel gives no second copy to keep: the method ran, so the answer
/// is an error, which a retry gets too.
#[test]
fn an_answer_that_cant_be_kept_fails() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    for room in 0..6 {
        r.desk.port.leave_room(Some(room));
        let id = r.id();
        let no = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
        assert_eq!(no.no(), ("no_memory", Outcome::Failed), "{room}");
        r.desk.port.leave_room(None);
        let again = r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 3), &[]);
        assert_eq!((again.no(), again.replayed), (no.no(), true));
        assert_eq!(r.desk.port.slots(), slots);
        r.pass(61_000);
    }
}

#[test]
fn an_answer_that_might_not_fit_never_runs() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    // Two of the account's four are held.
    let id = r.id();
    r.send(s, method::GIVE, id, NONE, ask(how::REPLY, 2), &[]);
    let run = r.total();
    // One that asks for one only may still answer with three.
    let no = r.ask(s, method::GIVE, how::REPLY, 1);
    assert_eq!(no.no(), ("overloaded", Outcome::Refused));
    assert_eq!(no.error().retry_after, Some(60_001_000_000));
    assert_eq!(r.total(), run);
    // Once the first has gone, there is room.
    r.pass(60_001);
    assert_eq!(r.ask(s, method::GIVE, how::REPLY, 3).caps.len(), 3);
    r.pass(60_001);
    // A long answer: 10,000 octets for an account, and 4,096 for each.
    for _ in 0..2 {
        let got = r.ask(s, method::BIG, how::REPLY, 4_000);
        assert_eq!(got.told().filling, 4_000);
    }
    let run = r.total();
    let no = r.ask(s, method::BIG, how::REPLY, 1);
    assert_eq!(no.no(), ("overloaded", Outcome::Refused));
    assert_eq!(r.total(), run);
    // Short ones take no octets, so there is always room for the next.
    r.pass(60_001);
    for _ in 0..5 {
        r.ask(s, method::BIG, how::REPLY, 1).told();
    }
}

/// A long answer goes in a memory object, and its replay in the same one.
#[test]
fn a_spilled_answer_is_replayed() {
    let mut r = Raw::new(LIMITS);
    let (_, s) = r.session(1);
    let slots = r.desk.port.slots();
    let n = BIG_MAX as u32 - 9;
    let id = r.id();
    let first = r.send(s, method::BIG, id, NONE, ask(how::REPLY, n), &[]);
    let again = r.send(s, method::BIG, id, NONE, ask(how::REPLY, n), &[]);
    assert!(again.replayed && first.octets.len() == 24);
    assert_eq!(first.told(), again.told());
    assert_eq!(first.told().filling, n as usize);
    assert_eq!(r.desk.port.slots(), slots + 1);
    // The longest that a message holds, and one octet more.
    for (n, len) in [(943, 960), (944, 24)] {
        r.pass(61_000);
        let got = r.ask(s, method::BIG, how::REPLY, n);
        assert_eq!(got.octets.len(), len);
        assert_eq!(got.told().filling, n as usize);
    }
}

/// A client binds until it is refused and dies, a thousand times over. The
/// answers it never got, whose deadlines are a year ahead, go with it.
#[test]
fn crash_and_restart_on_one_grant() {
    let mut r = Raw::new(LIMITS);
    let (_, other) = r.session(2);
    let grant = r.desk.grant(1, None);
    let year = 365 * 24 * 3_600 * 1_000;
    let start = r.desk.port.slots();
    let shared = r.net().core.registry().accounts.shared();
    let mut seen = BTreeSet::new();
    for round in 0..1_000 {
        let mut badges = Vec::new();
        let mut far = 0;
        loop {
            // A bind that the client dies before it hears of.
            let id = r.id();
            let d = r.now() + year;
            let got = r.octets(grant, &bind_octets(id, d), &[]);
            if !got.is_reply() {
                break;
            }
            far += 1;
            badges.push(r.desk.badge(got.caps[0]));
        }
        assert_eq!(far, 2, "round {round}: the floor of cells");
        while let Ok(c) = r.bind(grant) {
            badges.push(r.desk.badge(c));
        }
        assert!(badges.len() >= 6, "round {round}: {}", badges.len());
        r.desk.end_sessions(1);
        for b in &badges {
            assert!(!r.net().core.knows(b.0));
            assert!(seen.insert(*b), "a badge came back");
        }
        // Only the other client's, and the minter's own answer.
        assert_eq!(r.desk.port.slots(), start, "round {round}");
        assert_eq!(r.net().core.registry().accounts.shared(), shared);
        r.desk.port.take_ops();
    }
    assert!(r.ask(other, method::PEEK, how::REPLY, 0).is_reply());
}

fn bind_octets(id: RequestId, deadline: u64) -> Vec<u8> {
    use aspis_interfaces::aspis::bind::v1::methods::bind;
    let req = bind::Request {
        object: None,
        interface: aspis_call::testing::fixtures::COUNTER.id,
        major: 1,
        minimum_minor: 0,
        groups: None,
        credentials: None,
        label: "client".into(),
        unknown_: idl_rt::view::Unknown::default(),
    };
    let mut buf = [0; 900];
    let mut w = idl_rt::wire::Writer::new(&mut buf);
    let cx = idl_rt::wire::EncodeCx::ANY;
    req.encode(&mut w, &cx).unwrap();
    let n = w.len();
    request(1, id, deadline, &buf[..n])
}
