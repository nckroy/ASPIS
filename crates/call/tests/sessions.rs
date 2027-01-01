// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's grants, sessions and badges, who may hold how much of it, and
//! the binds and the minter's calls that make them (ADR 0066, rule 5; ADR
//! 0072, rules 2 to 6; ADR 0082, rule 4).

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeSet;

use aspis_call::{
    accounts::{Accounts, Kind, Payer, Short},
    authorize::{Authorizer, Binder, Decision, Denied, Objects},
    badge::{
        Badge, BadgeKind, EpochSpent, Indexes, MAX_EPOCH, MAX_GENERATION, MAX_KERNEL_VALUE, State,
    },
    grants::{Grant, Groups},
    limits::{
        Bound, Caching, Limits, MAX_BADGES_PER_SESSION, Needs, Served, Shared, StartError, Table,
        Tables, Timing, Worst, caching, check, check_kernel,
    },
    port::{ALL_RIGHTS, Port},
    session::{Closed, Label, Limit, Lookup, MethodSet, NotMade, NotStarted, Object, Of},
    testing::port::{Cap, Ledger, Op},
};
use aspis_interfaces::aspis::{
    bind::{grants::v1 as grants, v1 as bind},
    catalog::v1 as catalog,
    kernel::{fault::v1 as fault, memory::v1 as memory},
};
use common::Rng;
use idl_rt::{
    cap::Rights,
    channel::FailKind,
    error::RpcError,
    meta::{InterfaceMeta, MethodMeta},
    rpc::v1::{
        errors::detail,
        types::{LimitKind, SessionEnd},
    },
    view::Unknown,
};
use world::*;

// ---- Badges ----------------------------------------------------------------

#[test]
fn badge_layout_round_trips_and_no_kind_is_zero() {
    let mut ix = Indexes::<3>::new(0xABC).unwrap();
    let (i, b) = ix.take().unwrap();
    assert_eq!((i, b.0 >> 61), (0, 1));
    let (_, b) = ix.take().unwrap();
    // Epoch at 49, generation at 10, index at 0.
    assert_eq!(b.0, 1 << 61 | 0xABC << 49 | 1 << 10 | 1);
    assert_eq!(
        b.kind(),
        Some(BadgeKind::Session {
            epoch: 0xABC,
            generation: 1,
            index: 1
        })
    );
    for n in [0, 1, 7, u32::MAX] {
        assert_eq!(Badge::grant(n).0, 2 << 61 | u64::from(n));
        assert_eq!(Badge::grant(n).kind(), Some(BadgeKind::Grant(n)));
    }
    for v in [0, 1, MAX_KERNEL_VALUE] {
        let b = Badge::kernel(v).unwrap();
        assert_eq!(b.kind(), Some(BadgeKind::Kernel(v)));
    }
    assert_eq!(Badge::kernel(MAX_KERNEL_VALUE + 1), None);
    // Kind 0, the unused kinds, a grant with bits over its number, and a
    // generation of 0.
    for kind in [0, 4, 5, 6, 7] {
        for rest in [0, 1, MAX_KERNEL_VALUE] {
            assert_eq!(Badge(kind << 61 | rest).kind(), None, "{kind} {rest:x}");
        }
    }
    assert_eq!(Badge(2 << 61 | 1 << 32).kind(), None);
    assert_eq!(Badge(1 << 61 | 5).kind(), None);
}

#[test]
fn a_session_badge_is_never_reused() {
    let mut ix = Indexes::<1>::new(0).unwrap();
    let mut seen = BTreeSet::new();
    let mut last = None;
    for _ in 0..10_000 {
        let (_, b) = ix.take().unwrap();
        assert!(seen.insert(b));
        assert_eq!(ix.state(b), State::Live(0));
        assert_eq!(ix.take(), None);
        if let Some(l) = last.replace(b) {
            assert_eq!(ix.state(l), State::Old);
        }
        assert!(ix.release(b));
        assert!(!ix.release(b));
        assert_eq!(ix.state(b), State::Last(0));
    }
    // The next one, before it is made.
    let (_, b) = ix.take().unwrap();
    assert_eq!(ix.state(Badge(b.0 + (1 << 10))), State::Never);
    assert_eq!(ix.state(Badge(b.0 + 1)), State::Never);
}

#[test]
fn an_index_whose_generation_runs_out_is_retired() {
    let mut ix = Indexes::<2>::at_generation(0, MAX_GENERATION - 1).unwrap();
    let generation = |b: Badge| match b.kind() {
        Some(BadgeKind::Session { generation, .. }) => generation,
        k => panic!("{k:?}"),
    };
    let mut first = Vec::new();
    let mut second = 0;
    for _ in 0..50 {
        let (i, b) = ix.take().unwrap();
        ix.release(b);
        if i == 0 {
            first.push(generation(b));
            // The last one is still known as an old badge, and not as new.
            assert_eq!(ix.state(b), State::Last(0));
        } else {
            second += 1;
        }
    }
    assert_eq!(first, [MAX_GENERATION - 1, MAX_GENERATION]);
    assert_eq!(second, 48);
}

#[test]
fn indexes_wear_evenly() {
    let mut ix = Indexes::<4>::new(0).unwrap();
    let mut got = Vec::new();
    for _ in 0..8 {
        let (i, b) = ix.take().unwrap();
        ix.release(b);
        got.push(i);
    }
    assert_eq!(got, [0, 1, 2, 3, 0, 1, 2, 3]);
}

#[test]
fn managers_of_different_epochs_share_no_badge() {
    let mut old = Indexes::<4>::new(1).unwrap();
    let mut new = Indexes::<4>::new(2).unwrap();
    let mut made = Vec::new();
    for _ in 0..200 {
        let (_, b) = old.take().unwrap();
        old.release(b);
        made.push(b);
    }
    for _ in 0..200 {
        let (_, b) = new.take().unwrap();
        assert!(!made.contains(&b));
        assert_eq!(old.state(b), State::Never);
        new.release(b);
    }
    for b in made {
        assert_eq!(new.state(b), State::Never);
    }
    // The epochs end; they don't start again.
    assert!(Indexes::<4>::new(MAX_EPOCH).is_ok());
    assert_eq!(Indexes::<4>::new(MAX_EPOCH + 1).unwrap_err(), EpochSpent);
    let e = Reg::new(&LIMITS, &T, TABLES, MAX_EPOCH + 1, &SERVED);
    assert_eq!(e.unwrap_err(), NotStarted::Epoch(EpochSpent));

    // The same through a server: its successor on the endpoint knows
    // nothing of an old session, but the grant works again.
    let mut w = World::with_grants(1..2);
    let c = w.bind(1).unwrap();
    let old = w.badge(c);
    let mut next = World::new(1);
    next.mint(1, Some(OBJECT)).unwrap();
    next.allow(1, STORE.id, 1, None).unwrap();
    next.bind(1).unwrap();
    assert_eq!(next.reg.lookup(old), Lookup::Ended(SessionEnd::UNKNOWN));
}

// ---- Accounts --------------------------------------------------------------

const KINDS: [Kind; 7] = [
    Kind::Badge,
    Kind::Held,
    Kind::Stream,
    Kind::Cell,
    Kind::Mark,
    Kind::FarCell,
    Kind::FarMark,
];

/// Charges one at a time until the first refusal.
fn all<const A: usize>(a: &mut Accounts<A>, p: Payer, k: Kind) -> (u8, Short) {
    loop {
        if let Err(e) = a.charge(p, k, 1) {
            return (a.held(p, k), e);
        }
    }
}

#[test]
fn a_greedy_client_leaves_every_other_grant_its_floor() {
    let mut w = World::with_grants(0..16);
    let greedy = w.payer(0);
    // Through binds, all it can.
    let mut badges = 0;
    while w.bind(0).is_ok() {
        badges += 1;
    }
    assert_eq!(badges, 8);
    let e = w.bind(0).unwrap_err();
    let sessions = LimitKind::SESSIONS.0.into();
    assert_eq!(
        (e.name.as_str(), e.detail),
        ("resource_limit", vec![sessions, 8])
    );
    // And of everything else.
    let mut took = |k| all(&mut w.reg.accounts, greedy, k);
    assert_eq!(took(Kind::Held), (4, Short::Account { maximum: 4 }));
    assert_eq!(took(Kind::Stream), (4, Short::Account { maximum: 4 }));
    assert_eq!(took(Kind::Cell), (32, Short::Account { maximum: 32 }));
    assert_eq!(took(Kind::Mark), (32, Short::Account { maximum: 32 }));
    // Two more like it, and the server's own account.
    for p in [w.payer(1), w.payer(2), Payer::SERVER] {
        for k in KINDS {
            all(&mut w.reg.accounts, p, k);
        }
    }
    assert_eq!(w.reg.accounts.shared().slots, 0);
    // Every other grant still has what is kept for it.
    for n in 3..16 {
        for _ in 0..2 {
            w.bind(n).unwrap();
        }
        let e = w.bind(n).unwrap_err();
        assert_eq!(e.detail, [sessions, 2], "what it holds now");
        let p = w.payer(n);
        for (k, floor) in [
            (Kind::Held, 1),
            (Kind::Stream, 1),
            (Kind::Cell, 2),
            (Kind::Mark, 2),
        ] {
            w.reg.accounts.charge(p, k, floor).unwrap();
        }
    }
}

#[test]
fn four_greedy_grants_empty_the_pool_and_no_more() {
    let l = Limits::DEFAULT;
    let shared = check(&l, &T, &Tables::for_limits(&l).unwrap(), &OLD).unwrap();
    // The runtime's 32, and 4 for each of 16 grants.
    assert_eq!(
        shared,
        Shared {
            slots: 128 - 32 - 16 * 4,
            cells: 128 - 17 * 2,
            marks: 128 - 17 * 2,
        }
    );
    let mut w = World::with_grants(0..5);
    let mut a = Accounts::<17>::new(&l, shared);
    // The grants' own accounts are the registry's to open, so these are
    // charged as issued ones.
    let issued = Limits {
        grants: 0,
        issued: 16,
        ..l
    };
    assert_eq!(a.open_issued(), None, "the limits name none");
    let n = check(&issued, &T, &Tables::for_limits(&issued).unwrap(), &OLD).unwrap();
    assert_eq!(n.slots, shared.slots + 16, "an issued account has no grant");
    a = Accounts::new(&issued, shared);
    let p: Vec<Payer> = (0..5).map(|_| a.open_issued().unwrap()).collect();
    let mut got = Vec::new();
    for &p in &p[..4] {
        got.push((all(&mut a, p, Kind::Badge).0, all(&mut a, p, Kind::Held).0));
    }
    // 9 of the 32 shared slots each, but for the fourth, which gets 5.
    assert_eq!(got, [(8, 4), (8, 4), (8, 4), (7, 1)]);
    assert_eq!(a.shared().slots, 0);
    assert_eq!(
        all(&mut a, p[4], Kind::Badge),
        (2, Short::Shared { held: 2 })
    );
    let cells: Vec<u8> = p.iter().map(|&p| all(&mut a, p, Kind::Cell).0).collect();
    assert_eq!(cells, [32, 32, 32, 2 + 4, 2]);
    // All of it comes back.
    for &p in &p {
        for k in KINDS {
            let n = a.held(p, k);
            a.release(p, k, n);
        }
        assert!(a.is_empty(p));
        assert!(a.close_issued(p));
        assert_eq!(a.charge(p, Kind::Badge, 1), Err(Short::Closed));
        assert!(!a.close_issued(p));
    }
    assert_eq!(a.shared(), shared);
    // The registry's own accounts draw on the same sums.
    let p = w.payer(4);
    assert_eq!(all(&mut w.reg.accounts, p, Kind::Badge).0, 8);
}

/// Every charge and release against a recount of every pool.
#[test]
fn accounts_match_a_recount() {
    let l = Limits {
        grants: 0,
        issued: 4,
        slots: 32 + 4 * 4 + 9,
        cells: Table {
            total: 20,
            floor: 2,
            max: 9,
        },
        marks: Table {
            total: 12,
            floor: 1,
            max: 9,
        },
        spilled_per_account: 100,
        streams: Bound { floor: 1, max: 5 },
        ..Limits::DEFAULT
    };
    let start = check(&l, &T, &Tables::for_limits(&l).unwrap(), &SERVED).unwrap();
    assert_eq!(start.slots, 9);
    let bound = |k| match k {
        Kind::Badge => l.badges,
        Kind::Held => l.held,
        Kind::Stream => l.streams,
        Kind::Cell => Bound { floor: 2, max: 9 },
        Kind::Mark => Bound { floor: 1, max: 9 },
        Kind::FarCell => Bound { floor: 2, max: 2 },
        Kind::FarMark => Bound { floor: 1, max: 1 },
    };
    let mut a = Accounts::<5>::new(&l, start);
    let mut p = vec![Payer::SERVER];
    p.extend(std::iter::from_fn(|| a.open_issued()));
    assert_eq!(p.len(), 5);
    let mut held = [[0u8; 7]; 5];
    let mut octets = [0u32; 5];
    let pools = |held: &[[u8; 7]; 5]| {
        let used = |kinds: &[usize]| -> u16 {
            held.iter()
                .flat_map(|h| {
                    kinds
                        .iter()
                        .map(|&k| h[k].saturating_sub(bound(KINDS[k]).floor))
                })
                .map(u16::from)
                .sum()
        };
        [
            start.slots.checked_sub(used(&[0, 1, 2])),
            start.cells.checked_sub(used(&[3])),
            start.marks.checked_sub(used(&[4])),
        ]
    };
    let mut rng = Rng(7);
    let (mut fits, mut full) = (0, 0);
    for _ in 0..50_000 {
        let i = rng.below(5);
        if rng.below(5) < 2 {
            let k = rng.below(7);
            let n = rng.below(usize::from(held[i][k]) + 1) as u8;
            a.release(p[i], KINDS[k], n);
            held[i][k] -= n;
            let n = rng.below(octets[i] as usize + 1) as u32;
            a.release_spilled(p[i], n);
            octets[i] -= n;
        } else {
            let needs: Vec<(Kind, u8)> = (0..rng.below(4))
                .map(|_| (KINDS[rng.below(7)], rng.below(4) as u8))
                .collect();
            let more = rng.below(60) as u32;
            let mut after = held;
            for &(k, n) in &needs {
                after[i][k as usize] += n;
            }
            // It fits when every bound does and no pool goes below nothing.
            let want = KINDS.iter().all(|&k| after[i][k as usize] <= bound(k).max)
                && octets[i] + more <= 100
                && pools(&after).iter().all(Option::is_some);
            assert_eq!(a.charge_all(p[i], &needs, more).is_ok(), want, "{needs:?}");
            if want {
                held = after;
                octets[i] += more;
                fits += 1;
            } else {
                full += 1;
            }
        }
        for (p, h) in p.iter().zip(&held) {
            assert_eq!(KINDS.map(|k| a.held(*p, k)), *h);
        }
        let s = a.shared();
        assert_eq!(
            [s.slots, s.cells, s.marks].map(Some),
            pools(&held),
            "the pools"
        );
    }
    assert!(fits > 5_000 && full > 5_000, "{fits} {full}");
}

#[test]
fn far_entries_never_take_the_pool() {
    let mut w = World::with_grants(0..2);
    let p = w.payer(0);
    let a = &mut w.reg.accounts;
    let before = a.shared();
    // As the cache charges an answer whose deadline is far ahead.
    let far = [(Kind::Cell, 1), (Kind::FarCell, 1)];
    let mark = [(Kind::Mark, 1), (Kind::FarMark, 1)];
    for needs in [far, mark] {
        a.charge_all(p, &needs, 0).unwrap();
        a.charge_all(p, &needs, 0).unwrap();
        let e = a.charge_all(p, &needs, 0).unwrap_err();
        assert_eq!(e, Short::Account { maximum: 2 });
    }
    assert_eq!(a.shared(), before);
    assert_eq!((a.held(p, Kind::Cell), a.held(p, Kind::Mark)), (2, 2));
    // Near ones still may, and they end within the window.
    a.charge(p, Kind::Cell, 30).unwrap();
    assert_eq!(a.shared().cells, before.cells - 30);
}

// ---- Starting --------------------------------------------------------------

static WITH_STREAM: [Served; 1] = [Served {
    meta: &catalog::META,
    highest_minor: 0,
}];

fn start(l: &Limits, served: &[Served]) -> Result<Shared, StartError> {
    let tables = Tables::for_limits(l).unwrap_or(TABLES);
    check(l, &T, &tables, served)
}

#[test]
fn start_refuses_limits_that_dont_add_up() {
    let d = Limits::DEFAULT;
    assert!(start(&d, &OLD).is_ok());
    assert!(start(&LIMITS, &SERVED).is_ok());
    let bound = |floor, max| Bound { floor, max };
    let table = |total, floor, max| Table { total, floor, max };
    let cases = [
        // 32 for the runtime, 17 grants of 4 each and one spare slot short.
        (
            Limits { slots: 95, ..d },
            StartError::Slots { need: 96, have: 95 },
        ),
        (
            Limits { grants: 25, ..d },
            StartError::Slots {
                need: 132,
                have: 128,
            },
        ),
        // The server's own account needs its floors too.
        (
            Limits {
                runtime_slots: 0,
                slots: 66,
                ..d
            },
            StartError::Slots { need: 67, have: 66 },
        ),
        (
            Limits { issued: 11, ..d },
            StartError::Slots {
                need: 129,
                have: 128,
            },
        ),
        (
            Limits {
                cells: table(33, 2, 32),
                ..d
            },
            StartError::Cells { need: 34, have: 33 },
        ),
        (
            Limits {
                marks: table(33, 2, 32),
                ..d
            },
            StartError::Marks { need: 34, have: 33 },
        ),
        (
            Limits {
                badges: bound(3, 2),
                ..d
            },
            StartError::FloorAboveMaximum,
        ),
        (
            Limits {
                marks: table(200, 3, 2),
                ..d
            },
            StartError::FloorAboveMaximum,
        ),
        (
            Limits {
                badges: bound(0, 8),
                ..d
            },
            StartError::NoRoomForABind,
        ),
        (
            Limits {
                cells: table(128, 0, 8),
                ..d
            },
            StartError::NoRoomForABind,
        ),
        (
            Limits {
                cells_per_badge: 0,
                ..d
            },
            StartError::NoRoomForABind,
        ),
        (
            Limits {
                badges_per_session: 0,
                ..d
            },
            StartError::BadgesPerSession,
        ),
        (
            Limits {
                badges_per_session: MAX_BADGES_PER_SESSION + 1,
                ..d
            },
            StartError::BadgesPerSession,
        ),
    ];
    for (l, want) in cases {
        assert_eq!(start(&l, &OLD), Err(want), "{l:?}");
    }
    // One more slot, and the sums are right.
    assert_eq!(start(&Limits { slots: 96, ..d }, &OLD).unwrap().slots, 0);
    let l = Limits { issued: 10, ..d };
    assert_eq!(start(&l, &OLD).unwrap().slots, 2);

    let tables = Tables::for_limits(&d).unwrap();
    for t in [
        Timing { hz: 0, ..T },
        Timing {
            kernel_window: T.window,
            ..T
        },
    ] {
        assert_eq!(check(&d, &t, &tables, &OLD), Err(StartError::Timing));
    }
}

/// The default interface, changed.
fn with(f: impl FnOnce(&mut InterfaceMeta)) -> Served {
    let mut m = STORE;
    f(&mut m);
    Served {
        meta: Box::leak(Box::new(m)),
        highest_minor: 0,
    }
}

fn with_method(f: impl FnOnce(&mut MethodMeta)) -> Served {
    let mut m = STORE.methods[0];
    f(&mut m);
    with(|i| i.methods = Box::leak(Box::new([m])))
}

#[test]
fn start_refuses_what_a_server_cant_serve() {
    let d = Limits::DEFAULT;
    let refused = |served: &[Served]| start(&d, served).unwrap_err();
    let interface = STORE.name;
    let no_room = |needs| StartError::NoRoomForAMethod {
        interface,
        method: 1,
        needs,
    };
    assert_eq!(
        refused(&WITH_STREAM),
        StartError::NoRoomForAMethod {
            interface: catalog::NAME,
            method: 2,
            needs: Needs::Stream
        }
    );
    assert!(start(&LIMITS, &WITH_STREAM).is_ok());
    // One-way methods need marks, unless running them twice is harmless.
    let marks = Table {
        total: 0,
        floor: 0,
        max: 0,
    };
    let unmarked = Limits { marks, ..d };
    let oneway = with_method(|m| (m.oneway, m.reply) = (true, None));
    assert!(start(&d, &[oneway]).is_ok());
    assert_eq!(start(&unmarked, &[oneway]), Err(no_room(Needs::Mark)));
    let harmless = with_method(|m| (m.oneway, m.reply, m.idempotent) = (true, None, true));
    assert!(start(&unmarked, &[harmless]).is_ok());
    // A cached reply that no account may keep. One capability fewer fits.
    let caps = |n, spill| {
        with_method(|m| {
            let r = m.reply.as_mut().unwrap();
            (r.caps, r.may_spill, r.max) = (n, spill, 5_000);
        })
    };
    let never = StartError::ReplyNeverFits {
        interface,
        method: 1,
    };
    let tight = Limits {
        held: Bound { floor: 1, max: 2 },
        spilled_per_account: 5_000,
        ..d
    };
    assert_eq!(start(&tight, &[caps(3, false)]), Err(never));
    assert!(start(&tight, &[caps(2, false)]).is_ok());
    assert_eq!(start(&tight, &[caps(2, true)]), Err(never));
    assert!(start(&tight, &[caps(1, true)]).is_ok());
    assert_eq!(refused(&[caps(1, true)]), never, "no octets to spill to");
    let less = Limits {
        spilled_per_account: 4_999,
        ..tight
    };
    assert_eq!(start(&less, &[caps(1, true)]), Err(never));
    // What isn't cached may answer as it likes.
    let mut read = *caps(3, true).meta;
    let mut m = read.methods[0];
    m.readonly = true;
    read.methods = Box::leak(Box::new([m]));
    assert!(start(&d, &[with(|i| *i = read)]).is_ok());

    let twice = [SERVED[0], SERVED[1], SERVED[0]];
    assert_eq!(refused(&twice), StartError::ServedTwice { interface });
    let newer = Served {
        highest_minor: 3,
        ..SERVED[0]
    };
    assert_eq!(refused(&[newer]), StartError::MinorNotKnown { interface });
    let many = StartError::TooManyToServe { interface };
    let methods = |n| with(|i| i.methods = Vec::leak(vec![STORE.methods[0]; n]));
    assert!(start(&d, &[methods(256)]).is_ok());
    assert_eq!(refused(&[methods(257)]), many);
    let groups = |n| with(|i| i.groups = Vec::leak(vec!["read"; n]));
    assert!(start(&d, &[groups(64)]).is_ok());
    assert_eq!(refused(&[groups(65)]), many);
    let majors: Vec<Served> = (0..17).map(|n| with(|i| i.major = n)).collect();
    assert!(start(&d, &majors[..16]).is_ok());
    assert_eq!(refused(&majors), many);
    let ids: Vec<Served> = (0..=256u16)
        .map(|n| with(|i| i.id[..2].copy_from_slice(&n.to_be_bytes())))
        .collect();
    assert!(start(&d, &ids[..256]).is_ok());
    assert_eq!(refused(&ids), many);
    // Kernel interfaces have no sessions, and the runtime serves the bind
    // and the minter itself. A grant that allowed the minter would hand it
    // to a client.
    for meta in [&memory::META, &fault::META, &bind::META, &grants::META] {
        let s = Served {
            meta,
            highest_minor: 0,
        };
        let interface = meta.name;
        assert_eq!(refused(&[s]), StartError::NotForSessions { interface });
    }

    let full = ALL_RIGHTS;
    let less = Rights(ALL_RIGHTS.0 & !Rights::GRANT.0);
    assert_eq!(check_kernel(&d, full, full, false), Ok(()));
    assert_eq!(
        check_kernel(&d, less, full, false),
        Err(StartError::ReceiveWithoutGrant)
    );
    assert_eq!(
        check_kernel(&d, full, less, false),
        Err(StartError::ReplyWithoutGrant)
    );
    assert_eq!(
        check_kernel(&d, full, full, true),
        Err(StartError::FaultsWithoutSpares)
    );
    let spare = Limits {
        spare_replies: 1,
        ..d
    };
    assert_eq!(check_kernel(&spare, full, full, true), Ok(()));
}

#[test]
fn what_is_cached_and_what_an_answer_can_take() {
    let of = |f: &dyn Fn(&mut MethodMeta)| {
        let mut m = STORE.methods[0];
        f(&mut m);
        (caching(&m), Worst::of(&m))
    };
    let none = Worst::default();
    assert_eq!(of(&|_| ()), (Caching::Answer, none));
    assert_eq!(of(&|m| m.idempotent = true).0, Caching::Nothing);
    assert_eq!(of(&|m| m.readonly = true).0, Caching::Nothing);
    let oneway = of(&|m| (m.oneway, m.reply) = (true, None));
    assert_eq!(oneway, (Caching::Seen, none));
    let spills = of(&|m| {
        let r = m.reply.as_mut().unwrap();
        (r.max, r.caps, r.may_spill) = (4_000, 2, true);
    });
    let worst = Worst {
        held: 3,
        spilled: 4_000,
    };
    assert_eq!(spills.1, worst);
}

/// The tables that a server is asked for are long enough for everything its
/// accounts may hold, and one row fewer is refused.
#[test]
fn every_session_has_room_in_its_tables() {
    let need = Tables::for_limits(&LIMITS).unwrap();
    // 17 accounts of 2 badges and 1 stream, and the 16 shared slots.
    assert_eq!((need.badges, need.streams), (17 * 2 + 16, 17 + 16));
    // With little to share, it is the pool that ends it, and with much, the
    // accounts' maxima.
    let few = Limits {
        grants: 1,
        ..LIMITS
    };
    assert_eq!(Tables::for_limits(&few).unwrap().badges, 2 * 8);
    let short: [fn(&mut Tables); 6] = [
        |t| t.grants -= 1,
        |t| t.accounts -= 1,
        |t| t.badges -= 1,
        |t| t.streams -= 1,
        |t| t.cells -= 1,
        |t| t.marks -= 1,
    ];
    assert!(check(&LIMITS, &T, &need, &SERVED).is_ok());
    for f in short {
        let mut t = need;
        f(&mut t);
        let e = check(&LIMITS, &T, &t, &SERVED).unwrap_err();
        assert_eq!(e, StartError::TableTooShort { need });
    }

    // Every account takes all the badges it can, in a registry with not
    // one row more. No table is what stops any of them.
    type Exact = aspis_call::session::Registry<Cap, 16, 17, 50>;
    let mut r = Exact::new(&LIMITS, &T, TABLES, 0, &SERVED).unwrap();
    let port = Ledger::new();
    let mut w = Rest::default();
    let mut total = 0;
    let mut grow = |r: &mut Exact, p| loop {
        let all = Groups::All;
        match r.issue(p, None, 0, all, Object::Unnamed, false, "", &port) {
            Ok(o) => {
                port.send(o.cap);
                total += 1;
            }
            Err(NotMade::Limit(l)) => {
                assert_eq!(l.kind, LimitKind::SESSIONS);
                assert!(l.maximum <= 8, "{l:?}: a table, not an account");
                return;
            }
            Err(e) => panic!("{e:?}"),
        }
    };
    grow(&mut r, Payer::SERVER);
    for n in 0..16 {
        let mut m = aspis_call::grants::Minter::new(&mut r, &port, &mut w);
        let req = grants::methods::mint::Request {
            number: n,
            object: None,
            role: None,
            label: "".into(),
            remote: false,
            unknown_: Unknown::default(),
        };
        grants::Server::mint(&mut m, &ctx(Badge(0)), req).unwrap();
        let p = r.payer_of(r.grant_of(n).unwrap());
        grow(&mut r, p);
    }
    assert_eq!(total, 50);
}

// ---- Sessions --------------------------------------------------------------

#[test]
fn a_bind_opens_a_session() {
    let mut w = World::with_grants(4..5);
    let (c, minor) = w.bind_to(&One, 4, bind_req(Some(OBJECT), None)).unwrap();
    assert_eq!(minor, 2);
    let Lookup::Session(id) = w.reg.lookup(w.badge(c)) else {
        panic!("a session's badge");
    };
    let s = w.reg.session(id).unwrap();
    assert_eq!(s.of, Of::Served(0));
    assert_eq!(w.reg.meta(s.of).unwrap().name, STORE.name);
    assert_eq!(
        (s.object, s.remote, s.badges),
        (Object::Id(OBJECT), false, 1)
    );
    assert_eq!((s.state().minor, s.state().remote), (2, false));
    assert_eq!(s.label.as_str(), "client");
    // Every method, the one in no group too.
    assert!((0..4).all(|i| s.granted.contains(i)));
    assert!((4..300).all(|i| !s.granted.contains(i)));
    // A grant's badge is a grant's, and says whose.
    let Lookup::Grant(g) = w.reg.lookup(Badge::grant(4)) else {
        panic!("a grant's badge");
    };
    let g = w.reg.grant(g).unwrap();
    assert_eq!((g.number, g.object, g.role), (4, Some(OBJECT), Some(7)));
    assert_eq!(g.label.as_str(), "client");
    // Others are nobody's, but for the kernel's.
    let unknown = Lookup::Ended(SessionEnd::UNKNOWN);
    for b in [
        Badge(0),
        Badge::grant(5),
        Badge(u64::MAX),
        Badge(1 << 61 | 1 << 10 | 1023),
    ] {
        assert_eq!(w.reg.lookup(b), unknown);
    }
    let fault = Badge::kernel(77).unwrap();
    assert_eq!(w.reg.lookup(fault), Lookup::Kernel(77));
}

/// A session has its grant's role, and so has every badge of it (C20b): a
/// driver of the PCIe driver's is told apart by it.
#[test]
fn a_session_has_its_grants_role() {
    let mut w = World::new(0);
    for (number, role) in [(1, Some(7)), (2, None), (3, Some(0))] {
        w.mint_as(number, Some(OBJECT), role).unwrap();
        w.allow(number, STORE.id, 1, None).unwrap();
        let first = w.bind(number).unwrap();
        let first = w.badge(first);
        let second = w.reg.dup(first, false, &w.port).unwrap().badge;
        assert_ne!(first, second);
        for b in [first, second] {
            let Lookup::Session(id) = w.reg.lookup(b) else {
                panic!("a session's badge");
            };
            assert_eq!(w.reg.session(id).unwrap().role, role, "grant {number}");
        }
    }
}

/// A session that opens later has a larger number, whatever ended before it,
/// though it gets the row of one that ended. A driver tells by it which of a
/// client's sessions is the newer (C24).
#[test]
fn a_sessions_number_only_grows() {
    let mut w = World::with_grants(0..2);
    let number = |w: &World, b: Badge| {
        let Lookup::Session(id) = w.reg.lookup(b) else {
            panic!("a session's badge");
        };
        (w.reg.session(id).unwrap().number, id)
    };
    let mut last = 0;
    let mut rows = BTreeSet::new();
    for round in 0..200 {
        // One that stays, and one that ends before it.
        let c = w.bind(round % 2).unwrap();
        let old = w.badge(c);
        let c = w.bind(1 - round % 2).unwrap();
        let new = w.badge(c);
        let ((first, _), (second, id)) = (number(&w, old), number(&w, new));
        assert!(last < first && first < second, "{last} {first} {second}");
        // Another badge of the session has the session's, and takes none.
        let dup = w.reg.dup(old, false, &w.port).unwrap().badge;
        assert_eq!(number(&w, dup).0, first);
        w.reg.close_badge(old, &w.port, &mut w.rest);
        assert_eq!(number(&w, dup).0, first, "it outlives the first badge");
        w.reg.close_badge(dup, &w.port, &mut w.rest);
        w.reg.close_badge(new, &w.port, &mut w.rest);
        rows.insert(format!("{id:?}"));
        last = second;
    }
    assert_eq!(last, 400, "one for each session, and none for a dup");
    assert!(rows.len() < 10, "the rows were used again: {rows:?}");
    // A bind that is refused opens none.
    assert!(w.bind_to(&One, 0, bind_req(Some([1; 32]), None)).is_err());
    let c = w.bind(0).unwrap();
    assert_eq!(number(&w, w.badge(c)).0, 401);
}

#[test]
fn each_badge_closes_alone_and_the_last_ends_the_session() {
    let mut w = World::with_grants(0..1);
    let c = w.bind(0).unwrap();
    let first = w.badge(c);
    let second = w.reg.dup(first, false, &w.port).unwrap();
    let id = second.session;
    assert_eq!(w.reg.lookup(first), Lookup::Session(id));
    assert_eq!(w.reg.lookup(second.badge), Lookup::Session(id));
    assert_ne!(first, second.badge);
    assert_eq!(w.reg.session(id).unwrap().badges, 2);
    let theirs = w.port.send(second.cap);
    w.port.take_ops();

    let closed = w.reg.close_badge(first, &w.port, &mut w.rest);
    assert_eq!(closed, Closed::Badge);
    // Every copy of that badge is gone, and the other works.
    assert_eq!(
        (w.port.rights(c), w.port.rights(theirs)),
        (None, Some(Rights(14)))
    );
    let ended = |why| Lookup::Ended(why);
    assert_eq!(w.reg.lookup(first), ended(SessionEnd::CLOSED));
    assert_eq!(w.reg.lookup(second.badge), Lookup::Session(id));
    assert!(w.rest.ended.is_empty());
    let twice = w.reg.close_badge(first, &w.port, &mut w.rest);
    assert_eq!(twice, Closed::NotLive);
    assert_eq!(w.reg.dup(first, false, &w.port), Err(NotMade::NotLive));

    let closed = w.reg.close_badge(second.badge, &w.port, &mut w.rest);
    assert_eq!(closed, Closed::Session);
    assert_eq!(w.rest.ended, [(id, SessionEnd::CLOSED)]);
    assert!(w.reg.session(id).is_none());
    assert_eq!(w.port.rights(theirs), None);
    // A grant is no session: it can't be closed or duplicated.
    let g = Badge::grant(0);
    assert_eq!(w.reg.dup(g, false, &w.port), Err(NotMade::NotLive));
    let closed = w.reg.close_badge(g, &w.port, &mut w.rest);
    assert_eq!(closed, Closed::NotLive);
}

/// Whether an account still has a session of an interface, which a server
/// asks since nothing tells it when one ends (C35).
#[test]
fn a_server_can_ask_whether_a_client_is_still_there() {
    let mut w = World::with_grants(0..2);
    let (client, other) = (w.payer(0), w.payer(1));
    let has = |w: &World, payer| [0, 1, 2].map(|served| w.reg.has_session(payer, served));
    let (none, store) = ([false; 3], [true, false, false]);
    assert_eq!(has(&w, client), none);

    // One session: of this account, and of this interface.
    let c = w.bind(0).unwrap();
    let first = w.badge(c);
    assert_eq!((has(&w, client), has(&w, other)), (store, none));
    assert_eq!(has(&w, Payer::SERVER), none);
    let minter = w.reg.issue_minter(&w.port).unwrap();
    assert_eq!(has(&w, Payer::SERVER), none, "the minter's isn't served");
    assert!(w.reg.session(minter.session).is_some());

    // It lasts as long as its last badge.
    let second = w.reg.dup(first, false, &w.port).unwrap().badge;
    w.reg.close_badge(first, &w.port, &mut w.rest);
    assert_eq!(has(&w, client), store);
    w.reg.close_badge(second, &w.port, &mut w.rest);
    assert_eq!((has(&w, client), has(&w, other)), (none, none));

    // Two sessions, of two interfaces, and each ends by itself. Then the
    // grant's holder is gone.
    let object = Object::Unnamed;
    let open = |w: &mut World, payer, served| {
        let all = Groups::All;
        let o = w
            .reg
            .issue(payer, None, served, all, object, false, "", &w.port);
        o.unwrap().badge
    };
    let catalog = open(&mut w, client, 2);
    let _ = open(&mut w, client, 0);
    let _ = open(&mut w, other, 0);
    assert_eq!(has(&w, client), [true, false, true]);
    w.reg.close_badge(catalog, &w.port, &mut w.rest);
    assert_eq!((has(&w, client), has(&w, other)), (store, store));
    w.end(0).unwrap();
    assert_eq!((has(&w, client), has(&w, other)), (none, store));
}

/// A server can ask which sessions of an interface a role has, and which is
/// the newest.
#[test]
fn a_server_can_ask_which_sessions_a_role_has() {
    let mut w = World::new(0);
    for (number, role) in [(1, Some(7)), (2, Some(8)), (3, None), (4, Some(7))] {
        w.mint_as(number, Some(OBJECT), role).unwrap();
        w.allow(number, STORE.id, 1, None).unwrap();
    }
    let numbers = |w: &World| {
        let mut all: Vec<u64> = w.reg.numbers(0, 7).collect();
        all.sort_unstable();
        all
    };
    let open = |w: &mut World, grant| {
        let c = w.bind(grant).unwrap();
        let badge = w.badge(c);
        (badge, w.reg.session_on(badge).unwrap().1.number)
    };
    assert_eq!(numbers(&w), []);
    let (first, a) = open(&mut w, 1);
    assert_eq!(numbers(&w), [a]);
    // Of another role, of none, and none of another interface.
    let ((_, other), _) = (open(&mut w, 2), open(&mut w, 3));
    assert_eq!(numbers(&w), [a]);
    assert_eq!(w.reg.numbers(0, 8).collect::<Vec<_>>(), [other]);
    assert_eq!(w.reg.numbers(1, 7).count(), 0);
    // Of another grant with this role.
    let (second, b) = open(&mut w, 4);
    assert!(b > a);
    assert_eq!(numbers(&w), [a, b]);

    // Each lasts as long as its last badge.
    let copy = w.reg.dup(first, false, &w.port).unwrap().badge;
    w.reg.close_badge(first, &w.port, &mut w.rest);
    assert_eq!(numbers(&w), [a, b]);
    w.reg.close_badge(copy, &w.port, &mut w.rest);
    assert_eq!(numbers(&w), [b]);
    w.reg.close_badge(second, &w.port, &mut w.rest);
    assert_eq!(numbers(&w), []);
}

/// Whether an object still has a session, on whoever's account, and the end of
/// all of them once the object is gone (C45a).
#[test]
fn a_server_can_ask_whether_an_object_is_still_held() {
    let mut w = World::with_grants(0..2);
    let (first, second) = (w.payer(0), w.payer(1));
    let [one, two] = [Object::Local(1), Object::Local(2)];
    let open = |w: &mut World, payer, served, object| {
        let o = w
            .reg
            .issue(payer, None, served, Groups::All, object, false, "", &w.port);
        o.unwrap().badge
    };
    let has = |w: &World, object| [0, 1, 2].map(|served| w.reg.has_session_on(&object, served));
    assert_eq!((has(&w, one), has(&w, two)), ([false; 3], [false; 3]));
    // The minter's session has an object too, and no place in the list.
    w.reg.issue_minter(&w.port).unwrap();
    assert_eq!(has(&w, Object::Unnamed), [false; 3]);

    // The session lasts as long as its last badge, and says nothing of another
    // object or interface.
    let a = open(&mut w, first, 0, one);
    assert_eq!(has(&w, one), [true, false, false]);
    assert_eq!(has(&w, two), [false; 3]);
    assert_eq!(has(&w, Object::Id([1; 32])), [false; 3]);
    let dup = w.reg.dup(a, false, &w.port).unwrap().badge;
    w.reg.close_badge(a, &w.port, &mut w.rest);
    assert_eq!(has(&w, one), [true, false, false]);
    w.reg.close_badge(dup, &w.port, &mut w.rest);
    assert_eq!(has(&w, one), [false; 3]);

    // All sessions of one interface on one object, of both accounts, and none
    // else.
    let mine = open(&mut w, first, 0, one);
    let theirs = open(&mut w, second, 0, one);
    let other_interface = open(&mut w, first, 2, one);
    let other_object = open(&mut w, first, 0, two);
    let end = |w: &mut World, object: &Object| {
        w.reg
            .end_sessions_on(object, 0, SessionEnd::CLOSED, &w.port, &mut w.rest)
    };
    assert_eq!(end(&mut w, &one), 2);
    for b in [mine, theirs] {
        assert_eq!(w.reg.lookup(b), Lookup::Ended(SessionEnd::CLOSED));
    }
    for b in [other_interface, other_object] {
        assert!(matches!(w.reg.lookup(b), Lookup::Session(_)));
    }
    assert_eq!(has(&w, one), [false, false, true]);
    assert_eq!(has(&w, two), [true, false, false]);
    assert_eq!(w.reg.accounts.held(first, Kind::Badge), 2);
    assert_eq!(w.reg.accounts.held(second, Kind::Badge), 0);
    assert_eq!(end(&mut w, &one), 0, "nothing is left to end");
}

/// A released badge takes three steps, in order, and its slot comes back.
#[test]
fn every_kept_copy_ends_deleted() {
    let mut w = World::with_grants(0..3);
    let start = w.port.slots();
    assert_eq!(start, 3, "each grant's kept copy");
    let mut badges = Vec::new();
    for n in 0..3 {
        for _ in 0..2 {
            let c = w.bind(n).unwrap();
            badges.push(w.badge(c));
            let o = w.reg.dup(w.badge(c), false, &w.port).unwrap();
            badges.push(o.badge);
            w.port.send(o.cap);
        }
    }
    assert_eq!(w.port.slots(), start + badges.len());
    w.port.take_ops();
    for n in 0..3 {
        w.end(n).unwrap();
    }
    let ops = w.port.take_ops();
    let want: Vec<Op> = badges
        .iter()
        .flat_map(|&b| [Op::Revoke(b), Op::CancelSends(b), Op::DeleteKept(b)])
        .collect();
    assert_eq!(ops.len(), want.len());
    for three in want.chunks(3) {
        assert!(ops.chunks(3).any(|o| o == three), "{three:?}");
    }
    assert_eq!(w.port.slots(), start);
    for n in 0..3 {
        let p = w.payer(n);
        assert!(w.reg.accounts.is_empty(p));
    }
}

/// What the kernel refuses leaves nothing behind, at whichever step.
#[test]
fn a_session_that_cant_be_made_leaves_nothing() {
    let mut w = World::with_grants(0..1);
    let mine = w.bind(0).unwrap();
    let badge = w.badge(mine);
    let (slots, shared) = (w.port.slots(), w.reg.accounts.shared());
    let p = w.payer(0);
    for room in [0, 1] {
        w.port.leave_room(Some(room));
        let id = w.grant(0);
        let mut boot = aspis_call::authorize::Bootstrap;
        let mut b = aspis_call::authorize::Binder::new(&mut w.reg, &w.port, &mut boot, &One, id);
        let e = bind::Server::bind(&mut b, &ctx(Badge::grant(0)), bind_req(None, None));
        let e = format!("{:?}", e.unwrap_err().kind);
        assert!(e.contains("NoMemory"), "{e}");
        w.port.leave_room(Some(room));
        let e = w.reg.dup(badge, false, &w.port);
        assert!(matches!(e, Err(NotMade::Port(_))), "{e:?}");
        assert_eq!(w.port.slots(), slots);
        assert_eq!(w.reg.accounts.shared(), shared);
        assert_eq!(w.reg.accounts.held(p, Kind::Badge), 1);
        // A grant that can't be made isn't there either.
        w.port.leave_room(Some(room));
        let mut m = aspis_call::grants::Minter::new(&mut w.reg, &w.port, &mut w.rest);
        let req = grants::methods::mint::Request {
            number: 9,
            object: None,
            role: None,
            label: "".into(),
            remote: false,
            unknown_: Unknown::default(),
        };
        assert!(grants::Server::mint(&mut m, &ctx(Badge(0)), req).is_err());
        assert_eq!(w.reg.grant_of(9), None);
        assert_eq!(w.port.slots(), slots);
    }
    // However often it fails: more times than there are indexes.
    for _ in 0..100 {
        w.port.leave_room(Some(1));
        assert!(w.reg.dup(badge, false, &w.port).is_err());
    }
    w.port.leave_room(None);
    w.bind(0).unwrap();
    w.mint(9, None).unwrap();
}

/// No client ever holds read, the right to receive every client's messages.
#[test]
fn a_copy_of_a_badge_never_has_read() {
    let mut w = World::with_grants(0..1);
    let c = w.bind(0).unwrap();
    let badge = w.badge(c);
    let given = w.port.rights(c).unwrap();
    assert_eq!(given, STORE.rights_at(2));
    assert!(!given.contains(Rights::READ));
    let dup = w.reg.dup(badge, false, &w.port).unwrap();
    assert_eq!(w.port.rights(dup.cap), Some(given));
    // As a replayed bind and a replayed dup give them again.
    for b in [badge, dup.badge] {
        let again = w.reg.copy_of(b, &w.port).unwrap().unwrap();
        assert_eq!(
            (w.port.rights(again), w.port.badge(again)),
            (Some(given), Some(b))
        );
    }
    let g = w.reg.copy_of(Badge::grant(0), &w.port).unwrap().unwrap();
    assert_eq!(w.port.rights(g), Some(FLOOR));
    // Nothing is left to copy once it has ended.
    w.end(0).unwrap();
    assert!(w.reg.copy_of(badge, &w.port).is_none());
    assert!(w.reg.copy_of(Badge::kernel(1).unwrap(), &w.port).is_none());
}

#[test]
fn session_rights_follow_the_minor() {
    // The store's sessions need grant from minor 2 on.
    let mut w = World::with_grants(0..1);
    let c = w.bind(0).unwrap();
    assert_eq!(w.port.rights(c), Some(Rights(14)));
    // So do those of a session that no bind made, at the highest minor its
    // server serves.
    static AT: [[Served; 1]; 3] = [at(0), at(1), at(2)];
    const fn at(highest_minor: u16) -> [Served; 1] {
        [Served {
            meta: &STORE,
            highest_minor,
        }]
    }
    let port = Ledger::new();
    let mut got = Vec::new();
    for served in &AT {
        let mut reg = Reg::new(&LIMITS, &T, TABLES, 0, served).unwrap();
        let all = Groups::All;
        let o = reg.issue(
            Payer::SERVER,
            None,
            0,
            all,
            Object::Unnamed,
            false,
            "",
            &port,
        );
        let o = o.unwrap();
        let minor = reg.session(o.session).unwrap().minor;
        got.push((minor, port.rights(o.cap).unwrap()));
    }
    assert_eq!(got, [(0, Rights(10)), (1, Rights(10)), (2, Rights(14))]);
    // A server that speaks only minor 0 gives no grant either, though its
    // metadata knows of the later minors.
    let mut old = World::new(0);
    old.reg = Reg::new(&LIMITS, &T, TABLES, 0, &OLD).unwrap();
    old.mint(1, Some(OBJECT)).unwrap();
    old.allow(1, STORE.id, 1, None).unwrap();
    let (c, minor) = old.bind_to(&One, 1, bind_req(None, None)).unwrap();
    assert_eq!((minor, old.port.rights(c)), (0, Some(Rights(10))));
}

#[test]
fn a_session_no_bind_made() {
    let mut w = World::new(0);
    let limits = Limits {
        grants: 14,
        issued: 1,
        ..LIMITS
    };
    w.reg = Reg::new(&limits, &T, TABLES, 0, &SERVED).unwrap();
    let p = w.reg.accounts.open_issued().unwrap();
    assert_eq!(w.reg.accounts.open_issued(), None);
    let read = Groups::named(&STORE, ["read"]).unwrap();
    let object = Object::Id([4; 32]);
    let o = w
        .reg
        .issue(p, None, 0, read, object, true, "job 7", &w.port)
        .unwrap();
    // What the server doesn't serve, and a session with no method: `late`
    // has none at the minor that an older server speaks.
    let late = Groups::named(&STORE, ["late"]).unwrap();
    let mut old = Reg::new(&limits, &T, TABLES, 0, &OLD).unwrap();
    let q = old.accounts.open_issued().unwrap();
    let e = w
        .reg
        .issue(p, None, 3, Groups::All, object, false, "", &w.port);
    assert_eq!(e, Err(NotMade::NotServed));
    for (served, groups) in [(1, Groups::All), (0, late)] {
        let e = old.issue(q, None, served, groups, object, false, "", &w.port);
        assert_eq!(e, Err(NotMade::NotServed));
    }
    let s = *w.reg.session(o.session).unwrap();
    // It speaks the highest minor the server serves.
    assert_eq!((s.minor, s.remote, s.object), (2, true, object));
    assert_eq!(s.role, None);
    assert_eq!(s.label.as_str(), "job 7");
    assert_eq!(s.granted, MethodSet::of(&STORE, 2, read));
    // Its account is its own, and ends with it.
    assert_eq!(w.reg.accounts.held(p, Kind::Badge), 1);
    assert!(!w.reg.accounts.close_issued(p));
    let n = w
        .reg
        .end_sessions_of(p, SessionEnd::REVOKED, &w.port, &mut w.rest);
    assert_eq!(n, 1);
    assert!(w.reg.accounts.close_issued(p));
    assert!(!w.reg.accounts.close_issued(Payer::SERVER));

    // The minter's session is the server's own.
    let m = w.reg.issue_minter(&w.port).unwrap();
    let s = w.reg.session(m.session).unwrap();
    assert_eq!((s.of, s.payer, s.role), (Of::Minter, Payer::SERVER, None));
    assert_eq!(w.reg.meta(s.of).unwrap().id, grants::ID);
    assert!((0..3).all(|i| s.granted.contains(i)));
    assert_eq!(w.port.rights(m.cap), Some(FLOOR));
}

#[test]
fn a_session_has_so_many_badges() {
    let mut w = World::with_grants(0..1);
    let l = Limits {
        badges_per_session: 3,
        ..LIMITS
    };
    w.reg = Reg::new(&l, &T, TABLES, 0, &SERVED).unwrap();
    w.mint(0, Some(OBJECT)).unwrap();
    w.allow(0, STORE.id, 1, None).unwrap();
    let limit = |maximum| {
        Err(NotMade::Limit(Limit {
            kind: LimitKind::BADGES_PER_SESSION,
            maximum,
        }))
    };
    let c = w.bind(0).unwrap();
    let b = w.badge(c);
    for _ in 0..2 {
        w.reg.dup(b, false, &w.port).unwrap();
    }
    assert_eq!(w.reg.dup(b, false, &w.port), limit(3));
    // Another session has its own three, until the grant's eight are gone.
    for left in [2, 2, 1] {
        let c = w.bind(0).unwrap();
        let b = w.badge(c);
        for _ in 0..left {
            let r = w.reg.dup(b, false, &w.port);
            if r.is_err() {
                assert_eq!(r, limit(8));
            }
        }
        let held = w.reg.accounts.held(w.payer(0), Kind::Badge);
        if held == 8 {
            assert_eq!(w.reg.dup(b, false, &w.port), limit(8));
            return;
        }
    }
    panic!("the grant's badges never ran out");
}

#[test]
fn ending_a_session_ends_its_streams() {
    let mut w = World::with_grants(0..2);
    let sessions: Vec<_> = [0, 0, 1]
        .into_iter()
        .map(|n| {
            let c = w.bind(n).unwrap();
            let b = w.badge(c);
            match w.reg.lookup(b) {
                Lookup::Session(id) => (b, id),
                l => panic!("{l:?}"),
            }
        })
        .collect();
    let mut counts = Vec::new();
    for (_, id) in &sessions {
        for _ in 0..2 {
            let c = w.rest.stream(&mut w.reg, &w.port, *id);
            counts.push(c.unwrap());
        }
    }
    let slots = w.port.slots();
    w.port.take_ops();
    w.end(0).unwrap();
    let ops = w.port.take_ops();
    let advanced: Vec<Cap> = ops
        .iter()
        .filter_map(|o| match o {
            Op::Advance(c) => Some(*c),
            _ => None,
        })
        .collect();
    assert_eq!(advanced, counts[..4]);
    // A client that wakes finds its badge gone already.
    for (i, o) in ops.iter().enumerate() {
        if let Op::Advance(c) = o {
            let s = counts.iter().position(|x| x == c).unwrap() / 2;
            let gone = Op::DeleteKept(sessions[s].0);
            assert!(ops[..i].contains(&gone));
        }
    }
    let revoked = |i: usize| (sessions[i].1, SessionEnd::REVOKED);
    assert_eq!(w.rest.ended, [revoked(0), revoked(1)]);
    for (b, _) in &sessions[..2] {
        assert_eq!(w.reg.lookup(*b), Lookup::Ended(SessionEnd::REVOKED));
    }
    // The other client's session and streams go on.
    assert_eq!(w.reg.lookup(sessions[2].0), Lookup::Session(sessions[2].1));
    assert_eq!(w.rest.streams.len(), 2);
    assert_eq!(w.port.slots(), slots - 2 - 4);
    assert!(w.reg.accounts.is_empty(w.payer(0)));
}

/// A client that dies and starts again on its grant, over and over, is
/// never refused for what an earlier run left, whatever it was doing.
#[test]
fn crash_and_restart_on_one_grant() {
    let mut w = World::with_grants(0..2);
    let other = w.bind(1).unwrap();
    let start = (w.port.slots(), w.reg.accounts.shared());
    let grant = Badge::grant(0);
    let p = w.payer(0);
    let mut seen = BTreeSet::new();
    for round in 0..1_000 {
        let mut badges = Vec::new();
        // The answers of binds that it never got, with deadlines a year
        // ahead, under the grant's own badge.
        while w.rest.answer(&mut w.reg.accounts, grant, p) {}
        assert_eq!(w.reg.accounts.held(p, Kind::FarCell), 2, "round {round}");
        while let Ok(c) = w.bind(0) {
            badges.push(w.badge(c));
        }
        assert_eq!(badges.len(), 8, "round {round}");
        let Lookup::Session(id) = w.reg.lookup(badges[round % 8]) else {
            panic!("round {round}: a live session");
        };
        while w.rest.stream(&mut w.reg, &w.port, id).is_some() {}
        w.end(0).unwrap();
        for b in &badges {
            assert_eq!(w.reg.lookup(*b), Lookup::Ended(SessionEnd::REVOKED));
            assert!(seen.insert(*b), "a badge came back");
        }
        assert!(w.reg.accounts.is_empty(p), "round {round}");
        assert_eq!((w.port.slots(), w.reg.accounts.shared()), start);
        w.port.take_ops();
    }
    assert!(w.port.rights(other).is_some());
    assert_eq!(w.end(7), Err(no("no_such_grant")));
}

// ---- The minter and the bind -----------------------------------------------

#[test]
fn a_grant_minted_again_has_its_old_badge() {
    let mut w = World::new(1);
    w.mint(3, None).unwrap();
    let c = w.mint(0xFFFF_FFFF, None).unwrap();
    let mut next = World::new(2);
    let again = next.mint(0xFFFF_FFFF, None).unwrap();
    assert_eq!(w.badge(c), next.badge(again));
    assert_eq!(w.badge(c), Badge::grant(u32::MAX));
    assert_eq!(w.port.rights(c), Some(FLOOR));
}

#[test]
fn the_minter_refuses_in_the_loopbacks_order() {
    let mut w = World::new(0);
    let store = STORE.id;
    let typo = ["raed".into()];
    let read = ["read".into()];
    let mut c = 0;
    for n in 0..16 {
        w.mint(n, None).unwrap();
        c += 1;
    }
    assert_eq!(c, 16);
    // A number in use is said before a full table.
    assert_eq!(w.mint(3, None), Err(no("number_in_use")));
    let full = No {
        name: "too_many_grants".into(),
        detail: vec![16],
    };
    assert_eq!(w.mint(16, None), Err(full));

    // Each has every fault that the later ones have.
    assert_eq!(
        w.allow(16, [1; 32], 9, Some(&typo)),
        Err(no("no_such_grant"))
    );
    assert_eq!(
        w.allow(3, [1; 32], 9, Some(&typo)),
        Err(no("no_such_interface"))
    );
    let versions = No {
        name: "version_unsupported".into(),
        detail: vec![1, 2, 2, 0],
    };
    assert_eq!(w.allow(3, store, 9, Some(&typo)), Err(versions));
    w.allow(3, store, 1, Some(&read)).unwrap();
    assert_eq!(w.allow(3, store, 1, Some(&typo)), Err(no("no_such_group")));
    assert_eq!(w.allow(3, store, 1, None), Err(no("already_allowed")));
    // Another major of it is another row.
    w.allow(3, store, 2, None).unwrap();
    w.allow(3, catalog::ID, 1, None).unwrap();
    let id = w.grant(3);
    let allows: Vec<u8> = w
        .reg
        .grant(id)
        .unwrap()
        .allows()
        .map(|a| a.served)
        .collect();
    assert_eq!(allows, [0, 1, 2]);
    // The refusals changed nothing.
    let first = *w.reg.grant(id).unwrap().allows().next().unwrap();
    assert_eq!(first.groups, Groups::Some(1));
}

/// A server that doesn't say that it takes sessions that are used from
/// another node has none. The refusal makes nothing, and the number stays
/// free.
#[test]
fn a_remote_grant_is_refused() {
    let mut w = World::new(0);
    w.mint(1, None).unwrap();
    // A number in use is said first.
    assert_eq!(w.mint_for(1, None, true), Err(no("number_in_use")));
    let slots = w.port.slots();
    let refused = Err(no("remote_unsupported"));
    assert_eq!(w.mint_for(2, Some(OBJECT), true), refused);
    assert_eq!(w.port.slots(), slots);
    assert_eq!(w.reg.grant_of(2), None);
    w.mint(2, Some(OBJECT)).unwrap();
    // One that says so has them, and its other grants are as they were.
    w.reg.take_remote();
    w.mint_for(3, Some(OBJECT), true).unwrap();
    let remote = |n| w.reg.grant(w.reg.grant_of(n).unwrap()).unwrap().remote;
    assert_eq!([1, 2, 3].map(remote), [false, false, true]);
}

#[test]
fn a_grant_allows_four_interfaces() {
    let mut w = World::new(0);
    let more: Vec<Served> = (1..=5)
        .map(|n| {
            let mut m = STORE;
            m.id = [n; 32];
            Served {
                meta: Box::leak(Box::new(m)),
                highest_minor: 0,
            }
        })
        .collect();
    w.reg = Reg::new(&LIMITS, &T, TABLES, 0, Vec::leak(more)).unwrap();
    w.mint(1, None).unwrap();
    for n in 1..=4 {
        w.allow(1, [n; 32], 1, None).unwrap();
    }
    let fifth = No {
        name: "too_many_interfaces".into(),
        detail: vec![4],
    };
    assert_eq!(w.allow(1, [5; 32], 1, None), Err(fifth));
    assert_eq!(w.allow(1, [4; 32], 1, None), Err(no("already_allowed")));
}

/// What a bind outside its grant gets depends on whether its holder knows
/// of the object.
fn outside(object: Option<[u8; 32]>) -> No {
    no(match object {
        Some(_) => "bind_refused",
        None => "no_such_object",
    })
}

#[test]
fn bootstrap_refuses_in_the_loopback_order() {
    let read = ["read".into()];
    let two = ["read".into(), "write".into()];
    let late = ["late".into()];
    let typo = ["raed".into()];
    let v = |v: &[u32]| No {
        name: "version_unsupported".into(),
        detail: v.to_vec(),
    };
    for object in [Some(OBJECT), None] {
        let mut w = World::new(0);
        w.mint(1, object).unwrap();
        // The grant allows the store's major 1 with one group, and all of
        // the catalog.
        w.allow(1, STORE.id, 1, Some(&read)).unwrap();
        w.allow(1, catalog::ID, 1, None).unwrap();
        let req = || bind_req(Some(OBJECT), Some(&read));
        let mut go = |r| w.bind_to(&One, 1, r).map(|(_, minor)| minor);
        assert_eq!(go(req()), Ok(2));

        // Each has every fault that the later ones have.
        let mut r = req();
        r.credentials = Some(unknown_credentials());
        r.object = Some([1; 32]);
        r.interface = [1; 32];
        (r.major, r.minimum_minor) = (9, 9);
        r.groups = None;
        assert_eq!(go(r.clone()), Err(no("token_rejected")));
        r.credentials = None;
        assert_eq!(go(r.clone()), Err(no("no_such_object")));
        r.object = Some(OBJECT);
        assert_eq!(go(r.clone()), Err(outside(object)));
        r.interface = STORE.id;
        assert_eq!(go(r.clone()), Err(v(&[1, 2, 2, 0])));
        // A major that is served, and that the grant doesn't allow.
        r.major = 2;
        assert_eq!(go(r.clone()), Err(outside(object)));
        r.major = 1;
        r.minimum_minor = 3;
        assert_eq!(go(r.clone()), Err(v(&[1, 2, 2, 0])));
        r.minimum_minor = 2;
        // Every method, when the grant has one group; another group; one
        // that isn't declared; and none at all.
        for groups in [None, Some(&two[..]), Some(&typo[..]), Some(&[][..])] {
            r.groups = groups.map(idl_rt::view::Seq::Slice);
            assert_eq!(go(r.clone()), Err(outside(object)), "{groups:?}");
        }
    }
    // A group with no method at the minor the server speaks.
    let mut w = World::new(0);
    w.reg = Reg::new(&LIMITS, &T, TABLES, 0, &OLD).unwrap();
    w.mint(1, Some(OBJECT)).unwrap();
    w.allow(1, STORE.id, 1, None).unwrap();
    let e = w.bind_to(&One, 1, bind_req(None, Some(&late)));
    assert_eq!(e, Err(no("bind_refused")));
    assert!(w.bind_to(&One, 1, bind_req(None, Some(&two))).is_ok());
}

/// A server that can't say yet whether it has the object refuses with a time
/// to try again, which the envelope has. Without one there is none.
#[test]
fn an_authorizer_may_say_when_to_try_again() {
    struct Says(Denied);
    impl Authorizer for Says {
        fn authorize<C>(
            &mut self,
            _: &Grant<C>,
            _: &bind::methods::bind::Request<'_>,
            _: &[Served],
            _: &dyn Objects,
        ) -> Result<Decision, Denied> {
            Err(self.0.clone())
        }
    }
    let error = || RpcError::Overloaded(detail::Overloaded { unknown_: u() });
    for (denied, after) in [
        (Denied::Later(error(), 2_000_000_000), Some(2_000_000_000)),
        (Denied::Error(error()), None),
    ] {
        let mut w = World::with_grants(0..1);
        let (slots, id) = (w.port.slots(), w.grant(0));
        let mut says = Says(denied);
        let mut b = Binder::new(&mut w.reg, &w.port, &mut says, &One, id);
        let e = bind::Server::bind(&mut b, &ctx(Badge::grant(0)), bind_req(None, None));
        let e = e.unwrap_err();
        assert!(matches!(e.kind, FailKind::Rpc(RpcError::Overloaded(_))));
        assert_eq!(e.retry_after, after);
        assert_eq!(w.port.slots(), slots);
    }
}

/// Credentials of a kind that a later minor adds, as a decoder reads them.
fn unknown_credentials() -> bind::types::Credentials<'static> {
    // A union's arm: its tag, then its length and octets.
    static OCTETS: [u8; 8] = [0, 9, 0, 0, 0, 2, 1, 2];
    let mut r = idl_rt::wire::Reader::new(&OCTETS);
    let mut cx = idl_rt::wire::DecodeCx::new(0, idl_rt::wire::Mode::Tolerant, 0);
    bind::types::Credentials::decode(&mut r, &mut cx).unwrap()
}

/// The records' plainest reading of a manager that presents no object by ID
/// (ADR 0072, rule 1; ADR 0070, rule 5).
#[test]
fn a_grant_with_no_object_binds_the_unnamed_object() {
    let missing = Err(no("no_such_object"));
    // (the server, the grant's object, the bind's, what opens)
    let one: &dyn Objects = &One;
    let itself: &dyn Objects = &Itself;
    let (mine, other) = (Some(OBJECT), Some([1; 32]));
    let id = Ok(Object::Id(OBJECT));
    for (objects, grant, asked, want) in [
        (one, None, None, missing.clone()),
        (one, None, mine, id.clone()),
        (one, None, other, missing.clone()),
        (one, mine, None, id.clone()),
        (one, mine, mine, id),
        (one, mine, other, missing.clone()),
        // The grant names an object that the server doesn't have.
        (one, other, None, missing.clone()),
        (one, other, other, missing.clone()),
        (itself, None, None, Ok(Object::Unnamed)),
        (itself, None, mine, missing.clone()),
        (itself, mine, None, missing),
    ] {
        let mut w = World::new(0);
        w.mint(1, grant).unwrap();
        w.allow(1, STORE.id, 1, None).unwrap();
        let got = w.bind_to(objects, 1, bind_req(asked, None)).map(|(c, _)| {
            match w.reg.lookup(w.badge(c)) {
                Lookup::Session(s) => w.reg.session(s).unwrap().object,
                l => panic!("{l:?}"),
            }
        });
        assert_eq!(got, want, "grant {grant:?}, asked {asked:?}");
    }
}

/// The server gives sessions of an object by a number of its own. A bind
/// names 32 octets or nothing, so it never reaches one, whatever it names.
#[test]
fn no_bind_names_a_local_object() {
    let mut w = World::new(0);
    let o = w
        .reg
        .issue(
            Payer::SERVER,
            None,
            0,
            Groups::All,
            Object::Local(7),
            false,
            "",
            &w.port,
        )
        .unwrap();
    let s = w.reg.session(o.session).unwrap();
    assert_eq!(s.object, Object::Local(7));
    // The number is no part of an ID.
    assert_ne!(Object::Local(0), Object::Id([0; 32]));
    assert_ne!(Object::Local(0), Object::Unnamed);
    w.mint(1, None).unwrap();
    w.allow(1, STORE.id, 1, None).unwrap();
    let mut seven = [0; 32];
    seven[31] = 7;
    for asked in [None, Some(seven), Some([7; 32])] {
        for objects in [&One as &dyn Objects, &Itself] {
            if let Ok((c, _)) = w.bind_to(objects, 1, bind_req(asked, None)) {
                let Lookup::Session(s) = w.reg.lookup(w.badge(c)) else {
                    panic!("a session's badge");
                };
                assert_eq!(w.reg.session(s).unwrap().object, Object::Unnamed);
            }
        }
    }
}

#[test]
fn a_bind_gets_the_methods_of_its_groups() {
    let mut w = World::new(0);
    w.mint(1, Some(OBJECT)).unwrap();
    let both = ["write".into(), "read".into()];
    w.allow(1, STORE.id, 1, Some(&both)).unwrap();
    let write = ["write".into()];
    let mut granted = |groups| {
        let (c, _) = w.bind_to(&One, 1, bind_req(None, Some(groups))).unwrap();
        let Lookup::Session(s) = w.reg.lookup(w.badge(c)) else {
            panic!("a session's badge");
        };
        let g = w.reg.session(s).unwrap().granted;
        STORE
            .methods
            .iter()
            .enumerate()
            .filter(|(i, _)| g.contains(*i))
            .map(|(_, m)| m.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(granted(&write), ["put", "keep"]);
    // `wipe` is in no group, so only a bind for everything reaches it.
    assert_eq!(granted(&both), ["get", "put", "keep"]);
    let at = |minor| MethodSet::of(&STORE, minor, Groups::Some(0b10));
    assert!(at(0).is_empty());
    assert!(at(1).contains(1) && !at(1).contains(3));
}

#[test]
fn a_label_is_cut_at_a_character() {
    assert_eq!(Label::new("").as_str(), "");
    let long = "x".repeat(70);
    assert_eq!(Label::new(&long).as_str(), &long[..64]);
    // 63 octets, then a character of two.
    let s = format!("{}\u{e9}z", "x".repeat(63));
    assert_eq!(Label::new(&s).as_str(), &s[..63]);
    assert_eq!(format!("{:?}", Label::new("a\"b")), "\"a\\\"b\"");
}

/// The tests' own port stops at a misuse, so none passes unseen.
#[test]
fn the_ledger_stops_at_a_misuse() {
    let stops = |f: &dyn Fn(&Ledger, Cap)| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let port = Ledger::new();
            let kept = port.mint(Badge::grant(1), None).unwrap();
            f(&port, kept);
        }));
        assert!(r.is_err());
    };
    stops(&|p, c| {
        p.delete(c);
        p.delete(c);
    });
    stops(&|p, c| {
        p.release_badge(c, Payer::SERVER);
        p.copy(&c, Rights::WRITE).unwrap();
    });
    stops(&|p, c| {
        let narrow = p.copy(&c, Rights::WRITE).unwrap();
        p.copy(&narrow, Rights::READ).unwrap();
    });
    stops(&|p, c| {
        let narrow = p.copy(&c, FLOOR).unwrap();
        p.release_badge(narrow, Payer::SERVER);
    });
    stops(&|p, c| p.delete(p.send(p.copy(&c, FLOOR).unwrap())));
}
