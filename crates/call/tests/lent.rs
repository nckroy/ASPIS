// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a client lends to another, and what a server hands out itself: sessions
//! that end with the badge they were opened on, and grants that the server
//! minted without its spawner.

#[path = "common/raw.rs"]
mod raw;

use aspis_call::{
    accounts::Kind,
    grants::{ALLOWS, Allowed, Groups, NotAllowed, NotMinted},
    header::RequestId,
    limits::Limits,
    testing::{
        fixtures::{how, method},
        net::{LIMITS, request},
        port::Cap,
    },
};
use raw::{NONE, Raw};

/// `session_close` and `session_dup`.
const CLOSE: u16 = 0xFF04;
const DUP: u16 = 0xFF08;

/// A server whose `open` ties.
fn ties() -> Raw {
    let r = Raw::new(LIMITS);
    r.net().shop.ties = true;
    r
}

fn ask(r: &mut Raw, method: u16, on: Cap) -> Vec<Cap> {
    let id = r.id();
    r.octets(on, &request(method, id, NONE, &[]), &[]).caps
}

fn dup(r: &mut Raw, on: Cap) -> Cap {
    ask(r, DUP, on)[0]
}

fn close(r: &mut Raw, on: Cap) {
    ask(r, CLOSE, on);
}

fn open(r: &mut Raw, on: Cap) -> Cap {
    r.ask(on, method::OPEN, how::REPLY, 0).caps[0]
}

/// Whether the session of this badge still serves.
fn serves(r: &mut Raw, badge: u64) -> bool {
    let id = r.id();
    let peek = aspis_call::testing::fixtures::ask(how::REPLY, 0).octets();
    let got = r.on_badge(badge, &request(method::PEEK, id, NONE, &peek));
    if !got.is_reply() {
        assert_eq!(got.no().0, "session_ended");
    }
    got.is_reply()
}

fn badge(r: &Raw, cap: Cap) -> u64 {
    r.desk.badge(cap).0
}

#[test]
fn what_was_opened_on_a_copy_ends_with_that_copy() {
    let mut r = ties();
    let (_, kept) = r.session(1);
    let held = r.desk.port.slots();
    let shared = r.net().core.registry().accounts.shared();
    let (one, other) = (dup(&mut r, kept), dup(&mut r, kept));
    let (a, b) = (open(&mut r, one), open(&mut r, other));
    let [a, b] = [a, b].map(|c| badge(&r, c));
    assert!(serves(&mut r, a) && serves(&mut r, b));
    // Whoever lent the first copy closes it. Nobody has to know what was opened.
    close(&mut r, one);
    assert!(!serves(&mut r, a));
    assert!(serves(&mut r, b));
    let (kept_badge, other_badge) = (badge(&r, kept), badge(&r, other));
    assert!(serves(&mut r, kept_badge) && serves(&mut r, other_badge));
    close(&mut r, other);
    assert!(!serves(&mut r, b) && serves(&mut r, kept_badge));
    // Every slot and every part of the accounts is back. What is left of the
    // slots are the clients' own.
    assert_eq!(r.net().core.registry().accounts.shared(), shared);
    assert!(r.desk.port.slots() <= held + 4);
}

/// Whoever borrows a session can copy its copy, and nobody else knows of that one.
/// It ends with the loan, and so does what was opened on it.
#[test]
fn a_borrowers_own_copy_ends_with_the_loan() {
    let mut r = ties();
    let (_, kept) = r.session(1);
    let held = r.desk.port.slots();
    let shared = r.net().core.registry().accounts.shared();
    let lent = dup(&mut r, kept);
    let own = dup(&mut r, lent);
    let of_own = dup(&mut r, own);
    let (a, b) = (open(&mut r, own), open(&mut r, of_own));
    let below = open(&mut r, a);
    let all = [own, of_own, a, b, below].map(|c| badge(&r, c));
    assert!(all.iter().all(|b| serves(&mut r, *b)));
    // The borrower may close one of its own, and nothing else ends with it.
    close(&mut r, own);
    let [its, others @ ..] = all;
    assert!(!serves(&mut r, its));
    assert!(others.iter().all(|b| serves(&mut r, *b)));
    close(&mut r, lent);
    assert!(all.iter().all(|b| !serves(&mut r, *b)));
    let kept_badge = badge(&r, kept);
    assert!(serves(&mut r, kept_badge));
    assert_eq!(r.net().core.registry().accounts.shared(), shared);
    assert!(r.desk.port.slots() <= held + 6);
}

/// The lender may close its own badge first. Then the session ends with the loan,
/// though the borrower's copies are there.
#[test]
fn a_session_ends_with_its_last_loan() {
    let mut r = ties();
    let (_, kept) = r.session(1);
    let lent = dup(&mut r, kept);
    let own = dup(&mut r, lent);
    let opened = open(&mut r, own);
    let [own, opened] = [own, opened].map(|c| badge(&r, c));
    close(&mut r, kept);
    assert!(serves(&mut r, own) && serves(&mut r, opened));
    close(&mut r, lent);
    assert!(!serves(&mut r, own) && !serves(&mut r, opened));
    let net = r.net();
    let registry = net.core.registry();
    let payer = registry.payer_of(registry.grant_of(1).unwrap());
    assert_eq!(registry.accounts.held(payer, Kind::Badge), 0);
    assert!(!registry.has_session(payer, 0));
}

/// Whoever passes a session on closes its own copy, and the next one's stays. So it
/// is with every server that doesn't say that its copies are loans.
#[test]
fn elsewhere_a_copy_of_a_copy_lasts_by_itself() {
    let mut r = Raw::new(LIMITS);
    let (_, kept) = r.session(1);
    let first = dup(&mut r, kept);
    let second = dup(&mut r, first);
    close(&mut r, first);
    let second = badge(&r, second);
    assert!(serves(&mut r, second));
}

/// A client goes down a path: it opens each directory on the one before, and
/// closes that one as soon as it has the next.
#[test]
fn closing_a_session_on_the_way_doesnt_end_the_last_one() {
    let mut r = ties();
    let (_, kept) = r.session(1);
    let copy = dup(&mut r, kept);
    let first = open(&mut r, copy);
    let second = open(&mut r, first);
    close(&mut r, first);
    let third = open(&mut r, second);
    close(&mut r, second);
    let third = badge(&r, third);
    assert!(serves(&mut r, third), "it is the copy's, and not the way's");
    close(&mut r, copy);
    assert!(!serves(&mut r, third));
}

/// However the copy ends: here with its client.
#[test]
fn they_end_with_the_client_too() {
    let mut r = ties();
    let (_, kept) = r.session(2);
    let copy = dup(&mut r, kept);
    let opened = open(&mut r, copy);
    let opened = badge(&r, opened);
    r.desk.end_sessions(2);
    assert!(!serves(&mut r, opened));
    let net = r.net();
    let registry = net.core.registry();
    let payer = registry.payer_of(registry.grant_of(2).unwrap());
    assert_eq!(registry.accounts.held(payer, Kind::Badge), 0);
}

/// What a client opens on the session that it bound itself is its own to close.
#[test]
fn on_a_session_of_its_own_nothing_is_tied() {
    let mut r = ties();
    let (_, own) = r.session(1);
    let opened = open(&mut r, own);
    close(&mut r, own);
    let below = open(&mut r, opened);
    close(&mut r, opened);
    let below = badge(&r, below);
    assert!(serves(&mut r, below));
}

/// Without the tie it stays, as it always did.
#[test]
fn a_session_that_isnt_tied_stays() {
    let mut r = Raw::new(LIMITS);
    let (_, kept) = r.session(1);
    let copy = dup(&mut r, kept);
    let opened = open(&mut r, copy);
    let opened = badge(&r, opened);
    close(&mut r, copy);
    assert!(serves(&mut r, opened));
}

/// The same answer again gives no session that has ended meanwhile.
#[test]
fn a_replayed_answer_gives_no_session_that_has_ended() {
    let mut r = ties();
    let (_, kept) = r.session(1);
    let copy = dup(&mut r, kept);
    let id = RequestId([5; 16]);
    let body = aspis_call::testing::fixtures::ask(how::REPLY, 0);
    let got = r.send(copy, method::OPEN, id, NONE, body, &[]);
    let opened = badge(&r, got.caps[0]);
    let on = badge(&r, copy);
    close(&mut r, copy);
    let got = r.on_badge(on, &request(method::OPEN, id, NONE, &body.octets()));
    assert_eq!(got.no().0, "session_ended");
    assert!(!serves(&mut r, opened));
}

#[test]
fn a_server_mints_grants_of_its_own() {
    let mut r = Raw::new(Limits {
        grants: 3,
        ..LIMITS
    });
    let all = [Allowed {
        served: 0,
        groups: Groups::All,
    }];
    let port = r.desk.port.clone();
    let mint = |r: &Raw, number, allows: &[Allowed]| {
        let mut net = r.net();
        net.core.mint_own(number, "a place", allows, &port)
    };
    let slots = port.slots();
    let own = mint(&r, 9, &all).unwrap();
    // Its own copy, and the one to hand out.
    assert_eq!(port.slots(), slots + 2);
    // It is the same as one that the spawner minted, and has an account of its
    // own.
    let on = |r: &mut Raw, grant| {
        let s = r.bind(grant).unwrap();
        assert!(r.ask(s, method::PEEK, how::REPLY, 0).is_reply());
        badge(r, s)
    };
    let (_, others) = r.session(1);
    let first = on(&mut r, own);
    {
        let mut net = r.net();
        let net = &mut *net;
        assert_eq!(net.core.end_grant(9, &mut net.shop, &port), Some(1));
    }
    assert!(!serves(&mut r, first));
    let others = badge(&r, others);
    assert!(serves(&mut r, others));
    // And then it is the next client's.
    let next = on(&mut r, own);
    assert!(serves(&mut r, next));

    let slots = port.slots();
    assert_eq!(mint(&r, 9, &all), Err(NotMinted::NumberInUse));
    assert_eq!(mint(&r, 1, &all), Err(NotMinted::NumberInUse));
    assert_eq!(port.slots(), slots);
    let twice = [all[0], all[0]];
    let refused = NotMinted::Allows(NotAllowed::AlreadyAllowed);
    assert_eq!(mint(&r, 10, &twice), Err(refused));
    assert_eq!(mint(&r, 11, &all), Err(NotMinted::TooMany { maximum: 3 }));
    const { assert!(ALLOWS > 1) };
}

/// A kernel that has no room leaves nothing behind.
#[test]
fn a_grant_that_isnt_made_leaves_nothing() {
    let r = Raw::new(LIMITS);
    let port = r.desk.port.clone();
    for room in 0..2 {
        let slots = port.slots();
        port.leave_room(Some(room));
        let made = r.net().core.mint_own(9, "", &[], &port);
        assert!(matches!(made, Err(NotMinted::Port(_))), "{made:?}");
        port.leave_room(None);
        assert_eq!(port.slots(), slots);
    }
    assert!(r.net().core.mint_own(9, "", &[], &port).is_ok());
}
