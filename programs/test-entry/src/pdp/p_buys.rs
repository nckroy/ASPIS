// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that shows tokens to `p_shop` (C39a; ADR 0099), for Ann
//! and for Bob, who use the same program ([`shows`](super::shows)).
//!
//! It is the name service too, as far as the policy decision point needs one,
//! and it says which epoch of [`checked`] the stand-in serves.

use aspis_interfaces::aspis::pdp::v1::methods as m;
use aspis_object_id::ObjectId;
use aspis_session::{Binder, NotBound, Rt, Session, Want, shown::NotShown};
use aspis_test_tree::{
    MARKER,
    checked::{self, FAR, NEAR, PROGRAM, THING},
    tokens::SCOPES,
};
use idl_fixtures::org::example::shelf::v1::{self as shelf, methods::look};
use idl_rt::{
    channel::CallOptions,
    error::RpcError,
    rpc::v1::types::SessionEnd,
    view::{Str, Unknown},
};

use super::{
    Asker, By, CALL_MS, Orders, WAIT_MS, now,
    shows::{Opened, Shows, since},
    who::{ANN, BOB, CASE, EVE},
};
use crate::{Process, sleep_ms, stay, until_ms};

/// How many sessions Bob has when a policy changes.
const MANY: usize = 7;
/// How long the shop may take to hear of a tree and to ask about all of them,
/// if nobody uses one meanwhile.
const HEARD_MS: u64 = 3_000;

/// How long the client waits for a decision point that may have ended, and how
/// long it uses a session after that.
const ENDED_MS: u64 = 2_000;
const GOES_ON_MS: u64 = 6_000;

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

pub fn options() -> CallOptions {
    CallOptions::new(until_ms(CALL_MS).deadline())
}

pub fn wanted<'a>(thing: ObjectId, groups: &'a [Str<'a>]) -> Want<'a> {
    Want {
        object: Some(thing.octets()),
        groups: Some(groups),
        ..Want::all(&shelf::META, "p-buys")
    }
}

pub const READ: [Str<'static>; 1] = [Str::Borrowed("read")];

/// A session with the thing.
pub struct Open<'p>(shelf::Client<Session<'p, Rt>>);

impl<'p> Open<'p> {
    pub const fn on(channel: Session<'p, Rt>) -> Self {
        Self(shelf::Client { channel })
    }

    /// Uses it, and comes again as long as it is told to. How many sessions
    /// went on after another question, or why this one is over.
    pub fn looks(&mut self) -> Result<u16, SessionEnd> {
        let by = By::ms(WAIT_MS);
        while !by.is_over() {
            let e = match self.0.look(&options(), look::Request { unknown_: u() }) {
                Ok(reply) => return Ok(reply.result.row),
                Err(e) => e,
            };
            match e.rpc() {
                Some(RpcError::SessionEnded(ended)) => return Err(ended.reason),
                Some(RpcError::Overloaded(_)) => {
                    let after = e.raw.as_ref().and_then(|e| e.retry_after);
                    sleep_ms((after.unwrap_or(0) / 1_000_000).clamp(10, 1_000));
                }
                _ => panic!("a look: {:?} {:?}", e.outcome, e.rpc()),
            }
        }
        panic!("the session can't be used and doesn't end");
    }
}

/// Waits until the policy decision point has this epoch. **Its clients hear of
/// it by the time it says so.**
fn has<'p>(p: &Process<'p, '_>, names: &mut Asker<'p>, epoch: u64) {
    let by = By::ms(WAIT_MS);
    while !by.is_over() {
        if names.bind(p).is_ok()
            && let Some(session) = &mut names.session
            && let Ok(newest) = session.newest(&options(), m::newest::Request { unknown_: u() })
            && newest.epoch == epoch
        {
            return;
        }
        sleep_ms(100);
    }
    panic!("the policy decision point never has epoch {epoch}");
}

/// Says which box is in which.
pub(super) fn places(names: &mut Asker<'_>, near: ObjectId, far: ObjectId) {
    let Some(session) = &mut names.session else {
        panic!("no session");
    };
    let begun = session.begin_again(&options(), m::begin_again::Request { unknown_: u() });
    assert!(begun.is_ok(), "{begun:?}");
    for (directory, parent) in [(far, None), (near, Some(far))] {
        let request = m::place::Request {
            directory: directory.octets(),
            kind: CASE.into(),
            parent: parent.map(|id: ObjectId| id.octets()),
            unknown_: u(),
        };
        let placed = session.place(&options(), request);
        assert!(placed.is_ok(), "{directory}: {placed:?}");
    }
    let done = session.done(&options(), m::done::Request { unknown_: u() });
    assert!(done.is_ok(), "{done:?}");
}

/// Nobody gets in without tokens, and a program for nobody gets nothing.
fn is_refused(p: &Process<'_, '_>, buyer: &mut Shows<'_>) {
    let mut plain = Binder::new(p.caller, p.named("shop"));
    match plain.bind(&wanted(THING, &READ), until_ms(CALL_MS)) {
        Err(NotBound::Call(e)) if matches!(e.rpc(), Some(RpcError::BindRefused(_))) => {}
        Err(e) => panic!("without tokens: {e:?}"),
        Ok(_) => panic!("a session without tokens"),
    }
    say!(p, "without tokens: bind_refused");
    let mut nobody = buyer.who(None, 1);
    assert_eq!(
        buyer.binds(&wanted(THING, &READ), &mut nobody).err(),
        Some("no_such_object")
    );
    say!(p, "a program for nobody: no_such_object");
    let mut eve = buyer.who(Some(EVE), 2);
    assert_eq!(
        buyer.binds(&wanted(THING, &READ), &mut eve).err(),
        Some("no_such_object")
    );
    say!(p, "eve, who has no right: no_such_object");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let p = &mut *p;
    let mut names: Asker<'_> = Asker::new(p, ("names", &["follow", "place"]));
    let mut orders = Orders(None);
    let mut buyer = Shows::new(p, "shop", PROGRAM, &SCOPES);
    p.ready();
    orders.serve(p, checked::BEGUN);
    has(p, &mut names, checked::BEGUN);
    places(&mut names, NEAR, FAR);
    is_refused(p, &mut buyer);

    let began = now();
    let mut by_ann = buyer.who(Some(ANN), 3);
    say!(p, "signs two tokens in {} ms", since(began));
    let mut by_bob = buyer.who(Some(BOB), 4);
    let Opened {
        session, lasts, ms, ..
    } = match buyer.binds(&wanted(THING, &READ), &mut by_ann) {
        Ok(opened) => opened,
        Err(e) => panic!("ann: {e}"),
    };
    let mut ann = Open::on(session);
    say!(p, "ann has a session after {ms} ms, with the proof");
    let Ok(opened) = buyer.binds(&wanted(THING, &READ), &mut by_bob) else {
        panic!("bob has no session");
    };
    let mut bob = Open::on(opened.session);
    assert_eq!((ann.looks(), bob.looks()), (Ok(0), Ok(0)));

    // Newer tokens, with a later end.
    let mut by_ann = buyer.who(Some(ANN), 5);
    match buyer.renews(&wanted(THING, &READ), lasts.number, &mut by_ann) {
        Ok(renewed) => assert!(renewed.number == lasts.number && renewed.ends > lasts.ends),
        Err(e) => panic!("no renewal: {e:?}"),
    }
    assert_eq!(ann.looks(), Ok(0));
    say!(p, "ann's session is renewed");

    orders.serve(p, checked::NEWCOMER);
    has(p, &mut names, checked::NEWCOMER);
    assert_eq!((ann.looks(), bob.looks()), (Ok(0), Ok(0)));
    say!(p, "a tree with somebody else: nobody is asked about");
    orders.serve(p, checked::JOINED);
    has(p, &mut names, checked::JOINED);
    assert!(bob.looks().is_ok());
    assert_eq!((ann.looks(), bob.looks()), (Ok(1), Ok(1)));
    say!(p, "bob joins a group: only he is asked about, and goes on");

    orders.serve(p, checked::ENDED);
    has(p, &mut names, checked::ENDED);
    assert!(ann.looks().is_err());
    assert_eq!(bob.looks(), Ok(1));
    assert_eq!(
        buyer.binds(&wanted(THING, &READ), &mut by_ann).err(),
        Some("no_such_object")
    );
    say!(
        p,
        "ann's right is gone, and so is her session; bob's goes on"
    );

    let mut others = [const { None }; MANY - 1];
    for other in &mut others {
        let Ok(opened) = buyer.binds(&wanted(THING, &READ), &mut by_bob) else {
            panic!("bob gets no more sessions");
        };
        *other = Some(Open::on(opened.session));
    }
    orders.serve(p, checked::RULED);
    has(p, &mut names, checked::RULED);
    sleep_ms(HEARD_MS);
    for session in others.iter_mut().flatten() {
        assert!(session.looks().is_ok());
    }
    assert!(bob.looks().is_ok());
    assert_eq!(bob.looks(), Ok(1 + MANY as u16));
    say!(
        p,
        "a policy changes: {MANY} sessions are asked about and go on"
    );

    say!(p, "waits for the decision point to end");
    // A call to one that has ended waits for its next run.
    names.call_ms = ENDED_MS;
    let by = By::ms(WAIT_MS);
    while names.bind(p).is_ok() {
        assert!(!by.is_over(), "it doesn't end");
        let newest = m::newest::Request { unknown_: u() };
        let options = CallOptions::new(until_ms(ENDED_MS).deadline());
        let session = names.session.as_mut();
        if session.is_some_and(|s| s.newest(&options, newest).is_err()) {
            break;
        }
        sleep_ms(200);
    }
    match buyer.once(&wanted(THING, &READ), &mut by_bob) {
        Err(NotShown::Call { error, .. }) => assert_eq!(error, "overloaded"),
        Err(other) => panic!("without a decision point: {other:?}"),
        Ok(_) => panic!("a session without a decision point"),
    }
    // As long as the manager tries again and again, too.
    let by = By::ms(GOES_ON_MS);
    let (mut looks, mut longest) = (0, 0);
    while !by.is_over() {
        let began = now();
        assert!(bob.looks().is_ok());
        (looks, longest) = (looks + 1, since(began).max(longest));
        sleep_ms(50);
    }
    say!(
        p,
        "nobody new gets in without it, and bob's session goes on"
    );
    say!(
        p,
        "of {looks} looks in {GOES_ON_MS} ms the longest took {longest} ms"
    );
    say!(p, "all of it was as it should be");
    stay()
}
