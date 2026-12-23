// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sessions that are used from another node: which are, what that takes from
//! them, and whose they are (ADR 0064, rule 8; ADR 0066, rule 4; ADR 0071,
//! rule 4; ADR 0072, rule 6; C29).

mod common;
#[path = "common/raw.rs"]
mod raw;

use aspis_call::{
    protocol::{ProtocolMethod, ProtocolRequest},
    testing::{
        fixtures::{OLDER, ask, how, method},
        net::{Came, Chan, Fault, Ids, LIMITS, Line, T, bind_on, request},
        port::Cap,
    },
};
use idl_rt::{channel::Deadline, error::Outcome};
use raw::{Got, Raw};

const REFUSED: Outcome = Outcome::Refused;
const A: [u8; 32] = [0xA1; 32];
const B: [u8; 32] = [0xB2; 32];

/// Sends one of the protocol's methods.
fn protocol(r: &mut Raw, on: Cap, req: ProtocolRequest) -> Got {
    let id = r.id();
    let body = common::encoded(|w| req.encode(w)).unwrap();
    let octets = request(req.method().number(), id, 0, &body);
    r.octets(on, &octets, &[])
}

fn export(r: &mut Raw, on: Cap, peer: [u8; 32]) {
    let got = protocol(r, on, ProtocolRequest::SessionExported { peer });
    assert!(got.is_reply() && got.body.is_empty(), "{got:?}");
}

/// Whether a badge's session is remote, and for which node.
fn state(r: &Raw, c: Cap) -> (bool, Option<[u8; 32]>) {
    let badge = r.desk.badge(c);
    let net = r.net();
    let (_, s) = net.core.registry().session_on(badge).unwrap();
    (s.remote, s.peer)
}

/// Whether the server may drop the answer once the kernel says that its
/// caller has it. The answer is read, and nothing says so.
fn may_drop(r: &mut Raw, on: Cap, m: u16, body: &[u8]) -> (bool, Got) {
    let id = r.id();
    let octets = request(m, id, 0, body);
    let came = r.net().deliver(on, &octets, &[]);
    let Came::Answer { confirm, .. } = &came else {
        panic!("{came:?}");
    };
    let may = confirm.is_some();
    let got = r.read(came);
    // It is there still, for a repeat of the request.
    let again = r.octets(on, &octets, &[]);
    assert!(again.replayed || got.error.is_some(), "{again:?}");
    (may, got)
}

fn runs(r: &mut Raw, on: Cap) -> bool {
    let (may, got) = may_drop(r, on, method::RUN, &ask(how::REPLY, 0).octets());
    assert!(got.is_reply(), "{got:?}");
    may
}

fn here(r: &mut Raw, on: Cap) -> Result<(), (&'static str, Outcome)> {
    let got = r.ask(on, method::HERE, how::REPLY, 0);
    if got.is_reply() {
        Ok(())
    } else {
        Err(got.no())
    }
}

const LOCAL_ONLY: Result<(), (&str, Outcome)> = Err(("local_only", REFUSED));

#[test]
fn a_network_servers_bind_gives_a_remote_session() {
    let mut r = Raw::new(LIMITS);
    let grant = r.desk.remote_grant(1, None);
    let s = r.bind(grant).unwrap();
    // It is, before anybody says for which node.
    assert_eq!(state(&r, s), (true, None));
    export(&mut r, s, A);
    assert_eq!(state(&r, s), (true, Some(A)));
    assert_eq!(here(&mut r, s), LOCAL_ONLY);
    assert!(!runs(&mut r, s), "its answer may be lost between the nodes");
    assert_eq!(r.total(), 1);

    // Another grant of the same server's is as it always was.
    let (_, near) = r.session(0);
    assert_eq!(state(&r, near), (false, None));
    assert_eq!(here(&mut r, near), Ok(()));
    assert!(runs(&mut r, near));
}

/// The answer to the bind itself is kept as long: a second bind with the same
/// ID finds the session that the first one made.
#[test]
fn the_answer_to_a_remote_bind_is_kept() {
    for remote in [false, true] {
        let mut r = Raw::new(LIMITS);
        let grant = if remote {
            r.desk.remote_grant(1, None)
        } else {
            r.desk.grant(1, None)
        };
        // The request that a stub makes, taken from its own message.
        let mut p = r.desk.process(&Ids::new(9), grant);
        let s = bind_on(&mut p, 1).unwrap();
        let mut octets = p.channel.transport().shipped[0].octets.clone();
        let again = r.octets(grant, &octets, &[]);
        // The kernel says that the stub has its answer.
        assert_eq!(again.replayed, remote);
        if remote {
            assert_eq!(r.desk.badge(again.caps[0]), r.desk.badge(s));
        }
        octets[31] ^= 0xFF;
        let came = r.net().deliver(grant, &octets, &[]);
        let Came::Answer { confirm, .. } = &came else {
            panic!("{came:?}");
        };
        assert_eq!(confirm.is_none(), remote);
        assert!(r.read(came).is_reply());
        // For its full time, and no longer.
        r.pass(T.window);
        assert!(r.octets(grant, &octets, &[]).replayed);
        r.pass(T.window + 1);
        assert!(!r.octets(grant, &octets, &[]).replayed);
    }
}

#[test]
fn a_remote_bind_never_gives_a_local_interface() {
    let mut r = Raw::new(LIMITS);
    let far = r.desk.remote_grant(1, None);
    let near = r.desk.grant(0, None);
    let ids = Ids::new(9);
    let older = |on| bind_on(&mut r.desk.process(&ids, on), OLDER.major);
    assert_eq!(older(far), Err("local_only"));
    let s = older(near).unwrap();
    let slots = r.desk.port.slots();
    // Nor does a badge of one go to another node.
    let no = protocol(&mut r, s, ProtocolRequest::SessionExported { peer: A });
    assert_eq!(no.no(), ("local_only", REFUSED));
    assert_eq!(state(&r, s), (false, None));
    assert!(runs(&mut r, s));
    let minter = r.net().minter;
    let no = protocol(&mut r, minter, ProtocolRequest::SessionExported { peer: A });
    assert_eq!(no.no(), ("local_only", REFUSED));
    // And a grant is no session.
    for g in [near, far] {
        let no = protocol(&mut r, g, ProtocolRequest::SessionExported { peer: A });
        assert_eq!(no.no(), ("no_such_method", REFUSED));
    }
    assert_eq!(r.desk.port.slots(), slots);
}

/// The mark is the badge's: the same session is still local to whoever has
/// another of its badges.
#[test]
fn an_exported_badge_is_remote_alone() {
    let mut r = Raw::new(LIMITS);
    let (_, near) = r.session(1);
    let far = protocol(&mut r, near, ProtocolRequest::SessionDup).caps[0];
    assert_eq!(state(&r, far), (false, None));
    export(&mut r, far, A);
    // Nobody vouches for the name that it gave.
    assert_eq!(state(&r, far), (true, None));
    assert_eq!(state(&r, near), (false, None));
    assert_eq!(here(&mut r, far), LOCAL_ONLY);
    assert_eq!(here(&mut r, near), Ok(()));
    assert!(!runs(&mut r, far));
    assert!(runs(&mut r, near));

    // A dup is as remote as the badge that it was asked on.
    let far2 = protocol(&mut r, far, ProtocolRequest::SessionDup).caps[0];
    let near2 = protocol(&mut r, near, ProtocolRequest::SessionDup).caps[0];
    assert_eq!(here(&mut r, far2), LOCAL_ONLY);
    assert_eq!(here(&mut r, near2), Ok(()));
    // So is a session that a method gives.
    let given = r.ask(far2, method::OPEN, how::REPLY, 0).caps[0];
    assert_eq!(state(&r, given), (true, None));
    assert_eq!(here(&mut r, given), LOCAL_ONLY);
    let given = r.ask(near2, method::OPEN, how::REPLY, 0).caps[0];
    assert_eq!(here(&mut r, given), Ok(()));
    // The badge's place has no mark left for the next.
    for c in [far, far2] {
        assert!(protocol(&mut r, c, ProtocolRequest::SessionClose).is_reply());
    }
    for _ in 0..2 {
        let next = protocol(&mut r, near, ProtocolRequest::SessionDup).caps[0];
        assert_eq!(state(&r, next), (false, None));
    }
}

#[test]
fn the_first_node_that_is_named_stays() {
    let mut r = Raw::new(LIMITS);
    let grant = r.desk.remote_grant(1, None);
    let s = r.bind(grant).unwrap();
    let before = protocol(&mut r, s, ProtocolRequest::SessionDup).caps[0];
    export(&mut r, s, A);
    export(&mut r, s, A);
    export(&mut r, s, B);
    assert_eq!(state(&r, s), (true, Some(A)));
    // A dup acts for the same node, and can't be made another's.
    let dup = protocol(&mut r, s, ProtocolRequest::SessionDup).caps[0];
    export(&mut r, dup, B);
    assert_eq!(state(&r, dup), (true, Some(A)));
    // One that was made before is named by itself.
    assert_eq!(state(&r, before), (true, None));
    export(&mut r, before, B);
    assert_eq!(state(&r, before), (true, Some(B)));
    // The server believes nobody about a session that no bind made.
    let given = r.ask(s, method::OPEN, how::REPLY, 0).caps[0];
    export(&mut r, given, B);
    assert_eq!(state(&r, given), (true, None));
    assert_eq!(ProtocolMethod::SessionExported.number(), 0xFF09);
}

/// What a network server calls, through the client's runtime.
#[test]
fn a_client_marks_its_own_badge() {
    let mut r = Raw::new(LIMITS);
    let mut chan = r.desk.client(1);
    let s = *chan.session();
    let before = Deadline::At(r.now() + 2_000);
    // Whether the answer comes or not, it may ask again.
    let lost = [Fault::TimeOutAfter, Fault::Deliver];
    chan.transport().faults.extend(lost);
    let e = chan.session_exported(A, before).unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    assert_eq!(state(&r, s), (true, None));
    chan.session_exported(A, Deadline::Inherit).unwrap();
    assert_eq!(chan.transport().shipped.len(), 2);

    let grant = r.desk.grant(0, None);
    let ids = Ids::new(9);
    let older = bind_on(&mut r.desk.process(&ids, grant), OLDER.major).unwrap();
    let mut chan = Chan::new(Line::new(&r.desk.net, &ids), older, 0, T);
    let e = chan.session_exported(A, Deadline::Inherit).unwrap_err();
    assert_eq!((e.outcome, e.error.name()), (REFUSED, Some("local_only")));
}
