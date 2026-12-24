// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's first call (C36; ADR 0095): what a working client gets, and what
//! a stranger who isn't one costs the realm's CA.

mod callers;

use std::num::NonZeroU64;

use aspis_call::extension::Extensions;
use aspis_call::header::{Info, RequestId};
use aspis_crypto::composite::{CompositeSigningKey, RANDOMNESS_LEN};
use aspis_object_id::ObjectId;
use aspis_quic::config::transport;
use aspis_quic::quinn_proto::Dir;
use aspis_rpc::calls::first::{METHOD, NoFirst, SESSION};
use aspis_rpc::calls::limits::{FIRST_ANSWER, FIRST_REQUEST, LATE};
use aspis_rpc::cap::{CapDesc, Caps};
use aspis_rpc::codes::Close;
use aspis_rpc::frame::{Frame, Front};
use aspis_rpc::message::{Head, Message, RequestHead};
use aspis_rpc::peers::limits::{BETWEEN, FIRST_CALL, HELLO, SECOND};
use aspis_rpc::peers::{Credentials, Event, Stage, Why};
use aspis_x509::issue::{CaSpec, NodeSpec, RootSpec, Signable, Unsigned};
use aspis_x509::request::CaRequestSpec;
use aspis_x509::time::life;
use aspis_x509::{
    CaCertificate, CaName, EnterpriseNumber, RealmDomain, RealmPolicy, Role, Serial, TrustAnchor,
    UnixTime, Validity,
};
use callers::nodes::stand_in::StandIn;
use callers::nodes::{
    BAD, DATE, MS, NODE, Real, Rng, Sort, Who, World, address, golden, key, location, lock,
};
use callers::office::{Office, answer_to, request_of};
use callers::{ECHO, Echo, On, Shared, Town, body_of, who};
use idl_rt::cap::Rights;
use idl_rt::wire::Writer;

/// The realm's CA, a peer of its, and a node that joins.
const CA: usize = 0;
const PEER: usize = 1;
const NEW: usize = 2;

/// A client's grant.
const G: u32 = 1;

/// The three. The CA and its peer know each other, and nobody knows the new
/// node, which has no certificate.
fn realm<S: Sort>(seed: u64) -> (Town<S>, Shared<Office>) {
    let mut net = World::pair(seed);
    net.add(who(NEW));
    net.credentials(NEW, false);
    let mut town = Town::of(net, 3);
    let office = town.office(CA);
    (town, office)
}

/// The certificates that the CA shows.
fn three() -> Vec<Vec<u8>> {
    ["node.cer", "rpc-ca.cer", "root.cer"]
        .map(|n| golden(n).to_vec())
        .into()
}

/// One first call from end to end.
fn joins<S: Sort>(town: &mut Town<S>, len: usize, asks: u32) -> Vec<u8> {
    let to = town.place(CA);
    let shown = town.wait_for_chain(NEW, G, to).unwrap();
    assert_eq!(shown.to_vec(), three());
    let body = request_of(&mut Rng::new(len as u64), len, asks);
    let (failed, answer) = town.wait_for_answer(NEW, G, &body).unwrap();
    assert!(!failed);
    assert_eq!(answer, answer_to(&body));
    body
}

/// The new node's client goes, and nothing is left at any node.
fn rests<S: Sort>(town: &mut Town<S>) {
    town.end_first(NEW, G);
    town.run_for(40 * SECOND);
    town.rest(&vec![0; town.sides.len()]);
    let left = |side| town.net.links(side).iter().any(|l| l.stage == Stage::First);
    assert!(!(0..town.sides.len()).any(left));
}

// ---- One that works ------------------------------------------------------------

#[test]
fn a_node_without_a_certificate_makes_its_first_call() {
    let (mut town, office) = realm::<StandIn>(1);
    // Short ones, long ones, and the longest of each.
    let most = (FIRST_REQUEST as usize, FIRST_ANSWER);
    for (len, asks) in [(4, 0), (900, 900), (5_000, 60_000), most] {
        let body = joins(&mut town, len, asks);
        let (got, until) = office.borrow().got.last().unwrap().clone();
        assert!(got == body, "{len}");
        assert!(until <= town.now() + FIRST_CALL);
        // The same answer again, without another call.
        let again = town.first_call(NEW, G, b"another").unwrap();
        assert!(again == (false, answer_to(&body)));
        town.run_for(BETWEEN);
    }
    assert_eq!(office.borrow().got.len(), 4);
    // It is no peer of the CA's, and nobody has written down where it is.
    let id = town.net.hosts[NEW].who.id;
    assert_eq!(town.net.standing(CA, NEW), None);
    assert!(
        town.net.hosts[CA]
            .locator
            .candidates(id.authority(), 0)
            .is_none()
    );
    let events = town.net.events(CA);
    assert!(events.is_empty(), "{events:?}");
    rests(&mut town);
}

#[test]
fn it_does_so_through_real_handshakes() {
    let _one = lock();
    let (mut town, _office) = realm::<Real>(2);
    joins(&mut town, 6_000, 60_000);
    // Known peers use the other form of the same handshake.
    town.net.hold(CA, PEER);
    assert!(town.net.run_until(20 * SECOND, |w| w.is_one(CA, PEER)));
    rests(&mut town);
}

/// The request may take a while: a key signs it, and the node looks at what
/// the CA has shown first.
#[test]
fn the_request_may_come_up_to_ten_seconds_after_the_handshake() {
    for (after, comes) in [(HELLO - SECOND, true), (HELLO + SECOND, false)] {
        let (mut town, office) = realm::<StandIn>(3);
        let to = town.place(CA);
        town.wait_for_chain(NEW, G, to).unwrap();
        town.run_for(after);
        let body = request_of(&mut Rng::new(3), 6_000, 100);
        let got = town.wait_for_answer(NEW, G, &body);
        assert_eq!(got.is_ok(), comes, "{got:?}");
        assert_eq!(office.borrow().got.len(), usize::from(comes));
        if !comes {
            let late = NoFirst::Over(Why::Closed(Close::Protocol.code()));
            assert_eq!(got, Err(late));
            // The next one begins anew.
            joins(&mut town, 6_000, 100);
        }
        rests(&mut town);
    }
}

#[test]
fn an_error_of_the_cas_comes_back_whole() {
    let (mut town, office) = realm::<StandIn>(4);
    office.borrow_mut().refuses = true;
    let to = town.place(CA);
    town.wait_for_chain(NEW, G, to).unwrap();
    let (failed, body) = town.wait_for_answer(NEW, G, &[0; 40]).unwrap();
    assert!(failed);
    let error = idl_rt::envelope::decode(&body).unwrap();
    assert_eq!(error.key.interface, idl_rt::rpc::v1::ID);
    rests(&mut town);
}

/// An answer that is too long, or brings a session, is the CA's own fault.
#[test]
fn an_answer_that_no_ca_gives_is_an_error() {
    for (long, gives) in [(Some(FIRST_ANSWER as usize + 1), false), (None, true)] {
        let (mut town, office) = realm::<StandIn>(5);
        (office.borrow_mut().long, office.borrow_mut().gives) = (long, gives);
        let to = town.place(CA);
        town.wait_for_chain(NEW, G, to).unwrap();
        let got = town.wait_for_answer(NEW, G, &request_of(&mut Rng::new(5), 40, 40));
        assert!(got.unwrap().0, "{long:?}, {gives}");
        rests(&mut town);
    }
}

#[test]
fn one_client_at_a_time_makes_one() {
    let (mut town, _office) = realm::<StandIn>(6);
    let to = town.place(CA);
    town.wait_for_chain(NEW, G, to).unwrap();
    assert_eq!(town.first_chain(NEW, 2, to), Err(NoFirst::NoPlace));
    let no = Err(NoFirst::NoConnection);
    assert_eq!(town.first_call(NEW, 2, &[0; 4]), no);
    // Nor do the methods of one end another's.
    town.end_first(NEW, 2);
    town.wait_for_answer(NEW, G, &[0; 4]).unwrap();
    // It is over, and the next one may begin.
    town.run_for(BETWEEN);
    town.wait_for_chain(NEW, 2, to).unwrap();
    assert_eq!(town.first_call(NEW, G, &[0; 4]), no);
    town.end_first(NEW, 2);
    rests(&mut town);
}

#[test]
fn nobody_at_the_address_is_no_answer() {
    let (mut town, _office) = realm::<StandIn>(7);
    let nobody = location(address(900));
    let Err(NoFirst::Over(why)) = town.wait_for_chain(NEW, G, nobody) else {
        panic!("somebody is there");
    };
    assert_eq!(why, Why::NoAnswer);
    assert!(!why.is_over_a_certificate());
    rests(&mut town);
}

/// Another client's address, for what it showed before.
#[test]
fn another_address_begins_another_connection() {
    let (mut town, _office) = realm::<StandIn>(8);
    let (to, peer) = (town.place(CA), town.place(PEER));
    town.wait_for_chain(NEW, G, to).unwrap();
    let shown = town.wait_for_chain(NEW, G, peer).unwrap();
    assert_eq!(shown[0], golden("peer.cer"));
    assert_eq!(
        town.net
            .links(NEW)
            .iter()
            .filter(|l| l.stage == Stage::First)
            .count(),
        1
    );
    rests(&mut town);
}

/// The client has no use for a server that hasn't the key of what it shows.
#[test]
fn a_server_must_have_the_key_of_what_it_shows() {
    fn over<S: Sort>() -> Why {
        // Its address is all that is known. It shows the CA's certificate.
        let mut net = World::<S>::new(9);
        net.add(Who::liar(who(CA), &["node.cer", "rpc-ca.cer"], "peer"));
        net.add(who(PEER));
        net.add(who(NEW));
        net.credentials(NEW, false);
        // Its engine finds the mistake, so its key signs without looking.
        let mut town = Town::of(net, 3);
        town.office(CA);
        let to = town.place(CA);
        match town.wait_for_chain(NEW, G, to) {
            Err(NoFirst::Over(why)) => why,
            other => panic!("{other:?}"),
        }
    }
    let _one = lock();
    let why = over::<Real>();
    assert!(!matches!(why, Why::NoAnswer), "{why:?}");
}

/// The three certificates together may be too long for a handshake.
#[test]
fn certificates_that_are_too_long_end_first_calls_alone() {
    let _one = lock();
    let mut world = World::<Real>::pair(10);
    let mut long = who(CA).credentials.clone();
    long.first_calls = Some(vec![0; aspis_quic::MAX_CHAIN_OCTETS]);
    world.with(CA, |peers, _| {
        assert_eq!(peers.set_credentials(Some(&long)), Ok(false));
    });
    world.hold(CA, PEER);
    assert!(world.run_until(20 * SECOND, |w| w.is_one(CA, PEER)));
    // Whoever asks for the other protocol is refused by the TLS itself.
    world.with(PEER, |peers, turn| {
        peers
            .dial_first(turn, location(address(CA as u16)))
            .unwrap();
    });
    world.run_for(10 * SECOND);
    let over = |e: &Event| matches!(e, Event::First { over: Some(why), .. } if !why.is_over_a_certificate());
    assert!(
        world.events(PEER).iter().any(over),
        "{:?}",
        world.events(PEER)
    );
}

/// One that isn't the CA says so.
#[test]
fn a_node_that_is_no_ca_answers_with_an_error() {
    let (mut town, _office) = realm::<StandIn>(11);
    let to = town.place(PEER);
    town.wait_for_chain(NEW, G, to).unwrap();
    assert!(town.wait_for_answer(NEW, G, &[0; 4]).unwrap().0);
    rests(&mut town);
}

// ---- Strangers -------------------------------------------------------------------

/// The realm with a stranger that has no engine, and a client at the peer
/// that calls the CA's node all the time.
struct Siege {
    town: Town,
    office: Shared<Office>,
    echo: Shared<Echo>,
    known: On,
}

impl Siege {
    fn new(seed: u64) -> Siege {
        let mut net = World::pair(seed);
        net.add(who(NEW));
        net.credentials(NEW, false);
        let mut town = Town::of(net, 3);
        let echo = town.echo(CA, 1);
        let office = town.office(CA);
        // The one grant is the peer's.
        town.net.hold(CA, PEER);
        let known = town.node(PEER, 1, CA);
        let known = town.bound(known, ECHO);
        town.net.add_raw(&BAD, transport());
        Siege {
            town,
            office,
            echo,
            known,
        }
    }

    /// The stranger's connection is there.
    fn dials(&mut self) {
        self.town.run_for(BETWEEN);
        let to = address(CA as u16);
        self.town.net.raw(0, |r, now| r.dial_first(now, to));
        let there = |t: &mut Town| t.net.raws[0].connected;
        assert!(self.town.run_until(10 * SECOND, there));
    }

    fn says(&mut self, dir: Dir, octets: &[u8], ends: bool) {
        self.town.net.raw(0, |r, _| r.say(dir, octets, ends));
    }

    /// The CA closes the stranger's connection within this time, over a rule
    /// that it broke. Until then the peer's calls go on, and no worker has
    /// anything of the stranger's.
    fn refused(&mut self, within: u64) {
        let end = self.town.now() + within;
        loop {
            let body = body_of(3_000, 3_000);
            let call = self.town.call(self.known, 2, Some(5 * SECOND), &body);
            let asked = self.town.now();
            let got = self.town.wait(call);
            assert_eq!(got.got.body, body_of(3_000, 0));
            assert!(
                got.at - asked < SECOND,
                "it took {} ms",
                (got.at - asked) / MS
            );
            if let Some(lost) = &self.town.net.raws[0].lost {
                let code = Close::Protocol.code().to_string();
                assert!(lost.contains(&code) || lost.contains("PROTOCOL"), "{lost}");
                break;
            }
            assert!(self.town.now() < end, "it is still there");
            self.town.run_for(100 * MS);
        }
        assert_eq!(self.office.borrow().got.len(), 0, "a worker had it");
        assert_eq!(self.town.sides[CA].calls.held().first, [0, 0]);
    }

    /// Another node gets its turn.
    fn joins(&mut self) {
        self.town.run_for(BETWEEN);
        joins(&mut self.town, 6_000, 10_000);
        assert_eq!(self.office.borrow().got.len(), 1);
        self.town.end_first(NEW, G);
        assert!(!self.echo.borrow().got.is_empty());
    }
}

/// A request's frame, whatever is in it.
fn frame(session: u64, method: u16, caps: &[CapDesc], body: &[u8]) -> Vec<u8> {
    let mut octets = vec![0; body.len() + 512];
    let mut w = Writer::new(&mut octets);
    let head = Head::Request(RequestHead {
        info: Info::NONE,
        method,
        remaining: NonZeroU64::new(FIRST_CALL).unwrap(),
        id: RequestId([1; 16]),
        session,
        extensions: Extensions::NONE,
    });
    let caps = Caps::new(caps).unwrap();
    let message = Message { head, body };
    Frame { caps, message }.encode(&mut w).unwrap();
    w.written().to_vec()
}

#[test]
fn a_stranger_that_says_nothing_has_ten_seconds() {
    let mut s = Siege::new(20);
    s.dials();
    let from = s.town.now();
    s.refused(HELLO + SECOND);
    assert!(s.town.now() - from > HELLO - SECOND);
    s.joins();
}

/// Also if it says a little all the time.
#[test]
fn a_request_must_be_whole_in_ten_seconds() {
    let mut s = Siege::new(21);
    s.dials();
    let whole = frame(SESSION, METHOD, &[], &[0; 4_000]);
    s.says(Dir::Bi, &whole[..whole.len() - 1], false);
    s.refused(HELLO + SECOND);
    s.joins();
}

#[test]
fn whatever_else_a_stranger_says_ends_it_at_once() {
    let cap = CapDesc::Sender {
        export: 1,
        rights: Rights(10),
    };
    let good = || frame(SESSION, METHOD, &[], &[0; 40]);
    // A head that announces more than there may be.
    let long = Front {
        caps: Caps::NONE,
        head: Head::Request(RequestHead {
            info: Info::NONE,
            method: METHOD,
            remaining: NonZeroU64::MAX,
            id: RequestId([1; 16]),
            session: SESSION,
            extensions: Extensions::NONE,
        }),
        body: FIRST_REQUEST as usize + 1,
    };
    let mut octets = [0; 512];
    let mut w = Writer::new(&mut octets);
    long.encode(&mut w).unwrap();
    let long = w.written().to_vec();
    type Says = Vec<(Dir, Vec<u8>, bool)>;
    let all: [(&str, Says); 10] = [
        (
            "another session",
            vec![(Dir::Bi, frame(2, METHOD, &[], &[]), true)],
        ),
        (
            "the node's own",
            vec![(Dir::Bi, frame(0, 1, &[], &[]), true)],
        ),
        (
            "renew",
            vec![(Dir::Bi, frame(SESSION, METHOD + 1, &[], &[]), true)],
        ),
        (
            "ping",
            vec![(Dir::Bi, frame(SESSION, 0xFF01, &[], &[]), true)],
        ),
        (
            "a capability",
            vec![(Dir::Bi, frame(SESSION, METHOD, &[cap], &[]), true)],
        ),
        ("too long", vec![(Dir::Bi, long, false)]),
        ("no frame", vec![(Dir::Bi, vec![0xFF; 64], true)]),
        ("a hello", vec![(Dir::Uni, vec![0; 16], false)]),
        (
            "two streams",
            vec![
                (Dir::Bi, good()[..9].to_vec(), false),
                (Dir::Bi, good(), true),
            ],
        ),
        (
            "more than one frame",
            vec![(Dir::Bi, [good(), good()].concat(), true)],
        ),
    ];
    for (i, (what, says)) in all.into_iter().enumerate() {
        println!("{what}");
        let mut s = Siege::new(30 + i as u64);
        s.dials();
        for (dir, octets, ends) in says {
            s.says(dir, &octets, ends);
        }
        s.refused(SECOND);
        s.joins();
    }
}

/// While one has the strangers' place, another waits.
#[test]
fn strangers_have_one_place() {
    let mut s = Siege::new(22);
    s.dials();
    let to = s.town.place(CA);
    let from = s.town.now();
    // Its first message is said again until there is a place.
    let shown = s.town.wait_for_chain(NEW, G, to);
    let shown = shown.or_else(|_| s.town.wait_for_chain(NEW, G, to));
    assert_eq!(shown.unwrap().to_vec(), three());
    assert!(s.town.now() - from >= HELLO - SECOND);
}

/// A known node's place isn't for this, so it takes the strangers'.
#[test]
fn a_known_address_has_the_strangers_place_too() {
    let mut s = Siege::new(23);
    s.town.net.introduce(CA, NEW);
    s.dials();
    // The handshake begins, and is closed before the CA has signed.
    let to = s.town.place(CA);
    let before = s.town.net.hosts[CA].questions.len();
    let got = s.town.wait_for_chain(NEW, G, to);
    // Before there are keys a close says no more than that.
    assert_eq!(got, Err(NoFirst::Over(Why::Handshake)));
    let asked = &s.town.net.hosts[CA].questions[before..];
    assert!(asked.is_empty(), "{asked:?}");
    s.refused(HELLO + SECOND);
    s.joins();
}

/// The CA takes its time, and the stranger doesn't wait for it.
#[test]
fn a_client_that_goes_has_its_call_canceled() {
    let (mut town, office) = realm::<StandIn>(24);
    office.borrow_mut().silent = true;
    let to = town.place(CA);
    town.wait_for_chain(NEW, G, to).unwrap();
    assert_eq!(town.first_call(NEW, G, &[0; 4]), Err(NoFirst::NotYet));
    let there = |t: &mut Town| t.sides[CA].calls.held().first[0] == 1 && t.sides[CA].working() == 1;
    assert!(town.run_until(5 * SECOND, there));
    town.end_first(NEW, G);
    town.run_for(SECOND);
    assert_eq!(office.borrow().canceled, 1);
    assert_eq!(town.sides[CA].calls.held().first, [0, 0]);
    // The worker is busy until its time is over, and so is the next one's
    // request in the queue. Its client hears that.
    town.wait_for_chain(NEW, G, to).unwrap();
    office.borrow_mut().silent = false;
    let (failed, _) = town
        .wait_for_answer(NEW, G, &[0; 4])
        .unwrap_or((true, vec![]));
    println!("the second one: failed {failed}");
    town.run_for(FIRST_CALL + LATE);
    rests(&mut town);
}

/// A CA that says nothing keeps the place for a minute, and no longer.
#[test]
fn the_whole_of_it_has_a_minute() {
    let (mut town, office) = realm::<StandIn>(25);
    office.borrow_mut().silent = true;
    let to = town.place(CA);
    town.wait_for_chain(NEW, G, to).unwrap();
    let from = town.now();
    let got = town.wait_for_answer(NEW, G, &[0; 4]);
    let took = town.now() - from;
    assert!(took < FIRST_CALL + 2 * SECOND, "{} ms", took / MS);
    assert!(!matches!(got, Ok((false, _))), "{got:?}");
    office.borrow_mut().silent = false;
    town.run_for(BETWEEN);
    joins(&mut town, 40, 40);
    rests(&mut town);
}

/// The network server of the CA ends in the middle.
/// A stranger that takes nothing of its answer holds its place, and the
/// worker that has the answer, for a minute and no longer.
#[test]
fn an_answer_that_nobody_reads_has_a_minute_too() {
    let mut s = Siege::new(27);
    s.dials();
    let from = s.town.now();
    let body = u32::try_from(FIRST_ANSWER).unwrap().to_be_bytes();
    s.says(Dir::Bi, &frame(SESSION, METHOD, &[], &body), true);
    // It goes on saying that it is there.
    while s.town.net.raws[0].lost.is_none() {
        assert!(s.town.now() <= from + FIRST_CALL + SECOND);
        s.town.net.raw(0, |r, _| r.quic().ping());
        s.town.run_for(SECOND);
    }
    assert!(s.town.now() >= from + FIRST_CALL - 2 * SECOND);
    assert_eq!(s.office.borrow().got.len(), 1);
    assert_eq!(s.town.sides[CA].calls.held().first, [0, 0]);
    assert_eq!(s.town.sides[CA].working(), 0);
    // Another node gets its turn.
    s.town.run_for(BETWEEN);
    joins(&mut s.town, 6_000, 10_000);
}

/// The worker of a client that went away is busy until the CA has answered.
/// Until then the next one's request waits, so that strangers never have two.
#[test]
fn strangers_have_one_worker() {
    let (mut town, office) = realm::<StandIn>(28);
    let to = town.place(CA);
    office.borrow_mut().takes = 20 * SECOND;
    town.wait_for_chain(NEW, G, to).unwrap();
    assert_eq!(town.first_call(NEW, G, &[0; 4]), Err(NoFirst::NotYet));
    let busy = |t: &Town| t.sides[CA].working();
    assert!(town.run_until(5 * SECOND, |t| busy(t) == 1));
    let from = town.now();
    town.end_first(NEW, G);

    let mut most = 0;
    let mut got = Err(NoFirst::NotYet);
    town.wait_for_chain(NEW, G, to).unwrap();
    assert!(town.now() < from + 10 * SECOND);
    town.run_until(100 * SECOND, |t| {
        most = most.max(busy(t));
        got = t.first_call(NEW, G, &[0, 0, 0, 9]);
        got != Err(NoFirst::NotYet)
    });
    assert_eq!(got, Ok((false, answer_to(&[0, 0, 0, 9]))));
    assert_eq!((most, office.borrow().got.len()), (1, 2));
    assert!(town.now() >= from + 39 * SECOND);
    office.borrow_mut().takes = MS;
    rests(&mut town);
}

#[test]
fn a_lost_connection_is_no_answer() {
    let (mut town, _office) = realm::<StandIn>(26);
    let to = town.place(CA);
    town.wait_for_chain(NEW, G, to).unwrap();
    town.restart(CA);
    let got = town.wait_for_answer(NEW, G, &[0; 4]);
    let Err(NoFirst::Over(why)) = got else {
        panic!("{got:?}")
    };
    assert!(!why.is_over_a_certificate());
    town.run_for(BETWEEN);
    joins(&mut town, 40, 40);
    rests(&mut town);
}

/// Without anything that takes calls there are no first calls either.
#[test]
fn an_engine_without_calls_is_busy() {
    let mut world = World::<StandIn>::pair(27);
    world.with(PEER, |peers, turn| {
        peers
            .dial_first(turn, location(address(CA as u16)))
            .unwrap();
    });
    world.run_for(5 * SECOND);
    // Before there are keys a close says no more than that.
    let over = |e: &Event| {
        matches!(
            e,
            Event::First {
                over: Some(Why::Handshake),
                ..
            }
        )
    };
    assert!(
        world.events(PEER).iter().any(over),
        "{:?}",
        world.events(PEER)
    );
}

// ---- The longest certificates -----------------------------------------------------

/// A realm whose domain is as long as one may be, with as many labels, and
/// its CA's node.
fn longest() -> Who {
    let label = "a".repeat(27);
    let mut domain = [label.as_str(); 8].join(".");
    domain.extend(std::iter::repeat_n(
        'a',
        RealmDomain::MAX_LEN - domain.len(),
    ));
    let domain = RealmDomain::parse(&domain).unwrap();
    assert_eq!(domain.as_str().split('.').count(), RealmDomain::MAX_LABELS);
    let from = UnixTime::new(DATE - 3_600).unwrap();
    let dates = |seconds| Validity::issued(from, seconds).unwrap();
    let name = |role| CaName::new(domain.clone(), role, u32::MAX).unwrap();
    let [root, ca, node] = ["root", "rpc-ca", "node"].map(key);
    // The longest serial number: its first octet is all ones.
    let serial = || Serial::from_random(&[0xFF; 16]).unwrap();
    fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &CompositeSigningKey) -> T {
        let signature = by.sign_prehashed(&unsigned.prehash(), b"", &[7; RANDOMNESS_LEN]);
        unsigned.finish(&signature.unwrap()).unwrap()
    }
    let spec = RootSpec {
        name: &name(Role::Root),
        key: root.verifying_key(),
        validity: dates(life::ROOT),
    };
    let root_certificate = sign(&spec.unsigned(serial()).unwrap(), &root);
    let anchor = TrustAnchor::from_root(&root_certificate, &domain).unwrap();
    let realm = ObjectId::from_parts(
        aspis_object_id::Uuid::v8_from_hash(&[0xFF; 16]),
        ObjectId::FIRST_MINTED,
        ObjectId::VERSION_1,
        aspis_object_id::Class::REALM,
        aspis_object_id::Random::from_octets([5, 4, 3, 2, 1]),
    );
    let policy = RealmPolicy::derive(EnterpriseNumber::new(u32::MAX).unwrap(), &realm).unwrap();
    let request = CaRequestSpec {
        name: &name(Role::RpcCa),
        policy: &policy,
        key: ca.verifying_key(),
    };
    let request = sign(&request.unsigned().unwrap(), &ca);
    let spec = CaSpec {
        anchor: &anchor,
        request: &request.as_ca_request(&domain, &policy).unwrap(),
        validity: dates(life::CA),
    };
    let ca_certificate = sign(&spec.unsigned(serial()).unwrap(), &root);
    let spec = NodeSpec {
        ca: &CaCertificate::from_certificate(&ca_certificate, &anchor).unwrap(),
        node: NODE.id.authority(),
        key: node.verifying_key(),
        validity: dates(life::NODE),
    };
    let leaf = sign(&spec.unsigned(serial()).unwrap(), &ca);
    Who {
        id: NODE.id,
        credentials: Credentials {
            realm: domain,
            root: anchor,
            chain: vec![leaf.as_der().to_vec(), ca_certificate.as_der().to_vec()],
            first_calls: Some(root_certificate.as_der().to_vec()),
        },
        key: node,
        shows: None,
    }
}

/// With the longest names there are, three certificates and a signature are
/// within what a client takes in a handshake.
#[test]
fn the_longest_certificates_fit() {
    let _one = lock();
    let who: &'static Who = longest().kept();
    let mut three = who.credentials.chain.clone();
    three.extend(who.credentials.first_calls.clone());
    let lengths: Vec<usize> = three.iter().map(Vec::len).collect();
    let all: usize = lengths.iter().sum();
    println!("{lengths:?}, {all} in all");
    assert!(lengths.iter().all(|l| *l <= 10_240));
    // What `aspis-quic` allows for them, with 2 KiB for the rest.
    assert!(all <= aspis_quic::MAX_CHAIN_OCTETS);
    let signature = Real::sign(who, &[1; 64]).len();
    assert!(all + signature + 2_048 <= aspis_quic::MAX_HANDSHAKE_OCTETS);

    let mut net = World::<Real>::new(40);
    net.add(who);
    net.add(callers::who(PEER));
    net.add(callers::who(NEW));
    net.credentials(NEW, false);
    // The chain shown is the longest: the engine says that it answers.
    net.credentials(CA, true);
    let mut town = Town::of(net, 3);
    town.office(CA);
    let to = town.place(CA);
    let shown = town.wait_for_chain(NEW, G, to).unwrap();
    assert_eq!(shown.to_vec(), three);
    town.wait_for_answer(NEW, G, &[0; 4]).unwrap();
}
