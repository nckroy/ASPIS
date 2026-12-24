// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node joins a realm and renews its certificate over the connections of
//! this crate (C36; ADR 0095): `aspis-node-identity`'s state machine and the
//! real key service at one end, and at the other the real registry and CA over
//! the real authorization service.

#[path = "../../ceremony/tests/common/mod.rs"]
mod common;

mod callers;

#[path = "../../node-identity/tests/life/mod.rs"]
mod life;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_call::MAX_INLINE;
use aspis_call::header::{Body, Message, ResponseHead};
use aspis_call::spill::SpillRef;
use aspis_call::testing::port::Cap as NetCap;
use aspis_crypto::composite::CompositeSigningKey;
use aspis_interfaces::aspis::ca::v1 as ca;
use aspis_node_identity::State;
use aspis_node_identity::outside::{Chain, FarError, Refusal, Way};
use aspis_object_id::well_known::node_object;
use aspis_rpc::calls::first::NoFirst;
use aspis_rpc::peers::limits::{PEERS, SECOND};
use aspis_rpc::peers::{Credentials, Event, Stage, Why};
use aspis_x509::{Certificate, TrustAnchor};
use callers::hub::{bind_reply, head_of};
use callers::nodes::stand_in::StandIn;
use callers::nodes::{MS, Real, Sort, Who, World, lock};
use callers::{Answered, Arg, Call, Manager, On, Reply, Town, error};
use idl_rt::cap::Rights;
use idl_rt::error::{Outcome, RpcError};
use idl_rt::rpc::v1::errors::detail::Internal;
use idl_rt::view::Unknown;
use idl_rt::wire::{EncodeCx, Writer};
use life::machine::{Around, Machine, Wire, domain};
use life::realm::{DAY, FOUNDED, MADE};

const CA: usize = 0;
const NEW: usize = 1;
/// The grant of the machine's program.
const G: u32 = 1;

/// The realm's CA as a manager: everyone's first calls, and the sessions of
/// nodes with a certificate.
struct Desk {
    around: Around,
    /// How often each method came.
    asked: [usize; 2],
    sessions: u32,
}

/// The session of every node that binds.
const SESSION: NetCap = NetCap(1000);

/// An error of `aspis.ca/1` as an answer.
fn refusal(method: u16, refusal: Refusal) -> Vec<u8> {
    use ca::errors::{Error, detail};
    let unknown_ = Unknown::default();
    let e = match refusal {
        Refusal::NotApproved => Error::NotApproved(detail::NotApproved { unknown_ }),
        Refusal::Removed => Error::Removed(detail::Removed { unknown_ }),
        other => panic!("no test has the realm say {other:?}"),
    };
    let head = ResponseHead {
        answer: aspis_call::header::Answer::Error,
        info: aspis_call::header::Info::NONE,
        method,
    };
    let fields = idl_rt::envelope::Fields {
        outcome: Outcome::Refused,
        disposition: e.disposition(),
        key: e.key(),
        cause: None,
        retry_after: None,
    };
    let mut buf = [0; 960];
    let mut w = Writer::new(&mut buf);
    head.encode(&mut w, None).unwrap();
    let cx = &EncodeCx::ANY;
    idl_rt::envelope::encode(&mut w, &fields, &mut |w| e.encode_detail(w, cx)).unwrap();
    w.written().to_vec()
}

/// What an envelope says, as the program would read it.
fn far_error(envelope: &[u8]) -> FarError {
    let raw = idl_rt::envelope::decode(envelope).unwrap();
    match (raw.key.interface == ca::ID, raw.key.code) {
        (true, 2) => FarError::Ca(Refusal::NotApproved),
        (true, 4) => FarError::Ca(Refusal::Removed),
        _ => FarError::NoAnswer,
    }
}

impl Manager for Desk {
    fn take(
        &mut self,
        now: u64,
        on: NetCap,
        octets: &[u8],
        body: Option<Vec<u8>>,
        _: Vec<Arg>,
        waits: bool,
    ) -> Option<Reply> {
        let Message::Request(request) = Message::decode(octets).unwrap() else {
            return None;
        };
        let method = request.head.method;
        // The first calls' session is the first, and the peers' bind
        // capabilities are behind it.
        let is_bind = (2..2 + PEERS as u32).contains(&on.0);
        let (octets, body, caps) = if method >= 0xFF00 {
            (head_of(method, None), None, Vec::new())
        } else if is_bind {
            self.sessions += 1;
            let octets = [head_of(method, None), bind_reply()].concat();
            (octets, None, vec![Arg::Own(SESSION)])
        } else {
            let first = on != SESSION;
            assert_eq!(method, if first { 1 } else { 2 });
            self.asked[usize::from(!first)] += 1;
            let asked = match (request.body, body) {
                (Body::Inline(b), None) => b.to_vec(),
                (_, body) => body.unwrap(),
            };
            let date = FOUNDED + (now / SECOND) as i64;
            let way = if first { Way::Enroll } else { Way::Renew };
            match self.around.at().realm.ask(way, &asked, date) {
                Err(FarError::Ca(e)) => (refusal(method, e), None, Vec::new()),
                Err(e) => panic!("the registry never crashes here: {e:?}"),
                Ok(out) => {
                    assert!(out.len() + ResponseHead::OCTETS > MAX_INLINE);
                    let at = SpillRef {
                        offset: 0,
                        length: out.len() as u64,
                    };
                    (head_of(method, Some(&at)), Some(out), Vec::new())
                }
            }
        };
        waits.then_some(Reply {
            octets,
            body,
            caps,
            extra: None,
        })
    }
    fn takes(&self) -> u64 {
        MS
    }
    fn delete(&mut self, _: NetCap) {}
    fn rights(&self, _: NetCap) -> Option<Rights> {
        Some(Rights(14))
    }
    fn ran(&self, _: [u8; 16]) -> u32 {
        0
    }
    fn total(&self) -> u32 {
        0
    }
    fn sessions(&self) -> usize {
        self.sessions as usize
    }
    fn end_sessions(&mut self) {}
}

/// What the machine waits for.
enum Doing {
    Nothing,
    Chain,
    Enroll(Vec<u8>),
    /// The bind, and then the call.
    Renew(Vec<u8>, Call),
    Renewing(Call),
}

/// The network server of the machine's node, and the realm's.
struct Net<S: Sort> {
    town: Town<S>,
    around: Around,
    doing: Doing,
    chain: Option<Result<Chain, FarError>>,
    answer: Option<Result<Vec<u8>, FarError>>,
}

/// What a network server is told by its node's identity service.
fn credentials(domain: aspis_x509::RealmDomain, root: &[u8], chain: Vec<Vec<u8>>) -> Credentials {
    let certificate = Certificate::decode(root).unwrap();
    Credentials {
        root: TrustAnchor::from_root(&certificate, &domain).unwrap(),
        realm: domain,
        chain,
        first_calls: Some(root.to_vec()),
    }
}

/// The founding node, with the certificate that it has now.
fn server(chain: &Chain) -> &'static Who {
    let shown = vec![chain.leaf.clone(), chain.ca.clone()];
    Who {
        id: callers::nodes::id_in(&chain.leaf),
        credentials: credentials(domain(), &chain.root, shown),
        key: key_of(&Certificate::decode(&chain.leaf).unwrap()),
        shows: None,
    }
    .kept()
}

/// The test key that a certificate is for.
fn key_of(certificate: &Certificate) -> CompositeSigningKey {
    let place = life::scheme::place(certificate.public_key_octets()).unwrap();
    common::keys()[place].open()
}

fn no_first(e: NoFirst) -> FarError {
    match e {
        NoFirst::Over(why) if why.is_over_a_certificate() => FarError::Certificate,
        _ => FarError::NoAnswer,
    }
}

impl<S: Sort> Net<S> {
    /// Looks whether what was begun is done.
    fn look(&mut self) {
        match std::mem::replace(&mut self.doing, Doing::Nothing) {
            Doing::Nothing => {}
            Doing::Chain => {
                let to = self.town.place(CA);
                match self.town.first_chain(NEW, G, to) {
                    Err(NoFirst::NotYet) => self.doing = Doing::Chain,
                    shown => {
                        let shown = shown.map_err(no_first).map(|three| {
                            let [leaf, ca, root] = three.to_vec().try_into().unwrap();
                            Chain { leaf, ca, root }
                        });
                        self.chain = Some(shown);
                    }
                }
            }
            Doing::Enroll(request) => match self.town.first_call(NEW, G, &request) {
                Err(NoFirst::NotYet) => self.doing = Doing::Enroll(request),
                Err(e) => self.answer = Some(Err(no_first(e))),
                Ok((true, envelope)) => self.answer = Some(Err(far_error(&envelope))),
                Ok((false, body)) => self.answer = Some(Ok(body)),
            },
            Doing::Renew(request, bind) => match self.town.answer(bind) {
                None => self.doing = Doing::Renew(request, bind),
                Some(Answered {
                    session: Some(badge),
                    ..
                }) => {
                    let on = On {
                        side: NEW,
                        badge: *badge,
                    };
                    let call = self.town.call(on, 2, Some(60 * SECOND), &request);
                    self.doing = Doing::Renewing(call);
                }
                Some(_) => self.fail(),
            },
            Doing::Renewing(call) => match self.town.answer(call) {
                None => self.doing = Doing::Renewing(call),
                Some(a) if a.got.answer == aspis_call::header::Answer::Error => {
                    let e = far_error(&a.got.octets[ResponseHead::OCTETS..]);
                    self.answer = Some(Err(e));
                }
                Some(a) => self.answer = Some(Ok(a.got.body.clone())),
            },
        }
    }

    /// The ordinary call has no answer. What the connections say of it tells
    /// whether that was over a certificate.
    fn fail(&mut self) {
        let mut events = self.town.net.hosts[NEW].events.iter().rev();
        let over = events.find_map(|(_, e)| match e {
            Event::Unreachable { why, .. } => Some(why.is_over_a_certificate()),
            _ => None,
        });
        let e = match over {
            Some(true) => FarError::Certificate,
            _ => FarError::NoAnswer,
        };
        self.answer = Some(Err(e));
    }

    /// The realm gives its own node another certificate in time.
    fn tend(&mut self) {
        let date = FOUNDED + (self.town.now() / SECOND) as i64;
        let chain = self.around.at().realm.chain(date);
        if chain.leaf != self.town.net.hosts[CA].who.credentials.chain[0] {
            self.town.net.renew(CA, server(&chain));
        }
    }
}

/// The wire, which the test sees too.
struct Shared<S: Sort>(Rc<RefCell<Net<S>>>);

impl<S: Sort> Wire for Shared<S> {
    fn chain(&mut self) -> Result<Chain, FarError> {
        let net = &mut *self.0.borrow_mut();
        if let Some(shown) = net.chain.take() {
            return shown;
        }
        if matches!(net.doing, Doing::Nothing) {
            net.doing = Doing::Chain;
        }
        net.look();
        Err(FarError::Pending)
    }
    fn enroll(&mut self, request: &[u8]) -> Result<Vec<u8>, FarError> {
        let net = &mut *self.0.borrow_mut();
        if let Some(answer) = net.answer.take() {
            return answer;
        }
        if matches!(net.doing, Doing::Nothing) {
            net.doing = Doing::Enroll(request.to_vec());
        }
        net.look();
        Err(FarError::Pending)
    }
    fn renew(&mut self, request: &[u8]) -> Result<Vec<u8>, FarError> {
        let net = &mut *self.0.borrow_mut();
        if let Some(answer) = net.answer.take() {
            net.town.end_grant(NEW, G);
            return answer;
        }
        if matches!(net.doing, Doing::Nothing) {
            let on = net.town.node(NEW, G, CA);
            let bind = net.town.bind(on, ca::ID, Some(20 * SECOND));
            net.doing = Doing::Renew(request.to_vec(), bind);
        }
        net.look();
        Err(FarError::Pending)
    }
    fn hang_up(&mut self) {
        let net = &mut *self.0.borrow_mut();
        net.town.end_first(NEW, G);
        net.town.end_grant(NEW, G);
        (net.doing, net.chain, net.answer) = (Doing::Nothing, None, None);
    }
    fn wait(&mut self, until: u64) -> (u64, bool) {
        let net = &mut *self.0.borrow_mut();
        net.town.net.steps = 0;
        net.tend();
        let came = |net: &Net<S>| net.chain.is_some() || net.answer.is_some();
        net.look();
        while !came(net) && net.town.now() < until {
            net.town.step(until);
            net.look();
        }
        (net.town.now(), came(net))
    }
}

/// The machine, its network server and the realm's CA.
type Begun<S> = (Machine, Rc<RefCell<Net<S>>>, Rc<RefCell<Desk>>);

/// A new node beside its realm, and the network between them.
fn begin<S: Sort + 'static>(seed: u64) -> Begun<S> {
    let mut machine = Machine::new(seed);
    let node = machine.uuid();
    let around = machine.around.clone();
    let date = machine.date();
    let chain = around.at().realm.chain(date);
    let mut net = World::<S>::new(seed);
    net.now = machine.now();
    let ca = server(&chain);
    net.add(ca);
    // The new node has no certificate, so this one is never shown.
    let new = Who {
        id: node_object(node).unwrap(),
        credentials: ca.credentials.clone(),
        key: common::key("spare").open(),
        shows: None,
    };
    net.add(new.kept());
    net.credentials(NEW, false);
    net.introduce(NEW, CA);
    for host in &mut net.hosts {
        host.date = Some(FOUNDED);
    }
    let mut town = Town::of(net, 2);
    let desk = Rc::new(RefCell::new(Desk {
        around: around.clone(),
        asked: [0; 2],
        sessions: 0,
    }));
    let grants = std::array::from_fn(|i| Some(NetCap(i as u32 + 2)));
    town.serve(CA, ca::ID, desk.clone(), grants);
    town.takes_first_calls(CA, desk.clone());
    let net = Rc::new(RefCell::new(Net {
        town,
        around: around.clone(),
        doing: Doing::Nothing,
        chain: None,
        answer: None,
    }));
    around.at().wire = Some(Box::new(Shared(net.clone())));
    (machine, net, desk)
}

/// One turn of the machine. Its network server gets the certificate that it
/// gives out.
fn turn<S: Sort>(machine: &mut Machine, net: &Rc<RefCell<Net<S>>>) {
    machine.turn();
    let now = machine.node.credentials().ok().map(|c| {
        let ca = c.ca_certificate.unwrap().to_vec();
        let chain = vec![c.certificate.to_vec(), ca];
        (
            credentials(c.domain.clone(), c.root_certificate, chain),
            *c.key,
        )
    });
    let mut net = net.borrow_mut();
    let host = &net.town.net.hosts[NEW];
    match now {
        Some((credentials, key)) if host.who.credentials.chain != credentials.chain => {
            let public = machine
                .at()
                .keys
                .public_key_of(Some(&key))
                .unwrap()
                .to_vec();
            let place = life::scheme::place(&public).unwrap();
            let who = Who {
                id: host.who.id,
                credentials,
                key: common::keys()[place].open(),
                shows: None,
            };
            net.town.net.renew(NEW, who.kept());
        }
        _ => {}
    }
}

fn until<S: Sort>(
    machine: &mut Machine,
    net: &Rc<RefCell<Net<S>>>,
    what: &str,
    mut done: impl FnMut(&mut Machine) -> bool,
) {
    for _ in 0..19_000 {
        if done(machine) {
            return;
        }
        turn(machine, net);
    }
    panic!("never: {what}, but {:?}", machine.status());
}

/// Joins, and renews for ten days, while both nodes' certificates change.
fn lives<S: Sort + 'static>(seed: u64, change: impl FnOnce(&mut World<S>)) {
    let (mut m, net, desk) = begin::<S>(seed);
    change(&mut net.borrow_mut().town.net);
    m.join();
    // Nobody has approved it at first. The administrator does it an hour
    // later.
    until(&mut m, &net, "not approved", |m| m.problem().is_some());
    let from = m.now();
    until(&mut m, &net, "an hour", |m| m.now() > from + 3_600 * SECOND);
    assert_eq!(m.state(), State::Joining);
    assert!(desk.borrow().asked[0] >= 2, "it doesn't ask again");
    m.approve();
    until(&mut m, &net, "a member", |m| m.state() == State::Member);
    until(&mut m, &net, "settled", Machine::is_settled);
    assert_eq!((m.certificates(), desk.borrow().asked[1]), (1, 0));
    let first = desk.borrow().asked[0];

    let end = m.date() + 10 * DAY;
    until(&mut m, &net, "ten days", |m| m.date() > end);
    until(&mut m, &net, "settled again", Machine::is_settled);
    let asked = desk.borrow().asked;
    assert_eq!(asked[0], first, "a member enrolls again");
    assert!(asked[1] >= 2, "it doesn't renew: {asked:?}");
    assert!(m.certificates() >= 3, "{}", m.certificates());

    // Nothing is left of the first call, and the two are peers.
    let both = net;
    let mut net = both.borrow_mut();
    for side in [CA, NEW] {
        let links = net.town.net.links(side);
        assert!(links.iter().all(|l| l.stage != Stage::First), "{links:?}");
    }
    let on = net.town.node(NEW, G + 1, CA);
    let bound = (0..10).any(|_| {
        let bind = net.town.bind(on, ca::ID, Some(60 * SECOND));
        net.town.wait(bind).session.is_some()
    });
    assert!(bound && net.town.net.is_new(NEW, CA));
    assert_eq!(
        MADE.root.as_der(),
        net.town.net.hosts[NEW]
            .who
            .credentials
            .first_calls
            .as_ref()
            .unwrap()
    );
    // The machine holds the network, which holds the machine. Each life ends,
    // and with it the keys that it has open.
    let around = net.around.clone();
    drop(net);
    around.at().wire = None;
    drop((around, both, m, desk));
    life::scheme::none_open();
}

#[test]
fn a_node_joins_and_renews_through_real_handshakes() {
    let _one = lock();
    lives::<Real>(1, |_| {});
}

/// Over a network that loses, delays, repeats and reorders.
#[test]
fn a_node_joins_and_renews_over_a_bad_network() {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale = scale.and_then(|s| s.parse().ok()).unwrap_or(1);
    for seed in 0..2 * scale {
        println!("seed {seed}");
        lives::<StandIn>(seed, |net| {
            net.loss = 10;
            net.repeats = 5;
            net.latency = (MS, 60 * MS);
        });
    }
}

/// A member whose certificate the realm has deleted hears from the CA's
/// connections that they don't take it, and after three times it asks as a
/// new node does.
#[test]
fn a_node_that_is_refused_over_its_certificate_enrolls_again() {
    let _one = lock();
    let (mut m, net, desk) = begin::<Real>(3);
    m.approve();
    m.join();
    until(&mut m, &net, "settled", Machine::is_settled);
    let first = desk.borrow().asked[0];
    let node = net.borrow().town.net.hosts[NEW].who.id;
    let id = node.as_octets().to_vec();
    let lists = |lists: bool| {
        let mut net = net.borrow_mut();
        net.town.net.change_tree(CA, |tree| {
            tree.unlisted = (!lists).then(|| id.clone()).into_iter().collect();
        });
    };
    lists(false);
    let from = net.borrow().town.net.hosts[NEW].events.len();
    let asks = |_: &mut Machine| desk.borrow().asked[0] > first;
    until(&mut m, &net, "it enrolls again", asks);
    assert_eq!(desk.borrow().asked[1], 0);
    let refused = {
        let net = net.borrow();
        let events = net.town.net.hosts[NEW].events[from..].iter();
        let is = |e: &Event| matches!(e, Event::Unreachable { why, .. } if *why == Why::Refused);
        events.filter(|(_, e)| is(e)).count()
    };
    assert!(refused >= 3, "{refused}");
    // Its new certificate is in the realm's tree.
    lists(true);
    until(&mut m, &net, "settled again", Machine::is_settled);
    let end = m.date() + 5 * DAY;
    until(&mut m, &net, "five days", |m| m.date() > end);
    assert!(desk.borrow().asked[1] >= 1, "it doesn't renew");
    assert_eq!(m.state(), State::Member);
}

/// The error that a CA's own trouble is, which isn't a refusal.
#[test]
fn an_error_of_the_connections_is_no_refusal() {
    let unknown_ = Unknown::default();
    let octets = error(
        1,
        Outcome::Failed,
        &RpcError::Internal(Internal { unknown_ }),
    );
    assert_eq!(
        far_error(&octets[ResponseHead::OCTETS..]),
        FarError::NoAnswer
    );
    let octets = refusal(1, Refusal::Removed);
    let e = far_error(&octets[ResponseHead::OCTETS..]);
    assert_eq!(e, FarError::Ca(Refusal::Removed));
}
