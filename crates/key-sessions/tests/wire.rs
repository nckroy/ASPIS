// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's handlers, behind the call runtime's server on the fake
//! kernel, as the program runs them: with the service's own work after each
//! message, long answers through lent buffers, and grants that each have a
//! purpose. The keys are stand-ins, and what is around the service is the
//! model of its own tests.

#[path = "../../keys/tests/common/mod.rs"]
mod common;
#[path = "../../storage/tests/common/site.rs"]
mod site;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_call::{
    MAX_INLINE,
    authorize::Objects,
    grants::Groups,
    loans::Loan,
    server::{Host, Issue, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_crypto::hash::{sha3_256, sha512};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    keys::{manage::v1 as manage, v1 as keys},
    lifecycle::v1 as lifecycle,
};
use aspis_key_sessions::wire::{ANSWER, BUFFER, Binds, LIFECYCLE, LIMITS, REQUEST, SERVED, SHARES};
use aspis_key_sessions::wire::{Serve, Sessions};
use aspis_keys::{
    Asking, Keys, Purpose, asking,
    service::{Listed, Phase},
    succession,
    world::{SECOND, TURN_LIMIT},
};
use aspis_object_id::{Uuid, authority};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, Long, LongParts, NotBound, Parts, Server, Session, Stop, Turn, Until,
    Want,
    testing::{EVENTCOUNT, Node, Thread},
};
use common::model::{Cheap, DIGEST, World, cheap_certificate, cheap_request, cheap_verify, settle};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Request, Responder, WithCaps},
    error::{CallError, RpcError},
    meta::InterfaceMeta,
    view::{Array, Bytes, Seq, Str, Unknown},
    wire::Id,
};
use site::Process;

/// The server's stack grows with its tables, which come by value.
type Us = Server<'static, Thread, Binds<'static, World, Cheap>, 8, 10, 49, 1, 40, 0>;
/// The program's type is the same one.
const _: fn(Us) -> Sessions<'static, Binds<'static, World, Cheap>, Thread> = |s| s;

type On = Session<'static, Thread>;
type KeyClient = keys::Client<On>;
/// One of its requests is longer than a message.
type Manager = manage::Client<Session<'static, Thread, REQUEST>>;

thread_local! {
    /// How often the stack was cleared.
    static CLEARED: Cell<u32> = const { Cell::new(0) };
}

fn clear() {
    CLEARED.set(CLEARED.get() + 1);
}

fn cleared() -> u32 {
    CLEARED.take()
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn opts() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

/// The handlers, and a model that knows when the turn began. A message that
/// is no call, such as a session's end, begins none.
struct Timed(Serve<'static, World, Cheap>, World, bool);

impl Timed {
    fn begin(&mut self) {
        let mut sim = self.1.sim();
        sim.turn_ends = Some(sim.now + TURN_LIMIT);
    }

    /// The service's own work after a message, which is a part of its turn.
    fn work(&mut self) {
        if !std::mem::take(&mut self.2) {
            self.begin();
        }
        let again = self.0.work();
        let world = &self.1;
        let (now, ends) = (world.see().now, world.see().turn_ends.unwrap());
        assert!(now <= ends, "the turn took {} ns too long", now - ends);
        if !world.search() {
            let mut sim = world.sim();
            sim.now = sim.now.max(again.0);
        }
    }
}

impl Source for Timed {
    fn pull(&mut self, a: u64, b: u64, w: &mut BatchWriter<'_>) -> Pulled {
        self.0.pull(a, b, w)
    }

    fn ended(&mut self, n: u64) {
        self.0.ended(n);
    }
}

impl Service<CSlot> for Timed {
    fn objects(&self) -> &dyn Objects {
        self.0.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.begin();
        self.2 = true;
        self.0.dispatch(host, served, req, resp);
    }
}

/// The key service's process, a process that stands for the root server, and
/// a client's.
struct Desk {
    node: Node,
    world: World,
    keys: &'static RefCell<Keys<World, Cheap>>,
    client: Process,
    /// Whether the service does its own work after a message.
    works: Rc<Cell<bool>>,
    /// How many sessions the client has had.
    sessions: Cell<u64>,
}

/// The client's grant for `aspis.keys` with this purpose's number as its
/// role, from 1 on. 0 has no role, and 7 is no purpose's.
fn key_grant(role: u64) -> u64 {
    match role {
        LAST => 22,
        WIDE => 23,
        role => 10 + role,
    }
}
/// The last number that a purpose could have, and one whose low octet is the
/// number of the purpose for tokens.
const LAST: u64 = 255;
const WIDE: u64 = 256 + 5;
/// The root server's, and the client's, for all of the management.
const MANAGE: u64 = 20;
/// The session that the service offers.
const OFFERED: u64 = 21;
/// The roles of the client's grants in most tests: none, and each purpose's.
/// With the management's they are all the grants that the limits have.
const ROLES: [u64; 7] = [0, 1, 2, 3, 4, 5, 6];
const _: () = assert!(ROLES.len() + 1 == LIMITS.grants as usize);

impl Desk {
    /// A service on a new disk, which has done nothing yet.
    fn new() -> Desk {
        Desk::with_grants(&ROLES)
    }

    /// The same, whose client has the grants of these roles.
    fn with_grants(roles: &[u64]) -> Desk {
        let node = Node::new();
        let world = World::new(7);
        let keys: &'static RefCell<_> = Box::leak(Box::new(RefCell::new(world.start(true))));
        let client = Process::new(&node);
        let works = Rc::new(Cell::new(false));
        let desk = Desk {
            node,
            world,
            keys,
            client,
            works,
            sessions: Cell::new(0),
        };
        desk.serve(roles);
        desk
    }

    fn serve(&self, roles: &[u64]) {
        let (node, keys) = (&self.node, self.keys);
        let us = Process::new(node);
        let k = us.k.clone();
        let [endpoint, reply, changed] = [1, 2, 3].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        k.object(changed, EVENTCOUNT, Rights(15), false);
        let buffers = (0..u64::from(SHARES.total)).map(|i| {
            let at = k.slot(30 + i);
            let pages = BUFFER / 4_096;
            k.memory(at, pages);
            let w = k.map(at, 0, pages as u64, true).unwrap();
            Buffer::new(&k, us.space, at, w).unwrap()
        });
        let buffers: Vec<_> = buffers.collect();
        let long = LongParts {
            copier: k.copier(BUFFER as u64 / 4_096 + 1),
            room: Vec::leak(vec![0; REQUEST]),
            loans: Vec::leak(vec![Loan::Lost; buffers.len()]),
            buffers: Vec::leak(buffers),
            shares: SHARES,
        };
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 1,
            served: &SERVED,
            long: Some(long),
        };
        let mut server = Us::start(parts, &us.caller(), Binds(keys)).unwrap();

        let (core, port) = server.split();
        let minter = core.issue_minter(port).unwrap().cap;
        let payer = core.open_account().unwrap();
        let issue = Issue {
            served: LIFECYCLE,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "root-server",
        };
        let offered = core.issue(payer, issue, port).unwrap().cap;
        let to = (&self.client.k, self.client.k.slot(OFFERED));
        node.give((&k, offered), to, Rights(15), 0);

        let world = keys.borrow_mut().world().clone();
        let mut service = Timed(Serve::new(keys, changed, clear), world, false);
        let works = self.works.clone();
        let mut buf = vec![0; ANSWER];
        node.serve(&k, endpoint, move || {
            loop {
                match server.turn(&mut service, &mut buf) {
                    Turn::Message => {
                        if works.get() {
                            service.work();
                        }
                    }
                    Turn::Stop(Stop::Canceled) => return,
                    t => panic!("{t:?}"),
                }
            }
        });
        self.mint((&k, minter), roles);
    }

    fn mint(&self, minter: (&Thread, CSlot), roles: &[u64]) {
        let root = Process::new(&self.node);
        let at = root.space.alloc().unwrap();
        self.node.give(minter, (&root.k, at), Rights(15), 0);
        let caller = root.caller();
        let mut to = grants::Client {
            channel: Session::<_>::new(&caller, at, grants::MINOR),
        };
        let all = roles.iter().map(|role| {
            let number = (*role > 0).then_some(*role as u32);
            (key_grant(*role), number, &keys::META)
        });
        for (n, (at, role, meta)) in all.chain([(MANAGE, None, &manage::META)]).enumerate() {
            let number = n as u32 + 1;
            let req = minting::mint::Request {
                number,
                object: None,
                role,
                label: "client".into(),
                remote: false,
                unknown_: u(),
            };
            let mut got = to.mint(&opts(), req).unwrap();
            let cap = got.caps.take(got.reply.grant).unwrap();
            let req = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: meta.id,
                    major: meta.major,
                    groups: None,
                    unknown_: u(),
                },
                unknown_: u(),
            };
            to.allow(&opts(), req).unwrap();
            let to = (&self.client.k, self.client.k.slot(at));
            self.node.give((&root.k, cap), to, Rights(15), 0);
        }
    }

    /// A service that has a key for each of the first three purposes.
    fn with_keys() -> Desk {
        Desk::with_keys_for(&[Purpose::RpcCa, Purpose::HttpsCa])
    }

    /// A service that has an operational key, and one for each of these.
    fn with_keys_for(purposes: &[Purpose]) -> Desk {
        let desk = Desk::new();
        settle(&mut desk.keys.borrow_mut());
        let mut manager = desk.manager();
        for &purpose in purposes {
            create(&mut manager, purpose).unwrap();
            settle(&mut desk.keys.borrow_mut());
        }
        cleared();
        desk
    }

    fn caller(&self) -> Caller<'static, Thread> {
        self.client.caller()
    }

    fn try_bind(&self, at: u64, want: &Want<'_>) -> Result<On, &'static str> {
        self.bind_with(at, want)
    }

    fn bind_with<const N: usize>(
        &self,
        at: u64,
        want: &Want<'_>,
    ) -> Result<Session<'static, Thread, N>, &'static str> {
        let mut binder = Binder::new(&self.caller(), self.client.k.slot(at));
        let mut session = binder.bind_with(want, Until::Never).map_err(|e| match e {
            NotBound::Call(e) if matches!(e.rpc(), Some(RpcError::NoSuchObject(_))) => NOBODY,
            e => panic!("{e:?}"),
        })?;
        let k = &self.client.k;
        let memory = k.slot(100 + self.sessions.replace(self.sessions.get() + 1));
        k.memory(memory, 1);
        let window = k.map(memory, 0, 1, true).unwrap();
        let long = Long {
            copier: k.copier(BUFFER as u64 / 4_096 + 1),
            answer: Vec::leak(vec![0; BUFFER]),
            out: Some(Buffer::new(k, self.client.space, memory, window).unwrap()),
        };
        assert!(session.set_long(Some(long)).is_none());
        Ok(session)
    }

    fn key(&self, role: u64) -> Result<KeyClient, &'static str> {
        let on = self.try_bind(key_grant(role), &Want::all(&keys::META, "a client"));
        on.map(|channel| keys::Client { channel })
    }

    fn manager(&self) -> Manager {
        let on = self.bind_with(MANAGE, &Want::all(&manage::META, "a manager"));
        manage::Client {
            channel: on.unwrap(),
        }
    }

    fn root(&self) -> lifecycle::Client<Session<'static, Thread>> {
        let at = self.client.k.slot(OFFERED);
        lifecycle::Client {
            channel: Session::borrowed(&self.caller(), at, lifecycle::MINOR),
        }
    }
}

/// The name of the error that a call of an interface's own gave.
fn own<E: std::fmt::Debug>(e: &CallError<'_, E>) -> String {
    let e = e.app().unwrap_or_else(|| panic!("{e:?}"));
    let name = format!("{e:?}");
    name.split(['(', ' ']).next().unwrap().to_string()
}

fn sign(client: &mut KeyClient) -> Result<Vec<u8>, String> {
    let req = keys::methods::sign::Request {
        digest: Array(Seq::Slice(&DIGEST)),
        unknown_: u(),
    };
    let r = client.sign(&opts(), req).map_err(|e| own(&e))?;
    Ok(r.signature.to_vec())
}

fn public_key(client: &mut KeyClient) -> Result<Vec<u8>, String> {
    let req = keys::methods::public_key::Request { unknown_: u() };
    let r = client.public_key(&opts(), req).map_err(|e| own(&e))?;
    Ok(r.key.to_vec())
}

fn create(manager: &mut Manager, purpose: Purpose) -> Result<Id, String> {
    let req = manage::methods::create::Request {
        purpose: manage::types::u2::Purpose(purpose.number().0),
        unknown_: u(),
    };
    let r = manager.create(&opts(), req).map_err(|e| own(&e))?;
    Ok(r.key)
}

fn destroy(manager: &mut Manager, key: Id) -> Result<(), String> {
    let req = manage::methods::destroy::Request { key, unknown_: u() };
    let done = manager.destroy(&opts(), req).map(drop);
    done.map_err(|e| own(&e))
}

fn certify(manager: &mut Manager, realm: &str, nanos: u32) -> Result<Vec<u8>, String> {
    let req = manage::methods::certify_node::Request {
        realm: Str::Borrowed(realm),
        at: manage::types::u2::Date {
            seconds: 1_798_000_000,
            nanos,
        },
        emergency: None,
        which: manage::types::Which::OPERATIONAL,
        unknown_: u(),
    };
    let r = manager.certify_node(&opts(), req).map_err(|e| own(&e))?;
    Ok(r.certificate.to_vec())
}

const NOBODY: &str = "no_such_object";

/// The client is there before there is a key. It waits, and then it signs,
/// with an answer that is longer than a message.
#[test]
fn a_client_waits_for_the_key_and_signs() {
    let desk = Desk::new();
    let purpose = u64::from(Purpose::Operational.number().0);
    assert_eq!(desk.key(purpose).err(), Some(NOBODY));
    let mut manager = desk.manager();
    let req = || manage::methods::status::Request { unknown_: u() };
    let s = manager.status(&opts(), req()).unwrap();
    assert_eq!(s.phase, manage::types::Phase::DECIDING);
    assert_eq!(
        (s.node, s.incarnation, s.boots, s.counted),
        (None, 0, 0, false)
    );

    // The service works after each message, and each asks for nothing but
    // that.
    desk.works.set(true);
    let mut rounds = 0;
    let mut client = loop {
        rounds += 1;
        assert!(rounds < 100, "{:?}", desk.keys.borrow().status());
        match desk.key(purpose) {
            Ok(client) => break client,
            Err(e) => assert_eq!(e, NOBODY),
        }
    };
    cleared();
    let signature = sign(&mut client).unwrap();
    assert!(signature.len() > MAX_INLINE);
    assert_eq!(cleared(), 1, "after the signature");
    let public = public_key(&mut client).unwrap();
    assert_eq!(cleared(), 0, "which is no secret");
    let context = Purpose::Operational.context();
    let signature = signature.try_into().unwrap();
    assert!(cheap_verify(&public, context, &DIGEST, &signature).is_some());

    let s = manager.status(&opts(), req()).unwrap();
    assert_eq!(s.phase, manage::types::Phase::SERVING);
    assert_eq!((s.incarnation, s.boots, s.counted), (1, 1, true));
    assert_eq!(s.detects, manage::types::Signs::DISK_SERIAL);
    assert_eq!(s.sealing, manage::types::u2::Sealing::NONE);
    assert!(s.node.is_some() && s.problem.is_none() && s.realm.is_none());
}

/// The grant's role says which key a session is of, and nothing else does.
#[test]
fn a_session_is_of_its_grants_purpose() {
    let desk = Desk::with_keys_for(&Purpose::ALL[1..]);
    let listed = desk.keys.borrow().list();
    let mut seen = Vec::new();
    for purpose in Purpose::ALL {
        let number = purpose.number().0;
        let mut client = desk.key(number.into()).unwrap();
        let req = keys::methods::info::Request { unknown_: u() };
        let info = client.info(&opts(), req).unwrap();
        assert_eq!(info.purpose.0, number);
        assert_eq!(info.state, keys::types::KeyState::LIVE);
        let of = |l: &&Listed| l.about.as_ref().is_some_and(|a| a.purpose == purpose);
        let about = listed.iter().find(of).unwrap().about.clone().unwrap();
        assert_eq!(info.key, about.key.octets());
        seen.push(info.key);
    }
    let all: std::collections::BTreeSet<_> = seen.iter().collect();
    assert_eq!(all.len(), 6);
    // No role.
    assert_eq!(desk.key(0).err(), Some(NOBODY));
    // The key's ID isn't what a client names, even the right one.
    let mut want = Want::all(&keys::META, "a client");
    want.object = Some(seen[0]);
    assert_eq!(desk.try_bind(key_grant(1), &want).err(), Some(NOBODY));
    // Neither grant is for the other interface.
    let other = |at, meta: &'static InterfaceMeta| desk.try_bind(at, &Want::all(meta, "x")).err();
    assert_eq!(other(key_grant(1), &manage::META), Some(NOBODY));
    assert_eq!(other(MANAGE, &keys::META), Some(NOBODY));
}

/// A role that is no purpose's, beside one that is.
#[test]
fn a_role_without_a_purpose_opens_no_key() {
    let desk = Desk::with_grants(&[0, 1, 7, LAST, WIDE]);
    settle(&mut desk.keys.borrow_mut());
    for purpose in &Purpose::ALL[1..] {
        create(&mut desk.manager(), *purpose).unwrap();
        settle(&mut desk.keys.borrow_mut());
    }
    assert!(desk.key(1).is_ok());
    for role in [0, 7, LAST, WIDE] {
        assert_eq!(desk.key(role).err(), Some(NOBODY), "{role}");
    }
}

/// A purpose without a key opens nobody else's, whatever other keys there
/// are.
#[test]
fn a_purpose_without_a_key_opens_no_other() {
    for without in &Purpose::ALL[1..] {
        let others = Purpose::ALL.into_iter().skip(1).filter(|p| p != without);
        let desk = Desk::with_keys_for(&others.collect::<Vec<_>>());
        for purpose in Purpose::ALL {
            let bound = desk.key(purpose.number().0.into());
            let want = (purpose == *without).then_some(NOBODY);
            assert_eq!(bound.err(), want, "{purpose:?} without {without:?}");
        }
    }
}

/// Whatever a session has signed holds under its own purpose's key and no
/// other's. So a program that may have sessions sign makes no token, and the
/// one that signs tokens proves nobody's login.
#[test]
fn no_session_has_another_purposes_key_sign() {
    let desk = Desk::with_keys_for(&Purpose::ALL[1..]);
    let mut clients = Purpose::ALL.map(|p| (p, desk.key(p.number().0.into()).unwrap()));
    let publics = clients
        .each_mut()
        .map(|(_, client)| public_key(client).unwrap());
    for (purpose, client) in &mut clients {
        let signature = sign(client).unwrap().try_into().unwrap();
        for (other, public) in Purpose::ALL.iter().zip(&publics) {
            let holds = cheap_verify(public, other.context(), &DIGEST, &signature);
            assert_eq!(holds.is_some(), purpose == other, "{purpose:?}, {other:?}");
        }
    }
    // The end of one is nothing to the other.
    let mut manager = desk.manager();
    let [.., (_, token), (_, session)] = &mut clients;
    let req = keys::methods::info::Request { unknown_: u() };
    let key = session.info(&opts(), req).unwrap().key;
    destroy(&mut manager, key).unwrap();
    assert_eq!(sign(session), Err("NoKey".into()));
    assert_eq!(desk.key(6).err(), Some(NOBODY));
    assert!(sign(token).is_ok());
}

/// A session stays with its key after that is destroyed. A new bind is of the
/// next key.
#[test]
fn a_session_ends_with_its_key() {
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    let mut old = desk.key(2).unwrap();
    let before = public_key(&mut old).unwrap();
    let req = manage::methods::list::Request { unknown_: u() };
    let rows = manager.list(&opts(), req).unwrap().rows;
    let rows: Vec<_> = rows.iter().collect();
    assert_eq!(rows.len(), 3);
    let row = rows
        .iter()
        .find(|r| r.purpose.map(|p| p.0) == Some(2))
        .unwrap();
    assert_eq!(row.state, manage::types::u1::KeyState::LIVE);
    let key = row.key.unwrap();

    let req = manage::methods::public_key::Request {
        key: Some(key),
        unknown_: u(),
    };
    let public = manager.public_key(&opts(), req).unwrap().public_key;
    assert_eq!(*public, *before);

    assert_eq!(create(&mut manager, Purpose::RpcCa), Err("Exists".into()));
    destroy(&mut manager, key).unwrap();
    assert_eq!(destroy(&mut manager, key), Err("NoSuchKey".into()));
    assert_eq!(sign(&mut old), Err("NoKey".into()));
    assert_eq!(desk.key(2).err(), Some(NOBODY));
    let next = create(&mut manager, Purpose::RpcCa).unwrap();
    assert_ne!(next, key);
    assert_eq!(sign(&mut old), Err("NoKey".into()));
    let mut new = desk.key(2).unwrap();
    assert!(sign(&mut new).is_ok());
    assert_ne!(public_key(&mut new).unwrap(), before);
    // The spare is used up, and nobody has worked since.
    assert_eq!(create(&mut manager, Purpose::Tree), Err("NoSpare".into()));
}

/// A client may use as many sessions at once as it may have buffers, though
/// every other client keeps its own. One more waits for a loan to end.
#[test]
fn four_sessions_at_once_have_a_buffer_each() {
    let desk = Desk::with_keys();
    let all = (0..=SHARES.max).map(|_| desk.key(1).unwrap());
    let mut all: Vec<_> = all.collect();
    let last = all.last_mut().unwrap();
    let key = public_key(last).unwrap();
    assert!(key.len() > MAX_INLINE);
    // Every loan is over.
    desk.node.pass(1 << 40);
    let from = desk.node.now();
    let (last, first) = all.split_last_mut().unwrap();
    for client in first {
        assert_eq!(public_key(client).unwrap(), key);
        assert_eq!(desk.node.now(), from, "it waited for another's loan");
    }
    assert_eq!(public_key(last).unwrap(), key);
    assert!(desk.node.now() > from);
}

/// The longest answer there is, and what a certificate refuses.
#[test]
fn the_node_is_certified() {
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    let mut client = desk.key(1).unwrap();
    let key = public_key(&mut client).unwrap();
    let req = manage::methods::public_key::Request {
        key: None,
        unknown_: u(),
    };
    let genesis = manager.public_key(&opts(), req).unwrap().public_key;
    let genesis = genesis.to_vec();
    assert_ne!(genesis, key);
    cleared();
    let made = certify(&mut manager, "example.org", 5).unwrap();
    assert_eq!(cleared(), 1);
    assert_eq!(made, cheap_certificate(&genesis, &key, "example.org"));
    let say = |e: &str| Err(e.to_string());
    assert_eq!(certify(&mut manager, "example.net", 0), say("OtherRealm"));
    assert_eq!(certify(&mut manager, "not a realm", 0), say("BadRealm"));
    let late = certify(&mut manager, "example.org", 1_000_000_000);
    assert_eq!(late, say("BadDate"));
    let req = manage::methods::status::Request { unknown_: u() };
    let realm = manager.status(&opts(), req).unwrap().realm;
    assert_eq!(realm.as_deref(), Some("example.org"));
}

/// What a node asks for that renews its certificate or leaves its realm, each
/// over a session: the longest answer, the one request that is longer than a
/// message, and the errors.
#[test]
fn a_node_changes_its_key_and_gives_its_identity_up() {
    use manage::{methods as m, types::Which};
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    let mut old = desk.key(1).unwrap();
    let before = public_key(&mut old).unwrap();
    let say = |e: &str| Err(e.to_string());
    let ca = authority::node(&[0x5a; 2350]);
    let ask = |manager: &mut Manager, which| {
        let req = m::request::Request {
            which,
            ca: ca.octets(),
            unknown_: u(),
        };
        let r = manager.request(&opts(), req).map_err(|e| own(&e))?;
        Ok::<_, String>((r.request.to_vec(), r.asking.to_vec()))
    };
    assert_eq!(ask(&mut manager, Which::NEXT), Err("NoSuchKey".into()));
    let req = m::request::Request {
        which: Which(9),
        ca: ca.octets(),
        unknown_: u(),
    };
    let e = manager.request(&opts(), req).unwrap_err();
    assert!(matches!(e.rpc(), Some(RpcError::Malformed(_))), "{e:?}");

    // The statement needs a realm.
    let succeed = |manager: &mut Manager| {
        let req = m::succession::Request { unknown_: u() };
        let r = manager.succession(&opts(), req).map_err(|e| own(&e))?;
        let [a, b, c] = [&r.statement, &r.public_key, &r.signature].map(|b| b.to_vec());
        Ok::<_, String>((a, b, c))
    };
    certify(&mut manager, "example.org", 0).unwrap();
    assert_eq!(succeed(&mut manager), Err("NoSuchKey".into()));

    cleared();
    let make = |manager: &mut Manager| {
        let req = m::make_next::Request { unknown_: u() };
        let made = manager.make_next(&opts(), req);
        made.map(|r| r.key).map_err(|e| own(&e))
    };
    let next = make(&mut manager).unwrap();
    assert_eq!(make(&mut manager), Ok(next));
    let (request, asking) = ask(&mut manager, Which::NEXT).unwrap();
    let (statement, earlier, signature) = succeed(&mut manager).unwrap();
    assert_eq!(cleared(), 4);
    let req = m::public_key::Request {
        key: Some(next),
        unknown_: u(),
    };
    let new = manager.public_key(&opts(), req).unwrap().public_key;
    let new = new.to_vec();
    assert_eq!(request, cheap_request(&new));
    let node = desk.keys.borrow().status().node.unwrap();
    let said = Asking::new(ca, node, &new).encode().unwrap();
    let signed = |key: &[u8], context, said: &[u8], signature: Vec<u8>| {
        let signature = signature.try_into().unwrap();
        cheap_verify(key, context, &sha512(said), &signature).is_some()
    };
    assert!(signed(&new, asking::CONTEXT, &said, asking));
    assert_eq!(earlier, before);
    assert!(signed(&before, succession::CONTEXT, &statement, signature));

    let switch = |manager: &mut Manager, key| {
        let req = m::switch_key::Request { key, unknown_: u() };
        let done = manager.switch_key(&opts(), req);
        done.map(drop).map_err(|e| own(&e))
    };
    assert_eq!(switch(&mut manager, [9; 32]), say("NoSuchKey"));
    switch(&mut manager, next).unwrap();
    assert_eq!(sign(&mut old), Err("NoKey".into()));
    let mut now = desk.key(1).unwrap();
    assert_eq!(public_key(&mut now).unwrap(), new);

    let take = |manager: &mut Manager, realm: &str, key: &[u8]| {
        let req = m::take_emergency::Request {
            realm: Str::Borrowed(realm),
            key: Bytes::Borrowed(key),
            unknown_: u(),
        };
        let done = manager.take_emergency(&opts(), req);
        done.map(drop).map_err(|e| own(&e))
    };
    let (_, key) = common::emergency_octets();
    assert!(key.len() > MAX_INLINE);
    let longest = "a".repeat(63);
    let longest = [longest.as_str(); 3].join(".") + ".example.org";
    assert_eq!(take(&mut manager, &longest, &key), say("OtherRealm"));
    take(&mut manager, "example.org", &key).unwrap();
    assert_eq!(take(&mut manager, "example.org", &[1; 9]), say("BadKey"));
    let req = m::status::Request { unknown_: u() };
    let digest = manager.status(&opts(), req).unwrap().emergency.unwrap();
    let digest: Vec<u8> = digest.iter().collect();
    assert_eq!(digest, sha3_256(&key));

    let renounce = |manager: &mut Manager, node: Uuid| {
        let req = m::renounce::Request {
            node: node.octets(),
            unknown_: u(),
        };
        let done = manager.renounce(&opts(), req);
        done.map(drop).map_err(|e| own(&e))
    };
    assert_eq!(renounce(&mut manager, ca), say("OtherNode"));
    assert_eq!(renounce(&mut manager, node), say("HasRealmKey"));
    let listed = desk.keys.borrow().list();
    let of_realm = |l: &&Listed| l.about.as_ref().unwrap().purpose != Purpose::Operational;
    for of in listed.iter().filter(of_realm) {
        let key = of.about.as_ref().unwrap().key.octets();
        destroy(&mut manager, key).unwrap();
    }
    renounce(&mut manager, node).unwrap();
    assert_eq!(sign(&mut now), Err("Stopped".into()));
    let req = m::status::Request { unknown_: u() };
    let s = manager.status(&opts(), req).unwrap();
    assert_eq!(s.phase, manage::types::Phase::STOPPING);
    assert_eq!(s.problem, Some(manage::types::Problem::RENOUNCED));
}

/// The eventcount comes with no more than the right to read it.
#[test]
fn a_client_gets_the_eventcount_to_wait_on() {
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    let req = manage::methods::wait_points::Request { unknown_: u() };
    let WithCaps { reply, mut caps } = manager.wait_points(&opts(), req).unwrap();
    let at = caps.take(reply.changed).unwrap();
    let held = desk.client.k.holds(at).unwrap();
    assert_eq!(held.interface, Some(EVENTCOUNT));
    assert_eq!(held.rights, Rights::READ);
}

/// What the storage server can't do has a name of its own, and the keys that
/// are open sign meanwhile. So has an entropy service that doesn't answer.
#[test]
fn what_is_missing_has_a_name() {
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    let mut client = desk.key(1).unwrap();
    let offline = |_| Some(common::model::Trouble::Offline);
    desk.world.sim().trouble = Some(Box::new(offline));
    let made = create(&mut manager, Purpose::Tree);
    assert_eq!(made, Err("StorageOffline".into()));
    assert!(sign(&mut client).is_ok());

    desk.world.sim().entropy_answers = false;
    let req = keys::methods::sign::Request {
        digest: Array(Seq::Slice(&DIGEST)),
        unknown_: u(),
    };
    let e = client.sign(&opts(), req).unwrap_err();
    let Some(keys::errors::Error::NotNow(why)) = e.app() else {
        panic!("{e:?}");
    };
    assert_eq!(why.waits_for, keys::types::WaitsFor::ENTROPY);
}

/// However long the storage server takes, a message and the work after it end
/// in time.
#[test]
fn a_message_and_the_work_after_it_are_one_turn() {
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    desk.works.set(true);
    desk.world.sim().latency = 30 * SECOND;
    let began = desk.world.see().now;
    for _ in 0..20 {
        // [`Timed::work`] checks each turn.
        assert!(create(&mut manager, Purpose::Tree).is_err());
    }
    assert!(desk.world.see().now - began > 2 * TURN_LIMIT, "it tried");
}

/// `stop` forgets the keys, and the server still answers.
#[test]
fn a_stop_forgets_the_keys() {
    let desk = Desk::with_keys();
    let mut manager = desk.manager();
    let mut client = desk.key(1).unwrap();
    let mut root = desk.root();
    let alive = lifecycle::methods::alive::Request { unknown_: u() };
    root.alive(&opts(), alive).unwrap();
    assert!(sign(&mut client).is_ok());
    cleared();
    let stop = lifecycle::methods::stop::Request { unknown_: u() };
    root.stop(&opts(), stop).unwrap();
    assert_eq!(cleared(), 1);
    assert_eq!(desk.keys.borrow().phase(), Phase::Stopping);
    assert_eq!(sign(&mut client), Err("Stopped".into()));
    assert_eq!(create(&mut manager, Purpose::Tree), Err("Stopped".into()));
    assert_eq!(desk.key(1).err(), Some(NOBODY));
    let alive = lifecycle::methods::alive::Request { unknown_: u() };
    root.alive(&opts(), alive).unwrap();
}

/// No client gets at the session that is the root server's.
#[test]
fn nobody_binds_the_lifecycle() {
    let desk = Desk::with_keys();
    let want = Want::all(&lifecycle::META, "a client");
    for at in [key_grant(1), MANAGE] {
        assert_eq!(desk.try_bind(at, &want).err(), Some(NOBODY));
    }
}
