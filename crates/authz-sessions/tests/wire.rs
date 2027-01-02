// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The handlers behind the call runtime's server on the fake kernel, as the
//! program runs them: with the service's own work after each message, long
//! requests through the server's room and long answers through lent buffers,
//! and grants that each have a role. What is around the service is the model
//! of its own tests.

#[path = "../../authz/tests/common/mod.rs"]
mod authz_model;
mod common;

use std::cell::Cell;
use std::rc::Rc;

use aspis_authz::service::{Next, Phase};
use aspis_authz_sessions::wire::{
    ANSWER, BUFFER, Binds, Clients, LIFECYCLE, LIMITS, REQUEST, SERVED, SHARES, Serve, Sessions,
};
use aspis_call::{
    authorize::Objects,
    grants::Groups,
    loans::Loan,
    server::{Host, Issue, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    audit::v1 as audit,
    authz::v1::{self as authz, types::Role},
    bind::grants::v1::{self as grants, methods as minting},
    lifecycle::v1 as lifecycle,
    tree::v1 as tree,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, Long, LongParts, NotBound, Parts, Server, Session, Stop, Turn, Until,
    Want,
    testing::{EVENTCOUNT, Fault, Node, Thread},
};
use aspis_tree::hash::AuditPart;
use authz_model::{
    Bound,
    model::{cheap, started},
    papers::{self, PublicFiles},
    records::*,
    sim::{Cheap, Machine},
};
use common::site::Process;
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Request, Responder, WithCaps},
    error::{CallError, RpcError},
    meta::InterfaceMeta,
    view::{Array, Bytes, Seq, Unknown},
};

/// The server's stack grows with its tables, which come by value.
type Us = Server<'static, Thread, Binds<'static>, 6, 8, 53, 1, 64, 0>;
/// The program's type is the same one.
const _: fn(Us) -> Sessions<'static, Binds<'static>, Thread> = |s| s;

/// A request may be as long as the longest there is.
type On = Session<'static, Thread, LONG>;
const LONG: usize = REQUEST + 4_096;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn opts() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

/// The handlers, and a model that knows when a turn begins.
struct Timed(Serve<'static, Machine, Cheap>, Machine);

impl Timed {
    /// The service's own work, until it has none. The model's clock goes on
    /// for as long as it wants to wait.
    fn work(&mut self) {
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            self.1.sim().begin_turn();
            let next = self.0.work();
            self.1.sim().end_turn();
            match next {
                Next::Now => {}
                Next::At(at) => self.1.sim().now = at.0,
                Next::Idle(_) => return,
            }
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
        self.1.sim().begin_turn();
        self.0.dispatch(host, served, req, resp);
        self.1.sim().end_turn();
    }
}

/// The service's process, one that stands for the root server, and a
/// client's, which has every grant.
struct Desk {
    node: Node,
    machine: Machine,
    client: Process,
    /// Whether the service does its own work after a message.
    works: Rc<Cell<bool>>,
    /// How many sessions the client has had.
    sessions: Cell<u64>,
}

/// The client's grants, by their numbers from 1 on, each with its role. The
/// last has none, and it alone may read the audit log.
const ROLES: [Option<Role>; 6] = [
    Some(Role::CEREMONY),
    Some(Role::POLICY),
    Some(Role::REGISTRY),
    Some(Role::CA),
    Some(Role::REPLICA),
    None,
];
const CEREMONY: u64 = 1;
const POLICY: u64 = 2;
const REGISTRY: u64 = 3;
const CA: u64 = 4;
const REPLICA: u64 = 5;
const NOBODY: u64 = 6;
/// The session that the service offers.
const OFFERED: u64 = 9;

impl Desk {
    fn new() -> Desk {
        Desk::with(&ROLES)
    }

    /// A service on a new disk, which knows by now that it has no realm.
    fn with(roles: &[Option<Role>]) -> Desk {
        let node = Node::new();
        let desk = Desk {
            machine: Machine::new(1, cheap(papers::TREE)),
            client: Process::new(&node),
            node,
            works: Rc::new(Cell::new(true)),
            sessions: Cell::new(0),
        };
        desk.serve(roles);
        desk
    }

    fn serve(&self, roles: &[Option<Role>]) {
        let node = &self.node;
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
            copier: k.copier(REQUEST as u64 / 4_096 + 1),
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
        let clients: &'static Clients = Box::leak(Box::default());
        let mut server = Us::start(parts, &us.caller(), Binds(clients)).unwrap();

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

        let serve = Serve::new(started(&self.machine), clients, changed);
        assert_eq!(serve.authz().phase(), Phase::Starting);
        let mut service = Timed(serve, self.machine.clone());
        service.work();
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

    fn mint(&self, minter: (&Thread, CSlot), roles: &[Option<Role>]) {
        let root = Process::new(&self.node);
        let at = root.space.alloc().unwrap();
        self.node.give(minter, (&root.k, at), Rights(15), 0);
        let caller = root.caller();
        let mut to = grants::Client {
            channel: Session::<_>::new(&caller, at, grants::MINOR),
        };
        for (n, role) in roles.iter().enumerate() {
            let number = n as u32 + 1;
            let label = format!("grant {number}");
            let req = minting::mint::Request {
                number,
                object: None,
                role: role.map(|r| r.0),
                label: label.as_str().into(),
                remote: false,
                unknown_: u(),
            };
            let mut got = to.mint(&opts(), req).unwrap();
            let cap = got.caps.take(got.reply.grant).unwrap();
            let mut all = vec![&authz::META, &tree::META];
            if role.is_none() {
                all.push(&audit::META);
            }
            for meta in all {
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
            }
            let to = (&self.client.k, self.client.k.slot(number.into()));
            self.node.give((&root.k, cap), to, Rights(15), 0);
        }
    }

    /// One with a realm, at epoch 1.
    fn founded() -> Desk {
        let desk = Desk::new();
        assert_eq!(found(&mut desk.authz(CEREMONY), &genesis()), Ok(1));
        desk
    }

    fn caller(&self) -> Caller<'static, Thread> {
        self.client.caller()
    }

    /// A session on a grant. It has a label that the client chose.
    fn bind(&self, grant: u64, meta: &'static InterfaceMeta) -> Result<On, String> {
        let mut binder = Binder::new(&self.caller(), self.client.k.slot(grant));
        let want = Want::all(meta, "a client's own words");
        let session = binder.bind_with(&want, Until::Never);
        let mut session: On = session.map_err(|e| match e {
            NotBound::Call(e) => format!("{:?}", e.rpc().unwrap()),
            e => panic!("{e:?}"),
        })?;
        let k = &self.client.k;
        let n = self.sessions.replace(self.sessions.get() + 1);
        let memory = k.slot(100 + n);
        let pages = LONG / 4_096;
        k.memory(memory, pages);
        let window = k.map(memory, 0, pages as u64, true).unwrap();
        let long = Long {
            copier: k.copier(BUFFER as u64 / 4_096 + 1),
            answer: Vec::leak(vec![0; BUFFER]),
            out: Some(Buffer::new(k, self.client.space, memory, window).unwrap()),
        };
        assert!(session.set_long(Some(long)).is_none());
        Ok(session)
    }

    fn authz(&self, grant: u64) -> authz::Client<On> {
        let channel = self.bind(grant, &authz::META).unwrap();
        authz::Client { channel }
    }

    fn tree(&self, grant: u64) -> tree::Client<On> {
        let channel = self.bind(grant, &tree::META).unwrap();
        tree::Client { channel }
    }

    fn status(&self) -> authz::methods::status::Reply<'static> {
        let mut client = self.authz(NOBODY);
        let req = authz::methods::status::Request { unknown_: u() };
        let r = client.status(&opts(), req).unwrap();
        authz::methods::status::Reply { unknown_: u(), ..r }
    }
}

/// The error of an interface's own that a call gave, with what it holds.
fn own<E: std::fmt::Debug>(e: &CallError<'_, E>) -> String {
    let e = e.app().unwrap_or_else(|| panic!("{e:?}"));
    let text = format!("{e:?}");
    text.split([' ', '(']).next().unwrap().to_string()
}

fn found(client: &mut authz::Client<On>, set: &Asks) -> Result<u64, String> {
    let (changes, records) = (set.types(), set.records());
    let files = PublicFiles::all().0;
    let octets: Vec<u8> = files.iter().flat_map(|(_, f)| f.clone()).collect();
    let files = files.iter().map(|(kind, f)| authz::types::File {
        kind: authz::types::u1::FileKind(kind.0),
        length: f.len() as u32,
    });
    let files: Vec<_> = files.collect();
    let req = authz::methods::found::Request {
        realm: realm().octets(),
        changes: Seq::from(&changes[..]),
        records: Bytes::from(&records[..]),
        files: Seq::from(&files[..]),
        octets: Bytes::from(&octets[..]),
        actor: None,
        unknown_: u(),
    };
    let r = client.found(&opts(), req).map_err(|e| own(&e))?;
    Ok(r.epoch)
}

fn submit(client: &mut authz::Client<On>, set: &Asks) -> Result<(u64, bool), String> {
    let (changes, records) = (set.types(), set.records());
    let req = authz::methods::submit::Request {
        changes: Seq::from(&changes[..]),
        records: Bytes::from(&records[..]),
        next: set.next,
        actor: set.actor.map(|a| a.octets()),
        unknown_: u(),
    };
    let r = client.submit(&opts(), req).map_err(|e| own(&e))?;
    Ok((r.epoch, r.changed))
}

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

fn path(of: &[u8; 33]) -> Array<'_, u8, 33> {
    Array(Seq::Slice(of))
}

/// The epoch of the newest signed root.
fn newest(client: &mut tree::Client<On>) -> Option<Vec<u8>> {
    let req = tree::methods::newest::Request { unknown_: u() };
    let r = client.newest(&opts(), req).unwrap();
    assert_eq!(r.current, r.root.is_some());
    r.root.map(|r| r.to_vec())
}

#[test]
fn a_realm_is_founded_and_changed_and_read() {
    let desk = Desk::new();
    let s = desk.status();
    assert_eq!(s.phase, authz::types::Phase::NO_REALM);
    assert_eq!((s.realm, s.epoch), (None, 0));
    let mut replica = desk.tree(REPLICA);
    assert_eq!(newest(&mut replica), None);

    // The request is longer than any message, and than the server's buffers.
    let mut ceremony = desk.authz(CEREMONY);
    assert_eq!(found(&mut ceremony, &genesis()), Ok(1));
    let s = desk.status();
    assert_eq!(s.phase, authz::types::Phase::SERVING);
    assert_eq!(s.realm, Some(realm().octets()));
    assert_eq!((s.epoch, s.signed_epoch, s.generation), (1, 1, 1));
    let first = newest(&mut replica).unwrap();

    let mut registry = desk.authz(REGISTRY);
    assert_eq!(submit(&mut registry, &new_person(1)), Ok((2, true)));
    // There is nothing to do.
    assert_eq!(submit(&mut registry, &Asks::default()), Ok((2, false)));
    assert_ne!(newest(&mut replica).unwrap(), first);

    // The record comes whole, and with a proof.
    let at = person_path(1).octets();
    let req = tree::methods::record::Request {
        epoch: 2,
        path: path(&at),
        from: 0,
        unknown_: u(),
    };
    let r = replica.record(&opts(), req).unwrap();
    assert_eq!(r.part[..], person_record(1, true));
    assert_eq!(r.length as usize, r.part.len());
    let mut network = desk.tree(REGISTRY);
    let req = tree::methods::prove::Request {
        path: path(&at),
        unknown_: u(),
    };
    let r = network.prove(&opts(), req).unwrap();
    assert_eq!(r.epoch, 2);
    assert_eq!(r.record.as_deref(), Some(&person_record(1, true)[..]));
    assert!(!r.proof.is_empty());

    // All of the tree, page after page.
    let list = |client: &mut tree::Client<On>, after: Option<&[u8; 33]>| {
        let req = tree::methods::list::Request {
            epoch: 2,
            under: Bytes::from(&[][..]),
            after: after.map(path),
            unknown_: u(),
        };
        let r = client.list(&opts(), req).map_err(|e| own(&e))?;
        Ok::<_, String>((r.items.len(), r.more))
    };
    let (all, more) = list(&mut replica, None).unwrap();
    assert!(!more && all > 0);
    let (rest, _) = list(&mut replica, Some(&at)).unwrap();
    assert!(rest < all);
    assert_eq!(list(&mut network, None), Err("NotYours".into()));

    // What made the epoch.
    let changes = |client: &mut tree::Client<On>, epoch| {
        let req = tree::methods::changes::Request {
            epoch,
            from: 0,
            unknown_: u(),
        };
        let r = client.changes(&opts(), req).map_err(|e| own(&e))?;
        assert_eq!(r.part.len(), r.length as usize);
        Ok::<_, String>(r.part.to_vec())
    };
    let whole = changes(&mut replica, 2).unwrap();
    let record = person_record(1, true);
    assert!(whole.windows(record.len()).any(|w| w == record));
    assert_eq!(changes(&mut replica, 3), Err("Moved".into()));
}

/// The certificates come in parts, through the lent buffers, and are the ones
/// that the ceremony brought.
#[test]
fn the_files_come_back_in_parts() {
    let desk = Desk::founded();
    let mut client = desk.tree(CA);
    for (kind, file) in PublicFiles::all().0 {
        let mut got = Vec::new();
        loop {
            let req = tree::methods::file::Request {
                which: tree::types::FileKind(kind.0),
                from: got.len() as u32,
                unknown_: u(),
            };
            let r = client.file(&opts(), req).unwrap();
            assert_eq!(r.length as usize, file.len());
            assert!(!r.part.is_empty());
            got.extend_from_slice(&r.part);
            if got.len() == file.len() {
                break;
            }
        }
        assert_eq!(got, file, "{kind:?}");
    }
    let req = tree::methods::trust::Request { unknown_: u() };
    let r = client.trust(&opts(), req).unwrap();
    assert_eq!(&r.certificate[..], papers::TREE_CER);
    assert_eq!(
        (r.crl_number, r.crl_length as usize),
        (1, papers::EMPTY_CRL.len())
    );
}

/// The longest set that there may be goes in, and comes out again in the
/// longest parts.
#[test]
fn the_longest_set_comes_back_in_parts() {
    let desk = Desk::founded();
    let names: Vec<_> = (0..4).map(|n| format!("policy {n}")).collect();
    // The last one fills the call to the octet.
    let most = authz::consts::MAX_RECORDS as usize;
    let size = |len| policy(&names[0], len).len();
    let each = most / 4 - (size(1_000) - 1_000);
    let policies = names
        .iter()
        .map(|name| (policy_path(name), policy(name, each)));
    let set = Asks::new(policies.map(|(path, record)| Ask::put(path, record, None)));
    assert_eq!(set.records().len(), most);
    let mut client = desk.authz(POLICY);
    assert_eq!(submit(&mut client, &set), Ok((2, true)));

    let mut replica = desk.tree(REPLICA);
    let mut got = Vec::new();
    loop {
        let req = tree::methods::changes::Request {
            epoch: 2,
            from: got.len() as u32,
            unknown_: u(),
        };
        let r = replica.changes(&opts(), req).unwrap();
        let left = r.length as usize - got.len();
        assert_eq!(r.part.len(), left.min(tree::consts::MAX_PART as usize));
        got.extend_from_slice(&r.part);
        if got.len() == r.length as usize {
            break;
        }
    }
    assert!(got.len() > most);
    let records = set.records();
    assert!(got.windows(records.len()).any(|w| w == records));
}

/// Each bit of a role opens what it says and nothing else, whatever the
/// client says of itself.
#[test]
fn each_role_has_its_own() {
    let all = [
        Role::POLICY,
        Role::REGISTRY,
        Role::CA,
        Role::CATALOG,
        Role::CEREMONY,
        Role::REPLICA,
        Role::NETWORK,
        Role::PROVIDER,
        Role::SETTINGS,
    ];
    // Six grants are all there is room for.
    for roles in all.chunks(5) {
        let roles: Vec<_> = [Role::CEREMONY].iter().chain(roles).collect();
        let grants: Vec<_> = roles.iter().map(|r| Some(**r)).collect();
        let desk = Desk::with(&grants);
        assert_eq!(found(&mut desk.authz(1), &genesis()), Ok(1));
        for (n, role) in roles.iter().enumerate() {
            may_do(&desk, n as u64 + 1, **role);
        }
    }
}

/// Holds what a grant may do to its role.
fn may_do(desk: &Desk, grant: u64, role: Role) {
    let mut client = desk.authz(grant);
    let is = |of: &[Role]| of.contains(&role);
    let refused = |r: &Result<_, String>| *r == Err("NotYours".into());
    let trees = [
        (
            Ask::put(policy_path("p"), policy("p", 9), None),
            is(&[Role::POLICY]),
        ),
        (
            Ask::put(person_path(1), person_record(1, true), None),
            is(&[Role::REGISTRY, Role::PROVIDER]),
        ),
        (Ask::Revoke(week(issuer(1), 3_000)), is(&[Role::CA])),
        (
            Ask::put(realm_settings(365).0, realm_settings(365).1, None),
            is(&[Role::SETTINGS]),
        ),
        (
            Ask::put(token_key(1, 1).0, token_key(1, 1).1, None),
            is(&[Role::PROVIDER]),
        ),
    ];
    for (n, (ask, may)) in trees.into_iter().enumerate() {
        let done = submit(&mut client, &Asks::new([ask]));
        assert_eq!(refused(&done), !may, "{role:?}, {n}: {done:?}");
    }
    let again = found(&mut client, &genesis());
    let says = if is(&[Role::CEREMONY]) {
        "Sealed"
    } else {
        "NotYours"
    };
    assert_eq!(again, Err(says.into()), "{role:?}");
    let settle = authz::methods::settle::Request {
        node: [1; 16],
        was: None,
        unknown_: u(),
    };
    let says = if is(&[Role::CEREMONY]) {
        "Invalid"
    } else {
        "NotYours"
    };
    let done = client.settle(&opts(), settle).map(drop);
    assert_eq!(done.map_err(|e| own(&e)), Err(says.into()), "{role:?}");
    let crl = authz::methods::set_crl::Request {
        crl: Bytes::from(papers::EMPTY_CRL),
        unknown_: u(),
    };
    let done = client.set_crl(&opts(), crl).map(drop);
    assert_eq!(done.map_err(|e| own(&e)), Err(says.into()), "{role:?}");
    let key = authz::methods::replace_key::Request {
        certificate: Bytes::from(papers::TREE_CER),
        crl: Bytes::from(papers::EMPTY_CRL),
        changes: Seq::from(&[][..]),
        records: Bytes::from(&[][..]),
        next: None,
        actor: None,
        unknown_: u(),
    };
    let done = client.replace_key(&opts(), key).map(drop);
    assert_eq!(done.map_err(|e| own(&e)), Err(says.into()), "{role:?}");

    let mut reader = desk.tree(grant);
    assert!(newest(&mut reader).is_some());
    let req = tree::methods::changes::Request {
        epoch: 1,
        from: 0,
        unknown_: u(),
    };
    let read = reader.changes(&opts(), req).map(drop);
    let may = is(&[Role::CEREMONY, Role::REPLICA]);
    assert_eq!(read.is_ok(), may, "{role:?}");
}

/// Only its state is told to a client without a role.
#[test]
fn a_grant_without_a_role_opens_nothing() {
    let desk = Desk::founded();
    assert_eq!(desk.status().epoch, 1);
    let mut client = desk.authz(NOBODY);
    let no = || Err::<(), String>("NotYours".into());
    let req = authz::methods::wait_points::Request { unknown_: u() };
    let r = client.wait_points(&opts(), req).map(drop);
    assert_eq!(r.map_err(|e| own(&e)), no());
    let set = submit(&mut client, &new_person(1)).map(drop);
    assert_eq!(set, no());
    let mut reader = desk.tree(NOBODY);
    let req = tree::methods::wait_points::Request { unknown_: u() };
    let r = reader.wait_points(&opts(), req).map(drop);
    assert_eq!(r.map_err(|e| own(&e)), no());
    let req = tree::methods::newest::Request { unknown_: u() };
    let r = reader.newest(&opts(), req).map(drop);
    assert_eq!(r.map_err(|e| own(&e)), no());
    let req = tree::methods::trust::Request { unknown_: u() };
    let r = reader.trust(&opts(), req).map(drop);
    assert_eq!(r.map_err(|e| own(&e)), no());
}

/// The eventcount comes with no more than the right to read it.
#[test]
fn a_client_gets_the_eventcount_to_wait_on() {
    let desk = Desk::founded();
    let check = |at| {
        let held = desk.client.k.holds(at).unwrap();
        assert_eq!(held.interface, Some(EVENTCOUNT));
        assert_eq!(held.rights, Rights::READ);
    };
    let mut client = desk.authz(POLICY);
    let req = authz::methods::wait_points::Request { unknown_: u() };
    let WithCaps { reply, mut caps } = client.wait_points(&opts(), req).unwrap();
    check(caps.take(reply.changed).unwrap());
    let mut client = desk.tree(REPLICA);
    let req = tree::methods::wait_points::Request { unknown_: u() };
    let WithCaps { reply, mut caps } = client.wait_points(&opts(), req).unwrap();
    check(caps.take(reply.changed).unwrap());
}

/// A set's answer is lost in each way, and is sent again by itself. The set
/// makes one epoch, and its writer hears of that one.
#[test]
fn a_set_whose_answer_is_lost_makes_one_epoch() {
    for (n, fault) in Fault::ALL.into_iter().enumerate() {
        let desk = Desk::founded();
        let mut registry = desk.authz(REGISTRY);
        // A long one, whose octets come in a memory object.
        let long =
            Asks::new((10..40).map(|p| Ask::put(person_path(p), person_record(p, true), None)));
        assert!(long.records().len() > 1_024);
        desk.client.k.fault([fault]);
        let done = submit_unsure(&mut registry, &long);
        desk.client.k.no_faults();
        let epoch = desk.status().epoch;
        match done {
            // It came through after all.
            Some(done) => assert_eq!((done, epoch), ((2, true), 2), "{n}: {fault:?}"),
            // The client doesn't know, and asks again as a new request.
            None => {
                assert!(epoch <= 2, "{fault:?}");
                let again = submit(&mut desk.authz(REGISTRY), &long);
                match epoch {
                    1 => assert_eq!(again, Ok((2, true)), "{fault:?}"),
                    _ => assert_eq!(again, Err("Conflict".into()), "{fault:?}"),
                }
            }
        }
        assert_eq!(desk.status().epoch, 2, "{fault:?}");
    }
}

/// `submit`, or None if nobody can say whether it was done.
fn submit_unsure(client: &mut authz::Client<On>, set: &Asks) -> Option<(u64, bool)> {
    let (changes, records) = (set.types(), set.records());
    let req = authz::methods::submit::Request {
        changes: Seq::from(&changes[..]),
        records: Bytes::from(&records[..]),
        next: None,
        actor: None,
        unknown_: u(),
    };
    match client.submit(&opts(), req) {
        Ok(r) => Some((r.epoch, r.changed)),
        Err(e) => {
            assert!(e.app().is_none(), "{e:?}");
            None
        }
    }
}

/// The log says who made each change by the label of the grant, which the
/// root server gave, and not by what the client calls its session.
#[test]
fn the_log_has_the_grants_label() {
    let desk = Desk::founded();
    let set = Asks {
        actor: Some(person(0)),
        ..new_person(1)
    };
    assert_eq!(submit(&mut desk.authz(REGISTRY), &set), Ok((2, true)));
    let channel = desk.bind(NOBODY, &audit::META).unwrap();
    let mut log = audit::Client { channel };
    let req = audit::methods::info::Request { unknown_: u() };
    let info = log.info(&opts(), req).unwrap();
    assert_eq!((info.newest.number, info.oldest), (2, 1));
    let newest: Vec<u8> = info.newest.hash.iter().collect();

    let req = audit::methods::links::Request {
        from: 1,
        unknown_: u(),
    };
    let r = log.links(&opts(), req).unwrap();
    let links: Vec<_> = r.links.iter().collect();
    assert_eq!(links.len(), 2);
    assert!(
        links
            .iter()
            .all(|l| l.kind == audit::types::Kind::CHANGE_SET)
    );
    let last: Vec<u8> = links[1].link.iter().collect();
    let who: Vec<u8> = links[1].who.iter().collect();
    assert_eq!(last, newest);

    let (salt, octets) = part(&mut log, 2, 2).unwrap();
    let hash = aspis_tree::hash::audit_part(AuditPart::Who, &salt, &octets);
    assert_eq!(hash.octets()[..], who[..]);
    let has = |text: &str| octets.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(has("grant 3"));
    assert!(!has("client's own"));
    assert!(octets.windows(32).any(|w| w == person(0).octets()));
    let (_, what) = part(&mut log, 2, 1).unwrap();
    let record = person_record(1, true);
    assert!(what.windows(record.len()).any(|w| w == record));
    assert_eq!(part(&mut log, 3, 1).unwrap_err(), "NoEntry");
    assert_eq!(part(&mut log, 2, 3).unwrap_err(), "Malformed");
    // No role opens the log: its group does.
    let refused = desk.bind(CEREMONY, &audit::META).err().unwrap();
    assert!(refused.starts_with("NoSuchObject"), "{refused}");
}

/// A part of an entry, with its salt.
fn part(log: &mut audit::Client<On>, number: u64, part: u8) -> Result<([u8; 16], Vec<u8>), String> {
    let req = audit::methods::entry::Request {
        number,
        part: audit::types::Part(part),
        from: 0,
        unknown_: u(),
    };
    let r = log.entry(&opts(), req).map_err(|e| match e.rpc() {
        Some(RpcError::Malformed(_)) => "Malformed".to_string(),
        _ => own(&e),
    })?;
    assert_eq!(r.length as usize, r.octets.len());
    let salt: Vec<u8> = r.salt.iter().collect();
    Ok((salt.try_into().unwrap(), r.octets.to_vec()))
}

/// The root server's session, which nobody else can have.
#[test]
fn the_root_server_asks_and_the_service_serves_on() {
    let desk = Desk::founded();
    let at = desk.client.k.slot(OFFERED);
    let mut root = lifecycle::Client {
        channel: Session::<_>::borrowed(&desk.caller(), at, lifecycle::MINOR),
    };
    let alive = lifecycle::methods::alive::Request { unknown_: u() };
    root.alive(&opts(), alive).unwrap();
    let stop = lifecycle::methods::stop::Request { unknown_: u() };
    root.stop(&opts(), stop).unwrap();
    let done = submit(&mut desk.authz(REGISTRY), &new_person(1));
    assert_eq!(done, Ok((2, true)));
    for grant in [CEREMONY, NOBODY] {
        let refused = desk.bind(grant, &lifecycle::META).err().unwrap();
        assert!(refused.starts_with("NoSuchObject"), "{refused}");
    }
}
