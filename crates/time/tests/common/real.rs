// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The real time service on the fake kernel, with its server and the root
//! server's session that mints grants. It runs as the program does, but for
//! its reports: after each message and at each moment that is due, the keeper
//! without a store has a turn, or the main thread's side of one with a store
//! ([`World::kept`]).

use std::{cell::RefCell, rc::Rc};

use aspis_call::{MAX_INLINE, authorize::Bootstrap, limits::Timing};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    lifecycle::v1 as lifecycle,
    time::{
        control::v1::{self as control, errors::Error as ControlError, types::u1::Date as Said},
        v1 as time,
    },
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Caller, Kernel, NotBound, Parts, Server, Session, Space, Stop, Turn, Until, Want,
    testing::{Node, Thread},
};
use aspis_time::{
    Date, SECOND,
    kept::{Kept, Places, Unwritten},
    service::{Keeps, LIMITS, Outside, SERVED, Tables, TimeService, Whole},
    unkept::Unkept,
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Ctx, Deadline, FailKind, SessionState},
    error::{CallError, RpcError},
    meta::InterfaceMeta,
    view::{Str, Unknown},
};

/// The date of the build: a second that isn't whole counts as whole.
pub const BUILD: i64 = 1_798_000_000;
/// The role of a hardware clock.
pub const CLOCK: Option<u32> = Some(1);

const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const CHANGED: u64 = 3;
const TO_READ: u64 = 4;
const ITS_GRANT: u64 = 3;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn space(k: &Thread) -> &'static Space {
    Box::leak(Box::new(Space::new(&mut k.slots())))
}

fn caller(k: &Thread, hz: u64, prefix: fn() -> Option<[u8; 8]>) -> Caller<'static, Thread> {
    Caller {
        kernel: k.clone(),
        space: space(k),
        prefix,
        timing: Timing::at(hz),
    }
}

/// Calls that wait as long as they may.
const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

/// The service's process, outside of its logic.
pub struct Out {
    k: Thread,
    pub changes: u64,
}

impl Outside for Out {
    fn count(&self) -> u64 {
        self.k.now()
    }

    fn changed(&mut self) {
        self.changes += 1;
        assert!(self.k.advance(self.k.slot(CHANGED)));
    }
}

/// Who takes the service's jobs.
enum Keeper {
    Nobody(Unkept),
    /// A keeper that a test runs, and how many jobs it was woken for.
    Another(Kept<'static>, u32),
}

impl Keeps<Out> for Keeper {
    /// Another keeper hangs meanwhile.
    fn last(&mut self, service: &mut TimeService<Out>, until: u64) -> Result<(), Unwritten> {
        match self {
            Keeper::Nobody(_) => Ok(()),
            Keeper::Another(k, _) => k.last(service, until, |out, _, until| {
                out.k.sleep_until(until);
            }),
        }
    }
}

/// The same with a keeper that has its turns while the service waits.
struct With<'a, 'w>(&'a mut Keeper, &'w mut dyn FnMut(u64));

impl Keeps<Out> for With<'_, '_> {
    fn last(&mut self, service: &mut TimeService<Out>, until: u64) -> Result<(), Unwritten> {
        match self.0 {
            Keeper::Nobody(_) => Ok(()),
            Keeper::Another(k, _) => k.last(service, until, |_, _, until| (self.1)(until)),
        }
    }
}

pub struct Inside {
    server: Tables<'static, Thread>,
    pub service: TimeService<Out>,
    keeps: Keeper,
    /// When the next turn is due.
    pub due: Option<u64>,
}

impl Inside {
    /// What the program does before each wait.
    pub fn turn(&mut self) {
        self.due = match &mut self.keeps {
            Keeper::Nobody(k) => k.turn(&mut self.service),
            Keeper::Another(k, woken) => {
                let turned = k.turn(&mut self.service);
                *woken += u32::from(turned.job);
                turned.due
            }
        };
    }

    /// The root server's `stop`, with a call that ends at this count. While
    /// the service waits, `wait` has the keeper's turns, and sleeps until a
    /// count. An error is the detail of `unfinished`.
    #[allow(dead_code)] // Not every test has a keeper.
    pub fn stop(&mut self, by: Option<u64>, wait: &mut dyn FnMut(u64)) -> Result<(), u32> {
        let mut whole = Whole {
            service: &mut self.service,
            keeps: &mut With(&mut self.keeps, wait),
        };
        let cx = Ctx {
            session: SessionState {
                minor: 0,
                remote: false,
            },
            caps: &[],
            badge: 1,
            request_id: [0; 16],
            deadline: by,
        };
        let asked = lifecycle::methods::stop::Request { unknown_: u() };
        match lifecycle::Server::stop(&mut whole, &cx, asked).map_err(|e| e.kind) {
            Ok(_) => Ok(()),
            Err(FailKind::App(lifecycle::errors::Error::Unfinished(d))) => Err(d.detail),
            Err(_) => panic!("another error"),
        }
    }

    /// How often the keeper of [`World::kept`] was woken for a job.
    #[allow(dead_code)] // Not every test has one.
    pub fn woken(&self) -> u32 {
        match &self.keeps {
            Keeper::Nobody(_) => 0,
            Keeper::Another(_, woken) => *woken,
        }
    }
}

pub struct World {
    pub node: Node,
    pub hz: u64,
    k: Thread,
    pub inside: Rc<RefCell<Inside>>,
    root: Thread,
    minter: grants::Client<Session<'static, Thread>>,
    minted: u32,
}

impl World {
    pub fn new() -> World {
        World::at(1_000_000)
    }

    /// With so many counts in a second.
    pub fn at(hz: u64) -> World {
        World::make(Node::new(), hz, Keeper::Nobody(Unkept::new()))
    }

    /// The same on this node, with a keeper of its own behind `places`.
    #[allow(dead_code)] // Not every test has one.
    pub fn kept(node: Node, places: &'static Places) -> World {
        World::make(node, 1_000_000, Keeper::Another(Kept::new(places), 0))
    }

    fn make(node: Node, hz: u64, keeps: Keeper) -> World {
        let k = node.process();
        let endpoint = k.slot(ENDPOINT);
        k.endpoint(endpoint);
        k.reply_object(k.slot(REPLY));
        k.eventcount(k.slot(CHANGED));
        k.copy(k.slot(CHANGED), k.slot(TO_READ), Rights::READ)
            .unwrap();
        let of = caller(&k, hz, || Some(*b"timeserv"));
        let parts = Parts {
            endpoint,
            reply: k.slot(REPLY),
            limits: LIMITS,
            epoch: 1,
            served: &SERVED,
            long: None,
        };
        let mut server: Tables<'static, Thread> =
            Server::start(parts, &of, Bootstrap).expect("it starts");
        let out = Out {
            k: k.clone(),
            changes: 0,
        };
        let build = Date::new(BUILD, 0).unwrap();
        let service = TimeService::new(build, Timing::at(hz), k.slot(TO_READ), out);

        let root = node.process();
        let its = root.slot(1);
        let (core, port) = server.split();
        let minter = core.issue_minter(port).expect("a minter").cap;
        node.give((&k, minter), (&root, its), Rights(15), 0);
        of.space.discard(&k, minter);
        let minter = grants::Client {
            channel: Session::new(&caller(&root, hz, || Some(*b"rootserv")), its, 0),
        };
        let mut inside = Inside {
            server,
            service,
            keeps,
            due: None,
        };
        inside.turn();
        let inside = Rc::new(RefCell::new(inside));
        let to = inside.clone();
        node.serve(&k, endpoint, move || {
            let inside = &mut *to.borrow_mut();
            let mut buf = [0; MAX_INLINE];
            let mut whole = Whole {
                service: &mut inside.service,
                keeps: &mut inside.keeps,
            };
            match inside.server.turn(&mut whole, &mut buf) {
                Turn::Message => inside.turn(),
                Turn::Stop(Stop::Canceled) => {}
                other => panic!("{other:?}"),
            }
        });
        World {
            node,
            hz,
            k,
            inside,
            root,
            minter,
            minted: 0,
        }
    }

    pub fn now(&self) -> u64 {
        self.node.now()
    }

    /// Lets so many nanoseconds pass, with the service's turns when they are
    /// due.
    pub fn pass(&self, nanos: u64) {
        let end = self.now() + Timing::at(self.hz).counts(nanos);
        for _ in 0..20_000 {
            let due = self.inside.borrow().due;
            match due.filter(|at| *at <= end) {
                Some(at) => {
                    self.node.pass(at.saturating_sub(self.now()));
                    let mut inside = self.inside.borrow_mut();
                    inside.turn();
                    let next = inside.due;
                    assert!(next.is_none_or(|n| n > self.now()), "due again at once");
                }
                None => return self.node.pass(end - self.now()),
            }
        }
        panic!("the service doesn't rest");
    }

    /// How often `changed` has advanced.
    pub fn changes(&self) -> u64 {
        self.inside.borrow().service.out.changes
    }

    /// A process with a grant of this role on both interfaces, with these
    /// groups of each.
    pub fn client(&mut self, role: Option<u32>, read: &[&str], control: &[&str]) -> Client {
        self.minted += 1;
        let number = self.minted;
        let k = self.node.process();
        let req = minting::mint::Request {
            number,
            object: None,
            role,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = self.minter.mint(&NOW, req).expect("a grant");
        let cap = got.caps.take(got.reply.grant).expect("a grant");
        let grant = k.slot(ITS_GRANT);
        self.node
            .give((&self.root, cap), (&k, grant), Rights(14), 0);
        for (id, groups) in [(time::ID, read), (control::ID, control)] {
            if groups.is_empty() {
                continue;
            }
            let names: Vec<Str<'_>> = groups.iter().map(|g| (*g).into()).collect();
            let req = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: id,
                    major: 1,
                    groups: Some(idl_rt::view::Seq::Slice(&names)),
                    unknown_: u(),
                },
                unknown_: u(),
            };
            self.minter.allow(&NOW, req).expect("it is allowed");
        }
        let of = caller(&k, self.hz, || Some(*b"client01"));
        let own = |g: &[&str]| g.iter().map(|g| (*g).to_owned()).collect();
        Client {
            k,
            of,
            grant,
            control: own(control),
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // The service has the node, which has the service.
        self.node.stop(&self.k, self.k.slot(ENDPOINT));
        if !std::thread::panicking() {
            assert_eq!(self.node.lost(), 0, "a capability was dropped");
        }
    }
}

pub struct Client {
    pub k: Thread,
    pub of: Caller<'static, Thread>,
    pub grant: CSlot,
    /// Its groups of the control interface.
    control: Vec<String>,
}

/// A client's session of one interface, with these groups.
fn session(
    c: &Client,
    of: &InterfaceMeta,
    groups: &[&str],
) -> Result<Session<'static, Thread>, Option<&'static str>> {
    let names: Vec<Str<'_>> = groups.iter().map(|g| (*g).into()).collect();
    let want = Want {
        groups: Some(&names),
        ..Want::all(of, "client")
    };
    let mut binder = Binder::new(&c.of, c.grant);
    binder.bind(&want, Until::Never).map_err(|e| match e {
        NotBound::Call(e) => e.rpc().and_then(|e| e.name()),
        NotBound::Short { .. } => Some("short"),
    })
}

/// How a call ended without an answer: the interface's error, or the name of
/// the system's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    App(u16),
    Rpc(&'static str),
}

fn no(e: &CallError<'_, ControlError<'_>>) -> No {
    match e.app() {
        Some(e) => No::App(e.code()),
        None => No::Rpc(e.rpc().and_then(RpcError::name).unwrap_or("?")),
    }
}

/// The errors of the control interface, by their numbers.
pub const NOT_A_CLOCK: No = No::App(1);
pub const BAD_READING: No = No::App(2);
pub const BEFORE_BUILD: No = No::App(3);
pub const BEFORE_FLOOR: No = No::App(4);
pub const BAD_MOMENT: No = No::App(5);
pub const CLOCK_MOVED: No = No::App(7);
pub const FAR_AHEAD: No = No::App(8);
pub const TOO_WIDE: No = No::App(9);
pub const PERSON_DIFFERS: No = No::App(10);
pub const BAD_STATE: No = No::App(11);
pub const MALFORMED: No = No::Rpc("malformed");
pub const NOT_GRANTED: No = No::Rpc("method_not_granted");

/// A date so many seconds after the build.
pub fn after(seconds: i64) -> Said {
    Said {
        seconds: BUILD + seconds,
        nanos: 0,
    }
}

/// Speaks `aspis.time.control/1`.
pub struct Control(control::Client<Session<'static, Thread>>);

impl Control {
    /// With all that its grant has.
    pub fn new(c: &Client) -> Control {
        let groups: Vec<&str> = c.control.iter().map(String::as_str).collect();
        Control::with(c, &groups).expect("a session")
    }

    pub fn with(c: &Client, groups: &[&str]) -> Result<Control, Option<&'static str>> {
        session(c, &control::META, groups).map(|channel| Control(control::Client { channel }))
    }

    pub fn submit(
        &mut self,
        earliest: Said,
        width: u64,
        before: u64,
        after: u64,
    ) -> Result<(), No> {
        let req = control::methods::submit::Request {
            earliest,
            width,
            before,
            after,
            unknown_: u(),
        };
        self.0.submit(&NOW, req).map(drop).map_err(|e| no(&e))
    }

    pub fn confirm(&mut self, time: Said, at: u64, go_back: bool) -> Result<u64, No> {
        let req = control::methods::confirm::Request {
            time,
            at,
            go_back,
            unknown_: u(),
        };
        let r = self.0.confirm(&NOW, req);
        r.map(|r| r.number).map_err(|e| no(&e))
    }

    pub fn agreed(&mut self, time: Said, uncertainty: u64, at: u64) -> Result<u64, No> {
        let req = control::methods::agreed::Request {
            time,
            uncertainty,
            at,
            unknown_: u(),
        };
        let r = self.0.agreed(&NOW, req);
        r.map(|r| r.number).map_err(|e| no(&e))
    }

    /// The number, and by how much the time moved.
    #[allow(dead_code)] // Not every test has a realm.
    pub fn realm_says(
        &mut self,
        time: Said,
        uncertainty: u64,
        at: u64,
    ) -> Result<(u64, Option<i64>), No> {
        let req = control::methods::realm_says::Request {
            time,
            uncertainty,
            at,
            unknown_: u(),
        };
        let r = self.0.realm_says(&NOW, req);
        r.map(|r| (r.number, r.moved_ms)).map_err(|e| no(&e))
    }

    pub fn trying(&mut self, what: control::types::NetworkState) -> Result<(), No> {
        let req = control::methods::trying::Request {
            what,
            unknown_: u(),
        };
        self.0.trying(&NOW, req).map(drop).map_err(|e| no(&e))
    }

    pub fn clock(&mut self) -> Result<control::methods::clock::Reply<'static>, No> {
        let req = control::methods::clock::Request { unknown_: u() };
        let r = self.0.clock(&NOW, req).map_err(|e| no(&e))?;
        Ok(control::methods::clock::Reply { unknown_: u(), ..r })
    }
}

/// Speaks `aspis.time/1`.
pub struct Read(time::Client<Session<'static, Thread>>);

impl Read {
    pub fn new(c: &Client) -> Read {
        let channel = session(c, &time::META, &["read"]).expect("a session");
        Read(time::Client { channel })
    }

    /// The date in nanoseconds after the build, and its uncertainty, or the
    /// state.
    pub fn now(&mut self) -> Result<(i128, u64), time::types::State> {
        let req = time::methods::now::Request { unknown_: u() };
        match self.0.now(&NOW, req) {
            Ok(r) => Ok((since_build(r.time.try_into().unwrap()), r.uncertainty)),
            Err(e) => match e.app() {
                Some(time::errors::Error::NoTime(d)) => Err(d.state),
                _ => panic!("{e:?}"),
            },
        }
    }

    /// How far from its source the date is, or None if there is no date.
    #[allow(dead_code)] // Not every test looks at it.
    pub fn hops(&mut self) -> Option<u8> {
        let req = time::methods::now::Request { unknown_: u() };
        self.0.now(&NOW, req).ok().map(|r| r.hops)
    }

    pub fn status(&mut self) -> (time::types::State, Option<(i128, u64)>, i128) {
        let req = time::methods::status::Request { unknown_: u() };
        let r = self.0.status(&NOW, req).expect("a status");
        let guess = r
            .time
            .map(|t| (since_build(t.try_into().unwrap()), r.uncertainty.unwrap()));
        (r.state, guess, since_build(r.floor.try_into().unwrap()))
    }
}

fn since_build(d: Date) -> i128 {
    d.as_nanos() - i128::from(BUILD) * i128::from(SECOND)
}
