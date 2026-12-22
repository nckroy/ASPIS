// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server for the session tests: what it serves, its registry over the
//! ledger port, and calls of its bind and its minter as the generated
//! dispatcher makes them.

// Each test binary uses a part of it.
#![allow(dead_code)]

use aspis_call::{
    accounts::{Accounts, Kind, Payer},
    authorize::{Binder, Bootstrap, Objects},
    badge::Badge,
    grants::Minter,
    limits::{Bound, Limits, Served, Tables, Timing},
    port::Port,
    session::{Attached, GrantId, Object, Registry, SessionId},
    testing::port::{Cap, Ledger},
};
use aspis_interfaces::aspis::{
    bind::{
        grants::v1::{self as grants, Server as _},
        v1::{self as bind, Server as _},
    },
    catalog::v1 as catalog,
};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{Ctx, Fail, FailKind, SessionState},
    error::{AppError, Outcome, RpcError},
    meta::{BodyMeta, InterfaceMeta, MethodMeta},
    rpc::v1::types::{SessionEnd, VersionRange},
    view::{Seq, Str, Unknown},
};

pub const T: Timing = Timing::at(1_000);

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

const fn method(number: u16, name: &'static str, since: u16, caps: u8) -> MethodMeta {
    MethodMeta {
        number,
        name,
        since,
        local: false,
        oneway: false,
        idempotent: false,
        readonly: false,
        groups: &[],
        requires: Rights::NONE,
        is_static: false,
        request: BodyMeta {
            max: 100,
            caps,
            may_spill: false,
        },
        reply: Some(BodyMeta {
            max: 100,
            caps: 0,
            may_spill: false,
        }),
        stream: None,
    }
}

/// Three minors: `keep` and its capability, and so grant, came with the
/// last. `late` is a group with no method before minor 1.
pub static STORE: InterfaceMeta = InterfaceMeta {
    name: "org.example.store",
    id: [0x51; 32],
    major: 1,
    minor: 2,
    local: false,
    kernel: false,
    kernel_called: false,
    session_rights: Rights(14),
    grant_since: Some(2),
    groups: &["read", "write", "late"],
    methods: &[
        MethodMeta {
            groups: &["read"],
            ..method(1, "get", 0, 0)
        },
        MethodMeta {
            groups: &["write", "late"],
            ..method(2, "put", 1, 0)
        },
        // In no group.
        method(5, "wipe", 0, 0),
        MethodMeta {
            groups: &["write"],
            ..method(6, "keep", 2, 1)
        },
    ],
};

/// The same interface's next major.
pub static STORE2: InterfaceMeta = InterfaceMeta {
    major: 2,
    minor: 0,
    grant_since: None,
    session_rights: Rights(10),
    methods: &[method(1, "get", 0, 0)],
    groups: &[],
    ..STORE
};

/// By their places here: 0 the store at its last minor, 1 at major 2, and 2
/// the catalog, which has a stream.
pub static SERVED: [Served; 3] = [
    Served {
        meta: &STORE,
        highest_minor: 2,
    },
    Served {
        meta: &STORE2,
        highest_minor: 0,
    },
    Served {
        meta: &catalog::META,
        highest_minor: catalog::MINOR,
    },
];

/// A server that has only the store at an early minor.
pub static OLD: [Served; 1] = [Served {
    meta: &STORE,
    highest_minor: 0,
}];

pub const OBJECT: [u8; 32] = [9; 32];

/// The default limits, with streams: a floor of one for each account.
pub const LIMITS: Limits = Limits {
    streams: Bound { floor: 1, max: 4 },
    ..Limits::DEFAULT
};

pub const FLOOR: Rights = Rights(10);

/// Room for [`LIMITS`] and for the default ones.
pub type Reg = Registry<Cap, 16, 17, 66>;

pub const TABLES: Tables = Tables {
    grants: 16,
    accounts: 17,
    badges: 66,
    streams: 40,
    cells: 128,
    marks: 128,
};

pub fn registry(epoch: u16) -> Reg {
    Reg::new(&LIMITS, &T, TABLES, epoch, &SERVED).unwrap()
}

/// What stands in for the reply cache and the streams: what each badge and
/// each session has there, and what was charged for it.
#[derive(Default)]
pub struct Rest {
    pub entries: Vec<(Badge, Payer)>,
    pub streams: Vec<(SessionId, Payer, Cap)>,
    pub ended: Vec<(SessionId, SessionEnd)>,
}

impl Rest {
    /// An answer with a far deadline, whose client never got it.
    pub fn answer<const A: usize>(&mut self, a: &mut Accounts<A>, b: Badge, p: Payer) -> bool {
        let fits = a
            .charge_all(p, &[(Kind::Cell, 1), (Kind::FarCell, 1)], 0)
            .is_ok();
        if fits {
            self.entries.push((b, p));
        }
        fits
    }

    /// A stream, with its eventcount.
    pub fn stream(&mut self, r: &mut Reg, port: &Ledger, s: SessionId) -> Option<Cap> {
        let p = r.session(s).unwrap().payer;
        r.accounts.charge(p, Kind::Stream, 1).ok()?;
        let c = port.other(Rights::READ.union(Rights::WRITE));
        self.streams.push((s, p, c));
        Some(c)
    }
}

impl<const A: usize> Attached<Ledger, A> for Rest {
    fn drop_badge(&mut self, badge: Badge, payer: Payer, accounts: &mut Accounts<A>, _: &Ledger) {
        self.entries.retain(|(b, p)| {
            if *b == badge {
                assert_eq!(*p, payer);
                accounts.release(payer, Kind::Cell, 1);
                accounts.release(payer, Kind::FarCell, 1);
            }
            *b != badge
        });
    }

    fn end_session(
        &mut self,
        session: SessionId,
        why: SessionEnd,
        payer: Payer,
        accounts: &mut Accounts<A>,
        port: &Ledger,
    ) {
        self.ended.push((session, why));
        self.streams.retain(|(s, p, c)| {
            if *s == session {
                assert_eq!(*p, payer);
                port.advance(c);
                port.delete(*c);
                accounts.release(payer, Kind::Stream, 1);
            }
            *s != session
        });
    }
}

/// A server that has [`OBJECT`] and no other.
pub struct One;
impl Objects for One {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.filter(|o| **o == OBJECT).map(|o| Object::Id(*o))
    }
}

/// A server that is its only object, as a driver is.
pub struct Itself;
impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// An error a method of the bind or the minter answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct No {
    pub name: String,
    /// `served`, or a limit and its `maximum`.
    pub detail: Vec<u32>,
}

pub fn no(name: &str) -> No {
    No {
        name: name.into(),
        detail: Vec::new(),
    }
}

fn rpc(e: &RpcError<'_>) -> No {
    let detail = match e {
        RpcError::VersionUnsupported(d) => d
            .served
            .iter()
            .flat_map(|v: VersionRange| [v.major.into(), v.highest_minor.into()])
            .collect(),
        RpcError::ResourceLimit(d) => vec![d.limit.0.into(), d.maximum],
        _ => Vec::new(),
    };
    No {
        name: e.name().unwrap().into(),
        detail,
    }
}

fn refused(e: &impl AppError) {
    assert_eq!(e.outcome(), Outcome::Refused, "nothing ran");
}

pub fn ctx(badge: Badge) -> Ctx<'static, Cap> {
    Ctx {
        session: SessionState {
            minor: 0,
            remote: false,
        },
        caps: &[],
        badge: badge.0,
        request_id: [1; 16],
        deadline: None,
    }
}

/// A server and all it has.
pub struct World {
    pub reg: Reg,
    pub port: Ledger,
    pub rest: Rest,
}

/// The group names of a request.
pub type Names<'a> = Option<&'a [Str<'a>]>;

pub fn bind_req<'a>(
    object: Option<[u8; 32]>,
    groups: Names<'a>,
) -> bind::methods::bind::Request<'a> {
    bind::methods::bind::Request {
        object,
        interface: STORE.id,
        major: 1,
        minimum_minor: 0,
        groups: groups.map(Seq::Slice),
        credentials: None,
        label: "client".into(),
        unknown_: u(),
    }
}

impl World {
    pub fn new(epoch: u16) -> World {
        World {
            reg: registry(epoch),
            port: Ledger::new(),
            rest: Rest::default(),
        }
    }

    /// Mints a grant, and gives it to its client.
    pub fn mint(&mut self, number: u32, object: Option<[u8; 32]>) -> Result<Cap, No> {
        self.mint_full(number, object, Some(7), false)
    }

    /// The same, for a client of this role.
    pub fn mint_as(
        &mut self,
        number: u32,
        object: Option<[u8; 32]>,
        role: Option<u32>,
    ) -> Result<Cap, No> {
        self.mint_full(number, object, role, false)
    }

    /// The same, for a client that may be a network server.
    pub fn mint_for(
        &mut self,
        number: u32,
        object: Option<[u8; 32]>,
        remote: bool,
    ) -> Result<Cap, No> {
        self.mint_full(number, object, Some(7), remote)
    }

    fn mint_full(
        &mut self,
        number: u32,
        object: Option<[u8; 32]>,
        role: Option<u32>,
        remote: bool,
    ) -> Result<Cap, No> {
        let mut m = Minter::new(&mut self.reg, &self.port, &mut self.rest);
        let req = grants::methods::mint::Request {
            number,
            object,
            role,
            label: "client".into(),
            remote,
            unknown_: u(),
        };
        let got = m.mint(&ctx(Badge(0)), req).map(|r| match r.grant {
            CapArg::Move(c) => c,
            CapArg::Share(_) => panic!("the server keeps its own copy"),
        });
        match got {
            Ok(c) => Ok(self.port.send(c)),
            Err(e) => Err(grants_no(e)),
        }
    }

    pub fn allow(
        &mut self,
        number: u32,
        interface: [u8; 32],
        major: u16,
        groups: Names<'_>,
    ) -> Result<(), No> {
        let mut m = Minter::new(&mut self.reg, &self.port, &mut self.rest);
        let req = grants::methods::allow::Request {
            number,
            allows: grants::types::Allowed {
                interface,
                major,
                groups: groups.map(Seq::Slice),
                unknown_: u(),
            },
            unknown_: u(),
        };
        m.allow(&ctx(Badge(0)), req).map(|_| ()).map_err(grants_no)
    }

    pub fn end(&mut self, number: u32) -> Result<(), No> {
        let mut m = Minter::new(&mut self.reg, &self.port, &mut self.rest);
        let req = grants::methods::end_sessions::Request {
            number,
            unknown_: u(),
        };
        m.end_sessions(&ctx(Badge(0)), req)
            .map(|_| ())
            .map_err(grants_no)
    }

    pub fn grant(&self, number: u32) -> GrantId {
        self.reg.grant_of(number).unwrap()
    }

    pub fn payer(&self, number: u32) -> Payer {
        self.reg.payer_of(self.grant(number))
    }

    /// Binds on a grant, and gives the session to its client.
    pub fn bind_to(
        &mut self,
        objects: &dyn Objects,
        number: u32,
        req: bind::methods::bind::Request<'_>,
    ) -> Result<(Cap, u16), No> {
        let id = self.grant(number);
        let mut boot = Bootstrap;
        let mut b = Binder::new(&mut self.reg, &self.port, &mut boot, objects, id);
        let got = b
            .bind(&ctx(Badge::grant(number)), req)
            .map(|r| match r.session {
                CapArg::Move(c) => (c, r.minor),
                CapArg::Share(_) => panic!("the server keeps its own copy"),
            });
        match got {
            Ok((c, minor)) => Ok((self.port.send(c), minor)),
            Err(e) => Err(match &e.kind {
                FailKind::Rpc(e) => {
                    refused(e);
                    rpc(e)
                }
                FailKind::App(e) => panic!("aspis.bind has no error of its own: {e:?}"),
            }),
        }
    }

    pub fn bind(&mut self, number: u32) -> Result<Cap, No> {
        self.bind_to(&One, number, bind_req(None, None))
            .map(|(c, _)| c)
    }

    /// Grants of these numbers, each naming [`OBJECT`] and allowing all of
    /// the store.
    pub fn with_grants(numbers: core::ops::Range<u32>) -> World {
        let mut w = World::new(0);
        for n in numbers {
            w.mint(n, Some(OBJECT)).unwrap();
            w.allow(n, STORE.id, 1, None).unwrap();
        }
        w
    }

    pub fn badge(&self, c: Cap) -> Badge {
        self.port.badge(c).unwrap()
    }
}

fn grants_no(e: Fail<'_, grants::errors::Error<'_>>) -> No {
    match &e.kind {
        FailKind::App(e) => {
            refused(e);
            No {
                name: e.name().unwrap().into(),
                detail: match e {
                    grants::errors::Error::TooManyGrants(d) => vec![d.maximum],
                    grants::errors::Error::TooManyInterfaces(d) => vec![d.maximum],
                    _ => Vec::new(),
                },
            }
        }
        FailKind::Rpc(e) => rpc(e),
    }
}
