// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Bind grants, and the server of `aspis.bind.grants/1`, which mints them
//! (ADR 0072, rules 4 and 5; docs/design/call-language.md, "Binding").

use aspis_interfaces::aspis::bind::grants::v1::{
    Server,
    consts::MAX_INTERFACES,
    errors::{Error, detail},
    methods::{allow, end_sessions, mint},
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail},
    error::{LocalError, RpcError},
    meta::{InterfaceMeta, MethodMeta},
    rpc::v1::{errors::detail as rpc, types::VersionRange},
    view::{Seq, Unknown},
};

use crate::{
    accounts::Payer,
    badge::Badge,
    limits::{MAX_MAJORS, Served},
    port::Port,
    session::{Attached, GrantId, Label, Registry},
};

/// Which action groups of an interface: each a bit, by its place in the
/// metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Groups {
    /// Every method, those in no group too.
    All,
    Some(u64),
}

impl Groups {
    /// The groups of these names. None when the interface doesn't declare
    /// one of them.
    pub fn named<S: core::ops::Deref<Target = str>>(
        meta: &InterfaceMeta,
        names: impl IntoIterator<Item = S>,
    ) -> Option<Groups> {
        let mut bits = 0;
        for n in names {
            bits |= bit(meta, &n)?;
        }
        Some(Groups::Some(bits))
    }

    /// Whether `allowed` covers all of these.
    pub fn within(self, allowed: Groups) -> bool {
        match (self, allowed) {
            (_, Groups::All) => true,
            (Groups::All, Groups::Some(_)) => false,
            (Groups::Some(asked), Groups::Some(allowed)) => asked & !allowed == 0,
        }
    }

    pub(crate) fn cover(self, meta: &InterfaceMeta, m: &MethodMeta) -> bool {
        match self {
            Groups::All => true,
            Groups::Some(bits) => m
                .groups
                .iter()
                .any(|g| bit(meta, g).is_some_and(|b| bits & b != 0)),
        }
    }
}

fn bit(meta: &InterfaceMeta, name: &str) -> Option<u64> {
    let place = meta.groups.iter().position(|g| *g == name)?;
    1u64.checked_shl(u32::try_from(place).ok()?)
}

/// An interface that a grant's holder may bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    /// Its place in the list of what the server serves, which names its
    /// major too.
    pub served: u8,
    pub groups: Groups,
}

/// The most interfaces a grant allows.
pub const ALLOWS: usize = MAX_INTERFACES as usize;

/// A client's right to bind, which the server's spawner minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant<C> {
    pub number: u32,
    /// The one object it names, if any.
    pub object: Option<[u8; 32]>,
    /// What the client is to the server, in the server's own numbers.
    pub role: Option<u32>,
    pub label: Label,
    /// The client is a network server, and every session that it binds is
    /// used from another node.
    pub remote: bool,
    pub(crate) allows: [Option<Allowed>; ALLOWS],
    /// The server's copy of the bind capability, with all four rights.
    pub(crate) kept: C,
}

impl<C> Grant<C> {
    /// What it allows, in the order it was told.
    pub fn allows(&self) -> impl Iterator<Item = &Allowed> {
        self.allows.iter().flatten()
    }
}

/// The versions of an interface that a server serves, for
/// `version_unsupported`.
#[derive(Debug, Clone)]
pub(crate) struct Versions([VersionRange; MAX_MAJORS]);

impl Versions {
    pub(crate) const NONE: Versions = Versions(
        [const {
            VersionRange {
                major: 0,
                highest_minor: 0,
            }
        }; MAX_MAJORS],
    );

    /// The error that lists those of `interface`.
    pub(crate) fn unsupported<'a>(
        &'a mut self,
        served: &[Served],
        interface: &[u8; 32],
    ) -> RpcError<'a> {
        let mut n = 0;
        let of = served.iter().filter(|s| s.meta.id == *interface);
        for (to, s) in self.0.iter_mut().zip(of) {
            *to = VersionRange {
                major: s.meta.major,
                highest_minor: s.highest_minor,
            };
            n += 1;
        }
        RpcError::VersionUnsupported(rpc::VersionUnsupported {
            served: Seq::Slice(self.0.get(..n).unwrap_or(&[])),
            unknown_: Unknown::default(),
        })
    }
}

/// A grant to mint.
struct New<'a> {
    number: u32,
    object: Option<[u8; 32]>,
    role: Option<u32>,
    label: &'a str,
    remote: bool,
}

/// Why a grant wasn't minted. Nothing was kept.
#[derive(Debug, Clone, PartialEq)]
pub enum NotMinted {
    NumberInUse,
    RemoteUnsupported,
    /// The limits name so many.
    TooMany {
        maximum: u32,
    },
    Port(LocalError),
    /// What it was to allow.
    Allows(NotAllowed),
}

/// Why a grant doesn't allow one interface more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAllowed {
    NoSuchGrant,
    AlreadyAllowed,
    /// It allows [`ALLOWS`] already.
    TooMany,
}

impl<C: Clone + 'static, const G: usize, const A: usize, const N: usize> Registry<C, G, A, N> {
    /// Mints a grant that allows nothing yet.
    fn mint<P: Port<Cap = C>>(&mut self, new: &New<'_>, port: &P) -> Result<C, NotMinted> {
        if self.grant_of(new.number).is_some() {
            return Err(NotMinted::NumberInUse);
        }
        if new.remote && !self.takes_remote() {
            return Err(NotMinted::RemoteUnsupported);
        }
        let Some(id) = self.free_grant() else {
            return Err(NotMinted::TooMany {
                maximum: self.grant_rows().into(),
            });
        };
        let kept = port
            .mint(Badge::grant(new.number), None)
            .map_err(NotMinted::Port)?;
        let grant = match port.copy(&kept, self.grant_rights()) {
            Ok(c) => c,
            Err(e) => {
                port.release_badge(kept, Payer::SERVER);
                return Err(NotMinted::Port(e));
            }
        };
        self.accounts.open_grant(id.0);
        self.give(Badge::grant(new.number), grant.clone());
        if let Some(row) = self.grants.get_mut(usize::from(id.0)) {
            *row = Some(Grant {
                number: new.number,
                object: new.object,
                role: new.role,
                label: Label::new(new.label),
                remote: new.remote,
                allows: [None; ALLOWS],
                kept,
            });
        }
        Ok(grant)
    }

    fn allow(&mut self, id: GrantId, allowed: Allowed) -> Result<(), NotAllowed> {
        let Some(Some(g)) = self.grants.get_mut(usize::from(id.0)) else {
            return Err(NotAllowed::NoSuchGrant);
        };
        if g.allows().any(|a| a.served == allowed.served) {
            return Err(NotAllowed::AlreadyAllowed);
        }
        let free = g.allows.iter_mut().find(|a| a.is_none());
        *free.ok_or(NotAllowed::TooMany)? = Some(allowed);
        Ok(())
    }

    /// Mints a grant for a client of the server's own choice, as the server's
    /// spawner does with `aspis.bind.grants`. It names no object, has no role,
    /// and is for this node. The server asks for it before it serves, with a
    /// number that its spawner never takes.
    ///
    /// On an error the number may be taken, with a grant that allows less. It
    /// is a mistake in the program or a kernel without room, and no client can
    /// cause it.
    pub(crate) fn mint_own<P: Port<Cap = C>>(
        &mut self,
        number: u32,
        label: &str,
        allows: &[Allowed],
        port: &P,
    ) -> Result<C, NotMinted> {
        let new = New {
            number,
            object: None,
            role: None,
            label,
            remote: false,
        };
        let grant = self.mint(&new, port)?;
        let none = NotMinted::Allows(NotAllowed::NoSuchGrant);
        let id = self.grant_of(number).ok_or(none)?;
        for a in allows {
            self.allow(id, *a).map_err(NotMinted::Allows)?;
        }
        Ok(grant)
    }
}

/// The server of `aspis.bind.grants/1`, over a server's registry. The
/// dispatcher reaches it only on the badge that
/// [`issue_minter`](Registry::issue_minter) made.
pub struct Minter<'m, P: Port, T, const G: usize, const A: usize, const N: usize> {
    registry: &'m mut Registry<P::Cap, G, A, N>,
    port: &'m P,
    attached: &'m mut T,
    versions: Versions,
}

impl<'m, P: Port, T: Attached<P, A>, const G: usize, const A: usize, const N: usize>
    Minter<'m, P, T, G, A, N>
{
    pub fn new(
        registry: &'m mut Registry<P::Cap, G, A, N>,
        port: &'m P,
        attached: &'m mut T,
    ) -> Self {
        Minter {
            registry,
            port,
            attached,
            versions: Versions::NONE,
        }
    }
}

/// One of the interface's errors, of which two have a detail.
macro_rules! refuse {
    ($e:ident $(, $f:ident: $v:expr)?) => {
        Err(Fail::app(Error::$e(detail::$e {
            $($f: $v,)?
            unknown_: Unknown::default(),
        })))
    };
}

impl<P: Port, T: Attached<P, A>, const G: usize, const A: usize, const N: usize> Server
    for Minter<'_, P, T, G, A, N>
{
    type Cap = P::Cap;

    fn mint<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        req: mint::Request<'a>,
    ) -> Result<mint::Reply<'a, CapArg<'a, P::Cap>>, Fail<'a, Error<'a>>> {
        let new = New {
            number: req.number,
            object: req.object,
            role: req.role,
            label: &req.label,
            remote: req.remote,
        };
        let grant = match self.registry.mint(&new, self.port) {
            Ok(grant) => grant,
            Err(NotMinted::NumberInUse) => return refuse!(NumberInUse),
            Err(NotMinted::RemoteUnsupported) => return refuse!(RemoteUnsupported),
            Err(NotMinted::TooMany { maximum }) => {
                return refuse!(TooManyGrants, maximum: maximum);
            }
            Err(NotMinted::Port(e)) => return Err(Fail::rpc(e.error)),
            // `mint` alone allows nothing.
            Err(NotMinted::Allows(_)) => return refuse!(TooManyInterfaces, maximum: MAX_INTERFACES),
        };
        Ok(mint::Reply {
            grant: CapArg::Move(grant),
            unknown_: Unknown::default(),
        })
    }

    fn allow<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        req: allow::Request<'a>,
    ) -> Result<allow::Reply<'a>, Fail<'a, Error<'a>>> {
        let served = self.registry.served;
        let Some(GrantId(row)) = self.registry.grant_of(req.number) else {
            return refuse!(NoSuchGrant);
        };
        let want = &req.allows;
        if !served.iter().any(|s| s.meta.id == want.interface) {
            return Err(Fail::rpc(RpcError::NoSuchInterface(rpc::NoSuchInterface {
                unknown_: Unknown::default(),
            })));
        }
        let place = served
            .iter()
            .position(|s| s.meta.id == want.interface && s.meta.major == want.major);
        let Some((place, s)) = place.and_then(|i| Some((u8::try_from(i).ok()?, served.get(i)?)))
        else {
            return Err(Fail::rpc(
                self.versions.unsupported(served, &want.interface),
            ));
        };
        let groups = match &want.groups {
            None => Groups::All,
            Some(names) => match Groups::named(s.meta, names.iter()) {
                Some(g) => g,
                None => return refuse!(NoSuchGroup),
            },
        };
        let allowed = Allowed {
            served: place,
            groups,
        };
        match self.registry.allow(GrantId(row), allowed) {
            Ok(()) => {}
            Err(NotAllowed::NoSuchGrant) => return refuse!(NoSuchGrant),
            Err(NotAllowed::AlreadyAllowed) => return refuse!(AlreadyAllowed),
            Err(NotAllowed::TooMany) => {
                return refuse!(TooManyInterfaces, maximum: MAX_INTERFACES);
            }
        }
        Ok(allow::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn end_sessions<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        req: end_sessions::Request<'a>,
    ) -> Result<end_sessions::Reply<'a>, Fail<'a, Error<'a>>> {
        let Some(id) = self.registry.grant_of(req.number) else {
            return refuse!(NoSuchGrant);
        };
        self.registry.end_grant(id, self.port, self.attached);
        Ok(end_sessions::Reply {
            unknown_: Unknown::default(),
        })
    }
}
