// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server of `aspis.bind/1`, and who decides a bind (ADR 0072, rules 1,
//! 3 and 4; docs/design/call-language.md, "Binding").
//!
//! Below the bootstrap line the grant's badge is the authority, and
//! [`Bootstrap`] checks a bind against what the grant allows. C39's policy
//! enforcement point is another [`Authorizer`] (ADR 0079, rule 7).

use aspis_interfaces::aspis::bind::v1::{Server, errors::Error, methods::bind};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail},
    error::RpcError,
    rpc::v1::{errors::detail, types::TokenProblem},
    view::Unknown,
};

use crate::{
    accounts::Payer,
    grants::{Allowed, Grant, Groups, Versions},
    limits::Served,
    port::Port,
    session::{GrantId, Label, MethodSet, NotMade, Object, Of, Opening, Registry},
};

/// The objects a server has.
pub trait Objects {
    /// The object with this ID, if the server has it. Without an ID: the
    /// server itself, if it is an object that has none, as a driver is (ADR
    /// 0070, rule 5). A server whose objects have IDs answers None to that.
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object>;
}

/// What a bind that may go ahead opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// The interface and major, by their place in what the server serves.
    pub served: u8,
    /// The minor the server will speak.
    pub minor: u16,
    pub granted: MethodSet,
    pub object: Object,
}

/// Why a bind is refused.
#[derive(Debug, Clone, PartialEq)]
pub enum Denied {
    /// `version_unsupported`. The runtime lists what is served.
    Version,
    Error(RpcError<'static>),
    /// The same, and the client may try again after so many nanoseconds. That
    /// goes into the error's envelope. It is for a server that can't say yet
    /// whether it has the object, and then says so of any that the grant lets
    /// the client name.
    Later(RpcError<'static>, u64),
}

/// Decides binds.
pub trait Authorizer {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied>;
}

/// The authorizer below the bootstrap line: a grant allows what the
/// server's spawner told it to, and shows no credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bootstrap;

fn no_such_object() -> Denied {
    Denied::Error(RpcError::NoSuchObject(detail::NoSuchObject {
        unknown_: Unknown::default(),
    }))
}

/// What a bind outside its grant gets. The holder of a grant that names its
/// object knows of it, and any other learns nothing (ADR 0065, rule 7).
fn outside<C>(grant: &Grant<C>) -> Denied {
    match grant.object {
        None => no_such_object(),
        Some(_) => Denied::Error(RpcError::BindRefused(detail::BindRefused {
            acr_values: None,
            max_age: None,
            unknown_: Unknown::default(),
        })),
    }
}

impl Authorizer for Bootstrap {
    /// Refuses, in this order: any credentials, the object, an interface or
    /// a major outside the grant, a version that isn't served, and groups
    /// outside the grant.
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        // 1.0 has no kind of credentials, so any is one that this server
        // doesn't know. The client may count on what it showed, so it is
        // never ignored.
        if req.credentials.is_some() {
            return Err(Denied::Error(RpcError::TokenRejected(
                detail::TokenRejected {
                    reason: TokenProblem::OTHER,
                    unknown_: Unknown::default(),
                },
            )));
        }
        let object = match (&grant.object, &req.object) {
            (Some(names), Some(asked)) if names != asked => None,
            (Some(names), _) => objects.resolve(Some(names)),
            (None, asked) => objects.resolve(asked.as_ref()),
        }
        .ok_or_else(no_such_object)?;

        let of = |a: &Allowed| served.get(usize::from(a.served));
        let interface = |s: &Served| s.meta.id == req.interface;
        if !grant.allows().any(|a| of(a).is_some_and(interface)) {
            return Err(outside(grant));
        }
        let place = served
            .iter()
            .position(|s| interface(s) && s.meta.major == req.major);
        let (place, s) = place
            .and_then(|i| Some((u8::try_from(i).ok()?, served.get(i)?)))
            .ok_or(Denied::Version)?;
        let allowed = grant
            .allows()
            .find(|a| a.served == place)
            .ok_or_else(|| outside(grant))?;
        if req.minimum_minor > s.highest_minor {
            return Err(Denied::Version);
        }

        let minor = s.highest_minor;
        // All that it asks for, or nothing; and never a session with no
        // method, which would be of no use.
        let granted = match &req.groups {
            None => Some(Groups::All),
            Some(names) => Groups::named(s.meta, names.iter()),
        }
        .filter(|g| g.within(allowed.groups))
        .map(|g| MethodSet::of(s.meta, minor, g))
        .filter(|m| !m.is_empty())
        .ok_or_else(|| outside(grant))?;
        Ok(Decision {
            served: place,
            minor,
            granted,
            object,
        })
    }
}

/// The server of `aspis.bind/1` for one bind, on the grant whose badge it
/// came with.
pub struct Binder<'m, P: Port, U, const G: usize, const A: usize, const N: usize> {
    registry: &'m mut Registry<P::Cap, G, A, N>,
    port: &'m P,
    authorizer: &'m mut U,
    objects: &'m dyn Objects,
    grant: GrantId,
    versions: Versions,
}

impl<'m, P: Port, U: Authorizer, const G: usize, const A: usize, const N: usize>
    Binder<'m, P, U, G, A, N>
{
    pub fn new(
        registry: &'m mut Registry<P::Cap, G, A, N>,
        port: &'m P,
        authorizer: &'m mut U,
        objects: &'m dyn Objects,
        grant: GrantId,
    ) -> Self {
        Binder {
            registry,
            port,
            authorizer,
            objects,
            grant,
            versions: Versions::NONE,
        }
    }
}

impl<P: Port, U: Authorizer, const G: usize, const A: usize, const N: usize> Server
    for Binder<'_, P, U, G, A, N>
{
    type Cap = P::Cap;

    fn bind<'a>(
        &'a mut self,
        _: &Ctx<'a, P::Cap>,
        req: bind::Request<'a>,
    ) -> Result<bind::Reply<'a, CapArg<'a, P::Cap>>, Fail<'a, Error<'a>>> {
        let served = self.registry.served;
        let Some(grant) = self.registry.grant(self.grant) else {
            return Err(refusal(no_such_object(), &mut self.versions, served, &req));
        };
        let (role, remote) = (grant.role, grant.remote);
        let d = match self.authorizer.authorize(grant, &req, served, self.objects) {
            Ok(d) => d,
            Err(e) => return Err(refusal(e, &mut self.versions, served, &req)),
        };
        // No authorizer can let another node in here (ADR 0066, rule 4).
        let local = served.get(usize::from(d.served)).map(|s| s.meta.local);
        if remote && local != Some(false) {
            return Err(Fail::rpc(RpcError::LocalOnly(detail::LocalOnly {
                unknown_: Unknown::default(),
            })));
        }
        let o = Opening {
            of: Of::Served(d.served),
            minor: d.minor,
            granted: d.granted,
            object: d.object,
            // From the capability it came on, never from a field (ADR 0072,
            // rule 6).
            remote,
            bound_for_peer: remote,
            role,
            label: Label::new(&req.label),
        };
        let payer = Payer::of_grant(self.grant.0);
        match self.registry.open(payer, Some(payer), o, self.port) {
            Ok(opened) => Ok(bind::Reply {
                session: CapArg::Move(opened.cap),
                minor: d.minor,
                unknown_: Unknown::default(),
            }),
            Err(e) => Err(Fail::rpc(match e {
                NotMade::Limit(l) => l.error(),
                NotMade::Port(e) => e.error,
                // An authorizer that allowed what the server doesn't serve.
                NotMade::NotLive | NotMade::NotServed | NotMade::TooMany => {
                    RpcError::Internal(detail::Internal {
                        unknown_: Unknown::default(),
                    })
                }
            })),
        }
    }
}

fn refusal<'a>(
    d: Denied,
    versions: &'a mut Versions,
    served: &[Served],
    req: &bind::Request<'_>,
) -> Fail<'a, Error<'a>> {
    match d {
        Denied::Version => Fail::rpc(versions.unsupported(served, &req.interface)),
        Denied::Error(e) => Fail::rpc(e),
        Denied::Later(e, nanoseconds) => Fail::rpc(e).after(nanoseconds),
    }
}
