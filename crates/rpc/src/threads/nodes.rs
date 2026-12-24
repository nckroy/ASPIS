// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Nodes`]: `aspis.rpc.peers/1` for this node's programs, which the main
//! thread serves with [`aspis_session::Server`].
//!
//! It knows nothing by itself: each answer is the engine's. **An engine that
//! doesn't answer makes the method fail with `internal`,** and the client
//! may ask again.
//!
//! **It also makes a node's first call,** for `node-identity` alone: the two
//! methods of the group `first_call`. What they take and give goes through
//! memory that the two threads share for a moment ([`First`]), and stays with
//! the engine until it is asked for again. A server that has no such memory
//! serves [`Nodes::WITHOUT_FIRST`], which leaves the two out.
//!
//! **A grant is known by a number of this service's,** which the engine
//! counts what the client has under. It isn't the grant's role, which two
//! grants may share.

use alloc::vec::Vec;
use core::net::Ipv6Addr;

use aspis_call::{
    accounts::Payer,
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::rpc::peers::v1::{
    self as peers, consts, errors, methods, types::NodeState,
};
use aspis_net::locator::Location;
use aspis_object_id::{ObjectId, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{Buffer, Caller, Kernel};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    meta::{InterfaceMeta, MethodMeta},
    rpc::v1::{errors::detail, types::LimitKind},
    view::Unknown,
};

use super::{
    Ask, ENGINE_ANSWERS,
    ask::{NotFirst, Told},
};
use crate::calls::limits::{BINDS_OF_GRANT, FIRST_ANSWER, FIRST_REQUEST};
use crate::calls::{NoNode, State, grant_of_manager};
use crate::peers::tls::THREE;

/// The methods before those of the group `first_call`, which are the last two.
const BEFORE_FIRST: &[MethodMeta] = {
    let [before @ .., chain, call] = peers::META.methods else {
        panic!("no first call");
    };
    assert!(chain.number == 4 && call.number == 5 && before.len() == 3);
    before
};

/// What a first call's octets go through.
#[derive(Debug)]
pub struct First<'a, K: Kernel> {
    pub copier: K::Copier,
    /// As long as [`FIRST_REQUEST`], with slots of the thread's own.
    pub request: Buffer<'a, K>,
}

/// The service. It opens no stream.
#[derive(Debug)]
pub struct Nodes<'a, K: Kernel> {
    /// With the thread's own slots.
    caller: Caller<'a, K>,
    /// The engine's endpoint, under the badge [`ASKS`](super::ASKS).
    engine: CSlot,
    /// Empty slots for what the engine gives.
    receive: [CSlot; 3],
    /// With the read right: the eventcount that the engine advances.
    changed: CSlot,
    /// The accounts of the grants that have asked for something, each at its
    /// number.
    grants: Vec<Client>,
    first: Option<First<'a, K>>,
    /// What the engine lent last.
    came: Vec<u8>,
}

/// The client of a grant.
#[derive(Clone, Copy, Debug)]
struct Client {
    account: Payer,
    /// It may have something of the engine's.
    has: bool,
}

impl<'a, K: Kernel> Nodes<'a, K> {
    /// What a server of it serves.
    pub const SERVED: [Served; 1] = [Served {
        meta: &peers::META,
        highest_minor: peers::MINOR,
    }];

    /// The same without a node's first call, whose messages are long.
    pub const WITHOUT_FIRST: [Served; 1] = [Served {
        meta: &InterfaceMeta {
            groups: &[],
            methods: BEFORE_FIRST,
            ..peers::META
        },
        highest_minor: peers::MINOR,
    }];

    /// Without `first`, a first call finds no place.
    pub fn new(
        caller: Caller<'a, K>,
        engine: CSlot,
        receive: [CSlot; 3],
        changed: CSlot,
        first: Option<First<'a, K>>,
    ) -> Self {
        Nodes {
            caller,
            engine,
            receive,
            changed,
            grants: Vec::new(),
            first,
            came: Vec::new(),
        }
    }

    /// The client of a grant has ended: whatever it had of other nodes goes.
    /// False: the engine didn't say so, and it is to be asked again.
    pub fn grant_ended(&mut self, client: Payer) -> bool {
        let Some(grant) = self.number(client) else {
            return true;
        };
        let gone = self.end(grant);
        for c in self.grants.iter_mut().filter(|c| c.account == client) {
            c.has = !gone;
        }
        gone
    }

    /// Ends what the clients had that `lives` says no to. A server isn't told
    /// when a session ends, so this is asked after each message. False: it is
    /// to be asked again, since the engine didn't answer.
    pub fn drop_ended(&mut self, lives: impl Fn(Payer) -> bool) -> bool {
        let gone: Vec<Payer> = self
            .grants
            .iter()
            .filter(|c| c.has)
            .map(|c| c.account)
            .collect();
        // An engine that doesn't answer isn't waited for twice.
        let mut ended = gone.into_iter().filter(|c| !lives(*c));
        ended.all(|c| self.grant_ended(c))
    }

    /// The manager at this place in the list of
    /// [`Served`](crate::calls::Served) has ended: whatever other nodes
    /// passed it goes back. False: it is to be asked again.
    pub fn manager_ended(&self, served: usize) -> bool {
        self.end(grant_of_manager(served))
    }

    fn end(&self, grant: u32) -> bool {
        let told = self.ask(&Ask::EndGrant { grant }, None);
        told.is_some_and(|(t, _)| t == Told::Done)
    }

    fn number(&self, client: Payer) -> Option<u32> {
        let at = self.grants.iter().position(|c| c.account == client);
        at.and_then(|i| u32::try_from(i).ok())
    }

    /// The number of a client that is about to get something.
    fn begins(&mut self, account: Payer) -> Option<u32> {
        if self.number(account).is_none() {
            self.grants.push(Client { account, has: true });
        }
        for c in self.grants.iter_mut().filter(|c| c.account == account) {
            c.has = true;
        }
        self.number(account)
    }

    /// Asks the engine, and takes what comes with the answer. None: there
    /// is no answer.
    fn ask(&self, ask: &Ask, with: Option<CSlot>) -> Option<(Told, Option<CSlot>)> {
        let Caller {
            kernel: k,
            space,
            timing,
            ..
        } = &self.caller;
        let mut until = k.now().saturating_add(timing.counts(ENGINE_ANSWERS));
        if let Some(d) = k.served_deadline() {
            until = until.min(d);
        }
        let caps = &[with, None, None];
        let got = k.call(self.engine, &ask.encode(), caps, &self.receive, Some(until));
        let told = got
            .as_ref()
            .ok()
            .and_then(|d| Told::decode(d.data.as_slice()));
        let [first, ..] = self.receive;
        let brings = matches!(told, Some(Told::Here | Told::Lent { .. }));
        let given = brings.then(|| space.keep(k, first).ok()).flatten();
        if told.is_none() || (brings && given.is_none()) {
            // Whatever came, the slots are empty for the next one.
            for slot in self.receive {
                k.delete(slot);
            }
            return None;
        }
        told.map(|t| (t, given))
    }

    /// Asks the engine about a first call, and copies what it lends.
    fn first<'b>(
        &mut self,
        ask: &Ask,
        with: Option<CSlot>,
        most: usize,
    ) -> Result<(bool, [usize; THREE]), Failed<'b>> {
        // An answer may be long, and nobody asks for the last one again.
        self.came = Vec::new();
        let (failed, parts, from) = match self.ask(ask, with) {
            Some((Told::Lent { failed, parts }, Some(from))) => (failed, parts, from),
            Some((Told::First(no), _)) => return Err(no_first(no)),
            _ => return Err(internal()),
        };
        let parts = parts.map(|p| usize::try_from(p).unwrap_or(usize::MAX));
        let length = parts.iter().try_fold(0_usize, |n, p| n.checked_add(*p));
        let Caller {
            kernel: k, space, ..
        } = &self.caller;
        let Some(First { copier, .. }) = &mut self.first else {
            space.discard(k, from);
            return Err(no_first(NotFirst::NoPlace));
        };
        let copied = length.filter(|n| *n <= most).is_some_and(|n| {
            self.came.resize(n, 0);
            let piece = usize::try_from(k.longest(copier)).unwrap_or(usize::MAX);
            let mut at = 0;
            self.came.chunks_mut(piece.max(1)).all(|part| {
                let copied = k.copy_out(copier, from, at, part, &mut || true);
                at = at.saturating_add(part.len() as u64);
                copied.is_ok()
            })
        });
        space.discard(k, from);
        copied.then_some((failed, parts)).ok_or_else(internal)
    }
}

/// The longest certificate that a method gives.
const CERTIFICATE: usize = consts::MAX_CERTIFICATE as usize;
const _: () = assert!(FIRST_REQUEST == consts::MAX_REQUEST && FIRST_ANSWER == consts::MAX_ANSWER);

/// One request, with who asks.
struct Asked<'s, 'a, K: Kernel> {
    nodes: &'s mut Nodes<'a, K>,
    client: Payer,
    /// The one node that the session is about.
    only: Option<[u8; 32]>,
}

type Failed<'a> = Fail<'a, errors::Error<'a>>;

fn unknown_() -> Unknown<'static> {
    Unknown::default()
}

fn internal<'a>() -> Failed<'a> {
    Fail::rpc(RpcError::Internal(detail::Internal {
        unknown_: unknown_(),
    }))
}

fn no_such_object<'a>() -> Failed<'a> {
    Fail::rpc(RpcError::NoSuchObject(detail::NoSuchObject {
        unknown_: unknown_(),
    }))
}

fn no<'a>(why: NoNode) -> Failed<'a> {
    match why {
        NoNode::NotANode => no_such_object(),
        NoNode::Full => Fail::rpc(RpcError::ResourceLimit(detail::ResourceLimit {
            limit: LimitKind::SESSIONS,
            maximum: u32::try_from(BINDS_OF_GRANT).unwrap_or(u32::MAX),
            unknown_: unknown_(),
        })),
        NoNode::NoRoom => Fail::rpc(RpcError::NoMemory(detail::NoMemory {
            unknown_: unknown_(),
        })),
    }
}

/// An error of the interface's own.
macro_rules! own {
    ($e:ident) => {
        Fail::app(errors::Error::$e(errors::detail::$e {
            unknown_: unknown_(),
        }))
    };
}

fn no_first<'a>(why: NotFirst) -> Failed<'a> {
    match why {
        NotFirst::NotYet => own!(NotYet),
        NotFirst::NoPlace => own!(NoPlace),
        NotFirst::NoConnection => own!(NoConnection),
        NotFirst::NoAnswer => own!(NoAnswer),
        NotFirst::BadCertificate => own!(BadCertificate),
    }
}

impl<K: Kernel> Asked<'_, '_, K> {
    /// The number of a client that may make a first call: one whose session
    /// isn't about a node.
    fn joins<'a>(&mut self) -> Result<u32, Failed<'a>> {
        if self.only.is_some() {
            return Err(no_such_object());
        }
        self.nodes.begins(self.client).ok_or_else(internal)
    }

    /// The node that a request names, if the session is about it.
    fn about<'a>(&self, id: [u8; 32]) -> Result<ObjectId, Failed<'a>> {
        match self.only {
            Some(only) if only != id => Err(no_such_object()),
            _ => Ok(ObjectId::from_octets(id)),
        }
    }
}

impl<K: Kernel> peers::Server for Asked<'_, '_, K> {
    type Cap = CSlot;

    fn node<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::node::Request<'a>,
    ) -> Result<methods::node::Reply<'a, CapArg<'a, CSlot>>, Failed<'a>> {
        let node = self.about(req.node)?;
        let grant = self.nodes.begins(self.client).ok_or_else(internal)?;
        match self.nodes.ask(&Ask::Node { grant, node }, None) {
            Some((Told::Here, Some(bind))) => Ok(methods::node::Reply {
                bind: CapArg::Move(bind),
                unknown_: unknown_(),
            }),
            Some((Told::No(why), _)) => Err(no(why)),
            _ => Err(internal()),
        }
    }

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::state::Request<'a>,
    ) -> Result<methods::state::Reply<'a>, Failed<'a>> {
        let node = self.about(req.node)?;
        let state = match self.nodes.ask(&Ask::State { node }, None) {
            Some((Told::Is(state), _)) => state,
            Some((Told::No(why), _)) => return Err(no(why)),
            _ => return Err(internal()),
        };
        Ok(methods::state::Reply {
            state: match state {
                State::Connected => NodeState::CONNECTED,
                State::Trying => NodeState::TRYING,
                State::Idle => NodeState::IDLE,
                State::NoAddress => NodeState::NO_ADDRESS,
            },
            unknown_: unknown_(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::wait_points::Request<'a>,
    ) -> Result<methods::wait_points::Reply<'a, CapArg<'a, CSlot>>, Failed<'a>> {
        Ok(methods::wait_points::Reply {
            changed: CapArg::Share(&self.nodes.changed),
            unknown_: unknown_(),
        })
    }

    fn first_chain<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::first_chain::Request<'a>,
    ) -> Result<methods::first_chain::Reply<'a>, Failed<'a>> {
        let grant = self.joins()?;
        let mut ip = [0; 16];
        ip.iter_mut()
            .zip(req.to.ip.iter())
            .for_each(|(o, i)| *o = i);
        let to = Location::new(Ipv6Addr::from(ip), req.to.port);
        // At an address that no node can have, there is none.
        let to = to.ok_or_else(|| no_first(NotFirst::NoAnswer))?;
        let ask = Ask::FirstChain { grant, to };
        let most = CERTIFICATE.saturating_mul(THREE);
        let (_, [server, ca, _]) = self.nodes.first(&ask, None, most)?;
        let came = self.nodes.came.as_slice();
        let (server, rest) = came.split_at_checked(server).ok_or_else(internal)?;
        let (ca, root) = rest.split_at_checked(ca).ok_or_else(internal)?;
        if [server, ca, root].iter().any(|c| c.len() > CERTIFICATE) {
            return Err(no_first(NotFirst::BadCertificate));
        }
        Ok(methods::first_chain::Reply {
            server: server.into(),
            ca: ca.into(),
            root: root.into(),
            unknown_: unknown_(),
        })
    }

    fn first_call<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::first_call::Request<'a>,
    ) -> Result<methods::first_call::Reply<'a>, Failed<'a>> {
        let grant = self.joins()?;
        let length = u32::try_from(req.request.len()).map_err(|_| internal())?;
        let Some(First { request, .. }) = &mut self.nodes.first else {
            return Err(no_first(NotFirst::NoPlace));
        };
        let with = request.put(&req.request);
        let with = with.map_err(|_| internal())?;
        let ask = Ask::FirstCall { grant, length };
        let got = self.nodes.first(&ask, Some(with), FIRST_ANSWER as usize);
        let Caller { kernel, space, .. } = &self.nodes.caller;
        space.discard(kernel, with);
        let (failed, _) = got?;
        Ok(methods::first_call::Reply {
            failed,
            answer: self.nodes.came.as_slice().into(),
            unknown_: unknown_(),
        })
    }
}

impl<K: Kernel> Objects for Nodes<'_, K> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let Some(id) = object else {
            return Some(Object::Unnamed);
        };
        let node = ObjectId::from_octets(*id);
        let is_node = well_known::node_object(node.authority()) == Some(node);
        is_node.then_some(Object::Id(*id))
    }
}

impl<K: Kernel> Service<CSlot> for Nodes<'_, K> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let session = host.session();
        let mut asked = Asked {
            client: session.payer,
            only: match session.object {
                Object::Id(id) => Some(id),
                _ => None,
            },
            nodes: self,
        };
        peers::dispatch(&mut asked, req, resp);
    }
}

/// It opens no stream.
impl<K: Kernel> Source for Nodes<'_, K> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Error(RpcError::NoSuchStream(detail::NoSuchStream {
            unknown_: unknown_(),
        }))
    }

    fn ended(&mut self, _: u64) {}
}
