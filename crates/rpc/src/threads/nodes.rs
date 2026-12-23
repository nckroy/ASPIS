// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Nodes`]: `aspis.rpc.peers/1` for this node's programs, which the main
//! thread serves with [`aspis_session::Server`].
//!
//! It knows nothing by itself: each answer is the engine's. **An engine that
//! doesn't answer makes the method fail with `internal`,** and the client
//! may ask again.
//!
//! **A grant is known by a number of this service's,** which the engine
//! counts what the client has under. It isn't the grant's role, which two
//! grants may share.

use alloc::vec::Vec;

use aspis_call::{
    accounts::Payer,
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::rpc::peers::v1::{self as peers, errors, methods, types::NodeState};
use aspis_object_id::{ObjectId, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::{errors::detail, types::LimitKind},
    view::Unknown,
};

use super::{Ask, ENGINE_ANSWERS, ask::Told};
use crate::calls::limits::BINDS_OF_GRANT;
use crate::calls::{NoNode, State};

/// The service. It opens no stream.
#[derive(Debug)]
pub struct Nodes<'a, K> {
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
    grants: Vec<Payer>,
}

impl<'a, K: Kernel> Nodes<'a, K> {
    /// What a server of it serves.
    pub const SERVED: [Served; 1] = [Served {
        meta: &peers::META,
        highest_minor: peers::MINOR,
    }];

    pub fn new(caller: Caller<'a, K>, engine: CSlot, receive: [CSlot; 3], changed: CSlot) -> Self {
        Nodes {
            caller,
            engine,
            receive,
            changed,
            grants: Vec::new(),
        }
    }

    /// The client of a grant has ended: whatever it had of other nodes goes.
    /// False: the engine didn't say so, and it is to be asked again.
    pub fn grant_ended(&mut self, client: Payer) -> bool {
        let Some(grant) = self.number(client) else {
            return true;
        };
        let told = self.ask(&Ask::EndGrant { grant });
        told.is_some_and(|(t, _)| t == Told::Done)
    }

    fn number(&self, client: Payer) -> Option<u32> {
        let at = self.grants.iter().position(|p| *p == client);
        at.and_then(|i| u32::try_from(i).ok())
    }

    /// Asks the engine, and takes what comes with the answer. None: there
    /// is no answer.
    fn ask(&self, ask: &Ask) -> Option<(Told, Option<CSlot>)> {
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
        let none = &[None; 3];
        let got = k.call(self.engine, &ask.encode(), none, &self.receive, Some(until));
        let told = got
            .as_ref()
            .ok()
            .and_then(|d| Told::decode(d.data.as_slice()));
        let [first, ..] = self.receive;
        let given = (told == Some(Told::Here))
            .then(|| space.keep(k, first).ok())
            .flatten();
        if told.is_none() || (told == Some(Told::Here) && given.is_none()) {
            // Whatever came, the slots are empty for the next one.
            for slot in self.receive {
                k.delete(slot);
            }
            return None;
        }
        told.map(|t| (t, given))
    }
}

/// One request, with who asks.
struct Asked<'s, 'a, K> {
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

impl<K: Kernel> Asked<'_, '_, K> {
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
        let grant = match self.nodes.number(self.client) {
            Some(n) => n,
            None => {
                self.nodes.grants.push(self.client);
                self.nodes.number(self.client).ok_or_else(internal)?
            }
        };
        match self.nodes.ask(&Ask::Node { grant, node }) {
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
        let state = match self.nodes.ask(&Ask::State { node }) {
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
}

impl<K> Objects for Nodes<'_, K> {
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
impl<K> Source for Nodes<'_, K> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Error(RpcError::NoSuchStream(detail::NoSuchStream {
            unknown_: unknown_(),
        }))
    }

    fn ended(&mut self, _: u64) {}
}
