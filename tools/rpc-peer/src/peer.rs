// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Peer`], a node, and the scripts that it can follow ([`Does`]).

use std::net::SocketAddr;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use aspis_interfaces::aspis::rpc::peers::v1 as peers;
use aspis_object_id::ObjectId;
use aspis_rpc::calls::Held;
use aspis_rpc_trial::{BODY, BUF, Pace, Round, Went, v1};
use aspis_session::testing::Node as Host;
use aspis_session::{Binder, Kernel, Long, Until, Want};
use idl_rt::channel::{CallOptions, Deadline};
use idl_rt::view::Unknown;

use crate::manager::{Manager, PAGES, Process};
use crate::net::HZ;
use crate::realm::{GUEST, Node};
use crate::site::Site;
use crate::who::Who;

/// Every wait in a script ends within this.
const WAIT: Duration = Duration::from_secs(170);

/// Who the peer is.
pub struct Options<'a> {
    /// Where the realm's files are.
    pub realm: &'a Path,
    pub who: Node,
    /// The date, in seconds.
    pub date: i64,
    /// Another node, if this one is to know where it is. Without that, only
    /// the other one can open the connection.
    pub other: Option<(ObjectId, SocketAddr)>,
    pub pace: Pace,
    /// How many milliseconds longer a datagram is on its way here.
    pub far: u64,
}

/// What a peer does, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Does {
    /// Calls the other node's manager, and answers its client, with this
    /// many `[readonly]` calls each way.
    Call { calls: u32 },
}

/// What came of a script that went well.
#[derive(Debug)]
pub struct Result {
    pub went: Went,
    pub connections: usize,
    /// Datagrams that were sent, and that came.
    pub sent: u32,
    pub came: u32,
}

pub struct Peer {
    host: Host,
    manager: Manager,
    site: Rc<Site>,
    client: Process,
    /// It is the realm's node [`GUEST`], as the one in QEMU is, which gives
    /// its session away before the other one does.
    is_guest: bool,
    pace: Pace,
}

impl Peer {
    pub fn new(o: &Options<'_>) -> std::result::Result<Peer, String> {
        let host = Host::new();
        let who = Who::new(o.realm, o.who, o.date, host.now())?;
        let manager = Manager::new(&host);
        let site = Site::new(&host, who, o.other, &manager, o.far);
        let client = Process::new(&host, || Some(*b"client00"));
        Ok(Peer {
            host,
            manager,
            site,
            client,
            is_guest: o.who.id() == GUEST.id(),
            pace: o.pace,
        })
    }

    /// The port of its socket on `::1`.
    pub fn port(&self) -> u16 {
        self.site.net().port()
    }

    pub fn held(&self) -> Held {
        self.site.held()
    }

    /// Goes on for some milliseconds.
    pub fn runs(&self, ms: u64) {
        self.host.pass(ms * HZ / 1_000);
        self.site.drops_ended();
    }

    /// Waits for something.
    fn until(&self, what: &str, is: impl Fn() -> bool) {
        let start = Instant::now();
        while !is() {
            let took = start.elapsed();
            assert!(
                took < WAIT,
                "{what}: not within {WAIT:?}: {:?}",
                self.held()
            );
            self.runs(20);
        }
    }

    /// Follows a script with the other node, once that one has opened a
    /// connection. It panics if anything isn't right.
    pub fn follow(&mut self, does: Does, other: ObjectId) -> Result {
        let site = self.site.clone();
        self.until("the other node's connection", || {
            let mut links = site.links().into_iter();
            links.any(|l| l.node == Some(other) && l.stage.is_confirmed())
        });
        self.dials(does, other)
    }

    /// The same, but this node opens the connection.
    pub fn dials(&mut self, does: Does, other: ObjectId) -> Result {
        let Does::Call { calls } = does;
        let went = self.round(other, calls);
        let is_through = || self.manager.is_through(calls);
        self.until("the other node's calls", is_through);
        // Nothing is left of any of it, at this end.
        self.until("an end", || self.held() == Held::default());
        assert!(is_through(), "one ran again: {:?}", self.manager.seen());
        let net = self.site.net();
        let connections = self.site.connections();
        assert_eq!(connections, 1, "connections");
        Result {
            went,
            connections,
            sent: net.sent.get(),
            came: net.came.get(),
        }
    }

    fn round(&mut self, other: ObjectId, calls: u32) -> Went {
        let client = &mut self.client;
        let buffer = client.buffer(PAGES);
        let to = (&client.k, client.space);
        let bind = |grant, meta| {
            let mut b = Binder::new(&client.caller, grant);
            let until = Until::At(client.k.now() + 10 * HZ);
            let s = b.bind(&Want::all(meta, "rpc-peer"), until);
            s.expect("a session of this node's")
        };
        let mut nodes = peers::Client {
            channel: bind(self.site.grant(to), &peers::META),
        };
        let own = bind(self.manager.grant(to, 9, false), &v1::META);
        let opts = CallOptions::new(Deadline::At(client.k.now() + 10 * HZ));
        let req = peers::methods::node::Request {
            node: other.octets(),
            unknown_: Unknown::default(),
        };
        let mut got = nodes.node(&opts, req).expect("the other node");
        let node = got.caps.take(got.reply.bind).expect("its capability");
        let round = Round {
            caller: &client.caller,
            node,
            own: own.into_cap(),
            gives_first: self.is_guest,
            pace: self.pace,
            took: &mut vec![0; calls as usize],
            room: &mut vec![0; BODY],
            long: Long {
                copier: client.k.copier(PAGES as u64 + 1),
                answer: Vec::leak(vec![0; BUF]),
                out: Some(buffer),
            },
        };
        let went = round.run();
        client.space.discard(&client.k, node);
        went
    }
}
