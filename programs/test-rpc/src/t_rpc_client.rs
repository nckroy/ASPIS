// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client. It asks the network server for the node that the variable
//! `node` names, and calls the manager there.

use aspis_driver::{Process, limit, opts, say, stay};
use aspis_interfaces::aspis::rpc::peers::v1 as peers;
use aspis_object_id::ObjectId;
use aspis_rpc_trial::{BODY, BUF, Pace, Round, v1};
use aspis_session::{Binder, Long, Rt, Session, Want};
use idl_rt::meta::InterfaceMeta;
use idl_rt::view::Unknown;

use crate::{MOST, buffer, calls, copier};

/// A session of a manager of this node's, by the grant's name.
fn bind<'p>(
    p: &Process<'p, '_>,
    grant: &str,
    interface: &'static InterfaceMeta,
) -> Session<'p, Rt> {
    let mut b = Binder::new(p.caller, p.named(grant));
    let session = b.bind(&Want::all(interface, "t-rpc-client"), limit());
    match session {
        Ok(s) => s,
        Err(e) => panic!("no session of {grant}: {e:?}"),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let calls = calls(p);
    let Ok(node) = p.text("node").parse::<ObjectId>() else {
        panic!("root.t-rpc-client.node isn't the ID of a node");
    };
    let long = Long {
        copier: copier(p),
        answer: &mut [0; BUF],
        out: Some(buffer(p)),
    };
    p.ready();
    let mut nodes = peers::Client {
        channel: bind(p, "nodes", &peers::META),
    };
    let own = bind(p, "own", &v1::META).into_cap();
    let req = peers::methods::node::Request {
        node: node.octets(),
        unknown_: Unknown::default(),
    };
    let far = match nodes.node(&opts(), req) {
        Ok(mut got) => got.caps.take(got.reply.bind),
        Err(e) => panic!("the other node: {e:?}"),
    };
    let Some(far) = far else {
        panic!("no capability for the other node");
    };
    let round = Round {
        caller: p.caller,
        node: far,
        own,
        // The peer waits for it, whoever has opened the connection.
        gives_first: true,
        pace: Pace::default(),
        took: &mut [0; MOST][..calls],
        room: &mut [0; BODY],
        long,
    };
    let went = round.run();
    p.caller.space.discard(&p.caller.kernel, far);
    drop(nodes);
    let us = |counts| p.caller.timing.nanoseconds(counts) / 1_000;
    say!(
        p,
        "all is right: {calls} calls in us: median {}, longest {}; the bind {}; refused after {} \
         with {} ms to wait",
        us(went.calls.median),
        us(went.calls.longest),
        us(went.bind),
        went.refused.after,
        went.refused.wait / 1_000_000,
    );
    stay()
}
