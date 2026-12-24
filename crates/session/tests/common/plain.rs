// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server on the fake kernel that does as its test says: each request goes
//! to a closure, which writes the reply's body. It closes badges, and keeps
//! nothing else. A client's process beside it.

#![allow(dead_code)]

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    header::{Answer, Info, Message, Request, ResponseHead},
    limits::Timing,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Caller, Kernel, Space,
    testing::{Node, Op, Thread},
};
use idl_rt::{cap::Rights, wire::Writer};

pub const CLOSE: u16 = 0xFF04;
pub const T: Timing = Timing::at(1_000);
/// A session's rights.
pub const SESSION: Rights = Rights(14);

/// Runs a request: writes the reply's body, and gives the capabilities to
/// send with it, which are deleted then. The request's own are in slots 3 to
/// 5 of the server's process.
type Method = dyn FnMut(&Request<'_>, &Thread, &mut Writer<'_>) -> [Option<CSlot>; 3];

pub struct Plain {
    pub node: Node,
    pub k: Thread,
    pub endpoint: CSlot,
    /// The badges that were closed, in order.
    pub closed: Rc<RefCell<Vec<u64>>>,
    pub client: Thread,
    pub space: Space,
}

impl Plain {
    pub fn new(mut method: Box<Method>) -> Plain {
        let node = Node::new();
        let (k, client) = (node.process(), node.process());
        let at = |i| k.slot(i);
        let (endpoint, reply) = (at(1), at(2));
        let receive = [at(3), at(4), at(5)];
        k.endpoint(endpoint);
        k.reply_object(reply);
        let closed = Rc::<RefCell<Vec<u64>>>::default();
        let (me, seen) = (k.clone(), closed.clone());
        node.serve(&k, endpoint, move || {
            let Ok(d) = me.recv(endpoint, reply, &receive, None) else {
                return;
            };
            if let Ok(Message::Request(r)) = Message::decode(d.data.as_slice()) {
                let mut buf = [0; 960];
                let head = ResponseHead {
                    answer: Answer::Reply { stream: false },
                    info: Info::NONE,
                    method: r.head.method,
                };
                let mut w = Writer::new(&mut buf);
                head.encode(&mut w, None).unwrap();
                let mut gives = [None; 3];
                if r.head.method == CLOSE {
                    seen.borrow_mut().push(d.badge);
                } else {
                    gives = method(&r, &me, &mut w);
                }
                let n = w.len();
                // The caller may have given up.
                let _ = me.reply(reply, &buf[..n], &gives);
                gives.iter().flatten().for_each(|c| assert!(me.delete(*c)));
            }
            receive.iter().for_each(|c| assert!(me.delete(*c)));
        });
        Plain {
            space: Space::new(&mut client.slots()),
            node,
            k,
            endpoint,
            closed,
            client,
        }
    }

    pub fn caller(&self) -> Caller<'_, Thread> {
        Caller {
            kernel: self.client.clone(),
            space: &self.space,
            prefix: || Some(*b"client01"),
            timing: T,
        }
    }

    /// A session with this badge, in one of the slots where a spawner puts
    /// what it gives.
    pub fn give(&self, index: u64, badge: u64) -> CSlot {
        let to = self.client.slot(index);
        let from = (&self.k, self.endpoint);
        self.node.give(from, (&self.client, to), SESSION, badge);
        to
    }

    /// The server receives nothing from now on.
    pub fn stop(&self) {
        self.node.stop(&self.k, self.endpoint);
    }

    /// The methods of the client's calls since the last time.
    pub fn called(&self) -> Vec<u16> {
        let ops = self.client.take_ops().into_iter();
        let of = |op| match op {
            Op::Call(s) => Some(s.method()),
            _ => None,
        };
        ops.filter_map(of).collect()
    }

    /// The client has these slots' capabilities and no other, and every slot
    /// of its own is free, but for the sessions that the space keeps since
    /// their close failed.
    pub fn check(&self, has: &[CSlot]) {
        let has: Vec<u64> = has.iter().map(|c| c.address).collect();
        let mut full = self.client.full();
        let all = full.len();
        full.retain(|s| has.contains(s));
        let kept = self.space.unclosed();
        assert_eq!((full, all), (has.clone(), has.len() + kept));
        let free = self.space.available() + kept as u64;
        assert_eq!(free, 128, "a slot is lost");
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
    }
}
