// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A network server that says what a test wants, on the fake kernel. Nothing
//! that it is given goes anywhere.

use std::net::Ipv6Addr;

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service as Serves};
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::net::udp::v1::{self as udp, errors, methods as m, types};
use aspis_rt::slots::CSlot;
use aspis_session::Kernel;
use aspis_session::testing::{Node, Thread};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::{Array, Seq};

use crate::common::host::{Hosted, Itself, OWN, renew, u};

static SERVED: [Served; 1] = [Served {
    meta: &udp::META,
    highest_minor: 0,
}];

pub const RESOLVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);

/// What is wrong with an answer, from then on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lie {
    /// `open` says that there are so many slots.
    Slots(u16, u16),
    /// `receive` gives these slots, each with this length.
    Came(&'static [u16], u16),
    /// `sent` gives these back.
    Freed(&'static [u16]),
    /// `send` has no results.
    NoResults,
    /// `send` has a result that isn't known.
    Result,
    /// `send` finds no way.
    NoRoute,
}

pub struct Net {
    k: Thread,
    /// The memory and the eventcount, and what the clients get of them.
    kept: [CSlot; 2],
    lent: [CSlot; 2],
    address: [u8; 16],
    dns: Vec<[u8; 16]>,
    pub generation: u64,
    pub usable: bool,
    pub lie: Option<Lie>,
    opened: bool,
    /// The slots that go with the next answer.
    slots: Vec<u16>,
    results: Vec<types::SendResult>,
    came: Vec<types::Datagram<'static>>,
    /// The calls, by their methods' names, and to whom packets went.
    pub calls: Vec<&'static str>,
    pub sent: Vec<(Ipv6Addr, u16)>,
}

impl Net {
    pub fn moves(&mut self) {
        self.generation += 1;
        assert!(self.k.advance(self.kept[1]));
    }

    pub fn count(&self, call: &str) -> usize {
        self.calls.iter().filter(|c| **c == call).count()
    }
}

pub fn start(node: &Node) -> Hosted<Net> {
    Hosted::new(node, &SERVED, |p| {
        let at = |n| p.k.slot(OWN + n);
        let net = Net {
            k: p.k.clone(),
            kept: [at(0), at(1)],
            lent: [at(2), at(3)],
            address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7).octets(),
            dns: vec![RESOLVER.octets()],
            generation: 1,
            usable: true,
            lie: None,
            opened: false,
            slots: Vec::new(),
            results: Vec::new(),
            came: Vec::new(),
            calls: Vec::new(),
            sent: Vec::new(),
        };
        p.k.memory(net.kept[0], 32);
        p.k.eventcount(net.kept[1]);
        net
    })
}

/// The server starts again: its sessions, its memory and its eventcount are
/// gone.
pub fn restart(hosted: &Hosted<Net>) {
    hosted.end_sessions();
    let mut net = hosted.service.borrow_mut();
    let k = &hosted.process.k;
    k.destroy(net.kept[0]);
    k.memory(net.kept[0], 32);
    renew(k, net.kept[1]);
    net.opened = false;
}

impl Source for Net {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Serves<CSlot> for Net {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        udp::dispatch(self, req, resp);
    }
}

type Got<'a, T> = Result<T, Fail<'a, errors::Error<'a>>>;

fn ip(octets: &types::Ip<'_>) -> Ipv6Addr {
    let all: Vec<u8> = octets.iter().collect();
    <[u8; 16]>::try_from(all).unwrap().into()
}

impl udp::Server for Net {
    type Cap = CSlot;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::state::Request<'a>,
    ) -> Got<'a, m::state::Reply<'a>> {
        self.calls.push("state");
        let state = match self.usable {
            true => types::AddressState::PREFERRED,
            false => types::AddressState::TENTATIVE,
        };
        let addresses = vec![types::OwnAddress {
            address: Array(Seq::Slice(&self.address)),
            state,
        }];
        let dns = self.dns.iter().map(|d| Array(Seq::Slice(d)));
        Ok(m::state::Reply {
            generation: self.generation,
            link_up: true,
            max_payload: 1_232,
            addresses: Seq::Slice(addresses.leak()),
            dns: Seq::Slice(dns.collect::<Vec<_>>().leak()),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::open::Request<'a>,
    ) -> Got<'a, m::open::Reply<'a, CapArg<'a, CSlot>>> {
        self.calls.push("open");
        if std::mem::replace(&mut self.opened, true) {
            for lent in self.lent {
                assert!(self.k.revoke(lent) && self.k.delete(lent));
            }
        } else {
            // What an earlier run lent went with it.
            self.lent.iter().for_each(|l| assert!(self.k.delete(*l)));
        }
        let both = Rights(Rights::READ.0 | Rights::WRITE.0);
        self.k.copy(self.kept[0], self.lent[0], both).unwrap();
        self.k
            .copy(self.kept[1], self.lent[1], Rights::READ)
            .unwrap();
        let slots = match self.lie {
            Some(Lie::Slots(receive, send)) => (receive, send),
            _ => (32, 32),
        };
        Ok(m::open::Reply {
            datagrams: CapArg::Share(&self.lent[0]),
            events: CapArg::Share(&self.lent[1]),
            receive_slots: slots.0,
            send_slots: slots.1,
            port: 50_000,
            unknown_: u(),
        })
    }

    fn receive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::receive::Request<'a>,
    ) -> Got<'a, m::receive::Reply<'a>> {
        self.calls.push("receive");
        self.came.clear();
        if let Some(Lie::Came(slots, length)) = self.lie {
            let one = |slot: &u16| types::Datagram {
                slot: *slot,
                length,
                remote: Array(Seq::Slice(&[1; 16])),
                remote_port: 53,
                local: Array(Seq::Slice(&[2; 16])),
                ecn: 0,
                unproved: false,
            };
            self.came = slots.iter().map(one).collect();
        }
        Ok(m::receive::Reply {
            datagrams: Seq::Slice(&self.came),
            unknown_: u(),
        })
    }

    fn send<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::send::Request<'a>,
    ) -> Got<'a, m::send::Reply<'a>> {
        self.calls.push("send");
        let result = match self.lie {
            Some(Lie::Result) => types::SendResult(99),
            Some(Lie::NoRoute) => types::SendResult::NO_ROUTE,
            _ => types::SendResult::ACCEPTED,
        };
        self.results.clear();
        for d in req.datagrams.iter() {
            assert!((32..64).contains(&d.slot) && d.unproved && d.ecn == 0);
            self.sent.push((ip(&d.remote), d.remote_port));
            self.results.push(result);
        }
        if self.lie == Some(Lie::NoResults) {
            self.results.clear();
        }
        Ok(m::send::Reply {
            taken: self.results.len() as u16,
            results: Seq::Slice(&self.results),
            unknown_: u(),
        })
    }

    fn sent<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::sent::Request<'a>,
    ) -> Got<'a, m::sent::Reply<'a>> {
        self.calls.push("sent");
        self.slots.clear();
        if let Some(Lie::Freed(slots)) = self.lie {
            self.slots.extend(slots);
        }
        Ok(m::sent::Reply {
            free: Seq::Slice(&self.slots),
            unknown_: u(),
        })
    }
}
