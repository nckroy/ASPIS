// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One session of `aspis.net.udp/1` with its flow, for datagrams or for TCP
//! segments (ADR 0089).
//!
//! **What the server says is checked:** each slot must be its own to give,
//! and named once, and each length must fit a slot. At the first thing that
//! is wrong, or a call that fails, the session is lost.
//!
//! **No packet waits for a slot.** With none free it is lost, as on any
//! network, and whoever sent it sends it again.

use alloc::vec::Vec;
use core::net::Ipv6Addr;

use aspis_interfaces::aspis::net::udp::v1::{
    self as udp, consts,
    methods::{open, receive, send, sent, state},
    types::{self, SendResult},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    view::{Array, Seq, Str, Unknown},
};

use crate::LABEL;
use crate::machine::{Machine, Memory};

/// A slot's octets.
const SLOT: usize = consts::SLOT_SIZE as usize;
/// The most slots that one call names.
const BATCH: usize = consts::MAX_BATCH as usize;
/// The most slots of a kind that the server may have. Its own number is 32.
const MOST_SLOTS: u16 = 64;
/// The most octets that are mapped at once for one flow ([`Machine::map`]).
pub const MOST_MAPPED: usize = 2 * MOST_SLOTS as usize * SLOT;
/// How often `sent` is asked before one packet goes: more often than it can
/// have something to give.
const SENTS: usize = 5;

/// The action groups that the library asks for.
const GROUPS: &[Str<'static>] = &[Str::Borrowed("use")];

/// The session is of no use any more: the server is gone, or broke the rules
/// of the interface, or took the flow away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lost;

/// What became of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Went {
    /// The server has it.
    Out,
    /// There was no room for it.
    Nowhere,
    /// There is no route or no address, or the next node on the way is
    /// silent. That is the network's fault, unless somebody named a name
    /// server's address (`Network::is_named`).
    NoWay,
    /// That destination is at fault, or the packet's length.
    Refused,
}

/// A packet that came. Its octets lie in [`Flow::data`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Came {
    pub(crate) from: Ipv6Addr,
    pub(crate) port: u16,
    /// The node's own address, which it came to.
    pub(crate) to: Ipv6Addr,
    start: usize,
    length: usize,
}

/// The node's place on the network, as far as the library needs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    up: bool,
    /// The addresses that work beyond the link.
    addresses: Vec<Ipv6Addr>,
    pub(crate) name_servers: Vec<Ipv6Addr>,
}

impl Place {
    /// Whether the node has an address that a server far away can answer.
    pub(crate) fn is_usable(&self) -> bool {
        self.up && !self.addresses.is_empty()
    }
}

struct Open<M> {
    memory: M,
    /// The memory and the eventcount.
    caps: [CSlot; 2],
    receive_slots: u16,
    send_slots: u16,
    /// The send slots that are ours, a bit for each.
    free: u64,
    /// The receive slots to give back with the next `receive`.
    back: Vec<u16>,
    /// The eventcount before the last look for packets. None: nobody has
    /// looked yet.
    seen: Option<u64>,
    /// The last `receive` gave something, so there may be more.
    more: bool,
}

pub(crate) struct Flow<'a, K: Kernel, M> {
    client: udp::Client<Session<'a, K>>,
    open: Option<Open<M>>,
    /// What came and wasn't asked for yet, the next one last, and its octets.
    came: Vec<Came>,
    data: Vec<u8>,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

fn options(by: u64) -> CallOptions {
    CallOptions::new(Until::At(by).deadline())
}

fn ip(octets: &types::Ip<'_>) -> Ipv6Addr {
    let mut all = [0; 16];
    for (to, octet) in all.iter_mut().zip(octets.iter()) {
        *to = octet;
    }
    all.into()
}

/// The bit of slot `n` of `count`.
fn bit(n: u16, count: u16) -> Option<u64> {
    (n < count).then(|| 1u64.checked_shl(n.into())).flatten()
}

fn at(slot: u16) -> usize {
    usize::from(slot).saturating_mul(SLOT)
}

impl<'a, K: Kernel, M: Memory> Flow<'a, K, M> {
    /// A session over a bind grant, which stays the caller's. It has no flow
    /// yet. Every call here has to be answered before the count reaches `by`.
    pub(crate) fn bind(caller: &Caller<'a, K>, grant: CSlot, by: u64) -> Result<Self, Lost> {
        let want = Want {
            groups: Some(GROUPS),
            ..Want::all(&udp::META, LABEL)
        };
        let mut binder = Binder::new(caller, grant);
        let session = binder.bind(&want, Until::At(by)).map_err(|_| Lost)?;
        Ok(Flow {
            client: udp::Client { channel: session },
            open: None,
            came: Vec::new(),
            data: Vec::new(),
        })
    }

    /// Lets go of the flow's memory. The session goes when `self` does.
    pub(crate) fn close(&mut self, caller: &Caller<'a, K>, machine: &mut impl Machine<Memory = M>) {
        self.came.clear();
        if let Some(open) = self.open.take() {
            machine.unmap(open.memory);
            for cap in open.caps {
                caller.space.discard(&caller.kernel, cap);
            }
        }
    }

    /// Opens the flow, in place of what an earlier `open` gave.
    pub(crate) fn open(
        &mut self,
        caller: &Caller<'a, K>,
        machine: &mut impl Machine<Memory = M>,
        by: u64,
    ) -> Result<(), Lost> {
        // The server takes the old memory back.
        self.close(caller, machine);
        let request = open::Request {
            unknown_: unknown(),
        };
        let answer = self.client.open(&options(by), request);
        let WithCaps { reply, mut caps } = answer.map_err(|_| Lost)?;
        let slots = (reply.receive_slots, reply.send_slots);
        let caps = [caps.take(reply.datagrams), caps.take(reply.events)];
        let discard = || {
            for cap in caps.into_iter().flatten() {
                caller.space.discard(&caller.kernel, cap);
            }
        };
        let good = 1..=MOST_SLOTS;
        let [Some(object), Some(events)] = caps else {
            discard();
            return Err(Lost);
        };
        if !good.contains(&slots.0) || !good.contains(&slots.1) {
            discard();
            return Err(Lost);
        }
        let Some(memory) = machine.map(object, at(slots.0.saturating_add(slots.1))) else {
            discard();
            return Err(Lost);
        };
        self.open = Some(Open {
            memory,
            caps: [object, events],
            receive_slots: slots.0,
            send_slots: slots.1,
            free: (0..slots.1).filter_map(|n| bit(n, slots.1)).sum(),
            back: Vec::new(),
            seen: None,
            more: false,
        });
        Ok(())
    }

    /// The flow's eventcount. None without a flow.
    pub(crate) fn events(&self) -> Option<CSlot> {
        self.open.as_ref().map(|o| o.caps[1])
    }

    /// The eventcount, and the count that is past the last look for packets.
    /// None: packets may be there already.
    pub(crate) fn news(&self) -> Option<(CSlot, u64)> {
        let open = self.open.as_ref()?;
        let rests = !open.more && self.came.is_empty();
        let seen = open.seen.filter(|_| rests)?;
        Some((open.caps[1], seen.saturating_add(1)))
    }

    /// The next packet that came, with its octets.
    pub(crate) fn receive(&mut self, kernel: &K, by: u64) -> Result<Option<(Came, &[u8])>, Lost> {
        if self.came.is_empty() {
            let Some(open) = &mut self.open else {
                return Ok(None);
            };
            // The count first: what comes after it moves it again.
            let count = Some(kernel.count(open.caps[1]).ok_or(Lost)?);
            if open.seen == count && !open.more {
                return Ok(None);
            }
            open.seen = count;
            self.fetch(by)?;
        }
        let Some(came) = self.came.pop() else {
            return Ok(None);
        };
        let end = came.start.saturating_add(came.length);
        let data = self.data.get(came.start..end).unwrap_or_default();
        Ok(Some((came, data)))
    }

    /// Asks the server for packets, gives the slots back that the last ones
    /// were in, and copies the new ones out at once.
    fn fetch(&mut self, by: u64) -> Result<(), Lost> {
        let open = self.open.as_mut().ok_or(Lost)?;
        let request = receive::Request {
            give_back: Seq::Slice(&open.back),
            unknown_: unknown(),
        };
        let answer = self.client.receive(&options(by), request);
        let answer = answer.map_err(|_| Lost)?;
        open.back.clear();
        self.data.clear();
        let mut named = 0u64;
        for d in answer.datagrams.iter().take(BATCH) {
            let bit = bit(d.slot, open.receive_slots).filter(|b| named & b == 0);
            named |= bit.ok_or(Lost)?;
            let length = usize::from(d.length);
            if length > SLOT {
                return Err(Lost);
            }
            let start = self.data.len();
            let end = start.saturating_add(length);
            self.data.resize(end, 0);
            let to = self.data.get_mut(start..end).ok_or(Lost)?;
            if !open.memory.read(at(d.slot), to) {
                return Err(Lost);
            }
            self.came.push(Came {
                from: ip(&d.remote),
                port: d.remote_port,
                to: ip(&d.local),
                start,
                length,
            });
            open.back.push(d.slot);
        }
        self.came.reverse();
        open.more = !self.came.is_empty();
        Ok(())
    }

    /// Sends one packet, from this address of the node's, or from any.
    pub(crate) fn send(
        &mut self,
        to: (Ipv6Addr, u16),
        local: Option<Ipv6Addr>,
        data: &[u8],
        by: u64,
    ) -> Result<Went, Lost> {
        let open = self.open.as_mut().ok_or(Lost)?;
        let Some(length) = u16::try_from(data.len())
            .ok()
            .filter(|_| data.len() <= SLOT)
        else {
            return Ok(Went::Refused);
        };
        for _ in 0..SENTS {
            let request = sent::Request {
                unknown_: unknown(),
            };
            let answer = self.client.sent(&options(by), request);
            let answer = answer.map_err(|_| Lost)?;
            let mut any = false;
            for slot in answer.free.iter() {
                any = true;
                let n = slot.checked_sub(open.receive_slots).ok_or(Lost)?;
                let bit = bit(n, open.send_slots).filter(|b| open.free & b == 0);
                open.free |= bit.ok_or(Lost)?;
            }
            if !any {
                break;
            }
        }
        let count = open.send_slots;
        let free =
            (0..count).find_map(|n| bit(n, count).filter(|b| open.free & b != 0).map(|b| (n, b)));
        let Some((n, bit)) = free else {
            return Ok(Went::Nowhere);
        };
        let slot = open.receive_slots.saturating_add(n);
        if !open.memory.write(at(slot), data) {
            return Err(Lost);
        }
        let remote = to.0.octets();
        let local = local.unwrap_or(Ipv6Addr::UNSPECIFIED).octets();
        let datagrams = [types::Datagram {
            slot,
            length,
            remote: Array(Seq::Slice(&remote)),
            remote_port: to.1,
            local: Array(Seq::Slice(&local)),
            ecn: 0,
            unproved: true,
        }];
        let request = send::Request {
            datagrams: Seq::Slice(&datagrams),
            unknown_: unknown(),
        };
        let answer = self.client.send(&options(by), request);
        let answer = answer.map_err(|_| Lost)?;
        let result = answer.results.iter().next();
        Ok(match result {
            Some(SendResult::ACCEPTED) => {
                open.free &= !bit;
                Went::Out
            }
            None => Went::Nowhere,
            Some(SendResult::NO_ROUTE | SendResult::NO_ADDRESS | SendResult::UNREACHABLE) => {
                Went::NoWay
            }
            Some(_) => Went::Refused,
        })
    }

    /// How the node is on the network.
    pub(crate) fn place(&mut self, by: u64) -> Result<Place, Lost> {
        let request = state::Request {
            unknown_: unknown(),
        };
        let answer = self.client.state(&options(by), request);
        let answer = answer.map_err(|_| Lost)?;
        let works = |a: &types::OwnAddress<'_>| {
            let used = [
                types::AddressState::PREFERRED,
                types::AddressState::DEPRECATED,
            ];
            let address = ip(&a.address);
            let near = address.is_unicast_link_local();
            (used.contains(&a.state) && !near).then_some(address)
        };
        Ok(Place {
            up: answer.link_up,
            addresses: answer.addresses.iter().filter_map(|a| works(&a)).collect(),
            name_servers: answer.dns.iter().map(|d| ip(&d)).collect(),
        })
    }
}
