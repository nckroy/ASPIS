// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network, over two sessions with the server that owns the network card
//! (`aspis.net.udp/1`): one for datagrams and one for TCP segments.
//!
//! **Both sessions go together.** When one of them is lost, so is the other,
//! and both are bound again after a wait ([`Again`]).
//!
//! **It checks what the server can't** (ADR 0089): a segment counts only if
//! it comes from the address that the connection goes to. Once the time
//! server has answered the first segment, each segment names the address of
//! the node's that this answer came to, and what comes to another is dropped.
//! So a connection keeps its two ends when the node gets another address.

use core::net::Ipv6Addr;

use aspis_nts::round::NoWay;
use aspis_nts::{dns, ke};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};

use crate::again::Again;
use crate::flow::{Flow, Lost, Place, Went};
use crate::machine::Machine;

/// Which of the two flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Datagrams,
    Segments,
}

struct Flows<'a, K: Kernel, M> {
    datagrams: Flow<'a, K, M>,
    segments: Flow<'a, K, M>,
    /// The count of the datagrams' events before the last look at the
    /// node's place. The server advances it when that changes. None: nobody
    /// has looked since that flow was opened.
    looked: Option<u64>,
}

/// The TCP connection's two ends.
#[derive(Default)]
struct Ends {
    peer: Option<Ipv6Addr>,
    /// The number of the first segment that we sent.
    first: Option<u32>,
    /// Our own address, once the peer has answered that segment.
    local: Option<Ipv6Addr>,
}

pub(crate) struct Network<'a, K: Kernel, M: Machine> {
    pub(crate) caller: Caller<'a, K>,
    /// The bind grants: for datagrams, and for segments.
    grants: [CSlot; 2],
    flows: Option<Flows<'a, K, M::Memory>>,
    again: Again,
    place: Place,
    changes: u64,
    /// The flow that was opened last.
    last: Kind,
    ends: Ends,
    /// Since when the network itself has no way out: in this turn alone.
    no_way: bool,
    /// Whether a session was lost and nobody was told yet.
    lost: bool,
}

/// The parts of a segment's header that are looked at.
struct Header {
    number: u32,
    acknowledged: u32,
    flags: u8,
}

const SYN: u8 = 2;
const ACK: u8 = 16;

fn header(segment: &[u8]) -> Option<Header> {
    let word = |at: usize| {
        let rest = segment.get(at..)?;
        Some(u32::from_be_bytes(*rest.first_chunk::<4>()?))
    };
    Some(Header {
        number: word(4)?,
        acknowledged: word(8)?,
        flags: *segment.get(13)?,
    })
}

impl<'a, K: Kernel, M: Machine> Network<'a, K, M> {
    pub(crate) fn new(caller: &Caller<'a, K>, grants: [CSlot; 2]) -> Self {
        Network {
            caller: caller.clone(),
            grants,
            flows: None,
            again: Again::new(),
            place: Place::default(),
            changes: 0,
            last: Kind::Datagrams,
            ends: Ends::default(),
            no_way: false,
            lost: false,
        }
    }

    fn now(&self) -> u64 {
        self.caller.timing.nanoseconds(self.caller.kernel.now())
    }

    pub(crate) fn is_there(&self) -> bool {
        self.flows.is_some()
    }

    /// When it is tried again, if it isn't there.
    pub(crate) fn due(&self) -> Option<u64> {
        self.flows.is_none().then(|| self.again.due())
    }

    /// Whether a session was lost since the last time that this was asked.
    pub(crate) fn take_lost(&mut self) -> bool {
        core::mem::take(&mut self.lost)
    }

    /// Lets go of both sessions, and of what came with them.
    pub(crate) fn drop_flows(&mut self, machine: &mut M) {
        if let Some(mut flows) = self.flows.take() {
            flows.datagrams.close(&self.caller, machine);
            flows.segments.close(&self.caller, machine);
        }
    }

    fn lose(&mut self, machine: &mut M) {
        self.drop_flows(machine);
        self.lost = true;
        let now = self.now();
        self.again.lost(now);
    }

    /// What `r` gave. If it is that a session is lost, both are.
    fn kept<T>(&mut self, r: Result<T, Lost>, machine: &mut M) -> Option<T> {
        if r.is_err() {
            self.lose(machine);
        }
        r.ok()
    }

    fn set_place(&mut self, place: Place) {
        if self.place != place {
            self.place = place;
            self.changes = self.changes.wrapping_add(1);
        }
    }

    // ---- What a turn begins with ------------------------------------------

    /// Binds what is gone, if it is due, and looks at the node's place if it
    /// may have changed.
    pub(crate) fn tend(&mut self, machine: &mut M, by: u64) {
        self.no_way = false;
        if self.flows.is_none() && self.now() >= self.again.due() {
            let flows = self.bind(machine, by);
            if let Some(flows) = self.kept(flows, machine) {
                self.flows = Some(flows);
                let now = self.now();
                self.again.bound(now);
                // The flows that a round had are gone, whatever the place.
                self.changes = self.changes.wrapping_add(1);
            }
        }
        let place = match &mut self.flows {
            Some(flows) => flows.place(&self.caller.kernel, by),
            None => Ok(Some(Place::default())),
        };
        if let Some(Some(place)) = self.kept(place, machine) {
            self.set_place(place);
        }
    }

    fn bind(&self, machine: &mut M, by: u64) -> Result<Flows<'a, K, M::Memory>, Lost> {
        let [datagrams, segments] = self.grants;
        let mut flows = Flows {
            datagrams: Flow::bind(&self.caller, datagrams, by)?,
            segments: Flow::bind(&self.caller, segments, by)?,
            looked: None,
        };
        // Without a flow it would hear of no change. The one for segments is
        // opened for each connection.
        flows.datagrams.open(&self.caller, machine, by)?;
        Ok(flows)
    }

    // ---- What the round asks ----------------------------------------------

    pub(crate) fn changes(&self) -> u64 {
        self.changes
    }

    /// Whether the node reaches the world, as far as is known. **An address
    /// that somebody named doesn't change it** ([`Network::is_named`]). A
    /// packet that found no route for another reason does, until the next
    /// turn.
    pub(crate) fn is_addressed(&self) -> bool {
        self.flows.is_some() && self.place.is_usable() && !self.no_way
    }

    pub(crate) fn name_server(&self, n: usize) -> Option<Ipv6Addr> {
        self.place.name_servers.get(n).copied()
    }

    pub(crate) fn open_datagrams(&mut self, machine: &mut M, by: u64) -> Result<(), NoWay> {
        let flows = self.flows.as_mut().ok_or(NoWay)?;
        let r = flows.datagrams.open(&self.caller, machine, by);
        flows.looked = None;
        self.last = Kind::Datagrams;
        self.kept(r, machine).ok_or(NoWay)
    }

    pub(crate) fn open_segments(
        &mut self,
        to: Ipv6Addr,
        machine: &mut M,
        by: u64,
    ) -> Result<(), NoWay> {
        let flows = self.flows.as_mut().ok_or(NoWay)?;
        let r = flows.segments.open(&self.caller, machine, by);
        self.last = Kind::Segments;
        self.ends = Ends {
            peer: Some(to),
            ..Ends::default()
        };
        self.kept(r, machine).ok_or(NoWay)
    }

    /// Whether a packet goes to a name server of the node's and asks it for
    /// no name. Then a time server or a DNS answer named that address.
    ///
    /// **Whoever named it is at fault if it can't be reached.** These flows
    /// reach nobody else on the node's own link (ADR 0089, rule 1). So only
    /// here can one address be silent while the way out is there.
    fn is_named(&self, to: Ipv6Addr, asks_a_name: bool) -> bool {
        !asks_a_name && self.place.name_servers.contains(&to)
    }

    fn went(&mut self, r: Result<Went, Lost>, named: bool, machine: &mut M) -> Result<(), NoWay> {
        match self.kept(r, machine).ok_or(NoWay)? {
            Went::Out => self.no_way = false,
            Went::Nowhere => {}
            Went::NoWay if named => return Err(NoWay),
            Went::NoWay => {
                self.no_way = true;
                return Err(NoWay);
            }
            // The server named that address, so it is the server's fault.
            Went::Refused => return Err(NoWay),
        }
        Ok(())
    }

    pub(crate) fn send_datagram(
        &mut self,
        to: (Ipv6Addr, u16),
        data: &[u8],
        machine: &mut M,
        by: u64,
    ) -> Result<(), NoWay> {
        let flows = self.flows.as_mut().ok_or(NoWay)?;
        let r = flows.datagrams.send(to, None, data, by);
        // `aspis-nts` asks nobody for the time at a name server's port 53.
        let named = self.is_named(to.0, to.1 == dns::PORT);
        self.went(r, named, machine)
    }

    pub(crate) fn send_segment(
        &mut self,
        segment: &[u8],
        machine: &mut M,
        by: u64,
    ) -> Result<(), NoWay> {
        let flows = self.flows.as_mut().ok_or(NoWay)?;
        let peer = self.ends.peer.ok_or(NoWay)?;
        if self.ends.first.is_none() {
            self.ends.first = header(segment).map(|h| h.number);
        }
        let to = (peer, ke::PORT);
        let r = flows.segments.send(to, self.ends.local, segment, by);
        let named = self.is_named(peer, false);
        self.went(r, named, machine)
    }

    pub(crate) fn receive_datagram(
        &mut self,
        into: &mut [u8],
        machine: &mut M,
        by: u64,
    ) -> Option<(Ipv6Addr, u16, usize)> {
        let flows = self.flows.as_mut()?;
        let came = flows.datagrams.receive(&self.caller.kernel, by);
        let came = came.map(|c| c.map(|(came, data)| (came.from, came.port, copy(data, into))));
        self.kept(came, machine)?
    }

    /// The next segment that is the connection's. One call looks at one
    /// batch at most: what is thrown away isn't counted by the caller.
    pub(crate) fn receive_segment(
        &mut self,
        into: &mut [u8],
        machine: &mut M,
        by: u64,
    ) -> Option<usize> {
        for _ in 0..SKIPS {
            let flows = self.flows.as_mut()?;
            let came = flows.segments.receive(&self.caller.kernel, by);
            let came = match came {
                Ok(Some((came, data))) => {
                    let ours = self.ends.take(came.from, came.to, data);
                    Ok(Some(ours.then(|| copy(data, into))))
                }
                Ok(None) => Ok(None),
                Err(e) => Err(e),
            };
            if let Some(length) = self.kept(came, machine)?? {
                return Some(length);
            }
        }
        None
    }

    // ---- What a turn ends with --------------------------------------------

    /// What a round waits on: the flow that was opened last, which is the
    /// one that it reads. `Err`: it may have packets already.
    pub(crate) fn news(&self) -> Result<Option<(CSlot, u64)>, ()> {
        let Some(flows) = &self.flows else {
            return Ok(None);
        };
        let flow = match self.last {
            Kind::Datagrams => &flows.datagrams,
            Kind::Segments => &flows.segments,
        };
        match flow.events() {
            Some(_) => flow.news().map(Some).ok_or(()),
            None => Ok(None),
        }
    }

    /// What to wait on for a change of the node's place. `Err` as above.
    pub(crate) fn moves(&self) -> Result<Option<(CSlot, u64)>, ()> {
        let Some(flows) = &self.flows else {
            return Ok(None);
        };
        match (flows.datagrams.events(), flows.looked) {
            (None, _) => Ok(None),
            (Some(events), Some(looked)) => Ok(Some((events, looked.saturating_add(1)))),
            (Some(_), None) => Err(()),
        }
    }
}

/// How many segments that aren't the connection's one call throws away.
const SKIPS: usize = 16;

/// Copies what fits, and says how long it is.
fn copy(data: &[u8], into: &mut [u8]) -> usize {
    for (to, octet) in into.iter_mut().zip(data) {
        *to = *octet;
    }
    data.len()
}

impl<K: Kernel, M: crate::machine::Memory> Flows<'_, K, M> {
    /// The node's place, if it may have changed since the last look.
    fn place(&mut self, kernel: &K, by: u64) -> Result<Option<Place>, Lost> {
        let Some(events) = self.datagrams.events() else {
            return Ok(None);
        };
        let count = Some(kernel.count(events).ok_or(Lost)?);
        if self.looked == count {
            return Ok(None);
        }
        let place = self.datagrams.place(by)?;
        self.looked = count;
        Ok(Some(place))
    }
}

impl Ends {
    /// Whether a segment is the connection's.
    fn take(&mut self, from: Ipv6Addr, to: Ipv6Addr, segment: &[u8]) -> bool {
        if self.peer != Some(from) {
            return false;
        }
        if let Some(local) = self.local {
            return local == to;
        }
        let (Some(first), Some(header)) = (self.first, header(segment)) else {
            return false;
        };
        // Until it has answered the first segment, nothing else counts.
        let answers = header.flags & ACK != 0 && header.acknowledged == first.wrapping_add(1);
        if answers && header.flags & SYN != 0 {
            self.local = Some(to);
        }
        answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn segment(number: u32, acknowledged: u32, flags: u8) -> Vec<u8> {
        let mut out = alloc::vec![0; 4];
        out.extend(number.to_be_bytes());
        out.extend(acknowledged.to_be_bytes());
        out.extend([0x50, flags, 0, 0, 0, 0, 0, 0]);
        out
    }

    /// The connection's ends are the address that it goes to, and the one
    /// that the first answer came to.
    #[test]
    fn the_two_ends() {
        let address = |n: u16| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
        let (peer, own, other) = (address(1), address(2), address(3));
        let ends = || Ends {
            peer: Some(peer),
            first: Some(u32::MAX),
            local: None,
        };
        let answer = segment(9, 0, SYN | ACK);
        let short: Vec<u8> = answer.iter().take(13).copied().collect();
        for (what, from, to, came, ours) in [
            ("another node", other, own, &answer, false),
            (
                "another number",
                peer,
                own,
                &segment(9, 1, SYN | ACK),
                false,
            ),
            ("no acknowledgment", peer, own, &segment(9, 0, SYN), false),
            ("too short", peer, own, &short, false),
            // It has no address of ours to keep.
            ("a refusal", peer, own, &segment(0, 0, 4 | ACK), true),
        ] {
            let mut ends = ends();
            assert_eq!(ends.take(from, to, came), ours, "{what}");
            assert_eq!(ends.local, None, "{what}");
        }
        let mut ends = ends();
        assert!(ends.take(peer, own, &answer));
        assert_eq!(ends.local, Some(own));
        let later = segment(10, 77, ACK);
        assert!(ends.take(peer, own, &later));
        assert!(!ends.take(peer, other, &later), "it came to another");
        assert!(!ends.take(other, own, &later));
        // Before a first segment has gone, nothing is ours.
        let mut ends = Ends {
            peer: Some(peer),
            ..Ends::default()
        };
        assert!(!ends.take(peer, own, &answer));
    }
}
