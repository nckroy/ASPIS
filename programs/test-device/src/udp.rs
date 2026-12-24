// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A flow of the IP server, as its client has it (`aspis.net.udp`).

use core::net::Ipv6Addr;

use aspis_driver::{Process, limit, now_ms, opts};
use aspis_interfaces::aspis::net::udp::v1 as udp;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::{Eventcount, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::time::Deadline;
use aspis_rt::window::{Area, Rw};
use aspis_session::kernel::{WaitError, wait_result};
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::channel::WithCaps;
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;
use idl_rt::view::{Array, Seq, Unknown};

use udp::errors::Error;
use udp::methods;
use udp::types::{AddressState, Datagram, SendResult};

const SLOT: u64 = udp::consts::SLOT_SIZE as u64;
/// The flow's memory: 32 slots to receive and 32 to send.
const PAGES: u64 = 64 * SLOT / 4096;
const SENDS: usize = 32;
/// The most datagrams in one call.
const BATCH: usize = udp::consts::MAX_BATCH as usize;
/// The script changes the network, or starts the server again, within this.
const LONG_MS: u64 = 90_000;

/// The IP server's run is gone, or this session no longer has its flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

impl Gone {
    /// Anything else is this test's own mistake.
    fn from(e: &CallError<'_, Error<'_>>) -> Gone {
        match e.app() {
            None | Some(Error::NotOpen(_)) => Gone,
            Some(other) => panic!("a request that the IP server refused: {other:?}"),
        }
    }
}

/// How the node's network is.
#[derive(Clone, Copy, Debug)]
pub struct Network {
    pub generation: u64,
    /// The address that isn't link-local, once no address is checked any
    /// more.
    pub address: Option<Ipv6Addr>,
    /// Whether an address that isn't link-local may be sent from now, a
    /// deprecated one too, whatever is still checked.
    pub wide: bool,
    /// The same for the link-local address.
    pub near: bool,
    /// The first name server.
    pub name_server: Option<Ipv6Addr>,
}

/// A datagram that came.
#[derive(Clone, Copy, Debug)]
pub struct Came<'a> {
    pub from: (Ipv6Addr, u16),
    /// The address of the node's that it was for.
    pub to: Ipv6Addr,
    pub data: &'a [u8],
}

struct Opened {
    data: Rw,
    events: CSlot,
    first_to_send: u16,
    port: u16,
    /// Which of the slots to send from the server has.
    busy: [bool; SENDS],
}

pub struct Udp<'c> {
    client: udp::Client<Session<'c, Rt>>,
    opened: Option<Opened>,
}

impl<'c> Udp<'c> {
    /// `None` when nobody serves it now.
    pub fn bind(b: &mut Binder<'c, Rt>) -> Option<Udp<'c>> {
        let want = Want::all(&udp::META, "test-device");
        let channel = b.bind(&want, limit()).ok()?;
        Some(Udp {
            client: udp::Client { channel },
            opened: None,
        })
    }

    pub fn network(&mut self) -> Result<Network, Gone> {
        let unknown_ = Unknown::default();
        let r = self
            .client
            .state(&opts(), methods::state::Request { unknown_ });
        let s = r.map_err(|e| Gone::from(&e))?;
        let (mut checked, mut address) = (true, None);
        let (mut wide, mut near) = (false, false);
        for a in s.addresses.iter() {
            let ip = ip_of(a.address.0.iter());
            let used = [AddressState::PREFERRED, AddressState::DEPRECATED].contains(&a.state);
            checked &= a.state != AddressState::TENTATIVE;
            if ip.is_unicast_link_local() {
                near |= used;
                continue;
            }
            wide |= used;
            if a.state == AddressState::PREFERRED {
                address = address.or(Some(ip));
            }
        }
        Ok(Network {
            generation: s.generation,
            address: address.filter(|_| s.link_up && checked),
            wide: s.link_up && wide,
            near: s.link_up && near,
            name_server: s.dns.iter().next().map(|ip| ip_of(ip.0.iter())),
        })
    }

    /// Opens the flow, whose memory is mapped at `there`.
    pub fn open(&mut self, there: Area) -> Result<(), Gone> {
        let unknown_ = Unknown::default();
        let r = self
            .client
            .open(&opts(), methods::open::Request { unknown_ });
        let WithCaps { reply, mut caps } = r.map_err(|e| Gone::from(&e))?;
        let sends = usize::from(reply.send_slots);
        assert_eq!((reply.receive_slots, sends), (32, SENDS));
        let (Some(data), Some(events)) = (caps.take(reply.datagrams), caps.take(reply.events))
        else {
            panic!("an open that gave nothing");
        };
        let data = match Rw::map_in(there, Memory::from(Slot(data.address)), 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map the slots: {e:?}"),
        };
        self.opened = Some(Opened {
            data,
            events,
            first_to_send: reply.receive_slots,
            port: reply.port,
            busy: [false; SENDS],
        });
        Ok(())
    }

    /// Room for [`Udp::open`].
    pub fn room(p: &mut Process<'_, '_>) -> Area {
        p.addresses(PAGES)
    }

    pub fn port(&self) -> u16 {
        self.opened().port
    }

    /// Ends the session, and gives the slot of its eventcount.
    pub fn end(self) -> Option<CSlot> {
        self.opened.map(|o| o.events)
    }

    fn opened(&self) -> &Opened {
        match &self.opened {
            Some(o) => o,
            None => panic!("the flow isn't open"),
        }
    }

    fn opened_mut(&mut self) -> &mut Opened {
        match &mut self.opened {
            Some(o) => o,
            None => panic!("the flow isn't open"),
        }
    }

    pub fn count(&self) -> u64 {
        // If it is gone, the next wait says so too.
        read(self.opened().events).unwrap_or_default()
    }

    /// Waits past `count` for at most `ms`.
    pub fn wait(&self, count: u64, ms: u64) -> Result<(), Gone> {
        let until = match Deadline::after(ms * 1_000_000) {
            Ok(d) => d.counts(),
            Err(e) => panic!("no clock: {e:?}"),
        };
        let events = Eventcount::from(Slot(self.opened().events.address));
        match wait_result(eventcount::Calls::wait(&events, count + 1, Some(until))) {
            Ok(_) | Err(WaitError::TimedOut) => Ok(()),
            Err(_) => Err(Gone),
        }
    }

    /// Waits until the network says `Some`, and gives that.
    pub fn until<T>(&mut self, what: &str, f: impl Fn(&Network) -> Option<T>) -> Result<T, Gone> {
        let start = now_ms();
        loop {
            let count = self.count();
            if let Some(t) = f(&self.network()?) {
                return Ok(t);
            }
            assert!(now_ms() - start < LONG_MS, "waited in vain for {what}");
            self.wait(count, 1_000)?;
        }
    }

    /// Sends a datagram from the first slot, which must be free.
    pub fn send(&mut self, to: Ipv6Addr, port: u16, data: &[u8]) -> Result<SendResult, Gone> {
        self.send_from(0, to, port, data)
    }

    /// The same from the second slot, if that is free.
    pub fn send_aside(&mut self, to: Ipv6Addr, port: u16, data: &[u8]) -> Result<(), Gone> {
        if self.is_waiting_aside()? {
            return Ok(());
        }
        self.send_from(1, to, port, data).map(|_| ())
    }

    /// Whether the server still has the second slot.
    pub fn is_waiting_aside(&mut self) -> Result<bool, Gone> {
        if self.opened().busy[1] {
            self.take_back()?;
        }
        Ok(self.opened().busy[1])
    }

    fn send_from(
        &mut self,
        n: u16,
        to: Ipv6Addr,
        port: u16,
        data: &[u8],
    ) -> Result<SendResult, Gone> {
        let o = self.opened();
        assert!(!o.busy[usize::from(n)], "slot {n} isn't free");
        let slot = o.first_to_send + n;
        assert!(o.data.write(u64::from(slot) * SLOT, data));
        let (remote, any) = (to.octets(), Ipv6Addr::UNSPECIFIED.octets());
        let datagram = [Datagram {
            slot,
            length: data.len() as u16,
            remote: Array(Seq::Slice(&remote)),
            remote_port: port,
            local: Array(Seq::Slice(&any)),
            ecn: 0,
            unproved: false,
        }];
        let request = methods::send::Request {
            datagrams: Seq::Slice(&datagram),
            unknown_: Unknown::default(),
        };
        let r = self.client.send(&opts(), request);
        let r = r.map_err(|e| Gone::from(&e))?;
        assert_eq!(r.taken, 1);
        match r.results.iter().next() {
            Some(result) => {
                self.opened_mut().busy[usize::from(n)] = result == SendResult::ACCEPTED;
                Ok(result)
            }
            None => panic!("a send with no result"),
        }
    }

    /// Sends `count` datagrams of `length` octets in one call, from slots that
    /// are free. `make` writes each. Gives how many the server took over; the
    /// others found no slot, or it refused them.
    pub fn send_many(
        &mut self,
        (to, port): (Ipv6Addr, u16),
        (count, length): (usize, usize),
        mut make: impl FnMut(&mut [u8]),
    ) -> Result<usize, Gone> {
        if self.opened().busy.iter().filter(|b| !**b).count() < count {
            self.take_back()?;
        }
        let o = self.opened();
        let (remote, any) = (to.octets(), Ipv6Addr::UNSPECIFIED.octets());
        let one = |slot| Datagram {
            slot,
            length: length as u16,
            remote: Array(Seq::Slice(&remote)),
            remote_port: port,
            local: Array(Seq::Slice(&any)),
            ecn: 0,
            unproved: false,
        };
        let mut datagrams = [0; BATCH].map(one);
        let mut used = 0;
        let free = (0..).zip(o.busy).filter(|(_, busy)| !busy);
        for ((n, _), d) in free.zip(&mut datagrams).take(count) {
            let mut data = [0; SLOT as usize];
            make(&mut data[..length]);
            d.slot = o.first_to_send + n;
            assert!(o.data.write(u64::from(d.slot) * SLOT, &data[..length]));
            used += 1;
        }
        let request = methods::send::Request {
            datagrams: Seq::Slice(&datagrams[..used]),
            unknown_: Unknown::default(),
        };
        let r = self.client.send(&opts(), request);
        let r = r.map_err(|e| Gone::from(&e))?;
        let Some(o) = &mut self.opened else {
            panic!("the flow isn't open");
        };
        let mut accepted = 0;
        for (result, d) in r.results.iter().zip(&datagrams) {
            let taken = result == SendResult::ACCEPTED;
            o.busy[usize::from(d.slot - o.first_to_send)] = taken;
            accepted += usize::from(taken);
        }
        Ok(accepted)
    }

    /// Notes which of the slots the server is done with.
    fn take_back(&mut self) -> Result<(), Gone> {
        let unknown_ = Unknown::default();
        let r = self
            .client
            .sent(&opts(), methods::sent::Request { unknown_ });
        let r = r.map_err(|e| Gone::from(&e))?;
        let Some(o) = &mut self.opened else {
            panic!("the flow isn't open");
        };
        for slot in r.free.iter() {
            let n = usize::from(slot - o.first_to_send);
            assert!(o.busy[n], "slot {n} came back twice");
            o.busy[n] = false;
        }
        Ok(())
    }

    /// Waits until the server is done with the first slot.
    pub fn sent(&mut self) -> Result<(), Gone> {
        let start = now_ms();
        while self.opened().busy[0] {
            let count = self.count();
            self.take_back()?;
            if !self.opened().busy[0] {
                return Ok(());
            }
            assert!(now_ms() - start < LONG_MS, "a slot never came back");
            self.wait(count, 1_000)?;
        }
        Ok(())
    }

    /// Takes what came, has `f` look at each, and gives the slots back.
    pub fn receive(&mut self, mut f: impl FnMut(&Came<'_>)) -> Result<(), Gone> {
        let (mut back, mut count) = ([0; BATCH], 0);
        // The slots of each call go back with the next.
        loop {
            let request = methods::receive::Request {
                give_back: Seq::Slice(&back[..count]),
                unknown_: Unknown::default(),
            };
            let r = self.client.receive(&opts(), request);
            let r = r.map_err(|e| Gone::from(&e))?;
            let Some(o) = &self.opened else {
                panic!("the flow isn't open");
            };
            count = 0;
            for d in r.datagrams.iter() {
                assert!(d.slot < o.first_to_send, "{d:?}");
                let mut octets = [0; SLOT as usize];
                let octets = &mut octets[..usize::from(d.length)];
                assert!(o.data.read(u64::from(d.slot) * SLOT, octets));
                f(&Came {
                    from: (ip_of(d.remote.0.iter()), d.remote_port),
                    to: ip_of(d.local.0.iter()),
                    data: octets,
                });
                back[count] = d.slot;
                count += 1;
            }
            if count == 0 {
                return Ok(());
            }
        }
    }
}

fn ip_of(octets: impl Iterator<Item = u8>) -> Ipv6Addr {
    let mut ip = [0; 16];
    for (to, from) in ip.iter_mut().zip(octets) {
        *to = from;
    }
    ip.into()
}

/// The count of an eventcount, unless it is gone.
pub fn read(events: CSlot) -> Option<u64> {
    eventcount::Calls::read(&Eventcount::from(Slot(events.address))).ok()
}
