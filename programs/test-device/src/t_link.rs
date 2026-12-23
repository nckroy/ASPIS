// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of the network's driver (`aspis.net.link`), in the place of the
//! network server (C75).
//!
//! 1. It asks QEMU's user network, by ARP (Address Resolution Protocol), who
//!    has 10.0.2.2, and gets an answer.
//! 2. `xtask` takes the link down and up again. Only the eventcount tells the
//!    client, which calls nothing meanwhile.
//! 3. It then only waits for frames. The PCIe driver is started again, and so
//!    this one is too. The client finds that out by its eventcount, and the
//!    new run works.

use aspis_driver::{Process, limit, now_ms, opts, say, stay};
use aspis_interfaces::aspis::net::link::v1 as link;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::{Eventcount, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::time::Deadline;
use aspis_rt::window::Rw;
use aspis_session::kernel::{WaitError, wait_result};
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::channel::WithCaps;
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;
use idl_rt::view::{Seq, Unknown};

use link::errors::Error;
use link::methods;
use link::types::Frame;

use crate::disk::until;

const SLOT: u64 = link::consts::SLOT_SIZE as u64;
/// 10 s for an answer, in so many tries.
const TRIES: u32 = 5;
const TRY_MS: u64 = 2_000;
/// The script moves the link, or starts the driver again, within this.
const LONG_MS: u64 = 90_000;

/// QEMU's user network: the gateway, and the guest that it expects.
const GATEWAY: [u8; 4] = [10, 0, 2, 2];
const GUEST: [u8; 4] = [10, 0, 2, 15];
const BROADCAST: [u8; 6] = [0xff; 6];
const ARP: [u8; 2] = [0x08, 0x06];
const REQUEST: [u8; 2] = [0, 1];
const REPLY: [u8; 2] = [0, 2];
/// An ARP packet with its Ethernet header, and the shortest that goes over a
/// wire.
const PACKET: usize = 42;
const SHORTEST: usize = 60;

/// What the driver's run gave, after an `open`.
struct Opened {
    frames: Rw,
    events: CSlot,
    count: Eventcount,
    receive_slots: u16,
}

pub struct Link<'c> {
    client: link::Client<Session<'c, Rt>>,
    address: [u8; 6],
    opened: Option<Opened>,
    changes: u32,
}

/// How a wait ended.
#[derive(Debug, PartialEq, Eq)]
enum Woken {
    Advanced,
    /// The driver's run is gone, and the eventcount with it.
    Gone,
}

/// The driver's run is gone, or this session no longer has the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

impl Gone {
    /// Anything else is this test's own mistake.
    fn from(e: &CallError<'_, Error<'_>>) -> Gone {
        match e.app() {
            None | Some(Error::NotOpen(_)) => Gone,
            Some(other) => panic!("a request that the driver refused: {other:?}"),
        }
    }
}

impl<'c> Link<'c> {
    pub fn bind(b: &mut Binder<'c, Rt>) -> Option<Link<'c>> {
        let want = Want::all(&link::META, "test-device");
        let channel = b.bind(&want, limit()).ok()?;
        let mut l = Link {
            client: link::Client { channel },
            address: [0; 6],
            opened: None,
            changes: 0,
        };
        let unknown_ = Unknown::default();
        let i = l.client.info(&opts(), methods::info::Request { unknown_ });
        let i = i.ok()?;
        assert!(!i.open, "a new session has the link");
        assert_eq!(i.max_frame, 1_514);
        for (to, from) in l.address.iter_mut().zip(i.address.0.iter()) {
            *to = from;
        }
        Some(l)
    }

    /// Whether the link is up, and how often it changed since the last look.
    fn state(&mut self) -> Result<(bool, u32), Gone> {
        let unknown_ = Unknown::default();
        let r = self
            .client
            .info(&opts(), methods::info::Request { unknown_ });
        let i = r.map_err(|e| Gone::from(&e))?;
        let changes = i.link_changes.wrapping_sub(self.changes);
        self.changes = i.link_changes;
        Ok((i.link_up, changes))
    }

    pub fn open(&mut self, p: &mut Process<'_, '_>) -> Result<(), Gone> {
        let unknown_ = Unknown::default();
        let r = self
            .client
            .open(&opts(), methods::open::Request { unknown_ });
        let WithCaps { reply, mut caps } = r.map_err(|e| Gone::from(&e))?;
        let slots = u64::from(reply.receive_slots) + u64::from(reply.send_slots);
        let receive_slots = reply.receive_slots;
        let (Some(frames), Some(events)) = (caps.take(reply.frames), caps.take(reply.events))
        else {
            panic!("an open that gave nothing");
        };
        let memory = Memory::from(Slot(frames.address));
        let frames = match Rw::map_in(p.addresses(slots * SLOT / 4096), memory, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map the slots: {e:?}"),
        };
        self.opened = Some(Opened {
            frames,
            events,
            count: Eventcount::from(Slot(events.address)),
            receive_slots,
        });
        self.state().map(drop)
    }

    /// Gives back the slot of the eventcount, once the driver's run is gone.
    pub fn close(self, p: &Process<'_, '_>) {
        if let Some(o) = self.opened {
            p.caller.space.discard(&p.caller.kernel, o.events);
        }
    }

    fn opened(&self) -> &Opened {
        match &self.opened {
            Some(o) => o,
            None => panic!("the link isn't open"),
        }
    }

    fn count(&self) -> u64 {
        // If it is gone, the next wait says so too.
        eventcount::Calls::read(&self.opened().count).unwrap_or_default()
    }

    /// Waits past `count`. `None` when nothing happened in time.
    fn wait(&self, count: u64, ms: u64) -> Option<Woken> {
        let until = match Deadline::after(ms * 1_000_000) {
            Ok(d) => d.counts(),
            Err(e) => panic!("no clock: {e:?}"),
        };
        let r = eventcount::Calls::wait(&self.opened().count, count + 1, Some(until));
        match wait_result(r) {
            Ok(_) => Some(Woken::Advanced),
            Err(WaitError::TimedOut) => None,
            Err(_) => Some(Woken::Gone),
        }
    }

    /// Takes the frames that came, has `f` look at each, and gives the slots
    /// back.
    fn receive(&mut self, mut f: impl FnMut(&[u8])) -> Result<(), Gone> {
        let mut back = [0; 32];
        let mut count = 0;
        // The slots of the first call go back with the second.
        for _ in 0..2 {
            let request = methods::receive::Request {
                give_back: Seq::Slice(&back[..count]),
                unknown_: Unknown::default(),
            };
            let reply = self.client.receive(&opts(), request);
            let reply = reply.map_err(|e| Gone::from(&e))?;
            let Some(o) = &self.opened else {
                panic!("the link isn't open");
            };
            let mut next = [0; 32];
            count = 0;
            for frame in reply.frames.iter() {
                assert!(frame.slot < o.receive_slots, "{frame:?}");
                let mut octets = [0; SLOT as usize];
                let octets = &mut octets[..usize::from(frame.length)];
                assert!(o.frames.read(u64::from(frame.slot) * SLOT, octets));
                f(octets);
                next[count] = frame.slot;
                count += 1;
            }
            back = next;
        }
        let request = methods::receive::Request {
            give_back: Seq::Slice(&back[..count]),
            unknown_: Unknown::default(),
        };
        if count > 0 {
            let r = self.client.receive(&opts(), request);
            r.map_err(|e| Gone::from(&e))?;
        }
        Ok(())
    }

    fn send(&mut self, octets: &[u8]) -> Result<(), Gone> {
        let o = self.opened();
        let slot = o.receive_slots;
        assert!(o.frames.write(u64::from(slot) * SLOT, octets));
        let frame = [Frame {
            slot,
            length: octets.len() as u16,
        }];
        let request = methods::send::Request {
            frames: Seq::Slice(&frame),
            unknown_: Unknown::default(),
        };
        let sent = self.client.send(&opts(), request);
        assert_eq!(sent.map_err(|e| Gone::from(&e))?.taken, 1);
        // The slot comes back once the device is done with it.
        until("a frame to be sent", || {
            let unknown_ = Unknown::default();
            let r = self
                .client
                .sent(&opts(), methods::sent::Request { unknown_ });
            match r {
                Ok(r) => r.free.iter().any(|n| n == slot).then_some(Ok(())),
                Err(e) => Some(Err(Gone::from(&e))),
            }
        })
    }

    /// Asks who has the gateway's address until it is answered, and gives
    /// the try and the Ethernet address.
    pub fn ask(&mut self) -> Result<(u32, [u8; 6]), Gone> {
        let mut packet = [0; SHORTEST];
        let parts: [&[u8]; 9] = [
            &BROADCAST,
            &self.address,
            &ARP,
            // Ethernet, IPv4, and the lengths of their addresses.
            &[0, 1, 8, 0, 6, 4],
            &REQUEST,
            &self.address,
            &GUEST,
            &[0; 6],
            &GATEWAY,
        ];
        let mut at = 0;
        for part in parts {
            packet[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        assert_eq!(at, PACKET);
        let me = self.address;
        for n in 1..=TRIES {
            let mut count = self.count();
            self.send(&packet)?;
            let start = now_ms();
            while let Some(ms) = TRY_MS.checked_sub(now_ms() - start) {
                let mut answer = None;
                self.receive(|f| {
                    let is = f.len() >= PACKET
                        && f[..6] == me
                        && f[12..14] == ARP
                        && f[20..22] == REPLY
                        && f[28..32] == GATEWAY;
                    if is {
                        answer = f[22..28].try_into().ok();
                    }
                })?;
                if let Some(a) = answer {
                    return Ok((n, a));
                }
                if self.wait(count, ms) == Some(Woken::Gone) {
                    return Err(Gone);
                }
                count = self.count();
            }
        }
        panic!("nobody has 10.0.2.2 in {TRIES} tries");
    }

    /// Waits, and only that, until the link is as `up` says.
    fn moves(&mut self, up: bool) -> Result<(), Gone> {
        let mut count = self.count();
        let (mut now, mut changes) = self.state()?;
        while now != up {
            assert_eq!(self.wait(count, LONG_MS), Some(Woken::Advanced));
            count = self.count();
            let more;
            (now, more) = self.state()?;
            changes += more;
        }
        assert!(changes > 0, "the link changed, and no change was counted");
        Ok(())
    }

    /// Only receives, until the driver's run is gone.
    fn idle(&mut self) {
        let start = now_ms();
        loop {
            let count = self.count();
            match self.wait(count, 1_000) {
                Some(Woken::Gone) => return,
                // It may be gone by now, or in the call.
                Some(Woken::Advanced) => {
                    let unknown_ = Unknown::default();
                    let request = methods::receive::Request {
                        give_back: Seq::Slice(&[]),
                        unknown_,
                    };
                    if self.client.receive(&opts(), request).is_err() {
                        return;
                    }
                }
                None => {}
            }
            assert!(now_ms() - start < LONG_MS, "the driver never ended");
        }
    }
}

/// The driver isn't started again before the client says that it may be.
fn sure<T>(r: Result<T, Gone>) -> T {
    match r {
        Ok(t) => t,
        Err(Gone) => panic!("the driver is gone"),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("link"));
    let mut l = until("the driver", || Link::bind(&mut b));
    let request = methods::receive::Request {
        give_back: Seq::Slice(&[]),
        unknown_: Unknown::default(),
    };
    match l.client.receive(&opts(), request) {
        Err(e) if matches!(e.app(), Some(Error::NotOpen(_))) => {}
        r => panic!("a receive without an open: {r:?}"),
    }
    sure(l.open(p));
    let (n, a) = sure(l.ask());
    say!(p, "10.0.2.2 is at {a:02x?}, by the try {n}");
    say!(p, "the link may go down");
    sure(l.moves(false));
    say!(p, "the link went down");
    sure(l.moves(true));
    say!(p, "the link is up again");
    let (n, _) = sure(l.ask());
    say!(
        p,
        "10.0.2.2 answers again, by the try {n}; now it only receives"
    );
    l.idle();
    l.close(p);
    let start = now_ms();
    let mut l = until("the next run", || Link::bind(&mut b));
    sure(l.open(p));
    let (n, _) = sure(l.ask());
    let took = now_ms() - start;
    say!(
        p,
        "10.0.2.2 answers the next run, by the try {n}, after {took} ms"
    );
    stay()
}
