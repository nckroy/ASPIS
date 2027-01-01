// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font disk ([`Disk`]), through the buffer that its driver lends. **It is
//! only read,** and the grant allows nothing else. A disk with another serial
//! number isn't touched.
//!
//! Each time it is opened anew, since somebody writes it outside of the node.

use aspis_driver::Process;
use aspis_fonts::disk::{Disk, SECTOR, SERIAL, Unread};
use aspis_interfaces::aspis::block::v1::{self as block, methods as m};
use aspis_rt::{
    kernel::Memory,
    slots::CSlot,
    window::{Area, Rw},
};
use aspis_session::{Binder, Caller, Kernel as _, Rt, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    kernel::Slot,
    view::{Str, Unknown},
};

/// The grant, by its name in the boot manifest.
const GRANT: &str = "disk";

const PAGE: u64 = 4096;
/// The most of the driver's buffer that is used.
const PAGES: u64 = 4;
const SECOND: u64 = 1_000_000_000;
/// How long the driver has to say that it is there: on a node without the disk
/// it never runs.
const BIND: u64 = 3 * SECOND;
/// How long it has for a call, which is longer than it ever takes.
const CALL: u64 = 20 * SECOND;

type Client<'a> = block::Client<Session<'a, Rt>>;

/// What the other thread gets for this.
pub struct Parts {
    grant: CSlot,
    area: Area,
}

impl Parts {
    /// None if the node's table has no such disk.
    pub fn new(p: &mut Process<'_, '_>) -> Option<Self> {
        p.start.cap(GRANT)?;
        Some(Self {
            grant: p.named(GRANT),
            area: p.addresses(PAGES),
        })
    }
}

pub struct Drive<'a> {
    caller: Caller<'a, Rt>,
    grant: Option<CSlot>,
    /// Where a buffer is mapped, while none is.
    area: Option<Area>,
    open: Option<Open<'a>>,
}

struct Open<'a> {
    client: Client<'a>,
    memory: CSlot,
    window: Rw,
    /// The most sectors that one request may be for.
    most: usize,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

impl<'a> Drive<'a> {
    pub fn new(caller: &Caller<'a, Rt>, parts: Option<Parts>) -> Self {
        let (grant, area) = match parts {
            Some(parts) => (Some(parts.grant), Some(parts.area)),
            None => (None, None),
        };
        Self {
            caller: caller.clone(),
            grant,
            area,
            open: None,
        }
    }

    fn within(&self, nanos: u64) -> Until {
        let counts = self.caller.timing.counts(nanos);
        Until::At(self.caller.kernel.now().saturating_add(counts))
    }

    /// Lets go of the buffer and the session.
    pub fn close(&mut self) {
        if let Some(open) = self.open.take() {
            self.area = open.window.unmap().ok();
            self.caller.space.discard(&self.caller.kernel, open.memory);
        }
    }

    #[inline(never)]
    fn bind(&self, grant: CSlot) -> Option<Client<'a>> {
        let want = Want {
            groups: Some(&[Str::Borrowed("read")]),
            ..Want::all(&block::META, "fonts")
        };
        let mut binder = Binder::new(&self.caller, grant);
        let bound = binder.bind(&want, self.within(BIND));
        bound.ok().map(|channel| block::Client { channel })
    }
}

impl Disk for Drive<'_> {
    fn begin(&mut self) -> Result<u64, Unread> {
        self.close();
        let grant = self.grant.ok_or(Unread::NoDisk)?;
        let mut client = self.bind(grant).ok_or(Unread::NoDisk)?;
        let options = CallOptions::new(self.within(CALL).deadline());
        let no = Unread::Unreadable;
        let its = client.serial(&options, m::serial::Request { unknown_: u() });
        // Another disk is none of this program's business.
        if its.map_err(|_| no)?.serial.as_deref() != Some(SERIAL.as_bytes()) {
            return Err(Unread::NoDisk);
        }
        let info = client.info(&options, m::info::Request { unknown_: u() });
        let (sectors, max) = match info {
            Ok(info) => (info.sectors, info.max_sectors),
            Err(_) => return Err(no),
        };
        let open = client.open(&options, m::open::Request { unknown_: u() });
        let WithCaps { reply, mut caps } = open.map_err(|_| no)?;
        let memory = caps.take(reply.buffer).ok_or(no)?;
        let (area, size) = (self.area.take(), u64::from(reply.size));
        let area = area.filter(|_| size >= PAGES * PAGE);
        let mapped = area.map(|area| Rw::map_in(area, Memory::from(Slot(memory.address)), 0));
        let window = match mapped {
            Some(Ok(window)) => window,
            other => {
                if let Some(Err((area, _))) = other {
                    self.area = Some(area);
                }
                self.caller.space.discard(&self.caller.kernel, memory);
                return Err(no);
            }
        };
        let most = (PAGES * PAGE) as usize / SECTOR;
        self.open = Some(Open {
            client,
            memory,
            window,
            most: most.min(max as usize).max(1),
        });
        Ok(sectors.saturating_mul(SECTOR as u64))
    }

    fn read(&mut self, mut sector: u64, into: &mut [u8]) -> Result<(), Unread> {
        let until = self.within(CALL);
        let open = self.open.as_mut().ok_or(Unread::Unreadable)?;
        for part in into.chunks_mut(open.most * SECTOR) {
            let sectors = (part.len() / SECTOR) as u32;
            let request = m::read::Request {
                sector,
                sectors,
                offset: 0,
                unknown_: u(),
            };
            let options = CallOptions::new(until.deadline());
            let done = open.client.read(&options, request);
            done.map_err(|_| Unread::Unreadable)?;
            if !open.window.read(0, part) {
                return Err(Unread::Unreadable);
            }
            sector += u64::from(sectors);
        }
        Ok(())
    }
}
