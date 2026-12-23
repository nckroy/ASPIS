// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A disk as its client has it (`aspis.block`), and what the disk's tests
//! write on one.

use aspis_driver::{Process, limit, now_ms, opts, sleep_ms};
use aspis_interfaces::aspis::block::v1 as block;
use aspis_rt::kernel::Memory;
use aspis_rt::time;
use aspis_rt::window::Rw;
use aspis_session::{Binder, Rt, Session, Until, Want};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::{CallError, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Str, Unknown};

use block::errors::Error;
use block::methods;

pub const SECTOR: usize = block::consts::SECTOR_SIZE as usize;
/// The buffer that the driver gives.
pub const BUFFER: u32 = 256 << 10;

/// How often a test looks, and how long it waits for what must come.
const EVERY_MS: u64 = 50;
const WAIT_MS: u64 = 90_000;

pub type Failed<'a> = CallError<'a, Error<'a>>;

/// Why a request wasn't done, for a client that goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// The driver's run is gone, or the session no longer has the disk.
    Session,
    /// The disk failed.
    Disk,
}

impl Lost {
    /// Anything else is this test's own mistake.
    fn from(e: &Failed<'_>) -> Lost {
        match e.app() {
            None | Some(Error::NotOpen(_)) => Lost::Session,
            Some(Error::DeviceFailed(_)) => Lost::Disk,
            Some(other) => panic!("a request that the driver refused: {other:?}"),
        }
    }
}

/// How long a call may take that the driver answers at once.
const ANSWER_MS: u64 = 2_000;

/// A call that may take so long.
fn within(ms: u64) -> CallOptions {
    match time::Deadline::after(ms * 1_000_000) {
        Ok(d) => CallOptions::new(Until::At(d.counts()).deadline()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// Runs `f` every [`EVERY_MS`] until it gives something.
pub fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = now_ms();
    loop {
        if let Some(t) = f() {
            return t;
        }
        assert!(now_ms() - start < WAIT_MS, "waited in vain for {what}");
        sleep_ms(EVERY_MS);
    }
}

pub struct Disk<'c> {
    client: block::Client<Session<'c, Rt>>,
    /// The mapping of the buffer, after an `open`.
    buffer: Option<Rw>,
    pub sectors: u64,
    pub max_sectors: u32,
}

impl<'c> Disk<'c> {
    /// `None` when nobody serves it now. A grant that names groups is bound
    /// with the same ones.
    pub fn bind(binder: &mut Binder<'c, Rt>, groups: Option<&[Str<'_>]>) -> Option<Disk<'c>> {
        let want = Want {
            groups,
            ..Want::all(&block::META, "test-device")
        };
        let channel = binder.bind(&want, limit()).ok()?;
        let mut disk = Disk {
            client: block::Client { channel },
            buffer: None,
            sectors: 0,
            max_sectors: 0,
        };
        let i = disk.info().ok()?;
        assert!(!i.open, "a new session has the disk");
        (disk.sectors, disk.max_sectors) = (i.sectors, i.max_sectors);
        Some(disk)
    }

    fn info(&mut self) -> Result<methods::info::Reply<'_>, Failed<'_>> {
        let unknown_ = Unknown::default();
        let request = methods::info::Request { unknown_ };
        self.client.info(&within(ANSWER_MS), request)
    }

    /// Waits until the driver's run is gone, and the session with it. The next
    /// run says that it doesn't know the session. With no next run, nobody
    /// takes the call.
    pub fn gone(&mut self) {
        until("the session's end", || match self.info() {
            Ok(_) => None,
            Err(e) => match e.rpc() {
                Some(RpcError::SessionEnded(_) | RpcError::DeadlinePassed(_)) => Some(()),
                // A call that the old run took says something else.
                _ => None,
            },
        });
    }

    pub fn is_open(&mut self) -> bool {
        match self.info() {
            Ok(i) => i.open,
            Err(e) => panic!("info: {e:?}"),
        }
    }

    /// Opens the disk, and maps the buffer, which must be all zero.
    pub fn open(&mut self, p: &mut Process<'_, '_>) {
        if let Err(e) = self.try_open(p) {
            panic!("open: {e:?}");
        }
    }

    /// The same, for a client that goes on when the driver ends.
    pub fn try_open(&mut self, p: &mut Process<'_, '_>) -> Result<(), Lost> {
        let unknown_ = Unknown::default();
        let r = self
            .client
            .open(&opts(), methods::open::Request { unknown_ });
        let WithCaps { reply, mut caps } = r.map_err(|e| Lost::from(&e))?;
        assert_eq!(reply.size, BUFFER);
        let Some(slot) = caps.take(reply.buffer) else {
            panic!("an open without a buffer");
        };
        let pages = u64::from(BUFFER) / 4096;
        let memory = Memory::from(Slot(slot.address));
        let buffer = match Rw::map_in(p.addresses(pages), memory, 0) {
            Ok(b) => b,
            Err((_, e)) => panic!("can't map the buffer: {e:?}"),
        };
        let mut piece = [0; SECTOR];
        for at in (0..u64::from(BUFFER)).step_by(SECTOR) {
            assert!(buffer.read(at, &mut piece));
            assert!(piece == [0; SECTOR], "the buffer isn't zero at {at:#x}");
        }
        self.buffer = Some(buffer);
        Ok(())
    }

    fn buffer(&self) -> &Rw {
        match &self.buffer {
            Some(b) => b,
            None => panic!("no buffer"),
        }
    }

    pub fn read(&mut self, sector: u64, sectors: u32, offset: u32) -> Result<(), Failed<'_>> {
        self.read_within(&opts(), sector, sectors, offset)
    }

    /// A read that waits for so long, a next run of the driver included.
    pub fn long_read(&mut self, sector: u64, sectors: u32) -> Result<(), Failed<'_>> {
        self.read_within(&within(WAIT_MS), sector, sectors, 0)
    }

    fn read_within(
        &mut self,
        opts: &CallOptions,
        sector: u64,
        sectors: u32,
        offset: u32,
    ) -> Result<(), Failed<'_>> {
        let request = methods::read::Request {
            sector,
            sectors,
            offset,
            unknown_: Unknown::default(),
        };
        self.client.read(opts, request).map(drop)
    }

    pub fn write(&mut self, sector: u64, sectors: u32, offset: u32) -> Result<(), Failed<'_>> {
        let request = methods::write::Request {
            sector,
            sectors,
            offset,
            unknown_: Unknown::default(),
        };
        self.client.write(&opts(), request).map(drop)
    }

    pub fn flush(&mut self) {
        if let Err(e) = self.try_flush() {
            panic!("flush: {e:?}");
        }
    }

    pub fn try_flush(&mut self) -> Result<(), Lost> {
        let unknown_ = Unknown::default();
        let request = methods::flush::Request { unknown_ };
        let r = self.client.flush(&opts(), request);
        r.map(drop).map_err(|e| Lost::from(&e))
    }

    /// Fills the buffer at `offset` with the test's data for these sectors,
    /// and writes it in one request.
    pub fn try_put(
        &mut self,
        sector: u64,
        sectors: u32,
        offset: u32,
        seed: u64,
    ) -> Result<(), Lost> {
        // The buffer may be gone since the last call. It can still go while
        // it is filled, and then this process faults (`aspis.block`).
        self.info().map(drop).map_err(|e| Lost::from(&e))?;
        self.fill(sector, sectors, offset, seed);
        let r = self.write(sector, sectors, offset);
        r.map_err(|e| Lost::from(&e))
    }

    pub fn try_read(&mut self, sector: u64, sectors: u32, offset: u32) -> Result<(), Lost> {
        let r = self.read(sector, sectors, offset);
        r.map_err(|e| Lost::from(&e))
    }

    /// The serial number, and its length.
    pub fn serial(&mut self) -> Option<([u8; 20], usize)> {
        match self.try_serial() {
            Ok(s) => s,
            Err(e) => panic!("serial: {e:?}"),
        }
    }

    pub fn try_serial(&mut self) -> Result<Option<([u8; 20], usize)>, Lost> {
        let unknown_ = Unknown::default();
        let request = methods::serial::Request { unknown_ };
        let r = self.client.serial(&opts(), request);
        let r = r.map_err(|e| Lost::from(&e))?;
        Ok(r.serial.map(|serial| {
            let mut octets = [0; 20];
            octets[..serial.len()].copy_from_slice(&serial);
            (octets, serial.len())
        }))
    }

    /// The octets of one sector of the buffer.
    pub fn sector(&self, offset: u32) -> [u8; SECTOR] {
        let mut octets = [0; SECTOR];
        assert!(self.buffer().read(offset.into(), &mut octets));
        octets
    }

    /// Puts the test's data for these sectors in the buffer.
    fn fill(&self, sector: u64, sectors: u32, offset: u32, seed: u64) {
        for n in 0..sectors {
            let octets = data(sector + u64::from(n), seed);
            let at = offset + n * SECTOR as u32;
            assert!(self.buffer().write(at.into(), &octets));
        }
    }

    /// The same data must be in the buffer.
    pub fn holds(&self, sector: u64, sectors: u32, offset: u32, seed: u64) {
        for n in 0..sectors {
            let sector = sector + u64::from(n);
            let there = self.sector(offset + n * SECTOR as u32) == data(sector, seed);
            assert!(there, "sector {sector} has other data, seed {seed}");
        }
    }

    /// Writes the test's data to these sectors, in as many requests as it
    /// takes.
    pub fn put(&mut self, sector: u64, sectors: u32, offset: u32, seed: u64) {
        self.fill(sector, sectors, offset, seed);
        self.each(sector, sectors, offset, "write", Disk::write);
    }

    /// Reads these sectors, and looks for the test's data.
    pub fn check(&mut self, sector: u64, sectors: u32, offset: u32, seed: u64) {
        self.each(sector, sectors, offset, "read", Disk::read);
        self.holds(sector, sectors, offset, seed);
    }

    fn each(
        &mut self,
        sector: u64,
        sectors: u32,
        offset: u32,
        what: &str,
        call: for<'a> fn(&'a mut Disk<'c>, u64, u32, u32) -> Result<(), Failed<'a>>,
    ) {
        let most = self.max_sectors;
        let mut done = 0;
        while done < sectors {
            let n = most.min(sectors - done);
            let at = offset + done * SECTOR as u32;
            if let Err(e) = call(self, sector + u64::from(done), n, at) {
                panic!("a {what} of {n} at {sector} and {done}: {e:?}");
            }
            done += n;
        }
    }
}

/// What the tests write in a sector. No word of it is 0.
pub fn data(sector: u64, seed: u64) -> [u8; SECTOR] {
    let mut octets = [0; SECTOR];
    let mut word = (seed << 32 ^ sector).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for to in octets.as_chunks_mut::<8>().0 {
        word = word.wrapping_add(0x9e37_79b9_7f4a_7c15);
        *to = (word | 1).to_le_bytes();
    }
    octets
}
