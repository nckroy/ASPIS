// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The model of the disk's driver as a server of `aspis.block/1`, and the
//! storage server's mapping of its buffer.

#![allow(dead_code)]

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    authorize::Objects,
    server::{Host, Service},
};
use aspis_interfaces::aspis::block::v1::{
    self as block,
    errors::{Error, detail},
    methods,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Thread, Window},
};
use aspis_storage::{
    calls::Buffers,
    testing::{Driver, Said, driver::BUFFER},
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Bytes, Unknown},
};

use crate::site::{Itself, no_streams};

const PAGES: usize = BUFFER / 4_096;

/// One run of the driver. The disk outlives it.
pub struct Block {
    k: Thread,
    pub driver: Rc<RefCell<Driver>>,
    buffer: Option<Window>,
    /// How long each request takes.
    takes: u64,
}

impl Block {
    pub fn new(k: &Thread, driver: Rc<RefCell<Driver>>, takes: u64) -> Block {
        driver.borrow_mut().restart();
        Block {
            k: k.clone(),
            driver,
            buffer: None,
            takes,
        }
    }

    /// Where the buffer's object is.
    fn memory(&self) -> CSlot {
        self.k.slot(8)
    }

    fn take_back(&mut self) {
        if self.buffer.take().is_some() {
            self.k.destroy(self.memory());
        }
    }

    fn passes(&self) {
        self.k.node().pass(self.takes);
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        // The run's memory goes with it, and every mapping of it.
        self.take_back();
    }
}

no_streams!(Block);

impl Service<CSlot> for Block {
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
        self.passes();
        block::dispatch(self, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

fn fail<'a>(e: Said) -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(match e {
        Said::OutOfRange => Error::OutOfRange(detail::OutOfRange { unknown_ }),
        Said::ReadOnly => Error::ReadOnly(detail::ReadOnly { unknown_ }),
        Said::NotOpen => Error::NotOpen(detail::NotOpen { unknown_ }),
        Said::DeviceFailed { all } => Error::DeviceFailed(detail::DeviceFailed { all, unknown_ }),
    })
}

impl block::Server for Block {
    type Cap = CSlot;

    fn info<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::info::Request<'a>,
    ) -> Answer<'a, methods::info::Reply<'a>> {
        let i = self.driver.borrow().info(cx.badge);
        Ok(methods::info::Reply {
            sectors: i.sectors,
            max_sectors: i.max_sectors,
            read_only: i.read_only,
            open: i.open,
            unknown_: Unknown::default(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::open::Request<'a>,
    ) -> Answer<'a, methods::open::Reply<'a, CapArg<'a, CSlot>>> {
        self.take_back();
        let at = self.memory();
        self.k.memory(at, PAGES);
        self.buffer = self.k.map(at, 0, PAGES as u64, true);
        let size = self.driver.borrow_mut().open(cx.badge);
        Ok(methods::open::Reply {
            buffer: CapArg::Share(Box::leak(Box::new(at))),
            size,
            unknown_: Unknown::default(),
        })
    }

    fn read<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::read::Request<'a>,
    ) -> Answer<'a, methods::read::Reply<'a>> {
        let mut d = self.driver.borrow_mut();
        d.read(cx.badge, req.sector, req.sectors, req.offset)
            .map_err(fail)?;
        let at = req.offset as usize;
        let octets = &d.buffer[at..at + req.sectors as usize * 512];
        let window = self.buffer.as_ref().expect("it is open");
        assert!(self.k.write(window, at as u64, octets));
        let unknown_ = Unknown::default();
        Ok(methods::read::Reply { unknown_ })
    }

    fn write<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::write::Request<'a>,
    ) -> Answer<'a, methods::write::Reply<'a>> {
        let mut d = self.driver.borrow_mut();
        let at = req.offset as usize;
        if let Some(w) = &self.buffer {
            let end = (at + req.sectors as usize * 512).min(BUFFER);
            assert!(w.read(at as u64, &mut d.buffer[at..end]));
        }
        let r = d.write(cx.badge, req.sector, req.sectors, req.offset);
        let unknown_ = Unknown::default();
        r.map(|()| methods::write::Reply { unknown_ }).map_err(fail)
    }

    fn flush<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::flush::Request<'a>,
    ) -> Answer<'a, methods::flush::Reply<'a>> {
        let r = self.driver.borrow_mut().flush(cx.badge);
        let unknown_ = Unknown::default();
        r.map(|()| methods::flush::Reply { unknown_ }).map_err(fail)
    }

    fn serial<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::serial::Request<'a>,
    ) -> Answer<'a, methods::serial::Reply<'a>> {
        let serial = self.driver.borrow_mut().serial().map_err(fail)?;
        Ok(methods::serial::Reply {
            serial: serial.map(|s| Bytes::Borrowed(Box::leak(Box::from(s.as_slice())))),
            unknown_: Unknown::default(),
        })
    }
}

/// Mappings in the storage server's process. One that is gone is a fault.
#[derive(Debug)]
pub struct Maps {
    pub k: ThreadHandle,
    /// Whether the kernel refuses the next map.
    pub refuses: Rc<RefCell<bool>>,
}

/// A thread, with a `Debug` that says nothing.
#[derive(Clone)]
pub struct ThreadHandle(pub Thread);

impl std::fmt::Debug for ThreadHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a thread")
    }
}

impl Buffers for Maps {
    type Buffer = Window;

    fn map(&mut self, memory: CSlot) -> Option<Window> {
        if self.refuses.replace(false) {
            return None;
        }
        self.k.0.map(memory, 0, 1, true)
    }

    fn copy_out(&mut self, buffer: &Window, into: &mut [u8]) -> bool {
        assert!(buffer.is_there(), "a fault: the buffer is gone");
        buffer.read(0, into)
    }

    fn copy_in(&mut self, buffer: &Window, from: &[u8]) -> bool {
        assert!(buffer.is_there(), "a fault: the buffer is gone");
        self.k.0.write(buffer, 0, from)
    }

    fn unmap(&mut self, buffer: Window) {
        if buffer.is_there() {
            self.k.0.unmap(&buffer);
        }
    }
}
