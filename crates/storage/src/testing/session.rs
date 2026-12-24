// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of a session with the driver, on a clock of its own. Anything
//! can happen at each request: the driver's run ends before or after it did
//! what was asked, another client opens the disk, or no answer comes.
//!
//! A touch of the buffer after it has gone panics, as the real process
//! faults.

use std::{
    cell::{Ref, RefCell, RefMut},
    collections::VecDeque,
    fmt,
    rc::Rc,
    vec::Vec,
};

use super::driver::{Driver, Said};
use crate::{
    calls::{CLOSES_MS, OPERATION_MS},
    disk::{BlockSession, Failed, Info, Opened, Serial},
};

/// What happens at one request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hit {
    /// The driver's run ends before the request reaches it.
    EndsBefore,
    /// The driver does what it was asked, and its run ends before it
    /// answers.
    EndsAfter,
    /// Another client opens the disk before.
    TakenOver,
    /// No answer comes before the limit. The driver does what it was asked
    /// all the same, or never gets to it.
    Silent {
        /// Whether it does it.
        does: bool,
    },
}

/// The driver, the time and what will happen.
pub struct World {
    /// The driver and its disk.
    pub driver: Driver,
    /// The time in milliseconds. Each request takes one.
    pub now: u64,
    /// What happens at the next requests, one each.
    pub hits: VecDeque<Option<Hit>>,
    /// Whether nothing answers any more.
    pub silent: bool,
    /// Whether the driver can't be bound to, and says so at once.
    pub refuses: bool,
    /// The requests that were made.
    pub asked: Vec<&'static str>,
    /// How many sessions ended, one way or another.
    pub ends: u64,
    /// The time that was spent waiting for no answer.
    pub waited: u64,
    /// The most requests that a test takes. More is a loop.
    pub most: usize,
    /// The number of the last session.
    last: u64,
    /// The driver's run.
    run: u64,
}

impl World {
    /// The driver's run ends, and with it the sessions and the buffer.
    pub fn restart(&mut self) {
        self.run += 1;
        self.ends += 1;
        self.driver.restart();
    }

    /// Another client opens the disk.
    pub fn take_over(&mut self) {
        self.last += 1;
        self.ends += 1;
        self.driver.open(self.last);
    }
}

/// The session (module docs). Clones have the same driver, so that a test
/// can look at it while the store has the disk.
#[derive(Clone)]
pub struct Session {
    world: Rc<RefCell<World>>,
    /// The session's number, and the run that it is with.
    who: Option<(u64, u64)>,
    limit: u64,
}

impl Session {
    /// One with this driver, which isn't bound yet.
    pub fn new(driver: Driver) -> Self {
        let world = World {
            driver,
            now: 0,
            hits: VecDeque::new(),
            silent: false,
            refuses: false,
            asked: Vec::new(),
            ends: 0,
            waited: 0,
            most: 100_000,
            last: 0,
            run: 0,
        };
        Self {
            world: Rc::new(RefCell::new(world)),
            who: None,
            limit: 0,
        }
    }

    /// The driver and all around it.
    pub fn world(&self) -> RefMut<'_, World> {
        self.world.borrow_mut()
    }

    /// The driver, to look at.
    pub fn driver(&self) -> Ref<'_, Driver> {
        Ref::map(self.world.borrow(), |w| &w.driver)
    }

    /// The limit of an operation in milliseconds.
    pub const LIMIT: u64 = OPERATION_MS - CLOSES_MS;

    /// One request: `f` is what the driver does, for this session.
    fn ask<R>(
        &mut self,
        name: &'static str,
        f: impl FnOnce(&mut World, u64) -> Result<R, Said>,
    ) -> Result<R, Failed> {
        let mut w = self.world.borrow_mut();
        w.asked.push(name);
        assert!(w.asked.len() < w.most, "too many requests: a loop?");
        w.now += 1;
        let hit = w.hits.pop_front().flatten();
        let hit = if w.silent {
            Some(Hit::Silent { does: false })
        } else {
            hit
        };
        match hit {
            Some(Hit::EndsBefore) => w.restart(),
            Some(Hit::TakenOver) => w.take_over(),
            _ => {}
        }
        // A bind is the only request with no session.
        let who = match self.who {
            None => 0,
            Some((who, run)) if run == w.run => who,
            Some(_) => return Err(Failed::Lost),
        };
        if hit == Some(Hit::Silent { does: false }) {
            return Err(late(&mut w, self.limit));
        }
        let r = f(&mut w, who);
        match hit {
            Some(Hit::EndsAfter) => {
                w.restart();
                return Err(Failed::Lost);
            }
            Some(Hit::Silent { .. }) => return Err(late(&mut w, self.limit)),
            _ => {}
        }
        r.map_err(|said| match said {
            Said::OutOfRange => Failed::OutOfRange,
            Said::ReadOnly => Failed::ReadOnly,
            Said::NotOpen => Failed::Lost,
            Said::DeviceFailed { all } => Failed::Device { all },
        })
    }

    /// Whether the buffer that the session has mapped is there.
    fn has_buffer(&self) -> bool {
        let w = self.world.borrow();
        self.who
            .is_some_and(|(who, run)| run == w.run && w.driver.info(who).open)
    }
}

fn late(w: &mut World, limit: u64) -> Failed {
    w.ends += 1;
    w.waited += limit.saturating_sub(w.now);
    w.now = w.now.max(limit);
    Failed::Late
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Session({:?})", self.who)
    }
}

impl BlockSession for Session {
    fn begin(&mut self) {
        self.limit = self.world.borrow().now + Self::LIMIT;
    }

    fn connect(&mut self) -> Result<Opened, Failed> {
        self.who = None;
        let who = self.ask("bind", |w, _| {
            w.last += 1;
            Ok((!w.refuses).then_some((w.last, w.run)))
        })?;
        self.who = Some(who.ok_or(Failed::Lost)?);
        let buffer = self.ask("open", |w, who| Ok(w.driver.open(who)))?;
        let info = self.info()?;
        Ok(Opened { info, buffer })
    }

    fn info(&mut self) -> Result<Info, Failed> {
        self.ask("info", |w, who| Ok(w.driver.info(who)))
    }

    fn read(&mut self, sector: u64, sectors: u32) -> Result<(), Failed> {
        self.ask("read", |w, who| w.driver.read(who, sector, sectors, 0))
    }

    fn write(&mut self, sector: u64, sectors: u32) -> Result<(), Failed> {
        self.ask("write", |w, who| w.driver.write(who, sector, sectors, 0))
    }

    fn flush(&mut self) -> Result<(), Failed> {
        self.ask("flush", |w, who| w.driver.flush(who))
    }

    fn serial(&mut self) -> Result<Option<Serial>, Failed> {
        self.ask("serial", |w, _| w.driver.serial())
    }

    fn copy_out(&mut self, into: &mut [u8]) -> Result<(), Failed> {
        assert!(self.has_buffer(), "a fault: the buffer is gone");
        into.copy_from_slice(&self.world.borrow().driver.buffer[..into.len()]);
        Ok(())
    }

    fn copy_in(&mut self, from: &[u8]) -> Result<(), Failed> {
        assert!(self.has_buffer(), "a fault: the buffer is gone");
        self.world.borrow_mut().driver.buffer[..from.len()].copy_from_slice(from);
        Ok(())
    }
}
