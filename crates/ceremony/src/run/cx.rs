// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What every step uses: the limits, calls that are asked again when their
//! answer was lost, waits, and the disk.

use alloc::{format, vec::Vec};
use core::fmt;

use aspis_time::Date;
use aspis_x509::{EnterpriseNumber, UnixTime};

use super::{
    end::{Awaited, Service, Stop},
    limits::{Limits, TRIES},
};
use crate::{
    disk::{self, Area, Body, Disk, DiskError},
    questions::Row,
    world::{
        AuthzStatus, DriveError, KeyStatus, Lost, NowError, Point, Problem, SECOND, Shown, Time,
        World,
    },
};

/// The world with the run's limits.
pub(super) struct Cx<'a, W: World> {
    pub w: &'a mut W,
    pub limits: &'a Limits,
    pub number: EnterpriseNumber,
    /// When the run must be over.
    pub deadline: Time,
}

impl<W: World> Cx<'_, W> {
    /// Writes one line.
    pub fn log(&mut self, line: fmt::Arguments<'_>) {
        self.w.line(&format!("ceremony: {line}"));
    }

    /// The end of something that begins now and may take `limit`. It is never
    /// after the run's.
    pub fn until(&mut self, limit: u64) -> Result<Time, Stop> {
        let now = self.w.now();
        if now >= self.deadline {
            return Err(Stop::Deadline);
        }
        Ok(now.after(limit).min(self.deadline))
    }

    /// The end of one call that is made before `until`. There is always some
    /// time for it, or it is `late`.
    pub fn call_until(&mut self, until: Time, late: Stop) -> Result<Time, Stop> {
        let end = self.until(self.limits.call)?.min(until);
        if self.w.now() >= end {
            return Err(late);
        }
        Ok(end)
    }

    /// One call that does no harm when it is made twice. If its answer was
    /// lost it is made again, 3 times in all, within one call's limit.
    pub fn call<T, E: Lost>(
        &mut self,
        service: Service,
        call: impl FnMut(&mut W, Time) -> Result<T, E>,
    ) -> Result<Result<T, E>, Stop> {
        let until = self.until(self.limits.call)?;
        self.call_before(service, until, call)
    }

    /// The same, before a moment that is given.
    pub fn call_before<T, E: Lost>(
        &mut self,
        service: Service,
        until: Time,
        mut call: impl FnMut(&mut W, Time) -> Result<T, E>,
    ) -> Result<Result<T, E>, Stop> {
        let silent = Stop::Silent(service);
        for _ in 0..TRIES {
            let end = self.call_until(until, silent.clone())?;
            match call(self.w, end) {
                // Perhaps it is starting again.
                Err(e) if e.is_lost() => self.pause(service.point(), until),
                done => return Ok(done),
            }
        }
        Err(silent)
    }

    /// Lets some time pass before something is tried again. It returns early
    /// if the service says something new.
    pub fn rest(&mut self, point: Point) {
        let seen = self.w.count(point);
        let end = self.w.now().after(self.limits.wake).min(self.deadline);
        if self.w.now() < end {
            self.w.wait(point, seen, end);
        }
    }

    /// Lets a second pass.
    fn pause(&mut self, point: Point, until: Time) {
        let end = self.w.now().after(SECOND.min(self.limits.wake)).min(until);
        self.w.wait(point, u64::MAX, end);
    }

    /// Looks until there is something, and waits for the service's eventcount
    /// between two looks. **The count is read before the look,** so no change
    /// is missed. None once it is `until`, though it looks once at least.
    pub fn wait<T>(
        &mut self,
        point: Point,
        until: Time,
        mut look: impl FnMut(&mut Self) -> Result<Option<T>, Stop>,
    ) -> Result<Option<T>, Stop> {
        loop {
            let seen = self.w.count(point);
            if let Some(found) = look(self)? {
                return Ok(Some(found));
            }
            let now = self.w.now();
            let end = now.after(self.limits.wake).min(until);
            if now < end {
                self.w.wait(point, seen, end);
            }
            if self.w.now() >= self.deadline {
                return Err(Stop::Deadline);
            }
            if self.w.now() >= until {
                return Ok(None);
            }
        }
    }

    // ---- What several steps ask -----------------------------------------

    pub fn key_status(&mut self) -> Result<KeyStatus, Stop> {
        let status = self.call(Service::Keys, |w, until| w.status(until))?;
        status.map_err(|_| Stop::Silent(Service::Keys))
    }

    pub fn rows(&mut self) -> Result<Vec<Row>, Stop> {
        let rows = self.call(Service::Keys, |w, until| w.list(until))?;
        rows.map_err(|_| Stop::Silent(Service::Keys))
    }

    pub fn authz_status(&mut self) -> Result<AuthzStatus, Stop> {
        let status = self.call(Service::Authz, |w, until| w.authz_status(until))?;
        status.map_err(|_| Stop::Silent(Service::Authz))
    }

    /// What the clock shows. **If public time servers agree on another time,
    /// the run ends here,** whoever asked and whatever for.
    pub fn clock(&mut self) -> Result<Shown, Stop> {
        let shown = self.call(Service::Time, |w, until| w.clock(until))?;
        let shown = shown.map_err(|_| Stop::Silent(Service::Time))?;
        if shown.problem == Some(Problem::NetworkDiffers) {
            return Err(Stop::NetworkDiffers);
        }
        Ok(shown)
    }

    /// The date, for a certificate.
    pub fn date(&mut self) -> Result<Date, Stop> {
        let until = self.until(self.limits.call)?;
        let date = self.wait(Point::Time, until, |cx| {
            let date = cx.call_before(Service::Time, until, |w, until| w.date(until))?;
            match date {
                Ok(date) => Ok(Some(date)),
                Err(NowError::NoTime | NowError::NoAnswer) => {
                    // There may be a reason that no wait helps with.
                    cx.clock()?;
                    Ok(None)
                }
            }
        })?;
        date.ok_or(Stop::Late(Awaited::Date))
    }

    pub fn unix_time(&mut self) -> Result<UnixTime, Stop> {
        let date = self.date()?;
        UnixTime::new(date.seconds()).map_err(|e| Stop::Certificate(e.into()))
    }

    // ---- The disk --------------------------------------------------------

    /// The disk, for as long as one call may take.
    pub fn drive(&mut self) -> Result<Sectors<'_, W>, Stop> {
        let until = self.until(self.limits.call)?;
        Ok(Sectors { w: self.w, until })
    }

    /// Reads an area. What is wrong with it is the inner error. All of it has
    /// one call's limit.
    pub fn read(
        &mut self,
        area: Area,
    ) -> Result<Result<Option<Body>, DiskError<DriveError>>, Stop> {
        Ok(disk::read(&mut self.drive()?, area))
    }

    pub fn write(
        &mut self,
        area: Area,
        body: &Body,
    ) -> Result<Result<(), DiskError<DriveError>>, Stop> {
        Ok(disk::write(&mut self.drive()?, area, body))
    }

    pub fn digest(&mut self, area: Area) -> Result<Option<[u8; 32]>, Stop> {
        disk::digest(&mut self.drive()?, area).map_err(|_| Stop::Silent(Service::Disk))
    }

    pub fn flush(&mut self) -> Result<Result<(), DriveError>, Stop> {
        let until = self.until(self.limits.call)?;
        Ok(self.w.flush(until))
    }

    pub fn open_again(&mut self) -> Result<Result<(), DriveError>, Stop> {
        let until = self.until(self.limits.call)?;
        Ok(self.w.open_again(until))
    }
}

/// The disk, with the time by which its calls must return.
pub(super) struct Sectors<'a, W> {
    w: &'a mut W,
    until: Time,
}

impl<W: World> Disk for Sectors<'_, W> {
    type Error = DriveError;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), DriveError> {
        self.w.read_sectors(first, to, self.until)
    }

    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), DriveError> {
        self.w.write_sectors(first, from, self.until)
    }
}
