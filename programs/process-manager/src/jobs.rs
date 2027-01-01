// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The jobs of the programs, and the memory that they are made of.
//!
//! ```text
//! programs' job, the root server's        -> a login's job        -> a program's job
//!   its piece: `Room::piece_of_all`       -> `Room::piece`        -> `Room::memory`
//!              `Room::record_of_all`      -> `Room::record`, for the job's record
//!              `Login::record`, for the login's job's record
//! ```
//!
//! A job's record is its parent's memory, and so is what its piece is made from.
//! So each room has both twice: what the programs' job gives the login's, and what
//! that one gives the program's.
//!
//! **The first thread makes jobs and the second ends them.** Both have the slots,
//! and a room or a login is either's at any time, never both's: that is
//! `aspis_process_manager::machine`'s.
//!
//! **After the end of a job,** what its memory was made from is revoked. So nothing
//! that came from it is in any slot, and the next job can use it.

use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

use aspis_boot::programs::{PROGRAMS_JOB, PROGRAMS_MEMORY};
use aspis_driver::Process;
use aspis_process_manager::ender::{Ends, Tried, Work};
use aspis_process_manager::limits::{
    LOGINS, PROGRAMS, ROOM_BUDGET_US, ROOM_PAGES, ROOM_PERIOD_US, ROOMS,
};
use aspis_process_manager::outside::NoRoom;
use aspis_rt::interfaces::job::v1::{self as job, types::Unit};
use aspis_rt::kernel::Job;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::{Object, Pool};
use aspis_session::{Kernel, Rt};
use idl_rt::kernel::Slot;

const PAGE: u64 = 4096;
/// The piece of a program, 64 KiB: its table of capabilities, its address space,
/// its threads, and what it makes itself.
pub const PIECE_BITS: u8 = 16;
/// The untyped memory for the record of a job, the least that holds one.
const RECORD_BITS: u8 = 12;

const fn pages(bits: u8) -> u64 {
    (1 << bits) / PAGE
}

/// What a program's job may hold at most, its piece included.
const PROGRAM_PAGES: u64 = ROOM_PAGES + pages(PIECE_BITS);
/// The same for a login's, with the records of its programs' jobs.
const LOGIN_PAGES: u64 = PROGRAMS as u64 * (PROGRAM_PAGES + pages(RECORD_BITS));

/// The slots of a room.
#[derive(Clone, Copy)]
pub struct Room {
    piece_of_all: CSlot,
    record_of_all: CSlot,
    piece: CSlot,
    record: CSlot,
    /// The program's job and its piece, which the spawn engine gets.
    pub job: CSlot,
    pub memory: CSlot,
}

#[derive(Clone, Copy)]
struct Login {
    record: CSlot,
    job: CSlot,
}

/// All slots, and the programs' job.
#[derive(Clone, Copy)]
pub struct Places {
    all: Job,
    /// The core that it has a share of, which is the programs'.
    core: u64,
    rooms: [Room; ROOMS],
    logins: [Login; LOGINS],
}

/// Which login's job has a room's memory, plus one. 0 if none has it.
static IN: [AtomicU8; ROOMS] = [const { AtomicU8::new(0) }; ROOMS];

fn of(nth: usize) -> impl Iterator<Item = (usize, &'static AtomicU8)> {
    let rooms = IN.iter().enumerate();
    rooms.filter(move |(_, its)| usize::from(its.load(Relaxed)) == nth + 1)
}

impl Places {
    /// Cuts the piece of the programs' job up. A run finds it whole.
    pub fn make(p: &mut Process<'_, '_>) -> Places {
        let all = Job::from(Slot(p.named(PROGRAMS_JOB).address));
        let info = match job::Calls::info(&all) {
            Ok(info) => info.details,
            Err(e) => panic!("the programs' job says nothing: {e:?}"),
        };
        let mut shares = (0..).zip(info.shares).filter(|(_, s)| s.period > 0);
        let Some((core, _)) = shares.next() else {
            panic!("the programs have no share of a core");
        };
        let from = p.named(PROGRAMS_MEMORY).address;
        let mut pool = Pool::<1>::new();
        // Its pages are reserved, and it is a power of two.
        let bits = (info.piece_reserved * PAGE).ilog2() as u8;
        assert!(pool.add(from, bits, false), "no piece for programs");
        let mut cut = |bits| {
            let slot = p.slot();
            match pool.retype(Object::Untyped(bits), 1, &slot) {
                Ok(_) => slot,
                Err(e) => panic!("the programs' piece is too small: {e:?}"),
            }
        };
        // The largest first, so that none is padded.
        let pieces = [(); ROOMS].map(|()| cut(PIECE_BITS));
        let records = [(); ROOMS].map(|()| cut(RECORD_BITS));
        let logins = [(); LOGINS].map(|()| cut(RECORD_BITS));
        let mut pieces = pieces.into_iter().zip(records);
        Places {
            all,
            core,
            rooms: core::array::from_fn(|_| {
                let Some((piece_of_all, record_of_all)) = pieces.next() else {
                    panic!("a room without memory");
                };
                Room {
                    piece_of_all,
                    record_of_all,
                    piece: p.slot(),
                    record: p.slot(),
                    job: p.slot(),
                    memory: p.slot(),
                }
            }),
            logins: logins.map(|record| Login {
                record,
                job: p.slot(),
            }),
        }
    }

    pub fn room(&self, room: usize) -> &Room {
        match self.rooms.get(room) {
            Some(room) => room,
            None => panic!("there is no room {room}"),
        }
    }

    fn login(&self, login: usize) -> &Login {
        match self.logins.get(login) {
            Some(login) => login,
            None => panic!("there is no login {login}"),
        }
    }

    /// The job of a room's program.
    pub fn program(&self, room: usize) -> Job {
        Job::from(Slot(self.room(room).job.address))
    }

    /// The job of a login.
    pub fn of_login(&self, login: usize) -> Job {
        Job::from(Slot(self.login(login).job.address))
    }

    /// The rooms that are in a login's job. No program of another login is in one.
    pub fn rooms_of(&self, login: usize) -> impl Iterator<Item = usize> + use<> {
        of(login).map(|(room, _)| room)
    }

    /// What the second thread does with them.
    pub fn ends(&self, kernel: Rt) -> Ending {
        Ending {
            places: *self,
            kernel,
        }
    }
}

type Refused = job::errors::Error<'static>;
type Done = Result<(), idl_rt::error::CallError<'static, Refused>>;

/// What the first thread has done for each room that isn't a login's yet: the
/// number of steps of [`Making::add_room`].
#[derive(Default)]
pub struct Making {
    steps: [u8; ROOMS],
}

impl Making {
    /// Makes a login's job, with nothing in it.
    pub fn login(&mut self, places: &Places, login: usize) -> Result<(), NoRoom> {
        let Login { record, job } = *places.login(login);
        let made =
            job::Calls::make_child(&places.all, Slot(record.address), job.address, LOGIN_PAGES);
        made.map(drop).map_err(|_| NoRoom)
    }

    /// Gives a login's job a room: its share, its pages, its piece and the memory
    /// for a record. If a step is refused, the same call goes on there.
    pub fn add_room(&mut self, places: &Places, login: usize, room: usize) -> Result<(), NoRoom> {
        let (Some(its), Some(steps)) = (IN.get(room), self.steps.get_mut(room)) else {
            return Err(NoRoom);
        };
        let login_in = its.load(Relaxed);
        if login_in != 0 && usize::from(login_in) != login + 1 {
            // A login that ended had a part of it, and isn't cleared yet.
            return Err(NoRoom);
        }
        its.store(login as u8 + 1, Relaxed);
        let to = Slot(places.login(login).job.address);
        let Room {
            piece_of_all,
            record_of_all,
            piece,
            record,
            ..
        } = *places.room(room);
        let carve = |unit, amount, dest| -> Done {
            job::Calls::carve(&places.all, to, unit, amount, dest).map(drop)
        };
        while *steps < 4 {
            let done = match *steps {
                0 => {
                    let budget = of(login).count() as u64 * ROOM_BUDGET_US;
                    job::Calls::set_share(&places.all, to, places.core, budget, ROOM_PERIOD_US)
                }
                1 => carve(Unit::PAGES, ROOM_PAGES, 0),
                2 => carve(Unit::PIECE, piece_of_all.address, piece.address),
                _ => carve(Unit::PIECE, record_of_all.address, record.address),
            };
            done.map_err(|_| NoRoom)?;
            *steps += 1;
        }
        Ok(())
    }

    /// The job of a login is gone, and no room is in it any more.
    pub fn has_cleared(&mut self, login: usize) {
        for (room, its) in of(login) {
            if let Some(steps) = self.steps.get_mut(room) {
                *steps = 0;
            }
            its.store(0, Relaxed);
        }
    }

    /// Makes the job of a program in a room of this login's, with all that the room
    /// has.
    pub fn program(&self, places: &Places, login: usize, room: usize) -> Done {
        let of = places.of_login(login);
        let Room {
            piece,
            record,
            job,
            memory,
            ..
        } = *places.room(room);
        let it = Slot(job.address);
        job::Calls::make_child(&of, Slot(record.address), job.address, PROGRAM_PAGES)?;
        job::Calls::set_share(&of, it, places.core, ROOM_BUDGET_US, ROOM_PERIOD_US)?;
        job::Calls::carve(&of, it, Unit::PAGES, ROOM_PAGES, 0)?;
        job::Calls::carve(&of, it, Unit::PIECE, piece.address, memory.address).map(drop)
    }
}

/// The second thread's.
pub struct Ending {
    places: Places,
    kernel: Rt,
}

impl Ending {
    /// Ends the job in this slot, if there is one.
    fn ends(&self, slot: CSlot) -> bool {
        self.kernel.identify(slot).is_none()
            || job::Calls::end(&Job::from(Slot(slot.address))).is_ok()
    }

    fn take_back<const N: usize>(&self, all: [CSlot; N]) {
        for slot in all {
            assert!(self.kernel.revoke(slot), "memory of a job isn't taken back");
        }
    }
}

impl Ends for Ending {
    fn end(&mut self, work: Work) -> Tried {
        match work {
            Work::Program { room, .. } => {
                let room = *self.places.room(room);
                if !self.ends(room.job) {
                    return Tried::Refused;
                }
                self.take_back([room.piece, room.record]);
            }
            Work::Login(login) => {
                let Login { record, job } = *self.places.login(login);
                if !self.ends(job) {
                    return Tried::Refused;
                }
                for (room, _) in of(login) {
                    let room = self.places.room(room);
                    self.take_back([room.piece_of_all, room.record_of_all]);
                }
                self.take_back([record]);
            }
        }
        Tried::Gone
    }
}
