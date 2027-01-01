// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Everything outside of the first thread's state, as
//! `aspis_process_manager::outside` has it: dm, the jobs, the spawn engine and the
//! programs themselves.

use core::mem::take;

use aspis_boot::env;
use aspis_call::accounts::Payer;
use aspis_call::grants::Groups;
use aspis_call::server::Issue;
use aspis_call::session::Object as Named;
use aspis_driver::{Calls, Log, now_ms};
use aspis_interfaces::aspis::lifecycle::v1::{self as lifecycle, methods};
use aspis_process_manager::ender::Work;
use aspis_process_manager::limits::{PROGRAMS, QUESTION, ROOM_BUDGET_US, ROOM_PERIOD_US, ROOMS};
use aspis_process_manager::outside::{
    How, Line, NoDm, NoPlace, NoRoom, NotStarted, Outside, Said, Tell, Wishes,
};
use aspis_process_manager::serve::Runs;
use aspis_process_manager::shares::{LIFECYCLE, LOG, PAD, PROGRAM_PRIORITY};
use aspis_rt::exit::{Ending, ending};
use aspis_rt::interfaces::{job::v1 as job, thread::v1 as thread};
use aspis_rt::kernel::{Endpoint, Job, Memory, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Piece;
use aspis_session::{Kernel, Rt, Session, Until};
use aspis_spawn::apart::Remains;
use aspis_spawn::{Begin, Executable, Process, Sched, Spawner, Start};
use idl_rt::channel::CallOptions;
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::dm::Dm;
use crate::faults::{Fault, badge};
use crate::jobs::{Making, PIECE_BITS, Places};
use crate::second::Second;
use crate::service::{MANAGER, Nobody, Tables};

/// How long the entropy service may take for a program's prefix.
const PREFIX_MS: u64 = 1_000;

/// What this process keeps of each room.
pub struct Kept {
    /// Who pays for the sessions of the room's programs, one after another.
    pub payer: Payer,
    /// The endpoint that its programs serve the lifecycle session at. Nothing of an
    /// older program is left there ([`World::is_back`]).
    pub endpoint: CSlot,
    /// Where the program's lifecycle session goes.
    pub lifecycle: CSlot,
    /// The program, until it was stopped.
    process: Option<Process>,
    /// What is left of it, until its job has ended.
    remains: Option<Remains>,
    /// Its session with this process still has to end.
    owes: bool,
}

impl Kept {
    pub fn new(payer: Payer, endpoint: CSlot, lifecycle: CSlot) -> Kept {
        Kept {
            payer,
            endpoint,
            lifecycle,
            process: None,
            remains: None,
            owes: false,
        }
    }
}

/// What this process is given once, for all programs.
pub struct Given {
    pub image: Memory,
    /// The shell in the image, or None if its digest is wrong.
    pub shell: Option<(u64, u64)>,
    pub log: CSlot,
    /// A thread of this process's, which may give the priority of a program.
    pub me: Thread,
}

pub struct World<'a> {
    pub caller: &'a Calls<'a>,
    pub log: Log,
    pub given: Given,
    pub dm: Dm<'a>,
    /// dm's eventcount is the waker's from now on.
    pub wakes: fn(CSlot, CSlot),
    pub bell: CSlot,
    pub places: Places,
    pub making: Making,
    pub second: Second,
    pub spawner: Spawner<'a>,
    pub random: aspis_random::Service<'a, Rt, ()>,
    pub rooms: [Kept; ROOMS],
    /// When the last login was over, for the log.
    pub over_at: Option<u64>,
    /// The run in each room, and when its start began, for the log.
    pub began: [(u64, u64); ROOMS],
}

/// For one call of the machine's. Without the server it can say the time and write
/// to the log, which is all that a program's `ready` needs.
pub struct Out<'o, 'a> {
    pub world: &'o mut World<'a>,
    pub server: Option<(&'o mut Tables<'a>, &'o mut Runs)>,
}

/// The log, for fixed lines alone.
struct Says<'l>(&'l Log);

impl Tell for Says<'_> {
    fn fixed(&self, line: aspis_log::Line, text: &'static str, numbers: &[aspis_log::Number]) {
        self.0.fixed(line, text, numbers);
    }
}

impl World<'_> {
    fn kept(&mut self, room: usize) -> &mut Kept {
        match self.rooms.get_mut(room) {
            Some(kept) => kept,
            None => panic!("there is no room {room}"),
        }
    }

    /// The program of this room was stopped. All that is quick is done here, and
    /// the rest once its job has ended.
    fn let_go(&mut self, room: usize) {
        let Some(process) = self.kept(room).process.take() else {
            return;
        };
        let (done, remains) = self.spawner.let_go(process);
        if done.is_err() {
            aspis_log::fixed!(self.log, ERROR, "room {}: a window or a slot is lost", room);
        }
        let kernel = self.caller.kernel;
        let kept = self.kept(room);
        kept.remains = Some(remains);
        kept.owes = true;
        // Nobody asks it anything any more.
        kernel.delete(kept.lifecycle);
    }

    /// The second thread has done this work.
    pub fn is_back(&mut self, work: Work) {
        match work {
            Work::Login(login) => self.making.has_cleared(login),
            Work::Program { room, .. } => {
                let kernel = self.caller.kernel;
                let kept = self.kept(room);
                let remains = kept.remains.take();
                kernel.delete(kept.lifecycle);
                let clean = kernel.revoke(kept.endpoint);
                let back = remains.is_none_or(|r| self.spawner.take_back(r).is_ok());
                if !clean || !back {
                    aspis_log::fixed!(self.log, ERROR, "room {}: a slot is lost", room);
                }
            }
        }
    }

    /// How the program of this message ended: its status, or None if it crashed.
    /// None at all if the message is of an older one.
    ///
    /// A bad end is logged in the words that the root server has for an entry's.
    pub fn status(&mut self, fault: Fault) -> Option<Option<i64>> {
        let process = self.rooms.get(fault.room)?.process.as_ref()?;
        if process.badge() != badge(fault.room, fault.run) {
            return None;
        }
        let run = fault.run;
        let Some((pc, esr)) = fault.at else {
            aspis_log::fixed!(
                self.log,
                WARNING,
                "ended program run {}: fault of its own",
                run
            );
            return Some(None);
        };
        let main = process.thread();
        let _ = thread::Calls::suspend(&main);
        let Ok(registers) = thread::Calls::read_registers(&main) else {
            return Some(None);
        };
        let [x0, x1, x2, ..] = registers.x;
        Some(match ending(pc, esr, registers.pc, [x0, x1, x2]) {
            Ending::Exit { status: 0, .. } => Some(0),
            Ending::Exit { status, .. } => {
                aspis_log::fixed!(
                    self.log,
                    WARNING,
                    "ended program run {}: exit status {}",
                    run,
                    status
                );
                Some(status as i64)
            }
            _ => {
                aspis_log::fixed!(
                    self.log,
                    WARNING,
                    "ended program run {}: fault with syndrome {} at {}",
                    run,
                    esr,
                    pc
                );
                None
            }
        })
    }

    /// A call on the lifecycle session of a room's program. It is over when this
    /// returns, whatever the program does.
    fn ask<R>(
        &mut self,
        room: usize,
        call: impl FnOnce(&mut lifecycle::Client<Session<'_, Rt>>, &CallOptions) -> Option<R>,
    ) -> Said {
        let caller = self.caller;
        let session = self.kept(room).lifecycle;
        let mut channel: Session<'_, Rt> = Session::borrowed(caller, session, lifecycle::MINOR);
        // A capability that comes all the same is the program's choice, and must
        // cost no time.
        channel.take_nothing();
        let wait = caller.timing.counts(QUESTION * 1_000_000);
        let until = Until::At(caller.kernel.now().saturating_add(wait));
        let opts = CallOptions::new(until.deadline());
        match call(&mut lifecycle::Client { channel }, &opts) {
            Some(_) => Said::Yes,
            None => Said::Nothing,
        }
    }

    /// Makes the program's job and the program. The pad is still the caller's.
    fn spawn(
        &mut self,
        (login, room, run): (usize, usize, u64),
        session: CSlot,
        pad: CSlot,
    ) -> Result<(), ()> {
        let (offset, len) = self.given.shell.ok_or(())?;
        let mut request_prefix = [0; 8];
        let by = self.random.within(PREFIX_MS);
        self.random
            .generate(&mut request_prefix, by)
            .map_err(drop)?;
        self.making
            .program(&self.places, login, room)
            .map_err(drop)?;
        let its = self.places.room(room);
        let own = Job::from(Slot(its.job.address));
        let begin = Begin {
            executable: Executable {
                object: self.given.image,
                offset,
                len,
            },
            job: own,
            memory: Piece {
                slot: its.memory.address,
                bits: PIECE_BITS,
            },
            caller_thread: self.given.me,
            memory_endpoint: None,
            manager_session: Some(Endpoint::from(Slot(session.address))),
            give_untyped: true,
            own_job: Some(own),
        };
        // A program reads the number of its run from there. It may come again after
        // so many: only the one here is never the same.
        let max = u64::from(env::MAX_RUN);
        let shown = ((run - 1) % max + 1) as u16;
        let mut page = [0; 64];
        let environment = env::compose(&mut page, "", shown, &[], core::iter::empty(), |_, _| {})
            .map_err(drop)?;
        let endpoint = self.kept(room).endpoint;
        let names = [
            (LOG, self.given.log.address),
            (PAD, pad.address),
            (LIFECYCLE, endpoint.address),
        ];
        let start = Start {
            priority: PROGRAM_PRIORITY,
            mcp: PROGRAM_PRIORITY,
            sc: Sched {
                // The place in the engine's list, which has one.
                core: 0,
                budget: ROOM_BUDGET_US,
                period: ROOM_PERIOD_US,
            },
            id: None,
            request_prefix,
        };
        let spawned = {
            self.spawner.set_next_badge(badge(room, run));
            let mut s = self.spawner.begin(begin).map_err(drop)?;
            s.add(&names).map_err(drop)?;
            s.environment(environment).map_err(drop)?;
            s.start(start).map_err(drop)?
        };
        self.kept(room).process = Some(spawned);
        Ok(())
    }
}

impl<'o, 'a> Out<'o, 'a> {
    fn server(&mut self) -> (&mut World<'a>, &mut Tables<'a>, &mut Runs) {
        match &mut self.server {
            Some((server, runs)) => (self.world, server, runs),
            None => panic!("a program is started or ended within a call"),
        }
    }

    /// Ends the sessions of the programs that were stopped.
    pub fn end_sessions(&mut self) {
        let (world, server, _) = self.server();
        for kept in world.rooms.iter_mut().filter(|k| k.owes) {
            let (core, port) = server.split();
            core.end_sessions_of(kept.payer, &mut Nobody, port);
            take(&mut kept.owes);
        }
    }
}

impl Outside for Out<'_, '_> {
    type Pad = CSlot;

    fn now(&self) -> u64 {
        now_ms()
    }

    fn begin(&mut self) -> Result<(), NoDm> {
        if let Some(points) = self.world.dm.begin()? {
            (self.world.wakes)(points, self.world.bell);
        }
        Ok(())
    }

    fn wishes(&mut self) -> Result<Wishes, NoDm> {
        self.world.dm.wishes()
    }

    fn place(&mut self, login: u64, place: usize, run: u64) -> Result<CSlot, NoPlace> {
        self.world.dm.place(login, place, run)
    }

    fn ended(&mut self, place: usize, run: u64, how: How, next: Option<u64>) -> Result<(), NoDm> {
        const { assert!(PROGRAMS < 256) };
        self.world.dm.ended(place, run, how, next)
    }

    fn make_login(&mut self, login: usize) -> Result<(), NoRoom> {
        self.world.making.login(&self.world.places, login)
    }

    fn add_room(&mut self, login: usize, room: usize) -> Result<(), NoRoom> {
        self.world.making.add_room(&self.world.places, login, room)
    }

    fn start(&mut self, login: usize, room: usize, run: u64, pad: CSlot) -> Result<(), NotStarted> {
        let began = now_ms();
        // The room's last program had the same account.
        self.end_sessions();
        let (world, server, runs) = self.server();
        if let Some(here) = world.began.get_mut(room) {
            *here = (run, began);
        }
        let kernel = world.caller.kernel;
        let payer = world.kept(room).payer;
        let issue = Issue {
            served: MANAGER,
            groups: Groups::All,
            object: Named::Unnamed,
            label: "program",
        };
        let (core, port) = server.split();
        let session = core.issue(payer, issue, port).ok().map(|s| s.cap);
        let started = session.ok_or(()).and_then(|session| {
            runs.open(room, run);
            world.spawn((login, room, run), session, pad)
        });
        // The program has copies of its own.
        for slot in [Some(pad), session].into_iter().flatten() {
            world.caller.space.discard(&kernel, slot);
        }
        started.map_err(|()| {
            runs.close(room);
            world.kept(room).owes = true;
            match world.given.shell {
                Some(_) => NotStarted::Refused,
                None => NotStarted::Damaged,
            }
        })
    }

    fn stop_program(&mut self, room: usize) {
        let (world, _, runs) = self.server();
        // If it isn't stopped here, the second thread's end of the job does it.
        let _ = job::Calls::stop(&world.places.program(room));
        runs.close(room);
        world.let_go(room);
    }

    fn stop_login(&mut self, login: usize) {
        let (world, _, runs) = self.server();
        let _ = job::Calls::stop(&world.places.of_login(login));
        for room in world.places.rooms_of(login) {
            runs.close(room);
            world.let_go(room);
        }
    }

    fn hand_over(&mut self, work: Work) {
        self.world.second.hand_over(&self.world.caller.kernel, work);
    }

    fn alive(&mut self, room: usize) -> Said {
        self.world.ask(room, |program, opts| {
            let unknown_ = Unknown::default();
            let request = methods::alive::Request { unknown_ };
            program.alive(opts, request).ok().map(drop)
        })
    }

    fn ask_stop(&mut self, room: usize) -> Said {
        self.world.ask(room, |program, opts| {
            let unknown_ = Unknown::default();
            let request = methods::stop::Request { unknown_ };
            program.stop(opts, request).ok().map(drop)
        })
    }

    fn line(&mut self, line: Line, number: u64) {
        if matches!(line, Line::LoginOver | Line::DmGone) {
            self.world.over_at = Some(now_ms());
        }
        line.tell(&Says(&self.world.log), number);
        #[cfg(aspis_test_build)]
        crate::held::said(line, number);
        let mut began = self.world.began.iter().filter(|(run, _)| *run == number);
        if line == Line::Ready
            && let Some((_, began)) = began.next()
        {
            let ms = now_ms().saturating_sub(*began);
            aspis_log::fixed!(
                self.world.log,
                INFO,
                "measured: program {} took {} ms to start",
                number,
                ms
            );
        }
    }
}
