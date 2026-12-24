// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Program`], what `network-time` does in its one thread (ADR 0088, rule
//! 11).
//!
//! **A turn never waits for the network.** It binds what is gone, lets the
//! round go on as far as it can, and says what to wait on ([`Wait`]). It
//! makes calls to servers of the node, each with a limit of [`CALL`], and
//! all of a turn end [`TURN`] after its start. A call past that fails, and
//! its server counts as gone. Only the entropy service has [`SEED_MS`]
//! of its own, and the close of a session that is dropped has a second.
//!
//! **A wait has an end.** A thread can wait on one eventcount at a time, and
//! there are several. So it waits on the one that matters most, and looks at
//! the others after [`LOOK_ASKING`] in a round, and after [`LOOK_IDLE`]
//! between two. It never waits less than [`LEAST_WAIT`] unless something
//! came, so nothing makes it go round without a pause.
//!
//! [`SEED_MS`]: crate::SEED_MS

use core::net::Ipv6Addr;

use aspis_interfaces::aspis::time::control::v1::types::NetworkState;
use aspis_nts::round::{Asker, NoWay, Note, Outside, TimeService};
use aspis_public_cert::servers::{SERVERS, Server};
use aspis_random::Page;
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, kernel::WaitError};
use aspis_time::{Date, SECOND};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::dice::Dice;
use crate::log::Line;
use crate::machine::Machine;
use crate::network::Network;
use crate::tls::{Connection, SEED_LEN};

/// How long one call of the network's server or the time service may take,
/// in nanoseconds.
pub const CALL: u64 = 5 * SECOND;
/// How long all calls of one turn may take together, but for those that the
/// module docs name.
pub const TURN: u64 = 15 * SECOND;
/// How often a round looks at what it doesn't wait on.
pub const LOOK_ASKING: u64 = SECOND;
/// The same between two rounds.
pub const LOOK_IDLE: u64 = 5 * SECOND;
/// The shortest wait.
pub const LEAST_WAIT: u64 = SECOND / 1_000;

/// Who is asked for the time: the setting `servers`
/// (`grammars/time-settings.abnf`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// The servers of the list.
    Listed,
    /// Nobody: `servers=none`.
    Nobody,
}

impl Asked {
    /// Reads the setting's value. None if it isn't known: then the program
    /// goes on without it, as with each setting (ADR 0089, rule 16). **It
    /// can't name a server,** since the list is code.
    pub fn parse(value: &[u8]) -> Option<Asked> {
        (value == b"none").then_some(Asked::Nobody)
    }
}

/// The bind grants, which stay the caller's.
#[derive(Clone, Copy, Debug)]
pub struct Grants {
    /// `aspis.net.udp/1`, group `use`, with the role for the time's
    /// datagrams.
    pub datagrams: CSlot,
    /// The same with the role for its TCP segments.
    pub segments: CSlot,
    /// `aspis.time/1`, group `read`.
    pub time: CSlot,
    /// `aspis.time.control/1`, group `network`.
    pub control: CSlot,
    /// `aspis.entropy/1`, group `draw`.
    pub entropy: CSlot,
}

/// What the program is made of.
pub struct Parts<'a, K, M, P> {
    /// The thread that makes the calls.
    pub caller: Caller<'a, K>,
    /// Its servers.
    pub grants: Grants,
    /// Its process.
    pub machine: M,
    /// Where the entropy service's page is mapped.
    pub page: P,
    /// When the image was built, before which no date is.
    pub build: Date,
    /// The setting `servers`, if there is one.
    pub servers: Option<&'a [u8]>,
}

/// What to wait for before the next turn.
#[derive(Clone, Copy, Debug)]
pub struct Wait {
    /// An eventcount, and the count that ends the wait.
    pub on: Option<(CSlot, u64)>,
    /// The end of the wait in any case, as a value of the node's count.
    pub until: u64,
}

/// All that is outside the round but the time service.
struct World<'a, K: Kernel, M: Machine, P: Page> {
    network: Network<'a, K, M>,
    dice: Dice<'a, K, P>,
    machine: M,
    servers: &'a [Server<'a>],
    /// The end of the turn, as a count.
    limit: u64,
    /// Whether the log has it that there are no random numbers.
    dry: bool,
}

/// The program (module docs).
pub struct Program<'a, K: Kernel, M: Machine, P: Page> {
    world: World<'a, K, M, P>,
    clock: Clock<'a, K>,
    /// None: nobody is asked.
    asker: Option<Asker<'a, Connection>>,
    /// What the log last had of the two sessions.
    network: Option<bool>,
    time: Option<bool>,
}

impl<K: Kernel, M: Machine, P: Page> World<'_, K, M, P> {
    fn count(&self) -> u64 {
        self.network.caller.kernel.now()
    }

    /// When a call that is made now must be answered, as a count.
    fn by(&self) -> u64 {
        let call = self.network.caller.timing.counts(CALL);
        self.count().saturating_add(call).min(self.limit)
    }
}

/// **After a restore nothing more goes out.** Whoever asks isn't told: a
/// packet can be lost at any time. The program then ends the round.
impl<K: Kernel, M: Machine, P: Page> Outside for World<'_, K, M, P> {
    type Tls = Connection;

    fn now(&mut self) -> u64 {
        self.network.caller.timing.nanoseconds(self.count())
    }

    fn fresh(&mut self) -> bool {
        match self.dice.fresh() {
            Ok(()) => {
                if core::mem::take(&mut self.dry) {
                    self.machine.log(&Line::Random);
                }
                true
            }
            Err(e) => {
                if !core::mem::replace(&mut self.dry, true) {
                    self.machine.log(&Line::NoRandom(e));
                }
                false
            }
        }
    }

    fn random(&mut self, out: &mut [u8]) {
        self.dice.fill(out);
    }

    fn changes(&mut self) -> u64 {
        self.network.changes()
    }

    fn addressed(&mut self) -> bool {
        self.network.is_addressed()
    }

    fn name_server(&self, n: usize) -> Option<Ipv6Addr> {
        self.network.name_server(n)
    }

    fn open_datagrams(&mut self) -> Result<(), NoWay> {
        let by = self.by();
        self.network.open_datagrams(&mut self.machine, by)
    }

    fn send_datagram(&mut self, to: Ipv6Addr, port: u16, data: &[u8]) -> Result<(), NoWay> {
        if self.dice.is_stale() {
            return Ok(());
        }
        let by = self.by();
        let to = (to, port);
        self.network.send_datagram(to, data, &mut self.machine, by)
    }

    fn receive_datagram(&mut self, into: &mut [u8]) -> Option<(Ipv6Addr, u16, usize)> {
        let by = self.by();
        self.network.receive_datagram(into, &mut self.machine, by)
    }

    fn open_segments(&mut self, to: Ipv6Addr) -> Result<(), NoWay> {
        let by = self.by();
        self.network.open_segments(to, &mut self.machine, by)
    }

    fn send_segment(&mut self, segment: &[u8]) -> Result<(), NoWay> {
        if self.dice.is_stale() {
            return Ok(());
        }
        let by = self.by();
        self.network.send_segment(segment, &mut self.machine, by)
    }

    fn receive_segment(&mut self, into: &mut [u8]) -> Option<usize> {
        let by = self.by();
        self.network.receive_segment(into, &mut self.machine, by)
    }

    fn tls(&mut self, server: &Server<'_>) -> Option<Connection> {
        let mut seed = Zeroizing::new([0; SEED_LEN]);
        self.dice.fill(&mut *seed);
        Connection::new(server, seed)
    }

    fn note(&mut self, note: Note) {
        self.machine.log(&Line::Round(note, self.servers));
    }
}

impl<'a, K: Kernel, M: Machine, P: Page> Program<'a, K, M, P> {
    /// The program with the list of servers of this image. It does nothing
    /// yet.
    pub fn new(parts: Parts<'a, K, M, P>) -> Self {
        Self::with(parts, &SERVERS)
    }

    /// The same with another list, for tests.
    pub fn with(parts: Parts<'a, K, M, P>, servers: &'a [Server<'a>]) -> Self {
        let Parts {
            caller,
            grants,
            mut machine,
            page,
            build,
            servers: setting,
        } = parts;
        let asked = match setting.map(Asked::parse) {
            None => Asked::Listed,
            Some(Some(asked)) => asked,
            Some(None) => {
                machine.log(&Line::BadSetting);
                Asked::Listed
            }
        };
        if asked == Asked::Nobody {
            machine.log(&Line::Off);
        }
        Program {
            world: World {
                network: Network::new(&caller, [grants.datagrams, grants.segments]),
                dice: Dice::new(&caller, grants.entropy, page),
                machine,
                servers,
                limit: 0,
                dry: false,
            },
            clock: Clock::new(&caller, [grants.time, grants.control]),
            asker: (asked == Asked::Listed).then(|| Asker::new(servers, build)),
            network: None,
            time: None,
        }
    }

    /// Whether a round runs.
    pub fn asks(&self) -> bool {
        self.asker.as_ref().is_some_and(Asker::asks)
    }

    /// Does what there is to do, and says what to wait for.
    pub fn turn(&mut self) -> Wait {
        let timing = self.world.network.caller.timing;
        let start = self.world.count();
        self.world.limit = start.saturating_add(timing.counts(TURN));
        self.clock.tend(self.world.limit);
        self.break_off();
        if self.asker.is_some() {
            let limit = self.world.limit;
            self.world.network.tend(&mut self.world.machine, limit);
            // It may have been lost in there.
            self.break_off();
        }
        let next = match &mut self.asker {
            Some(asker) => asker.step(&mut self.world, &mut self.clock),
            None => {
                // It is said once, and again to each new run of the service.
                if !self.clock.has_said() {
                    self.clock.trying(NetworkState::OFF);
                }
                // This looks whether the service is still there.
                self.clock.changes();
                u64::MAX
            }
        };
        let broken = self.break_off();
        self.report();
        let next = if broken { 0 } else { next };
        self.wait_for(next)
    }

    /// Ends the round if the machine was restored or a session with the
    /// network's server went. Whether it did.
    fn break_off(&mut self) -> bool {
        let lost = self.world.network.take_lost();
        let stale = self.world.dice.is_stale();
        let Some(asker) = &mut self.asker else {
            return false;
        };
        let asks = asker.asks();
        if stale {
            // A result that waits for the time service goes too.
            asker.break_off(&mut self.world, &mut self.clock);
        } else if lost && asks {
            asker.break_off(&mut self.world, &mut self.clock);
        }
        if stale && asks {
            self.world.machine.log(&Line::Restored);
        }
        asks && !asker.asks()
    }

    /// Says in the log which sessions went and came.
    fn report(&mut self) {
        let there = Some(self.clock.is_there());
        if self.time != there {
            self.time = there;
            let line = Line::Time(self.clock.is_there());
            self.world.machine.log(&line);
        }
        let there = self.asker.as_ref().map(|_| self.world.network.is_there());
        if self.network != there {
            self.network = there;
            let line = Line::Network(self.world.network.is_there());
            self.world.machine.log(&line);
        }
    }

    /// What to wait for, when the round's next moment is `next`.
    fn wait_for(&mut self, next: u64) -> Wait {
        let now = self.world.now();
        let asks = self.asks();
        let blocked = !self.world.network.is_addressed() || self.world.name_server(0).is_none();
        let clock = self.clock.moves();
        let on = if self.asker.is_none() {
            clock
        } else if asks {
            self.world.network.news()
        } else if blocked && self.world.network.is_there() {
            self.world.network.moves()
        } else {
            clock
        };
        let look = now.saturating_add(if asks { LOOK_ASKING } else { LOOK_IDLE });
        let network = self.world.network.due().filter(|_| self.asker.is_some());
        let dues = [Some(next), network, self.clock.due(), Some(look)];
        let until = dues.into_iter().flatten().min().unwrap_or(look);
        let least = now.saturating_add(LEAST_WAIT);
        let (on, until) = match on {
            Ok(on) => (on, until.max(least)),
            // Something may be there already.
            Err(()) => (None, least),
        };
        Wait {
            on,
            until: self.world.network.caller.timing.counts(until),
        }
    }

    /// Waits as [`Program::turn`] said. False when the thread was canceled:
    /// the program is to end.
    pub fn wait(&self, wait: Wait) -> bool {
        let kernel = &self.world.network.caller.kernel;
        let Some((events, target)) = wait.on else {
            return kernel.sleep_until(wait.until);
        };
        match kernel.wait_count(events, target, Some(wait.until)) {
            Ok(_) | Err(WaitError::TimedOut) => true,
            Err(WaitError::Canceled) => false,
            // The server's run is over, and the next turn finds that out.
            // It waits a little, whatever that turn makes of it.
            Err(WaitError::Other) => {
                let least = self.world.network.caller.timing.counts(LEAST_WAIT);
                kernel.sleep_until(kernel.now().saturating_add(least))
            }
        }
    }

    /// Runs until the thread is canceled.
    pub fn run(&mut self) {
        loop {
            let wait = self.turn();
            if !self.wait(wait) {
                return;
            }
        }
    }
}

impl<K: Kernel, M: Machine, P: Page> Drop for Program<'_, K, M, P> {
    fn drop(&mut self) {
        self.world.network.drop_flows(&mut self.world.machine);
        self.clock.drop_sessions();
    }
}
