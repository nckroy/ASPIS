// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Asker`], which asks the servers and hands what they agree on to the
//! time service (ADR 0088, rule 11).
//!
//! **A round** asks one server after the other, in random order, until
//! enough of them agree ([`choose`]). It takes [`ROUND`] at most, and each
//! server [`SERVER`]. When it is over:
//!
//! | What came of it | The next one |
//! |---|---|
//! | The time was taken | After [`AGAIN`], a tenth more or less. Sooner if the date is lost |
//! | The time service refused it | After a delay |
//! | Too few answered, or they don't agree | After a delay |
//! | There is no address, no name server or no way | When the network says that something changed, or after [`LOOK_AGAIN`]. After a delay, if the network went while a server was asked |
//! | It was broken off ([`Asker::break_off`]) | After a delay |
//!
//! **No round starts without random numbers** that no copy of the machine
//! has ([`Outside::fresh`]). It asks for them every [`FRESH_AGAIN`], and says
//! nothing to the time service while there are none.
//!
//! **A delay** begins with [`FIRST_DELAY`], and is half as long again each
//! time, up to [`LAST_DELAY`]. A server that failed has one of its own, which
//! only an answer of that server ends (RFC 8915, section 4.2). So a round
//! waits until enough servers may be asked. When the network changes and the
//! node has no date, or when it gets one from elsewhere, each server that
//! didn't show itself the last time is asked once before its time. Its delay
//! stays as long as it had grown. That happens once in [`LAST_DELAY`] at
//! most, and never for a server whose certificates were good then. **No server is asked
//! twice in [`FIRST_DELAY`],** whatever happens.
//!
//! **A server that wants no questions gets none** (RFC 5905, section 7.4).
//! After `DENY` or `RSTR` it isn't asked again in this run. After `RATE` it
//! is asked after [`RATE_DELAY`], and with one question for the time from
//! then on. Both count only with the server's tag, so nobody else can say
//! them. **If those that are left can't agree, nobody is asked again in this
//! run** ([`Note::Over`]). Of the real list, two are enough for that: the two
//! that don't share the other three's root.
//!
//! **A network that comes and goes makes nobody ask without end.** If it
//! goes while a server is asked, that server's delay grows, and so does the
//! round's. The server isn't blamed for it.
//!
//! **`loading` is no failure.** The time service reads its stored record for
//! up to two minutes. The result is kept, and handed in again when the
//! service's state changes and every [`HAND_IN_AGAIN`], until it is too old.
//!
//! [`Asker::step`] never waits. It says when to call it again, and whoever
//! does also calls it when a packet comes, or when one of the two
//! `changes` moves.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::net::Ipv6Addr;

use aspis_interfaces::aspis::time::control::v1::types::NetworkState;
use aspis_interfaces::aspis::time::v1::types::State;
use aspis_public_cert::servers::{AGREE, COUNT, Server};
use aspis_public_cert::{Error as BadCertificate, Span};
use aspis_time::clock::{NotAgreed, OLDEST_AGREED};
use aspis_time::{Date, SECOND};

use crate::attempt::{Attempt, Step};
use crate::choice::{Agreed, Answer, MARGIN, choose, enough, without_roots};
use crate::dns::NoAddress;
use crate::ke::BadAnswer;
use crate::ntp::{Kiss, Unfit};
use crate::tcp::End;

/// The longest that a round takes.
pub const ROUND: u64 = 240 * SECOND;
/// The longest that one server takes, with all its lookups.
pub const SERVER: u64 = 40 * SECOND;
/// The time from a round that ended well to the next, a tenth more or less.
pub const AGAIN: u64 = 6 * 3_600 * SECOND;
/// The first delay after a failure.
pub const FIRST_DELAY: u64 = 10 * SECOND;
/// The longest delay.
pub const LAST_DELAY: u64 = 3_600 * SECOND;
/// The time to the next try after a server said that it is asked too often:
/// two hours, the longest that RFC 8633, section 5.4 has for it.
pub const RATE_DELAY: u64 = 2 * 3_600 * SECOND;
/// When to look again if the network can't be used and says nothing.
pub const LOOK_AGAIN: u64 = 30 * SECOND;
/// When to ask again for random numbers, if there are none.
pub const FRESH_AGAIN: u64 = 2 * SECOND;
/// How often a result is handed in again while the time service can't take
/// it.
pub const HAND_IN_AGAIN: u64 = 5 * SECOND;
/// How many name servers are asked.
pub const NAME_SERVERS: usize = 3;
/// How often each of them is asked for one name.
pub const LOOKUPS: usize = 2;
/// How long one of them has to answer.
pub const LOOKUP_EVERY: u64 = 2 * SECOND;
/// How many addresses of a server are tried.
pub const ADDRESSES: usize = 3;
/// How many questions for the time a server gets.
pub const QUESTIONS: usize = 3;
/// The time between two of them.
pub const ASK_EVERY: u64 = 2 * SECOND;
/// The longest time between a question and its answer.
pub const MAX_TRIP: u64 = SECOND;
/// How many packets of a kind are taken in one step.
pub const TURN: usize = 32;

/// Nothing can be sent there: the node has no address or no route, or there
/// is no session with the network's server. Or that one address can't be
/// reached, as when it is the node's own.
///
/// **It doesn't say which.** A server names the address that is asked for
/// the time, and a name server all the others, so any of them can bring this
/// about for itself. [`Outside::addressed`] says whether the network is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoWay;

/// Why a TLS connection is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// The server's certificates aren't good.
    Certificate(BadCertificate),
    /// Anything else.
    Protocol,
}

/// The client's side of one TLS connection, over octets.
///
/// It is TLS 1.3 with [`ke::ALPN`](crate::ke::ALPN) alone, and checks the
/// server's certificates with `aspis_public_cert::verify`, **without the
/// date.** An error ends it.
pub trait Tls {
    /// Takes what the server sent, in order.
    fn receive(&mut self, octets: &[u8]) -> Result<(), Broken>;
    /// Writes what is to be sent to the server, and says how much. Zero: it
    /// has nothing now.
    fn send(&mut self, out: &mut [u8]) -> usize;
    /// When the server's certificates are valid. None until the handshake is
    /// over and the certificates were found good in all but their dates.
    fn span(&self) -> Option<Span>;
    /// TLS's exporter, with the label [`ke::LABEL`](crate::ke::LABEL).
    fn export(&mut self, context: &[u8; 5], key: &mut [u8]) -> Result<(), Broken>;
    /// Sends octets to the other side of the connection.
    fn write(&mut self, octets: &[u8]) -> Result<(), Broken>;
    /// Reads what the other side sent, and says how much. Zero: nothing is
    /// there now.
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Broken>;
    /// Tells the other side that no more comes.
    fn close(&mut self);
}

/// The network, the node's count and its random numbers.
///
/// There is one flow for datagrams and one for TCP's segments. Opening one
/// ends the flow of its kind that was open, and gives it a random port.
pub trait Outside {
    type Tls: Tls;

    /// The node's count now, in nanoseconds.
    fn now(&mut self) -> u64;
    /// Readies the random numbers of one round, before it starts: numbers
    /// that no copy of this machine has. False: there are none now, and no
    /// round starts.
    fn fresh(&mut self) -> bool;
    /// Fills `out` with random octets that nobody else was given, of those
    /// that [`Outside::fresh`] readied. It has no error. **When the machine
    /// is restored, whoever calls [`Asker::step`] sends nothing more, and
    /// ends the round with [`Asker::break_off`].**
    fn random(&mut self, out: &mut [u8]);

    /// Moves when the node's addresses, routes or name servers change.
    fn changes(&mut self) -> u64;
    /// Whether the node reaches the world: it has an address and a route, and
    /// a session with the network's server.
    fn addressed(&mut self) -> bool;
    /// The name servers, from 0 without a gap.
    fn name_server(&self, n: usize) -> Option<Ipv6Addr>;

    fn open_datagrams(&mut self) -> Result<(), NoWay>;
    /// If this fails for port 53 of a name server, a name was asked for: no
    /// time is ever asked for there.
    fn send_datagram(&mut self, to: Ipv6Addr, port: u16, data: &[u8]) -> Result<(), NoWay>;
    /// The next datagram, with its sender, the port and its length. One that
    /// is longer than `into` has a longer length, and is of no use.
    fn receive_datagram(&mut self, into: &mut [u8]) -> Option<(Ipv6Addr, u16, usize)>;

    /// The flow's other end is this address and the port
    /// [`ke::PORT`](crate::ke::PORT).
    fn open_segments(&mut self, to: Ipv6Addr) -> Result<(), NoWay>;
    /// A segment as [`tcp`](crate::tcp) writes it, whose ports and checksum
    /// are still to be filled in.
    fn send_segment(&mut self, segment: &[u8]) -> Result<(), NoWay>;
    /// The next segment of the flow, with its length as above.
    fn receive_segment(&mut self, into: &mut [u8]) -> Option<usize>;

    /// A new connection to this server, with nothing sent.
    fn tls(&mut self, server: &Server<'_>) -> Option<Self::Tls>;

    /// Something for the log.
    fn note(&mut self, note: Note);
}

/// The time service, through the group `network` of `aspis.time.control/1`
/// and `aspis.time/1`.
pub trait TimeService {
    /// Moves with each change of its state, and when it starts again.
    fn changes(&mut self) -> u64;
    fn state(&mut self) -> State;
    fn trying(&mut self, what: NetworkState);
    /// Hands in what the servers agree on.
    fn agreed(&mut self, time: Date, uncertainty: u64, at: u64) -> Result<u64, NotTaken>;
}

/// Why the time service didn't take it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTaken {
    Refused(NotAgreed),
    /// It can't be reached.
    Gone,
}

/// Why a server gave no time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    NoAddress(NoAddress),
    Tcp(End),
    /// There is no way to an address that it named, or that was named for
    /// it.
    NoWay,
    Tls(Broken),
    Keys(BadAnswer),
    Unfit(Unfit),
    /// It gave the keys, and never the time.
    NoTime,
    /// [`SERVER`] was over.
    Slow,
}

impl Why {
    /// Whether a network that is gone looks like this: nothing came.
    fn is_silence(self) -> bool {
        matches!(
            self,
            Why::NoAddress(NoAddress::None)
                | Why::Tcp(End::TimedOut)
                | Why::NoWay
                | Why::NoTime
                | Why::Slow
        )
    }
}

/// What happened, for the log. A server is named by its place in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    Failed {
        server: usize,
        why: Why,
    },
    /// It gave the time, and asked for fewer questions or none.
    Kissed {
        server: usize,
        kiss: Kiss,
    },
    /// Its answer has nothing of what the others agree on.
    Wrong {
        server: usize,
    },
    /// The time was taken, and got this number.
    Taken {
        number: u64,
        agreed: Agreed,
    },
    Refused(NotTaken),
    /// A result is too old, since nobody could take it.
    TooOld,
    NoAnswer,
    /// Enough of them answered, and too few agree.
    Disagree,
    /// They would agree, but one root vouches for all of them.
    OneRoot,
    /// So many servers want no more questions that the others can't agree.
    /// No round starts any more.
    Over,
}

/// A delay that grows.
#[derive(Clone, Copy, Debug)]
struct Delay(u64);

impl Delay {
    const FIRST: Delay = Delay(FIRST_DELAY);

    /// This one, and the next is half as long again.
    fn take(&mut self) -> u64 {
        let now = self.0;
        self.0 = now.saturating_add(now / 2).min(LAST_DELAY);
        now
    }
}

/// When a server may be asked again.
#[derive(Clone, Copy, Debug)]
struct Row {
    due: u64,
    delay: Delay,
    /// Whether the last try ended before the server showed itself, with good
    /// certificates.
    unseen: bool,
    /// How many questions for the time it gets.
    questions: usize,
}

impl Row {
    /// Does what the server asked for.
    fn obey(&mut self, kiss: Kiss, now: u64) {
        match kiss {
            Kiss::Deny => self.due = u64::MAX,
            Kiss::Rate => {
                self.due = now.saturating_add(RATE_DELAY);
                self.delay = Delay(LAST_DELAY);
                self.questions = 1;
            }
        }
    }
}

struct Round<T> {
    began: u64,
    /// The servers that are still to be asked, the next one last.
    left: Vec<usize>,
    answers: Vec<Answer>,
    /// The server that is being asked, and since when.
    now: Option<(Box<Attempt<T>>, u64)>,
    /// Whether anything was sent to a server.
    asked: bool,
}

/// A result that the time service can't take yet.
#[derive(Clone, Copy)]
struct Kept {
    agreed: Agreed,
    /// When it is handed in again.
    next: u64,
}

/// Asks the servers, for as long as the program runs (module docs).
pub struct Asker<'a, T> {
    servers: &'a [Server<'a>],
    build: Date,
    rows: Vec<Row>,
    round: Option<Round<T>>,
    kept: Option<Kept>,
    /// Whether the last round's time was taken. If so, the next one is at
    /// `regular`, unless the date is lost.
    calm: bool,
    regular: u64,
    /// The next round isn't before this.
    early: u64,
    delay: Delay,
    /// When a time was last taken.
    taken: Option<u64>,
    /// Whether the last round had no way out.
    blocked: bool,
    /// The next round isn't before this either, though the network came
    /// back: it went while a server was asked.
    held: u64,
    /// Whether the log has it that nobody is asked any more.
    over: bool,
    /// When something outside last made the next round come sooner.
    hurried: Option<u64>,
    /// The two counts of changes, as they were last seen.
    network: Option<u64>,
    service: Option<u64>,
    /// Whether the date can be had, as the service last said.
    dated: bool,
    said: Option<NetworkState>,
}

impl<'a, T: Tls> Asker<'a, T> {
    /// One that asks these servers, five at most. `build` is the program's build date.
    pub fn new(servers: &'a [Server<'a>], build: Date) -> Asker<'a, T> {
        let row = Row {
            due: 0,
            delay: Delay::FIRST,
            unseen: false,
            questions: QUESTIONS,
        };
        // More than these could agree on two times at once (`choice`).
        let servers = servers.get(..COUNT).unwrap_or(servers);
        Asker {
            servers,
            build,
            rows: servers.iter().map(|_| row).collect(),
            round: None,
            kept: None,
            calm: false,
            regular: 0,
            early: 0,
            delay: Delay::FIRST,
            taken: None,
            blocked: false,
            held: 0,
            over: false,
            hurried: None,
            network: None,
            service: None,
            dated: false,
            said: None,
        }
    }

    /// Goes on as far as it can without waiting, and says when to call it
    /// again if nothing comes before.
    pub fn step(&mut self, out: &mut impl Outside<Tls = T>, time: &mut impl TimeService) -> u64 {
        self.look(out, time);
        let now = out.now();
        if let Some(kept) = self.kept
            && now >= kept.next
        {
            self.hand_in(kept.agreed, out, time);
        }
        let now = out.now();
        if self.round.is_none() && self.kept.is_none() && now >= self.start() {
            self.begin(now, out, time);
        }
        let until = match self.round.take() {
            Some(round) => self.ask(round, out, time),
            None => None,
        };
        if !self.over && self.round.is_none() && self.is_over() {
            self.over = true;
            out.note(Note::Over);
        }
        let idle = self.kept.map_or(self.start(), |k| k.next);
        until.unwrap_or(idle).max(out.now())
    }

    /// Whether a round runs.
    pub fn asks(&self) -> bool {
        self.round.is_some()
    }

    /// Ends the round that runs, and throws away a result that wasn't taken
    /// yet. **It is for what no server can help:** the machine was restored
    /// from a snapshot, so another copy of it may use the same numbers, or
    /// the session with the network's server is gone, and the flows with it.
    /// Nobody's delay grows, and the server that was being asked isn't asked
    /// again at once. Without either, it does nothing.
    pub fn break_off(&mut self, out: &mut impl Outside<Tls = T>, time: &mut impl TimeService) {
        let round = self.round.take();
        if round.is_none() && self.kept.take().is_none() {
            return;
        }
        let now = out.now();
        if let Some((mut attempt, _)) = round.and_then(|r| r.now) {
            attempt.stop(out);
            let kiss = attempt.kiss();
            if let Some(row) = self.rows.get_mut(attempt.server()) {
                row.due = now.saturating_add(FIRST_DELAY);
                if let Some(kiss) = kiss {
                    row.obey(kiss, now);
                }
            }
        }
        match Self::hindrance(out) {
            Some(what) => self.block(now, what, false, time),
            None => self.fail(now),
        }
    }

    /// Takes note of what changed outside.
    fn look(&mut self, out: &mut impl Outside, time: &mut impl TimeService) {
        let now = out.now();
        let service = Some(time.changes());
        if self.service != service {
            self.service = service;
            let state = time.state();
            let dated = state == State::SYNCHRONIZED || state == State::HOLDOVER;
            if dated && !self.dated {
                // Perhaps a person has confirmed, and the servers' time is
                // no longer refused.
                self.hurry(now);
            }
            self.dated = dated;
            // If it has started again, it doesn't know what is tried.
            self.said = None;
            if let Some(kept) = &mut self.kept {
                kept.next = now;
            }
        }
        let network = Some(out.changes());
        if self.network != network {
            self.network = network;
            if self.blocked {
                self.early = self.early.min(now.max(self.held));
                if self.held > now {
                    // No round looks at the network before then.
                    let what = Self::hindrance(out);
                    self.say(what.unwrap_or(NetworkState::NO_ANSWER), time);
                }
            }
            if !self.dated {
                self.hurry(now);
            }
        }
    }

    /// Asks once before the time, since something changed. The servers that
    /// showed themselves aren't asked, and the others keep the length of
    /// their delays. Once in [`LAST_DELAY`], so that nobody can make the node
    /// ask without end. **A change that shortens nothing doesn't count:** what
    /// is there when the program starts, or an address that came late.
    fn hurry(&mut self, now: u64) {
        let lately = |t: u64| now.saturating_sub(t) < LAST_DELAY;
        let soon = now.saturating_add(FIRST_DELAY);
        let waits = self.early > soon || self.rows.iter().any(|r| r.unseen && r.due > soon);
        if !waits || self.hurried.is_some_and(lately) {
            return;
        }
        self.hurried = Some(now);
        self.delay = Delay::FIRST;
        self.early = self.early.min(soon);
        for row in self.rows.iter_mut().filter(|r| r.unseen) {
            row.due = row.due.min(soon);
        }
    }

    /// When the next round begins.
    fn start(&self) -> u64 {
        let wanted = if self.calm && self.dated {
            self.regular
        } else {
            self.early
        };
        wanted.max(self.ready())
    }

    /// From when on enough servers may be asked to agree. If the list can't,
    /// never.
    fn ready(&self) -> u64 {
        let due = |at: u64| {
            let rows = self.rows.iter().enumerate();
            rows.filter(move |(_, r)| r.due <= at).map(|(i, _)| i)
        };
        let when = self.rows.iter().map(|r| r.due);
        when.filter(|at| enough(due(*at), self.servers))
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Whether servers that want no more questions keep the others from
    /// agreeing.
    fn is_over(&self) -> bool {
        self.rows.iter().any(|r| r.due == u64::MAX) && self.ready() == u64::MAX
    }

    fn say(&mut self, what: NetworkState, time: &mut impl TimeService) {
        if self.said != Some(what) {
            self.said = Some(what);
            time.trying(what);
        }
    }

    /// Why there is no way out, if there is none.
    fn hindrance(out: &mut impl Outside) -> Option<NetworkState> {
        if !out.addressed() {
            Some(NetworkState::NO_ADDRESS)
        } else if out.name_server(0).is_none() {
            Some(NetworkState::NO_NAME_SERVER)
        } else {
            None
        }
    }

    /// Looks again when the network changes, or after a while. If the round
    /// had `asked` a server, that isn't before a delay: a network that comes
    /// and goes could otherwise make the node ask without end.
    fn block(&mut self, now: u64, what: NetworkState, asked: bool, time: &mut impl TimeService) {
        self.blocked = true;
        self.calm = false;
        if asked {
            self.held = now.saturating_add(self.delay.take());
        }
        self.early = now.saturating_add(LOOK_AGAIN).max(self.held);
        self.say(what, time);
    }

    fn begin(&mut self, now: u64, out: &mut impl Outside, time: &mut impl TimeService) {
        if let Some(what) = Self::hindrance(out) {
            self.block(now, what, false, time);
            return;
        }
        self.blocked = false;
        if !out.fresh() {
            // `regular` is over, and may not count again.
            self.calm = false;
            self.early = now.saturating_add(FRESH_AGAIN);
            return;
        }
        let rows = self.rows.iter().enumerate();
        let mut left: Vec<usize> = rows.filter(|(_, r)| r.due <= now).map(|(i, _)| i).collect();
        // Each place from the end gets one of those up to it.
        for end in (1..left.len()).rev() {
            let mut random = [0; 4];
            out.random(&mut random);
            let random = usize::try_from(u32::from_be_bytes(random)).unwrap_or(0);
            let range = end.saturating_add(1);
            left.swap(end, random.checked_rem(range).unwrap_or(0));
        }
        self.round = Some(Round {
            began: now,
            left,
            answers: Vec::new(),
            now: None,
            asked: false,
        });
        self.say(NetworkState::TRYING, time);
    }

    /// Goes on with a round. None: it is over.
    fn ask(
        &mut self,
        mut round: Round<T>,
        out: &mut impl Outside<Tls = T>,
        time: &mut impl TimeService,
    ) -> Option<u64> {
        // Each turn but the last asks another server.
        loop {
            let now = out.now();
            let end = round.began.saturating_add(ROUND);
            let Some((attempt, since)) = &mut round.now else {
                if now >= end || !self.may_agree(&round) {
                    self.fruitless(&round, out, time);
                    return None;
                }
                let next = round.left.pop();
                let attempt = next.and_then(|i| {
                    let (server, row) = (self.servers.get(i)?, self.rows.get(i)?);
                    Attempt::new(i, server, row.questions)
                });
                match attempt {
                    Some(attempt) => round.now = Some((Box::new(attempt), now)),
                    // It has no name, and was never asked.
                    None => continue,
                }
                continue;
            };
            let place = attempt.server();
            let until = since.saturating_add(SERVER).min(end);
            let step = match self.servers.get(place) {
                _ if now >= until => Err(Why::Slow),
                Some(server) => attempt.step(server, self.build, out),
                None => Err(Why::NoTime),
            };
            let step = match step {
                Ok(Step::Waits(t)) => {
                    self.round = Some(round);
                    return Some(t.min(until));
                }
                step => step,
            };
            attempt.stop(out);
            let (reached, kiss) = (attempt.reached(), attempt.kiss());
            let asked = attempt.asked();
            round.asked |= asked;
            round.now = None;
            let now = out.now();
            // Whatever came of it, not again at once.
            let row = self.rows.get_mut(place);
            match step {
                Ok(Step::Done(answer)) => {
                    if let Some(row) = row {
                        row.delay = Delay::FIRST;
                        row.due = now.saturating_add(FIRST_DELAY);
                        row.unseen = false;
                        if let Some(kiss) = kiss {
                            row.obey(kiss, now);
                            out.note(Note::Kissed {
                                server: place,
                                kiss,
                            });
                        }
                    }
                    round.answers.push(answer);
                    if let Some(agreed) = choose(&round.answers, self.servers) {
                        for a in round.answers.iter().filter(|a| !agreed.meets(a, MARGIN)) {
                            out.note(Note::Wrong { server: a.server });
                        }
                        self.hand_in(agreed, out, time);
                        return None;
                    }
                }
                Err(why) => {
                    // If nobody can be reached, it isn't the server's fault.
                    let gone = Self::hindrance(out).filter(|_| why.is_silence());
                    if let Some(row) = row {
                        // Once it was asked, it waits longer all the same.
                        let delay = match gone {
                            Some(_) if !asked => FIRST_DELAY,
                            _ => row.delay.take(),
                        };
                        row.due = now.saturating_add(delay);
                        row.unseen = !reached;
                        if let Some(kiss) = kiss {
                            row.obey(kiss, now);
                        }
                    }
                    if let Some(what) = gone {
                        self.block(now, what, round.asked, time);
                        return None;
                    }
                    out.note(Note::Failed { server: place, why });
                }
                Ok(Step::Waits(_)) => {}
            }
        }
    }

    /// Whether those that answered and those that are left are enough.
    fn may_agree(&self, round: &Round<T>) -> bool {
        let answered = round.answers.iter().map(|a| a.server);
        !round.left.is_empty() && enough(answered.chain(round.left.iter().copied()), self.servers)
    }

    /// The round is over, and there is no time.
    fn fruitless(&mut self, round: &Round<T>, out: &mut impl Outside, time: &mut impl TimeService) {
        let (note, what) = if round.answers.len() < AGREE {
            (Note::NoAnswer, NetworkState::NO_ANSWER)
        } else if without_roots(&round.answers, self.servers) {
            (Note::OneRoot, NetworkState::DISAGREE)
        } else {
            (Note::Disagree, NetworkState::DISAGREE)
        };
        out.note(note);
        self.say(what, time);
        self.fail(out.now());
    }

    fn fail(&mut self, now: u64) {
        self.calm = false;
        self.early = now.saturating_add(self.delay.take());
    }

    /// Hands a result to the time service.
    fn hand_in(&mut self, agreed: Agreed, out: &mut impl Outside, time: &mut impl TimeService) {
        let before = self.kept.take();
        let now = out.now();
        if now.saturating_sub(agreed.at) > OLDEST_AGREED {
            out.note(Note::TooOld);
            self.fail(now);
            return;
        }
        let Ok(middle) = Date::from_nanos(agreed.middle()) else {
            self.fail(now);
            return;
        };
        match time.agreed(middle, agreed.uncertainty(), agreed.at) {
            Ok(number) => {
                out.note(Note::Taken { number, agreed });
                self.calm = true;
                self.dated = true;
                self.regular = now.saturating_add(self.again(out));
                // A clock that keeps losing its date doesn't make the node
                // ask strangers without end.
                let lately = |t: u64| now.saturating_sub(t) < LAST_DELAY;
                if !self.taken.is_some_and(lately) {
                    self.delay = Delay::FIRST;
                }
                self.early = now.saturating_add(self.delay.take());
                self.taken = Some(now);
                // The service says `agreed` by itself.
                self.said = None;
            }
            Err(e @ (NotTaken::Refused(NotAgreed::Loading) | NotTaken::Gone)) => {
                if e == NotTaken::Gone && before.is_none() {
                    out.note(Note::Refused(e));
                }
                self.kept = Some(Kept {
                    agreed,
                    next: now.saturating_add(HAND_IN_AGAIN),
                });
            }
            Err(e) => {
                out.note(Note::Refused(e));
                self.said = None;
                self.fail(now);
            }
        }
    }

    /// [`AGAIN`], a tenth more or less at random.
    fn again(&self, out: &mut impl Outside) -> u64 {
        let mut random = [0; 8];
        out.random(&mut random);
        let tenth = AGAIN / 10;
        let range = tenth.saturating_mul(2).saturating_add(1);
        let more = u64::from_be_bytes(random).checked_rem(range).unwrap_or(0);
        AGAIN.saturating_sub(tenth).saturating_add(more)
    }
}
