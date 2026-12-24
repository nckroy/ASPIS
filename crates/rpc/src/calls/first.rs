// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's first call: `aspis.ca/1.enroll` on a connection where only the
//! server shows certificates ([`crate::peers::first`]; ADR 0095; C36).
//!
//! **The connection has one stream with one call.** Its frame is the one that
//! every call has. The session has a fixed number, [`SESSION`], since nobody
//! has bound anything.
//!
//! - **The server** knows nothing about its client, which may be anybody. So
//!   it closes the connection, before a worker has anything of it, over a
//!   second stream, one in one direction, another session or method, a
//!   capability, or a request that is too long or takes too long. The worker
//!   calls the registry on the session that the program gave
//!   ([`Calls::serve_first_calls`]), under a request ID of this node's. The
//!   next stranger's request waits for the worker of the last one, so
//!   strangers have one worker at most.
//! - **The client** connects first ([`Calls::first_chain`]) and has its
//!   request sent later ([`Calls::first_call`]), once it has judged what the
//!   server has shown.

use alloc::{boxed::Box, vec::Vec};
use core::num::NonZeroU64;

use aspis_call::extension::Extensions;
use aspis_call::header::{Answer, Cancel, Info, RequestId};
use aspis_interfaces::aspis::ca::v1::methods::enroll;
use aspis_net::locator::Location;
use aspis_quic::quinn_proto::{Connection, Dir, StreamId};
use idl_rt::error::Outcome;
use idl_rt::rpc::v1::types::IndeterminateCause;
use idl_rt::wire::Writer;

use super::came::{frame, message_in, worker_of};
use super::limits::{FIRST_ANSWER, FIRST_REQUEST, LATE};
use super::local::{Body, End, Local, What};
use super::say::{self, No};
use super::stream::{self, Fate, Frame, Place, Read, Reading, Rest, Wrote};
use super::{Busy, Calls};
use crate::cap::Caps;
use crate::deadline;
use crate::frame::{FrameHead, Front};
use crate::message::{Head, RequestHead, Type};
use crate::peers::first::{Road, Three};
use crate::peers::limits::{FIRST_CALL, FIRST_REQUEST as REQUEST_IN};
use crate::peers::{LinkId, Peers, Tls, Turn, Why};

/// The session's number in the request's frame.
pub const SESSION: u64 = 1;
/// The one method.
pub const METHOD: u16 = enroll::NUMBER;

/// Both sides of first calls.
pub(super) struct First<C> {
    /// Where a worker calls the registry.
    session: Option<C>,
    came: Option<Came<C>>,
    out: Option<Out<C>>,
    /// When there is something to say to whoever asked too early.
    tell: Option<u64>,
}

impl<C> Default for First<C> {
    fn default() -> First<C> {
        First {
            session: None,
            came: None,
            out: None,
            tell: None,
        }
    }
}

/// The first call of another node.
struct Came<C> {
    road: Road,
    stream: Option<StreamId>,
    place: Option<Place>,
    state: State<C>,
}

enum State<C> {
    Reading(Reading),
    /// The request waits for a worker.
    Queued {
        body: Vec<u8>,
        until: u64,
    },
    Running {
        number: u64,
        id: RequestId,
        until: u64,
    },
    Answer(Frame<C>),
}

/// What becomes of the connection.
enum Goes {
    On,
    /// It has done its work, or nobody wants it any more.
    Ends,
    /// The client did what a working one can't.
    Breaks,
}

/// This node's own.
struct Out<C> {
    grant: u32,
    to: Location,
    link: LinkId,
    /// Why the connection is over.
    over: Option<Why>,
    doing: Doing<C>,
}

enum Doing<C> {
    /// For the connection, and then for the request.
    Waits,
    Asks(Box<Asks<C>>),
    Answered {
        failed: bool,
        body: Vec<u8>,
    },
}

struct Asks<C> {
    stream: StreamId,
    frame: Frame<C>,
    reading: Reading,
    place: Option<Place>,
}

/// Why there is nothing to give for a first call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoFirst {
    /// It goes on. [`Calls::take_changed`] says when to ask again.
    NotYet,
    /// Another first call goes on, or this node dials too many others.
    NoPlace,
    /// There is no connection. [`Calls::first_chain`] begins one.
    NoConnection,
    /// The request is too long, or isn't where it should be.
    BadRequest,
    /// It has ended without an answer. The next one begins anew.
    Over(Why),
}

/// What came of a first call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Got<'a> {
    /// Whether the body is an error's envelope, and not the reply's.
    pub failed: bool,
    pub body: &'a [u8],
}

impl<L: Local> Calls<L> {
    // ---- The server ------------------------------------------------------------

    /// The session of `aspis.ca/1`, with its group `enroll`, on which other
    /// nodes' first calls are made. It stays the caller's. Without one they
    /// are refused.
    pub fn serve_first_calls(&mut self, session: Option<L::Cap>) {
        self.first.session = session;
    }

    /// Whether a first call goes on, as a server and as a client.
    pub(super) fn has_first(&self) -> [bool; 2] {
        [self.first.came.is_some(), self.first.out.is_some()]
    }

    /// Reads, starts and answers another node's first call, of which there
    /// is one at a time.
    pub(super) fn first_came<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        pieces: &mut usize,
    ) {
        let road = peers.first_calls().into_iter().find(|r| !r.dialed);
        let same = |c: &Came<L::Cap>| road.is_some_and(|r| r.link == c.road.link);
        if let Some(gone) = self.first.came.take_if(|c| !same(c)) {
            self.first_is_lost(local, gone);
        }
        let Some(road) = road else { return };
        let mut came = self.first.came.take().unwrap_or_else(|| Came {
            road,
            stream: None,
            place: None,
            state: State::Reading(Reading::within(FIRST_REQUEST)),
        });
        let goes = match peers.quic(road.link) {
            Some(quic) => self.first_step(quic, turn, local, &mut came, pieces),
            None => Goes::Ends,
        };
        match goes {
            Goes::On => {
                self.first.came = Some(came);
                return;
            }
            Goes::Ends => peers.end_first(turn, road.link),
            Goes::Breaks => peers.broke_a_rule(turn, road.link),
        }
        self.first_is_lost(local, came);
    }

    fn first_step(
        &mut self,
        quic: &mut Connection,
        turn: &mut Turn<'_>,
        local: &mut L,
        came: &mut Came<L::Cap>,
        pieces: &mut usize,
    ) -> Goes {
        let now = turn.now;
        if quic.streams().accept(Dir::Uni).is_some() {
            return Goes::Breaks;
        }
        while let Some(stream) = quic.streams().accept(Dir::Bi) {
            if came.stream.replace(stream).is_some() {
                return Goes::Breaks;
            }
        }
        let since = came.road.since;
        if let State::Reading(reading) = &mut came.state {
            let mut request = None;
            if let Some(stream) = came.stream {
                let of = (came.road.link, stream);
                match reading.read(quic, of, now, &mut came.place, pieces) {
                    Read::Blocked => {}
                    Read::Later => self.later = true,
                    Read::Short(head, octets) => request = Some((head, octets)),
                    Read::Long(head) => {
                        let octets = came.place.take().map(|p| p.octets);
                        request = Some((head, octets.unwrap_or_default()));
                    }
                    Read::Reset(_) | Read::Bad(_) | Read::Gone => return Goes::Breaks,
                }
            }
            let Some((head, octets)) = request else {
                let late = since.saturating_add(REQUEST_IN) <= now;
                return if late { Goes::Breaks } else { Goes::On };
            };
            let Some((remaining, body)) = the_call(&head, &octets) else {
                return Goes::Breaks;
            };
            let until = now.saturating_add(deadline::to_run(remaining));
            came.state = State::Queued {
                body: body.to_vec(),
                until: until.min(since.saturating_add(FIRST_CALL)),
            };
        }
        let Some(stream) = came.stream else {
            return Goes::Breaks;
        };
        if let State::Queued { body, until } = &came.state {
            if stream::fate(quic, stream) != Fate::Sent {
                return Goes::Ends;
            }
            match self.first_start(turn, local, body, *until) {
                Ok(None) => return Goes::On,
                Ok(Some(running)) => came.state = running,
                Err(no) => match refusal(&no) {
                    Some(frame) => came.state = State::Answer(frame),
                    None => return Goes::Ends,
                },
            }
        }
        match &mut came.state {
            State::Running { until, .. } => {
                let late = until.saturating_add(LATE) <= now;
                let waits = stream::fate(quic, stream) == Fate::Sent;
                if late || !waits { Goes::Ends } else { Goes::On }
            }
            State::Answer(frame) => match frame.write(quic, stream, local, pieces) {
                Wrote::Whole => {
                    if let Some(worker) = worker_of(frame) {
                        self.free(worker);
                        frame.rest = Rest::None;
                        self.later = true;
                    }
                    match stream::fate(quic, stream) {
                        Fate::Sent => Goes::On,
                        Fate::Taken | Fate::Refused => Goes::Ends,
                    }
                }
                Wrote::Blocked => Goes::On,
                Wrote::Later => {
                    self.later = true;
                    Goes::On
                }
                Wrote::Stopped | Wrote::Gone | Wrote::Unread => Goes::Ends,
            },
            State::Reading(_) | State::Queued { .. } => Goes::On,
        }
    }

    /// Gives a request to a worker. None: it waits for one.
    fn first_start(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        body: &[u8],
        until: u64,
    ) -> Result<Option<State<L::Cap>>, No> {
        if until <= turn.now {
            return Err(No::deadline_passed(Outcome::Unreachable));
        }
        let on = self.first.session.ok_or_else(No::no_such_object)?;
        if self.workers.iter().flatten().any(|b| b.first) {
            return Ok(None);
        }
        let Some(worker) = self.workers.iter().position(Option::is_none) else {
            return Ok(None);
        };
        // Nothing of a stranger's but its body goes on: not its request ID
        // either, which could be another's.
        let id = RequestId(turn.number());
        let head = RequestHead {
            info: Info::NONE,
            method: METHOD,
            remaining: NonZeroU64::MIN,
            id,
            session: 0,
            extensions: Extensions::NONE,
        };
        let deadline = local.count_of(until);
        let (message, memory) = message_in(local, worker, &head, body, 0, deadline)?;
        let busy = Busy {
            uses: memory.into_iter().collect(),
            first: true,
            ..Busy::default()
        };
        let what = What::Call {
            on,
            message,
            caps: Vec::new(),
            body: memory,
            deadline,
            // It may bring no session, so nobody is told of this.
            peer: [0; 32],
            bind: false,
        };
        let number = self.assign(worker, busy, what);
        Ok(Some(State::Running { number, id, until }))
    }

    /// Takes what came of a job, if it was for a first call that still goes
    /// on. Otherwise it gives it back.
    pub(super) fn first_came_to(
        &mut self,
        number: u64,
        worker: usize,
        end: End<L::Cap>,
    ) -> Option<End<L::Cap>> {
        let running = |c: &&mut Came<L::Cap>| matches!(c.state, State::Running { number: n, .. } if n == number);
        if self.first.came.as_mut().filter(running).is_none() {
            return Some(end);
        }
        let internal = || No::internal(Outcome::Failed);
        let answer = match end {
            End::Answer {
                head,
                body,
                sessions,
            } => {
                let len = match &body {
                    Body::Short(body) => body.len(),
                    Body::Long(len) => *len,
                };
                let is_good = sessions.is_empty() && len <= FIRST_ANSWER as usize;
                self.closing.extend(sessions.iter().map(|s| s.cap));
                let answer = match body {
                    Body::Short(body) => frame(&head, &body, Caps::NONE, None),
                    Body::Long(len) => frame(&head, &[], Caps::NONE, Some((worker, len))),
                };
                answer.filter(|_| is_good).ok_or_else(internal)
            }
            End::Error { outcome, error, .. } => Err(No::new(outcome, error)),
            _ => Err(No::indeterminate(IndeterminateCause::ABANDONED)),
        };
        let answer = answer.or_else(|no| refusal(&no).ok_or(()));
        if answer.as_ref().is_ok_and(|f| worker_of(f).is_some()) {
            // It keeps the body until all of it is sent.
        } else {
            self.free(worker);
        }
        if let Some(came) = &mut self.first.came {
            came.state = match answer {
                Ok(frame) => State::Answer(frame),
                // It is no more than out of time.
                Err(()) => State::Queued {
                    body: Vec::new(),
                    until: 0,
                },
            };
        }
        None
    }

    /// A client of a first call is gone, and nobody waits for its answer.
    fn first_is_lost(&mut self, local: &mut L, came: Came<L::Cap>) {
        match came.state {
            State::Running { id, .. } => {
                let mut octets = [0; Cancel::LEN];
                let mut w = Writer::new(&mut octets);
                let cancel = Cancel {
                    info: Info::NONE,
                    method: METHOD,
                    id,
                };
                if let Some(on) = self.first.session
                    && cancel.encode(&mut w).is_ok()
                {
                    local.send(on, w.written());
                }
            }
            State::Answer(frame) => {
                if let Some(worker) = worker_of(&frame) {
                    self.free(worker);
                    self.later = true;
                }
            }
            State::Reading(_) | State::Queued { .. } => {}
        }
    }

    // ---- The client --------------------------------------------------------------

    /// The certificates that whoever is at `to` shows, in DER: its own, the
    /// CA's and the root's. **Nothing about them is checked, but that the
    /// server has the first one's key.** The connection stays for one
    /// [`Calls::first_call`], for as long as the server waits for that.
    ///
    /// The first time it begins a connection. After an answer, or for
    /// another address, it begins a new one.
    pub fn first_chain<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        grant: u32,
        to: Location,
    ) -> Result<Three, NoFirst> {
        if let Some(out) = &self.first.out {
            let waits = matches!(out.doing, Doing::Waits);
            let goes_on = out.over.is_none() && !matches!(out.doing, Doing::Answered { .. });
            if out.grant != grant && goes_on {
                return Err(NoFirst::NoPlace);
            }
            if out.grant == grant && out.to == to && waits {
                let (link, over) = (out.link, out.over);
                if let Some(why) = over {
                    self.first.out = None;
                    return Err(NoFirst::Over(why));
                }
                return peers.shown(link).ok_or(NoFirst::NotYet);
            }
        }
        self.hang_up(peers, turn);
        let link = peers.dial_first(turn, to).ok_or(NoFirst::NoPlace)?;
        self.first.out = Some(Out {
            grant,
            to,
            link,
            over: None,
            doing: Doing::Waits,
        });
        Err(NoFirst::NotYet)
    }

    /// Makes the call on that connection, with the body that `request` gives,
    /// which isn't asked for twice. The same answer is given until the next
    /// [`Calls::first_chain`].
    pub fn first_call<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        grant: u32,
        request: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Result<Got<'_>, NoFirst> {
        let mine = |o: &&mut Out<L::Cap>| o.grant == grant;
        let out = self.first.out.as_mut().filter(mine);
        let out = out.ok_or(NoFirst::NoConnection)?;
        if let Some(why) = out.over
            && !matches!(out.doing, Doing::Answered { .. })
        {
            self.first.out = None;
            return Err(NoFirst::Over(why));
        }
        if let Doing::Waits = out.doing {
            if peers.shown(out.link).is_none() {
                return Err(NoFirst::NotYet);
            }
            let body = request().filter(|b| b.len() <= FIRST_REQUEST as usize);
            let body = body.ok_or(NoFirst::BadRequest)?;
            let front = stream::front(&Front {
                caps: Caps::NONE,
                head: Head::Request(RequestHead {
                    info: Info::NONE,
                    method: METHOD,
                    remaining: NonZeroU64::new(FIRST_CALL).unwrap_or(NonZeroU64::MIN),
                    id: RequestId(turn.number()),
                    session: SESSION,
                    extensions: Extensions::NONE,
                }),
                body: body.len(),
            });
            let front = front.ok_or(NoFirst::BadRequest)?;
            let quic = peers.quic(out.link);
            let stream = quic.and_then(|q| q.streams().open(Dir::Bi));
            out.doing = Doing::Asks(Box::new(Asks {
                stream: stream.ok_or(NoFirst::NotYet)?,
                frame: Frame::new(front, &body, Rest::None, 0),
                reading: Reading::within(FIRST_ANSWER),
                place: None,
            }));
            self.later = true;
        }
        match self.first.out.as_ref().map(|o| &o.doing) {
            Some(Doing::Answered { failed, body }) => Ok(Got {
                failed: *failed,
                body,
            }),
            _ => Err(NoFirst::NotYet),
        }
    }

    /// The first call that the client of this grant made is over, with the
    /// client.
    pub fn end_first_of<T: Tls>(&mut self, peers: &mut Peers<T>, turn: &mut Turn<'_>, grant: u32) {
        if self.first.out.as_ref().is_some_and(|o| o.grant == grant) {
            self.hang_up(peers, turn);
        }
    }

    /// What there is can be handed out at this time, and not before.
    pub fn first_waits(&mut self, until: u64) {
        self.first.tell = Some(until);
    }

    fn hang_up<T: Tls>(&mut self, peers: &mut Peers<T>, turn: &mut Turn<'_>) {
        if let Some(out) = self.first.out.take() {
            peers.end_first(turn, out.link);
        }
    }

    /// The connection of this node's first call is there, or over.
    pub(super) fn first_heard(&mut self, link: LinkId, over: Option<Why>) {
        if let Some(out) = self.first.out.as_mut().filter(|o| o.link == link) {
            out.over = out.over.or(over);
        }
    }

    /// Writes this node's request, and reads the answer.
    pub(super) fn first_goes_out<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        pieces: &mut usize,
    ) {
        if self.first.tell.take_if(|t| *t <= turn.now).is_some() {
            self.changed = true;
        }
        let Some(out) = &mut self.first.out else {
            return;
        };
        let link = out.link;
        let Doing::Asks(asks) = &mut out.doing else {
            return;
        };
        let Asks {
            stream,
            frame,
            reading,
            place,
        } = &mut **asks;
        // What came before the connection was over can still be read.
        let Some(quic) = peers.quic(link) else {
            out.over = out.over.or(Some(Why::TimedOut));
            return;
        };
        // The server may have answered without reading all of it.
        let _ = frame.write(quic, *stream, local, pieces);
        let answer = match reading.read(quic, (link, *stream), turn.now, place, pieces) {
            Read::Blocked => return,
            Read::Later => {
                self.later = true;
                return;
            }
            Read::Short(head, octets) => the_answer(&head, octets),
            Read::Long(head) => {
                let octets = place.take().map(|p| p.octets).unwrap_or_default();
                the_answer(&head, octets)
            }
            // It says so itself if it is over.
            Read::Gone if out.over.is_some() => return,
            Read::Gone | Read::Reset(_) | Read::Bad(_) => None,
        };
        self.changed = true;
        match answer {
            Some((failed, body)) => {
                out.doing = Doing::Answered { failed, body };
                peers.end_first(turn, link);
            }
            None => {
                out.over = Some(Why::Protocol);
                peers.broke_a_rule(turn, link);
            }
        }
    }

    /// When a first call has something to do, at the latest.
    pub(super) fn first_wake(&self) -> Option<u64> {
        let came = self.first.came.as_ref().and_then(|c| match &c.state {
            State::Reading(_) => Some(c.road.since.saturating_add(REQUEST_IN)),
            State::Queued { until, .. } => Some(*until),
            State::Running { until, .. } => Some(until.saturating_add(LATE)),
            State::Answer(_) => None,
        });
        came.into_iter().chain(self.first.tell).min()
    }
}

/// The time and the body of a request that may be somebody's first call.
/// None: it is another.
fn the_call<'a>(head: &FrameHead, octets: &'a [u8]) -> Option<(NonZeroU64, &'a [u8])> {
    let first = head.first();
    if first.ty != Type::Request || !head.caps().is_empty() {
        return None;
    }
    let (header, body) = octets.split_at_checked(first.header())?;
    let head = RequestHead::decode(header).ok()?;
    let is_it = head.session == SESSION && head.method == METHOD;
    is_it.then_some((head.remaining, body))
}

/// Whether the call failed, and the body of the answer.
fn the_answer(head: &FrameHead, mut octets: Vec<u8>) -> Option<(bool, Vec<u8>)> {
    let first = head.first();
    let failed = match first.ty {
        Type::Answer(Answer::Reply { stream: false }) => false,
        Type::Answer(Answer::Error) => true,
        _ => return None,
    };
    if first.method != METHOD || !head.caps().is_empty() || octets.len() < first.header() {
        return None;
    }
    octets.drain(..first.header());
    Some((failed, octets))
}

/// An error of this node's.
fn refusal<C: Copy>(no: &No) -> Option<Frame<C>> {
    frame(&say::error_to(METHOD), &no.envelope(), Caps::NONE, None)
}
