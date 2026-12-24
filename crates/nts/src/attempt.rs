// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Attempt`], one server asked once: its address, the keys over TLS, and
//! up to three questions for the time. Whoever calls it stops it after
//! [`SERVER`](crate::round::SERVER).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::net::Ipv6Addr;

use aspis_public_cert::servers::Server;
use aspis_public_cert::{Span, UnixTime};
use aspis_time::{Date, SECOND};

use crate::choice::Answer;
use crate::dns::{self, Addresses, NoAddress};
use crate::ke::{self, Host, Way, context};
use crate::name::Name;
use crate::ntp::{self, Fresh, Keys, Kiss, NotUsed, Unfit};
use crate::round::{
    ADDRESSES, ASK_EVERY, Broken, LOOKUP_EVERY, LOOKUPS, MAX_TRIP, NAME_SERVERS, NoWay, Outside,
    QUESTIONS, TURN, Tls, Why,
};
use crate::tcp::{self, MAX_SEGMENT, State, Tcp};

/// Room for a segment that comes: [`tcp::MAX_DATA`], with the longest header
/// that TCP has.
const SEGMENT: usize = 60 + tcp::MAX_DATA;
/// How much is moved between TLS and TCP at once.
const PIECE: usize = 1_024;

/// How far a part of the work is.
pub enum Step<T> {
    /// It waits until this moment, or for a packet.
    Waits(u64),
    Done(T),
}

impl From<NoWay> for Why {
    fn from(_: NoWay) -> Why {
        Why::NoWay
    }
}

impl From<Broken> for Why {
    fn from(broken: Broken) -> Why {
        Why::Tls(broken)
    }
}

pub struct Attempt<T> {
    server: usize,
    /// The addresses of the server that gives the keys, how many of them were
    /// tried, and how the last one ended.
    addresses: Addresses,
    tried: usize,
    last: Why,
    link: Option<Link<T>>,
    stage: Stage,
    /// How many questions for the time it may ask.
    questions: usize,
    asked: bool,
    reached: bool,
    kiss: Option<Kiss>,
}

enum Stage {
    /// It looks for the server's address.
    Lookup(Box<Lookup>),
    /// It is connected, or connecting.
    Keys,
    /// It looks for the address of the server that has the time.
    Elsewhere(Box<Lookup>, Box<Granted>),
    Time(Box<Asking>),
}

/// What the key establishment gave.
struct Granted {
    keys: Keys,
    /// When the server's certificates are valid.
    span: Span,
    cookies: Vec<Vec<u8>>,
    host: Option<Host>,
    port: u16,
}

impl<T: Tls> Attempt<T> {
    /// With this many questions for the time at most. None if the server's
    /// name is none.
    pub fn new(place: usize, server: &Server<'_>, questions: usize) -> Option<Attempt<T>> {
        let name = Name::new(server.name.as_bytes())?;
        Some(Attempt {
            server: place,
            addresses: Addresses::NONE,
            tried: 0,
            last: Why::NoAddress(NoAddress::None),
            link: None,
            stage: Stage::Lookup(Box::new(Lookup::new(name))),
            questions,
            asked: false,
            reached: false,
            kiss: None,
        })
    }

    pub fn server(&self) -> usize {
        self.server
    }

    /// Whether anything was sent to one of its addresses.
    pub fn asked(&self) -> bool {
        self.asked
    }

    /// Whether the server's certificates were good. Whatever came before
    /// that, anybody on the path can have sent.
    pub fn reached(&self) -> bool {
        self.reached
    }

    /// Whether the server asked for fewer questions. It may have answered
    /// one before.
    pub fn kiss(&self) -> Option<Kiss> {
        self.kiss
    }

    /// Goes on as far as it can without waiting.
    pub fn step<O: Outside<Tls = T>>(
        &mut self,
        server: &Server<'_>,
        build: Date,
        out: &mut O,
    ) -> Result<Step<Answer>, Why> {
        loop {
            // Each turn but the last one goes to a later stage, of four.
            if let Some(step) = self.stage(server, build, out)? {
                return Ok(match step {
                    Step::Waits(until) => {
                        let now = out.now();
                        let link = self.link.as_ref().and_then(|l| l.tcp.due(now));
                        Step::Waits(until.min(link.unwrap_or(u64::MAX)))
                    }
                    done => done,
                });
            }
        }
    }

    /// Works on the stage that it is in. None: it is in the next one.
    fn stage<O: Outside<Tls = T>>(
        &mut self,
        server: &Server<'_>,
        build: Date,
        out: &mut O,
    ) -> Result<Option<Step<Answer>>, Why> {
        let (stage, step) = match core::mem::replace(&mut self.stage, Stage::Keys) {
            Stage::Lookup(mut lookup) => match lookup.step(out)? {
                Step::Waits(t) => (Stage::Lookup(lookup), Some(Step::Waits(t))),
                Step::Done(addresses) => {
                    self.addresses = addresses;
                    (Stage::Keys, None)
                }
            },
            Stage::Keys => match self.keys(server, out)? {
                Step::Waits(t) => (Stage::Keys, Some(Step::Waits(t))),
                Step::Done((granted, from)) => match granted.host {
                    Some(Host::Name(name)) => {
                        let lookup = Box::new(Lookup::new(name));
                        (Stage::Elsewhere(lookup, granted), None)
                    }
                    Some(Host::Address(address)) => (self.ask(granted, address, out)?, None),
                    None => (self.ask(granted, from, out)?, None),
                },
            },
            Stage::Elsewhere(mut lookup, granted) => {
                self.finish(out);
                match lookup.step(out)? {
                    Step::Waits(t) => (Stage::Elsewhere(lookup, granted), Some(Step::Waits(t))),
                    Step::Done(addresses) => {
                        let first = addresses.as_slice().first();
                        let address = *first.ok_or(Why::NoAddress(NoAddress::None))?;
                        (self.ask(granted, address, out)?, None)
                    }
                }
            }
            Stage::Time(mut asking) => {
                self.finish(out);
                let step = asking.step(self.server, build, out);
                self.kiss = asking.kiss;
                (Stage::Time(asking), Some(step?))
            }
        };
        self.stage = stage;
        Ok(step)
    }

    /// Begins to ask this address for the time.
    fn ask(
        &self,
        granted: Box<Granted>,
        address: Ipv6Addr,
        out: &mut impl Outside,
    ) -> Result<Stage, NoWay> {
        let asking = Asking::new(granted, address, self.questions, out)?;
        Ok(Stage::Time(Box::new(asking)))
    }

    /// Gets the keys, from the first address that lets it. It also says
    /// which that is.
    fn keys<O: Outside<Tls = T>>(
        &mut self,
        server: &Server<'_>,
        out: &mut O,
    ) -> Result<Step<(Box<Granted>, Ipv6Addr)>, Why> {
        loop {
            // Each turn but the last tries another address.
            let mut link = match self.link.take() {
                Some(link) => link,
                None => {
                    let mut addresses = self.addresses.as_slice().iter().take(ADDRESSES);
                    let Some(address) = addresses.nth(self.tried).copied() else {
                        return Err(self.last);
                    };
                    self.tried = self.tried.saturating_add(1);
                    if out.open_segments(address).is_err() {
                        self.last = Why::NoWay;
                        continue;
                    }
                    let mut first = [0; 4];
                    out.random(&mut first);
                    Link {
                        address,
                        tcp: Tcp::open(u32::from_be_bytes(first)),
                        tls: out.tls(server).ok_or(Broken::Protocol)?,
                        reader: ke::Reader::new(),
                        asked: false,
                    }
                }
            };
            let step = link.step(out);
            // The first step sends the first segment, or fails.
            self.asked |= step.is_ok();
            self.reached |= link.tls.span().is_some();
            let address = link.address;
            match step {
                Err(why @ (Why::Tcp(_) | Why::NoWay)) if !self.reached => {
                    link.stop(out);
                    self.last = why;
                }
                step => {
                    self.link = Some(link);
                    return Ok(match step? {
                        Step::Waits(t) => Step::Waits(t),
                        Step::Done(granted) => Step::Done((granted, address)),
                    });
                }
            }
        }
    }

    /// Ends the connection for the keys in passing, while the time is asked.
    fn finish<O: Outside<Tls = T>>(&mut self, out: &mut O) {
        if let Some(link) = &mut self.link {
            // It still counts what comes, and nobody reads it. The keys are
            // here, so nothing hangs on how it ends.
            let _ = link.take(out, |_, _| Ok(()));
            let _ = link.send(out);
        }
    }

    /// Tells the server that nobody waits for it any more.
    pub fn stop<O: Outside<Tls = T>>(&mut self, out: &mut O) {
        if let Some(link) = &mut self.link {
            link.stop(out);
        }
    }
}

/// A name looked for at up to three name servers, each asked twice.
struct Lookup {
    name: Name,
    asked: usize,
    /// The question that waits for an answer: its number, whom it went to,
    /// and until when it waits.
    open: Option<(u16, Ipv6Addr, u64)>,
    /// Why the last answer that was no good wasn't. Before one is asked at
    /// all, that there is no way to them.
    last: Why,
}

impl Lookup {
    fn new(name: Name) -> Lookup {
        Lookup {
            name,
            asked: 0,
            open: None,
            last: Why::NoWay,
        }
    }

    fn step(&mut self, out: &mut impl Outside) -> Result<Step<Addresses>, Why> {
        let mut packet = [0; dns::MAX_ANSWER];
        for _ in 0..TURN {
            let Some((from, port, len)) = out.receive_datagram(&mut packet) else {
                break;
            };
            let Some((id, to, _)) = self.open else {
                continue;
            };
            if (from, port) != (to, dns::PORT) {
                continue;
            }
            // One that didn't fit isn't read.
            let packet = packet.get(..len).unwrap_or_default();
            match dns::answer(id, &self.name, packet) {
                Ok(addresses) => return Ok(Step::Done(addresses)),
                Err(NoAddress::NotOurs) => {}
                Err(e) => (self.last, self.open) = (Why::NoAddress(e), None),
            }
        }
        let now = out.now();
        if let Some((_, _, until)) = self.open
            && now < until
        {
            return Ok(Step::Waits(until));
        }
        // The next one that there is a way to.
        loop {
            let known = || (0..NAME_SERVERS).filter_map(|n| out.name_server(n));
            let count = known().count();
            if self.asked >= count.saturating_mul(LOOKUPS) {
                return Err(self.last);
            }
            let place = self.asked.checked_rem(count).unwrap_or(0);
            let server = known().nth(place).ok_or(Why::NoWay)?;
            self.asked = self.asked.saturating_add(1);
            // An answer is told apart by its number and its port.
            let mut id = [0; 2];
            out.random(&mut id);
            let id = u16::from_be_bytes(id);
            let mut question = [0; dns::MAX_QUESTION];
            let len = dns::question(id, &self.name, &mut question);
            let question = question.get(..len).unwrap_or_default();
            let sent = out.open_datagrams();
            if sent.and_then(|()| out.send_datagram(server, dns::PORT, question)) == Err(NoWay) {
                continue;
            }
            if self.last == Why::NoWay {
                self.last = Why::NoAddress(NoAddress::None);
            }
            let until = now.saturating_add(LOOKUP_EVERY);
            self.open = Some((id, server, until));
            return Ok(Step::Waits(until));
        }
    }
}

/// The connection for the keys.
struct Link<T> {
    address: Ipv6Addr,
    tcp: Tcp,
    tls: T,
    reader: ke::Reader,
    asked: bool,
}

impl<T: Tls> Link<T> {
    /// Takes the segments that came.
    fn take(
        &mut self,
        out: &mut impl Outside,
        mut each: impl FnMut(&mut T, &[u8]) -> Result<(), Broken>,
    ) -> Result<(), Broken> {
        let mut segment = [0; SEGMENT];
        for _ in 0..TURN {
            let Some(len) = out.receive_segment(&mut segment) else {
                break;
            };
            let new = self.tcp.receive(segment.get(..len).unwrap_or_default());
            if !new.is_empty() {
                each(&mut self.tls, new)?;
            }
        }
        Ok(())
    }

    /// Sends what TCP has to send.
    fn send(&mut self, out: &mut impl Outside) -> Result<(), NoWay> {
        let mut segment = [0; MAX_SEGMENT];
        for _ in 0..TURN {
            let Some(len) = self.tcp.poll(out.now(), &mut segment) else {
                break;
            };
            out.send_segment(segment.get(..len).unwrap_or_default())?;
        }
        Ok(())
    }

    /// Gives TCP what TLS has to send, as far as there is room.
    fn pass_on(&mut self) {
        let mut piece = [0; PIECE];
        // All that a connection sends is four pieces, or short ones.
        for _ in 0..TURN {
            let room = self.tcp.room().min(PIECE);
            let len = self.tls.send(piece.get_mut(..room).unwrap_or_default());
            let octets = piece.get(..len.min(room)).unwrap_or_default();
            if octets.is_empty() || self.tcp.write(octets).is_err() {
                break;
            }
        }
    }

    fn step(&mut self, out: &mut impl Outside) -> Result<Step<Box<Granted>>, Why> {
        self.take(out, |tls, new| tls.receive(new))?;
        let answer = self.answer()?;
        let granted = match answer {
            Some(answer) => {
                let granted = self.grant(answer)?;
                self.tls.close();
                Some(granted)
            }
            None => None,
        };
        self.pass_on();
        if granted.is_some() {
            self.tcp.close();
        }
        self.send(out)?;
        if let Some(granted) = granted {
            return Ok(Step::Done(Box::new(granted)));
        }
        match self.tcp.state() {
            State::Done(end) => Err(Why::Tcp(end)),
            _ if self.tcp.ended() => Err(Why::Tcp(tcp::End::Closed)),
            _ => Ok(Step::Waits(self.tcp.due(out.now()).unwrap_or(u64::MAX))),
        }
    }

    /// Asks for the keys once the server's certificates are good, and reads
    /// the answer as far as it is there.
    fn answer(&mut self) -> Result<Option<ke::Answer>, Why> {
        if self.tls.span().is_none() {
            return Ok(None);
        }
        if !self.asked {
            self.tls.write(&ke::REQUEST)?;
            self.asked = true;
        }
        let mut piece = [0; PIECE];
        // More pieces than a connection takes octets for.
        for _ in 0..=tcp::MAX_RECEIVED {
            let len = self.tls.read(&mut piece)?;
            let octets = piece.get(..len).unwrap_or_default();
            if octets.is_empty() {
                break;
            }
            let answer = self.reader.push(octets);
            if let Some(answer) = answer.map_err(Why::Keys)? {
                return Ok(Some(answer));
            }
        }
        Ok(None)
    }

    /// Draws the keys that the answer names.
    fn grant(&mut self, answer: ke::Answer) -> Result<Granted, Why> {
        // They authenticate the public time, and protect no secret.
        let mut keys = [[0; 64]; 2];
        for (key, way) in keys.iter_mut().zip([Way::Out, Way::Back]) {
            let key = key.get_mut(..answer.aead.key_len()).unwrap_or_default();
            self.tls.export(&context(answer.aead, way), key)?;
        }
        let [out, back] = &keys;
        Ok(Granted {
            keys: Keys::new(answer.aead, out, back).ok_or(Broken::Protocol)?,
            span: self.tls.span().ok_or(Broken::Protocol)?,
            cookies: answer.cookies,
            host: answer.server,
            port: answer.port,
        })
    }

    /// Breaks the connection off, if it isn't over.
    fn stop(&mut self, out: &mut impl Outside) {
        self.tcp.abort();
        // If the network is gone, there is nobody to tell.
        let _ = self.send(out);
    }
}

/// A question that waits for its answer.
struct Open {
    fresh: Fresh,
    at: u64,
}

/// The questions for the time, each with a cookie of its own.
struct Asking {
    granted: Box<Granted>,
    address: Ipv6Addr,
    began: u64,
    open: [Option<Open>; QUESTIONS],
    asked: usize,
    /// The answer with the shortest way, and how long that was.
    best: Option<(u64, Answer)>,
    /// Why the last answer that was no good wasn't.
    unfit: Option<Unfit>,
    /// How many questions there are at most.
    questions: usize,
    /// The server wants no more of them.
    kiss: Option<Kiss>,
}

impl Asking {
    fn new(
        granted: Box<Granted>,
        address: Ipv6Addr,
        questions: usize,
        out: &mut impl Outside,
    ) -> Result<Asking, NoWay> {
        // There a name server gives names. If it can't be reached there,
        // that looks like the network's fault, and it is the fault of
        // whoever named it.
        let mut names = (0..NAME_SERVERS).filter_map(|n| out.name_server(n));
        if granted.port == dns::PORT && names.any(|n| n == address) {
            return Err(NoWay);
        }
        out.open_datagrams()?;
        Ok(Asking {
            // Each has a cookie of its own.
            questions: granted.cookies.len().min(questions).min(QUESTIONS),
            granted,
            address,
            began: out.now(),
            open: [const { None }; QUESTIONS],
            asked: 0,
            best: None,
            unfit: None,
            kiss: None,
        })
    }

    /// When the next question goes out.
    fn next(&self) -> u64 {
        let n = u64::try_from(self.asked).unwrap_or(u64::MAX);
        self.began.saturating_add(ASK_EVERY.saturating_mul(n))
    }

    fn step(
        &mut self,
        server: usize,
        build: Date,
        out: &mut impl Outside,
    ) -> Result<Step<Answer>, Why> {
        let mut packet = [0; ntp::MAX_ANSWER];
        for _ in 0..TURN {
            let Some((from, port, len)) = out.receive_datagram(&mut packet) else {
                break;
            };
            if (from, port) == (self.address, self.granted.port) {
                // The count is read once the packet is here, so the server
                // sent it before.
                let now = out.now();
                self.take(server, build, packet.get(..len).unwrap_or_default(), now)?;
            }
        }
        if self.kiss.is_some() {
            // Nothing more is sent. An answer from before is still good.
            return self.over();
        }
        if self.asked < self.questions && out.now() >= self.next() {
            self.ask(out)?;
        }
        let now = out.now();
        if self.asked < self.questions {
            return Ok(Step::Waits(self.next()));
        }
        // An answer that takes longer is of no use.
        let last = self.open.iter().flatten().map(|o| o.at).max();
        let until = last.map(|at| at.saturating_add(MAX_TRIP));
        match until.filter(|t| now <= *t) {
            Some(until) => Ok(Step::Waits(until.saturating_add(1))),
            None => self.over(),
        }
    }

    /// What came of all the questions.
    fn over(&self) -> Result<Step<Answer>, Why> {
        match self.best {
            Some((_, answer)) => Ok(Step::Done(answer)),
            None => Err(self.unfit.map_or(Why::NoTime, Why::Unfit)),
        }
    }

    fn ask(&mut self, out: &mut impl Outside) -> Result<(), NoWay> {
        let mut random = [0; ntp::FRESH];
        out.random(&mut random);
        let fresh = Fresh::new(&random);
        let mut question = [0; ntp::MAX_QUESTION];
        let cookies = &self.granted.cookies;
        let cookie = cookies.get(self.asked).map(Vec::as_slice);
        let cookie = cookie.unwrap_or_default();
        let len = ntp::question(&self.granted.keys, cookie, &fresh, &mut question);
        let question = question.get(..len.unwrap_or(0)).unwrap_or_default();
        // The count is read before it is sent, so it is no later.
        let at = out.now();
        out.send_datagram(self.address, self.granted.port, question)?;
        if let Some(open) = self.open.get_mut(self.asked) {
            *open = Some(Open { fresh, at });
        }
        self.asked = self.asked.saturating_add(1);
        Ok(())
    }

    /// Looks whether a packet answers one of the questions.
    fn take(&mut self, server: usize, build: Date, packet: &[u8], now: u64) -> Result<(), Why> {
        for open in &mut self.open {
            let Some(asked) = open else { continue };
            let told = match ntp::answer(&self.granted.keys, &asked.fresh, packet) {
                Err(NotUsed::NotOurs) => continue,
                Err(NotUsed::Unfit(unfit)) => Err(unfit),
                Ok(told) => Ok(told),
            };
            // Whatever it says, it counts once.
            let trip = now.saturating_sub(asked.at);
            *open = None;
            let told = told.and_then(|t| (trip <= MAX_TRIP).then_some(t).ok_or(Unfit::Slow));
            let told = match told {
                Ok(told) => told,
                Err(unfit) => {
                    self.unfit = Some(unfit);
                    if let Unfit::Kiss(kiss) = unfit {
                        self.kiss = Some(kiss);
                    }
                    return Ok(());
                }
            };
            // When it was sent, it was this late. Since then no more can
            // have passed than since the question.
            let sent = ntp::since_1970(told.transmit, build);
            let answer = Answer {
                server,
                earliest: sent.saturating_sub(told.distance.into()),
                latest: sent
                    .saturating_add(trip.into())
                    .saturating_add(told.distance.into()),
                at: now,
            };
            if !inside(&self.granted.span, &answer) {
                return Err(Why::Unfit(Unfit::Certificate));
            }
            if self.best.is_none_or(|(shortest, _)| trip < shortest) {
                self.best = Some((trip, answer));
            }
            return Ok(());
        }
        Ok(())
    }
}

/// Whether a server's own answer lies in the span of its certificates (RFC
/// 8915, section 8.5). The node's date has no part in it.
fn inside(span: &Span, answer: &Answer) -> bool {
    [answer.earliest, answer.latest].into_iter().all(|t| {
        let seconds = i64::try_from(t.div_euclid(SECOND.into())).ok();
        let time = seconds.and_then(|s| UnixTime::new(s).ok());
        time.is_some_and(|t| span.contains(t))
    })
}
